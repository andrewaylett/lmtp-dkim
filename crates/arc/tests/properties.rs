//! Properties of sealing and validating chains.

#[cfg(test)]
#[path = "../../dkim/tests/support/dns.rs"]
mod dns;

#[cfg(test)]
mod properties {
    use std::sync::LazyLock;

    use super::dns;
    use arc::{ArcSigner, ChainStatus, ChainValidator};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use bytes::Bytes;
    use dkim::SignRequest;
    use dkim::dns::DkimResolver;
    use dkim::key::PrivateKey;
    use email_primitives::{AuthenticationResults, Domain, Message};
    use proptest::collection::vec;
    use proptest::prelude::*;
    use tokio::runtime::Runtime;

    /// The key from RFC 8463 Appendix A.2.
    const PUBLIC_KEY: &str = "k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
    const PRIVATE_KEY: &str = "MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g";

    static SETUP: LazyLock<(Runtime, ChainValidator, ArcSigner)> = LazyLock::new(|| {
        let server = dns::serve(&[("arc._domainkey.example.org", PUBLIC_KEY)]);
        let runtime = Runtime::new().expect("runtime");
        let resolver = runtime.block_on(async { DkimResolver::with_server(server) });
        let der = STANDARD.decode(PRIVATE_KEY).expect("base64");
        let key = PrivateKey::ed25519_from_pkcs8_der(&der).expect("key");
        let domain = Domain::parse("example.org").expect("domain");
        let signer = ArcSigner::new(key, SignRequest::new(domain, "arc")).expect("signer");
        (
            runtime,
            ChainValidator::new(resolver.expect("resolver")),
            signer,
        )
    });

    fn message(subject: &str, body: &[String]) -> Message {
        let wire = format!(
            "From: alice@example.com\r\nSubject: {subject}\r\n\r\n{}",
            body.join("\r\n")
        );
        Message::parse(&Bytes::from(wire)).expect("message")
    }

    /// Seal once for each hop, adding a line to the body before each.
    fn seal(mut message: Message, hops: &[String]) -> Message {
        let (runtime, validator, signer) = &*SETUP;
        for line in hops {
            let chain = runtime.block_on(validator.validate(&message));
            let mut body = message.body.as_bytes().to_vec();
            body.extend_from_slice(format!("{line}\r\n").as_bytes());
            message.body = email_primitives::MessageBody::new(body.into());
            let results = AuthenticationResults::new("mx.example.org");
            message = signer.seal(&message, &chain, &results).expect("sealed");
        }
        message
    }

    fn status(message: &Message) -> ChainStatus {
        let (runtime, validator, _) = &*SETUP;
        runtime.block_on(validator.validate(message)).status
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        /// RFC 8617 §5: a chain of any length that we seal, we accept.
        #[test]
        fn sealed_chain_passes(
            subject in "[ -~]{0,60}",
            body in vec("[ -~]{0,40}", 0..5),
            hops in vec("[ -~]{0,40}", 1..5),
        ) {
            prop_assert_eq!(status(&seal(message(&subject, &body), &hops)), ChainStatus::Pass);
        }

        /// RFC 8617 §5.2: the newest message signature and every seal must
        /// still match.
        #[test]
        fn changed_message_fails(
            subject in "[ -~]{0,60}",
            hops in vec("[a-z]{1,10}", 1..4),
            change_seal in any::<bool>(),
        ) {
            let mut sealed = seal(message(&subject, &[]), &hops);
            if change_seal {
                // The oldest set's results are only covered by the seals.
                let text = String::from_utf8(sealed.to_bytes().to_vec()).expect("UTF-8");
                let text = text.replacen(
                    "i=1; mx.example.org",
                    "i=1; mx.example.net",
                    1,
                );
                sealed = Message::parse(&Bytes::from(text)).expect("message");
            } else {
                let mut body = sealed.body.as_bytes().to_vec();
                body.extend_from_slice(b"added\r\n");
                sealed.body = email_primitives::MessageBody::new(body.into());
            }
            prop_assert_eq!(status(&sealed), ChainStatus::Fail);
        }
    }
}
