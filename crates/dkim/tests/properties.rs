//! Properties of canonicalization, signing and verification.

#[cfg(test)]
#[path = "support/dns.rs"]
mod dns;

#[cfg(test)]
mod properties {
    use std::sync::LazyLock;

    use super::dns;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use bytes::Bytes;
    use dkim::canonicalize::{canonicalize_body, canonicalize_header};
    use dkim::dns::DkimResolver;
    use dkim::key::PrivateKey;
    use dkim::signature::{Canonicalization, CanonicalizationAlgorithm};
    use dkim::tag_list::TagList;
    use dkim::verify::VerificationStatus;
    use dkim::{SignRequest, Signer, Verifier};
    use email_primitives::{Domain, Header, HeaderName, Message};
    use proptest::collection::{btree_map, vec};
    use proptest::prelude::*;
    use tokio::runtime::Runtime;

    /// The key from RFC 8463 Appendix A.2.
    const PUBLIC_KEY: &str = "k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
    const PRIVATE_KEY: &str = "MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g";

    static VERIFIER: LazyLock<(Runtime, Verifier)> = LazyLock::new(|| {
        let server = dns::serve(&[("test._domainkey.example.org", PUBLIC_KEY)]);
        let runtime = Runtime::new().expect("runtime");
        let resolver = runtime.block_on(async { DkimResolver::with_server(server) });
        (runtime, Verifier::new(resolver.expect("resolver")))
    });

    /// The parts of a message, so that each can be changed after signing.
    #[derive(Debug, Clone)]
    struct Parts {
        from: String,
        subject: String,
        body: Vec<String>,
    }

    impl Parts {
        fn message(&self) -> Message {
            let mut wire = format!(
                "From: {}@example.org\r\nSubject: {}\r\n\r\n",
                self.from, self.subject
            );
            for line in &self.body {
                wire.push_str(line);
                wire.push_str("\r\n");
            }
            Message::parse(&Bytes::from(wire)).expect("message")
        }
    }

    fn algorithm() -> impl Strategy<Value = CanonicalizationAlgorithm> {
        prop_oneof![
            Just(CanonicalizationAlgorithm::Simple),
            Just(CanonicalizationAlgorithm::Relaxed),
        ]
    }

    fn parts() -> impl Strategy<Value = Parts> {
        ("[a-z]{1,10}", "[ -~]{0,60}", vec("[ -~\t]{0,60}", 0..8)).prop_map(
            |(from, subject, body)| Parts {
                from,
                subject,
                body,
            },
        )
    }

    /// Sign with one set of parts, replace the message with another set, and
    /// see what a verifier makes of it.
    fn verify_after(
        signed: &Parts,
        received: &Parts,
        canonicalization: Canonicalization,
    ) -> VerificationStatus {
        let der = STANDARD.decode(PRIVATE_KEY).expect("base64");
        let key = PrivateKey::ed25519_from_pkcs8_der(&der).expect("key");
        let domain = Domain::parse("example.org").expect("domain");
        let mut request = SignRequest::new(domain, "test");
        request.canonicalization = canonicalization;
        let mut message = Signer::new(key, request)
            .sign(&signed.message())
            .expect("signed");

        let signature = message.headers.iter().next().expect("signature").clone();
        let received = received.message();
        let mut headers = email_primitives::Headers::new();
        headers.push(signature);
        for header in received.headers.iter() {
            headers.push(header.clone());
        }
        message = Message::new(headers, received.body);

        let (runtime, verifier) = &*VERIFIER;
        let results = runtime.block_on(verifier.verify(&message));
        results.first().expect("result").status.clone()
    }

    fn canonicalization() -> impl Strategy<Value = Canonicalization> {
        (algorithm(), algorithm()).prop_map(|(header, body)| {
            let text = format!("{}/{}", header.as_str(), body.as_str());
            Canonicalization::parse(&text).expect("canonicalization")
        })
    }

    proptest! {
        /// RFC 6376 §3.4.3 and §3.4.4: canonicalizing twice changes nothing.
        #[test]
        fn body_canonicalization_is_idempotent(
            body in "([ \t\r\na-z.]{0,200})",
            algorithm in algorithm(),
        ) {
            let once = canonicalize_body(body.as_bytes(), algorithm, None);
            prop_assert_eq!(canonicalize_body(&once, algorithm, None), once);
        }

        /// RFC 6376 §3.4.2: canonicalizing twice changes nothing.
        #[test]
        fn header_canonicalization_is_idempotent(
            name in "[A-Za-z-]{1,20}",
            value in "([ \t]{0,3}[!-~]{0,20}){0,4}(\r\n[ \t]{1,3}[!-~]{0,20}){0,3}",
            algorithm in algorithm(),
        ) {
            let header = Header::parse(&Bytes::from(format!("{name}:{value}\r\n")))
                .expect("header");
            let once = canonicalize_header(&header, algorithm);
            let again = Header::parse(&Bytes::from(once.clone())).expect("header");
            prop_assert_eq!(&again.name, &HeaderName::new(name).expect("name"));
            prop_assert_eq!(canonicalize_header(&again, algorithm), once);
        }

        /// RFC 6376 §3.2: a tag list reads the same once written out.
        #[test]
        fn tag_list_round_trip(tags in btree_map("[a-z][a-z0-9_]{0,5}", "([!-:<-~]( [!-:<-~]){0,3}){0,5}", 0..8)) {
            let text: Vec<_> = tags.iter().map(|(name, value)| format!("{name}={value}")).collect();
            let read = TagList::parse(&text.join(";")).expect("tag list");
            let again = TagList::parse(&read.to_string_compact()).expect("tag list");
            prop_assert!(read.iter().eq(tags.iter().map(|(k, v)| (k.as_str(), v.as_str()))));
            prop_assert!(again.iter().eq(read.iter()));
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// RFC 6376 §5 and §6: what we sign, we accept.
        #[test]
        fn signed_message_verifies(parts in parts(), how in canonicalization()) {
            prop_assert_eq!(verify_after(&parts, &parts, how), VerificationStatus::Pass);
        }

        /// RFC 6376 §3.7: changing the body or a signed field breaks the
        /// signature.
        #[test]
        fn changed_message_fails(
            parts in parts(),
            how in canonicalization(),
            what in 0..3_u8,
            added in "[a-z]",
        ) {
            let mut changed = parts.clone();
            match what {
                0 => changed.from.push_str(&added),
                1 => changed.subject.push_str(&added),
                _ => changed.body.push(added),
            }
            prop_assert_ne!(verify_after(&parts, &changed, how), VerificationStatus::Pass);
        }
    }
}
