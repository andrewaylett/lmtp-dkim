//! Sealing, checked by validating the result.

#[cfg(test)]
#[path = "../../dkim/tests/support/dns.rs"]
mod dns;

#[cfg(test)]
mod seal {
    use std::net::{SocketAddr, UdpSocket};
    use std::sync::Arc;
    use std::time::Duration;

    use super::dns;
    use arc::{ArcSigner, ChainStatus, ChainValidation, ChainValidator, Error};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use bytes::Bytes;
    use dkim::SignRequest;
    use dkim::dns::DkimResolver;
    use dkim::key::PrivateKey;
    use email_primitives::{AuthenticationResults, Domain, Message, MethodResult};
    use tokio::time::{Instant, pause, sleep};

    /// The key from RFC 8463 Appendix A.2.
    const PUBLIC_KEY: &str = "k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
    const PRIVATE_KEY: &str = "MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g";

    const MESSAGE: &str = "DKIM-Signature: a\r\nDKIM-Signature: b\r\n\
        From: alice@example.com\r\nSubject: Hello\r\n\r\nHello\r\n";

    fn signer(edit: impl FnOnce(&mut SignRequest)) -> arc::Result<ArcSigner> {
        let der = STANDARD.decode(PRIVATE_KEY).expect("base64");
        let key = PrivateKey::ed25519_from_pkcs8_der(&der).expect("key");
        let domain = Domain::parse("example.org").expect("domain");
        let mut request = SignRequest::new(domain, "arc");
        edit(&mut request);
        ArcSigner::new(key, request)
    }

    fn parse(message: &str) -> Message {
        Message::parse(&Bytes::from(message.to_owned())).expect("message")
    }

    async fn validate(message: &str) -> ChainValidation {
        let server = dns::serve(&[("arc._domainkey.example.org", PUBLIC_KEY)]);
        let resolver = DkimResolver::with_server(server).expect("resolver");
        ChainValidator::new(resolver)
            .validate(&parse(message))
            .await
    }

    /// Validate, append to the body, and seal, returning the wire form.
    async fn seal(message: &str, footer: &str) -> arc::Result<String> {
        let chain = validate(message).await;
        let mut results = AuthenticationResults::new("mx.example.org");
        results.results.push(chain.to_method_result());
        results
            .results
            .push(MethodResult::new("spf", "pass").with_property("smtp.mailfrom", "example.com"));
        let sealed =
            signer(|_| ())?.seal(&parse(&format!("{message}{footer}")), &chain, &results)?;
        Ok(String::from_utf8(sealed.to_bytes().to_vec()).expect("UTF-8"))
    }

    fn names(message: &str) -> Vec<String> {
        parse(message)
            .headers
            .iter()
            .map(|header| header.name.as_str().to_owned())
            .collect()
    }

    /// RFC 8617 §5.1: each hop extends the chain, even if the message has changed
    /// in between.
    #[tokio::test]
    async fn several_hops() {
        let mut message = MESSAGE.to_owned();
        for instance in 1..=3 {
            message = seal(&message, "More\r\n").await.expect("sealed");
            assert!(
                message.starts_with(&format!("ARC-Seal: i={instance}; a=ed25519-sha256; cv=")),
                "{message}"
            );
            let chain = validate(&message).await;
            assert_eq!(chain.reason, None);
            assert_eq!(chain.status, ChainStatus::Pass);
            assert_eq!(chain.next_instance, Some(instance + 1));
        }
        assert_eq!(
            names(&message)[..6],
            [
                "ARC-Seal",
                "ARC-Message-Signature",
                "ARC-Authentication-Results",
                "ARC-Seal",
                "ARC-Message-Signature",
                "ARC-Authentication-Results",
            ]
        );
        assert!(
            message.contains(
                "ARC-Authentication-Results: i=2; mx.example.org;\r\n\tarc=pass;\r\n\t\
                spf=pass smtp.mailfrom=example.com\r\n"
            ),
            "{message}"
        );
        assert!(
            message.ends_with(&format!("\r\n{MESSAGE}More\r\nMore\r\nMore\r\n")),
            "{message}"
        );
    }

    /// RFC 8617 §4.1.2: every DKIM signature should be signed.
    #[tokio::test]
    async fn covers_dkim_signatures() {
        let sealed = seal(MESSAGE, "").await.expect("sealed");
        for (from, to) in [(": a\r\n", ": x\r\n"), (": b\r\n", ": x\r\n")] {
            let altered = sealed.replace(from, to);
            assert_ne!(altered, sealed);
            assert_eq!(
                validate(&altered).await.reason.as_deref(),
                Some("ARC-Message-Signature 1: signature mismatch")
            );
        }
    }

    /// RFC 8617 §5.1.2: a broken chain can have one last set.
    #[tokio::test]
    async fn broken_chain() {
        let sealed = seal(MESSAGE, "").await.expect("sealed");
        let broken = sealed.replace("Hello\r\n", "Goodbye\r\n");
        let sealed = seal(&broken, "").await.expect("sealed");
        assert!(
            sealed.starts_with("ARC-Seal: i=2; a=ed25519-sha256; cv=fail; "),
            "{sealed}"
        );
        let error = seal(&sealed, "").await.expect_err("no more sets");
        assert!(matches!(error, Error::Closed), "{error}");
    }

    /// RFC 8617 §4.1.2: header fields that must not be signed.
    #[test]
    fn forbidden_headers() {
        for name in [
            "ARC-Seal",
            "arc-message-signature",
            "Authentication-Results",
        ] {
            let result = signer(|request| request.signed_headers.push(name.to_owned()));
            assert!(result.is_err(), "{name}");
        }
        for name in ["Archived-At", "X-ARC-Seal"] {
            let result = signer(|request| request.signed_headers.push(name.to_owned()));
            assert!(result.is_ok(), "{name}");
        }
    }

    /// RFC 6376 §5.4: `From:` must be signed, so it has to be there.
    #[tokio::test]
    async fn no_from() {
        let error = seal("Subject: Hello\r\n\r\n", "")
            .await
            .expect_err("no From");
        assert!(matches!(error, Error::Sign(_)), "{error}");
    }

    /// Relay queries to `server`, taking four seconds over each.
    async fn relay_slowly(socket: tokio::net::UdpSocket, server: SocketAddr) {
        let socket = Arc::new(socket);
        let mut query = [0; 4096];
        while let Ok((length, client)) = socket.recv_from(&mut query).await {
            let query = query[..length].to_vec();
            let socket = Arc::clone(&socket);
            tokio::spawn(async move {
                sleep(Duration::from_secs(4)).await;
                // This blocks, so that the clock doesn't run on.
                let upstream = UdpSocket::bind("127.0.0.1:0").expect("bind");
                upstream.send_to(&query, server).expect("query");
                let mut answer = [0; 4096];
                let length = upstream.recv(&mut answer).expect("answer");
                let relayed = socket.send_to(&answer[..length], client).await;
                relayed.expect("relay answer");
            });
        }
    }

    /// A long chain with slow DNS can't hold up a message for ever.
    #[tokio::test]
    async fn slow_dns() {
        let names: Vec<_> = (0..8).map(|hop| format!("s{hop}")).collect();
        let records: Vec<_> = names
            .iter()
            .map(|name| (format!("{name}._domainkey.example.org"), PUBLIC_KEY))
            .collect();
        let records: Vec<_> = records.iter().map(|(name, key)| (&**name, *key)).collect();
        let server = dns::serve(&records);
        let validator =
            |server| ChainValidator::new(DkimResolver::with_server(server).expect("resolver"));

        let fast = validator(server);
        let mut message = parse(MESSAGE);
        for name in &names {
            let chain = fast.validate(&message).await;
            let results = AuthenticationResults::new("mx.example.org");
            let signer = signer(|request| request.selector.clone_from(name)).expect("signer");
            message = signer.seal(&message, &chain, &results).expect("sealed");
        }
        assert_eq!(fast.validate(&message).await.status, ChainStatus::Pass);

        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await;
        let socket = socket.expect("bind");
        let slow = validator(socket.local_addr().expect("address"));
        tokio::spawn(relay_slowly(socket, server));
        // Not before now, as the clock would run on while waiting for `server`.
        pause();
        let start = Instant::now();
        let chain = slow.validate(&message).await;
        assert_eq!(start.elapsed().as_secs(), 20);
        assert_eq!(chain.status, ChainStatus::Fail);
        assert_eq!(chain.reason.as_deref(), Some("took too long"));
    }
}
