//! Verification of whole messages, with keys from a real DNS server.

#[cfg(test)]
#[path = "support/dns.rs"]
mod dns;

#[cfg(test)]
mod verify {
    use std::net::UdpSocket;
    use std::time::Duration;

    use super::dns;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use bytes::Bytes;
    use dkim::dns::DkimResolver;
    use dkim::key::PrivateKey;
    use dkim::signature::CanonicalizationAlgorithm::{Relaxed, Simple};
    use dkim::{SignRequest, Signer, VerificationResult, VerificationStatus, Verifier};
    use email_primitives::{Domain, Message};
    use tokio::time::Instant;

    /// The keys from RFC 8463 Appendix A.2.
    const ED25519: &str = "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
    const RSA: &str = "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWRiGs5V6Np\
        P3idY6Wk08a5qhdR6wy5bdOKb2jLQiY/J16JYi0Qvx/byYzCNb3W91y3FutACDfzwQ/BC/e/8uBsCR+yz1Lxj+PL\
        6lHvqMKrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3Ip3G+2kryOTIKT+l/K4w3QIDAQAB";
    const ED25519_PKCS8: &str = "MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g";

    /// The message from RFC 8463 Appendix A.3.
    const RFC8463: &str = "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;\r\n \
        d=football.example.com; i=@football.example.com;\r\n \
        q=dns/txt; s=brisbane; t=1528637909; h=from : to :\r\n \
        subject : date : message-id : from : subject : date;\r\n \
        bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\r\n \
        b=/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11Bus\r\n \
        Fa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==\r\n\
        DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;\r\n \
        d=football.example.com; i=@football.example.com;\r\n \
        q=dns/txt; s=test; t=1528637909; h=from : to : subject :\r\n \
        date : message-id : from : subject : date;\r\n \
        bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\r\n \
        b=F45dVWDfMbQDGHJFlXUNB2HKfbCeLRyhDXgFpEL8GwpsRe0IeIixNTe3\r\n \
        DhCVlUrSjV4BwcVcOF6+FF3Zo9Rpo1tFOeS9mPYQTnGdaSGsgeefOsk2Jz\r\n \
        dA+L10TeYt9BgDfQNZtKdN1WO//KgIqXP7OdEFE4LjFYNcUxZQ4FADY+8=\r\n\
        From: Joe SixPack <joe@football.example.com>\r\n\
        To: Suzie Q <suzie@shopping.example.net>\r\n\
        Subject: Is dinner ready?\r\n\
        Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)\r\n\
        Message-ID: <20030712040037.46341.5F8J@football.example.com>\r\n\
        \r\n\
        Hi.\r\n\r\nWe lost the game.  Are you hungry yet?\r\n\r\nJoe.\r\n";

    async fn verify(message: &str) -> Vec<VerificationResult> {
        let strict = format!("{ED25519}; t=s");
        let server = dns::serve(&[
            ("brisbane._domainkey.football.example.com", ED25519),
            ("test._domainkey.football.example.com", RSA),
            ("good._domainkey.example.com", ED25519),
            ("strict._domainkey.example.com", &strict),
            ("rsa._domainkey.example.com", RSA),
            ("revoked._domainkey.example.com", "p="),
        ]);
        let resolver = DkimResolver::with_server(server).expect("resolver");
        let message = Message::parse(&Bytes::from(message.to_owned())).expect("message");
        Verifier::new(resolver).verify(&message).await
    }

    /// Verify, returning the only result as it would be reported.
    async fn report(message: &str) -> String {
        let results = verify(message).await;
        assert_eq!(results.len(), 1);
        results[0].to_method_result().to_string()
    }

    fn request(selector: &str) -> SignRequest {
        SignRequest::new(Domain::parse("example.com").expect("domain"), selector)
    }

    /// Sign a message that has the given body.
    fn sign(request: &SignRequest, body: &str) -> String {
        let der = STANDARD.decode(ED25519_PKCS8).expect("base64");
        let key = PrivateKey::ed25519_from_pkcs8_der(&der).expect("key");
        let message = format!("From:  Alice <alice@example.org>\r\nSubject: A\r\n b\r\n\r\n{body}");
        let message = Message::parse(&Bytes::from(message)).expect("message");
        let signed = Signer::new(key, self::request("unused"))
            .sign_with(&message, request)
            .expect("sign");
        String::from_utf8(signed.to_bytes().to_vec()).expect("UTF-8")
    }

    /// RFC 8463 Appendix A.3: both signatures on the example message are valid.
    #[tokio::test]
    async fn rfc8463_example() {
        let results = verify(RFC8463).await;
        let reports: Vec<_> = results
            .iter()
            .map(|result| result.to_method_result().to_string())
            .collect();
        assert_eq!(
            reports,
            [
                "dkim=pass header.d=football.example.com header.i=@football.example.com \
                 header.s=brisbane",
                "dkim=pass header.d=football.example.com header.i=@football.example.com \
                 header.s=test",
            ]
        );
    }

    /// RFC 6376 §3.4: each canonicalization tolerates exactly the changes that
    /// it should. The signer needn't be the author's domain.
    #[tokio::test]
    async fn canonicalizations() {
        for header in [Simple, Relaxed] {
            for body in [Simple, Relaxed] {
                let mut request = request("good");
                request.canonicalization.header = header;
                request.canonicalization.body = body;
                let signed = sign(&request, "Hello  there\r\n");
                let pass = "dkim=pass header.d=example.com header.s=good";
                assert_eq!(report(&signed).await, pass);

                let respaced = signed.replace("From:  Alice", "from: Alice");
                let intact = report(&respaced).await == pass;
                assert_eq!(intact, header == Relaxed, "{header:?} header");

                let respaced = signed.replace("Hello  there", "Hello there ");
                let intact = report(&respaced).await == pass;
                assert_eq!(intact, body == Relaxed, "{body:?} body");
            }
        }
    }

    /// RFC 6376 §3.7: only the value of `b=` is left out of the hash, wherever it
    /// is and however it's spaced.
    #[tokio::test]
    async fn signature_tag_position() {
        // Made without our signer, and also accepted by dkimpy.
        let message = "DKIM-Signature: v=1; a=ed25519-sha256;\r\n\
        \x20b = Elbc/67LfHoQgiWGyX8sIEaGiPbrRhr8xrVdUduM\r\n\
        \x20 B//sXcy31BEAkOeMVKQFlfHy+0X2Cqm7/gAhSsoE2Pg1Aw==; bh=Ba3gj8+xBPQLJTahTfzW6RbWQ/XPgESxkCi2B66PSQg=;d=example.com;\r\n\
        \ts=good  ; h = From ;\r\n\
        From: Alice <alice@example.org>\r\n\
        \r\n\
        Hello\r\n";
        assert_eq!(
            report(message).await,
            "dkim=pass header.d=example.com header.s=good"
        );
    }

    /// RFC 6376 §6.1.3: changes to the message are detected.
    #[tokio::test]
    async fn altered() {
        let signed = sign(&request("good"), "Hello\r\n");
        for (from, to, reason) in [
            ("Hello", "Goodbye", "body hash mismatch"),
            ("alice@", "mallory@", "signature mismatch"),
            // RFC 6376 §5.4.2: this header is over-signed.
            (
                "Subject:",
                "From: mallory\r\nSubject:",
                "signature mismatch",
            ),
            // The signature covers its own header.
            ("s=good;", "s=good; z=;", "signature mismatch"),
        ] {
            let altered = signed.replace(from, to);
            assert_ne!(altered, signed);
            assert_eq!(
                report(&altered).await,
                format!("dkim=fail reason=\"{reason}\" header.d=example.com header.s=good")
            );
        }
    }

    /// RFC 6376 §6.1.1: signatures that make no sense by themselves. The order
    /// of the tags is ours, but the spacing depends on folding.
    #[tokio::test]
    async fn invalid_signature() {
        let signed = sign(&request("good"), "Hello\r\n");
        for (from, to, status) in [
            ("v=1;", "v=2;", "permerror"),
            ("v=1;", "", "permerror"),
            ("h=from:from:", "h=", "permerror"),
            ("s=good;", "s=good; i=@example.org;", "permerror"),
            ("s=good;", "s=good; i=example.com;", "permerror"),
            ("s=good;", "s=good; l=8;", "permerror"),
            ("s=good;", "s=good; x=1;", "permerror"),
            ("s=good; t=", "s=good; x=1; z=", "fail"),
        ] {
            let altered = signed.replace(from, to);
            assert_ne!(altered, signed, "{from}");
            let report = report(&altered).await;
            assert!(
                report.starts_with(&format!("dkim={status} reason=")),
                "{to}: {report}"
            );
        }
    }

    /// RFC 6376 §3.5: a signature is valid until its expiry time.
    #[tokio::test]
    async fn expiry() {
        let mut request = request("good");
        request.expiry = Some(4_000_000_000);
        assert!(report(&sign(&request, "")).await.starts_with("dkim=pass "));
    }

    /// RFC 6376 §6.1.2: failure to get a usable key.
    #[tokio::test]
    async fn unusable_key() {
        for (selector, status) in [
            ("rsa", "permerror"),
            ("revoked", "permerror"),
            ("missing", "permerror"),
        ] {
            let report = report(&sign(&request(selector), "")).await;
            assert!(
                report.starts_with(&format!("dkim={status} reason=")),
                "{selector}: {report}"
            );
        }
        let mut request = request("any");
        request.domain = Domain::parse("servfail.test").expect("domain");
        let report = report(&sign(&request, "")).await;
        assert!(report.starts_with("dkim=temperror reason="), "{report}");
    }

    /// RFC 6376 §3.6.1: `t=s` in the key record rules out subdomains in `i=`,
    /// which are otherwise fine. Adding `i=` breaks the signature, but that comes
    /// later.
    #[tokio::test]
    async fn auid_subdomain() {
        for (selector, auid, status) in [
            ("good", "a@sub.example.com", "fail"),
            ("strict", "a@sub.example.com", "permerror"),
            ("strict", "a@example.com", "fail"),
        ] {
            let signed = sign(&request(selector), "");
            let tag = format!("s={selector};");
            let report = report(&signed.replace(&tag, &format!("{tag} i={auid};"))).await;
            assert!(
                report.starts_with(&format!("dkim={status} reason=")),
                "{selector} {auid}: {report}"
            );
        }
    }

    /// RFC 6376 §8.2: with `l=`, anyone can add to the message, so it isn't
    /// fully trusted unless that covers the whole body.
    #[tokio::test]
    async fn partial_body() {
        let mut request = request("good");
        request.body_length_limit = Some(7);
        let signed = sign(&request, "Hello\r\n");
        assert_eq!(
            report(&signed).await,
            "dkim=pass header.d=example.com header.s=good"
        );
        assert_eq!(
            report(&(signed + "Buy now\r\n")).await,
            "dkim=neutral reason=\"only the first 7 bytes of the body are signed\" \
             header.d=example.com header.s=good"
        );
    }

    /// Text from the message can't be mistaken for part of the result.
    #[tokio::test]
    async fn hostile_values() {
        let signed = sign(&request("good"), "");
        let altered = signed.replace("s=good;", "s=a\" dkim=pass; i=\\@example.org;");
        assert_eq!(
            report(&altered).await,
            "dkim=permerror reason=\"invalid tag value for i: not within the signing domain\" \
             header.d=example.com header.i=\"\\\\@example.org\" header.s=\"a\\\" dkim=pass\""
        );
        let altered = signed.replace("v=1;", "v=\"\u{e9}\";");
        let report = report(&altered).await;
        assert!(report.is_ascii(), "{report}");
    }

    /// RFC 8601 §2.7.1: a message with no signatures gives `none`.
    #[tokio::test]
    async fn unsigned() {
        assert_eq!(report("From: alice@example.com\r\n\r\n").await, "dkim=none");
    }

    /// RFC 6376 §8.4: there is a limit to how much work a message can cause.
    #[tokio::test]
    async fn too_many_signatures() {
        let message = "DKIM-Signature: x\r\n".repeat(20) + "\r\n";
        assert_eq!(verify(&message).await.len(), 10);
    }

    /// A message doesn't take much longer than one signature does, even if the
    /// DNS server never answers.
    #[tokio::test(start_paused = true)]
    async fn slow_dns() {
        let server = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let address = server.local_addr().expect("address");
        let resolver = DkimResolver::with_server(address).expect("resolver");
        let signed = sign(&request("good"), "Hello\r\n");
        let (signature, _) = signed.split_once("From:").expect("signed");
        let message = signature.repeat(9) + &signed;
        let message = Message::parse(&Bytes::from(message)).expect("message");

        let start = Instant::now();
        let results = Verifier::new(resolver).verify(&message).await;
        assert_eq!(start.elapsed(), Duration::from_secs(20));
        assert_eq!(results.len(), 10);
        for result in results {
            assert_eq!(result.status, VerificationStatus::TempError);
        }
    }

    /// The best result is reported, and the first of those that are equal.
    #[tokio::test]
    async fn best_result() {
        assert!(Verifier::best_result(&[]).is_none());

        let mut partial = request("good");
        partial.body_length_limit = Some(0);
        let mut unavailable = request("any");
        unavailable.domain = Domain::parse("servfail.test").expect("domain");
        // In order of preference.
        let mut results = Vec::new();
        for (request, body) in [
            (request("good"), "Hello"),
            (partial, "Hello"),
            (request("good"), "Altered"),
            (request("missing"), "Hello"),
            (unavailable, "Hello"),
        ] {
            let signed = sign(&request, "Hello\r\n").replace("\r\nHello", &format!("\r\n{body}"));
            results.extend(verify(&signed).await);
        }
        results.push(VerificationResult::none());
        while !results.is_empty() {
            results.reverse();
            let best = Verifier::best_result(&results).expect("a result");
            let last = results.last().expect("a result");
            assert!(std::ptr::eq(best, last), "{best:?} isn't {last:?}");
            results.reverse();
            results.remove(0);
        }

        let equal = [VerificationResult::none(), VerificationResult::none()];
        let best = Verifier::best_result(&equal).expect("a result");
        assert!(std::ptr::eq(best, &raw const equal[0]), "not the first");
    }
}
