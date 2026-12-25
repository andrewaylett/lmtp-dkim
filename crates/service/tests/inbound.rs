//! Tests of the real binary in inbound mode.

#[cfg(test)]
#[path = "../../dkim/tests/support/dns.rs"]
mod dns;

#[cfg(test)]
#[path = "support/service.rs"]
mod service;

#[cfg(test)]
mod inbound {
    use std::fs;
    use std::process::Stdio;

    use arc::{ChainStatus, ChainValidator};
    use bytes::Bytes;
    use dkim::dns::DkimResolver;
    use email_primitives::Message;
    use tempfile::tempdir;

    use super::dns;
    use super::service::{MAIL, Service, command, smtp_relay};

    /// The public half of the service's key.
    const KEY: &str = "k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";

    const ARC: &str = "[arc]\n\
        domain = 'example.com'\n\
        selector = 'sel'\n\
        key_file = 'key.pem'\n\
        authserv_id = 'mx.example.com'\n";

    /// Pass a message through the service, returning what reaches the relay.
    fn forward_with(arc: &str, message: &str) -> String {
        forward_after(MAIL, arc, message)
    }

    /// The same, using the given commands to start the transaction.
    fn forward_after(commands: &str, arc: &str, message: &str) -> String {
        let (downstream, relay) = smtp_relay("250 Queued");
        let server = dns::serve(&[
            ("sel._domainkey.example.com", KEY),
            ("example.com", "v=spf1 ip4:192.0.2.1 -all"),
            ("quoted.example.com", "v=spf1 redirect=%{l}.example.com"),
            ("mail.example.com", "v=spf1 oops"),
        ]);
        let dir = tempdir().expect("directory");
        let service = Service::start(
            dir,
            "inbound",
            &downstream,
            &format!("dns_server = '{server}'\n{arc}"),
        );
        assert_eq!(
            service.send(commands, message),
            ["250 Queued", "250 Queued"]
        );
        let received = relay.join().expect("relay");
        let (_, data) = received.split_once("DATA\r\n").expect("DATA sent");
        let data = data.strip_suffix(".\r\nQUIT\r\n").expect("end of data");
        data.to_owned()
    }

    fn forward(message: &str) -> String {
        forward_with(ARC, message)
    }

    /// The start of what a message should turn into, after `ARC-Seal` and
    /// `ARC-Message-Signature`.
    fn stamped(instance: usize, results: &str) -> String {
        format!(
            "ARC-Authentication-Results: i={instance}; mx.example.com;\r\n\t{results}\r\n\
             Authentication-Results: mx.example.com;\r\n\t{results}\r\n"
        )
    }

    fn assert_contains(message: &str, expected: &str) {
        assert!(
            message.contains(expected),
            "expected {expected}, got {message}"
        );
    }

    /// Messages are checked, sealed and forwarded. The seal is valid, and can be
    /// extended.
    #[tokio::test]
    async fn seals_and_forwards() {
        let original = "From: alice@example.com\r\nSubject: Hi\r\n\r\nHello";
        let first = forward(original);
        assert!(
            first.starts_with("ARC-Seal: i=1; a=ed25519-sha256; cv=none; d=example.com; s=sel;"),
            "{first}"
        );
        let expected = stamped(1, "dkim=none;\r\n\tarc=none") + original + "\r\n";
        assert!(
            first.ends_with(&expected),
            "expected {expected}, got {first}"
        );

        let second = forward(first.trim_end());
        assert!(
            second.starts_with("ARC-Seal: i=2; a=ed25519-sha256; cv=pass; "),
            "{second}"
        );
        assert_contains(&second, &stamped(2, "dkim=none;\r\n\tarc=pass"));
        assert_eq!(second.matches("\r\nAuthentication-Results:").count(), 1);

        let server = dns::serve(&[("sel._domainkey.example.com", KEY)]);
        let resolver = DkimResolver::with_server(server).expect("resolver");
        let message = Message::parse(&Bytes::from(second)).expect("message");
        let chain = ChainValidator::new(resolver).validate(&message).await;
        assert_eq!(chain.reason, None);
        assert_eq!(chain.status, ChainStatus::Pass);
    }

    /// Failed checks are recorded, for each signature.
    #[test]
    fn records_failures() {
        let message = "DKIM-Signature: v=1; a=ed25519-sha256; d=example.com; s=sel; h=from;\r\n \
            bh=AAAA; b=AAAA\r\nDKIM-Signature: junk\r\n\
            ARC-Seal: i=1; cv=none\r\nFrom: alice@example.com\r\n\r\nHello";
        let received = forward(message);
        assert!(
            received.starts_with("ARC-Seal: i=2; a=ed25519-sha256; cv=fail; "),
            "{received}"
        );
        assert_contains(
            &received,
            "Authentication-Results: mx.example.com;\r\n\t\
             dkim=fail reason=\"body hash mismatch\" header.d=example.com header.s=sel;\r\n\t\
             dkim=permerror",
        );
        assert_contains(
            &received,
            ";\r\n\tarc=fail reason=\"invalid ARC chain: incomplete set\"\r\n",
        );
    }

    /// RFC 8601 §5: results from our own MTA are passed on, other than for the
    /// checks that we make. Only the newest count, in case the rest are forged.
    /// Results from others are left alone, so long as they are clearly theirs.
    #[test]
    fn reported_results() {
        let received = forward(
            "Authentication-Results: MX.example.com; spf=pass smtp.mailfrom=a@example.com;\r\n \
             dkim=pass header.d=forged.example; arc=pass; spf=none smtp.helo=example.com\r\n\
             authentication-results: mx.example.com; dmarc=fail (p=none) header.from=example.com\r\n\
             Authentication-Results: other.example.org; dmarc=pass\r\n\
             Authentication-Results: mx.example.com; dmarc=pass; spf=pass; iprev=pass\r\n\
             Authentication-Results: mx.example.com dmarc=pass\r\n\
             From: alice@example.com\r\n\r\nHello",
        );
        assert_contains(
            &received,
            &(stamped(
                1,
                "dkim=none;\r\n\tarc=none;\r\n\tspf=pass smtp.mailfrom=a@example.com;\r\n\t\
                 spf=none smtp.helo=example.com;\r\n\tdmarc=fail header.from=example.com;\r\n\t\
                 iprev=pass",
            ) + "Authentication-Results: other.example.org; dmarc=pass\r\n\
                 From: alice@example.com\r\n"),
        );
    }

    /// RFC 7208 §2.3 and §2.4: both of the client's identities are checked, if
    /// it has them. The MTA's own results aren't used.
    #[test]
    fn spf() {
        let permerror = "permerror reason=\"policy is malformed\"";
        for (commands, results) in [
            (
                "XFORWARD ADDR=192.0.2.1 HELO=mail.example.com\r\n\
                 MAIL FROM:<alice@example.com>",
                format!(
                    "spf={permerror} smtp.helo=mail.example.com;\r\n\t\
                     spf=pass smtp.mailfrom=alice@example.com"
                ),
            ),
            (
                "XFORWARD ADDR=IPV6:2001:db8::1\r\nMAIL FROM:<alice@example.com>",
                "spf=fail smtp.mailfrom=alice@example.com".to_owned(),
            ),
            (
                "XFORWARD ADDR=192.0.2.1 HELO=a+3Bb\r\nMAIL FROM:<>",
                "spf=none smtp.helo=\"a;b\"".to_owned(),
            ),
            (
                "XFORWARD ADDR=192.0.2.1\r\nMAIL FROM:<\"ma\\il\"@quoted.example.com>",
                format!(
                    "spf={permerror}\r\n\t\
                     smtp.mailfrom=\"\\\"ma\\\\il\\\"@quoted.example.com\""
                ),
            ),
        ] {
            let received = forward_after(
                commands,
                ARC,
                "Authentication-Results: mx.example.com; spf=softfail; iprev=pass\r\n\
                 From: alice@example.com\r\n\r\nHello",
            );
            let results = format!("dkim=none;\r\n\tarc=none;\r\n\t{results};\r\n\tiprev=pass");
            assert_contains(&received, &stamped(1, &results));
        }
    }

    /// The MTA needn't use the same name as we do, but still can't be allowed to
    /// use ours if it isn't trusted to.
    #[test]
    fn trusted_authserv_ids() {
        let received = forward_with(
            &format!("{ARC}trusted_authserv_ids = ['mta.example.com']\n"),
            "Authentication-Results: mta.example.com; spf=pass\r\n\
             Authentication-Results: MX.example.com; dmarc=pass\r\n\
             From: alice@example.com\r\n\r\nHello",
        );
        assert_contains(
            &received,
            &(stamped(1, "dkim=none;\r\n\tarc=none;\r\n\tspf=pass") + "From: "),
        );
    }

    /// Messages that can't be sealed are forwarded with only the results. RFC
    /// 8617 §5.1: that includes any whose chain was already marked as broken.
    #[test]
    fn forwards_unsealed() {
        for (headers, arc) in [
            ("Subject: No author", "none"),
            (
                "ARC-Seal: i=1; cv=fail; a=rsa-sha256; d=example.com; s=sel; b=\r\n\
                 From: alice@example.com",
                "fail reason=\"invalid ARC chain: failed at an earlier hop\"",
            ),
        ] {
            let expected = format!(
                "Authentication-Results: mx.example.com;\r\n\tdkim=none;\r\n\tarc={arc}\r\n\
                 {headers}\r\n\r\nHello\r\n"
            );
            assert_eq!(forward(&format!("{headers}\r\n\r\nHello")), expected);
        }
    }

    /// Mistakes in the configuration are reported at startup.
    #[test]
    fn bad_configuration() {
        for (arc, problem) in [
            (String::new(), "requires an [arc] configuration"),
            (ARC.replace("key.pem", "none.pem"), "loading key none.pem"),
            (ARC.replace("'example.com'", "'-'"), "invalid domain"),
            (
                format!("{ARC}signed_headers = ['to']"),
                "must include \"from\"",
            ),
            (
                format!("{ARC}signed_headers = ['from', 'arc-seal']"),
                "arc-seal must not be signed",
            ),
        ] {
            let dir = tempdir().expect("directory");
            // Were it to start anyway, this would stop it from listening.
            fs::create_dir(dir.path().join("in.sock")).expect("obstruct socket");
            let output = command(dir.path(), "inbound", "socket = 'out.sock'", &arc)
                .stdout(Stdio::null())
                .output()
                .expect("run service");
            assert!(!output.status.success(), "should fail: {problem}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains(problem), "expected {problem}, got {stderr}");
        }
    }
}
