//! Validation of whole messages, with keys from a real DNS server.

#[cfg(test)]
#[path = "../../dkim/tests/support/dns.rs"]
mod dns;

#[cfg(test)]
mod chain {
    use super::dns;
    use arc::{ChainStatus, ChainValidation, ChainValidator};
    use bytes::Bytes;
    use dkim::dns::DkimResolver;
    use email_primitives::Message;

    /// Sealed by dkimpy at three hops, the last of which was a mailing list that
    /// changed the subject and body.
    const MESSAGE: &str = "\
ARC-Seal: i=3; cv=pass; a=rsa-sha256; d=example.org; s=arc; t=1766650003;\r\n\
\x20b=itzu2USEEAXfX63NC4ooBDy0FnQeTv/zV2lS0dQPxNmg/1DYhNULlznIgiHPQlBkjB1Ql\r\n\
\x20Mz3T+9eXhpZk2QIfbpbiun75hLr3SY531I7/afBMgTL9C6MPPs6N7HiDWOP5qmNspYEu4PM\r\n\
\x20Y55CEeYsS/B9AC8EMmCQVa4jKr9WKLM=\r\n\
ARC-Message-Signature: i=3; a=rsa-sha256; c=relaxed/relaxed;\r\n\
\x20d=example.org; s=arc; t=1766650003; h=from : to : subject;\r\n\
\x20bh=a+4FTutynOpUK7GEQOgzSdQPq2Mafncsrdlj1eqHOSM=;\r\n\
\x20b=UMR+lyICLiULFrlcfqPjSuCSZ264kAwxthps/67cym9+efEfCh0cKvTCN5LLOBDFTD9OK\r\n\
\x20xHmWWOI2SXi5q/M1wRm+cI8ZxDvodExBM9lkVaQSfGAaGDzYDiR6fsPigzglBUYlh5CrU/i\r\n\
\x20pvszOC/z9B3zdsCnEn1Lp8W4gFZhp+I=\r\n\
ARC-Authentication-Results: i=3; hop3.example.org;\r\n\
\x20arc=pass\r\n\
ARC-Seal: i=2; cv=pass; a=rsa-sha256; d=example.org; s=arc; t=1766650002;\r\n\
\x20b=2EPBTN8NoM80pX1t2dF9KAIkqDmzkKPzkiTyPm4xXU7D4VNx34LWzjZKMMnRcI3uXRYHS\r\n\
\x20Ld2/cYvTrK2p9vdqmFkQQ+04164GDIvzGJVMeubqE+2MM3GAmSrYmuHp7+a+eikUSsQGlDW\r\n\
\x20b2lBmP0C1+N3Ajrk7YO8KqN21AErOOs=\r\n\
ARC-Message-Signature: i=2; a=rsa-sha256; c=relaxed/relaxed;\r\n\
\x20d=example.org; s=arc; t=1766650002; h=from : to : subject;\r\n\
\x20bh=Ba3gj8+xBPQLJTahTfzW6RbWQ/XPgESxkCi2B66PSQg=;\r\n\
\x20b=o3MwY8cG1+hRrE53YsiRfV/zEidrpLQfT/QwVsyRNSc3UjEkqGDfkL+Ob3E2z8mm4VOBp\r\n\
\x20av06lMEYFJAHFskvqymcvvYmGUEysMeB8kt+rDPetjoVsxYFpFHNn8IJ0fStWx8eyJggNAE\r\n\
\x20b5hvpH7cAgkQ5Cx5e2YyjLcIdsPRXBw=\r\n\
ARC-Authentication-Results: i=2; hop2.example.org;\r\n\
\x20arc=pass;\r\n\
\x20spf=fail smtp.mailfrom=example.com\r\n\
ARC-Seal: i=1; cv=none; a=rsa-sha256; d=example.org; s=arc; t=1766650001;\r\n\
\x20b=qLOPQSiiNLtdXPa+qcXvFx7x59NbLsPrglqoY2nHBN3XhncQX8vy+Wsat7guvIWTDy0iP\r\n\
\x20aGDeNvdtOVLzp0p2c/pQDZNBPrQmzVcx4oDttcgTVDIcCS44210LGS9Yb38bOCFb3vA+hO3\r\n\
\x20Wv/La61oMqc18dcewvOoQbwVNA53Cvg=\r\n\
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed;\r\n\
\x20d=example.org; s=arc; t=1766650001; h=from : to : subject;\r\n\
\x20bh=Ba3gj8+xBPQLJTahTfzW6RbWQ/XPgESxkCi2B66PSQg=;\r\n\
\x20b=u+mNws7WBa48oouRyxGA8aSKNt0gSzdAk7WqKUHT8P6WsOOMdJmbWWw40EHdvRK0Cs4gm\r\n\
\x20hEKKPoXXUik1Lkm8Vxjo84kxAeWuHBcvQkjtFIXO4HPNC18QULPxh7IPmcIGd0GzyYsllEO\r\n\
\x20UXGNAGBtr1zLYdBWM1OT9tP9DLZ0geU=\r\n\
ARC-Authentication-Results: i=1; hop1.example.org;\r\n\
\x20spf=pass smtp.mailfrom=example.com\r\n\
From: alice@example.com\r\n\
To: list@example.org\r\n\
Subject: [list] Hello\r\n\
\r\n\
Hello\r\n\
-- \r\n\
The list\r\n\
";

    const KEY: &str = "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDjVVrZZsUDlUSNF92gwuOY+k0WQs5CLv9WtOLxYWddwzzqvT0yih0lfRj4tupsY1JTVg61S8k7TG3EdZU9pBTE6RxNQFDcN+oHHNo4Y8u76nFTqz+0PafkIL/bAhEH6Yzas0yuDojNpJNQff92pwCotcL/+hsYOs3iACW+6H9S7QIDAQAB";

    async fn validate(message: &str) -> ChainValidation {
        let server = dns::serve(&[
            ("arc._domainkey.example.org", KEY),
            ("other._domainkey.example.org", "k=ed25519; p=AAAA"),
        ]);
        let resolver = DkimResolver::with_server(server).expect("resolver");
        let message = Message::parse(&Bytes::from(message.to_owned())).expect("message");
        ChainValidator::new(resolver).validate(&message).await
    }

    /// Validate a chain that ought to fail, returning the reason.
    async fn failure(message: &str) -> String {
        let chain = validate(message).await;
        assert_eq!(chain.status, ChainStatus::Fail);
        assert!(chain.sets.is_empty(), "sets from an invalid chain");
        chain.reason.expect("a reason")
    }

    /// An ARC set that has the right structure, but no valid signatures.
    fn set(instance: usize, cv: &str) -> String {
        format!(
            "ARC-Seal: i={instance}; cv={cv}; a=rsa-sha256; d=example.org; s=arc; b=\r\n\
            ARC-Message-Signature: i={instance}; a=rsa-sha256; d=example.org; s=arc; h=from; \
            bh=; b=\r\n\
            ARC-Authentication-Results: i={instance}; example.org; none\r\n"
        )
    }

    /// RFC 8617 §5.2 step 1: no ARC sets.
    #[tokio::test]
    async fn no_chain() {
        let chain = validate("From: alice@example.com\r\n\r\n").await;
        assert_eq!(chain.status, ChainStatus::None);
        assert_eq!(chain.next_instance, Some(1));
        assert_eq!(chain.to_method_result().to_string(), "arc=none");
    }

    /// RFC 8617 §5.2: a chain is still valid once the older message signatures
    /// have been broken.
    #[tokio::test]
    async fn valid() {
        let chain = validate(MESSAGE).await;
        assert_eq!(chain.reason, None);
        assert_eq!(chain.status, ChainStatus::Pass);
        assert_eq!(chain.next_instance, Some(4));
        assert_eq!(chain.to_method_result().to_string(), "arc=pass");
        for (instance, set) in (1..).zip(&chain.sets) {
            for header in [&set.auth_results, &set.message_signature, &set.seal] {
                let start = format!(" i={instance};");
                assert!(header.value.as_str().starts_with(&start), "{header}");
            }
        }
        assert_eq!(chain.sets.len(), 3);
    }

    /// RFC 8617 §5.2: the order of the header fields doesn't matter, nor the case
    /// of their names.
    #[tokio::test]
    async fn any_order() {
        let (headers, body) = MESSAGE.split_once("\r\n\r\n").expect("body");
        let unfolded = headers.replace("\r\n ", "\x01");
        let mut lines: Vec<_> = unfolded.split("\r\n").collect();
        lines.reverse();
        let message = format!("{}\r\n\r\n{body}", lines.join("\r\n"))
            .replace('\x01', "\r\n ")
            .replace("ARC-", "arc-");
        assert_eq!(validate(&message).await.status, ChainStatus::Pass);
    }

    /// RFC 8617 §5.2 steps 4 and 6: the newest message signature and all of the
    /// seals have to be valid.
    #[tokio::test]
    async fn altered() {
        for (from, to, reason) in [
            (
                "The list",
                "Buy now",
                "ARC-Message-Signature 3: body hash mismatch",
            ),
            (
                "[list]",
                "[spam]",
                "ARC-Message-Signature 3: signature mismatch",
            ),
            ("spf=pass", "spf=fail", "ARC-Seal 1: signature mismatch"),
            ("spf=fail", "spf=pass", "ARC-Seal 2: signature mismatch"),
            ("hop3.", "hop4.", "ARC-Seal 3: signature mismatch"),
            (
                "h=from : to : subject;\r\n\x20bh=Ba",
                "h=from;\r\n\x20bh=Ba",
                "ARC-Seal 1: signature mismatch",
            ),
            (
                "s=arc; t=1766650001;\r\n",
                "s=arc; t=1;\r\n",
                "ARC-Seal 1: signature mismatch",
            ),
            (
                "s=arc; t=1766650002;\r\n",
                "s=other;\r\n",
                "ARC-Seal 2: invalid tag value for a: doesn't match the type of the key",
            ),
            (
                "cv=none;",
                "cv=none; h=from;",
                "ARC-Seal 1: invalid tag value for h: not allowed in a seal",
            ),
            ("cv=none; ", "", "ARC-Seal 1: missing required tag: cv"),
            (
                "cv=none; ",
                "cv=x; ",
                "ARC-Seal 1: invalid tag value for cv: unknown status: \"x\"",
            ),
        ] {
            let altered = MESSAGE.replace(from, to);
            assert_ne!(altered, MESSAGE, "{from}");
            assert_eq!(failure(&altered).await, reason);
        }
    }

    /// RFC 8617 §5.2.1: even temporary failures make the whole chain fail.
    #[tokio::test]
    async fn dns_failure() {
        let altered = MESSAGE.replace("d=example.org", "d=servfail.test");
        let reason = failure(&altered).await;
        assert!(reason.starts_with("ARC-Message-Signature 3: "), "{reason}");
    }

    /// RFC 8617 §5.2 step 3: every set must be complete, with the instances
    /// numbered from 1, and with the right status in each seal.
    #[tokio::test]
    async fn structure() {
        let numbering = |name| {
            format!(
                "invalid ARC chain: instances of {name} aren't numbered from 1 up to at most 50"
            )
        };
        let complete = set(1, "none") + &set(2, "pass");
        let results = "ARC-Authentication-Results";
        for (headers, reason) in [
            (set(2, "pass"), numbering(results)),
            (set(0, "none"), numbering(results)),
            (set(1, "none") + &set(3, "pass"), numbering(results)),
            (set(1, "none") + &set(1, "none"), numbering(results)),
            (
                complete.clone() + "ARC-Seal: i=2\r\n",
                numbering("ARC-Seal"),
            ),
            (
                complete.clone() + "ARC-Seal: i=+3\r\n",
                "invalid ARC chain: ARC-Seal has no valid instance number".to_owned(),
            ),
            (
                complete.clone() + "ARC-Authentication-Results: example.org; i=3\r\n",
                "invalid ARC chain: ARC-Authentication-Results has no valid instance number"
                    .to_owned(),
            ),
            (
                set(1, "pass"),
                "invalid ARC chain: seal 1 has cv=pass, expected none".to_owned(),
            ),
            (
                set(1, "none") + &set(2, "none"),
                "invalid ARC chain: seal 2 has cv=none, expected pass".to_owned(),
            ),
            (
                set(1, "none") + &set(2, "fail") + &set(3, "pass"),
                "invalid ARC chain: seal 2 has cv=fail, expected pass".to_owned(),
            ),
        ] {
            assert_eq!(failure(&format!("{headers}\r\n")).await, reason);
        }
    }

    /// RFC 8617 §5.2 step 3: an incomplete set still uses up its instance number.
    #[tokio::test]
    async fn incomplete_set() {
        for name in [
            "ARC-Seal",
            "ARC-Message-Signature",
            "ARC-Authentication-Results",
        ] {
            let chain = validate(&format!("{}{name}: i=2\r\n\r\n", set(1, "none"))).await;
            assert_eq!(chain.next_instance, Some(3), "{name}");
            assert_eq!(
                chain.reason.as_deref(),
                Some("invalid ARC chain: incomplete set")
            );
        }
    }

    /// RFC 8617 §5.1: nothing can follow a set that has `cv=fail`, though one
    /// can be added to say so.
    #[tokio::test]
    async fn already_failed() {
        let once = set(1, "none") + &set(2, "PASS");
        let chain = validate(&format!("{once}\r\n")).await;
        assert_eq!(chain.next_instance, Some(3));
        assert_eq!(
            chain.to_method_result().to_string(),
            "arc=fail reason=\"ARC-Message-Signature 2: body hash mismatch\""
        );

        let chain = validate(&format!("{once}{}\r\n", set(3, "fail"))).await;
        assert_eq!(chain.next_instance, None);
        assert_eq!(
            chain.reason.as_deref(),
            Some("invalid ARC chain: failed at an earlier hop")
        );
    }

    /// RFC 8617 §4.2.1: instances go up to 50.
    #[tokio::test]
    async fn too_many_sets() {
        let mut headers = set(1, "none");
        for instance in 2..=49 {
            headers += &set(instance, "pass");
        }
        let chain = validate(&format!("{headers}\r\n")).await;
        assert_eq!(chain.next_instance, Some(50));

        headers += &set(50, "pass");
        let chain = validate(&format!("{headers}\r\n")).await;
        assert_eq!(chain.next_instance, None);
        assert_eq!(
            chain.reason.as_deref(),
            Some("ARC-Message-Signature 50: body hash mismatch")
        );

        headers += &set(51, "pass");
        let reason = failure(&format!("{headers}\r\n")).await;
        assert!(reason.contains("aren't numbered"), "{reason}");
        let reason = failure("ARC-Seal: i=4294967295\r\n\r\n").await;
        assert!(reason.contains("aren't numbered"), "{reason}");
    }
}
