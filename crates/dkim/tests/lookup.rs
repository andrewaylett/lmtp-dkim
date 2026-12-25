//! Key lookups against a real DNS server.

#[cfg(test)]
#[path = "support/dns.rs"]
mod dns;

#[cfg(test)]
mod lookup {
    use super::dns;
    use dkim::dns::{DkimDnsRecord, DkimResolver, KeyType};
    use dkim::{Error, Result};
    use email_primitives::Domain;

    async fn lookup(selector: &str, domain: &str) -> Result<DkimDnsRecord> {
        let long = format!("v=DKIM1; p={}", "A".repeat(400));
        let server = dns::serve(&[
            ("ed._domainkey.example.com", "k=ed25519; p=AAAA"),
            ("long._domainkey.example.com", &long),
            ("revoked._domainkey.example.com", "p="),
        ]);
        let domain = Domain::parse(domain).expect("domain");
        DkimResolver::with_server(server)?
            .lookup(selector, &domain)
            .await
    }

    /// RFC 6376 §3.6.2.1: the key is at `<selector>._domainkey.<domain>`.
    #[tokio::test]
    async fn found() {
        let record = lookup("ed", "example.com").await.expect("record");
        assert_eq!(record.key_type, KeyType::Ed25519);
        assert_eq!(record.public_key_bytes, [0; 3]);
    }

    /// RFC 6376 §3.6.2.2: a record may be split into several strings.
    #[tokio::test]
    async fn long_record() {
        let record = lookup("long", "example.com").await.expect("record");
        assert_eq!(record.public_key_bytes.len(), 300);
    }

    /// RFC 6376 §6.1.2: these keys can never be used, so there's no point in
    /// trying again. That includes selectors that aren't valid in DNS.
    #[tokio::test]
    async fn permanent_failures() {
        for selector in ["missing", "revoked", "a..b", &"x".repeat(64)] {
            let error = lookup(selector, "example.com").await.expect_err(selector);
            assert!(
                matches!(error, Error::DnsPermError(_)),
                "{selector}: {error}"
            );
        }
    }

    /// RFC 6376 §6.1.2: a failure of the DNS server may be temporary.
    #[tokio::test]
    async fn temporary_failure() {
        let error = lookup("any", "servfail.test").await.expect_err("SERVFAIL");
        assert!(matches!(error, Error::DnsTempError(_)), "{error}");
    }
}
