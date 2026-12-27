//! Async DNS lookup for DKIM public keys.
//!
//! DKIM public keys are published as DNS TXT records at:
//! ```text
//! <selector>._domainkey.<domain>
//! ```
//! (RFC 6376 §3.6.2.1).
//!
//! # TXT record format
//!
//! The TXT record is a tag-value list (same syntax as `DKIM-Signature`).
//! Defined tags (RFC 6376 §3.6.1):
//!
//! | Tag | Required | Description |
//! |-----|----------|-------------|
//! | `v` | RECOMMENDED | Version; if present must be `DKIM1` |
//! | `k` | MAY | Key type: `rsa` (default) or `ed25519` (RFC 8463) |
//! | `p` | MUST | Public key data (base64, empty string = key revoked) |
//! | `h` | MAY | Acceptable hash algorithms (default: all) |
//! | `n` | MAY | Human-readable notes |
//! | `s` | MAY | Service type: `*` (default) or `email` |
//! | `t` | MAY | Flags: `y` = testing mode, `s` = no subdomain AUID |
//!
//! # Error handling
//!
//! Per RFC 6376 §3.9, DKIM results must distinguish:
//! - `temperror`: transient DNS failure (SERVFAIL, timeout). The message
//!   should be temporarily rejected or deferred.
//! - `permerror`: permanent failure (NXDOMAIN, no TXT record, malformed
//!   record). The signature should be treated as if it does not exist.
//!
//! # Caching
//!
//! `hickory-resolver` honours the TTL from DNS responses. For long-running
//! services, we wrap the resolver in [`DkimResolver`] which uses the
//! `hickory-resolver` internal cache. This avoids repeated DNS lookups for
//! the same key within its TTL window.

use std::net::SocketAddr;

use base64::Engine as _;
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::rr::{Name, RData, Record};

use crate::Error;
use crate::Result;
use crate::key::PublicKey;
use crate::signature::Algorithm;
use crate::tag_list::TagList;

/// A parsed DKIM DNS record.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct DkimDnsRecord {
    /// `v=` – version. If present must be `DKIM1`; if absent, assume `DKIM1`.
    pub version: Option<String>,

    /// `k=` – key type. Defaults to `rsa` if absent.
    pub key_type: KeyType,

    /// `p=` – the raw public key bytes (decoded from base64).
    ///
    /// An empty value means the key has been revoked. Any signature using a
    /// revoked key MUST be treated as a `permerror` (RFC 6376 §3.6.1).
    pub public_key_bytes: Vec<u8>,

    /// `t=` – flags.
    pub flags: Vec<DnsFlag>,
}

/// Key type from the `k=` DNS tag.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    /// `k=rsa` – RSA public key in `SubjectPublicKeyInfo` (SPKI) DER format,
    /// base64-encoded (RFC 6376 §3.6.1).
    Rsa,
    /// `k=ed25519` – Ed25519 public key as 32 raw bytes, base64-encoded
    /// (RFC 8463 §3.1).
    Ed25519,
}

/// Flags from the `t=` DNS tag.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsFlag {
    /// `y` – the domain is in testing mode. Verifiers SHOULD NOT treat test
    /// signatures differently, but the flag may be used for monitoring.
    Testing,
    /// `s` – the signing domain (`d=`) must exactly match the `From:` domain.
    /// Subdomains of `d=` are NOT permitted as the AUID domain.
    StrictSubdomains,
}

impl DkimDnsRecord {
    /// Parse a DKIM DNS TXT record string.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::TagListParse`] on syntax errors,
    /// [`crate::Error::InvalidTag`] if the key isn't for signing email with
    /// SHA-256, or [`crate::Error::DnsPermError`] if the `p=` key is empty
    /// (revoked).
    pub fn parse(txt: &str) -> Result<Self> {
        let tags = TagList::parse(txt)?;

        let version = tags.get("v").map(str::to_owned);
        if let Some(ref v) = version
            && v != "DKIM1"
        {
            return Err(Error::InvalidTag {
                tag: "v",
                reason: format!("expected DKIM1, got {v:?}"),
            });
        }

        let key_type = match tags.get("k").unwrap_or("rsa") {
            "rsa" => KeyType::Rsa,
            "ed25519" => KeyType::Ed25519,
            other => {
                return Err(Error::InvalidTag {
                    tag: "k",
                    reason: format!("unknown key type {other:?}"),
                });
            }
        };

        // RFC 6376 §3.6.1: the key must not be used if these rule it out.
        require_listed(&tags, "h", &["sha256"])?;
        require_listed(&tags, "s", &["*", "email"])?;

        let p_value = tags.get("p").ok_or(Error::MissingTag("p"))?;
        if p_value.is_empty() {
            return Err(Error::DnsPermError("key revoked (p= is empty)".to_owned()));
        }
        let stripped: String = p_value.chars().filter(|c| !c.is_whitespace()).collect();
        let public_key_bytes = base64::engine::general_purpose::STANDARD
            .decode(&stripped)
            .map_err(|e| Error::InvalidTag {
                tag: "p",
                reason: e.to_string(),
            })?;

        let flags = tags
            .get("t")
            .unwrap_or_default()
            .split(':')
            .filter_map(|flag| match flag.trim() {
                "y" => Some(DnsFlag::Testing),
                "s" => Some(DnsFlag::StrictSubdomains),
                _ => None,
            })
            .collect();

        Ok(Self {
            version,
            key_type,
            public_key_bytes,
            flags,
        })
    }

    /// Check that the key is of the type that `algorithm` needs.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidTag`] if it isn't.
    pub fn check_algorithm(&self, algorithm: Algorithm) -> Result<()> {
        let expected = match algorithm {
            Algorithm::RsaSha256 => KeyType::Rsa,
            Algorithm::Ed25519Sha256 => KeyType::Ed25519,
        };
        if self.key_type != expected {
            return Err(Error::InvalidTag {
                tag: "a",
                reason: "doesn't match the type of the key".to_owned(),
            });
        }
        Ok(())
    }

    /// Convert the record into a usable [`PublicKey`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::DnsPermError`] if the key is revoked (empty `p=`),
    /// or [`crate::Error::KeyDecode`] if an Ed25519 key isn't 32 bytes long.
    pub fn into_public_key(self) -> Result<PublicKey> {
        if self.public_key_bytes.is_empty() {
            return Err(Error::DnsPermError("key revoked (p= is empty)".to_owned()));
        }
        match self.key_type {
            KeyType::Rsa => Ok(PublicKey::rsa(self.public_key_bytes)),
            KeyType::Ed25519 if self.public_key_bytes.len() == 32 => {
                Ok(PublicKey::ed25519(self.public_key_bytes))
            }
            KeyType::Ed25519 => Err(Error::KeyDecode(format!(
                "Ed25519 key is {} bytes, expected 32",
                self.public_key_bytes.len()
            ))),
        }
    }
}

#[cfg(fuzzing)]
mod fuzz;

/// Wraps a `hickory-resolver` for async DKIM public key lookups.
///
/// A single [`DkimResolver`] instance should be shared across the service
/// (e.g. via `Arc`) to benefit from the internal DNS cache.
pub struct DkimResolver {
    inner: TokioResolver,
    /// Answers to give instead of asking DNS.
    #[cfg(fuzzing)]
    canned: Option<fuzz::Records>,
}

impl DkimResolver {
    /// Construct a new resolver using the system's DNS configuration
    /// (`/etc/resolv.conf` on Linux).
    ///
    /// # Errors
    ///
    /// Returns an error if the system resolver configuration cannot be read.
    pub fn from_system_conf() -> Result<Self> {
        let inner = TokioResolver::builder_tokio()
            .map_err(|e| Error::DnsTempError(e.to_string()))?
            .build()
            .map_err(|e| Error::DnsTempError(e.to_string()))?;
        Ok(Self {
            inner,
            #[cfg(fuzzing)]
            canned: None,
        })
    }

    /// Construct a new resolver that uses only the DNS server at `address`.
    ///
    /// # Errors
    ///
    /// Returns an error if the resolver cannot be set up.
    pub fn with_server(address: SocketAddr) -> Result<Self> {
        let connections = [ConnectionConfig::udp(), ConnectionConfig::tcp()]
            .map(|mut connection| {
                connection.port = address.port();
                connection
            })
            .to_vec();
        let server = NameServerConfig::new(address.ip(), true, connections);
        let config = ResolverConfig::from_parts(None, Vec::new(), vec![server]);
        let inner = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
            .build()
            .map_err(|e| Error::DnsTempError(e.to_string()))?;
        Ok(Self {
            inner,
            #[cfg(fuzzing)]
            canned: None,
        })
    }

    /// Look up the DKIM key record for `<selector>._domainkey.<domain>`.
    ///
    /// Parses the first TXT record found.
    ///
    /// # Errors
    ///
    /// - [`crate::Error::DnsTempError`] for transient failures (SERVFAIL, timeout).
    /// - [`crate::Error::DnsPermError`] for NXDOMAIN, empty `p=` (revoked key), or
    ///   a selector that isn't valid in DNS.
    /// - Those of [`DkimDnsRecord::parse`] if the record can't be used.
    pub async fn lookup(
        &self,
        selector: &str,
        domain: &email_primitives::Domain,
    ) -> Result<DkimDnsRecord> {
        // Fully qualified, or the system's search domains could supply a key.
        let query_name = Name::from_ascii(domain.dkim_txt_name(selector) + ".")
            .map_err(|e| Error::DnsPermError(format!("invalid selector: {e}")))?;
        #[cfg(fuzzing)]
        if let Some(records) = self.canned {
            return fuzz::answer(records, &query_name);
        }
        let lookup = self.inner.txt_lookup(query_name).await.map_err(|e| {
            let msg = e.to_string();
            if matches!(e, NetError::Dns(DnsError::NoRecordsFound(_))) {
                Error::DnsPermError(msg)
            } else {
                Error::DnsTempError(msg)
            }
        })?;

        let txt = first_txt(lookup.answers())
            .ok_or_else(|| Error::DnsPermError("no TXT record found".to_owned()))?;

        DkimDnsRecord::parse(&txt)
    }
}

/// Check that a colon-separated tag, if present, lists one of `accepted`.
fn require_listed(tags: &TagList, tag: &'static str, accepted: &[&str]) -> Result<()> {
    match tags.get(tag) {
        Some(list) if !list.split(':').any(|item| accepted.contains(&item.trim())) => {
            Err(Error::InvalidTag {
                tag,
                reason: format!("key is not for use with {}", accepted.join(" or ")),
            })
        }
        _ => Ok(()),
    }
}

/// Return the text of the first TXT record.
///
/// A record's strings are concatenated without separators, but separate records
/// are not joined: having more than one is undefined (RFC 6376 §3.6.2.2).
fn first_txt(answers: &[Record]) -> Option<String> {
    answers.iter().find_map(|record| match &record.data {
        RData::TXT(txt) => Some(String::from_utf8_lossy(&txt.txt_data.concat()).into_owned()),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use hickory_resolver::proto::rr::rdata::{CNAME, TXT};
    use hickory_resolver::proto::rr::{Name, RData, Record};

    use super::{DkimDnsRecord, DnsFlag, KeyType, first_txt};
    use crate::Error;

    fn ed25519_key_b64() -> &'static str {
        // 32-byte Ed25519 public key, base64-encoded (all zeros for testing)
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    }

    /// RFC 6376 §3.6.1: `v=DKIM1` is accepted.
    #[test]
    fn parse_version_ok() {
        let rec = DkimDnsRecord::parse(&format!("v=DKIM1; k=ed25519; p={}", ed25519_key_b64()))
            .expect("valid");
        assert_eq!(rec.version.as_deref(), Some("DKIM1"));
    }

    /// RFC 6376 §3.6.1: wrong `v=` value is rejected.
    #[test]
    fn parse_version_wrong() {
        let err = DkimDnsRecord::parse(&format!("v=DKIM2; k=ed25519; p={}", ed25519_key_b64()))
            .expect_err("bad version");
        assert!(matches!(err, Error::InvalidTag { tag: "v", .. }));
    }

    /// RFC 6376 §3.6.1: absent `v=` is accepted (defaults to DKIM1).
    #[test]
    fn parse_version_absent() {
        let rec = DkimDnsRecord::parse(&format!("k=rsa; p={}", ed25519_key_b64()))
            .expect("valid without v=");
        assert!(rec.version.is_none());
    }

    /// RFC 6376 §3.6.1: `k=rsa` sets RSA key type.
    #[test]
    fn parse_key_type_rsa() {
        let rec = DkimDnsRecord::parse(&format!("k=rsa; p={}", ed25519_key_b64())).expect("valid");
        assert_eq!(rec.key_type, KeyType::Rsa);
    }

    /// RFC 8463 §3.1: `k=ed25519` sets Ed25519 key type.
    #[test]
    fn parse_key_type_ed25519() {
        let rec =
            DkimDnsRecord::parse(&format!("k=ed25519; p={}", ed25519_key_b64())).expect("valid");
        assert_eq!(rec.key_type, KeyType::Ed25519);
    }

    /// RFC 6376 §3.6.1: absent `k=` defaults to RSA.
    #[test]
    fn parse_key_type_default_rsa() {
        let rec =
            DkimDnsRecord::parse(&format!("v=DKIM1; p={}", ed25519_key_b64())).expect("valid");
        assert_eq!(rec.key_type, KeyType::Rsa);
    }

    /// RFC 6376 §3.6.1: unknown key type is rejected.
    #[test]
    fn parse_key_type_unknown() {
        let err =
            DkimDnsRecord::parse(&format!("k=dsa; p={}", ed25519_key_b64())).expect_err("bad k");
        assert!(matches!(err, Error::InvalidTag { tag: "k", .. }));
    }

    /// RFC 6376 §3.6.1: missing `p=` is a permerror.
    #[test]
    fn parse_missing_p() {
        let err = DkimDnsRecord::parse("v=DKIM1; k=rsa").expect_err("no p=");
        assert!(matches!(err, Error::MissingTag("p")));
    }

    /// RFC 6376 §3.6.1: empty `p=` means the key is revoked.
    #[test]
    fn parse_revoked_key() {
        let err = DkimDnsRecord::parse("v=DKIM1; k=rsa; p=").expect_err("revoked");
        assert!(matches!(err, Error::DnsPermError(_)));
    }

    /// RFC 6376 §3.6.1: `t=y:s` sets both flags.
    #[test]
    fn parse_flags_both() {
        let rec = DkimDnsRecord::parse(&format!("v=DKIM1; p={}; t=y:s", ed25519_key_b64()))
            .expect("valid");
        assert!(rec.flags.contains(&DnsFlag::Testing));
        assert!(rec.flags.contains(&DnsFlag::StrictSubdomains));
    }

    /// RFC 6376 §3.6.1: `h=` and `s=` restrict what a key may be used for.
    #[test]
    fn parse_restrictions() {
        for (tags, usable) in [
            ("h=sha256", true),
            ("h=sha1 : sha256", true),
            ("h=sha1", false),
            ("s=*", true),
            ("s=other:email", true),
            ("s=other", false),
        ] {
            let result = DkimDnsRecord::parse(&format!("{tags}; p={}", ed25519_key_b64()));
            assert_eq!(result.is_ok(), usable, "{tags}: {result:?}");
        }
    }

    /// RFC 6376 §3.6.1: unrecognised flag values are ignored.
    #[test]
    fn parse_flags_unknown_ignored() {
        let rec = DkimDnsRecord::parse(&format!("v=DKIM1; p={}; t=y:z:q", ed25519_key_b64()))
            .expect("valid");
        assert!(rec.flags.contains(&DnsFlag::Testing));
        assert!(!rec.flags.contains(&DnsFlag::StrictSubdomains));
    }

    /// `into_public_key` returns a usable `PublicKey` for a valid RSA record.
    #[test]
    fn into_public_key_rsa() {
        // Minimal valid base64 for the key bytes (arbitrary bytes, no ring parsing)
        let rec = DkimDnsRecord::parse(&format!("k=rsa; p={}", ed25519_key_b64())).expect("valid");
        // PublicKey::rsa accepts any bytes; it only fails at verify time
        let _ = rec.into_public_key().expect("should build PublicKey::Rsa");
    }

    /// `into_public_key` returns a usable `PublicKey` for an Ed25519 record.
    #[test]
    fn into_public_key_ed25519() {
        let rec =
            DkimDnsRecord::parse(&format!("k=ed25519; p={}", ed25519_key_b64())).expect("valid");
        let _ = rec
            .into_public_key()
            .expect("should build PublicKey::Ed25519");
    }

    /// RFC 8463 §4.2: an Ed25519 key is exactly 32 bytes.
    #[test]
    fn into_public_key_ed25519_wrong_length() {
        let err = DkimDnsRecord::parse("k=ed25519; p=AAAA")
            .expect("valid")
            .into_public_key()
            .expect_err("short key");
        assert!(matches!(err, Error::KeyDecode(_)));
    }

    /// RFC 6376 §3.6.2.2: strings within a TXT record are joined with nothing
    /// between them, but separate records are not, and CNAMEs are skipped.
    #[test]
    fn first_txt_joins_strings_not_records() {
        let record = |data| Record::from_rdata(Name::root(), 60, data);
        let txt = |strings: &[&str]| {
            RData::TXT(TXT::try_new(strings.iter().map(|s| s.as_bytes())).expect("valid TXT"))
        };
        let answers = [
            record(RData::CNAME(CNAME(Name::root()))),
            record(txt(&["v=DKIM1; p=AA", "AA"])),
            record(txt(&["v=spf1 -all"])),
        ];
        assert_eq!(first_txt(&answers).as_deref(), Some("v=DKIM1; p=AAAA"));
        assert_eq!(first_txt(&[]), None);
    }
}
