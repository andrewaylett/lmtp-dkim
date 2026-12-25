//! DKIM signature verification.
//!
//! # Verification process (RFC 6376 §6)
//!
//! For each `DKIM-Signature` header in the message (top to bottom):
//!
//! 1. Parse the tag-list; reject if syntax is invalid or `v=1` or another
//!    required tag is missing (`permerror`).
//! 2. Check that `h=` covers `From:`, and that the domain of `i=` is the same as
//!    or a subdomain of `d=` (`permerror`).
//! 3. Check `x=` (expiry): if present and in the past, the result is `fail`.
//! 4. Fetch the key record from DNS (§3.6.2): `<s>._domainkey.<d>`.
//!    - Transient error → `temperror`.
//!    - No record, or one that can't be used with this signature → `permerror`.
//! 5. Canonicalize the body; compute the hash; compare to `bh=`.
//!    - Mismatch → `fail`.
//! 6. Canonicalize the signed header fields (§5.4.2, bottom-up), followed by the
//!    DKIM-Signature header with the value of `b=` deleted, and verify the
//!    signature.
//!    - Mismatch → `fail`.
//! 7. If `l=` leaves part of the body unsigned, the result is `neutral`, as
//!    anyone could have added that part (§8.2).
//!
//! The signing domain (`d=`) isn't compared with the `From:` header: DKIM allows
//! anyone to sign a message. Requiring them to match is a matter for DMARC.
//!
//! The final DKIM result for the message is the best result across all
//! signatures (preference: `pass` > `neutral` > `fail` > `permerror` >
//! `temperror` > `none`).
//!
//! # Result propagation
//!
//! Per RFC 8601, DKIM results are reported in the `Authentication-Results`
//! header. The [`VerificationResult`] type carries enough information to
//! populate that header, including the `header.i`, `header.d`, and
//! `header.s` result properties.

use std::time::{SystemTime, UNIX_EPOCH};

use email_primitives::{Domain, Header, HeaderValue, Message};
use tracing::warn;

use crate::canonicalize::{
    body_hash, canonicalize_body, canonicalize_header, canonicalize_headers,
};
use crate::dns::{DkimDnsRecord, DkimResolver, DnsFlag, KeyType};
use crate::signature::{Algorithm, DkimSignature, without_signature};
use crate::{Error, Result};

/// Most signatures checked in one message. Each needs a DNS query and a pass over
/// the message, so there has to be a limit (RFC 6376 §8.4).
const MAX_SIGNATURES: usize = 10;

/// The outcome of verifying a single `DKIM-Signature`.
///
/// Maps to the `dkim` method results defined in RFC 8601 §2.7.1.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationStatus {
    /// `pass` – the signature validated successfully.
    Pass,
    /// `fail` – the signature was present but cryptographically invalid, or
    /// the body hash did not match.
    Fail,
    /// `neutral` – the signature was present and syntactically valid, but
    /// policy considerations (e.g. `l=` mismatch) prevent asserting pass.
    Neutral,
    /// `temperror` – a transient error (DNS timeout) prevented verification.
    TempError,
    /// `permerror` – a permanent error (malformed signature, revoked key,
    /// NXDOMAIN) means this signature can never be valid.
    PermError,
    /// `none` – no `DKIM-Signature` header was present.
    None,
}

impl VerificationStatus {
    /// The result code for `Authentication-Results` (RFC 8601 §2.7.1).
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Neutral => "neutral",
            Self::TempError => "temperror",
            Self::PermError => "permerror",
            Self::None => "none",
        }
    }

    /// Position in the order of preference, best first.
    const fn rank(&self) -> u8 {
        match self {
            Self::Pass => 0,
            Self::Neutral => 1,
            Self::Fail => 2,
            Self::PermError => 3,
            Self::TempError => 4,
            Self::None => 5,
        }
    }
}

/// The result of verifying one `DKIM-Signature` header.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct VerificationResult {
    /// The overall outcome.
    pub status: VerificationStatus,

    /// The signing domain (`d=`). `None` if the header could not be parsed.
    pub domain: Option<email_primitives::Domain>,

    /// The selector (`s=`). `None` if the header could not be parsed.
    pub selector: Option<String>,

    /// The AUID (`i=`). `None` if absent or header could not be parsed.
    pub auid: Option<String>,

    /// If the result is not `pass`, a human-readable reason.
    pub reason: Option<String>,
}

impl VerificationResult {
    fn new(signature: Option<DkimSignature>, outcome: Result<()>) -> Self {
        let status = match &outcome {
            Ok(()) => VerificationStatus::Pass,
            Err(Error::PartialBody(_)) => VerificationStatus::Neutral,
            Err(Error::BodyHashMismatch | Error::SignatureMismatch | Error::Expired(_)) => {
                VerificationStatus::Fail
            }
            Err(Error::DnsTempError(_)) => VerificationStatus::TempError,
            Err(_) => VerificationStatus::PermError,
        };
        let (domain, selector, auid) = signature.map_or((None, None, None), |signature| {
            (
                Some(signature.domain),
                Some(signature.selector),
                signature.auid,
            )
        });
        Self {
            status,
            domain,
            selector,
            auid,
            reason: outcome.err().map(|error| error.to_string()),
        }
    }

    /// Construct a `none` result (no DKIM-Signature present).
    #[must_use]
    pub const fn none() -> Self {
        Self {
            status: VerificationStatus::None,
            domain: None,
            selector: None,
            auid: None,
            reason: None,
        }
    }

    /// Format for inclusion in an `Authentication-Results` header per RFC 8601.
    ///
    /// Example output:
    /// ```text
    /// dkim=pass header.d=example.com header.i=@example.com header.s=selector
    /// dkim=fail reason="body hash mismatch" header.d=example.com header.s=selector
    /// ```
    #[must_use]
    pub fn to_auth_results_value(&self) -> String {
        let mut out = format!("dkim={}", self.status.as_str());
        if let Some(reason) = &self.reason {
            out.push_str(" reason=");
            out.push_str(&quoted_string(reason));
        }
        let properties = [
            ("d", self.domain.as_ref().map(Domain::as_str)),
            ("i", self.auid.as_deref()),
            ("s", self.selector.as_deref()),
        ];
        for (name, value) in properties {
            if let Some(value) = value {
                out.push_str(" header.");
                out.push_str(name);
                out.push('=');
                out.push_str(&property_value(value));
            }
        }
        out
    }
}

/// Verifies `DKIM-Signature` headers in a message.
pub struct Verifier {
    resolver: DkimResolver,
}

impl Verifier {
    /// Construct a verifier using the provided DNS resolver.
    #[must_use]
    pub const fn new(resolver: DkimResolver) -> Self {
        Self { resolver }
    }

    /// Verify all `DKIM-Signature` headers in `message`.
    ///
    /// Returns a [`VerificationResult`] for each signature, in the order the
    /// `DKIM-Signature` headers appear (top to bottom).
    ///
    /// Only the first ten are checked. If the message contains no
    /// `DKIM-Signature` headers, returns a single-element vec containing
    /// [`VerificationResult::none()`].
    pub async fn verify(&self, message: &Message) -> Vec<VerificationResult> {
        let mut headers = message
            .headers
            .iter()
            .filter(|header| header.name.as_str().eq_ignore_ascii_case("DKIM-Signature"));
        let mut results = Vec::new();
        for header in headers.by_ref().take(MAX_SIGNATURES) {
            results.push(match DkimSignature::parse(&header.value.unfold()) {
                Ok(signature) => {
                    let outcome = self.verify_signature(&signature, header, message).await;
                    VerificationResult::new(Some(signature), outcome)
                }
                Err(error) => VerificationResult::new(None, Err(error)),
            });
        }
        if headers.next().is_some() {
            warn!(limit = MAX_SIGNATURES, "ignoring excess DKIM signatures");
        }
        if results.is_empty() {
            results.push(VerificationResult::none());
        }
        results
    }

    async fn verify_signature(
        &self,
        signature: &DkimSignature,
        header: &Header,
        message: &Message,
    ) -> Result<()> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |now| now.as_secs());
        check_signature(signature, now)?;
        let record = self
            .resolver
            .lookup(&signature.selector, &signature.domain)
            .await?;
        check_key(signature, &record)?;
        check_message(signature, header, message, record)
    }

    /// Return the best single result across multiple signature results, or the
    /// first of them if several are equally good. Returns `None` if there are
    /// none to choose from.
    ///
    /// Preference: `pass` > `neutral` > `fail` > `permerror` > `temperror`
    /// > `none`.
    #[must_use]
    pub fn best_result(results: &[VerificationResult]) -> Option<&VerificationResult> {
        results.iter().min_by_key(|result| result.status.rank())
    }
}

/// Check that the signature makes sense by itself (RFC 6376 §6.1.1).
fn check_signature(signature: &DkimSignature, now: u64) -> Result<()> {
    if !signature.signed_headers.iter().any(|name| name == "from") {
        return Err(Error::InvalidTag {
            tag: "h",
            reason: "From field not signed".to_owned(),
        });
    }
    if let Some(domain) = auid_domain(signature)?
        && !signature.domain.is_parent_of(&domain)
    {
        return Err(Error::InvalidTag {
            tag: "i",
            reason: "not within the signing domain".to_owned(),
        });
    }
    match signature.expiry {
        Some(expiry) if signature.timestamp.is_some_and(|signed| signed >= expiry) => {
            Err(Error::InvalidTag {
                tag: "x",
                reason: "expires before it was signed".to_owned(),
            })
        }
        Some(expiry) if expiry < now => Err(Error::Expired(expiry)),
        _ => Ok(()),
    }
}

/// The domain in `i=`, if present. Its local part may be missing.
fn auid_domain(signature: &DkimSignature) -> Result<Option<Domain>> {
    let Some(auid) = &signature.auid else {
        return Ok(None);
    };
    let domain = auid.rsplit_once('@').map(|(_, domain)| domain);
    domain
        .and_then(|domain| Domain::parse(domain).ok())
        .map(Some)
        .ok_or_else(|| Error::InvalidTag {
            tag: "i",
            reason: "no valid domain".to_owned(),
        })
}

/// Check that the key may be used with this signature (RFC 6376 §3.6.1).
fn check_key(signature: &DkimSignature, record: &DkimDnsRecord) -> Result<()> {
    let expected = match signature.algorithm {
        Algorithm::RsaSha256 => KeyType::Rsa,
        Algorithm::Ed25519Sha256 => KeyType::Ed25519,
    };
    if record.key_type != expected {
        return Err(Error::InvalidTag {
            tag: "a",
            reason: "doesn't match the type of the key".to_owned(),
        });
    }
    if record.flags.contains(&DnsFlag::StrictSubdomains)
        && auid_domain(signature)?.is_some_and(|domain| domain != signature.domain)
    {
        return Err(Error::InvalidTag {
            tag: "i",
            reason: "the key doesn't allow subdomains".to_owned(),
        });
    }
    Ok(())
}

/// Check the hash and signature against the message (RFC 6376 §6.1.3).
///
/// `header` is the one that `signature` was parsed from.
fn check_message(
    signature: &DkimSignature,
    header: &Header,
    message: &Message,
    record: DkimDnsRecord,
) -> Result<()> {
    let key = record.into_public_key()?;

    let algorithms = signature.canonicalization;
    let mut body = canonicalize_body(message.body.as_bytes(), algorithms.body, None);
    let length = body.len();
    if let Some(limit) = signature.body_length {
        // A limit that doesn't fit in memory is beyond the end of the body.
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        if limit > length {
            return Err(Error::InvalidTag {
                tag: "l",
                reason: "longer than the body".to_owned(),
            });
        }
        body.truncate(limit);
    }
    if signature.body_hash != body_hash(&body) {
        return Err(Error::BodyHashMismatch);
    }

    let unsigned = Header::new(
        header.name.clone(),
        HeaderValue::new(without_signature(header.value.as_str()))?,
    );
    let mut data = canonicalize_headers(
        &message.headers,
        &signature.signed_headers,
        algorithms.header,
    );
    let last = canonicalize_header(&unsigned, algorithms.header);
    // RFC 6376 §3.7: this one goes without its trailing CRLF.
    data.extend_from_slice(last.strip_suffix(b"\r\n").unwrap_or(&last));
    key.verify(&data, &signature.signature)?;

    match signature.body_length {
        Some(limit) if body.len() < length => Err(Error::PartialBody(limit)),
        _ => Ok(()),
    }
}

/// Quote text that may have come from the message (RFC 5322 §3.2.4). Anything
/// that can't be represented is replaced, line breaks included.
fn quoted_string(text: &str) -> String {
    let mut out = String::from('"');
    for c in text.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            ' '..='~' => out.push(c),
            _ => out.push('?'),
        }
    }
    out.push('"');
    out
}

/// Format a property's value, quoting it unless it is a token or an address
/// (RFC 8601 §2.2).
fn property_value(value: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+-.@^_`{|}~".contains(c);
    if !value.is_empty() && value.chars().all(plain) {
        value.to_owned()
    } else {
        quoted_string(value)
    }
}

#[cfg(test)]
mod tests {
    use super::check_signature;
    use crate::{DkimSignature, Error};

    /// RFC 6376 §3.5: a signature is valid up to and including its expiry time,
    /// which must be later than when it was made.
    #[test]
    fn expiry() {
        let check = |tags: &str, now| {
            let tags = format!("v=1; a=rsa-sha256; b=; bh=; d=example.com; h=from; s=x; {tags}");
            check_signature(&DkimSignature::parse(&tags).expect("signature"), now)
        };
        check("t=5; x=10", 10).expect("not yet expired");
        check("x=10", 0).expect("not yet expired");
        let error = check("t=5; x=10", 11).expect_err("expired");
        assert!(matches!(error, Error::Expired(10)), "{error}");
        for tags in ["t=10; x=10", "t=11; x=10"] {
            let error = check(tags, 0).expect_err("expires too soon");
            assert!(
                matches!(error, Error::InvalidTag { tag: "x", .. }),
                "{error}"
            );
        }
    }
}
