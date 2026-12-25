//! The ARC header fields (RFC 8617 §4.1).
//!
//! # ARC-Authentication-Results (AAR)
//!
//! The contents of an `Authentication-Results` header field, preceded by an
//! instance number:
//!
//! ```text
//! ARC-Authentication-Results: i=1; mx.example.org;
//!     dkim=pass header.d=example.com;
//!     spf=pass smtp.mailfrom=example.com
//! ```
//!
//! # ARC-Message-Signature (AMS)
//!
//! A signature of the message as this hop sent it. It is the same as a
//! `DKIM-Signature`, except that there is no `v=`, and that `i=` is the instance
//! number. ARC header fields must not be listed in `h=`.
//!
//! ```text
//! ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed;
//!     d=example.com; s=selector; h=from:to; bh=...; b=...
//! ```
//!
//! # ARC-Seal (AS)
//!
//! Signs the ARC header fields and nothing else. Which ones is fixed, so there
//! is no `h=`. The `cv=` tag has the status of the chain before this hop.
//!
//! ```text
//! ARC-Seal: i=1; a=rsa-sha256; cv=none; d=example.com; s=selector;
//!     t=1234567890; b=...
//! ```

use dkim::signature::decode_base64;
use dkim::tag_list::TagList;
use dkim::{Algorithm, Error, Result};
use email_primitives::{Domain, Header};

/// Chain Validation Status (RFC 8617 §4.4), as in the `cv=` tag.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainStatus {
    /// There was no chain.
    None,
    /// The chain was valid.
    Pass,
    /// The chain was not valid.
    Fail,
}

impl ChainStatus {
    /// Parse the value of a `cv=` tag.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidTag`] for unknown values.
    pub fn parse(value: &str) -> Result<Self> {
        [Self::None, Self::Pass, Self::Fail]
            .into_iter()
            .find(|status| status.as_str().eq_ignore_ascii_case(value))
            .ok_or_else(|| Error::InvalidTag {
                tag: "cv",
                reason: format!("unknown status: {value:?}"),
            })
    }

    /// The wire representation, also used in `Authentication-Results`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pass => "pass",
            Self::Fail => "fail",
        }
    }
}

/// A parsed `ARC-Seal`, other than its instance number and timestamp.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct ArcSeal {
    /// `a=` – signing algorithm.
    pub algorithm: Algorithm,
    /// `cv=` – status of the chain before this seal.
    pub chain_status: ChainStatus,
    /// `d=` – signing domain.
    pub domain: Domain,
    /// `s=` – selector.
    pub selector: String,
    /// `b=` – signature.
    pub signature: Vec<u8>,
}

impl ArcSeal {
    /// Parse the value of the header field, once unfolded.
    ///
    /// # Errors
    ///
    /// Returns an error if a required tag is missing or malformed, or if there
    /// is an `h=` tag, which isn't allowed (RFC 8617 §4.1.3).
    pub fn parse(value: &str) -> Result<Self> {
        let tags = TagList::parse(value)?;
        let get = |tag| tags.get(tag).ok_or(Error::MissingTag(tag));
        if tags.get("h").is_some() {
            return Err(Error::InvalidTag {
                tag: "h",
                reason: "not allowed in a seal".to_owned(),
            });
        }
        Ok(Self {
            algorithm: Algorithm::parse(get("a")?)?,
            chain_status: ChainStatus::parse(get("cv")?)?,
            domain: Domain::parse(get("d")?)?,
            selector: get("s")?.to_owned(),
            signature: decode_base64("b", get("b")?)?,
        })
    }
}

/// The three header fields added by one hop, as they were received.
#[expect(clippy::exhaustive_structs, reason = "exhaustive by RFC")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArcSet {
    /// `ARC-Authentication-Results`
    pub auth_results: Header,
    /// `ARC-Message-Signature`
    pub message_signature: Header,
    /// `ARC-Seal`
    pub seal: Header,
}

/// The instance number of any of the ARC header fields. They all have it as a
/// tag, though the rest of `ARC-Authentication-Results` isn't a tag list.
pub(crate) fn instance(header: &Header) -> Option<u32> {
    let value = header.value.unfold();
    let tags = if is_named(header, "ARC-Authentication-Results") {
        TagList::parse(value.split(';').next()?)
    } else {
        TagList::parse(&value)
    };
    let tags = tags.ok()?;
    let number = tags.get("i")?;
    if !number.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    number.parse().ok()
}

pub(crate) fn is_named(header: &Header, name: &str) -> bool {
    header.name.as_str().eq_ignore_ascii_case(name)
}
