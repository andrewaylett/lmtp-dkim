//! ARC chain validation (RFC 8617 §5.2).
//!
//! 1. Collect the ARC sets. If there are none, the status is `none`.
//! 2. If the newest seal says that the chain has failed, it still has.
//! 3. Check that there is one of each header field for each instance from 1 up
//!    to at most 50, and that each seal says that the chain was valid at the time,
//!    or that there wasn't one in the case of the first.
//! 4. Verify the newest `ARC-Message-Signature`. The older ones may well have
//!    been broken by changes made since then.
//! 5. Verify every seal.
//!
//! Any error means that the chain has failed, even if it might be a temporary
//! one (§5.2.1).
//!
//! The optional step of finding out how many of the older message signatures are
//! still valid (`oldest-pass`) isn't implemented.

use std::time::Duration;

use dkim::canonicalize::canonicalize_header;
use dkim::dns::DkimResolver;
use dkim::signature::CanonicalizationAlgorithm::Relaxed;
use dkim::signature::without_signature;
use dkim::tag_list::TagList;
use dkim::{DkimSignature, Verifier};
use email_primitives::{Header, HeaderValue, Message, MethodResult};
use tokio::time::timeout;

use crate::headers::{ArcSeal, ArcSet, ChainStatus, instance, is_named};
use crate::{Error, MAX_INSTANCE, Result};

/// How long to spend on one message, which could have 50 sets. The client is
/// waiting, and Postfix gives a content filter 100 seconds before the queue.
const TIME_LIMIT: Duration = Duration::from_secs(20);

/// The outcome of validating the chain on a message.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct ChainValidation {
    /// Whether there is a chain, and if it's valid.
    pub status: ChainStatus,

    /// Why the chain isn't valid.
    pub reason: Option<String>,

    /// The sets that make up a valid chain, oldest first. Empty for any other
    /// status.
    pub sets: Vec<ArcSet>,

    /// The instance number for the next set, or `None` if there can't be one.
    /// That's either because there are 50 already, or because the chain had
    /// failed when the last one was added (RFC 8617 §5.1).
    pub next_instance: Option<u32>,
}

impl ChainValidation {
    /// Convert for inclusion in an `Authentication-Results` header (RFC 8617
    /// §10.1).
    #[must_use]
    pub fn to_method_result(&self) -> MethodResult {
        let mut result = MethodResult::new("arc", self.status.as_str());
        result.reason.clone_from(&self.reason);
        result
    }
}

/// Validates the ARC chain of a received message.
pub struct ChainValidator {
    /// ARC keys are published in the same way as DKIM's.
    verifier: Verifier,
}

impl ChainValidator {
    /// Construct a validator with the provided DNS resolver.
    #[must_use]
    pub const fn new(resolver: DkimResolver) -> Self {
        Self {
            verifier: Verifier::new(resolver),
        }
    }

    /// Validate the ARC chain in `message`. It fails if that takes too long.
    pub async fn validate(&self, message: &Message) -> ChainValidation {
        let newest = message
            .headers
            .iter()
            .filter(|header| {
                is_named(header, "ARC-Authentication-Results")
                    || is_named(header, "ARC-Message-Signature")
                    || is_named(header, "ARC-Seal")
            })
            .filter_map(instance)
            .max()
            .unwrap_or(0);
        let had_failed = message
            .headers
            .iter()
            .filter(|header| is_named(header, "ARC-Seal") && instance(header) == Some(newest))
            .filter_map(|header| ArcSeal::parse(&header.value.unfold()).ok())
            .any(|seal| seal.chain_status == ChainStatus::Fail);
        let next_instance = (newest < MAX_INSTANCE && !had_failed).then(|| newest + 1);

        let (status, reason, sets) = match timeout(TIME_LIMIT, self.check(message, had_failed))
            .await
            .unwrap_or(Err(Error::TooSlow))
        {
            Ok(sets) if sets.is_empty() => (ChainStatus::None, None, sets),
            Ok(sets) => (ChainStatus::Pass, None, sets),
            Err(error) => (ChainStatus::Fail, Some(error.to_string()), Vec::new()),
        };
        ChainValidation {
            status,
            reason,
            sets,
            next_instance,
        }
    }

    async fn check(&self, message: &Message, had_failed: bool) -> Result<Vec<ArcSet>> {
        if had_failed {
            return Err(Error::Structure("failed at an earlier hop".to_owned()));
        }
        let sets = collect(message)?;
        let mut seals = Vec::new();
        for (instance, set) in (1..).zip(&sets) {
            let seal = ArcSeal::parse(&set.seal.value.unfold())
                .map_err(|source| Error::Seal { instance, source })?;
            let expected = if instance == 1 {
                ChainStatus::None
            } else {
                ChainStatus::Pass
            };
            if seal.chain_status != expected {
                return Err(Error::Structure(format!(
                    "seal {instance} has cv={}, expected {}",
                    seal.chain_status.as_str(),
                    expected.as_str()
                )));
            }
            seals.push((instance, set, seal));
        }

        if let Some(&(instance, newest, _)) = seals.last() {
            self.verify_message_signature(&newest.message_signature, message)
                .await
                .map_err(|source| Error::MessageSignature { instance, source })?;
        }

        // RFC 8617 §5.1.1: each seal covers all of the sets before it, and the
        // rest of its own.
        let mut sealed = Vec::new();
        for (instance, set, seal) in seals {
            sealed.extend(canonicalize_header(&set.auth_results, Relaxed));
            sealed.extend(canonicalize_header(&set.message_signature, Relaxed));
            self.verify_seal(&seal, &set.seal, &sealed)
                .await
                .map_err(|source| Error::Seal { instance, source })?;
            sealed.extend(canonicalize_header(&set.seal, Relaxed));
        }
        Ok(sets)
    }

    async fn verify_message_signature(
        &self,
        header: &Header,
        message: &Message,
    ) -> dkim::Result<()> {
        let tags = TagList::parse(&header.value.unfold())?;
        let mut signature = DkimSignature::from_tags(&tags)?;
        // The instance number, not an identity.
        signature.auid = None;
        self.verifier
            .verify_signature(&signature, header, message)
            .await
    }

    /// Verify a seal, given the canonical form of the header fields before it.
    async fn verify_seal(
        &self,
        seal: &ArcSeal,
        header: &Header,
        sealed: &[u8],
    ) -> dkim::Result<()> {
        let record = self
            .verifier
            .resolver()
            .lookup(&seal.selector, &seal.domain)
            .await?;
        record.check_algorithm(seal.algorithm)?;
        let key = record.into_public_key()?;

        let unsigned = Header::new(
            header.name.clone(),
            HeaderValue::new(without_signature(header.value.as_str()))?,
        );
        let last = canonicalize_header(&unsigned, Relaxed);
        let mut data = sealed.to_vec();
        // As for DKIM, this one goes without its trailing CRLF.
        data.extend_from_slice(last.strip_suffix(b"\r\n").unwrap_or(&last));
        key.verify(&data, &seal.signature)
    }
}

/// Collect the ARC sets, oldest first, which may be anywhere in the message.
fn collect(message: &Message) -> Result<Vec<ArcSet>> {
    let auth_results = collect_named(message, "ARC-Authentication-Results")?;
    let message_signatures = collect_named(message, "ARC-Message-Signature")?;
    let seals = collect_named(message, "ARC-Seal")?;
    if auth_results.len() != seals.len() || message_signatures.len() != seals.len() {
        return Err(Error::Structure("incomplete set".to_owned()));
    }
    Ok(auth_results
        .into_iter()
        .zip(message_signatures)
        .zip(seals)
        .map(|((auth_results, message_signature), seal)| ArcSet {
            auth_results,
            message_signature,
            seal,
        })
        .collect())
}

/// Collect the header fields of one type, in order of instance.
fn collect_named(message: &Message, name: &str) -> Result<Vec<Header>> {
    let mut found = Vec::new();
    for header in message.headers.iter() {
        if is_named(header, name) {
            let instance = instance(header)
                .ok_or_else(|| Error::Structure(format!("{name} has no valid instance number")))?;
            found.push((instance, header.clone()));
        }
    }
    found.sort_by_key(|(instance, _)| *instance);
    if !found
        .iter()
        .map(|(instance, _)| *instance)
        .eq((1..=MAX_INSTANCE).take(found.len()))
    {
        return Err(Error::Structure(format!(
            "instances of {name} aren't numbered from 1 up to at most {MAX_INSTANCE}"
        )));
    }
    Ok(found.into_iter().map(|(_, header)| header).collect())
}
