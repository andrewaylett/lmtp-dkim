//! ARC sealing: adding a new ARC set to a message (RFC 8617 §5.1).
//!
//! Given a message in its final form, the outcome of validating its chain, and
//! the authentication results for this hop:
//!
//! 1. Give up if there can't be another set, either because there are 50 already
//!    or because the newest says that the chain has failed.
//!
//! 2. Construct `ARC-Authentication-Results` (AAR).
//!
//! 3. Compute `ARC-Message-Signature` (AMS). This is like a DKIM signature, but
//!    `h=` must not include any ARC header fields, nor `Authentication-Results`
//!    (§4.1.2).
//!
//! 4. Compute `ARC-Seal` (AS), with `cv=` being the status of the chain so far.
//!    It covers each set in order, oldest first, with each in the order AAR, AMS,
//!    AS (§5.1.1). If the chain has failed, it covers only the new set (§5.1.2).
//!
//! 5. Prepend the three header fields to the message, with the AS at the top,
//!    followed by the AMS and the AAR.

use std::time::{SystemTime, UNIX_EPOCH};

use dkim::canonicalize::canonicalize_header;
use dkim::key::PrivateKey;
use dkim::signature::CanonicalizationAlgorithm::Relaxed;
use dkim::signature::{append_signature, fold_tags};
use dkim::{SignRequest, Signer};
use email_primitives::{AuthenticationResults, Header, HeaderName, HeaderValue, Headers, Message};

use crate::chain::ChainValidation;
use crate::headers::{ChainStatus, is_named};
use crate::{Error, Result};

/// Adds ARC headers to a message.
///
/// A single [`ArcSigner`] should be reused across messages so that the key is
/// loaded only once.
pub struct ArcSigner {
    signer: Signer,
}

impl ArcSigner {
    /// Construct a signer. The request is for the `ARC-Message-Signature`, but
    /// `ARC-Seal` uses the same domain and selector.
    ///
    /// There's no need to list `DKIM-Signature` in the request. If a message has
    /// any, they are signed, as recommended by RFC 8617 §4.1.2.
    ///
    /// # Errors
    ///
    /// Returns an error if the request includes header fields that must not be
    /// signed (RFC 8617 §4.1.2).
    pub fn new(key: PrivateKey, request: SignRequest) -> Result<Self> {
        let forbidden = request.signed_headers.iter().find(|name| {
            let name = name.to_ascii_lowercase();
            name.starts_with("arc-") || name == "authentication-results"
        });
        if let Some(name) = forbidden {
            return Err(Error::Sign(dkim::Error::InvalidTag {
                tag: "h",
                reason: format!("{name} must not be signed"),
            }));
        }
        Ok(Self {
            signer: Signer::new(key, request),
        })
    }

    /// Add an ARC set to `message` and return the modified message.
    ///
    /// `chain` must be the result of validating the message as it was received.
    /// Any changes to the message have to be made between then and now, as they
    /// would break the chain if made before or after.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] if there can't be another set, or
    /// [`Error::Sign`] if signing fails, such as when there is no `From:`.
    pub fn seal(
        &self,
        message: &Message,
        chain: &ChainValidation,
        results: &AuthenticationResults,
    ) -> Result<Message> {
        let instance = chain.next_instance.ok_or(Error::Closed)?;
        let first_tag = format!("i={instance}");

        let auth_results = header(
            "ARC-Authentication-Results",
            &format!("{first_tag}; {results}"),
        )?;
        let message_signature = self.sign_message(message, &first_tag)?;
        // RFC 8617 §5.1.2: if the chain is broken, only the new set is covered.
        // There are no others in `chain.sets` in that case.
        let seal = self.sign_chain(
            chain
                .sets
                .iter()
                .flat_map(|set| [&set.auth_results, &set.message_signature, &set.seal])
                .chain([&auth_results, &message_signature]),
            chain.status,
            first_tag,
        )?;

        let mut headers = Headers::new();
        headers.push(seal);
        headers.push(message_signature);
        headers.push(auth_results);
        for header in message.headers.iter() {
            headers.push(header.clone());
        }
        Ok(Message::new(headers, message.body.clone()))
    }

    fn sign_message(&self, message: &Message, first_tag: &str) -> dkim::Result<Header> {
        let mut request = self.signer.default_request().clone();
        for header in message.headers.iter() {
            if is_named(header, "DKIM-Signature") {
                request.signed_headers.push("dkim-signature".to_owned());
            }
        }
        self.signer
            .signature_header(message, &request, "ARC-Message-Signature", first_tag)
    }

    fn sign_chain<'a>(
        &self,
        headers: impl Iterator<Item = &'a Header>,
        status: ChainStatus,
        first_tag: String,
    ) -> dkim::Result<Header> {
        let request = self.signer.default_request();
        let key = self.signer.key();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |now| now.as_secs());
        let unsigned = fold_tags(
            "ARC-Seal",
            &[
                first_tag,
                format!("a={}", key.algorithm().as_str()),
                format!("cv={}", status.as_str()),
                format!("d={}", request.domain),
                format!("s={}", request.selector),
                format!("t={now}"),
            ],
        );
        let mut data: Vec<u8> = headers
            .flat_map(|header| canonicalize_header(header, Relaxed))
            .collect();
        let last = canonicalize_header(&header("ARC-Seal", &unsigned)?, Relaxed);
        // As for DKIM, this one goes without its trailing CRLF.
        data.extend_from_slice(last.strip_suffix(b"\r\n").unwrap_or(&last));
        let signature = key.sign(&data)?;
        header("ARC-Seal", &append_signature(unsigned, &signature))
    }
}

fn header(name: &str, value: &str) -> dkim::Result<Header> {
    Ok(Header::new(
        HeaderName::new(name)?,
        HeaderValue::new(format!(" {value}"))?,
    ))
}
