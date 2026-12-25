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

use dkim::key::PrivateKey;
use email_primitives::{AuthenticationResults, Domain, Message};

use crate::Result;
use crate::chain::ChainValidation;

/// Parameters for adding an ARC set to a message.
#[non_exhaustive]
#[derive(Debug)]
pub struct SealRequest {
    /// `d=` – the signing domain.
    pub domain: Domain,

    /// `s=` – selector.
    pub selector: String,

    /// `h=` – header fields to sign. Must include `From:`.
    pub signed_headers: Vec<String>,
}

/// Adds ARC headers to a message.
///
/// A single [`ArcSigner`] should be reused across messages so that the key is
/// loaded only once.
pub struct ArcSigner {
    #[expect(dead_code, reason = "stub: used by seal() once implemented")]
    private_key: PrivateKey,
    #[expect(dead_code, reason = "stub: used by seal() once implemented")]
    request: SealRequest,
}

impl ArcSigner {
    /// Construct a signer.
    #[must_use]
    pub const fn new(private_key: PrivateKey, request: SealRequest) -> Self {
        Self {
            private_key,
            request,
        }
    }

    /// Add an ARC set to `message` and return the modified message.
    ///
    /// # Errors
    ///
    /// Returns an error if there can't be another set, or if signing fails.
    pub fn seal(
        &self,
        _message: &Message,
        _chain: &ChainValidation,
        _results: &AuthenticationResults,
    ) -> Result<Message> {
        todo!("the algorithm described above")
    }
}
