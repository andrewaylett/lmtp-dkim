//! ARC (Authenticated Received Chain) signing and validation per RFC 8617.
//!
//! # Purpose
//!
//! When a message passes through an intermediary that changes it, such as a
//! mailing list, the original DKIM signature becomes invalid. ARC allows the
//! intermediary to record the authentication results that it observed and sign
//! that record, so that later receivers can rely on it if they trust the
//! intermediary.
//!
//! # ARC header fields
//!
//! Each participating intermediary adds a set of three header fields, called an
//! **ARC Set**, identified by an instance number `i` starting at 1 and
//! incrementing at each hop:
//!
//! | Header (abbr) | Purpose |
//! |---------------|---------|
//! | ARC-Authentication-Results (AAR) | Authentication results at this hop |
//! | ARC-Message-Signature (AMS) | Signature of the message, like DKIM's |
//! | ARC-Seal (AS) | Signature of all the ARC header fields so far |
//!
//! A set can be added to a chain that has failed (`cv=fail`), but then no more
//! can follow.
//!
//! [RFC 8617]: https://www.rfc-editor.org/rfc/rfc8617
//!
//! # Module layout
//!
//! - [`headers`] – the ARC header fields.
//! - [`chain`] – chain validation logic.
//! - [`seal`] – signing: construct and add an ARC set.

pub mod chain;
pub mod headers;
pub mod seal;

pub use chain::{ChainValidation, ChainValidator};
pub use headers::{ArcSeal, ArcSet, ChainStatus};
pub use seal::ArcSigner;

use thiserror::Error;

/// Maximum ARC instance number (RFC 8617 §4.2.1).
pub const MAX_INSTANCE: u32 = 50;

/// Errors that can arise during ARC processing.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum Error {
    /// The ARC header fields don't make up a chain.
    #[error("invalid ARC chain: {0}")]
    Structure(String),

    /// An `ARC-Seal` isn't valid.
    #[error("ARC-Seal {instance}: {source}")]
    Seal {
        /// The instance number of the seal.
        instance: u32,
        /// What is wrong with it.
        source: dkim::Error,
    },

    /// The newest `ARC-Message-Signature` isn't valid.
    #[error("ARC-Message-Signature {instance}: {source}")]
    MessageSignature {
        /// The instance number of the signature.
        instance: u32,
        /// What is wrong with it.
        source: dkim::Error,
    },

    /// The keys took too long to fetch.
    #[error("took too long")]
    TooSlow,

    /// The chain can't have any more sets.
    #[error("no more ARC sets can be added")]
    Closed,

    /// Signing failed.
    #[error("ARC signing failed: {0}")]
    Sign(#[from] dkim::Error),
}

/// Convenience `Result` alias.
pub type Result<T> = std::result::Result<T, Error>;
