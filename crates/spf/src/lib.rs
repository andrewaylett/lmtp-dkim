//! Sender Policy Framework (SPF) evaluation ([RFC 7208]).
//!
//! A domain publishes a policy in DNS that says which addresses may send mail
//! in its name. [`Verifier`] finds out what the policy says about a client:
//!
//! ```text
//! example.com. TXT "v=spf1 ip4:192.0.2.0/24 include:_spf.example.net -all"
//! ```
//!
//! # Identities
//!
//! There are two names to check: the one that the client gave in `HELO`, and
//! the domain of the `MAIL FROM` address. Neither has to match the message's
//! `From:` header. Comparing them is for DMARC to do.
//!
//! # Limits
//!
//! Anyone can write a policy, so evaluating one mustn't cause much work. It
//! can involve 10 terms that need DNS lookups, two lookups that find nothing,
//! and 20 seconds (RFC 7208 §4.6.4).
//!
//! # Explanations
//!
//! A policy can use `exp=` to explain a failure to the client. That's for
//! servers that reject mail, and we don't, so we check its syntax but never
//! look the explanation up.
//!
//! [RFC 7208]: https://www.rfc-editor.org/rfc/rfc7208

pub mod dns;
#[cfg(fuzzing)]
pub mod fuzz;
mod macros;
mod record;
pub mod verify;

pub use dns::Resolver;
pub use verify::{Outcome, Verdict, Verifier};
