//! Arbitrary messages through every canonicalization (RFC 6376 §3.4).
//!
//! - Nothing panics, whatever `h=` and `l=` say.
//! - Body canonicalization is idempotent.
#![no_main]

use dkim::canonicalize::{canonicalize_body, canonicalize_headers};
use dkim::signature::CanonicalizationAlgorithm::{Relaxed, Simple};
use email_primitives::Message;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (&[u8], Vec<&str>, Option<u64>)| {
    let (bytes, names, limit) = input;
    let names: Vec<String> = names.into_iter().map(str::to_owned).collect();
    for algorithm in [Simple, Relaxed] {
        let body = canonicalize_body(bytes, algorithm, None);
        assert_eq!(canonicalize_body(&body, algorithm, None), body);
        let limited = canonicalize_body(bytes, algorithm, limit);
        assert!(body.starts_with(&limited));
        if let Ok(message) = Message::parse(&bytes.to_vec().into()) {
            let _ = canonicalize_headers(&message.headers, &names, algorithm);
        }
    }
});
