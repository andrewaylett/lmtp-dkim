//! Arbitrary `Authentication-Results` values (RFC 8601).
//!
//! - Parsing never panics.
//! - Whatever is parsed can be written out and read back, after which writing
//!   it out again gives the same text.
#![no_main]

use email_primitives::AuthenticationResults;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &str| {
    let Ok(parsed) = AuthenticationResults::parse(input) else {
        return;
    };
    let text = parsed.to_string();
    let again = AuthenticationResults::parse(&text).unwrap_or_else(|e| panic!("{e}: {text:?}"));
    assert_eq!(again.to_string(), text);
});
