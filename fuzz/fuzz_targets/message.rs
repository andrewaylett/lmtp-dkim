//! Arbitrary bytes as a message.
//!
//! - Parsing never panics.
//! - Writing a parsed message out gives back exactly what was read, so that
//!   passing mail on can't break its signatures.
#![no_main]

use bytes::Bytes;
use email_primitives::{EmailAddress, Message};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let Ok(message) = Message::parse(&Bytes::copy_from_slice(input)) else {
        return;
    };
    let written = message.to_bytes();
    assert_eq!(written, input);
    assert_eq!(message.wire_len(), written.len());
    for header in message.headers.iter() {
        let _ = EmailAddress::parse_list(&header.value.unfold());
    }
});
