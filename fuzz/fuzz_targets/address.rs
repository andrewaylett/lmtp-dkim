//! Arbitrary strings through the address and path parsers.
//!
//! - Parsing never panics.
//! - An address or path that is accepted can be written out and read back.
#![no_main]

use email_primitives::EmailAddress;
use libfuzzer_sys::fuzz_target;
use lmtp::Path;

fuzz_target!(|input: &str| {
    if let Ok(address) = EmailAddress::parse(input) {
        let text = address.to_string();
        assert_eq!(EmailAddress::parse(&text).ok(), Some(address), "{text:?}");
    }
    if let Ok(addresses) = EmailAddress::parse_list(input) {
        for address in addresses {
            let text = address.to_string();
            assert_eq!(EmailAddress::parse(&text).ok(), Some(address), "{text:?}");
        }
    }
    if let Some((path, _)) = Path::parse(input) {
        let _ = (path.address(), path.mailbox());
        let text = path.to_string();
        assert_eq!(Path::parse(&text), Some((path, "")), "{text:?}");
    }
});
