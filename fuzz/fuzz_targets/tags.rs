//! Arbitrary tag lists, as a `DKIM-Signature`, an `ARC-Seal` and a key record.
//!
//! - Parsing never panics, including decoding a key.
//! - A list reads the same once written out compactly.
//! - A signature that we write out has the same meaning when read back.
#![no_main]

use arc::ArcSeal;
use dkim::DkimSignature;
use dkim::dns::DkimDnsRecord;
use dkim::signature::without_signature;
use dkim::tag_list::TagList;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &str| {
    if let Ok(tags) = TagList::parse(input) {
        let text = tags.to_string_compact();
        let again = TagList::parse(&text).unwrap_or_else(|e| panic!("{e}: {text:?}"));
        assert!(again.iter().eq(tags.iter()), "{text:?}");
    }
    if let Ok(signature) = DkimSignature::parse(input) {
        let text = signature.to_tag_list();
        let again = DkimSignature::parse(&text).unwrap_or_else(|e| panic!("{e}: {text:?}"));
        assert_eq!(again.signature, signature.signature, "{text:?}");
        assert_eq!(again.body_hash, signature.body_hash, "{text:?}");
    }
    let _ = without_signature(input);
    let _ = ArcSeal::parse(input);
    if let Ok(record) = DkimDnsRecord::parse(input) {
        let _ = record.into_public_key();
    }
});
