//! Arbitrary TXT records as SPF policies, and their macros.
//!
//! - Neither parsing nor expanding panics.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (&[u8], &str, &str, std::net::IpAddr)| {
    let (policy, local_part, domain, client) = input;
    spf::fuzz::policy(policy, local_part, domain, client);
});
