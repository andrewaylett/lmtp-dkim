//! Arbitrary bytes as a message from a stranger, verified and sealed as inbound
//! mail is.
//!
//! - Verifying DKIM signatures and validating the ARC chain never panic.
//! - Whatever the message holds, one that can be sealed has a valid chain
//!   afterwards, if it had no chain or a valid one before.
//! - A signature that we add to it verifies.
#![no_main]

#[path = "../support/keys.rs"]
mod keys;

use arc::{ChainStatus, ChainValidator};
use bytes::Bytes;
use dkim::signature::Canonicalization;
use dkim::{VerificationStatus, Verifier};
use email_primitives::{AuthenticationResults, HeaderName, Message};
use libfuzzer_sys::fuzz_target;

fn reparse(message: &Message) -> Message {
    Message::parse(&message.to_bytes()).expect("what we write can be read")
}

async fn check(verifier: Verifier, validator: ChainValidator, message: Message) {
    let dkim = verifier.verify(&message).await;
    assert!(!dkim.is_empty());

    let chain = validator.validate(&message).await;
    assert_eq!(chain.status == ChainStatus::Pass, !chain.sets.is_empty());
    assert_eq!(chain.status == ChainStatus::Fail, chain.reason.is_some());

    let from = HeaderName::new("From").expect("name");
    if message.headers.get_last(&from).is_none() {
        return;
    }
    let (signer, arc_signer) = keys::signers(Canonicalization::RELAXED_RELAXED);

    let signed = signer
        .sign(&message)
        .expect("a message with From can be signed");
    let ours = &verifier.verify(&reparse(&signed)).await[0];
    assert_eq!(ours.status, VerificationStatus::Pass, "{:?}", ours.reason);

    if chain.next_instance.is_none() {
        return;
    }
    let mut results = AuthenticationResults::new("mx.example.com");
    results
        .results
        .extend(dkim.iter().map(|result| result.to_method_result()));
    results.results.push(chain.to_method_result());
    let sealed = arc_signer
        .seal(&message, &chain, &results)
        .expect("a message with From can be sealed");
    let after = validator.validate(&reparse(&sealed)).await;
    if chain.status != ChainStatus::Fail {
        assert_eq!(after.status, ChainStatus::Pass, "{:?}", after.reason);
    }
}

fuzz_target!(|input: &[u8]| {
    let Ok(message) = Message::parse(&Bytes::copy_from_slice(input)) else {
        return;
    };
    let (verifier, validator) = keys::verifiers();
    keys::block_on(check(verifier, validator, message));
});
