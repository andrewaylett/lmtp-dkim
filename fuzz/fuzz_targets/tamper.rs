//! A message of the fuzzer's choosing, signed by us and then edited by the
//! fuzzer, which can't sign anything itself.
//!
//! - Before the edits, the signature verifies and the ARC chain is valid.
//! - After them, neither passes unless what was signed is still the same, as far
//!   as its canonicalization can tell.
#![no_main]

#[path = "../support/keys.rs"]
mod keys;

use arc::headers::ArcSet;
use arc::{ChainStatus, ChainValidator};
use bytes::Bytes;
use dkim::canonicalize::{canonicalize_body, canonicalize_header, canonicalize_headers};
use dkim::signature::CanonicalizationAlgorithm::{self, Relaxed, Simple};
use dkim::signature::{Canonicalization, without_signature};
use dkim::{DkimSignature, VerificationStatus, Verifier};
use email_primitives::{AuthenticationResults, Header, HeaderName, Message};
use libfuzzer_sys::fuzz_target;

/// Where to edit, how much to delete there, what to copy there from elsewhere
/// in the message, and what else to add.
type Edit<'a> = (u16, u8, u16, u8, &'a [u8]);

fn edit(mut bytes: Vec<u8>, edits: &[Edit<'_>]) -> Vec<u8> {
    for &(at, delete, from, copy, add) in edits {
        let at = usize::from(at) % (bytes.len() + 1);
        let from = usize::from(from) % (bytes.len() + 1);
        let mut new = bytes[from..bytes.len().min(from + usize::from(copy))].to_vec();
        new.extend_from_slice(add);
        let end = bytes.len().min(at + usize::from(delete));
        bytes.splice(at..end, new);
    }
    bytes
}

/// What a signature covers: the header fields that it names, and the body.
fn signed(message: &Message, names: &[String], canon: Canonicalization) -> (Vec<u8>, Vec<u8>) {
    (
        canonicalize_headers(&message.headers, names, canon.header),
        canonicalize_body(message.body.as_bytes(), canon.body, None),
    )
}

/// What the seals cover. The last one's own signature isn't covered.
fn sealed(sets: &[ArcSet]) -> Vec<u8> {
    let canonical = |header: &Header| canonicalize_header(header, Relaxed);
    let mut all = Vec::new();
    for (index, set) in sets.iter().enumerate() {
        all.extend(canonical(&set.auth_results));
        all.extend(canonical(&set.message_signature));
        if index + 1 < sets.len() {
            all.extend(canonical(&set.seal));
        } else {
            all.extend(without_signature(&set.seal.value.unfold()).bytes());
        }
    }
    all
}

async fn check(
    verifier: Verifier,
    validator: ChainValidator,
    message: Message,
    canon: Canonicalization,
    hops: u8,
    edits: &[Edit<'_>],
) {
    let (signer, arc_signer) = keys::signers(canon);
    let mut message = signer
        .sign(&message)
        .expect("a message with From can be signed");
    for _ in 0..hops {
        let chain = validator.validate(&message).await;
        let mut results = AuthenticationResults::new("mx.example.com");
        results.results.push(chain.to_method_result());
        message = arc_signer.seal(&message, &chain, &results).expect("sealed");
    }

    let header = message
        .headers
        .get_last(&HeaderName::new("DKIM-Signature").expect("name"))
        .expect("our signature");
    let names = DkimSignature::parse(&header.value.unfold())
        .expect("our signature can be read")
        .signed_headers;
    let chain = validator.validate(&message).await;
    assert_eq!(chain.sets.len(), usize::from(hops), "{:?}", chain.reason);
    let dkim = verifier.verify(&message).await;
    assert_eq!(
        dkim[0].status,
        VerificationStatus::Pass,
        "{:?}",
        dkim[0].reason
    );

    let bytes = edit(message.to_bytes().to_vec(), edits);
    let Ok(edited) = Message::parse(&Bytes::from(bytes)) else {
        return;
    };
    let original = signed(&message, &names, canon);
    let results = verifier.verify(&edited).await;
    if results
        .iter()
        .any(|result| result.status == VerificationStatus::Pass)
    {
        assert_eq!(signed(&edited, &names, canon), original, "DKIM passed");
    }

    let after = validator.validate(&edited).await;
    if after.status == ChainStatus::Pass {
        // The message signature also covers the DKIM signature.
        let mut names = names;
        names.push("dkim-signature".to_owned());
        assert_eq!(
            signed(&edited, &names, canon),
            signed(&message, &names, canon),
            "ARC passed"
        );
        // Taking the newest sets off leaves a shorter chain that's still valid.
        assert!(after.sets.len() <= chain.sets.len());
        assert_eq!(sealed(&after.sets), sealed(&chain.sets[..after.sets.len()]));
    }
}

fn canonicalization(header: bool, body: bool) -> Canonicalization {
    let algorithm =
        |relaxed| -> CanonicalizationAlgorithm { if relaxed { Relaxed } else { Simple } };
    let mut canon = Canonicalization::RELAXED_RELAXED;
    canon.header = algorithm(header);
    canon.body = algorithm(body);
    canon
}

fuzz_target!(|input: (u8, Vec<Edit<'_>>, &[u8])| {
    let (flags, edits, bytes) = input;
    let Ok(message) = Message::parse(&Bytes::copy_from_slice(bytes)) else {
        return;
    };
    // Ours is to be the only signature, and the first seal.
    let taken = message.headers.iter().any(|header| {
        let name = header.name.as_str().to_ascii_lowercase();
        name == "dkim-signature" || name.starts_with("arc-")
    });
    let from = HeaderName::new("From").expect("name");
    if taken || message.headers.get_last(&from).is_none() {
        return;
    }
    let canon = canonicalization(flags & 1 == 0, flags & 2 == 0);
    let hops = (flags >> 2) % 3;
    let (verifier, validator) = keys::verifiers();
    keys::block_on(check(verifier, validator, message, canon, hops, &edits));
});
