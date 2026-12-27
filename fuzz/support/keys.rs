//! A key to sign with, and the records that publish it.

use arc::{ArcSigner, ChainValidator};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use dkim::dns::DkimResolver;
use dkim::key::PrivateKey;
use dkim::signature::Canonicalization;
use dkim::{SignRequest, Signer, Verifier};
use email_primitives::Domain;

/// The keys from RFC 8463 Appendix A.2. The private one is published there, so
/// it's no secret.
const PRIVATE_KEY: &str = "MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g";
const ED25519: &str = "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
const RSA: &str = "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWRiGs5V6Np\
    P3idY6Wk08a5qhdR6wy5bdOKb2jLQiY/J16JYi0Qvx/byYzCNb3W91y3FutACDfzwQ/BC/e/8uBsCR+yz1Lxj+PL\
    6lHvqMKrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3Ip3G+2kryOTIKT+l/K4w3QIDAQAB";

/// What the signer signs as, and what the example in RFC 8463 was signed with.
const RECORDS: &[(&str, &str)] = &[
    ("good._domainkey.example.com", ED25519),
    ("brisbane._domainkey.football.example.com", ED25519),
    ("test._domainkey.football.example.com", RSA),
];

fn resolver() -> DkimResolver {
    DkimResolver::canned(RECORDS).expect("resolver")
}

pub fn verifiers() -> (Verifier, ChainValidator) {
    (Verifier::new(resolver()), ChainValidator::new(resolver()))
}

pub fn signers(canonicalization: Canonicalization) -> (Signer, ArcSigner) {
    let der = STANDARD.decode(PRIVATE_KEY).expect("base64");
    let key = || PrivateKey::ed25519_from_pkcs8_der(&der).expect("key");
    let request = || {
        let domain = Domain::parse("example.com").expect("domain");
        let mut request = SignRequest::new(domain, "good");
        request.canonicalization = canonicalization;
        request
    };
    (
        Signer::new(key(), request()),
        ArcSigner::new(key(), request()).expect("signer"),
    )
}

/// Run `future` on a runtime of its own, for the sake of the time limits.
pub fn block_on<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime")
        .block_on(future)
}
