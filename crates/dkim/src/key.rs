//! Cryptographic key types for DKIM signing and verification.
//!
//! We use the [`ring`] crate for all cryptographic operations because it is
//! widely audited, has no unsafe code exposed to callers, and supports both
//! RSA-PKCS1v15 and Ed25519 natively.
//!
//! # Key representations
//!
//! | Algorithm | Private key format | Public key format |
//! |-----------|-------------------|------------------|
//! | RSA | PKCS#8 DER | `SubjectPublicKeyInfo` or `RSAPublicKey` DER |
//! | Ed25519 | PKCS#8 DER (seed) | 32 raw bytes |
//!
//! Both formats are base64-encoded in the config file and DNS TXT records
//! respectively.
//!
//! # Key rotation
//!
//! DKIM keys should be rotated periodically (recommendation: every 6 months).
//! The `s=` selector enables simultaneous existence of multiple keys: the
//! old selector remains valid for messages already in transit while the new
//! selector is used for fresh signatures. Retire the old selector once its
//! TTL has elapsed and any in-transit mail has been delivered.

use base64::Engine as _;

use crate::{Error, Result};

/// A DKIM private key, used for signing.
///
/// Wraps the `ring` key material. Key material is zeroed on drop by `ring`.
#[non_exhaustive]
pub enum PrivateKey {
    /// RSA private key. Minimum 2048-bit recommended (RFC 8301).
    Rsa(ring::signature::RsaKeyPair),
    /// Ed25519 private key.
    Ed25519(ring::signature::Ed25519KeyPair),
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rsa(_) => f.write_str("PrivateKey::Rsa(...)"),
            Self::Ed25519(_) => f.write_str("PrivateKey::Ed25519(...)"),
        }
    }
}

impl PrivateKey {
    /// Load an RSA private key from PKCS#8 DER bytes.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::KeyDecode`] if the DER bytes are malformed.
    pub fn rsa_from_pkcs8_der(der: &[u8]) -> Result<Self> {
        ring::signature::RsaKeyPair::from_pkcs8(der)
            .map(Self::Rsa)
            .map_err(|e| Error::KeyDecode(e.to_string()))
    }

    /// Load an Ed25519 private key from PKCS#8 DER bytes.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::KeyDecode`] if the DER bytes are malformed.
    pub fn ed25519_from_pkcs8_der(der: &[u8]) -> Result<Self> {
        // `from_pkcs8` requires the public key to be embedded (PKCS#8 v2), but
        // `openssl genpkey` writes v1 files without it.
        ring::signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(der)
            .map(Self::Ed25519)
            .map_err(|e| Error::KeyDecode(e.to_string()))
    }

    /// Load a private key from a PEM-encoded file.
    ///
    /// Tries Ed25519 first, then RSA. The PEM body must be a PKCS#8 DER
    /// structure (standard `BEGIN PRIVATE KEY` header).
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::Io`] if the file cannot be read.
    /// Returns [`crate::Error::KeyDecode`] if the key bytes are malformed.
    pub fn from_pem_file(path: &std::path::Path) -> Result<Self> {
        let content = std::fs::read_to_string(path).map_err(Error::Io)?;
        let body: String = content
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(&body)
            .map_err(|e| Error::KeyDecode(format!("base64 decode: {e}")))?;
        Self::ed25519_from_pkcs8_der(&der)
            .or_else(|_not_ed25519| Self::rsa_from_pkcs8_der(&der))
            .map_err(|e| Error::KeyDecode(format!("neither Ed25519 nor RSA PKCS#8: {e}")))
    }

    /// Sign `data` using the appropriate algorithm.
    ///
    /// `data` is the unhashed signing input: both algorithms take its SHA-256
    /// hash here. Returns the raw signature bytes. The caller is responsible for
    /// base64-encoding the result for the `b=` tag.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::Io`] if the signing operation fails.
    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Rsa(key) => {
                let rng = ring::rand::SystemRandom::new();
                let mut sig = vec![0u8; key.public().modulus_len()];
                key.sign(&ring::signature::RSA_PKCS1_SHA256, &rng, data, &mut sig)
                    .map_err(|_unspecified| {
                        Error::Io(std::io::Error::other("RSA signing failed"))
                    })?;
                Ok(sig)
            }
            Self::Ed25519(key) => Ok(key.sign(sha256(data).as_ref()).as_ref().to_vec()),
        }
    }

    /// The algorithm tag (`a=`) for the `DKIM-Signature` header.
    #[must_use]
    pub const fn algorithm(&self) -> crate::signature::Algorithm {
        match self {
            Self::Rsa(_) => crate::signature::Algorithm::RsaSha256,
            Self::Ed25519(_) => crate::signature::Algorithm::Ed25519Sha256,
        }
    }
}

/// A DKIM public key, used for verification.
///
/// Constructed from DNS TXT record data by [`crate::dns::DkimDnsRecord`].
#[non_exhaustive]
pub enum PublicKey {
    /// RSA public key.
    Rsa(ring::signature::UnparsedPublicKey<Vec<u8>>),
    /// Ed25519 public key.
    Ed25519(ring::signature::UnparsedPublicKey<Vec<u8>>),
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rsa(_) => f.write_str("PublicKey::Rsa(...)"),
            Self::Ed25519(_) => f.write_str("PublicKey::Ed25519(...)"),
        }
    }
}

impl PublicKey {
    /// Construct an RSA public key from DER bytes.
    ///
    /// RFC 6376 §3.6.1 specifies a bare `RSAPublicKey`, but its own examples and
    /// nearly all published records use `SubjectPublicKeyInfo`. Accepts either;
    /// malformed keys fail at [`PublicKey::verify`].
    ///
    /// Keys from 1024 bits are accepted, as RFC 8301 §3.2 requires of verifiers.
    #[must_use]
    pub fn rsa(key_bytes: Vec<u8>) -> Self {
        let key_bytes = match rsa_key_from_spki(&key_bytes) {
            Some(key) => key.to_vec(),
            None => key_bytes,
        };
        Self::Rsa(ring::signature::UnparsedPublicKey::new(
            &ring::signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
            key_bytes,
        ))
    }

    /// Construct an Ed25519 public key from raw 32-byte key material.
    #[must_use]
    pub fn ed25519(key_bytes: Vec<u8>) -> Self {
        Self::Ed25519(ring::signature::UnparsedPublicKey::new(
            &ring::signature::ED25519,
            key_bytes,
        ))
    }

    /// Verify a signature over `data`, the unhashed signing input.
    ///
    /// Returns `Ok(())` on success, [`crate::Error::SignatureMismatch`] on failure.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::SignatureMismatch`] if the signature is invalid.
    pub fn verify(&self, data: &[u8], signature: &[u8]) -> Result<()> {
        let result = match self {
            Self::Rsa(key) => key.verify(data, signature),
            Self::Ed25519(key) => key.verify(sha256(data).as_ref(), signature),
        };
        result.map_err(|_unspecified| Error::SignatureMismatch)
    }
}

/// RFC 8463 §3: `ed25519-sha256` signs the SHA-256 hash of the input, not the
/// input itself. Ring's RSA algorithms hash internally; its Ed25519 does not.
fn sha256(data: &[u8]) -> ring::digest::Digest {
    ring::digest::digest(&ring::digest::SHA256, data)
}

/// Extract the `RSAPublicKey` from a `SubjectPublicKeyInfo` (RFC 5280 §4.1),
/// as `ring` accepts only the former. Returns `None` if `der` isn't an RSA SPKI.
fn rsa_key_from_spki(der: &[u8]) -> Option<&[u8]> {
    const SEQUENCE: u8 = 0x30;
    const BIT_STRING: u8 = 0x03;
    /// `rsaEncryption` (1.2.840.113549.1.1.1) with NULL parameters.
    const RSA_ENCRYPTION: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";

    let (spki, rest) = read_der(der, SEQUENCE)?;
    let (algorithm, key) = read_der(spki, SEQUENCE)?;
    let (key, trailing) = read_der(key, BIT_STRING)?;
    if algorithm != RSA_ENCRYPTION || !rest.is_empty() || !trailing.is_empty() {
        return None;
    }
    // The first octet of a BIT STRING counts its unused trailing bits.
    key.strip_prefix(&[0])
}

/// Read one DER element with the given tag, returning its contents and whatever
/// follows it.
fn read_der(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (length, rest) = match input.strip_prefix(&[tag])? {
        // Short form, or long form with one or two length octets. That allows
        // for 64 KiB, well beyond any RSA key.
        [length @ ..=0x7f, rest @ ..] | [0x81, length, rest @ ..] => (usize::from(*length), rest),
        [0x82, high, low, rest @ ..] => (usize::from(u16::from_be_bytes([*high, *low])), rest),
        _ => return None,
    };
    rest.split_at_checked(length)
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use ring::rand::SystemRandom;
    use ring::signature::KeyPair as _;

    use super::{PrivateKey, PublicKey, rsa_key_from_spki};
    use crate::Error;

    /// The canonicalized signing input shared by both signatures in RFC 8463
    /// Appendix A.3, up to the `a=` tag of the `DKIM-Signature`.
    const RFC8463_HEADERS: &str = "from:Joe SixPack <joe@football.example.com>\r\n\
        to:Suzie Q <suzie@shopping.example.net>\r\n\
        subject:Is dinner ready?\r\n\
        date:Fri, 11 Jul 2003 21:00:37 -0700 (PDT)\r\n\
        message-id:<20030712040037.46341.5F8J@football.example.com>\r\n";

    /// Loading garbage bytes returns `KeyDecode`.
    #[test]
    fn rsa_bad_der_rejected() {
        let err = PrivateKey::rsa_from_pkcs8_der(b"notder").expect_err("bad DER");
        assert!(matches!(err, Error::KeyDecode(_)));
    }

    /// Loading garbage bytes returns `KeyDecode`.
    #[test]
    fn ed25519_bad_der_rejected() {
        let err = PrivateKey::ed25519_from_pkcs8_der(b"notder").expect_err("bad DER");
        assert!(matches!(err, Error::KeyDecode(_)));
    }

    /// Ed25519: generate a key pair, sign, and verify successfully.
    #[test]
    fn ed25519_sign_and_verify() {
        let rng = SystemRandom::new();
        let pkcs8 =
            ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).expect("generate Ed25519");
        let key_pair =
            ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("load ring kp");
        let pub_bytes = key_pair.public_key().as_ref().to_vec();

        let private = PrivateKey::ed25519_from_pkcs8_der(pkcs8.as_ref()).expect("load private");
        let public = PublicKey::ed25519(pub_bytes);

        let message = b"hello DKIM";
        let sig = private.sign(message).expect("sign");
        public.verify(message, &sig).expect("verify ok");
    }

    /// Verification with a wrong message returns `SignatureMismatch`.
    #[test]
    fn ed25519_verify_wrong_message() {
        let rng = SystemRandom::new();
        let pkcs8 =
            ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).expect("generate Ed25519");
        let key_pair =
            ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("load ring kp");
        let pub_bytes = key_pair.public_key().as_ref().to_vec();

        let private = PrivateKey::ed25519_from_pkcs8_der(pkcs8.as_ref()).expect("load private");
        let public = PublicKey::ed25519(pub_bytes);

        let sig = private.sign(b"original").expect("sign");
        let err = public.verify(b"tampered", &sig).expect_err("should fail");
        assert!(matches!(err, Error::SignatureMismatch));
    }

    fn rfc8463_input(algorithm: &str, selector: &str) -> String {
        format!(
            "{RFC8463_HEADERS}dkim-signature:v=1; a={algorithm}; c=relaxed/relaxed; \
             d=football.example.com; i=@football.example.com; q=dns/txt; s={selector}; \
             t=1528637909; h=from : to : subject : date : message-id : from : subject : date; \
             bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=; b="
        )
    }

    fn b64(s: &str) -> Vec<u8> {
        base64::engine::general_purpose::STANDARD
            .decode(s)
            .expect("valid base64")
    }

    /// RFC 8463 Appendix A: the example Ed25519 key produces and verifies the
    /// example signature. The key is wrapped as PKCS#8 v1, as openssl does.
    #[test]
    fn rfc8463_ed25519_vector() {
        let input = rfc8463_input("ed25519-sha256", "brisbane");
        let signature = b64(
            "/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11BusFa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==",
        );
        let mut pkcs8 =
            b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20".to_vec();
        pkcs8.extend(b64("nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A="));

        let private = PrivateKey::ed25519_from_pkcs8_der(&pkcs8).expect("PKCS#8 v1 key");
        assert_eq!(private.sign(input.as_bytes()).expect("sign"), signature);

        PublicKey::ed25519(b64("11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="))
            .verify(input.as_bytes(), &signature)
            .expect("example signature verifies");
    }

    /// RFC 8463 Appendix A: the example RSA key is a 1024-bit SPKI, which
    /// RFC 8301 §3.2 requires verifiers to accept. A bare `RSAPublicKey` works too.
    #[test]
    fn rfc8463_rsa_vector() {
        let input = rfc8463_input("rsa-sha256", "test");
        let signature = b64(
            "F45dVWDfMbQDGHJFlXUNB2HKfbCeLRyhDXgFpEL8GwpsRe0IeIixNTe3DhCVlUrSjV4BwcVcOF6+FF3Zo9Rpo1tFOeS9mPYQTnGdaSGsgeefOsk2JzdA+L10TeYt9BgDfQNZtKdN1WO//KgIqXP7OdEFE4LjFYNcUxZQ4FADY+8=",
        );
        let spki = b64(
            "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWRiGs5V6NpP3idY6Wk08a5qhdR6wy5bdOKb2jLQiY/J16JYi0Qvx/byYzCNb3W91y3FutACDfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3Ip3G+2kryOTIKT+l/K4w3QIDAQAB",
        );
        // The bare key is the BIT STRING contents, after 22 octets of wrapping.
        for key in [spki[22..].to_vec(), spki] {
            PublicKey::rsa(key)
                .verify(input.as_bytes(), &signature)
                .expect("example signature verifies");
        }
    }

    /// Truncating an SPKI anywhere never panics or verifies.
    #[test]
    fn truncated_spki_rejected() {
        let spki =
            b64("MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWRiGs5V6NpP3idY6Wk08a5qhdR6wy5bd");
        for end in 0..spki.len() {
            PublicKey::rsa(spki[..end].to_vec())
                .verify(b"data", b"signature")
                .expect_err("truncated key");
        }
    }

    /// Wrap `contents` as a DER element, using a two-octet length.
    fn der(tag: u8, contents: &[u8]) -> Vec<u8> {
        let [high, low] = u16::try_from(contents.len()).expect("short").to_be_bytes();
        [&[tag, 0x82, high, low], contents].concat()
    }

    /// RFC 5280 §4.1: the key is unwrapped only from a well-formed RSA SPKI.
    #[test]
    fn spki_unwrapping() {
        let rsa = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
        let ed25519 = b"\x30\x05\x06\x03\x2b\x65\x70";
        // Longer than 256 bytes, so that both length octets matter.
        let key = [0x5a; 0x123];
        let bits = der(0x03, &[&[0][..], &key].concat());

        let valid = der(0x30, &[&rsa[..], &bits].concat());
        assert_eq!(rsa_key_from_spki(&valid), Some(&key[..]));

        let wrong_algorithm = der(0x30, &[&ed25519[..], &bits].concat());
        assert_eq!(rsa_key_from_spki(&wrong_algorithm), None);

        let trailing_inside = der(0x30, &[&rsa[..], &bits, &[0]].concat());
        assert_eq!(rsa_key_from_spki(&trailing_inside), None);

        let trailing_outside = [&valid[..], &[0]].concat();
        assert_eq!(rsa_key_from_spki(&trailing_outside), None);
    }

    /// A PEM file loads; the key is the one from RFC 8463 Appendix A.2 as
    /// `openssl genpkey` would write it.
    #[test]
    fn pem_file_loads() {
        let path = std::env::temp_dir().join(format!("dkim-key-test-{}.pem", std::process::id()));
        std::fs::write(
            &path,
            "-----BEGIN PRIVATE KEY-----\n\
             MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g\n\
             -----END PRIVATE KEY-----\n",
        )
        .expect("write key");
        let key = PrivateKey::from_pem_file(&path);
        std::fs::remove_file(&path).expect("remove key");
        assert_eq!(
            key.expect("load key").algorithm(),
            crate::signature::Algorithm::Ed25519Sha256
        );
    }

    /// `algorithm()` returns the correct tag for each key type.
    #[test]
    fn algorithm_tag() {
        let rng = SystemRandom::new();
        let pkcs8 =
            ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).expect("generate Ed25519");
        let key = PrivateKey::ed25519_from_pkcs8_der(pkcs8.as_ref()).expect("load");
        assert_eq!(key.algorithm(), crate::signature::Algorithm::Ed25519Sha256);
    }
}

#[cfg(test)]
mod debug {
    use super::{PrivateKey, PublicKey};
    use ring::signature::{ED25519, Ed25519KeyPair, UnparsedPublicKey};

    #[test]
    fn names_the_algorithm_and_hides_the_key() {
        let pair = Ed25519KeyPair::from_seed_unchecked(&[1; 32]).expect("valid seed");
        assert_eq!(
            format!("{:?}", PrivateKey::Ed25519(pair)),
            "PrivateKey::Ed25519(...)"
        );
        let public = PublicKey::Ed25519(UnparsedPublicKey::new(&ED25519, vec![1; 32]));
        assert_eq!(format!("{public:?}"), "PublicKey::Ed25519(...)");
    }
}
