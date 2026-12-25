//! DKIM header and body canonicalization algorithms.
//!
//! RFC 6376 §3.4 defines two canonicalization algorithms, applied
//! independently to headers and body. The algorithm pair is encoded in the
//! `c=` tag as `<header>/<body>`.
//!
//! # Header canonicalization
//!
//! ## `simple` (§3.4.1)
//!
//! The header field is used exactly as it appears in the message, including
//! the name, the colon, the value, and the terminating CRLF. No transformation
//! is applied except that the terminating CRLF is included verbatim. Folding
//! whitespace is preserved.
//!
//! ## `relaxed` (§3.4.2)
//!
//! 1. Lowercase the header field name.
//! 2. Unfold the value (remove CRLF WSP sequences).
//! 3. Convert all sequences of whitespace (SP and HTAB) in the value to a
//!    single SP.
//! 4. Delete all leading and trailing whitespace from the value.
//! 5. Append `:` (no surrounding whitespace) between the name and the value.
//! 6. Append CRLF.
//!
//! # Body canonicalization
//!
//! ## `simple` (§3.4.3)
//!
//! 1. If the body is empty, treat it as a single `CRLF`.
//! 2. Remove all trailing CRLF sequences at the end.
//! 3. Append a single CRLF.
//!
//! ## `relaxed` (§3.4.4)
//!
//! 1. Ignore all whitespace at the end of each line.
//! 2. Reduce all sequences of WSP within a line to a single SP.
//! 3. Ignore all empty lines at the end of the message body.
//! 4. If the body is non-empty but does not end with a CRLF, append one. Unlike
//!    `simple`, an empty body stays empty.
//!
//! # Hash computation
//!
//! After canonicalization, the body hash is computed as:
//! `bh = BASE64(SHA-256(canonicalized-body))`
//!
//! If the `l=` tag is present, only the first `l` bytes of the canonicalized
//! body are hashed.

use std::collections::HashMap;

use email_primitives::{Header, Headers};

use crate::signature::CanonicalizationAlgorithm;

/// Canonicalize a header field for inclusion in the signing hash.
///
/// `header_algo` is the algorithm to apply (simple or relaxed).
///
/// Returns the byte string that is included in the `data-to-sign` block.
/// Multiple headers are concatenated in the order given by `h=`.
///
/// For the DKIM-Signature header itself, the value passed to this function
/// must have `b=` set to empty (RFC 6376 §3.7 step 5).
#[must_use]
pub fn canonicalize_header(header: &Header, algo: CanonicalizationAlgorithm) -> Vec<u8> {
    match algo {
        // RFC 6376 §3.4.1: simple — use wire form verbatim (name:value\r\n)
        CanonicalizationAlgorithm::Simple => header.to_wire(),

        // RFC 6376 §3.4.2: relaxed — lowercase name, unfold+normalize value
        CanonicalizationAlgorithm::Relaxed => {
            // CR and LF are only ever found together, where the value is folded.
            let unfolded: Vec<u8> = header
                .value
                .as_bytes()
                .iter()
                .copied()
                .filter(|b| !b"\r\n".contains(b))
                .collect();
            let value = collapse_wsp(&unfolded);
            let value = value.strip_prefix(b" ").unwrap_or(&value);
            let value = value.strip_suffix(b" ").unwrap_or(value);

            let mut out = header.name.to_lowercase().into_bytes();
            out.push(b':');
            out.extend_from_slice(value);
            out.extend_from_slice(b"\r\n");
            out
        }
    }
}

/// Canonicalize a sequence of header fields for signing.
///
/// `signed_names` is the `h=` tag list. Headers are selected bottom-up: the
/// last match for each name in `signed_names` is consumed, then the second-to-
/// last for a repeated name, and so on (RFC 6376 §5.4.2).
///
/// If a header name in `h=` does not exist in the message, nothing is included
/// for that name (RFC 6376 §5.4.2, note at end). This is intentional: it
/// prevents an attacker from adding a header that was covered by the signature.
///
/// Returns the concatenated canonical form of all selected headers.
#[must_use]
pub fn canonicalize_headers(
    headers: &Headers,
    signed_names: &[String],
    algo: CanonicalizationAlgorithm,
) -> Vec<u8> {
    // Build a pool: lowercase name → VecDeque of &Header (top-to-bottom order).
    // pop_back gives the bottommost occurrence first (RFC 6376 §5.4.2).
    let mut pool: HashMap<String, std::collections::VecDeque<&Header>> = HashMap::new();
    for h in headers.iter() {
        pool.entry(h.name.to_lowercase()).or_default().push_back(h);
    }

    let mut out = Vec::new();
    for name in signed_names {
        let lc = name.to_ascii_lowercase();
        if let Some(h) = pool
            .get_mut(&lc)
            .and_then(std::collections::VecDeque::pop_back)
        {
            out.extend_from_slice(&canonicalize_header(h, algo));
        }
        // If name absent, include nothing (RFC 6376 §5.4.2)
    }
    out
}

/// Canonicalize the message body.
///
/// `limit` is the `l=` body length tag: if `Some(n)`, only the first `n` bytes
/// of the canonicalized output are hashed. If `None`, the entire body is used.
///
/// Returns the canonicalized body bytes (possibly truncated to `limit`).
#[must_use]
pub fn canonicalize_body(
    body: &[u8],
    algo: CanonicalizationAlgorithm,
    limit: Option<u64>,
) -> Vec<u8> {
    let result = match algo {
        CanonicalizationAlgorithm::Simple => canonicalize_body_simple(body),
        CanonicalizationAlgorithm::Relaxed => canonicalize_body_relaxed(body),
    };
    apply_limit(result, limit)
}

fn canonicalize_body_simple(body: &[u8]) -> Vec<u8> {
    // RFC 6376 §3.4.3: strip trailing CRLFs, append one CRLF.
    let mut out = body;
    while out.ends_with(b"\r\n") {
        out = &out[..out.len() - 2];
    }
    let mut result = out.to_vec();
    result.extend_from_slice(b"\r\n");
    result
}

fn canonicalize_body_relaxed(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 2);
    // Blank lines are only written once a later non-blank line shows that they
    // are not trailing, so an all-blank body canonicalizes to nothing.
    let mut blank_lines = 0;
    let mut line = Vec::new();
    // The extra CRLF ends an unterminated last line. After a terminated one it
    // is just another trailing blank line.
    let pieces = body
        .split_inclusive(|&b| b == b'\n')
        .chain(std::iter::once(&b"\r\n"[..]));
    for piece in pieces {
        line.extend_from_slice(piece);
        // A bare LF is content, not a line ending.
        let Some(content) = line.strip_suffix(b"\r\n") else {
            continue;
        };
        let content = collapse_wsp(content);
        line.clear();

        let content = content.strip_suffix(b" ").unwrap_or(&content);
        if content.is_empty() {
            blank_lines += 1;
            continue;
        }
        out.extend(b"\r\n".repeat(blank_lines));
        blank_lines = 0;
        out.extend_from_slice(content);
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// Reduce each run of SP and HTAB to a single SP.
fn collapse_wsp(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut in_wsp = false;
    for &b in input {
        let blank = b == b' ' || b == b'\t';
        if !blank {
            out.push(b);
        } else if !in_wsp {
            out.push(b' ');
        }
        in_wsp = blank;
    }
    out
}

fn apply_limit(mut data: Vec<u8>, limit: Option<u64>) -> Vec<u8> {
    if let Some(n) = limit {
        data.truncate(usize::try_from(n).unwrap_or(usize::MAX));
    }
    data
}

/// Compute the SHA-256 hash of the canonicalized body and return it as raw bytes.
///
/// This is the `bh=` value (before base64 encoding).
#[must_use]
pub fn body_hash(canonicalized_body: &[u8]) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, canonicalized_body);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use email_primitives::{Header, HeaderName, HeaderValue, Headers};

    use super::{body_hash, canonicalize_body, canonicalize_header, canonicalize_headers};
    use crate::signature::CanonicalizationAlgorithm;

    fn header(name: &str, value: &str) -> Header {
        Header::new(
            HeaderName::new(name).expect("valid name"),
            HeaderValue::new(value).expect("valid value"),
        )
    }

    // ── Header canonicalization ──────────────────────────────────────────────

    /// RFC 6376 §3.4.1: simple preserves the wire form exactly.
    #[test]
    fn header_simple_preserves_wire() {
        let h = header("Subject", " Hello");
        let out = canonicalize_header(&h, CanonicalizationAlgorithm::Simple);
        assert_eq!(out, b"Subject: Hello\r\n");
    }

    /// RFC 6376 §3.4.2: relaxed lowercases the header name.
    #[test]
    fn header_relaxed_lowercases_name() {
        let h = header("Subject", " Hello");
        let out = canonicalize_header(&h, CanonicalizationAlgorithm::Relaxed);
        assert_eq!(out, b"subject:Hello\r\n");
    }

    /// RFC 6376 §3.4.2: relaxed collapses multiple WSP to a single SP.
    #[test]
    fn header_relaxed_collapses_wsp() {
        let h = header("Subject", "  Hello   World");
        let out = canonicalize_header(&h, CanonicalizationAlgorithm::Relaxed);
        assert_eq!(out, b"subject:Hello World\r\n");
    }

    /// RFC 6376 §3.4.2: relaxed unfolds continuation lines.
    #[test]
    fn header_relaxed_unfolds() {
        // Folded value: " Hello\r\n World" — HeaderValue allows this
        let h = header("Subject", " Hello\r\n World");
        let out = canonicalize_header(&h, CanonicalizationAlgorithm::Relaxed);
        assert_eq!(out, b"subject:Hello World\r\n");
    }

    // ── Headers (multi-header) canonicalization ──────────────────────────────

    /// RFC 6376 §3.4: bytes that aren't UTF-8 are hashed as they are.
    #[test]
    fn header_not_utf8() {
        let header = Header::new(
            HeaderName::new("Subject").expect("valid name"),
            HeaderValue::from_bytes(b" caf\xe9 \r\n\t\xff ").expect("valid value"),
        );
        assert_eq!(
            canonicalize_header(&header, CanonicalizationAlgorithm::Simple),
            b"Subject: caf\xe9 \r\n\t\xff \r\n"
        );
        assert_eq!(
            canonicalize_header(&header, CanonicalizationAlgorithm::Relaxed),
            b"subject:caf\xe9 \xff\r\n"
        );
    }

    /// RFC 6376 §5.4.2: headers are consumed bottom-up for repeated names.
    #[test]
    fn headers_bottom_up_selection() {
        let mut hdrs = Headers::new();
        hdrs.push(header("From", " alice@example.com"));
        hdrs.push(header("From", " bob@example.com"));

        let names = vec!["from".to_owned(), "from".to_owned()];
        let out = canonicalize_headers(&hdrs, &names, CanonicalizationAlgorithm::Relaxed);

        let s = String::from_utf8(out).expect("utf8");
        // First selection must be the bottommost (bob), second is alice
        assert!(
            s.starts_with("from:bob@example.com\r\n"),
            "expected bob first, got: {s:?}"
        );
        assert!(
            s.contains("from:alice@example.com\r\n"),
            "expected alice second"
        );
    }

    /// RFC 6376 §5.4.2: missing header names produce no output.
    #[test]
    fn headers_missing_name_skipped() {
        let mut hdrs = Headers::new();
        hdrs.push(header("Subject", " test"));

        let names = vec!["x-missing".to_owned()];
        let out = canonicalize_headers(&hdrs, &names, CanonicalizationAlgorithm::Simple);
        assert_eq!(out, b"");
    }

    // ── Body canonicalization ────────────────────────────────────────────────

    /// RFC 6376 §3.4.3: simple strips trailing CRLFs and appends one.
    #[test]
    fn body_simple_strips_trailing_crlf() {
        let out = canonicalize_body(b"line\r\n\r\n\r\n", CanonicalizationAlgorithm::Simple, None);
        assert_eq!(out, b"line\r\n");
    }

    /// RFC 6376 §3.4.3: empty body becomes a single CRLF.
    #[test]
    fn body_simple_empty_body() {
        let out = canonicalize_body(b"", CanonicalizationAlgorithm::Simple, None);
        assert_eq!(out, b"\r\n");
    }

    /// RFC 6376 §3.4.3: single CRLF body is preserved as-is.
    #[test]
    fn body_simple_single_crlf() {
        let out = canonicalize_body(b"\r\n", CanonicalizationAlgorithm::Simple, None);
        assert_eq!(out, b"\r\n");
    }

    /// RFC 6376 §3.4.4: relaxed compresses internal WSP to single SP.
    #[test]
    fn body_relaxed_compresses_wsp() {
        let out = canonicalize_body(b"line  two\r\n", CanonicalizationAlgorithm::Relaxed, None);
        assert_eq!(out, b"line two\r\n");
    }

    /// RFC 6376 §3.4.4: relaxed strips trailing WSP from each line.
    #[test]
    fn body_relaxed_strips_trailing_wsp() {
        let out = canonicalize_body(b"line   \r\n", CanonicalizationAlgorithm::Relaxed, None);
        assert_eq!(out, b"line\r\n");
    }

    /// RFC 6376 §3.4.4: relaxed strips trailing empty lines.
    #[test]
    fn body_relaxed_strips_trailing_empty_lines() {
        let out = canonicalize_body(b"line\r\n\r\n", CanonicalizationAlgorithm::Relaxed, None);
        assert_eq!(out, b"line\r\n");
    }

    /// RFC 6376 §3.4.4: an empty body canonicalizes to a null input, and so does
    /// one containing only blank lines. The RFC gives the resulting hash.
    #[test]
    fn body_relaxed_empty_body() {
        for body in [&b""[..], b"\r\n", b" \t\r\n\r\n"] {
            let out = canonicalize_body(body, CanonicalizationAlgorithm::Relaxed, None);
            assert_eq!(out, b"");
            assert_eq!(
                base64::engine::general_purpose::STANDARD.encode(body_hash(&out)),
                "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
            );
        }
    }

    /// RFC 6376 §3.4.4: blank lines within the body are kept, and a missing
    /// final CRLF is added.
    #[test]
    fn body_relaxed_interior_blank_lines() {
        let out = canonicalize_body(b"a\r\n \r\n\r\nb", CanonicalizationAlgorithm::Relaxed, None);
        assert_eq!(out, b"a\r\n\r\n\r\nb\r\n");
    }

    /// A bare LF is not a line ending, so it must be hashed as it stands.
    #[test]
    fn body_relaxed_keeps_bare_lf() {
        let out = canonicalize_body(b"a \nb\n\r\n", CanonicalizationAlgorithm::Relaxed, None);
        assert_eq!(out, b"a \nb\n\r\n");
        // Including at the very end, where a CRLF is still added.
        let out = canonicalize_body(b"a\n", CanonicalizationAlgorithm::Relaxed, None);
        assert_eq!(out, b"a\n\r\n");
    }

    /// RFC 6376 §3.4.5: the worked example, for both algorithms.
    #[test]
    fn rfc6376_example() {
        let mut headers = Headers::new();
        headers.push(header("A", " X"));
        headers.push(header("B", " Y\t\r\n\tZ  "));
        let body = b" C \r\nD \t E\r\n\r\n\r\n";
        let names = ["a".to_owned(), "b".to_owned()];

        let relaxed = CanonicalizationAlgorithm::Relaxed;
        assert_eq!(
            canonicalize_headers(&headers, &names, relaxed),
            b"a:X\r\nb:Y Z\r\n"
        );
        assert_eq!(canonicalize_body(body, relaxed, None), b" C\r\nD E\r\n");

        let simple = CanonicalizationAlgorithm::Simple;
        assert_eq!(canonicalize_body(body, simple, None), b" C \r\nD \t E\r\n");
    }

    /// `l=` tag truncates the canonicalized body to the given byte count.
    #[test]
    fn body_limit_truncates() {
        let out = canonicalize_body(b"abcdef\r\n", CanonicalizationAlgorithm::Simple, Some(3));
        assert_eq!(out, b"abc");
    }

    /// SHA-256 of `\r\n` matches the known digest.
    #[test]
    fn body_hash_known_value() {
        let h = body_hash(b"\r\n");
        // Known SHA-256 of b"\r\n"
        assert_eq!(
            h,
            [
                0x7e, 0xb7, 0x02, 0x57, 0x59, 0x3d, 0xa0, 0x6f, 0x68, 0x2a, 0x3d, 0xdd, 0xa5, 0x4a,
                0x9d, 0x26, 0x0d, 0x4f, 0xc5, 0x14, 0xf6, 0x45, 0x23, 0x7f, 0x5c, 0xa7, 0x4b, 0x08,
                0xf8, 0xda, 0x61, 0xa6,
            ]
        );
    }
}
