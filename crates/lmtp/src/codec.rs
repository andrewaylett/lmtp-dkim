//! Tokio codec for LMTP framing.
//!
//! LMTP (like SMTP) has two distinct framing modes:
//!
//! 1. **Command mode**: lines terminated by CRLF (`\r\n`). Each line is one
//!    complete command or server reply.
//!
//! 2. **Data mode**: the message body, terminated by a lone `.` on a line by
//!    itself (`\r\n.\r\n`). Within the body, any line beginning with `.` has
//!    an extra `.` prepended by the client (dot-stuffing, RFC 5321 §4.5.2).
//!    The receiver strips the leading `.` from such lines.
//!
//! # Implementation approach
//!
//! We implement two separate [`tokio_util::codec::Decoder`] types, switching
//! between them as the session state changes:
//!
//! - [`CommandCodec`]: decodes one CRLF-terminated line per call. Returns a
//!   `String` (the line, without the CRLF).
//!
//! - [`DataCodec`]: accumulates bytes until `\r\n.\r\n`, applies dot-
//!   unstuffing, and returns the complete message as [`Data`].
//!
//! The [`crate::server`] and [`crate::session`] layers are responsible for
//! swapping the active codec at the appropriate point in the conversation.
//!
//! # Line length limits
//!
//! RFC 5321 section 4.5.3.1 specifies:
//! - Command lines: max 512 bytes (including CRLF), but extensions can raise it.
//! - Reply lines: max 512 bytes (including CRLF).
//! - Text line in data: max 1000 bytes (including CRLF).
//!
//! We enforce command-line limits in [`CommandCodec`] and data-line limits in
//! [`DataCodec`] to protect against resource exhaustion.

use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::io;
use tokio_util::codec::{Decoder, Encoder};

use crate::{Error, Reply, Result};

/// Maximum command/reply line length including CRLF.
///
/// This is Postfix's limit. RFC 5321 §4.5.3.1 says 512, but extensions add to
/// that: RFC 3461 §4 allows another 500 for a single parameter.
pub const MAX_COMMAND_LINE: usize = 2048;
/// Maximum data line length including CRLF (RFC 5321 §4.5.3.1).
pub const MAX_DATA_LINE: usize = 1000;
/// Maximum total message size we will accept (configurable via [`crate::ServerConfig`]).
pub const DEFAULT_MAX_MESSAGE_SIZE: usize = 50 * 1024 * 1024; // 50 MiB

/// Marks the end of the message (RFC 5321 §4.1.1.4).
const TERMINATOR: &[u8] = b"\r\n.\r\n";
/// The most of [`TERMINATOR`] that can have arrived without being complete.
const PARTIAL_TERMINATOR: usize = 4;

/// Decodes CRLF-terminated command/reply lines.
///
/// Returns `Some(String)` containing the line text without the trailing CRLF
/// when a complete line is available, or `None` when more data is needed.
///
/// Bare LF (`\n` without preceding `\r`) is accepted as a line terminator for
/// robustness, but servers SHOULD NOT produce it. RFC 5321 section 2.3.8
/// requires CRLF on the wire.
#[derive(Debug, Default)]
pub struct CommandCodec {
    /// Maximum line length before returning an error.
    max_line: usize,
}

impl CommandCodec {
    /// Construct a [`CommandCodec`] with the default command-line length limit.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_line: MAX_COMMAND_LINE,
        }
    }
}

impl Decoder for CommandCodec {
    type Item = String;
    type Error = Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>> {
        // Find LF position; CRLF or bare LF both accepted (RFC 5321 §2.3.8).
        let Some(lf_pos) = src.iter().position(|&b| b == b'\n') else {
            // No complete line yet; enforce length limit against partial data.
            if src.len() >= self.max_line {
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "command line too long",
                )));
            }
            return Ok(None);
        };

        // +1 to include the LF itself in the length check.
        let line_len = lf_pos + 1;
        if line_len > self.max_line {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "command line too long",
            )));
        }

        let mut line_bytes = src.split_to(line_len);
        // Strip trailing LF.
        line_bytes.truncate(line_bytes.len() - 1);
        // Strip trailing CR if present.
        if line_bytes.last() == Some(&b'\r') {
            line_bytes.truncate(line_bytes.len() - 1);
        }

        let line = std::str::from_utf8(&line_bytes)
            .map_err(|_utf8_err| {
                Error::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "command line is not valid UTF-8",
                ))
            })?
            .to_owned();

        Ok(Some(line))
    }
}

impl Encoder<&str> for CommandCodec {
    type Error = Error;

    fn encode(&mut self, item: &str, dst: &mut BytesMut) -> Result<()> {
        dst.put(item.as_bytes());
        dst.put(&b"\r\n"[..]);
        Ok(())
    }
}

impl Encoder<Reply> for CommandCodec {
    type Error = Error;

    fn encode(&mut self, item: Reply, dst: &mut BytesMut) -> Result<()> {
        let wire = item.to_wire();
        dst.reserve(wire.len());
        dst.put(wire.as_bytes());
        Ok(())
    }
}

/// What a client sent after `DATA`.
#[expect(clippy::exhaustive_enums, reason = "callers must handle every outcome")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Data {
    /// The whole message, with dot-stuffing removed.
    Message(Bytes),
    /// The message was over the size limit, and has been discarded.
    TooLarge,
}

/// Decodes a SMTP/LMTP `DATA` body terminated by `\\r\\n.\\r\\n`.
///
/// Applies dot-unstuffing: if a line begins with `..`, the leading `.` is
/// stripped. Returns the outcome as [`Data`] once the terminator is seen.
///
/// A message that is too large isn't an error, because the client won't look for
/// a reply until it has sent all of it (RFC 1870 §6.3).
#[derive(Debug)]
pub struct DataCodec {
    /// Maximum total body size, before dot-unstuffing.
    max_size: usize,
    /// How much of the buffer is known not to contain the terminator.
    searched: usize,
    /// Whether the message has exceeded `max_size`, and is being discarded.
    too_large: bool,
}

impl DataCodec {
    /// Construct a [`DataCodec`] with a configurable maximum message size.
    #[must_use]
    pub const fn new(max_size: usize) -> Self {
        Self {
            max_size,
            searched: 0,
            too_large: false,
        }
    }
}

impl Encoder<Bytes> for DataCodec {
    type Error = Error;

    fn encode(&mut self, _item: Bytes, _dst: &mut BytesMut) -> Result<()> {
        Ok(())
    }
}

impl Decoder for DataCodec {
    type Item = Data;
    type Error = Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>> {
        // The end-of-data terminator is <CRLF>.<CRLF> (RFC 5321 §4.5.2).
        // Two cases:
        //   a) `.\r\n` at the very start — empty body.
        //   b) `\r\n.\r\n` anywhere — the \r\n before the dot belongs to the body.
        let body_end = if !self.too_large && src.starts_with(b".\r\n") {
            0
        } else if let Some(pos) = find_bytes(&src[self.searched..], TERMINATOR) {
            self.searched + pos + 2
        } else {
            // The start of the terminator may already be here.
            self.searched = src.len().saturating_sub(PARTIAL_TERMINATOR);
            // If so, the line ending is all of it that belongs to the message.
            self.too_large |= self.searched + 2 > self.max_size;
            if self.too_large {
                src.advance(self.searched);
                self.searched = 0;
            }
            return Ok(None);
        };

        let body = src.split_to(body_end);
        src.advance(3);
        let too_large = self.too_large || body.len() > self.max_size;
        *self = Self::new(self.max_size);
        Ok(Some(if too_large {
            Data::TooLarge
        } else {
            Data::Message(Bytes::from(dot_unstuff(&body)))
        }))
    }
}

/// Find the first occurrence of `needle` in `haystack`, returning its start index.
fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Remove the extra leading `.` from any line that begins with `..` (RFC 5321 §4.5.2).
fn dot_unstuff(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len());
    for (i, &byte) in body.iter().enumerate() {
        let starts_line = i == 0 || body[..i].ends_with(b"\r\n");
        if !(starts_line && body[i..].starts_with(b"..")) {
            out.push(byte);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use bytes::{Bytes, BytesMut};
    use tokio_util::codec::{Decoder, Encoder};

    use super::{CommandCodec, Data, DataCodec, MAX_COMMAND_LINE};

    // ── CommandCodec ─────────────────────────────────────────────────────────

    /// RFC 5321 §2.3.8: CRLF is the standard line terminator.
    #[test]
    fn command_decode_basic() {
        let mut codec = CommandCodec::new();
        let mut buf = BytesMut::from("LHLO example.com\r\n");
        let line = codec
            .decode(&mut buf)
            .expect("decode ok")
            .expect("line present");
        assert_eq!(line, "LHLO example.com");
        assert!(buf.is_empty());
    }

    /// Returns `None` when no CRLF has arrived yet.
    #[test]
    fn command_decode_partial() {
        let mut codec = CommandCodec::new();
        let mut buf = BytesMut::from("NOOP");
        assert!(codec.decode(&mut buf).expect("decode ok").is_none());
    }

    /// Bare LF is accepted as a line terminator for robustness.
    #[test]
    fn command_decode_bare_lf() {
        let mut codec = CommandCodec::new();
        let mut buf = BytesMut::from("QUIT\n");
        let line = codec
            .decode(&mut buf)
            .expect("decode ok")
            .expect("line present");
        assert_eq!(line, "QUIT");
    }

    /// RFC 5321 §4.5.3.1: command lines longer than the limit are rejected.
    #[test]
    fn command_decode_too_long() {
        let mut codec = CommandCodec::new();
        let long: String = "A".repeat(MAX_COMMAND_LINE) + "\r\n";
        let mut buf = BytesMut::from(long.as_str());
        codec.decode(&mut buf).expect_err("line exceeds the limit");
    }

    /// Encoder appends CRLF.
    #[test]
    fn command_encode() {
        let mut codec = CommandCodec::new();
        let mut buf = BytesMut::new();
        codec.encode("250 OK", &mut buf).expect("encode ok");
        assert_eq!(&buf[..], b"250 OK\r\n");
    }

    // ── DataCodec ────────────────────────────────────────────────────────────

    /// Decode `chunks` as they arrive, returning the outcome and what is left.
    fn decode_data(max_size: usize, chunks: &[&[u8]]) -> (Option<Data>, BytesMut) {
        let mut codec = DataCodec::new(max_size);
        let mut buf = BytesMut::new();
        for chunk in chunks {
            buf.extend_from_slice(chunk);
            if let Some(data) = codec.decode(&mut buf).expect("decode ok") {
                return (Some(data), buf);
            }
        }
        (None, buf)
    }

    const fn message(body: &'static [u8]) -> Data {
        Data::Message(Bytes::from_static(body))
    }

    /// RFC 5321 §4.1.1.4: the message ends at a line with only a dot. That may
    /// be the first line, and whatever follows is left in the buffer.
    #[test]
    fn data_decode() {
        for (input, body) in [
            (&b".\r\nNEXT"[..], &b""[..]),
            (b"Hello world\r\n.\r\nNEXT", b"Hello world\r\n"),
            (b"a.\r\n.\nb\r\n.\r\nNEXT", b"a.\r\n.\nb\r\n"),
        ] {
            let (data, rest) = decode_data(1024, &[input]);
            assert_eq!(data, Some(message(body)));
            assert_eq!(&rest[..], b"NEXT");
        }
    }

    /// The outcome doesn't depend on how the message is split up in transit.
    #[test]
    fn data_decode_in_pieces() {
        for (max_size, input, expected) in [
            (1024, &b".\r\n"[..], message(b"")),
            (1024, b"a\r\n\r\nb\r\n.\r\n", message(b"a\r\n\r\nb\r\n")),
            (10, b"abcdefgh\r\n.\r\n", message(b"abcdefgh\r\n")),
            (9, b"abcdefgh\r\n.\r\n", Data::TooLarge),
            (3, b"abcdefgh\r\n.\r\n", Data::TooLarge),
            // Discarded text can't be mistaken for an empty message.
            (3, b"abcdefgh.\r\nijkl\r\n.\r\n", Data::TooLarge),
        ] {
            for size in 1..=input.len() {
                let chunks: Vec<_> = input.chunks(size).collect();
                let (data, rest) = decode_data(max_size, &chunks);
                assert_eq!(data.as_ref(), Some(&expected), "{size} at a time");
                assert_eq!(&rest[..], b"", "{size} at a time");
            }
        }
    }

    /// RFC 5321 §4.5.2: lines starting with `..` have the leading `.` stripped.
    #[test]
    fn data_decode_dot_unstuffing() {
        let (data, _) = decode_data(1024, &[b"line1\r\n..dotline\r\n.\r\n"]);
        assert_eq!(data, Some(message(b"line1\r\n.dotline\r\n")));
    }

    /// Returns `None` when the terminator has not yet been seen.
    #[test]
    fn data_decode_partial() {
        let (data, rest) = decode_data(1024, &[b"incomplete data"]);
        assert_eq!(data, None);
        assert_eq!(&rest[..], b"incomplete data");
    }

    /// A message of exactly the maximum size is accepted, and one byte more is
    /// not.
    #[test]
    fn data_decode_size_limit() {
        let input = b"12345678\r\n.\r\n";
        // The first of the two pieces is as long as it can be while incomplete.
        let (start, end) = input.split_at(input.len() - 1);
        for chunks in [&[&input[..]][..], &[start, end]] {
            assert_eq!(decode_data(10, chunks).0, Some(message(b"12345678\r\n")));
            assert_eq!(decode_data(9, chunks).0, Some(Data::TooLarge));
        }
    }

    /// An oversized message isn't held in memory while it is discarded, and the
    /// next one is unaffected.
    #[test]
    fn data_decode_discards_oversized() {
        let mut codec = DataCodec::new(100);
        let mut buf = BytesMut::new();
        for _ in 0..100 {
            buf.extend_from_slice(&[b'x'; 50]);
            assert_eq!(codec.decode(&mut buf).expect("decode ok"), None);
            assert!(buf.len() <= 104, "holding {} bytes", buf.len());
        }
        buf.extend_from_slice(b"\r\n.\r\n.\r\n");
        let mut next = || codec.decode(&mut buf).expect("decode ok");
        assert_eq!(next(), Some(Data::TooLarge));
        assert_eq!(next(), Some(message(b"")));
    }
}

#[cfg(test)]
mod limits {
    use bytes::BytesMut;
    use tokio_util::codec::Decoder;

    use super::{CommandCodec, DEFAULT_MAX_MESSAGE_SIZE, MAX_COMMAND_LINE, dot_unstuff};

    #[test]
    fn default_message_size_is_50_mib() {
        assert_eq!(DEFAULT_MAX_MESSAGE_SIZE, 52_428_800);
    }

    /// RFC 5321 §4.5.3.1.4: the limit includes the CRLF.
    #[test]
    fn longest_command_line_is_accepted() {
        let mut src = BytesMut::from(format!("{}\r\n", "a".repeat(MAX_COMMAND_LINE - 2)).as_str());
        let line = CommandCodec::new().decode(&mut src).expect("within limit");
        assert_eq!(line.map(|l| l.len()), Some(MAX_COMMAND_LINE - 2));
    }

    /// RFC 5321 §4.5.2: only a dot at the start of a CRLF-terminated line is
    /// stuffing.
    #[test]
    fn unstuffs_only_at_line_starts() {
        assert_eq!(
            dot_unstuff(b"..a\r\n..\r\nb..c\n..d"),
            b".a\r\n.\r\nb..c\n..d"
        );
    }
}
