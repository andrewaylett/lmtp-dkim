//! Arbitrary bytes from a client, as SMTP and LMTP commands, XFORWARD included.
//!
//! - Framing and parsing never panic.
//! - A `MAIL` or `RCPT` command is relayed downstream as it is written out, so
//!   reading that back gives the same command.
#![no_main]

use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use lmtp::Command;
use lmtp::codec::CommandCodec;
use tokio_util::codec::Decoder;

fuzz_target!(|input: &[u8]| {
    let mut buffer = BytesMut::from(input);
    let mut codec = CommandCodec::new();
    while let Ok(Some(line)) = codec.decode(&mut buffer) {
        let Ok(command) = Command::parse(&line) else {
            continue;
        };
        if matches!(command, Command::Mail { .. } | Command::Rcpt { .. }) {
            let text = command.to_string();
            let again = Command::parse(&text).unwrap_or_else(|e| panic!("{e}: {text:?}"));
            assert_eq!(again.to_string(), text);
        }
    }
});
