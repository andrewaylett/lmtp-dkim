//! Properties that hold for any message or command from a client.

#[cfg(test)]
mod properties {
    use bytes::{Bytes, BytesMut};
    use lmtp::Command;
    use lmtp::codec::{Data, DataCodec};
    use proptest::collection::vec;
    use proptest::option;
    use proptest::prelude::*;
    use tokio_util::codec::Decoder;

    /// A line of a message, without its ending, often starting with dots.
    fn line() -> impl Strategy<Value = Vec<u8>> {
        let byte = any::<u8>().prop_filter("not a line ending", |b| !b"\r\n".contains(b));
        ("\\.{0,3}", vec(byte, 0..20))
            .prop_map(|(dots, rest)| dots.into_bytes().into_iter().chain(rest).collect())
    }

    proptest! {
        /// RFC 5321 §4.5.2: whatever a client stuffs, we unstuff, however the
        /// network splits it.
        #[test]
        fn data_is_unstuffed(lines in vec(line(), 0..20), chunk in 1..40_usize) {
            let mut message = Vec::new();
            let mut wire = Vec::new();
            for line in &lines {
                message.extend_from_slice(line);
                message.extend_from_slice(b"\r\n");
                if line.starts_with(b".") {
                    wire.push(b'.');
                }
                wire.extend_from_slice(line);
                wire.extend_from_slice(b"\r\n");
            }
            wire.extend_from_slice(b".\r\nQUIT\r\n");

            let mut codec = DataCodec::new(10_000);
            let mut buffer = BytesMut::new();
            let mut data = None;
            for piece in wire.chunks(chunk) {
                buffer.extend_from_slice(piece);
                if data.is_none() {
                    data = codec.decode(&mut buffer).expect("decoding");
                }
            }
            prop_assert_eq!(data, Some(Data::Message(Bytes::from(message))));
            prop_assert_eq!(&buffer[..], b"QUIT\r\n");
        }

        /// Envelope commands are relayed as they are written out, so they must
        /// say the same thing when read back.
        #[test]
        fn envelope_commands_round_trip(
            verb in prop_oneof![Just("MAIL FROM:"), Just("RCPT TO:")],
            mailbox in "([a-z0-9.+_-]{1,20}|\"([ !#-\\[\\]-~]|\\\\[ -~]){0,20}\")@[a-z]{1,10}\\.[a-z]{2,5}",
            size in option::of(any::<u64>()),
            body in option::of(prop_oneof![Just("7BIT"), Just("8BITMIME")]),
        ) {
            let size = size.map_or_else(String::new, |size| format!(" SIZE={size}"));
            let body = body.map_or_else(String::new, |body| format!(" BODY={body}"));
            let line = format!("{verb}<{mailbox}>{size}{body}");
            let command = Command::parse(&line).expect("valid command");
            prop_assert_eq!(command.to_string(), line);
        }
    }
}
