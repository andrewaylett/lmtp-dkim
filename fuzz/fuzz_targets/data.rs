//! Arbitrary bytes after `DATA`.
//!
//! - Decoding never panics.
//! - Where the network splits the bytes makes no difference to the message, or
//!   to what is left over for the next command.
#![no_main]

use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use lmtp::codec::{Data, DataCodec};
use tokio_util::codec::Decoder;

/// Small enough that the fuzzer can go over it.
const MAX_SIZE: usize = 64;

fn decode<'a>(chunks: impl Iterator<Item = &'a [u8]>) -> (Option<Data>, BytesMut) {
    let mut codec = DataCodec::new(MAX_SIZE);
    let mut buffer = BytesMut::new();
    let mut data = None;
    for chunk in chunks {
        buffer.extend_from_slice(chunk);
        if data.is_none() {
            data = codec.decode(&mut buffer).expect("decoding can't fail");
        }
    }
    (data, buffer)
}

fuzz_target!(|input: (u8, &[u8])| {
    let (size, bytes) = input;
    let whole = decode(std::iter::once(bytes));
    let pieces = decode(bytes.chunks(usize::from(size.max(1))));
    assert_eq!(pieces.0, whole.0);
    // Until the end is seen, what's buffered depends on what has been discarded.
    if whole.0.is_some() {
        assert_eq!(pieces.1, whole.1);
    }
});
