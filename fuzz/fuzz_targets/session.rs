//! Arbitrary bytes from a client, as a whole LMTP or SMTP session.
//!
//! - Serving a connection never panics.
//! - Where the network splits the bytes makes no difference to the replies, or
//!   to what is delivered.
//! - Nothing a client does leaves anything behind: once it says hello again,
//!   a message is delivered exactly as it would be on a new connection.
#![no_main]

use std::io;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use email_primitives::Message;
use libfuzzer_sys::fuzz_target;
use lmtp::session::{Envelope, MessageHandler, RecipientResult};
use lmtp::{Origin, Protocol, Reply, ReplyCode, ServerConfig};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Small enough that the fuzzer can go over it.
const MAX_SIZE: usize = 64;

const PROBE_MESSAGE: &str = "Subject: probe\r\n\r\nprobe\r\n";

/// A client that sends everything it has to say without waiting for replies.
struct Client {
    input: Vec<u8>,
    sent: usize,
    chunk: usize,
    replies: Arc<Mutex<Vec<u8>>>,
}

impl AsyncRead for Client {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let rest = &self.input[self.sent..];
        let length = rest.len().min(self.chunk).min(buffer.remaining());
        buffer.put_slice(&rest[..length]);
        self.sent += length;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Client {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.replies.lock().expect("not poisoned").extend(bytes);
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[derive(Clone)]
struct Handler {
    outcome: u8,
    delivered: Arc<Mutex<Vec<(Envelope, Vec<u8>)>>>,
}

impl MessageHandler for Handler {
    async fn handle(
        &self,
        envelope: Envelope,
        message: Message,
    ) -> lmtp::Result<Vec<RecipientResult>> {
        assert!(!envelope.recipients.is_empty());
        let results = envelope
            .recipients
            .iter()
            .enumerate()
            .map(|(index, recipient)| {
                let reply = if (index + usize::from(self.outcome)).is_multiple_of(3) {
                    Reply::new(ReplyCode::LOCAL_ERROR, "4.0.0 No")
                } else {
                    Reply::ok()
                };
                RecipientResult::new(recipient.clone(), reply)
            })
            .collect();
        self.delivered
            .lock()
            .expect("not poisoned")
            .push((envelope, message.to_bytes().to_vec()));
        if self.outcome == 3 {
            return Err(lmtp::Error::OutOfSequence("handler failed".into()));
        }
        Ok(results)
    }
}

struct Outcome {
    ok: bool,
    replies: Vec<u8>,
    delivered: Vec<(Envelope, Vec<u8>)>,
}

fn serve(protocol: Protocol, outcome: u8, input: Vec<u8>, chunk: usize) -> Outcome {
    let mut config = ServerConfig::default();
    config.protocol = protocol;
    config.max_message_size = MAX_SIZE;
    let replies = Arc::default();
    let delivered = Arc::default();
    let client = Client {
        input,
        sent: 0,
        chunk,
        replies: Arc::clone(&replies),
    };
    let handler = Handler {
        outcome,
        delivered: Arc::clone(&delivered),
    };
    // Nothing here ever has to wait, so there's no need for a runtime.
    let session = pin!(lmtp::fuzz::connection(config, handler, client));
    let Poll::Ready(result) = session.poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("the session is waiting for something");
    };
    let replies = std::mem::take(&mut *replies.lock().expect("not poisoned"));
    let delivered = std::mem::take(&mut *delivered.lock().expect("not poisoned"));
    Outcome {
        ok: result.is_ok(),
        replies,
        delivered,
    }
}

fuzz_target!(|input: (u8, &[u8])| {
    let (flags, commands) = input;
    let (protocol, hello) = if flags & 1 == 0 {
        (Protocol::Lmtp, "LHLO")
    } else {
        (Protocol::Smtp, "EHLO")
    };
    let outcome = (flags >> 1) & 3;
    let chunk = usize::from(flags >> 3) + 1;

    // Whatever state the input leaves, this ends any message that it was in the
    // middle of, and then starts again.
    let mut input = commands.to_vec();
    input.extend_from_slice(
        format!(
            "\r\n.\r\n{hello} probe.invalid\r\nMAIL FROM:<a@probe.invalid>\r\n\
             RCPT TO:<b@probe.invalid>\r\nDATA\r\n{PROBE_MESSAGE}.\r\n"
        )
        .as_bytes(),
    );
    let whole = serve(protocol, outcome, input.clone(), usize::MAX);
    let pieces = serve(protocol, outcome, input, chunk);

    assert_eq!(whole.ok, pieces.ok);
    assert_eq!(
        String::from_utf8_lossy(&whole.replies),
        String::from_utf8_lossy(&pieces.replies)
    );
    assert_eq!(
        format!("{:?}", whole.delivered),
        format!("{:?}", pieces.delivered)
    );

    // Unless the input hung up, or broke the connection, the probe arrived.
    let quit = whole
        .replies
        .split(|&byte| byte == b'\n')
        .any(|line| line.starts_with(b"221 "));
    if whole.ok && !quit {
        let (envelope, message) = whole.delivered.last().expect("probe not delivered");
        assert_eq!(envelope.client_domain, "probe.invalid");
        assert_eq!(envelope.sender.to_string(), "<a@probe.invalid>");
        assert_eq!(envelope.recipients.len(), 1);
        assert_eq!(envelope.recipients[0].path.to_string(), "<b@probe.invalid>");
        assert!(envelope.recipients[0].parameters.is_empty());
        assert!(envelope.mail_params.is_empty());
        assert_eq!(envelope.origin, Origin::default());
        assert_eq!(message, PROBE_MESSAGE.as_bytes());
    }
});
