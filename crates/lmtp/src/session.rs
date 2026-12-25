//! LMTP and SMTP session state machine.
//!
//! A session begins when a client connects. The server sends a `220` greeting
//! and enters the [`SessionState::Connected`] state. The lifecycle is:
//!
//! ```text
//! Connected ─LHLO──▶ Greeted ─MAIL FROM──▶ HasSender ─RCPT TO──▶ HasRecipients
//!                      ▲                                               │
//!                      │◀──────────────────── RSET ───────────────────┘
//!                      │◀─── per-recipient responses sent after DATA ──┘
//!                                                                      │DATA
//!                                                               Transferring
//! ```
//!
//! An SMTP session is the same, except that it starts with `EHLO` or `HELO` and
//! there's one response after `DATA` however many recipients there are.
//!
//! # Message handler
//!
//! The session delegates the actual processing (signing, forwarding) to a
//! [`MessageHandler`] implementation supplied by the caller. This keeps the
//! protocol state machine decoupled from the application logic.
//!
//! After the complete message has been received, the session calls
//! [`MessageHandler::handle`], which returns one [`Reply`] per
//! recipient. The session then sends those replies in order.

use crate::command::{Command, RcptParam};
use crate::{Result, response::Reply};
use email_primitives::Message;
use tracing::{error, warn};

use crate::response::ReplyCode;
use crate::xforward::{self, Origin};
use crate::{Error, Path, Protocol};

/// The current state of an LMTP session.
#[derive(Debug)]
pub(crate) enum SessionState {
    /// TCP connection established; `220` greeting sent; waiting for `LHLO`.
    Connected,

    /// `LHLO` received and accepted. Ready for `MAIL FROM`.
    Greeted {
        /// The domain the client reported in `LHLO`.
        client_domain: String,
    },

    /// `MAIL FROM` accepted. Ready for `RCPT TO`.
    HasSender {
        /// The domain from `LHLO`.
        client_domain: String,
        /// The envelope sender.
        sender: Path,
        /// Parameters from the `MAIL FROM` command.
        mail_params: Vec<crate::command::MailParam>,
    },

    /// At least one `RCPT TO` accepted. Ready for more `RCPT TO` or `DATA`.
    HasRecipients {
        /// The domain from `LHLO`.
        client_domain: String,
        /// The envelope sender.
        sender: Path,
        /// ESMTP parameters from `MAIL FROM`.
        mail_params: Vec<crate::command::MailParam>,
        /// Accepted recipients, in the order they were received.
        ///
        /// LMTP requires that per-recipient DATA responses are sent in the
        /// same order as the `RCPT TO` commands (RFC 2033 section 4.2).
        recipients: Vec<Recipient>,
    },

    /// `DATA` command received and `354` sent. Accumulating message data.
    Transferring {
        /// The domain from `LHLO`.
        client_domain: String,
        /// The envelope sender.
        sender: Path,
        /// ESMTP parameters from `MAIL FROM`.
        mail_params: Vec<crate::command::MailParam>,
        /// The recipients awaiting per-message responses.
        recipients: Vec<Recipient>,
    },

    /// `QUIT` received; `221` sent; connection should be closed.
    Done,

    /// Invalid state
    Invalid,
}

/// A recipient of a message.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipient {
    /// The address.
    pub path: Path,
    /// ESMTP parameters from the `RCPT TO` command.
    pub parameters: Vec<RcptParam>,
}

/// Envelope information for a received message.
#[non_exhaustive]
#[derive(Debug)]
pub struct Envelope {
    /// The `LHLO` domain, identifying the connecting client.
    pub client_domain: String,
    /// The `MAIL FROM` reverse-path.
    pub sender: Path,
    /// The accepted recipients, in order.
    pub recipients: Vec<Recipient>,
    /// ESMTP parameters from the `MAIL FROM` command.
    pub mail_params: Vec<crate::command::MailParam>,
    /// Where the message came from, if the client told us with `XFORWARD`.
    pub origin: Origin,
    /// Whether the message must be delivered to either every recipient or none
    /// of them, because the client will only be told about one outcome.
    pub all_or_none: bool,
}

/// Outcome of processing a single recipient's delivery.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct RecipientResult {
    /// The recipient.
    pub recipient: Recipient,
    /// The reply to send to the client for this recipient.
    ///
    /// Must be a `2xx`, `4xx`, or `5xx` reply. The LMTP client will record
    /// permanent failures (`5xx`) and retry transient failures (`4xx`).
    pub reply: Reply,
}

impl RecipientResult {
    /// Record `reply` as the outcome for `recipient`.
    #[must_use]
    pub const fn new(recipient: Recipient, reply: Reply) -> Self {
        Self { recipient, reply }
    }
}

/// Application-level hook called when a complete message has been received.
///
/// Implementors process the message (validate, sign, forward) and return one
/// [`RecipientResult`] per recipient. The session sends the results to the
/// client in the order returned, which must match the order of `recipients` in
/// the [`Envelope`].
///
/// # Async
///
/// This trait uses `async fn` in trait position (stabilised in Rust 1.75 via
/// RPITIT). Implementations may perform async I/O (DNS, downstream LMTP,
/// signing).
pub trait MessageHandler: Send + Sync + Clone + 'static {
    /// Process a received message and return per-recipient outcomes.
    ///
    /// The returned `Vec` must have the same length as `envelope.recipients`
    /// and in the same order.
    fn handle(
        &self,
        envelope: Envelope,
        message: Message,
    ) -> impl Future<Output = Result<Vec<RecipientResult>>> + Send;
}

/// An LMTP or SMTP session driving the protocol state machine over a framed transport.
///
/// The generic parameter `H` is the [`MessageHandler`] that processes received
/// messages. The session is created per TCP/Unix connection.
#[non_exhaustive]
#[derive(Debug)]
pub struct Session<H: MessageHandler> {
    /// The server's hostname, used in greeting and `QUIT` responses.
    pub hostname: String,
    /// The protocol that the client speaks. LMTP unless changed.
    pub protocol: Protocol,
    state: SessionState,
    handler: H,
    /// Where the current transaction's message, or the next one's, came from.
    origin: Origin,
}

impl<H: MessageHandler> Session<H> {
    /// Construct a new session in the [`SessionState::Connected`] state.
    pub fn new<S: Into<String>>(hostname: S, handler: H) -> Self {
        Self {
            hostname: hostname.into(),
            protocol: Protocol::Lmtp,
            state: SessionState::Connected,
            handler,
            origin: Origin::default(),
        }
    }

    /// Return the initial `220` greeting reply.
    ///
    /// Must be sent immediately after the TCP connection is accepted, before
    /// reading any data from the client.
    pub fn greeting(&self) -> Reply {
        Reply::greeting(&self.hostname)
    }

    /// Start afresh with the client introducing itself as `client_domain`. The
    /// client can do this at any time (RFC 5321 §4.1.4).
    ///
    /// The reply lists the extensions we support, if the client is `extended`.
    fn hello(&mut self, client_domain: String, extended: bool) -> Reply {
        self.state = SessionState::Greeted { client_domain };
        self.origin = Origin::default();
        if !extended {
            return Reply::new(ReplyCode::OK, &self.hostname);
        }
        Reply::multi(
            ReplyCode::OK,
            vec![
                format!("{} Hello", self.hostname),
                "8BITMIME".to_owned(),
                "ENHANCEDSTATUSCODES".to_owned(),
                // These two only ask us to pass something on.
                "DSN".to_owned(),
                "SMTPUTF8".to_owned(),
                xforward::EXTENSION.to_owned(),
            ],
        )
    }

    /// Process a parsed command from the client and return the reply.
    ///
    /// For most commands this is a single reply. For `DATA`, the session
    /// accumulates the message body separately via [`Session::receive_data`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::OutOfSequence`] if the command is not valid in
    /// the current session state.
    ///
    /// # State transitions
    ///
    /// See the module-level state diagram.
    #[expect(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "kept async for forward-compat; server calls it with .await"
    )]
    pub async fn handle_command(&mut self, command: Command) -> Result<Reply> {
        match command {
            // NOOP is valid in any state and never changes it (RFC 5321 §4.1.1.9).
            Command::Noop => Ok(Reply::ok()),
            // VRFY is valid in any state and never changes it (RFC 5321 §4.1.1.6).
            Command::Vrfy { .. } => Ok(Reply::new(ReplyCode::CANNOT_VRFY, "Cannot VRFY user")),
            // QUIT is valid in any state (RFC 5321 §4.1.1.10).
            Command::Quit => {
                self.state = SessionState::Done;
                Ok(Reply::closing(&self.hostname))
            }
            Command::Lhlo { client_domain } if self.protocol == Protocol::Lmtp => {
                Ok(self.hello(client_domain, true))
            }
            Command::Ehlo { client_domain } if self.protocol == Protocol::Smtp => {
                Ok(self.hello(client_domain, true))
            }
            Command::Helo { client_domain } if self.protocol == Protocol::Smtp => {
                Ok(self.hello(client_domain, false))
            }
            // The two protocols must not be mistaken for each other, because
            // they differ in how many replies follow DATA (RFC 2033 §4.1).
            Command::Lhlo { .. } | Command::Ehlo { .. } | Command::Helo { .. } => {
                Ok(Reply::syntax_error())
            }
            // RSET resets to Greeted from any post-LHLO state (RFC 5321 §4.1.1.5).
            Command::Rset => {
                let state = std::mem::replace(&mut self.state, SessionState::Invalid);
                match state {
                    SessionState::Greeted { client_domain }
                    | SessionState::HasSender { client_domain, .. }
                    | SessionState::HasRecipients { client_domain, .. } => {
                        self.state = SessionState::Greeted { client_domain };
                        self.origin = Origin::default();
                        Ok(Reply::ok())
                    }
                    other => {
                        self.state = other;
                        Err(Error::OutOfSequence(
                            "RSET not valid in current state".into(),
                        ))
                    }
                }
            }
            // XFORWARD must come between the hello and MAIL.
            Command::Xforward { attributes } => {
                if !matches!(self.state, SessionState::Greeted { .. }) {
                    return Err(Error::OutOfSequence(
                        "XFORWARD not valid in current state".into(),
                    ));
                }
                self.origin.update(attributes);
                Ok(Reply::ok())
            }
            command => self.dispatch_command(command),
        }
    }

    /// Dispatch a state-specific command (MAIL, RCPT, DATA) through the
    /// session state machine.
    fn dispatch_command(&mut self, command: Command) -> Result<Reply> {
        let state = std::mem::replace(&mut self.state, SessionState::Invalid);
        let (state, response) = match (state, command) {
            (state @ SessionState::Connected, _) => (
                state,
                Err(Error::OutOfSequence(
                    "expected a hello before any other command".into(),
                )),
            ),
            (SessionState::Greeted { client_domain }, Command::Mail { from, parameters }) => (
                SessionState::HasSender {
                    client_domain,
                    sender: from,
                    mail_params: parameters,
                },
                Ok(Reply::ok()),
            ),
            (state @ SessionState::Greeted { .. }, _) => (
                state,
                Err(Error::OutOfSequence("expected MAIL FROM".into())),
            ),
            (
                SessionState::HasSender {
                    client_domain,
                    sender,
                    mail_params,
                },
                Command::Rcpt { to, parameters },
            ) => (
                SessionState::HasRecipients {
                    client_domain,
                    sender,
                    mail_params,
                    recipients: vec![Recipient {
                        path: to,
                        parameters,
                    }],
                },
                Ok(Reply::ok()),
            ),
            (state @ SessionState::HasSender { .. }, _) => {
                (state, Err(Error::OutOfSequence("expected RCPT TO".into())))
            }
            (
                SessionState::HasRecipients {
                    client_domain,
                    sender,
                    mail_params,
                    mut recipients,
                },
                Command::Rcpt { to, parameters },
            ) => {
                recipients.push(Recipient {
                    path: to,
                    parameters,
                });
                (
                    SessionState::HasRecipients {
                        client_domain,
                        sender,
                        mail_params,
                        recipients,
                    },
                    Ok(Reply::ok()),
                )
            }
            (
                SessionState::HasRecipients {
                    client_domain,
                    sender,
                    mail_params,
                    recipients,
                },
                Command::Data,
            ) => (
                SessionState::Transferring {
                    client_domain,
                    sender,
                    mail_params,
                    recipients,
                },
                Ok(Reply::start_data()),
            ),
            (state @ SessionState::HasRecipients { .. }, _) => (
                state,
                Err(Error::OutOfSequence("expected RCPT TO or DATA".into())),
            ),
            (state, _) => (
                state,
                Err(Error::OutOfSequence(
                    "command received in unexpected state".into(),
                )),
            ),
        };
        self.state = state;
        response
    }

    /// Refuse a message that was sent but never passed to
    /// [`receive_data`](Self::receive_data), giving every recipient `reply`.
    ///
    /// Resets to [`SessionState::Greeted`] so the client can begin a new
    /// transaction.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OutOfSequence`] unless a message was expected.
    pub fn reject_data(&mut self, reply: &Reply) -> Result<Vec<Reply>> {
        let envelope = self.end_transfer()?;
        Ok(self.combine(vec![reply.clone(); envelope.recipients.len()]))
    }

    /// Receive the complete message body (after the client has been sent `354`)
    /// and invoke the [`MessageHandler`].
    ///
    /// For LMTP, returns one [`Reply`] per recipient (in the order they were
    /// accepted). For SMTP there is just one, which is a refusal if there was one
    /// for any recipient. The caller must send all of them before reading the
    /// next command.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OutOfSequence`] unless a message was expected. If the
    /// message can't be parsed or the handler fails, that is reported to every
    /// recipient instead, because dropping the connection would tell the client
    /// nothing (RFC 2033 §4.2).
    ///
    /// # Dot-unstuffing
    ///
    /// The raw bytes received from the codec already have dot-stuffing removed
    /// (a leading `.` on any line is stripped by the [`crate::codec`] layer).
    ///
    /// # State transition
    ///
    /// Resets to [`SessionState::Greeted`] so the client can begin
    /// a new transaction.
    pub async fn receive_data(&mut self, raw: bytes::Bytes) -> Result<Vec<Reply>> {
        let replies = self.process(raw).await?;
        Ok(self.combine(replies))
    }

    /// Reduce the replies to the one that SMTP has room for.
    fn combine(&self, mut replies: Vec<Reply>) -> Vec<Reply> {
        if self.protocol == Protocol::Smtp {
            // Reporting success would lose the mail of anyone who was refused.
            if let Some(refusal) = Reply::first_refusal(&replies) {
                replies = vec![refusal.clone()];
            }
            replies.truncate(1);
        }
        replies
    }

    /// Process a message, returning one [`Reply`] for each recipient.
    async fn process(&mut self, raw: bytes::Bytes) -> Result<Vec<Reply>> {
        let envelope = self.end_transfer()?;
        let everyone = |reply| vec![reply; envelope.recipients.len()];

        let message = match Message::parse(&raw) {
            Ok(message) => message,
            Err(error) => {
                warn!(%error, "rejecting malformed message");
                return Ok(everyone(Reply::new(
                    ReplyCode::TRANSACTION_FAILED,
                    "5.6.0 Malformed message",
                )));
            }
        };
        let failure = everyone(Reply::new(
            ReplyCode::LOCAL_ERROR,
            "4.3.0 Failed to process message",
        ));
        match self.handler.handle(envelope, message).await {
            Ok(results) => Ok(results.into_iter().map(|r| r.reply).collect()),
            Err(error) => {
                error!(%error, "message handler failed");
                Ok(failure)
            }
        }
    }

    /// End the transaction once its message has arrived, returning the envelope.
    fn end_transfer(&mut self) -> Result<Envelope> {
        let SessionState::Transferring {
            client_domain,
            sender,
            mail_params,
            recipients,
        } = std::mem::replace(&mut self.state, SessionState::Invalid)
        else {
            return Err(Error::OutOfSequence(
                "message received outside Transferring state".into(),
            ));
        };
        self.state = SessionState::Greeted {
            client_domain: client_domain.clone(),
        };
        Ok(Envelope {
            client_domain,
            sender,
            recipients,
            mail_params,
            origin: std::mem::take(&mut self.origin),
            all_or_none: self.protocol == Protocol::Smtp,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use bytes::Bytes;

    use super::{Envelope, MessageHandler, Recipient, RecipientResult, Session};
    use crate::{Command, Error, Origin, Path, Protocol, Reply, ReplyCode, Result};
    use email_primitives::Message;

    #[derive(Clone)]
    struct NoopHandler;

    impl MessageHandler for NoopHandler {
        #[expect(
            clippy::unused_async_trait_impl,
            reason = "the trait method is async; this test handler has nothing to await"
        )]
        async fn handle(
            &self,
            envelope: Envelope,
            _message: Message,
        ) -> Result<Vec<RecipientResult>> {
            Ok(envelope
                .recipients
                .into_iter()
                .map(|recipient| RecipientResult {
                    recipient,
                    reply: Reply::ok(),
                })
                .collect())
        }
    }

    #[derive(Clone)]
    struct FailingHandler;

    impl MessageHandler for FailingHandler {
        #[expect(
            clippy::unused_async_trait_impl,
            reason = "the trait method is async; this test handler has nothing to await"
        )]
        async fn handle(&self, _: Envelope, _: Message) -> Result<Vec<RecipientResult>> {
            Err(Error::OutOfSequence("handler failed".into()))
        }
    }

    /// Records the origin of each message.
    #[derive(Clone, Default)]
    struct OriginHandler {
        origins: Arc<Mutex<Vec<Origin>>>,
    }

    impl MessageHandler for OriginHandler {
        #[expect(
            clippy::unused_async_trait_impl,
            reason = "the trait method is async; this test handler has nothing to await"
        )]
        async fn handle(&self, envelope: Envelope, _: Message) -> Result<Vec<RecipientResult>> {
            let mut origins = self.origins.lock().expect("not poisoned");
            origins.push(envelope.origin);
            Ok(Vec::new())
        }
    }

    /// Gives these replies to a message that has to be delivered to all or none.
    #[derive(Clone)]
    struct CannedHandler {
        codes: &'static [u16],
    }

    impl MessageHandler for CannedHandler {
        #[expect(
            clippy::unused_async_trait_impl,
            reason = "the trait method is async; this test handler has nothing to await"
        )]
        async fn handle(&self, envelope: Envelope, _: Message) -> Result<Vec<RecipientResult>> {
            assert!(envelope.all_or_none);
            let recipient = &envelope.recipients[0];
            let result = |&code| {
                let reply = Reply::new(ReplyCode::new(code), "");
                RecipientResult::new(recipient.clone(), reply)
            };
            Ok(self.codes.iter().map(result).collect())
        }
    }

    fn session() -> Session<NoopHandler> {
        Session::new("mx.example.com", NoopHandler)
    }

    /// Send `data` to two recipients, then check that the session is still usable.
    async fn receive<H: MessageHandler>(handler: H, data: &'static [u8]) -> Vec<Reply> {
        let mut s = Session::new("mx.example.com", handler);
        for line in [
            "LHLO client.example.com",
            "MAIL FROM:<alice@example.com>",
            "RCPT TO:<bob@example.com>",
            "RCPT TO:<carol@example.com>",
            "DATA",
        ] {
            let command = Command::parse(line).expect("valid command");
            s.handle_command(command).await.expect("accepted");
        }
        let replies = s
            .receive_data(Bytes::from_static(data))
            .await
            .expect("replies");
        let next = Command::parse("MAIL FROM:<>").expect("valid command");
        s.handle_command(next).await.expect("ready for more mail");
        replies
    }

    /// RFC 2033 §4.2: every recipient gets a reply even if the handler fails,
    /// and a transient one so that the client tries again.
    #[tokio::test]
    async fn handler_failure_reported_to_everyone() {
        let replies = receive(FailingHandler, b"Subject: x\r\n\r\n").await;
        let codes: Vec<_> = replies.iter().map(|r| r.code).collect();
        assert_eq!(codes, [ReplyCode::LOCAL_ERROR; 2]);
    }

    /// RFC 2033 §4.2: a message that can't be parsed never will be, so every
    /// recipient gets a permanent failure.
    #[tokio::test]
    async fn malformed_message_reported_to_everyone() {
        let replies = receive(NoopHandler, b"not a header\r\n\r\n").await;
        let codes: Vec<_> = replies.iter().map(|r| r.code).collect();
        assert_eq!(codes, [ReplyCode::TRANSACTION_FAILED; 2]);
    }

    /// `XFORWARD_README`: the attributes apply to one transaction, whether it's
    /// completed or reset.
    #[tokio::test]
    async fn origin_applies_to_one_transaction() {
        const TRANSACTION: [&str; 3] = ["MAIL FROM:<>", "RCPT TO:<bob@example.com>", "DATA"];
        let handler = OriginHandler::default();
        let mut s = Session::new("mx.example.com", handler.clone());
        for lines in [
            &[
                "LHLO client",
                "XFORWARD ADDR=192.0.2.1",
                "XFORWARD HELO=mail",
            ][..],
            &[],
            &["XFORWARD ADDR=192.0.2.2", "RSET"],
        ] {
            for line in lines.iter().chain(&TRANSACTION) {
                let command = Command::parse(line).expect("valid command");
                s.handle_command(command).await.expect("accepted");
            }
            s.receive_data(Bytes::from_static(b"Subject: x\r\n\r\n"))
                .await
                .expect("replies");
        }
        let origins = handler.origins.lock().expect("not poisoned");
        assert_eq!(origins[0].address, "192.0.2.1".parse().ok());
        assert_eq!(origins[0].helo.as_deref(), Some("mail"));
        assert_eq!(origins[1..], [Origin::default(), Origin::default()]);
    }

    /// RFC 2033 §4.1: a client that speaks the wrong protocol is refused.
    /// RFC 5321 §4.1.4: another hello is allowed, and resets the session.
    #[tokio::test]
    async fn hello_matches_protocol() {
        for (protocol, accepted) in [
            (Protocol::Lmtp, &["LHLO"][..]),
            (Protocol::Smtp, &["EHLO", "HELO"]),
        ] {
            let mut s = session();
            s.protocol = protocol;
            for verb in ["LHLO", "EHLO", "HELO"] {
                let hello = Command::parse(&format!("{verb} client")).expect("command");
                let reply = s.handle_command(hello).await.expect("reply");
                if !accepted.contains(&verb) {
                    assert_eq!(reply.code, ReplyCode::SYNTAX_ERROR, "{protocol:?} {verb}");
                    continue;
                }
                assert_eq!(reply.code, ReplyCode::OK, "{protocol:?} {verb}");
                // RFC 5321 §4.1.1.1: extensions aren't listed for HELO.
                assert_eq!(reply.lines.len() == 1, verb == "HELO");
                let mail = Command::parse("MAIL FROM:<>").expect("command");
                s.handle_command(mail).await.expect("ready for mail");
            }
        }
    }

    /// RFC 5321 §3.3: SMTP has one reply for the whole message. The handler has
    /// to know, and no refusal may be hidden from the client.
    #[tokio::test]
    async fn one_reply_for_smtp() {
        for (codes, expected) in [
            (&[250, 250][..], 250),
            (&[250, 550, 552], 550),
            (&[550, 250, 451, 452], 451),
            (&[452, 451], 452),
        ] {
            let mut s = Session::new("mx.example.com", CannedHandler { codes });
            s.protocol = Protocol::Smtp;
            for line in [
                "EHLO client",
                "MAIL FROM:<>",
                "RCPT TO:<a@example.com>",
                "DATA",
            ] {
                let command = Command::parse(line).expect("command");
                s.handle_command(command).await.expect("accepted");
            }
            let replies = s
                .receive_data(Bytes::from_static(b"\r\n"))
                .await
                .expect("replies");
            let replies: Vec<_> = replies.iter().map(|reply| reply.code.as_u16()).collect();
            assert_eq!(replies, [expected], "{codes:?}");
        }
    }

    /// The outcome is recorded against the recipient it was given for.
    #[test]
    fn recipient_result() {
        let bob = Recipient {
            path: Path::parse("<bob@example.com>").expect("path").0,
            parameters: Vec::new(),
        };
        let result = RecipientResult::new(bob.clone(), Reply::ok());
        assert_eq!(result.recipient, bob);
        assert_eq!(result.reply.code, ReplyCode::OK);
    }

    /// Greeting uses `SERVICE_READY` (220) and includes the hostname.
    #[test]
    fn greeting_reply() {
        let s = session();
        let r = s.greeting();
        assert_eq!(r.code, ReplyCode::SERVICE_READY);
        assert!(r.lines[0].contains("mx.example.com"));
    }

    /// LHLO in Connected state transitions to Greeted and returns 250.
    #[tokio::test]
    async fn lhlo_transitions_to_greeted() {
        let mut s = session();
        let cmd = Command::parse("LHLO client.example.com").expect("valid LHLO");
        let reply = s.handle_command(cmd).await.expect("LHLO accepted");
        assert!(reply.code.is_positive());
    }

    /// MAIL FROM in Connected state (before LHLO) returns `OutOfSequence`.
    #[tokio::test]
    async fn mail_before_lhlo_rejected() {
        let mut s = session();
        let cmd = Command::parse("MAIL FROM:<>").expect("valid MAIL");
        let err = s.handle_command(cmd).await.expect_err("should be rejected");
        assert!(matches!(err, Error::OutOfSequence(_)));
    }

    /// DATA before any RCPT TO (in `HasSender`) returns `OutOfSequence`.
    #[tokio::test]
    async fn data_before_rcpt_rejected() {
        let mut s = session();
        s.handle_command(Command::parse("LHLO client.example.com").expect("lhlo"))
            .await
            .expect("lhlo ok");
        s.handle_command(Command::parse("MAIL FROM:<>").expect("mail"))
            .await
            .expect("mail ok");
        let err = s
            .handle_command(Command::parse("DATA").expect("data"))
            .await
            .expect_err("DATA before RCPT should fail");
        assert!(matches!(err, Error::OutOfSequence(_)));
    }

    /// RSET from `HasRecipients` returns to Greeted (reply is 250).
    #[tokio::test]
    async fn rset_resets_to_greeted() {
        let mut s = session();
        s.handle_command(Command::parse("LHLO client.example.com").expect("lhlo"))
            .await
            .expect("lhlo ok");
        s.handle_command(Command::parse("MAIL FROM:<>").expect("mail"))
            .await
            .expect("mail ok");
        s.handle_command(Command::parse("RCPT TO:<user@example.com>").expect("rcpt"))
            .await
            .expect("rcpt ok");
        let reply = s
            .handle_command(Command::parse("RSET").expect("rset"))
            .await
            .expect("rset ok");
        assert_eq!(reply.code, ReplyCode::OK);
    }

    /// Full transaction: LHLO → MAIL → RCPT → DATA → `receive_data`.
    #[tokio::test]
    async fn full_transaction() {
        let mut s = session();
        s.handle_command(Command::parse("LHLO client.example.com").expect("lhlo"))
            .await
            .expect("lhlo");
        s.handle_command(Command::parse("MAIL FROM:<sender@example.com>").expect("mail"))
            .await
            .expect("mail");
        s.handle_command(Command::parse("RCPT TO:<rcpt@example.com>").expect("rcpt"))
            .await
            .expect("rcpt");
        let data_reply = s
            .handle_command(Command::parse("DATA").expect("data"))
            .await
            .expect("data");
        assert_eq!(data_reply.code, ReplyCode::START_MAIL_INPUT);

        // Minimal valid RFC 5322 message.
        let raw = Bytes::from("Subject: test\r\n\r\nbody\r\n");
        let replies = s.receive_data(raw).await.expect("receive_data");
        assert_eq!(replies.len(), 1);
        assert!(replies[0].code.is_positive());
    }
}
