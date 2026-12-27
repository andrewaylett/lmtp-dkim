//! LMTP and SMTP server listener.
//!
//! The [`Server`] binds to a TCP address or a Unix domain socket and spawns a
//! tokio task per connection. Each task runs a [`Session`] to completion.
//!
//! # Connection flow per client
//!
//! ```text
//! accept() ─▶ send 220 greeting ─▶ loop {
//!     read command line (CommandCodec)
//!     ──▶ session.handle_command()
//!     ──▶ send reply
//!     if DATA command:
//!         send 354
//!         switch to DataCodec
//!         read body
//!         switch back to CommandCodec
//!         session.receive_data() ─▶ returns Vec<Reply>
//!         send each reply in order
//!     if QUIT:
//!         send 221 and return
//! }
//! close connection
//! ```
//!
//! # Shutdown
//!
//! The server respects tokio's cancellation model. Pass a [`tokio::sync::watch`]
//! receiver (or a [`tokio_util::sync::CancellationToken`]) to trigger graceful
//! shutdown: stop accepting new connections, let in-flight sessions drain.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::net::{TcpListener, UnixListener};
use tokio::time::sleep;
use tokio_util::codec::{Framed, FramedParts};
use tracing::{error, info, warn};

use crate::codec::{CommandCodec, Data, DataCodec};
use crate::command::Command;
use crate::response::ReplyCode;
use crate::session::{MessageHandler, Session};
use crate::{Error, Protocol, Reply, Result};

/// How long to wait after failing to accept a connection.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);

pub(crate) trait ReadWriteStream:
    tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static
{
}
impl<S> ReadWriteStream for S where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static
{
}

/// Configuration for the server.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// The hostname to announce in the `220` greeting and `221` closing.
    pub hostname: String,

    /// The protocol to speak. Defaults to LMTP.
    pub protocol: Protocol,

    /// Maximum accepted message size in bytes (enforced in [`DataCodec`]).
    ///
    /// Advertised via the `SIZE` extension in `LHLO` responses (RFC 1870).
    pub max_message_size: usize,

    /// ESMTP extensions to advertise in `LHLO`. Currently defined values:
    /// - `"8BITMIME"` – RFC 6152
    /// - `"ENHANCEDSTATUSCODES"` – RFC 2034
    /// - `"SIZE <n>"` – RFC 1870 (automatically added from `max_message_size`)
    pub extensions: Vec<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            hostname: "localhost".to_owned(),
            protocol: Protocol::Lmtp,
            max_message_size: crate::codec::DEFAULT_MAX_MESSAGE_SIZE,
            extensions: vec!["8BITMIME".to_owned(), "ENHANCEDSTATUSCODES".to_owned()],
        }
    }
}

/// An LMTP or SMTP server that accepts connections and dispatches to a [`MessageHandler`].
///
/// The `H` type is cloned (or Arc'd) for each accepted connection so that
/// connections can run concurrently.
pub struct Server<H: MessageHandler> {
    config: ServerConfig,
    handler: H,
}

impl<H: MessageHandler> Server<H> {
    /// Construct a new server with the given configuration and message handler.
    #[must_use]
    pub const fn new(config: ServerConfig, handler: H) -> Self {
        Self { config, handler }
    }

    /// Bind to a TCP socket and serve connections until the process exits.
    ///
    /// Each accepted connection is handled in a dedicated tokio task.
    ///
    /// # Errors
    ///
    /// Returns an error if the listener's address can't be read. Failing to accept
    /// a connection doesn't stop the server.
    pub async fn serve_tcp(self, listener: TcpListener) -> Result<()> {
        let config = Arc::new(self.config);
        info!(addr = ?listener.local_addr()?, protocol = ?config.protocol, "listening (TCP)");
        loop {
            let Some((stream, peer_addr)) = accepted(listener.accept().await).await else {
                continue;
            };
            let config = Arc::clone(&config);
            let handler = self.handler.clone();
            tokio::spawn(async move {
                info!(%peer_addr, "accepted connection");
                if let Err(e) = Self::run_session(config, handler, stream).await {
                    error!(%peer_addr, error = %e, "session error");
                }
            });
        }
    }

    /// Bind to a Unix domain socket and serve connections.
    ///
    /// # Errors
    ///
    /// Doesn't currently return. Failing to accept a connection doesn't stop the
    /// server.
    pub async fn serve_unix(self, listener: UnixListener) -> Result<()> {
        let config = Arc::new(self.config);
        info!(protocol = ?config.protocol, "listening (Unix socket)");
        loop {
            let Some((stream, _)) = accepted(listener.accept().await).await else {
                continue;
            };
            let config = Arc::clone(&config);
            let handler = self.handler.clone();
            tokio::spawn(async move {
                if let Err(e) = Self::run_session(config, handler, stream).await {
                    error!(error = %e, "session error");
                }
            });
        }
    }

    /// Drive a single session to completion over an async stream.
    ///
    /// `S` must implement both `AsyncRead` and `AsyncWrite` (satisfied by
    /// `TcpStream` and `UnixStream`).
    pub(crate) async fn run_session<S: ReadWriteStream>(
        config: Arc<ServerConfig>,
        handler: H,
        stream: S,
    ) -> Result<()> {
        let mut session = Session::new(&config.hostname, handler);
        session.protocol = config.protocol;
        let mut framed = Framed::new(stream, CommandCodec::new());

        // RFC 2033 §4: server sends 220 greeting immediately after connection.
        framed.send(session.greeting()).await?;

        loop {
            if let Some(frame) = framed.next().await {
                let line = frame?;

                let cmd = match Command::parse(&line) {
                    Ok(c) => c,
                    Err(e) => {
                        warn!(error = %e, "bad command from client");
                        let reply = match e {
                            Error::BadParameter(_) => Reply::parameter_error(),
                            _ => Reply::syntax_error(),
                        };
                        framed.send(reply).await?;
                        continue;
                    }
                };

                let is_data = matches!(cmd, Command::Data);

                let reply = match session.handle_command(cmd).await {
                    Ok(r) => r,
                    Err(Error::OutOfSequence(msg)) => {
                        warn!("out of sequence: {msg}");
                        framed.send(Reply::bad_sequence()).await?;
                        continue;
                    }
                    Err(e) => return Err(e),
                };

                let done = reply.code == ReplyCode::SERVICE_CLOSING;
                framed.send(reply).await?;
                if done {
                    return Ok(());
                }

                if is_data {
                    framed = Self::receive_body(framed, &mut session, &config).await?;
                }
            } else {
                return Ok(());
            }
        }
    }

    /// Switch to [`DataCodec`], read the message body, call [`Session::receive_data`],
    /// send the replies, then switch back to [`CommandCodec`].
    async fn receive_body<S: ReadWriteStream>(
        framed: Framed<S, CommandCodec>,
        session: &mut Session<H>,
        config: &ServerConfig,
    ) -> Result<Framed<S, CommandCodec>> {
        // Carry over buffered bytes so no data is lost between codec switches.
        let FramedParts {
            io,
            read_buf,
            write_buf,
            ..
        } = framed.into_parts();
        let mut data_parts = FramedParts::new(io, DataCodec::new(config.max_message_size));
        data_parts.read_buf = read_buf;
        data_parts.write_buf = write_buf;
        let mut data_framed = Framed::from_parts(data_parts);

        let data = match data_framed.next().await {
            None => {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "client closed connection during DATA",
                )));
            }
            Some(Err(e)) => return Err(e),
            Some(Ok(data)) => data,
        };

        let replies = match data {
            Data::Message(raw) => session.receive_data(raw).await?,
            Data::TooLarge => {
                warn!(
                    limit = config.max_message_size,
                    "rejecting oversized message"
                );
                session.reject_data(&Reply::new(
                    ReplyCode::STORAGE_EXCEEDED,
                    "5.3.4 Message exceeds maximum size",
                ))?
            }
        };

        // Switch back to CommandCodec, carrying over any buffered bytes.
        let FramedParts {
            io,
            read_buf,
            write_buf,
            ..
        } = data_framed.into_parts();
        let mut cmd_parts = FramedParts::new::<Reply>(io, CommandCodec::new());
        cmd_parts.read_buf = read_buf;
        cmd_parts.write_buf = write_buf;
        let mut cmd_framed = Framed::from_parts(cmd_parts);

        for reply in replies {
            cmd_framed.send(reply).await?;
        }

        Ok(cmd_framed)
    }
}

/// Unwrap a newly accepted connection. If there isn't one, waits until it is
/// worth trying again.
///
/// Errors here are about one connection (the client gave up before we got to it)
/// or are likely to pass (too many open files). A connection that can't be
/// accepted for the latter reason stays queued, so without the delay the server
/// would spin.
async fn accepted<T>(result: io::Result<T>) -> Option<T> {
    match result {
        Ok(connection) => Some(connection),
        Err(error) => {
            warn!(%error, "failed to accept connection");
            sleep(ACCEPT_RETRY_DELAY).await;
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
    use tokio::time::Instant;

    use super::{ACCEPT_RETRY_DELAY, ReadWriteStream, Server, ServerConfig, accepted};
    use crate::session::{Envelope, MessageHandler, RecipientResult};
    use crate::{Protocol, Reply, Result};
    use email_primitives::Message;

    const SESSION: &[u8] = b"HELO client\r\nQUIT\r\n";

    #[derive(Clone)]
    struct OkHandler;

    impl MessageHandler for OkHandler {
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

    /// Run a canned client script against a single session and return server output.
    ///
    /// Writes all `script` bytes upfront (they fit in the duplex buffer), runs
    /// the session to completion, then returns everything the server wrote.
    async fn run(script: &[u8]) -> String {
        run_with(ServerConfig::default(), script).await
    }

    async fn run_with(config: ServerConfig, script: &[u8]) -> String {
        let (mut client, server) = duplex(65536);
        let config = Arc::new(config);
        client
            .write_all(script)
            .await
            .expect("write script to duplex");
        // Drop write half by calling shutdown; the server sees EOF after QUIT.
        client.shutdown().await.expect("shutdown write");
        Server::<OkHandler>::run_session(config, OkHandler, server)
            .await
            .expect("session ok");
        let mut output = String::new();
        client
            .read_to_string(&mut output)
            .await
            .expect("read server output");
        output
    }

    /// Failing to accept a connection isn't fatal, but does cause a pause.
    #[tokio::test(start_paused = true)]
    async fn accept_failure_pauses() {
        let start = Instant::now();
        assert_eq!(accepted(Ok("connection")).await, Some("connection"));
        assert_eq!(start.elapsed(), Duration::ZERO);
        let failure = io::Error::other("too many open files");
        assert_eq!(accepted::<()>(Err(failure)).await, None);
        assert_eq!(start.elapsed(), ACCEPT_RETRY_DELAY);
    }

    /// The listeners keep going after their first client.
    #[tokio::test]
    async fn listeners_serve_repeatedly() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind TCP");
        let address = tcp.local_addr().expect("address");
        let dir = tempfile::tempdir().expect("directory");
        let socket = dir.path().join("lmtp.sock");
        let unix = UnixListener::bind(&socket).expect("bind Unix");
        let server = || Server::new(ServerConfig::default(), OkHandler);
        tokio::spawn(server().serve_tcp(tcp));
        tokio::spawn(server().serve_unix(unix));

        for _ in 0..2 {
            quit(TcpStream::connect(address).await.expect("connect TCP")).await;
            quit(UnixStream::connect(&socket).await.expect("connect Unix")).await;
        }
    }

    /// Say goodbye straight away, checking that the server does the same.
    async fn quit(mut stream: impl ReadWriteStream) {
        stream.write_all(b"QUIT\r\n").await.expect("send");
        stream.shutdown().await.expect("shutdown write");
        let mut output = String::new();
        stream.read_to_string(&mut output).await.expect("receive");
        assert!(output.starts_with("220 "), "got: {output:?}");
        assert!(output.contains("\r\n221 "), "got: {output:?}");
    }

    /// RFC 2033 §4: server sends 220 greeting on connect.
    #[tokio::test]
    async fn greeting_sent() {
        let out = run(b"QUIT\r\n").await;
        assert!(
            out.starts_with("220 "),
            "expected 220 greeting, got: {out:?}"
        );
    }

    /// LHLO is accepted with 250.
    #[tokio::test]
    async fn lhlo_accepted() {
        let out = run(b"LHLO client.example.com\r\nQUIT\r\n").await;
        assert!(out.contains("250 "), "expected 250 for LHLO, got: {out:?}");
    }

    /// QUIT sends 221 and ends the session.
    #[tokio::test]
    async fn quit_closes() {
        let out = run(b"QUIT\r\n").await;
        assert!(out.contains("221 "), "expected 221 for QUIT, got: {out:?}");
    }

    /// Unknown verb gets 500, then QUIT still works (RFC 5321 §4.2.5).
    #[tokio::test]
    async fn syntax_error_recovery() {
        let out = run(b"GARBAGE here\r\nQUIT\r\n").await;
        assert!(
            out.contains("500 "),
            "expected 500 for bad verb, got: {out:?}"
        );
        assert!(
            out.contains("221 "),
            "expected 221 after recovery, got: {out:?}"
        );
    }

    /// RFC 1870 §6.3 and RFC 2033 §4.2: an oversized message is refused, for every
    /// recipient if it's LMTP, and the session carries on.
    #[tokio::test]
    async fn oversized_message_refused() {
        for (protocol, hello, expected) in [
            (Protocol::Lmtp, "LHLO", vec!["354", "552", "552"]),
            (Protocol::Smtp, "EHLO", vec!["354", "552"]),
        ] {
            let config = ServerConfig {
                max_message_size: 20,
                protocol,
                ..ServerConfig::default()
            };
            let script = format!(
                "{hello} client\r\nMAIL FROM:<a@example.com>\r\n\
                 RCPT TO:<b@example.com>\r\nRCPT TO:<c@example.com>\r\nDATA\r\n\
                 Subject: too long\r\n\r\nHi\r\n.\r\nMAIL FROM:<>\r\nQUIT\r\n"
            );
            let out = run_with(config, script.as_bytes()).await;
            let codes: Vec<_> = out
                .lines()
                .map(|line| &line[..3])
                .skip_while(|code| *code != "354")
                .collect();
            assert_eq!(codes, [expected, vec!["250", "221"]].concat(), "got {out}");
        }
    }

    /// `XFORWARD_README`: 501 for bad syntax, and 503 before `LHLO` or during a
    /// transaction.
    #[tokio::test]
    async fn xforward_replies() {
        let out = run(b"XFORWARD HELO=a\r\nLHLO client.example.com\r\n\
                        XFORWARD ADDR=a\r\nXFORWARD ADDR=192.0.2.1\r\n\
                        MAIL FROM:<>\r\nXFORWARD HELO=a\r\nQUIT\r\n")
        .await;
        assert!(
            out.contains("\r\n250 XFORWARD NAME ADDR PORT PROTO HELO IDENT SOURCE\r\n"),
            "expected the extension to be announced, got: {out:?}"
        );
        let codes: Vec<_> = out
            .lines()
            .filter(|line| line.as_bytes()[3] == b' ')
            .map(|line| &line[..3])
            .collect();
        assert_eq!(
            codes,
            ["220", "503", "250", "501", "250", "250", "503", "221"]
        );
    }

    /// The conversation that Postfix has with an `smtpd_proxy_filter`: two
    /// recipients, but only one reply to the message.
    #[tokio::test]
    async fn smtp_transaction() {
        let config = ServerConfig {
            protocol: Protocol::Smtp,
            ..ServerConfig::default()
        };
        let script = b"EHLO mx.example.com\r\n\
                       XFORWARD ADDR=192.0.2.1 HELO=client.example.org\r\n\
                       MAIL FROM:<a@example.org> SIZE=15 BODY=8BITMIME\r\n\
                       RCPT TO:<b@example.com> ORCPT=rfc822;b@example.com\r\n\
                       RCPT TO:<c@example.com>\r\n\
                       DATA\r\n\
                       Subject: test\r\n\
                       \r\n\
                       .\r\n\
                       QUIT\r\n";
        let out = run_with(config, script).await;
        let codes: Vec<_> = out
            .lines()
            .filter(|line| line.as_bytes()[3] == b' ')
            .map(|line| &line[..3])
            .collect();
        assert_eq!(
            codes,
            [
                "220", "250", "250", "250", "250", "250", "354", "250", "221"
            ]
        );
    }

    /// The configured protocol is used over both kinds of socket.
    #[tokio::test]
    async fn listeners_speak_smtp() {
        let config = ServerConfig {
            protocol: Protocol::Smtp,
            ..ServerConfig::default()
        };
        let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind TCP");
        let address = tcp.local_addr().expect("address");
        let dir = tempfile::tempdir().expect("directory");
        let socket = dir.path().join("smtp.sock");
        let unix = UnixListener::bind(&socket).expect("bind Unix");
        tokio::spawn(Server::new(config.clone(), OkHandler).serve_tcp(tcp));
        tokio::spawn(Server::new(config, OkHandler).serve_unix(unix));

        let mut client = TcpStream::connect(address).await.expect("connect TCP");
        client.write_all(SESSION).await.expect("send");
        client.shutdown().await.expect("shutdown write");
        let mut tcp_replies = String::new();
        client.read_to_string(&mut tcp_replies).await.expect("read");

        let mut client = UnixStream::connect(&socket).await.expect("connect Unix");
        client.write_all(SESSION).await.expect("send");
        client.shutdown().await.expect("shutdown write");
        let mut unix_replies = String::new();
        client
            .read_to_string(&mut unix_replies)
            .await
            .expect("read");

        for replies in [tcp_replies, unix_replies] {
            assert!(replies.contains("\r\n250 localhost\r\n221 "), "{replies:?}");
        }
    }

    /// Full DATA transfer: LHLO → MAIL → RCPT → DATA → body → 250 per recipient.
    #[tokio::test]
    async fn full_data_transfer() {
        let script = b"LHLO client.example.com\r\n\
                       MAIL FROM:<sender@example.com>\r\n\
                       RCPT TO:<rcpt@example.com>\r\n\
                       DATA\r\n\
                       Subject: test\r\n\
                       \r\n\
                       body text\r\n\
                       .\r\n\
                       QUIT\r\n";
        let out = run(script).await;
        assert!(
            out.contains("354 "),
            "expected 354 start-data, got: {out:?}"
        );
        assert!(
            out.matches("250 ").count() >= 2,
            "expected ≥2 250 replies (LHLO+MAIL+RCPT+DATA), got: {out:?}"
        );
        assert!(out.contains("221 "), "expected 221 for QUIT, got: {out:?}");
    }
}
