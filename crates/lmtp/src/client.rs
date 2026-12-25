//! Client side of LMTP and SMTP, for passing a message to the next hop.
//!
//! [`deliver`] performs one transaction over an already connected stream:
//!
//! ```text
//! 220 greeting ─▶ LHLO/EHLO ─▶ MAIL FROM ─▶ RCPT TO ×N ─▶ DATA ─▶ QUIT
//! ```
//!
//! The two protocols differ only in their greeting command and in what follows
//! the message: an LMTP server replies once for each accepted recipient (RFC
//! 2033 §4.2), while an SMTP server replies once for all of them.

use std::io;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use tokio_util::codec::Framed;
use tracing::debug;

use crate::codec::CommandCodec;
use crate::command::{Command, MailParam, defining_extension};
use crate::session::{Envelope, RecipientResult};
use crate::{Error, Origin, Protocol, Reply, ReplyCode, Result};
use email_primitives::Message;

/// How long to wait for most replies, and for the message to be sent (RFC 5321
/// §4.5.3.2).
const REPLY_TIMEOUT: Duration = Duration::from_mins(5);
/// How long to wait for a reply once the message has been sent. Giving up early
/// risks duplicate delivery (RFC 5321 §4.5.3.2.6).
const DELIVERY_TIMEOUT: Duration = Duration::from_mins(10);
/// How much of the message to send at a time, each with its own timeout.
const BLOCK_SIZE: usize = 0x1_0000;
/// Most lines accepted in one reply, to bound memory use.
const MAX_REPLY_LINES: usize = 100;

struct Connection<S> {
    framed: Framed<S, CommandCodec>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Connection<S> {
    /// Send a command and wait for the reply.
    async fn command(&mut self, line: &str) -> Result<Reply> {
        self.framed.send(line).await?;
        self.reply(REPLY_TIMEOUT).await
    }

    /// Read a reply, which may span several lines (RFC 5321 §4.2.1).
    async fn reply(&mut self, limit: Duration) -> Result<Reply> {
        timeout(limit, self.read_reply())
            .await
            .map_err(|elapsed| Error::Io(elapsed.into()))?
    }

    async fn read_reply(&mut self) -> Result<Reply> {
        let mut lines = Vec::new();
        while lines.len() < MAX_REPLY_LINES {
            let line = self
                .framed
                .next()
                .await
                .ok_or_else(|| Error::Io(io::ErrorKind::UnexpectedEof.into()))??;
            let (code, last, text) =
                parse_reply_line(&line).ok_or_else(|| malformed("malformed reply"))?;
            lines.push(text.to_owned());
            if last {
                return Ok(Reply::multi(code, lines));
            }
        }
        Err(malformed("reply has too many lines"))
    }

    /// Run the transaction, returning a reply for every recipient.
    async fn transaction(
        &mut self,
        protocol: Protocol,
        hostname: &str,
        envelope: &Envelope,
        message: &Message,
    ) -> Result<Vec<Reply>> {
        accept_session(self.reply(REPLY_TIMEOUT).await?)?;
        let hello = match protocol {
            Protocol::Lmtp => "LHLO",
            Protocol::Smtp => "EHLO",
        };
        let hello = accept_session(self.command(&format!("{hello} {hostname}")).await?)?;

        let data = message.to_bytes();
        let everyone = |reply: Reply| vec![reply; envelope.recipients.len()];
        if has_bare_cr_or_lf(&data) {
            return Ok(everyone(Reply::new(
                ReplyCode::TRANSACTION_FAILED,
                "5.6.0 Message contains bare CR or LF",
            )));
        }
        let mail = match mail_command(envelope, &data, &hello.lines) {
            Ok(mail) => mail,
            Err(reply) => return Ok(everyone(reply)),
        };
        self.forward_origin(&envelope.origin, &hello.lines).await?;
        let reply = self.command(&mail).await?;
        if !reply.code.is_positive() {
            return Ok(everyone(refusal(reply)));
        }

        let mut replies = Vec::with_capacity(envelope.recipients.len());
        for to in &envelope.recipients {
            let parameters = to.parameters.iter().filter(|p| accepts(&hello.lines, p));
            let command = Command::Rcpt {
                to: to.path.clone(),
                parameters: parameters.cloned().collect(),
            };
            replies.push(settle(self.command(&command.to_string()).await?));
        }
        if envelope.all_or_none
            && let Some(refused) = Reply::first_refusal(&replies)
        {
            return Ok(everyone(refused.clone()));
        }
        // Those accepted so far still need a final reply.
        let pending: Vec<&mut Reply> = replies
            .iter_mut()
            .filter(|reply| reply.code.is_positive())
            .collect();
        if !pending.is_empty() {
            self.data(protocol, &data, pending).await?;
        }
        Ok(replies)
    }

    /// Tell the server where the message came from, if it wants to know. It's not
    /// worth refusing the message if that doesn't work.
    async fn forward_origin(&mut self, origin: &Origin, hello: &[String]) -> Result<()> {
        let Some(offered) = extension(hello, "XFORWARD") else {
            return Ok(());
        };
        for command in origin.commands(offered) {
            let reply = self.command(&command).await?;
            debug!(command, code = %reply.code, "told next hop about client");
        }
        Ok(())
    }

    /// Send the message, replacing each of `pending` with its final reply.
    async fn data(
        &mut self,
        protocol: Protocol,
        data: &[u8],
        pending: Vec<&mut Reply>,
    ) -> Result<()> {
        let reply = self.command(&Command::Data.to_string()).await?;
        if reply.code != ReplyCode::START_MAIL_INPUT {
            fill(pending, &refusal(reply));
            return Ok(());
        }
        self.send_message(data).await?;

        // Failing here is safe: nothing is known to have been delivered.
        let first = settle(self.reply(DELIVERY_TIMEOUT).await?);
        if protocol == Protocol::Smtp {
            fill(pending, &first);
            return Ok(());
        }

        let mut pending = pending.into_iter();
        fill(pending.next(), &first);
        while let Some(slot) = pending.next() {
            match self.reply(DELIVERY_TIMEOUT).await {
                Ok(reply) => *slot = settle(reply),
                // Earlier recipients already have their mail, and returning an
                // error would have it sent to them again.
                Err(error) => {
                    let reply = Reply::new(
                        ReplyCode::LOCAL_ERROR,
                        format!("4.4.2 Lost connection to next hop: {error}"),
                    );
                    *slot = reply.clone();
                    fill(pending.by_ref(), &reply);
                }
            }
        }
        Ok(())
    }

    /// Send the message and the terminating dot.
    async fn send_message(&mut self, data: &[u8]) -> Result<()> {
        // `Framed::send` always flushes, so nothing is buffered ahead of this.
        let stream = self.framed.get_mut();
        for block in dot_stuff(data).chunks(BLOCK_SIZE) {
            timeout(REPLY_TIMEOUT, stream.write_all(block))
                .await
                .map_err(|elapsed| Error::Io(elapsed.into()))??;
        }
        stream.flush().await?;
        Ok(())
    }
}

/// Deliver `message` to the recipients in `envelope`.
///
/// `hostname` is the name to give in the `LHLO` or `EHLO` command. The results
/// are the server's replies, one for each recipient in order.
///
/// # Errors
///
/// Returns [`Error::Rejected`] if the server refuses the session itself, and
/// [`Error::Io`] if the connection fails, times out or carries malformed
/// replies. In either case nothing is known to have been delivered. A failure
/// after some recipients have had their final reply is not an error: the rest
/// are given a transient failure.
pub async fn deliver<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    protocol: Protocol,
    hostname: &str,
    envelope: &Envelope,
    message: &Message,
) -> Result<Vec<RecipientResult>> {
    let mut connection = Connection {
        framed: Framed::new(stream, CommandCodec::new()),
    };
    let replies = connection
        .transaction(protocol, hostname, envelope, message)
        .await?;
    // The outcome is already settled, so a failure to say goodbye is harmless.
    let _ = connection.framed.send("QUIT").await;

    Ok(envelope
        .recipients
        .iter()
        .cloned()
        .zip(replies)
        .map(|(recipient, reply)| RecipientResult { recipient, reply })
        .collect())
}

/// Set each of `slots` to `reply`.
fn fill<'a>(slots: impl IntoIterator<Item = &'a mut Reply>, reply: &Reply) {
    for slot in slots {
        *slot = reply.clone();
    }
}

fn malformed(reason: &str) -> Error {
    Error::Io(io::Error::new(io::ErrorKind::InvalidData, reason))
}

/// Split a reply line into its code, whether it is the last line, and its text.
fn parse_reply_line(line: &str) -> Option<(ReplyCode, bool, &str)> {
    let (code, rest) = line.split_at_checked(3)?;
    if !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let code = code.parse().ok().filter(|code| (200..600).contains(code))?;
    let (last, text) = match rest.strip_prefix('-') {
        Some(text) => (false, text),
        // The space may be missing if there is no text (RFC 5321 §4.2).
        None if rest.is_empty() => (true, rest),
        None => (true, rest.strip_prefix(' ')?),
    };
    Some((ReplyCode::new(code), last, text))
}

/// Check that the server will talk to us at all. A refusal at this stage isn't
/// about the message, so it must not cause the message to be bounced.
fn accept_session(reply: Reply) -> Result<Reply> {
    if reply.code.is_positive() {
        Ok(reply)
    } else {
        Err(Error::Rejected(reply))
    }
}

/// The reply to pass on when a command has not succeeded. Anything other than a
/// failure code makes no sense, and must not be mistaken for success.
fn refusal(reply: Reply) -> Reply {
    if reply.code.is_transient() || reply.code.is_permanent() {
        reply
    } else {
        Reply::new(
            ReplyCode::LOCAL_ERROR,
            format!("4.5.0 Unexpected {} reply from next hop", reply.code),
        )
    }
}

/// The reply to pass on for a command that may have succeeded.
fn settle(reply: Reply) -> Reply {
    if reply.code.is_positive() {
        reply
    } else {
        refusal(reply)
    }
}

/// Look for an extension in the reply to `LHLO` or `EHLO`, returning its
/// parameters.
fn extension<'a>(hello: &'a [String], keyword: &str) -> Option<&'a str> {
    // The first line is the server's name, not an extension.
    hello.iter().skip(1).find_map(|line| {
        let (name, parameters) = line.split_once(' ').unwrap_or((line, ""));
        name.eq_ignore_ascii_case(keyword).then_some(parameters)
    })
}

/// Whether the server accepts a parameter for `MAIL` or `RCPT`. If we don't
/// know it, that's for the server to say.
fn accepts(hello: &[String], parameter: &impl ToString) -> bool {
    defining_extension(&parameter.to_string())
        .is_none_or(|keyword| extension(hello, keyword).is_some())
}

/// Build the `MAIL` command. Returns the refusal to pass on if the server
/// doesn't support something that the message can't do without.
///
/// Parameters that the server doesn't support are left out. They're requests
/// about delivery notifications, which it's better to ignore than to refuse the
/// message.
fn mail_command(
    envelope: &Envelope,
    data: &[u8],
    hello: &[String],
) -> std::result::Result<String, Reply> {
    let refused = |text| Err(Reply::new(ReplyCode::TRANSACTION_FAILED, text));
    let (mut parameters, unsupported): (Vec<_>, Vec<_>) = envelope
        .mail_params
        .iter()
        // The others describe the message as it was before we changed it.
        .filter(|parameter| matches!(parameter, MailParam::Unknown(_)))
        .cloned()
        .partition(|parameter| accepts(hello, parameter));
    // RFC 6531 §3.2
    if unsupported
        .iter()
        .any(|parameter| defining_extension(&parameter.to_string()) == Some("SMTPUTF8"))
    {
        return refused("5.6.7 Next hop does not support internationalised mail");
    }
    if !data.is_ascii() {
        // RFC 6152 §3
        if extension(hello, "8BITMIME").is_none() {
            return refused("5.6.3 Next hop does not support 8-bit messages");
        }
        parameters.push(MailParam::Body8BitMime);
    }
    if extension(hello, "SIZE").is_some() {
        parameters.push(MailParam::Size(data.len().try_into().unwrap_or(u64::MAX)));
    }
    let command = Command::Mail {
        from: envelope.sender.clone(),
        parameters,
    };
    Ok(command.to_string())
}

/// Whether any CR or LF is not part of a CRLF pair.
///
/// RFC 5321 §2.3.8 forbids sending these. Servers disagree about whether they
/// end a line, which would allow a second message to be smuggled inside this one.
fn has_bare_cr_or_lf(data: &[u8]) -> bool {
    let mut after_cr = false;
    for &b in data {
        if after_cr != (b == b'\n') {
            return true;
        }
        after_cr = b == b'\r';
    }
    after_cr
}

/// Escape lines that start with a dot, and add the terminator (RFC 5321 §4.5.2).
fn dot_stuff(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 5);
    for line in data.split_inclusive(|&b| b == b'\n') {
        if line.starts_with(b".") {
            out.push(b'.');
        }
        out.extend_from_slice(line);
    }
    if !data.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b".\r\n");
    out
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::{deliver, dot_stuff, has_bare_cr_or_lf, parse_reply_line};
    use crate::command::{MailParam, RcptParam};
    use crate::session::{Envelope, Recipient};
    use crate::{Command, Error, Path, Protocol, Result};
    use email_primitives::Message;

    const HELLO: &str = "220 relay ready\r\n250-relay\r\n250-SIZE 1000\r\n250 8bitmime\r\n";

    fn path(input: &str) -> Path {
        Path::parse(input).expect("path").0
    }

    fn envelope(recipients: &[&str]) -> Envelope {
        Envelope {
            client_domain: "client.example.com".to_owned(),
            sender: path("<alice@example.com>"),
            recipients: recipients
                .iter()
                .map(|recipient| Recipient {
                    path: path(recipient),
                    parameters: Vec::new(),
                })
                .collect(),
            mail_params: Vec::new(),
            origin: crate::Origin::default(),
            all_or_none: false,
        }
    }

    async fn run(
        protocol: Protocol,
        replies: &str,
        recipients: &[&str],
        body: &[u8],
    ) -> (Result<Vec<String>>, String) {
        converse(protocol, &envelope(recipients), replies, body).await
    }

    /// Run one transaction with a server that has already sent `replies` and
    /// then closed its side. Returns the replies for each recipient, and
    /// everything the client sent.
    async fn converse(
        protocol: Protocol,
        envelope: &Envelope,
        replies: &str,
        body: &[u8],
    ) -> (Result<Vec<String>>, String) {
        let (client, mut server) = duplex(0x1_0000);
        server.write_all(replies.as_bytes()).await.expect("write");
        server.shutdown().await.expect("shutdown");

        let raw = [b"Subject: x\r\n\r\n", body].concat();
        let message = Message::parse(&Bytes::from(raw)).expect("message");
        let result = deliver(client, protocol, "mx.example.com", envelope, &message)
            .await
            .map(|results| {
                results
                    .into_iter()
                    .map(|r| {
                        let recipient = r.recipient.path.to_string();
                        let recipient = recipient.trim_matches(['<', '>']);
                        format!("{recipient} {} {}", r.reply.code, r.reply.lines[0])
                    })
                    .collect()
            });
        let mut sent = Vec::new();
        server.read_to_end(&mut sent).await.expect("read");
        (result, String::from_utf8_lossy(&sent).into_owned())
    }

    /// RFC 5321 §3.3: a complete SMTP transaction, where the single final reply
    /// applies to every recipient.
    #[tokio::test]
    async fn smtp_transaction() {
        let replies =
            format!("{HELLO}250 OK\r\n250 OK\r\n250 OK\r\n354 Go\r\n250 Queued\r\n221 Bye\r\n");
        let (result, sent) = run(
            Protocol::Smtp,
            &replies,
            &["b@example.org", "c@example.org"],
            b".hi",
        )
        .await;
        assert_eq!(
            result.expect("delivered"),
            ["b@example.org 250 Queued", "c@example.org 250 Queued"]
        );
        assert_eq!(
            sent,
            "EHLO mx.example.com\r\n\
             MAIL FROM:<alice@example.com> SIZE=17\r\n\
             RCPT TO:<b@example.org>\r\n\
             RCPT TO:<c@example.org>\r\n\
             DATA\r\n\
             Subject: x\r\n\r\n..hi\r\n.\r\n\
             QUIT\r\n"
        );
    }

    /// RFC 2033 §4.2: LMTP replies once per accepted recipient, so a recipient
    /// refused earlier must not consume one.
    #[tokio::test]
    async fn lmtp_reply_per_accepted_recipient() {
        let replies = format!(
            "{HELLO}250 OK\r\n250 OK\r\n550 Unknown\r\n250 OK\r\n354 Go\r\n250 Stored\r\n452 Full\r\n"
        );
        let recipients = ["b@example.org", "c@example.org", "d@example.org"];
        let (result, sent) = run(Protocol::Lmtp, &replies, &recipients, b"hi\r\n").await;
        assert!(sent.starts_with("LHLO mx.example.com\r\n"));
        assert_eq!(
            result.expect("delivered"),
            [
                "b@example.org 250 Stored",
                "c@example.org 550 Unknown",
                "d@example.org 452 Full"
            ]
        );
    }

    /// `XFORWARD_README`: the next hop is told about the client between the hello
    /// and `MAIL`. The message is sent even if it doesn't like what it hears.
    #[tokio::test]
    async fn origin_forwarded() {
        let mut envelope = envelope(&["b@example.org"]);
        let command = Command::parse("XFORWARD ADDR=192.0.2.1 HELO=mail").expect("command");
        let Command::Xforward { attributes } = command else {
            unreachable!("XFORWARD always produces the Xforward variant");
        };
        envelope.origin.update(attributes);
        for (offered, expected) in [
            (
                "XFORWARD HELO ADDR",
                "XFORWARD ADDR=192.0.2.1\r\nXFORWARD HELO=mail\r\n",
            ),
            ("PIPELINING", ""),
        ] {
            let mut replies = format!("220 Hi\r\n250-relay\r\n250 {offered}\r\n");
            if !expected.is_empty() {
                replies.push_str("501 No\r\n250 OK\r\n");
            }
            replies.push_str("250 OK\r\n250 OK\r\n354 Go\r\n250 Queued\r\n");
            let (result, sent) = converse(Protocol::Smtp, &envelope, &replies, b"").await;
            assert_eq!(result.expect("delivered"), ["b@example.org 250 Queued"]);
            let expected = format!("EHLO mx.example.com\r\n{expected}MAIL ");
            assert!(sent.starts_with(&expected), "sent {sent:?}");
        }
    }

    /// If the message has to go to everyone or nobody, one refusal is enough to
    /// stop it from being sent.
    #[tokio::test]
    async fn all_or_none() {
        let recipients = ["b@example.org", "c@example.org", "d@example.org"];
        let mut envelope = envelope(&recipients);
        envelope.all_or_none = true;
        for (replies, expected) in [
            ("250 OK\r\n550 No\r\n450 Later\r\n", "450 Later"),
            ("250 OK\r\n550 No\r\n551 Moved\r\n", "550 No"),
            (
                "250 OK\r\n250 OK\r\n250 OK\r\n354 Go\r\n250 Queued\r\n",
                "250 Queued",
            ),
        ] {
            let replies = format!("{HELLO}250 OK\r\n{replies}");
            let (result, sent) = converse(Protocol::Smtp, &envelope, &replies, b"hi\r\n").await;
            assert_eq!(
                result.expect("replies"),
                recipients.map(|recipient| format!("{recipient} {expected}"))
            );
            assert_eq!(sent.contains("DATA"), expected.starts_with("250"), "{sent}");
        }
    }

    /// RFC 2033 §4.2: losing the connection part way through the final replies
    /// only affects the recipients who hadn't had theirs.
    #[tokio::test]
    async fn lmtp_connection_lost_between_replies() {
        let replies =
            format!("{HELLO}250 OK\r\n250 OK\r\n250 OK\r\n250 OK\r\n354 Go\r\n250 Stored\r\n");
        let recipients = ["b@example.org", "c@example.org", "d@example.org"];
        let (result, _) = run(Protocol::Lmtp, &replies, &recipients, b"hi\r\n").await;
        let result = result.expect("partly delivered");
        assert_eq!(result[0], "b@example.org 250 Stored");
        assert!(
            result[1].starts_with("c@example.org 451 "),
            "got {result:?}"
        );
        assert!(
            result[2].starts_with("d@example.org 451 "),
            "got {result:?}"
        );
    }

    /// Losing the connection before any final reply is an error.
    #[tokio::test]
    async fn connection_lost_before_final_reply() {
        let replies = format!("{HELLO}250 OK\r\n250 OK\r\n354 Go\r\n");
        for protocol in [Protocol::Lmtp, Protocol::Smtp] {
            let (result, _) = run(protocol, &replies, &["b@example.org"], b"hi\r\n").await;
            let error = result.expect_err("connection lost");
            assert!(matches!(error, Error::Io(_)), "got {error:?}");
        }
    }

    /// A server that never replies doesn't hold the transaction open for ever.
    #[tokio::test(start_paused = true)]
    async fn silent_server_times_out() {
        let (client, _server) = duplex(1024);
        let message = Message::parse(&Bytes::from_static(b"\r\n")).expect("message");
        let error = deliver(client, Protocol::Smtp, "mx", &envelope(&[]), &message)
            .await
            .expect_err("times out");
        assert!(
            matches!(&error, Error::Io(e) if e.kind() == std::io::ErrorKind::TimedOut),
            "got {error:?}"
        );
    }

    /// Refusing the session, even permanently, says nothing about the message.
    #[tokio::test]
    async fn session_refused() {
        for replies in ["554 Go away\r\n", "220 Hi\r\n550 Who?\r\n"] {
            let (result, _) = run(Protocol::Smtp, replies, &["b@example.org"], b"").await;
            let error = result.expect_err("refused");
            assert!(matches!(error, Error::Rejected(_)), "got {error:?}");
        }
    }

    /// Refusals of `MAIL`, of every `RCPT`, and of `DATA` are passed on, and the
    /// message isn't sent. A nonsensical reply counts as a transient failure.
    #[tokio::test]
    async fn refusals_passed_on() {
        for (replies, expected) in [
            ("552 Too big\r\n", "552 Too big"),
            (
                "354 What?\r\n",
                "451 4.5.0 Unexpected 354 reply from next hop",
            ),
            ("250 OK\r\n450 Later\r\n", "450 Later"),
            ("250 OK\r\n250 OK\r\n554 No\r\n", "554 No"),
            (
                "250 OK\r\n250 OK\r\n250 OK\r\n",
                "451 4.5.0 Unexpected 250 reply from next hop",
            ),
        ] {
            let replies = format!("{HELLO}{replies}");
            let (result, sent) = run(Protocol::Smtp, &replies, &["b@example.org"], b"").await;
            assert_eq!(
                result.expect("replies"),
                [format!("b@example.org {expected}")]
            );
            assert!(!sent.contains("Subject"), "message was sent: {sent:?}");
        }
    }

    /// RFC 6152 §3: 8-bit content is declared, and refused if the server doesn't
    /// support it. Converting it would break the signature.
    #[tokio::test]
    async fn eight_bit_content() {
        let ok = "250 OK\r\n250 OK\r\n354 Go\r\n250 Queued\r\n";
        let body = "caf\u{e9}\r\n".as_bytes();
        let (result, sent) = run(
            Protocol::Smtp,
            &format!("{HELLO}{ok}"),
            &["b@example.org"],
            body,
        )
        .await;
        assert_eq!(result.expect("delivered"), ["b@example.org 250 Queued"]);
        assert!(
            sent.contains("> BODY=8BITMIME SIZE=21\r\n"),
            "sent {sent:?}"
        );

        // The server's name is not an extension.
        let replies = format!("220 Hi\r\n250 8BITMIME\r\n{ok}");
        let (result, sent) = run(Protocol::Smtp, &replies, &["b@example.org"], body).await;
        let result = result.expect("replies");
        assert!(
            result[0].starts_with("b@example.org 554 5.6.3 "),
            "got {result:?}"
        );
        assert!(!sent.contains("MAIL"), "sent {sent:?}");
    }

    /// Parameters are passed on if the server supports the extension that they
    /// come from, or if we don't know which that is. The message's own size and
    /// type replace what we were told about it.
    #[tokio::test]
    async fn parameters_forwarded() {
        let mut envelope = envelope(&["b@example.org"]);
        envelope.mail_params = vec![
            MailParam::Size(1),
            MailParam::Body8BitMime,
            MailParam::Body7Bit,
            MailParam::Unknown("ret=HDRS".to_owned()),
            MailParam::Unknown("ENVID=x".to_owned()),
            MailParam::Unknown("AUTH=<>".to_owned()),
            MailParam::Unknown("X=1".to_owned()),
        ];
        envelope.recipients[0].parameters = ["NOTIFY=NEVER", "ORCPT=rfc822;b", "Y"]
            .map(|parameter| RcptParam::Unknown(parameter.to_owned()))
            .to_vec();
        for (offered, mail, rcpt) in [
            ("8BITMIME", "X=1", "Y"),
            ("AUTH PLAIN", "AUTH=<> X=1", "Y"),
            (
                "DSN",
                "ret=HDRS ENVID=x X=1",
                "NOTIFY=NEVER ORCPT=rfc822;b Y",
            ),
        ] {
            let replies = format!(
                "220 Hi\r\n250-relay\r\n250 {offered}\r\n\
                 250 OK\r\n250 OK\r\n354 Go\r\n250 Queued\r\n"
            );
            let (result, sent) = converse(Protocol::Smtp, &envelope, &replies, b"").await;
            assert_eq!(result.expect("delivered"), ["b@example.org 250 Queued"]);
            let expected = format!(
                "\r\nMAIL FROM:<alice@example.com> {mail}\r\nRCPT TO:<b@example.org> {rcpt}\r\n"
            );
            assert!(sent.contains(&expected), "sent {sent:?}");
        }
    }

    /// RFC 6531 §3.2: internationalised mail is refused if the server doesn't
    /// support it.
    #[tokio::test]
    async fn internationalised_mail() {
        let mut envelope = envelope(&["\u{e9}@example.org"]);
        envelope.mail_params = vec![MailParam::Unknown("smtputf8".to_owned())];
        let (result, sent) = converse(Protocol::Smtp, &envelope, HELLO, b"").await;
        let result = result.expect("replies");
        assert!(result[0].contains(" 554 5.6.7 "), "got {result:?}");
        assert!(!sent.contains("MAIL"), "sent {sent:?}");

        let replies = "220 Hi\r\n250-relay\r\n250 SMTPUTF8\r\n\
                       250 OK\r\n250 OK\r\n354 Go\r\n250 Queued\r\n";
        let (result, sent) = converse(Protocol::Smtp, &envelope, replies, b"").await;
        assert_eq!(
            result.expect("delivered"),
            ["\u{e9}@example.org 250 Queued"]
        );
        assert!(sent.contains("> smtputf8\r\n"), "sent {sent:?}");
    }

    /// RFC 5321 §2.3.8: bare CR and LF are never sent.
    #[tokio::test]
    async fn bare_line_endings_refused() {
        let (result, sent) = run(Protocol::Smtp, HELLO, &["b@example.org"], b"a\n.\r\nb").await;
        let result = result.expect("replies");
        assert!(
            result[0].starts_with("b@example.org 554 5.6.0 "),
            "got {result:?}"
        );
        assert!(!sent.contains("MAIL"), "sent {sent:?}");
    }

    #[test]
    fn bare_line_ending_detection() {
        for clean in [&b""[..], b"a", b"a\r\n\r\nb\r\n"] {
            assert!(!has_bare_cr_or_lf(clean), "{clean:?}");
        }
        for bare in [&b"\n"[..], b"a\nb", b"a\rb", b"a\r", b"\r\r\n", b"\r\n\n"] {
            assert!(has_bare_cr_or_lf(bare), "{bare:?}");
        }
    }

    /// RFC 5321 §4.5.2: every line starting with a dot gains another.
    #[test]
    fn dot_stuffing() {
        assert_eq!(
            dot_stuff(b".\r\na.\r\n..b\r\n"),
            b"..\r\na.\r\n...b\r\n.\r\n"
        );
        assert_eq!(dot_stuff(b"a"), b"a\r\n.\r\n");
    }

    /// RFC 5321 §4.2: reply line syntax.
    #[test]
    fn reply_lines() {
        let parse =
            |line| parse_reply_line(line).map(|(code, last, text)| (code.as_u16(), last, text));
        assert_eq!(parse("250-SIZE"), Some((250, false, "SIZE")));
        assert_eq!(parse("599 a b"), Some((599, true, "a b")));
        assert_eq!(parse("200"), Some((200, true, "")));
        for bad in [
            "",
            "25",
            "250x",
            "+25 x",
            "199 x",
            "600 x",
            "abc x",
            "2\u{e9}0 x",
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }

    /// A reply that goes on too long is abandoned.
    #[tokio::test]
    async fn endless_reply() {
        let replies = "220-Hi\r\n".repeat(100) + "220 Hi\r\n";
        let (result, _) = run(Protocol::Smtp, &replies, &["b@example.org"], b"").await;
        let error = result.expect_err("too long");
        assert!(error.to_string().contains("too many lines"), "got {error}");
    }
}
