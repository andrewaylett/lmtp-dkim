//! LMTP client command types.
//!
//! LMTP reuses the SMTP command set (RFC 5321) with one substitution:
//! `LHLO` replaces `EHLO`/`HELO`. We parse all three, and it's up to the
//! [session](crate::session) to refuse those that aren't part of its protocol.
//!
//! # Commands
//!
//! | Command | RFC ref | Description |
//! |---------|---------|-------------|
//! | `LHLO`  | RFC 2033 §4.1 | Opening greeting, replaces EHLO |
//! | `EHLO`, `HELO` | RFC 5321 §4.1.1.1 | The same for SMTP, `HELO` being without extensions |
//! | `MAIL`  | RFC 5321 §4.1.1.2 | Begin transaction, set reverse-path |
//! | `RCPT`  | RFC 5321 §4.1.1.3 | Add a recipient |
//! | `DATA`  | RFC 5321 §4.1.1.4 | Begin message transfer |
//! | `RSET`  | RFC 5321 §4.1.1.5 | Abort current transaction |
//! | `NOOP`  | RFC 5321 §4.1.1.9 | No-op, keep connection alive |
//! | `VRFY`  | RFC 5321 §4.1.1.6 | Verify an address (may be stubbed) |
//! | `QUIT`  | RFC 5321 §4.1.1.10 | Close connection |
//! | `XFORWARD` | [`xforward`] | Describe the original client |
//!
//! # Parameters
//!
//! `MAIL FROM` and `RCPT TO` accept optional ESMTP parameters after the
//! address (RFC 5321 section 4.1.2). Parameters are key=value pairs or bare
//! keywords. Recognised parameters include `SIZE=<n>` and `BODY=8BITMIME`.

use std::fmt;

use crate::xforward::{self, Attribute};
use crate::{Error, Path, Result};

/// A parsed LMTP client command.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `LHLO <domain>`
    ///
    /// The client identifies itself with its domain. The server responds with
    /// its hostname and a list of supported extensions, one per line, using
    /// `250-` continuation lines and a final `250 ` line.
    Lhlo {
        /// The domain or address literal the client claims to be.
        client_domain: String,
    },

    /// `EHLO <domain>`
    ///
    /// The SMTP equivalent of `LHLO` (RFC 5321 section 4.1.1.1).
    Ehlo {
        /// The domain the client claims to be.
        client_domain: String,
    },

    /// `HELO <domain>`
    ///
    /// Like `EHLO`, but from a client that doesn't know about extensions.
    Helo {
        /// The domain the client claims to be.
        client_domain: String,
    },

    /// `MAIL FROM:<reverse-path> [SP mail-parameters]`
    ///
    /// Begins a new mail transaction. The reverse-path is where delivery
    /// failure notifications should be sent; it may be `<>` for bounces.
    ///
    /// Common parameters (RFC 5321 section 4.1.2, RFC 1870, RFC 6152):
    /// - `SIZE=<n>` – estimated message size in bytes.
    /// - `BODY=7BIT | 8BITMIME | BINARYMIME` – message body encoding.
    Mail {
        /// The sender's reverse-path.
        from: Path,
        /// Optional ESMTP mail parameters.
        parameters: Vec<MailParam>,
    },

    /// `RCPT TO:<forward-path> [SP rcpt-parameters]`
    ///
    /// Adds a recipient. Multiple `RCPT TO` commands may be issued before
    /// `DATA`. Each recipient will receive an individual response after `DATA`
    /// is completed (the key LMTP difference from SMTP).
    Rcpt {
        /// The recipient address.
        to: Path,
        /// Optional ESMTP recipient parameters.
        parameters: Vec<RcptParam>,
    },

    /// `DATA`
    ///
    /// Signals the start of the message transfer. The server responds with
    /// `354` and the client sends the message body terminated by `\r\n.\r\n`.
    /// Dot-stuffing applies: any line beginning with `.` has an extra `.`
    /// prepended by the sender (RFC 5321 section 4.5.2).
    Data,

    /// `RSET`
    ///
    /// Aborts the current transaction and resets the session to the
    /// post-`LHLO` (Greeted) state.
    Rset,

    /// `NOOP [<string>]`
    ///
    /// No operation; the server responds `250 OK`. Useful for keepalive.
    Noop,

    /// `VRFY <string>`
    ///
    /// Asks the server to verify an address. Servers are permitted to return
    /// `252` ("Cannot VRFY user, but will accept message") without actually
    /// verifying (RFC 5321 section 7.3).
    Vrfy {
        /// The address or name to verify.
        query: String,
    },

    /// `QUIT`
    ///
    /// Requests graceful shutdown. The server responds `221` and closes the
    /// connection.
    Quit,

    /// `XFORWARD 1*(SP <name>=<value>)`
    ///
    /// Describes the client that the next message originally came from. See
    /// [`xforward`].
    Xforward {
        /// The attributes given.
        attributes: Vec<Attribute>,
    },
}

impl Command {
    /// Parse a single LMTP command line.
    ///
    /// The input should be a single line without the terminating CRLF.
    ///
    /// # Errors
    ///
    /// Returns [`Error::BadCommand`] if the line cannot be parsed as a
    /// valid LMTP command, or [`Error::BadParameter`] if the command is known
    /// but its parameters are malformed.
    pub fn parse(line: &str) -> Result<Self> {
        let bad = || Error::BadCommand(line.to_owned());
        let bad_parameter = || Error::BadParameter(line.to_owned());

        // Split verb from rest; verb is case-insensitive (RFC 5321 §2.4).
        let (verb, rest) = match line.find(|c: char| c.is_ascii_whitespace()) {
            Some(i) => (&line[..i], line[i..].trim_start()),
            None => (line, ""),
        };

        match verb.to_ascii_uppercase().as_str() {
            "LHLO" => {
                let client_domain = parse_domain(rest).ok_or_else(bad)?;
                Ok(Self::Lhlo { client_domain })
            }
            "EHLO" => {
                let client_domain = parse_domain(rest).ok_or_else(bad)?;
                Ok(Self::Ehlo { client_domain })
            }
            "HELO" => {
                let client_domain = parse_domain(rest).ok_or_else(bad)?;
                Ok(Self::Helo { client_domain })
            }
            "MAIL" => {
                // RFC 5321 §4.1.1.2: MAIL FROM:<reverse-path> [SP params]
                let rest = rest.strip_prefix_ci("FROM:").ok_or_else(bad)?;
                let (from, param_str) = Path::parse(rest.trim_start()).ok_or_else(bad_parameter)?;
                let parameters = parse_mail_params(param_str);
                Ok(Self::Mail { from, parameters })
            }
            "RCPT" => {
                // RFC 5321 §4.1.1.3: RCPT TO:<forward-path> [SP params]
                let rest = rest.strip_prefix_ci("TO:").ok_or_else(bad)?;
                let (to, param_str) = Path::parse(rest.trim_start())
                    .filter(|(to, _)| !to.is_null())
                    .ok_or_else(bad_parameter)?;
                let parameters = parse_rcpt_params(param_str);
                Ok(Self::Rcpt { to, parameters })
            }
            "DATA" => Ok(Self::Data),
            "RSET" => Ok(Self::Rset),
            "NOOP" => Ok(Self::Noop),
            "VRFY" => Ok(Self::Vrfy {
                query: rest.to_owned(),
            }),
            "QUIT" => Ok(Self::Quit),
            "XFORWARD" => {
                let attributes = xforward::parse(rest).ok_or_else(bad_parameter)?;
                Ok(Self::Xforward { attributes })
            }
            _ => Err(bad()),
        }
    }
}

impl fmt::Display for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lhlo { client_domain } => write!(f, "LHLO {client_domain}"),
            Self::Ehlo { client_domain } => write!(f, "EHLO {client_domain}"),
            Self::Helo { client_domain } => write!(f, "HELO {client_domain}"),
            Self::Mail { from, parameters } => {
                write!(f, "MAIL FROM:{from}")?;
                parameters.iter().try_for_each(|p| write!(f, " {p}"))
            }
            Self::Rcpt { to, parameters } => {
                write!(f, "RCPT TO:{to}")?;
                parameters.iter().try_for_each(|p| write!(f, " {p}"))
            }
            Self::Data => f.write_str("DATA"),
            Self::Rset => f.write_str("RSET"),
            Self::Noop => f.write_str("NOOP"),
            Self::Vrfy { query } => write!(f, "VRFY {query}"),
            Self::Quit => f.write_str("QUIT"),
            Self::Xforward { .. } => f.write_str("XFORWARD"),
        }
    }
}

/// An ESMTP parameter for the `MAIL FROM` command.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MailParam {
    /// `SIZE=<n>` – estimated message size in octets (RFC 1870).
    Size(u64),
    /// `BODY=7BIT` – 7-bit clean body (default).
    Body7Bit,
    /// `BODY=8BITMIME` – 8-bit body; server must advertise `8BITMIME`
    /// (RFC 6152).
    Body8BitMime,
    /// An unrecognised parameter preserved verbatim.
    Unknown(String),
}

impl fmt::Display for MailParam {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Size(size) => write!(f, "SIZE={size}"),
            Self::Body7Bit => f.write_str("BODY=7BIT"),
            Self::Body8BitMime => f.write_str("BODY=8BITMIME"),
            Self::Unknown(parameter) => f.write_str(parameter),
        }
    }
}

/// An ESMTP parameter for the `RCPT TO` command.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RcptParam {
    /// An unrecognised parameter preserved verbatim.
    Unknown(String),
}

impl fmt::Display for RcptParam {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown(parameter) => f.write_str(parameter),
        }
    }
}

// ── Helpers ───────────────────────────────────────────────────────────

trait StripPrefixCi {
    fn strip_prefix_ci(&self, prefix: &str) -> Option<&str>;
}

impl StripPrefixCi for str {
    fn strip_prefix_ci(&self, prefix: &str) -> Option<&str> {
        let head = self.get(..prefix.len())?;
        head.eq_ignore_ascii_case(prefix)
            .then(|| &self[prefix.len()..])
    }
}

/// The extension that defines a parameter for `MAIL` or `RCPT`, if we know it.
///
/// Sending the parameter to a server without the extension is an error.
pub(crate) fn defining_extension(parameter: &str) -> Option<&'static str> {
    let (keyword, _) = parameter.split_once('=').unwrap_or((parameter, ""));
    match keyword.to_ascii_uppercase().as_str() {
        // RFC 3461
        "RET" | "ENVID" | "NOTIFY" | "ORCPT" => Some("DSN"),
        // RFC 4954
        "AUTH" => Some("AUTH"),
        // RFC 6531
        "SMTPUTF8" => Some("SMTPUTF8"),
        _ => None,
    }
}

/// Parse the domain or address literal that a client introduces itself by.
///
/// We only record this, so it doesn't matter whether it's a valid domain.
fn parse_domain(s: &str) -> Option<String> {
    let domain = s.trim_end();
    let valid = !domain.is_empty() && !domain.contains(|c: char| c.is_control() || c == ' ');
    valid.then(|| domain.to_owned())
}

/// Parse ESMTP parameters from the remainder after the path (RFC 5321 §4.1.2).
fn parse_mail_params(s: &str) -> Vec<MailParam> {
    s.split_ascii_whitespace()
        .filter(|p| !p.is_empty())
        .map(|p| {
            if let Some(n) = p.strip_prefix_ci("SIZE=") {
                n.parse::<u64>()
                    .map_or_else(|_| MailParam::Unknown(p.to_owned()), MailParam::Size)
            } else if p.eq_ignore_ascii_case("BODY=7BIT") {
                MailParam::Body7Bit
            } else if p.eq_ignore_ascii_case("BODY=8BITMIME") {
                MailParam::Body8BitMime
            } else {
                MailParam::Unknown(p.to_owned())
            }
        })
        .collect()
}

fn parse_rcpt_params(s: &str) -> Vec<RcptParam> {
    s.split_ascii_whitespace()
        .filter(|p| !p.is_empty())
        .map(|p| RcptParam::Unknown(p.to_owned()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Command, MailParam};
    use crate::Error;

    /// RFC 2033 §4.1: LHLO identifies the client.
    /// A character that straddles the end of the keyword is a syntax error, not
    /// a panic.
    #[test]
    fn non_ascii_in_place_of_the_path_keyword() {
        for line in [
            "MAIL FROM\u{e9}",
            "MAIL FR\u{20ac}:<>",
            "RCPT TO\u{e9}<a@b>",
        ] {
            Command::parse(line).expect_err("bad keyword");
        }
    }

    #[test]
    fn parse_lhlo() {
        let cmd = Command::parse("LHLO example.com").expect("valid LHLO");
        assert!(matches!(cmd, Command::Lhlo { .. }));
    }

    /// Case-insensitivity: verb may be lowercase (RFC 5321 §2.4).
    #[test]
    fn parse_lhlo_lowercase() {
        let cmd = Command::parse("lhlo example.com").expect("lowercase lhlo");
        assert!(matches!(cmd, Command::Lhlo { .. }));
    }

    /// RFC 5321 §4.1.1.2: MAIL FROM with an address or the null reverse-path.
    /// Some clients add a space that shouldn't be there.
    #[test]
    fn parse_mail_from() {
        for path in ["<>", "<user@example.com>", " <user@example.com>"] {
            let command = Command::parse(&format!("MAIL FROM:{path}")).expect(path);
            let Command::Mail { from, .. } = command else {
                unreachable!("MAIL FROM always produces the Mail variant");
            };
            assert_eq!(from.to_string(), path.trim_start());
        }
        let error = Command::parse("MAIL FROM:").expect_err("no path");
        assert!(matches!(error, Error::BadParameter(_)), "got {error:?}");
    }

    /// RFC 1870: SIZE parameter is parsed and converted to u64.
    #[test]
    fn parse_mail_from_size_param() {
        let cmd = Command::parse("MAIL FROM:<user@example.com> SIZE=12345").expect("size param");
        let Command::Mail { parameters, .. } = cmd else {
            unreachable!("MAIL FROM:<> always produces the Mail variant");
        };
        assert!(parameters.contains(&MailParam::Size(12345)));
    }

    /// Parameters are written as they were read, whether we know them or not.
    #[test]
    fn parameters_written() {
        for line in [
            "MAIL FROM:<> SIZE=1 BODY=7BIT",
            "MAIL FROM:<a@example.com> BODY=8BITMIME RET=HDRS",
            "RCPT TO:<a@example.com> NOTIFY=NEVER ORCPT=rfc822;b@example.com",
        ] {
            assert_eq!(Command::parse(line).expect(line).to_string(), line);
        }
    }

    /// RFC 5321 §4.1.1.3: RCPT TO with a forward-path.
    #[test]
    fn parse_rcpt_to() {
        let cmd = Command::parse("RCPT TO:<user@example.com>").expect("rcpt to");
        assert!(matches!(cmd, Command::Rcpt { .. }));
    }

    /// RFC 5321 §4.1.1.3: a recipient can't be the null path.
    #[test]
    fn parse_rcpt_to_null_rejected() {
        let error = Command::parse("RCPT TO:<>").expect_err("null path");
        assert!(matches!(error, Error::BadParameter(_)), "got {error:?}");
    }

    /// RFC 5321 §4.1.3: a client without a name gives its address.
    #[test]
    fn parse_hello_names() {
        for name in ["[192.0.2.1]", "[IPv6:2001:db8::1]", "foo_bar"] {
            let command = Command::parse(&format!("LHLO {name}")).expect(name);
            assert_eq!(command.to_string(), format!("LHLO {name}"));
        }
        for bad in ["", "a b", "a\rb"] {
            Command::parse(&format!("LHLO {bad}")).expect_err(bad);
        }
    }

    /// RFC 5321 §4.1.1.4: DATA requires no arguments.
    #[test]
    fn parse_data() {
        assert!(matches!(
            Command::parse("DATA").expect("data"),
            Command::Data
        ));
    }

    /// RFC 5321 §4.1.1.5: RSET requires no arguments.
    #[test]
    fn parse_rset() {
        assert!(matches!(
            Command::parse("RSET").expect("rset"),
            Command::Rset
        ));
    }

    /// RFC 5321 §4.1.1.10: QUIT requires no arguments.
    #[test]
    fn parse_quit() {
        assert!(matches!(
            Command::parse("QUIT").expect("quit"),
            Command::Quit
        ));
    }

    /// RFC 5321 §4.1.1.1: the domain is required.
    #[test]
    fn parse_smtp_hello() {
        for (line, helo) in [("EHLO example.com", false), ("HELO example.com", true)] {
            let command = Command::parse(line).expect("valid hello");
            assert_eq!(command.to_string(), line);
            assert_eq!(matches!(command, Command::Helo { .. }), helo);
            Command::parse(&line[..5]).expect_err("domain missing");
        }
    }

    /// Unknown verbs are rejected.
    #[test]
    fn parse_unknown_rejected() {
        Command::parse("FOOB example.com").expect_err("unknown verb rejected");
    }
}

#[cfg(test)]
mod verbs {
    use super::Command;

    /// RFC 5321 §4.1.1.6 and §4.1.1.9.
    #[test]
    fn noop_and_vrfy() {
        assert!(matches!(Command::parse("NOOP"), Ok(Command::Noop)));
        assert!(matches!(
            Command::parse("VRFY alice"),
            Ok(Command::Vrfy { query }) if query == "alice"
        ));
    }

    /// RFC 5321 §4.1.1.2 and §4.1.1.3: the keywords are not interchangeable.
    #[test]
    fn mail_and_rcpt_need_their_own_keyword() {
        Command::parse("MAIL XXXX:<a@example.com>").expect_err("wrong keyword");
        Command::parse("RCPT XX:<a@example.com>").expect_err("wrong keyword");
    }
}
