use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// The protocol to speak to a TCP server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum DownstreamProtocol {
    /// LMTP (RFC 2033).
    Lmtp,
    /// SMTP (RFC 5321).
    #[default]
    Smtp,
}

impl From<DownstreamProtocol> for lmtp::client::Protocol {
    fn from(protocol: DownstreamProtocol) -> Self {
        match protocol {
            DownstreamProtocol::Lmtp => Self::Lmtp,
            DownstreamProtocol::Smtp => Self::Smtp,
        }
    }
}

/// Where to deliver processed mail.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub(crate) enum DownstreamConfig {
    /// Deliver to a Unix-socket LMTP server (e.g. Dovecot).
    UnixSocket {
        /// Path to the downstream LMTP socket.
        socket: PathBuf,
    },
    /// Deliver to a TCP LMTP or SMTP server.
    Tcp {
        /// Hostname of the downstream server.
        host: String,
        /// Port (25 for SMTP, 24 for LMTP over TCP).
        port: u16,
        /// Which of the two it is. Defaults to SMTP.
        #[serde(default)]
        protocol: DownstreamProtocol,
    },
}
