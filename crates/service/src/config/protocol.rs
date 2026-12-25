use serde::{Deserialize, Serialize};

/// The protocol to speak over TCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum MailProtocol {
    /// LMTP (RFC 2033).
    Lmtp,
    /// SMTP (RFC 5321).
    Smtp,
}

impl From<MailProtocol> for lmtp::Protocol {
    fn from(protocol: MailProtocol) -> Self {
        match protocol {
            MailProtocol::Lmtp => Self::Lmtp,
            MailProtocol::Smtp => Self::Smtp,
        }
    }
}
