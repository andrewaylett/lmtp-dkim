use super::default_max_message_size;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

/// Miscellaneous server settings.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct ServerSettings {
    /// Server hostname to announce in LMTP `220` greetings.
    ///
    /// Defaults to the system hostname.
    #[serde(default)]
    pub hostname: Option<String>,

    /// Maximum accepted message size in bytes.
    ///
    /// Defaults to 50 MiB.
    #[serde(default = "default_max_message_size")]
    pub max_message_size: usize,

    /// Address and port of the DNS server to get keys from.
    ///
    /// Defaults to the system's.
    #[serde(default)]
    pub dns_server: Option<SocketAddr>,
}

impl ServerSettings {
    /// The configured hostname, or else the system's.
    pub(crate) fn hostname(&self) -> String {
        self.hostname
            .clone()
            .unwrap_or_else(|| gethostname::gethostname().to_string_lossy().into_owned())
    }
}

impl Default for ServerSettings {
    fn default() -> Self {
        Self {
            hostname: None,
            max_message_size: default_max_message_size(),
            dns_server: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ServerSettings;

    /// The system's hostname is only used if none is configured.
    #[test]
    fn hostname() {
        let mut settings = ServerSettings::default();
        assert_ne!(settings.hostname(), "");
        settings.hostname = Some("mx.example.com".to_owned());
        assert_eq!(settings.hostname(), "mx.example.com");
    }
}
