//! Configuration schema for the `countersign` service.
//!
//! Configuration is loaded from a TOML file. The default path is
//! `/etc/countersign/config.toml`, overridden by the `--config` flag or the
//! `COUNTERSIGN_CONFIG` environment variable.
//!
//! # Minimal inbound config
//!
//! ```toml
//! mode = "inbound"
//!
//! [listen]
//! socket = "/run/countersign/inbound.sock"
//!
//! [downstream]
//! socket = "/run/dovecot/lmtp"
//!
//! [arc]
//! domain   = "example.com"
//! selector = "arc2024"
//! key_file = "/etc/countersign/arc.pem"
//! authserv_id = "mx.example.com"
//! ```
//!
//! # Minimal outbound config
//!
//! ```toml
//! mode = "outbound"
//!
//! [listen]
//! socket = "/run/countersign/outbound.sock"
//!
//! [downstream]
//! host = "relay.example.com"
//! port = 25
//!
//! [[dkim]]
//! domain   = "example.com"
//! selector = "dkim2024"
//! key_file = "/etc/countersign/dkim.pem"
//! ```

mod arc;
mod dkim_signing;
mod downstream;
mod protocol;
mod server_settings;

use std::path::{Path, PathBuf};

pub(crate) use arc::ArcConfig;
pub(crate) use dkim_signing::DkimSigningConfig;
pub(crate) use downstream::DownstreamConfig;
use protocol::MailProtocol;
use serde::{Deserialize, Serialize};
pub(crate) use server_settings::ServerSettings;

/// Top-level configuration.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Config {
    /// Operating mode.
    pub mode: Mode,

    /// Listener configuration.
    pub listen: ListenConfig,

    /// Downstream LMTP/SMTP delivery configuration.
    pub downstream: DownstreamConfig,

    /// ARC signing configuration (required for `inbound` mode).
    #[serde(default)]
    pub arc: Option<ArcConfig>,

    /// DKIM signing configurations (required for `outbound` mode; may have
    /// multiple entries for different domains).
    #[serde(default)]
    pub dkim: Vec<DkimSigningConfig>,

    /// Server settings.
    #[serde(default)]
    pub server: ServerSettings,
}

/// Operating mode of the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Mode {
    /// Accept mail from the Internet, validate, ARC-seal, and forward.
    Inbound,
    /// Accept mail from users, DKIM-sign, and forward.
    Outbound,
}

/// How and where to listen for incoming connections.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub(crate) enum ListenConfig {
    /// Listen on a Unix domain socket.
    UnixSocket {
        /// Path to the socket file.
        socket: PathBuf,
        /// Socket permissions (octal). Defaults to `0o600`.
        #[serde(default = "default_socket_mode")]
        mode: u32,
    },
    /// Listen on a TCP address.
    Tcp {
        /// Bind address, e.g. `"127.0.0.1"`.
        host: String,
        /// TCP port.
        port: u16,
        /// The protocol that clients speak. Defaults to LMTP.
        #[serde(default = "default_listen_protocol")]
        protocol: MailProtocol,
    },
}

impl Config {
    /// Load configuration from a TOML file.
    ///
    /// If `path` is `None`, tries `COUNTERSIGN_CONFIG` env var, then
    /// `/etc/countersign/config.toml`.
    pub(crate) fn load(path: Option<&Path>) -> anyhow::Result<Self> {
        let default_path = PathBuf::from("/etc/countersign/config.toml");
        let effective_path = path.unwrap_or(&default_path);
        let raw = std::fs::read_to_string(effective_path)?;
        let config: Self = toml::from_str(&raw)?;
        config.validate()?;
        Ok(config)
    }

    /// Validate that required fields for the chosen mode are present.
    pub(crate) fn validate(&self) -> anyhow::Result<()> {
        match self.mode {
            Mode::Inbound => {
                anyhow::ensure!(
                    self.arc.is_some(),
                    "inbound mode requires an [arc] configuration section"
                );
            }
            Mode::Outbound => {
                anyhow::ensure!(
                    !self.dkim.is_empty(),
                    "outbound mode requires at least one [[dkim]] configuration section"
                );
            }
        }
        Ok(())
    }
}

const fn default_listen_protocol() -> MailProtocol {
    MailProtocol::Lmtp
}

const fn default_socket_mode() -> u32 {
    0o600
}

const fn default_max_message_size() -> usize {
    50 * 1024 * 1024
}

fn default_signed_headers() -> Vec<String> {
    vec![
        "from".into(),
        "from".into(), // over-signing
        "to".into(),
        "to".into(), // over-signing
        "cc".into(),
        "subject".into(),
        "date".into(),
        "reply-to".into(),
        "message-id".into(),
        "content-type".into(),
        "mime-version".into(),
    ]
}

#[cfg(test)]
mod defaults {
    use super::{Config, ListenConfig};

    #[test]
    fn what_a_minimal_config_gets() {
        let config: Config = toml::from_str(
            "mode = 'outbound'\n\
             [listen]\ntype = 'unix'\nsocket = '/run/a.sock'\n\
             [downstream]\ntype = 'unix'\nsocket = '/run/b.sock'\n\
             [[dkim]]\ndomain = 'example.com'\nselector = 's'\nkey_file = '/k'\n",
        )
        .expect("minimal config");

        assert!(matches!(
            config.listen,
            ListenConfig::UnixSocket { mode: 0o600, .. }
        ));
        assert_eq!(config.server.max_message_size, 52_428_800);
        assert_eq!(
            config.dkim[0].signed_headers,
            [
                "from",
                "from",
                "to",
                "to",
                "cc",
                "subject",
                "date",
                "reply-to",
                "message-id",
                "content-type",
                "mime-version",
            ]
        );
    }
}
