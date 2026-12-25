//! Delivery to the next hop, shared by both pipelines.

use std::io;
use std::time::Duration;

use email_primitives::Message;
use lmtp::Protocol;
use lmtp::client::deliver;
use lmtp::session::{Envelope, RecipientResult};
use lmtp::{Reply, ReplyCode};
use tokio::net::{TcpStream, UnixStream};
use tokio::time::timeout;
use tracing::{error, info};

use crate::config::DownstreamConfig;

/// How long to wait for a connection. Some hosts drop packets rather than refuse
/// them, and the client upstream is waiting too.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Client for the configured next hop. Makes a new connection for each message.
pub(crate) struct DownstreamClient {
    config: DownstreamConfig,
    hostname: String,
}

impl DownstreamClient {
    /// `hostname` is the name to introduce ourselves by.
    pub(crate) const fn new(config: DownstreamConfig, hostname: String) -> Self {
        Self { config, hostname }
    }

    /// Forward a message, returning one result for each recipient in `envelope`.
    pub(crate) async fn forward(
        &self,
        envelope: &Envelope,
        message: &Message,
    ) -> Vec<RecipientResult> {
        match self.deliver(envelope, message).await {
            Ok(results) => {
                info!(
                    sender = %envelope.sender,
                    recipients = results.len(),
                    accepted = results.iter().filter(|r| r.reply.code.is_positive()).count(),
                    "message forwarded"
                );
                results
            }
            Err(error) => {
                error!(%error, "delivery to next hop failed");
                defer(envelope, "4.4.1 Next hop unavailable")
            }
        }
    }

    async fn deliver(
        &self,
        envelope: &Envelope,
        message: &Message,
    ) -> lmtp::Result<Vec<RecipientResult>> {
        match &self.config {
            DownstreamConfig::UnixSocket { socket } => {
                let stream = connect(UnixStream::connect(socket)).await?;
                deliver(stream, Protocol::Lmtp, &self.hostname, envelope, message).await
            }
            DownstreamConfig::Tcp {
                host,
                port,
                protocol,
            } => {
                let stream = connect(TcpStream::connect((host.as_str(), *port))).await?;
                let protocol = (*protocol).into();
                deliver(stream, protocol, &self.hostname, envelope, message).await
            }
        }
    }
}

async fn connect<S>(attempt: impl Future<Output = io::Result<S>>) -> io::Result<S> {
    timeout(CONNECT_TIMEOUT, attempt).await?
}

/// Ask the client to try again later for every recipient.
pub(crate) fn defer(envelope: &Envelope, reason: &str) -> Vec<RecipientResult> {
    envelope
        .recipients
        .iter()
        .map(|recipient| {
            RecipientResult::new(
                recipient.clone(),
                Reply::new(ReplyCode::LOCAL_ERROR, reason),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::connect;

    /// A next hop that never answers doesn't hold up the client for ever.
    #[tokio::test(start_paused = true)]
    async fn connection_times_out() {
        let error = connect(std::future::pending::<io::Result<()>>())
            .await
            .expect_err("times out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
}
