use std::collections::HashMap;
use std::sync::Arc as StdArc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, ensure};
use dkim::key::PrivateKey;
use dkim::{SignRequest, Signer};
use email_primitives::{Domain, EmailAddress, HeaderName, Message};
use lmtp::session::{Envelope, MessageHandler, RecipientResult};
use lmtp::{Reply, ReplyCode};
use tracing::{error, info, warn};

use crate::config::DkimSigningConfig;
use crate::downstream::DownstreamClient;

/// LMTP [`MessageHandler`] for the outbound pipeline.
#[derive(Clone)]
pub(crate) struct OutboundHandler {
    inner: StdArc<OutboundHandlerInner>,
}

struct OutboundHandlerInner {
    /// Signers by `d=` domain.
    signers: HashMap<Domain, DomainSigner>,
    downstream: DownstreamClient,
}

/// A key and how to sign with it.
struct DomainSigner {
    signer: Signer,
    domain: Domain,
    config: DkimSigningConfig,
}

impl OutboundHandler {
    /// Load the key for each signing configuration.
    pub(crate) fn new(
        configs: Vec<DkimSigningConfig>,
        downstream: DownstreamClient,
    ) -> anyhow::Result<Self> {
        let mut signers = HashMap::new();
        for config in configs {
            let name = config.domain.clone();
            let signer = DomainSigner::load(config)
                .with_context(|| format!("DKIM configuration for {name}"))?;
            ensure!(
                signers.insert(signer.domain.clone(), signer).is_none(),
                "more than one DKIM configuration for {name}"
            );
        }
        Ok(Self {
            inner: StdArc::new(OutboundHandlerInner {
                signers,
                downstream,
            }),
        })
    }
}

impl MessageHandler for OutboundHandler {
    async fn handle(
        &self,
        envelope: Envelope,
        message: Message,
    ) -> lmtp::Result<Vec<RecipientResult>> {
        let signed = match self.inner.signer_for(&message) {
            Some(signer) => signer.sign(&message),
            None => Ok(message),
        };
        let signed = match signed {
            Ok(signed) => signed,
            Err(error) => {
                error!(%error, "signing failed");
                return Ok(defer(&envelope, "4.7.5 Could not sign message"));
            }
        };
        match self.inner.downstream.deliver(&envelope, &signed).await {
            Ok(results) => {
                info!(
                    sender = %envelope.sender,
                    recipients = results.len(),
                    accepted = results.iter().filter(|r| r.reply.code.is_positive()).count(),
                    "message forwarded"
                );
                Ok(results)
            }
            Err(error) => {
                error!(%error, "delivery to next hop failed");
                Ok(defer(&envelope, "4.4.1 Next hop unavailable"))
            }
        }
    }
}

impl OutboundHandlerInner {
    /// Choose the signer for the message's author. If there are several authors,
    /// it is the first with a signer.
    fn signer_for(&self, message: &Message) -> Option<&DomainSigner> {
        let authors = match authors(message) {
            Ok(authors) => authors,
            Err(error) => {
                warn!(%error, "can't read From header, forwarding unsigned");
                return None;
            }
        };
        let signer = authors
            .iter()
            .find_map(|author| self.signers.get(author.domain()));
        if signer.is_none() {
            let domains: Vec<_> = authors.iter().map(|a| a.domain().as_str()).collect();
            warn!(?domains, "no DKIM key for author, forwarding unsigned");
        }
        signer
    }
}

impl DomainSigner {
    fn load(config: DkimSigningConfig) -> anyhow::Result<Self> {
        ensure!(
            config
                .signed_headers
                .iter()
                .any(|name| name.eq_ignore_ascii_case("from")),
            "signed_headers must include \"from\""
        );
        let domain = Domain::parse(&config.domain)?;
        let key = PrivateKey::from_pem_file(&config.key_file)
            .with_context(|| format!("loading key {}", config.key_file.display()))?;
        let request = SignRequest::new(domain.clone(), config.selector.clone());
        Ok(Self {
            signer: Signer::new(key, request),
            domain,
            config,
        })
    }

    fn sign(&self, message: &Message) -> dkim::Result<Message> {
        let mut request = SignRequest::new(self.domain.clone(), self.config.selector.clone());
        request
            .signed_headers
            .clone_from(&self.config.signed_headers);
        request.expiry = self.config.expiry_secs.and_then(expires_in);
        self.signer.sign_with(message, &request)
    }
}

/// The Unix time `seconds` from now.
fn expires_in(seconds: u64) -> Option<u64> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    now.as_secs().checked_add(seconds)
}

/// The addresses in the `From:` header.
fn authors(message: &Message) -> email_primitives::Result<Vec<EmailAddress>> {
    message
        .headers
        .get_last(&HeaderName::new("From")?)
        .map_or_else(
            || Ok(Vec::new()),
            |from| EmailAddress::parse_list(from.value.as_str()),
        )
}

/// Ask the client to try again later for every recipient.
fn defer(envelope: &Envelope, reason: &str) -> Vec<RecipientResult> {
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
    use std::path::PathBuf;

    use bytes::Bytes;
    use lmtp::session::{MessageHandler, Session};
    use lmtp::{Command, ReplyCode};
    use tempfile::tempdir;

    use super::OutboundHandler;
    use crate::config::{DkimSigningConfig, DownstreamConfig};
    use crate::downstream::DownstreamClient;

    /// A message that should have been signed but couldn't be is deferred for
    /// every recipient. Sending it unsigned could have it rejected.
    #[tokio::test]
    async fn signing_failure_defers() {
        let dir = tempdir().expect("temporary directory");
        let key_file = dir.path().join("key.pem");
        std::fs::write(
            &key_file,
            "MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g",
        )
        .expect("write key");
        let config = DkimSigningConfig {
            domain: "example.com".to_owned(),
            selector: "sel".to_owned(),
            key_file,
            signed_headers: vec!["from".to_owned()],
            expiry_secs: None,
        };
        let downstream = DownstreamConfig::UnixSocket {
            socket: PathBuf::from("/nonexistent"),
        };
        let downstream = DownstreamClient::new(downstream, "mx.example.com".to_owned());
        let mut handler = OutboundHandler::new(vec![config], downstream).expect("handler");
        // Configuration that would fail is refused at startup, so break it now.
        let inner = std::sync::Arc::get_mut(&mut handler.inner).expect("sole owner");
        for signer in inner.signers.values_mut() {
            signer.config.signed_headers.clear();
        }

        let replies = send(handler, b"From: alice@example.com\r\n\r\n").await;
        assert_eq!(replies.len(), 2);
        for reply in replies {
            assert_eq!(reply.code, ReplyCode::LOCAL_ERROR);
            assert_eq!(reply.lines, ["4.7.5 Could not sign message"]);
        }
    }

    async fn send<H: MessageHandler>(handler: H, message: &'static [u8]) -> Vec<lmtp::Reply> {
        let mut session = Session::new("mx.example.com", handler);
        for line in [
            "LHLO client",
            "MAIL FROM:<alice@example.com>",
            "RCPT TO:<bob@example.org>",
            "RCPT TO:<carol@example.org>",
            "DATA",
        ] {
            let command = Command::parse(line).expect("command");
            session.handle_command(command).await.expect("accepted");
        }
        session
            .receive_data(Bytes::from_static(message))
            .await
            .expect("replies")
    }
}
