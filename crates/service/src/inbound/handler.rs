use std::net::SocketAddr;
use std::sync::Arc as StdArc;

use anyhow::{Context, ensure};
use arc::{ArcSigner, ChainValidator};
use dkim::dns::DkimResolver;
use dkim::key::PrivateKey;
use dkim::{SignRequest, VerificationResult, Verifier};
use email_primitives::{
    AuthenticationResults, Domain, Header, HeaderName, HeaderValue, Headers, Message, MethodResult,
};
use lmtp::session::{Envelope, MessageHandler, RecipientResult};
use tracing::{info, warn};

use crate::config::ArcConfig;
use crate::downstream::DownstreamClient;

/// LMTP [`MessageHandler`] for the inbound pipeline.
#[derive(Clone)]
pub(crate) struct InboundHandler {
    inner: StdArc<InboundHandlerInner>,
}

struct InboundHandlerInner {
    dkim_verifier: Verifier,
    arc_validator: ChainValidator,
    arc_signer: ArcSigner,
    downstream: DownstreamClient,
    authserv_id: String,
    trusted_authserv_ids: Vec<String>,
}

impl InboundHandler {
    /// Load the key, and set up everything else that messages will need.
    pub(crate) fn new(
        config: ArcConfig,
        dns_server: Option<SocketAddr>,
        downstream: DownstreamClient,
    ) -> anyhow::Result<Self> {
        let resolver =
            || dns_server.map_or_else(DkimResolver::from_system_conf, DkimResolver::with_server);
        ensure!(
            config
                .signed_headers
                .iter()
                .any(|name| name.eq_ignore_ascii_case("from")),
            "signed_headers must include \"from\""
        );
        let key = PrivateKey::from_pem_file(&config.key_file)
            .with_context(|| format!("loading key {}", config.key_file.display()))?;
        let mut request = SignRequest::new(Domain::parse(&config.domain)?, config.selector);
        request.signed_headers = config.signed_headers;
        Ok(Self {
            inner: StdArc::new(InboundHandlerInner {
                dkim_verifier: Verifier::new(resolver()?),
                arc_validator: ChainValidator::new(resolver()?),
                arc_signer: ArcSigner::new(key, request)?,
                downstream,
                trusted_authserv_ids: config
                    .trusted_authserv_ids
                    .unwrap_or_else(|| vec![config.authserv_id.clone()]),
                authserv_id: config.authserv_id,
            }),
        })
    }
}

impl MessageHandler for InboundHandler {
    async fn handle(
        &self,
        envelope: Envelope,
        message: Message,
    ) -> lmtp::Result<Vec<RecipientResult>> {
        let processed = self.inner.process(message).await?;
        Ok(self.inner.downstream.forward(&envelope, &processed).await)
    }
}

impl InboundHandlerInner {
    /// Check a message and record the results in it.
    async fn process(&self, message: Message) -> lmtp::Result<Message> {
        let (signatures, chain) = tokio::join!(
            self.dkim_verifier.verify(&message),
            self.arc_validator.validate(&message)
        );

        let mut results = AuthenticationResults::new(&self.authserv_id);
        results
            .results
            .extend(signatures.iter().map(VerificationResult::to_method_result));
        results.results.push(chain.to_method_result());
        let (reported, others) = self.take_reported(&message.headers);
        results.results.extend(reported);
        info!(%results, "message checked");

        let mut headers = Headers::new();
        headers.push(Header::new(
            HeaderName::new("Authentication-Results")?,
            HeaderValue::new(format!(" {results}"))?,
        ));
        for header in others {
            headers.push(header);
        }
        let message = Message::new(headers, message.body);

        if chain.next_instance.is_none() {
            info!("ARC chain can't be extended, forwarding unsealed");
            return Ok(message);
        }
        match self.arc_signer.seal(&message, &chain, &results) {
            Ok(sealed) => Ok(sealed),
            Err(error) => {
                warn!(%error, "sealing failed, forwarding unsealed");
                Ok(message)
            }
        }
    }

    /// Separate the results that trusted servers have reported from the rest of
    /// the headers.
    ///
    /// The newest are at the top. If there are more results for the same method
    /// further down, they're ignored.
    fn take_reported(&self, headers: &Headers) -> (Vec<MethodResult>, Vec<Header>) {
        let mut reported: Vec<MethodResult> = Vec::new();
        let mut others = Vec::new();
        for header in headers.iter() {
            if !header
                .name
                .as_str()
                .eq_ignore_ascii_case("Authentication-Results")
            {
                others.push(header.clone());
                continue;
            }
            match AuthenticationResults::parse(header.value.as_str()) {
                Ok(parsed) if self.trusts(&parsed.authserv_id) => {
                    let known: Vec<_> = reported.iter().map(|r| r.method.clone()).collect();
                    reported.extend(parsed.results.into_iter().filter(|result| {
                        // We check these ourselves.
                        !["dkim", "arc"].contains(&result.method.as_str())
                            && !known.contains(&result.method)
                    }));
                }
                // Not from us, but it mustn't look as if it is.
                Ok(parsed) if parsed.authserv_id.eq_ignore_ascii_case(&self.authserv_id) => {}
                Ok(_) => others.push(header.clone()),
                // Something less strict might take it to be from us.
                Err(error) => warn!(%error, "deleting header"),
            }
        }
        (reported, others)
    }

    fn trusts(&self, authserv_id: &str) -> bool {
        self.trusted_authserv_ids
            .iter()
            .any(|trusted| trusted.eq_ignore_ascii_case(authserv_id))
    }
}
