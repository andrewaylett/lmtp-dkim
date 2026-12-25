//! Inbound mail processing: validate and ARC-seal.
//!
//! # Pipeline
//!
//! 1. Verify the DKIM signatures.
//! 2. Validate the ARC chain, if there is one.
//! 3. Collect the results of any other checks made by the MTA that sent us the
//!    message, such as SPF and DMARC, and delete its `Authentication-Results`.
//! 4. Add our own `Authentication-Results`, with the results of all the above.
//! 5. Add an ARC set, unless the chain can't have any more.
//! 6. Forward the message downstream, and pass back its reply for each
//!    recipient.
//!
//! # SPF and DMARC
//!
//! SPF depends on the address of the client that sent the message to our MTA,
//! which LMTP doesn't tell us, and DMARC depends on SPF. So it's for the MTA to
//! check those. Its results are only believed if they carry a trusted
//! `authserv-id` (RFC 8601 §5).
//!
//! # Error handling
//!
//! Failed checks are recorded but never stop a message from being delivered.
//! What to do about them is up to the next hop. A message that can't be sealed
//! is delivered without a seal.

mod handler;

use anyhow::Context;

use crate::config::Config;
use crate::downstream::DownstreamClient;
use crate::listener::serve;
use handler::InboundHandler;

/// Run the inbound LMTP server.
pub(crate) async fn run(config: Config) -> anyhow::Result<()> {
    let arc = config.arc.context("no [arc] configuration")?;
    let downstream = DownstreamClient::new(config.downstream, config.server.hostname());
    let handler = InboundHandler::new(arc, config.server.dns_server, downstream)
        .context("ARC configuration")?;
    serve(&config.listen, &config.server, handler).await
}
