//! Inbound mail processing: validate and ARC-seal.
//!
//! # Pipeline
//!
//! 1. Verify the DKIM signatures.
//! 2. Validate the ARC chain, if there is one.
//! 3. Check SPF for the client that sent the message to our MTA.
//! 4. Collect the results of any other checks that the MTA made, such as DMARC,
//!    and delete its `Authentication-Results`.
//! 5. Add our own `Authentication-Results`, with the results of all the above.
//! 6. Add an ARC set, unless the chain can't have any more.
//! 7. Forward the message downstream, and pass back its reply for each
//!    recipient.
//!
//! # SPF
//!
//! SPF depends on the address of the client that sent the message to our MTA,
//! which it can tell us with `XFORWARD` (see [`lmtp::xforward`]). The addresses
//! in `MAIL FROM` and `HELO` both get a result.
//!
//! Without the client's address there's nothing to check, so there's no result
//! of our own. A result from the MTA is passed on instead if there is one.
//!
//! # Results from the MTA
//!
//! These are only believed if they carry a trusted `authserv-id` (RFC 8601 §5).
//! We don't check DMARC, so they're the only source of results for that.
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
