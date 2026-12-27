//! What the fuzz target needs to reach, which is otherwise private.

use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::session::MessageHandler;
use crate::{Result, Server, ServerConfig};

/// Serve one connection, as [`Server`] does each one that it accepts.
///
/// # Errors
///
/// Returns whatever ended the session early.
pub async fn connection<H, S>(config: ServerConfig, handler: H, stream: S) -> Result<()>
where
    H: MessageHandler,
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    Server::<H>::run_session(Arc::new(config), handler, stream).await
}
