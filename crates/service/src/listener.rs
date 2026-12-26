//! Listening for connections, shared by both pipelines.

use std::fs::Permissions;
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;

use anyhow::Context;
use lmtp::server::{Server, ServerConfig};
use lmtp::session::MessageHandler;
use tokio::fs;
use tokio::net::{TcpListener, UnixListener, UnixStream};

use crate::config::{ListenConfig, ServerSettings};

/// Accept mail as configured and pass it to `handler`, until something fails.
pub(crate) async fn serve<H: MessageHandler>(
    listen: &ListenConfig,
    settings: &ServerSettings,
    handler: H,
) -> anyhow::Result<()> {
    let mut config = ServerConfig::default();
    config.hostname = settings.hostname();
    config.max_message_size = settings.max_message_size;
    match listen {
        ListenConfig::UnixSocket { socket, mode } => {
            let listener = bind_unix(socket, *mode)
                .await
                .with_context(|| format!("listening on {}", socket.display()))?;
            Server::new(config, handler).serve_unix(listener).await?;
        }
        ListenConfig::Tcp {
            host,
            port,
            protocol,
        } => {
            config.protocol = (*protocol).into();
            let listener = TcpListener::bind((host.as_str(), *port))
                .await
                .with_context(|| format!("listening on {host}:{port}"))?;
            Server::new(config, handler).serve_tcp(listener).await?;
        }
    }
    Ok(())
}

async fn bind_unix(socket: &Path, mode: u32) -> io::Result<UnixListener> {
    // A previous run leaves its socket behind, and binding would fail. Only
    // remove it if nothing is listening, as it might belong to another instance.
    if fs::symlink_metadata(socket)
        .await
        .is_ok_and(|m| m.file_type().is_socket())
        && UnixStream::connect(socket)
            .await
            .is_err_and(|e| e.kind() == io::ErrorKind::ConnectionRefused)
    {
        fs::remove_file(socket).await?;
    }
    let listener = UnixListener::bind(socket)?;
    fs::set_permissions(socket, Permissions::from_mode(mode)).await?;
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::ErrorKind;
    use std::os::unix::fs::PermissionsExt;

    use tempfile::tempdir;

    use super::bind_unix;

    /// The socket gets the configured permissions, and one left behind by a
    /// previous run is replaced.
    #[tokio::test]
    async fn stale_socket_replaced() {
        let dir = tempdir().expect("temporary directory");
        let socket = dir.path().join("lmtp.sock");
        for mode in [0o600, 0o660] {
            // Dropping the listener leaves the socket file in place.
            bind_unix(&socket, mode).await.expect("bind");
            let permissions = fs::metadata(&socket).expect("socket").permissions();
            assert_eq!(permissions.mode() & 0o777, mode);
        }
    }

    /// A socket that is in use isn't taken from its owner.
    #[tokio::test]
    async fn live_socket_kept() {
        let dir = tempdir().expect("temporary directory");
        let socket = dir.path().join("lmtp.sock");
        let _listener = bind_unix(&socket, 0o600).await.expect("bind");
        let error = bind_unix(&socket, 0o600).await.expect_err("in use");
        assert_eq!(error.kind(), ErrorKind::AddrInUse);
    }

    /// Anything other than a socket is left alone.
    #[tokio::test]
    async fn other_files_kept() {
        let dir = tempdir().expect("temporary directory");
        let path = dir.path().join("lmtp.sock");
        fs::write(&path, "precious").expect("write");
        bind_unix(&path, 0o600).await.expect_err("in the way");
        assert_eq!(fs::read(&path).expect("read"), b"precious");
    }
}
