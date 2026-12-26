//! Runs the real binary, between a client and a stand-in relay.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command};
use std::thread::{JoinHandle, sleep, spawn};
use std::time::{Duration, Instant};

use tempfile::TempDir;

/// The Ed25519 key from RFC 8463 appendix A.2.
const KEY: &str = "-----BEGIN PRIVATE KEY-----\n\
    MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g\n\
    -----END PRIVATE KEY-----\n";

/// What a relay says when it is about to receive a message for two recipients.
pub(crate) const ACCEPT: &str = "220 Hi\r\n250 relay\r\n250 OK\r\n250 OK\r\n250 OK\r\n354 Go\r\n";

/// The usual start of a transaction.
pub(crate) const MAIL: &str = "MAIL FROM:<alice@example.com>";

/// The service, which is stopped when this is dropped.
pub(crate) struct Service {
    pub(crate) child: Child,
    pub(crate) dir: TempDir,
}

impl Service {
    pub(crate) fn start(dir: TempDir, mode: &str, downstream: &str, rest: &str) -> Self {
        let child = command(dir.path(), mode, downstream, rest)
            .spawn()
            .expect("start service");
        Self { child, dir }
    }

    /// Send a message to two recipients, returning the reply for each.
    ///
    /// The transaction starts with `commands`, which should end with `MAIL`.
    pub(crate) fn send(&self, commands: &str, message: &str) -> Vec<String> {
        let mut stream = connect(&self.dir.path().join("in.sock"));
        write!(
            stream,
            "LHLO client\r\n{commands}\r\n\
             RCPT TO:<bob@example.org>\r\nRCPT TO:<carol@example.org>\r\n\
             DATA\r\n{message}\r\n.\r\nQUIT\r\n"
        )
        .expect("send message");
        let mut replies = String::new();
        stream.read_to_string(&mut replies).expect("read replies");
        let (_, replies) = replies.split_once("\r\n354 ").expect("DATA accepted");
        let replies: Vec<_> = replies.lines().skip(1).map(ToOwned::to_owned).collect();
        assert_eq!(replies.len(), 3, "two recipients and QUIT: {replies:?}");
        replies.into_iter().take(2).collect()
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// How to start the service. `rest` is the part of its configuration that depends
/// on the mode.
pub(crate) fn command(dir: &Path, mode: &str, downstream: &str, rest: &str) -> Command {
    fs::write(dir.join("key.pem"), KEY).expect("write key");
    let config = format!(
        "mode = '{mode}'\n[listen]\nsocket = 'in.sock'\n\
         [downstream]\n{downstream}\n[server]\nhostname = 'mx.example.com'\n{rest}"
    );
    fs::write(dir.join("config.toml"), config).expect("write config");
    let mut command = Command::new(env!("CARGO_BIN_EXE_countersign"));
    command.args(["--config", "config.toml"]).current_dir(dir);
    command
}

/// Connect to the service once it is ready.
fn connect(socket: &Path) -> UnixStream {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match UnixStream::connect(socket) {
            Ok(stream) => return stream,
            Err(e) => assert!(Instant::now() < deadline, "service not ready: {e}"),
        }
        sleep(Duration::from_millis(10));
    }
}

/// Give `replies` to a client, returning everything that it sends.
pub(crate) fn converse(mut stream: impl Read + Write, replies: &str) -> String {
    stream.write_all(replies.as_bytes()).expect("reply");
    let mut received = String::new();
    stream.read_to_string(&mut received).expect("receive");
    received
}

/// Start a relay for one connection. Returns its configuration too.
pub(crate) fn smtp_relay(last_reply: &str) -> (String, JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind relay");
    let port = listener.local_addr().expect("relay address").port();
    let replies = format!("{ACCEPT}{last_reply}\r\n221 Bye\r\n");
    let relay = spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        converse(stream, &replies)
    });
    (format!("host = '127.0.0.1'\nport = {port}"), relay)
}
