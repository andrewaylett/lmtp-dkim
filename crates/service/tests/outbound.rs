//! Runs the real binary in outbound mode, between a client and a stand-in relay.

#[cfg(test)]
mod outbound {
    use std::fs;
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::thread::{JoinHandle, sleep, spawn};
    use std::time::{Duration, Instant};

    use tempfile::{TempDir, tempdir};

    /// The Ed25519 key from RFC 8463 appendix A.2.
    const KEY: &str = "-----BEGIN PRIVATE KEY-----\n\
        MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g\n\
        -----END PRIVATE KEY-----\n";

    const DKIM: &str = "[[dkim]]\n\
        domain = 'Example.com'\n\
        selector = 'sel'\n\
        key_file = 'key.pem'\n\
        signed_headers = ['from', 'from', 'subject']\n\
        expiry_secs = 600\n";

    const ACCEPT: &str = "220 Hi\r\n250 relay\r\n250 OK\r\n250 OK\r\n250 OK\r\n354 Go\r\n";

    /// The service, which is stopped when this is dropped.
    struct Service {
        child: Child,
        dir: TempDir,
    }

    impl Service {
        fn start(dir: TempDir, downstream: &str, dkim: &str) -> Self {
            let child = command(dir.path(), downstream, dkim)
                .spawn()
                .expect("start service");
            Self { child, dir }
        }

        /// Send a message to two recipients, returning the reply for each.
        fn send(&self, message: &str) -> Vec<String> {
            let mut stream = connect(&self.dir.path().join("in.sock"));
            write!(
                stream,
                "LHLO client\r\nMAIL FROM:<alice@example.com>\r\n\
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

    fn command(dir: &Path, downstream: &str, dkim: &str) -> Command {
        fs::write(dir.join("key.pem"), KEY).expect("write key");
        let config = format!(
            "mode = 'outbound'\n[listen]\nsocket = 'in.sock'\n\
             [server]\nhostname = 'mx.example.com'\n[downstream]\n{downstream}\n{dkim}"
        );
        fs::write(dir.join("config.toml"), config).expect("write config");
        let mut command = Command::new(env!("CARGO_BIN_EXE_lmtp-dkim"));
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
    fn converse(mut stream: impl Read + Write, replies: &str) -> String {
        stream.write_all(replies.as_bytes()).expect("reply");
        let mut received = String::new();
        stream.read_to_string(&mut received).expect("receive");
        received
    }

    /// Start a relay for one connection. Returns its configuration too.
    fn smtp_relay(last_reply: &str) -> (String, JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind relay");
        let port = listener.local_addr().expect("relay address").port();
        let replies = format!("{ACCEPT}{last_reply}\r\n221 Bye\r\n");
        let relay = spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            converse(stream, &replies)
        });
        (format!("host = '127.0.0.1'\nport = {port}"), relay)
    }

    /// Pass a message through the service, returning what reaches the relay.
    fn forward(message: &str) -> String {
        let (downstream, relay) = smtp_relay("250 Queued");
        let service = Service::start(tempdir().expect("directory"), &downstream, DKIM);
        assert_eq!(service.send(message), ["250 Queued", "250 Queued"]);
        let received = relay.join().expect("relay");
        let (_, data) = received.split_once("DATA\r\n").expect("DATA sent");
        data.to_owned()
    }

    /// Mail from a configured domain is signed as configured, and otherwise
    /// passed on untouched.
    #[test]
    fn signs_and_forwards() {
        let message = "From: Alice <alice@example.com>\r\nSubject: Hi\r\n\r\nHello\r\n..dot";
        let received = forward(message);
        let (signature, rest) = received
            .split_once("\r\nFrom:")
            .expect("original header follows");
        assert_eq!(
            format!("From:{rest}"),
            format!("{message}\r\n.\r\nQUIT\r\n")
        );

        let signature = signature.replace("\r\n", "");
        let tags = signature
            .strip_prefix("DKIM-Signature:")
            .expect("signature comes first");
        let tag = |name: &str| {
            tags.split(';')
                .filter_map(|tag| tag.trim().split_once('='))
                .find_map(|(tag, value)| (tag == name).then_some(value))
                .unwrap_or("missing")
        };
        assert_eq!(tag("d"), "example.com");
        assert_eq!(tag("s"), "sel");
        assert_eq!(tag("a"), "ed25519-sha256");
        assert_eq!(tag("h"), "from:from:subject");
        let time = |name| tag(name).parse::<u64>().expect("a time");
        let lifetime = time("x") - time("t");
        assert!((599..=600).contains(&lifetime), "expires after {lifetime}s");
    }

    /// With several authors, the first one that has a key is used.
    #[test]
    fn signs_for_any_author() {
        let received = forward("From: bob@example.org, alice@example.com\r\n\r\nHi");
        assert!(received.starts_with("DKIM-Signature:"), "got {received}");
    }

    /// Mail that can't be signed is still forwarded.
    #[test]
    fn forwards_unsigned() {
        for header in [
            "From: bob@example.org",
            "From: nonsense",
            "Subject: No author",
        ] {
            let received = forward(&format!("{header}\r\n\r\nHi"));
            assert!(received.starts_with(header), "got {received}");
        }
    }

    /// RFC 2033 §4.2: a Unix socket speaks LMTP, and each recipient's own reply
    /// is passed back.
    #[test]
    fn lmtp_replies_passed_back() {
        let dir = tempdir().expect("directory");
        let listener = UnixListener::bind(dir.path().join("out.sock")).expect("bind");
        let relay = spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            converse(
                stream,
                &format!("{ACCEPT}250 Stored\r\n552 Full\r\n221 Bye\r\n"),
            )
        });
        let service = Service::start(dir, "socket = 'out.sock'", DKIM);
        assert_eq!(
            service.send("From: a@example.com\r\n\r\nHi"),
            ["250 Stored", "552 Full"]
        );
        let received = relay.join().expect("relay");
        assert!(
            received.starts_with("LHLO mx.example.com\r\n"),
            "got {received}"
        );
    }

    /// A TCP next hop speaks SMTP unless configured otherwise.
    #[test]
    fn tcp_protocol() {
        for (protocol, greeting) in [("", "EHLO"), ("protocol = 'lmtp'", "LHLO")] {
            let (downstream, relay) = smtp_relay("250 Queued\r\n250 Queued");
            let service = Service::start(
                tempdir().expect("directory"),
                &format!("{downstream}\n{protocol}"),
                DKIM,
            );
            service.send("From: a@example.com\r\n\r\nHi");
            let received = relay.join().expect("relay");
            assert!(
                received.starts_with(&format!("{greeting} mx.example.com\r\n")),
                "got {received}"
            );
        }
    }

    /// If the relay is down, the client is asked to try again later.
    #[test]
    fn relay_down() {
        let service = Service::start(
            tempdir().expect("directory"),
            "socket = 'missing.sock'",
            DKIM,
        );
        let reply = "451 4.4.1 Next hop unavailable";
        assert_eq!(
            service.send("From: a@example.com\r\n\r\nHi"),
            [reply, reply]
        );
    }

    /// The service can listen on TCP too.
    #[test]
    fn listens_on_tcp() {
        // Hold a port and then release it, so that it's likely to be free.
        let port = TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("free port")
            .port();
        let dir = tempdir().expect("directory");
        let mut command = command(dir.path(), "socket = 'missing.sock'", DKIM);
        let path = dir.path().join("config.toml");
        let config = fs::read_to_string(&path).expect("read config");
        let listen = format!("host = '127.0.0.1'\nport = {port}");
        fs::write(&path, config.replace("socket = 'in.sock'", &listen)).expect("write config");
        let service = Service {
            child: command.spawn().expect("start service"),
            dir,
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut stream = loop {
            match std::net::TcpStream::connect(("127.0.0.1", port)) {
                Ok(stream) => break stream,
                Err(e) => assert!(Instant::now() < deadline, "service not ready: {e}"),
            }
            sleep(Duration::from_millis(10));
        };
        stream.write_all(b"QUIT\r\n").expect("send");
        stream.shutdown(Shutdown::Write).expect("shutdown");
        let mut greeting = String::new();
        stream.read_to_string(&mut greeting).expect("read");
        assert!(
            greeting.starts_with("220 mx.example.com "),
            "got {greeting}"
        );
        drop(service);
    }

    /// Mistakes in the signing configuration are reported at startup, not when
    /// mail arrives.
    #[test]
    fn bad_configuration() {
        for (dkim, problem) in [
            (format!("{DKIM}{DKIM}"), "more than one DKIM configuration"),
            (DKIM.replace("key.pem", "none.pem"), "loading key none.pem"),
            (DKIM.replace("'from', ", ""), "must include \"from\""),
            (DKIM.replace("Example.com", "-"), "DKIM configuration for -"),
        ] {
            let dir = tempdir().expect("directory");
            // Were it to start anyway, this would stop it from listening.
            fs::create_dir(dir.path().join("in.sock")).expect("obstruct socket");
            let output = command(dir.path(), "socket = 'out.sock'", &dkim)
                .stdout(Stdio::null())
                .output()
                .expect("run service");
            assert!(!output.status.success(), "should fail: {problem}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains(problem), "expected {problem}, got {stderr}");
        }
    }
}
