//! Runs the real binary as an SMTP content filter.

#[cfg(test)]
mod smtp {
    use std::fs;
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
    use std::process::{Child, Command};
    use std::thread::{sleep, spawn};
    use std::time::{Duration, Instant};

    use tempfile::tempdir;

    /// Stops the service when dropped.
    struct Service(Child);

    impl Drop for Service {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// Connect to the service once it is ready.
    fn connect(address: SocketAddr) -> TcpStream {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match TcpStream::connect(address) {
                Ok(stream) => return stream,
                Err(e) => assert!(Instant::now() < deadline, "service not ready: {e}"),
            }
            sleep(Duration::from_millis(10));
        }
    }

    /// Send a message to two recipients through the service. Returns the reply
    /// codes that the client sees, and what the next hop is sent when it gives
    /// `replies`.
    fn filter(replies: &str) -> (Vec<String>, String) {
        let next_hop = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind next hop");
        let next_hop_port = next_hop.local_addr().expect("address").port();
        // The service can't tell us which port it was given, so find a free one.
        let address = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|listener| listener.local_addr())
            .expect("free port");

        let dir = tempdir().expect("directory");
        fs::write(
            dir.path().join("key.pem"),
            "-----BEGIN PRIVATE KEY-----\n\
             MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g\n\
             -----END PRIVATE KEY-----\n",
        )
        .expect("write key");
        let config = format!(
            "mode = 'outbound'\n\
             [listen]\nhost = '127.0.0.1'\nport = {}\nprotocol = 'smtp'\n\
             [downstream]\nhost = '127.0.0.1'\nport = {next_hop_port}\n\
             [[dkim]]\ndomain = 'example.com'\nselector = 'sel'\nkey_file = 'key.pem'\n",
            address.port()
        );
        fs::write(dir.path().join("config.toml"), config).expect("write config");
        let child = Command::new(env!("CARGO_BIN_EXE_countersign"))
            .args(["--config", "config.toml"])
            .current_dir(dir.path())
            .spawn()
            .expect("start service");
        let _service = Service(child);

        let mut client = connect(address);
        let replies = replies.to_owned();
        let next_hop = spawn(move || {
            let (mut stream, _) = next_hop.accept().expect("accept");
            stream.write_all(replies.as_bytes()).expect("reply");
            let mut received = String::new();
            stream.read_to_string(&mut received).expect("receive");
            received
        });
        client
            .write_all(
                b"EHLO mx.example.com\r\nMAIL FROM:<alice@example.com>\r\n\
                  RCPT TO:<bob@example.org>\r\nRCPT TO:<carol@example.org>\r\n\
                  DATA\r\nFrom: alice@example.com\r\n\r\nHello\r\n.\r\nQUIT\r\n",
            )
            .expect("send");
        let mut seen = String::new();
        client.read_to_string(&mut seen).expect("read replies");
        let codes = seen
            .lines()
            .filter(|line| line.as_bytes().get(3) == Some(&b' '))
            .map(|line| line[..3].to_owned())
            .collect();
        (codes, next_hop.join().expect("next hop"))
    }

    /// RFC 5321 §3.3: SMTP has one reply for the whole message.
    #[test]
    fn delivered_to_everyone() {
        let (codes, sent) =
            filter("220 Hi\r\n250 relay\r\n250 OK\r\n250 OK\r\n250 OK\r\n354 Go\r\n250 Queued\r\n");
        assert_eq!(
            codes,
            ["220", "250", "250", "250", "250", "354", "250", "221"]
        );
        assert!(sent.contains("DATA\r\nDKIM-Signature: "), "sent {sent:?}");
    }

    /// The client can't be told that only one recipient was refused, so the
    /// other mustn't get the message either.
    #[test]
    fn delivered_to_nobody() {
        let (codes, sent) =
            filter("220 Hi\r\n250 relay\r\n250 OK\r\n250 OK\r\n550 Unknown\r\n221 Bye\r\n");
        assert_eq!(
            codes,
            ["220", "250", "250", "250", "250", "354", "550", "221"]
        );
        assert!(
            sent.contains("RCPT TO:<carol@example.org>"),
            "sent {sent:?}"
        );
        assert!(!sent.contains("DATA"), "sent {sent:?}");
    }
}
