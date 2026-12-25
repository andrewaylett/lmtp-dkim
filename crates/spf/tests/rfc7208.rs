//! Evaluation of policies, as RFC 7208 requires.

#[cfg(test)]
#[path = "support/dns.rs"]
mod dns;

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, UdpSocket};

    use serde::Deserialize;
    use spf::{Outcome, Resolver, Verdict, Verifier};

    use super::dns;

    const CLIENT: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));

    #[derive(Deserialize)]
    struct Suite {
        scenario: Vec<Scenario>,
    }

    #[derive(Deserialize)]
    struct Scenario {
        name: String,
        records: Vec<Vec<String>>,
        tests: Vec<Test>,
    }

    #[derive(Deserialize)]
    struct Test {
        name: String,
        section: String,
        client: IpAddr,
        helo: String,
        mail_from: String,
        /// The outcomes that are allowed.
        expected: Vec<String>,
    }

    fn verifier(records: &[Vec<String>]) -> Verifier {
        Verifier::new(Resolver::with_server(dns::serve(records)).expect("resolver"))
    }

    /// Check `user@example.com`, given some DNS records, such as
    /// `example.com MX 10 mx.example.com`.
    async fn check(records: &[String]) -> Verdict {
        let split = |record: &String| {
            let fields = if record.contains(" MX ") { 4 } else { 3 };
            record.splitn(fields, ' ').map(str::to_owned).collect()
        };
        let records: Vec<Vec<_>> = records.iter().map(split).collect();
        verifier(&records)
            .verify_mail_from(CLIENT, "user", "example.com", "mail.example.net")
            .await
    }

    /// The community's test suite.
    #[tokio::test]
    async fn suite() {
        let suite: Suite = toml::from_str(include_str!("rfc7208-tests.toml")).expect("valid suite");
        let mut failures = Vec::new();
        let mut count = 0;
        for scenario in suite.scenario {
            let verifier = verifier(&scenario.records);
            for test in scenario.tests {
                count += 1;
                let Verdict { outcome, .. } = match test.mail_from.rsplit_once('@') {
                    Some((local_part, domain)) => {
                        verifier
                            .verify_mail_from(test.client, local_part, domain, &test.helo)
                            .await
                    }
                    None => verifier.verify_helo(test.client, &test.helo).await,
                };
                if !test.expected.contains(&outcome.to_string()) {
                    failures.push(format!(
                        "{}, {} (§{}): got {outcome}, expected {:?}",
                        scenario.name, test.name, test.section, test.expected
                    ));
                }
            }
        }
        assert_eq!(failures, [""; 0]);
        assert_eq!(count, 203);
    }

    /// RFC 7208 §4.6.4: hosts with no address count as lookups that find
    /// nothing, wherever the policy got them from.
    #[tokio::test]
    async fn void_lookups() {
        for (policy, expected) in [
            ("v=spf1 mx:two.test -all", Outcome::Fail),
            ("v=spf1 mx:two.test a:none.test -all", Outcome::PermError),
            ("v=spf1 mx:two.test mx:none.test -all", Outcome::PermError),
            (
                "v=spf1 mx:two.test exists:none.test -all",
                Outcome::PermError,
            ),
            // The client's own names aren't the policy's fault.
            ("v=spf1 mx:two.test ptr -all", Outcome::Fail),
        ] {
            let verdict = check(&[
                format!("example.com TXT {policy}"),
                "two.test MX 10 mx1.two.test".to_owned(),
                "two.test MX 20 mx2.two.test".to_owned(),
            ])
            .await;
            assert_eq!(verdict.outcome, expected, "{policy}: {verdict:?}");
        }
    }

    /// RFC 7208 §4.6.4: up to ten hosts can receive mail for a domain.
    #[tokio::test]
    async fn mail_exchanger_limit() {
        let mut records = vec![
            "example.com TXT v=spf1 mx -all".to_owned(),
            format!("mx.example.com A {CLIENT}"),
        ];
        for (count, expected) in [(10, Outcome::Pass), (1, Outcome::PermError)] {
            for _ in 0..count {
                records.push(format!("example.com MX {} mx.example.com", records.len()));
            }
            assert_eq!(check(&records).await.outcome, expected, "{records:?}");
        }
    }

    /// RFC 7208 §7.3: the best name for a client is the policy's own domain,
    /// then one below it, then any.
    #[tokio::test]
    async fn client_name_preference() {
        let mut records = vec!["example.com TXT v=spf1 exists:%{p}.exists.test -all".to_owned()];
        for name in ["other.test", "sub.example.com", "example.com"] {
            records.push(format!("1.2.0.192.in-addr.arpa PTR {name}"));
            records.push(format!("{name} A {CLIENT}"));
            let exists = format!("{name}.exists.test A 127.0.0.2");
            let verdict = check(&[records.as_slice(), &[exists]].concat()).await;
            assert_eq!(verdict.outcome, Outcome::Pass, "{name}");
        }
    }

    /// Errors come with a reason, and other outcomes don't.
    #[tokio::test]
    async fn reasons() {
        for (policy, expected) in [
            ("v=spf1 -all", None),
            ("v=spf1 oops", Some("policy is malformed")),
            (
                "v=spf1 redirect=none.test",
                Some("refers to a domain that has no policy"),
            ),
            ("v=spf1 a:error.test", Some("DNS lookup failed")),
        ] {
            let verdict = check(&[
                format!("example.com TXT {policy}"),
                "error.test TIMEOUT".to_owned(),
            ])
            .await;
            assert_eq!(verdict.reason, expected, "{policy}: {verdict:?}");
        }
    }

    /// RFC 7208 §4.6.4: a DNS server that never answers is a temporary error.
    #[tokio::test(start_paused = true)]
    async fn silent_server() {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind DNS server");
        let address = socket.local_addr().expect("DNS server address");
        let verifier = Verifier::new(Resolver::with_server(address).expect("resolver"));
        let verdict = verifier.verify_helo(CLIENT, "mail.example.net").await;
        assert_eq!(verdict.outcome, Outcome::TempError);
    }
}
