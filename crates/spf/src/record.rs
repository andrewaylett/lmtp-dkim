//! Parsing of policies (RFC 7208 §4.6 and §12).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::macros::MacroString;
use crate::verify::Outcome;

/// What every policy starts with. Other TXT records aren't for us.
const VERSION: &[u8] = b"v=spf1";

/// A parsed policy.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Record {
    /// What to compare the client with, in order.
    pub directives: Vec<Directive>,
    /// The domain whose policy to use if nothing matches.
    pub redirect: Option<MacroString>,
}

/// A mechanism, and the outcome if the client matches it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Directive {
    pub outcome: Outcome,
    pub mechanism: Mechanism,
}

/// Something to compare the client with (RFC 7208 §5).
///
/// Where the domain is [`None`], it's the one whose policy this is.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Mechanism {
    All,
    Include(MacroString),
    Host(Option<MacroString>, PrefixLengths),
    MailExchanger(Option<MacroString>, PrefixLengths),
    ClientName(Option<MacroString>),
    Network(IpAddr, u32),
    Exists(MacroString),
}

/// How much of an address has to match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PrefixLengths {
    v4: u32,
    v6: u32,
}

impl Record {
    /// Is this TXT record a policy (RFC 7208 §4.5)?
    pub(crate) fn is_policy(text: &[u8]) -> bool {
        text.split_at_checked(VERSION.len())
            .is_some_and(|(version, rest)| {
                version.eq_ignore_ascii_case(VERSION) && matches!(rest.first(), None | Some(b' '))
            })
    }

    /// Parse a policy, returning [`None`] if there's anything wrong with it.
    pub(crate) fn parse(text: &[u8]) -> Option<Self> {
        if !text.iter().all(|byte| (b' '..=b'~').contains(byte)) {
            return None;
        }
        let text = str::from_utf8(text).ok()?;
        let mut directives = Vec::new();
        let mut redirect = None;
        let mut explanation = None;
        for term in text.split(' ').skip(1).filter(|term| !term.is_empty()) {
            let Some((name, value)) = split_modifier(term) else {
                directives.push(parse_directive(term)?);
                continue;
            };
            let known = match name.to_ascii_lowercase().as_str() {
                "redirect" => &mut redirect,
                "exp" => &mut explanation,
                _ => {
                    MacroString::parse(value)?;
                    continue;
                }
            };
            if known.replace(MacroString::parse_domain(value)?).is_some() {
                return None;
            }
        }
        Some(Self {
            directives,
            redirect,
        })
    }
}

impl PrefixLengths {
    /// Is the client in the same network as `host`?
    pub(crate) fn matches(self, client: IpAddr, host: IpAddr) -> bool {
        let length = if client.is_ipv4() { self.v4 } else { self.v6 };
        in_network(client, host, length)
    }
}

/// Do two addresses have the same first `length` bits?
pub(crate) fn in_network(client: IpAddr, network: IpAddr, length: u32) -> bool {
    match (client, network) {
        (IpAddr::V4(client), IpAddr::V4(network)) => {
            (client.to_bits() ^ network.to_bits()).leading_zeros() >= length
        }
        (IpAddr::V6(client), IpAddr::V6(network)) => {
            (client.to_bits() ^ network.to_bits()).leading_zeros() >= length
        }
        _ => false,
    }
}

/// Split a term at its first `=` if what comes before that is a valid name for
/// a modifier.
fn split_modifier(term: &str) -> Option<(&str, &str)> {
    term.split_once('=').filter(|(name, _)| {
        name.starts_with(|c: char| c.is_ascii_alphabetic())
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
    })
}

fn parse_directive(term: &str) -> Option<Directive> {
    let (outcome, term) = match term.split_at_checked(1)? {
        ("+", rest) => (Outcome::Pass, rest),
        ("-", rest) => (Outcome::Fail, rest),
        ("~", rest) => (Outcome::SoftFail, rest),
        ("?", rest) => (Outcome::Neutral, rest),
        _ => (Outcome::Pass, term),
    };
    let (name, rest) = term.split_at(term.find([':', '/']).unwrap_or(term.len()));
    let mechanism = match name.to_ascii_lowercase().as_str() {
        "all" if rest.is_empty() => Mechanism::All,
        "include" => Mechanism::Include(parse_domain(rest)??),
        "exists" => Mechanism::Exists(parse_domain(rest)??),
        "ptr" => Mechanism::ClientName(parse_domain(rest)?),
        "a" => {
            let (domain, lengths) = parse_host(rest)?;
            Mechanism::Host(domain, lengths)
        }
        "mx" => {
            let (domain, lengths) = parse_host(rest)?;
            Mechanism::MailExchanger(domain, lengths)
        }
        "ip4" => {
            let (rest, length) = split_length(rest, "/", Ipv4Addr::BITS)?;
            let network: Ipv4Addr = rest.strip_prefix(':')?.parse().ok()?;
            Mechanism::Network(network.into(), length)
        }
        "ip6" => {
            let (rest, length) = split_length(rest, "/", Ipv6Addr::BITS)?;
            let network: Ipv6Addr = rest.strip_prefix(':')?.parse().ok()?;
            Mechanism::Network(network.into(), length)
        }
        _ => return None,
    };
    Some(Directive { outcome, mechanism })
}

/// Parse a colon and a domain, or nothing at all.
#[expect(
    clippy::option_option,
    reason = "a domain that isn't there differs from one that's malformed"
)]
fn parse_domain(text: &str) -> Option<Option<MacroString>> {
    if text.is_empty() {
        return Some(None);
    }
    MacroString::parse_domain(text.strip_prefix(':')?).map(Some)
}

/// Parse an optional domain and optional prefix lengths, such as
/// `:example.com/24//64`.
fn parse_host(text: &str) -> Option<(Option<MacroString>, PrefixLengths)> {
    let (text, v6) = split_length(text, "//", Ipv6Addr::BITS)?;
    let (text, v4) = split_length(text, "/", Ipv4Addr::BITS)?;
    Some((parse_domain(text)?, PrefixLengths { v4, v6 }))
}

/// Remove a prefix length from the end of the text, or return the longest if
/// there isn't one.
///
/// A domain can contain slashes too, but can't end with one and a number.
fn split_length<'a>(text: &'a str, separator: &str, longest: u32) -> Option<(&'a str, u32)> {
    let Some((rest, digits)) = text.rsplit_once(separator) else {
        return Some((text, longest));
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return Some((text, longest));
    }
    let length = digits.parse().ok().filter(|&length| length <= longest)?;
    let leading_zero = digits.len() > 1 && digits.starts_with('0');
    (!leading_zero).then_some((rest, length))
}

#[cfg(test)]
mod tests {
    use super::{Directive, Mechanism, PrefixLengths, Record, in_network};
    use crate::macros::MacroString;
    use crate::verify::Outcome;

    /// RFC 7208 §4.5: the version has to be a whole word.
    #[test]
    fn policies() {
        for (text, is_policy) in [
            ("v=spf1", true),
            ("V=SPF1 -all", true),
            ("v=spf10", false),
            ("v=spf", false),
            (" v=spf1", false),
            ("v=spf2 -all", false),
        ] {
            assert_eq!(Record::is_policy(text.as_bytes()), is_policy, "{text}");
        }
    }

    /// RFC 7208 §4.6 and §5: each qualifier and mechanism.
    #[test]
    fn directives() {
        let domain = |text| MacroString::parse_domain(text).expect("valid domain");
        let lengths = |v4, v6| PrefixLengths { v4, v6 };
        let pass = |mechanism| Directive {
            outcome: Outcome::Pass,
            mechanism,
        };
        for (term, expected) in [
            ("all", pass(Mechanism::All)),
            ("+ALL", pass(Mechanism::All)),
            (
                "-all",
                Directive {
                    outcome: Outcome::Fail,
                    mechanism: Mechanism::All,
                },
            ),
            (
                "~all",
                Directive {
                    outcome: Outcome::SoftFail,
                    mechanism: Mechanism::All,
                },
            ),
            (
                "?all",
                Directive {
                    outcome: Outcome::Neutral,
                    mechanism: Mechanism::All,
                },
            ),
            ("a", pass(Mechanism::Host(None, lengths(32, 128)))),
            ("a/24", pass(Mechanism::Host(None, lengths(24, 128)))),
            ("a//64", pass(Mechanism::Host(None, lengths(32, 64)))),
            (
                "mx:a.b/0//0",
                pass(Mechanism::MailExchanger(Some(domain("a.b")), lengths(0, 0))),
            ),
            (
                "a:a/1.b/24",
                pass(Mechanism::Host(Some(domain("a/1.b")), lengths(24, 128))),
            ),
            ("ptr", pass(Mechanism::ClientName(None))),
            ("ptr:a.b", pass(Mechanism::ClientName(Some(domain("a.b"))))),
            ("include:a.b", pass(Mechanism::Include(domain("a.b")))),
            ("exists:%{i}", pass(Mechanism::Exists(domain("%{i}")))),
            (
                "ip4:192.0.2.0/24",
                pass(Mechanism::Network([192, 0, 2, 0].into(), 24)),
            ),
            (
                "ip6:::1",
                pass(Mechanism::Network(
                    std::net::Ipv6Addr::LOCALHOST.into(),
                    128,
                )),
            ),
        ] {
            let record = Record::parse(format!("v=spf1 {term}").as_bytes());
            let record = record.unwrap_or_else(|| unreachable!("{term} is valid"));
            assert_eq!(record.directives, [expected], "{term}");
        }
    }

    /// RFC 7208 §4.6: any mistake makes the whole policy invalid.
    #[test]
    fn malformed() {
        for term in [
            "+",
            "--all",
            "b",
            "all:a.b",
            "include",
            "exists",
            "include:",
            "a:",
            "a/",
            "a/33",
            "a//129",
            "a/24/64",
            "a/024",
            "a/+1",
            "a/99999999999",
            "ptr/24",
            "ip4",
            "ip4:1.2.3",
            "ip4:192.0.2.1/33",
            "ip4:::1",
            "ip6:192.0.2.1",
            "ip6:::1/129",
            "redirect:a.b",
            "redirect=",
            "exp=b",
            "a=%",
            "=a",
            "1=a",
            "a\r",
            "a\u{e9}=b",
        ] {
            let record = Record::parse(format!("v=spf1 {term} -all").as_bytes());
            assert_eq!(record, None, "{term}");
        }
    }

    /// RFC 7208 §6: `redirect` and `exp` can be anywhere, but only once each.
    /// Unknown modifiers are ignored.
    #[test]
    fn modifiers() {
        let parse = |text: &str| Record::parse(text.as_bytes());
        let record = parse("v=spf1  a-1_b.c=%{d}/x= REDIRECT=a.b exp=c.d all ").expect("valid");
        assert_eq!(record.redirect, MacroString::parse_domain("a.b"));
        assert_eq!(record.directives.len(), 1);
        assert_eq!(parse("v=spf1 redirect=a.b redirect=a.b"), None);
        assert_eq!(parse("v=spf1 exp=a.b exp=a.b"), None);
    }

    /// RFC 7208 §5: only the high-order bits are compared, and addresses of
    /// different kinds never match.
    #[test]
    fn networks() {
        for (client, network, length, expected) in [
            ("192.0.2.129", "192.0.2.128", 31, true),
            ("192.0.2.129", "192.0.2.128", 32, false),
            ("192.0.2.129", "192.0.2.129", 32, true),
            ("192.0.2.129", "10.0.0.0", 0, true),
            ("192.0.2.129", "::", 0, false),
            ("2001:db8::1", "2001:db8::", 127, true),
            ("2001:db8::1", "2001:db8::", 128, false),
            ("2001:db8::1", "::", 0, true),
        ] {
            let matches = in_network(
                client.parse().expect("valid address"),
                network.parse().expect("valid address"),
                length,
            );
            assert_eq!(matches, expected, "{client} in {network}/{length}");
        }
    }
}
