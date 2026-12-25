//! Macros in the names that policies refer to (RFC 7208 §7).
//!
//! They let a policy depend on the client or the sender. For example,
//! `%{ir}.%{v}._spf.%{d2}` could expand to `3.2.0.192.in-addr._spf.example.com`.

use std::net::IpAddr;

/// The characters that a value can be split at.
const DELIMITERS: &str = ".-+,/_=";

/// Text that can contain macros, which have been checked but not expanded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MacroString(Vec<Part>);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Literal(String),
    Macro {
        letter: Letter,
        /// Encode the result for use in a URL.
        escape: bool,
        /// How many parts of the value to use, counting from the right.
        count: usize,
        /// Reverse the parts of the value first.
        reverse: bool,
        /// Where to split the value.
        delimiters: String,
    },
}

/// What a macro stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Letter {
    Sender,
    LocalPart,
    SenderDomain,
    Domain,
    Address,
    ClientName,
    AddressType,
    Helo,
}

/// The values of the macros.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Values<'a> {
    /// `l`, the local part of the sender's address.
    pub local_part: &'a str,
    /// `o`, the domain of the sender's address.
    pub sender_domain: &'a str,
    /// `d`, the domain whose policy this is.
    pub domain: &'a str,
    /// `i`, the client's address.
    pub address: IpAddr,
    /// `p`, the client's name according to the DNS.
    pub client_name: &'a str,
    /// `h`, the client's name according to the client.
    pub helo: &'a str,
}

impl MacroString {
    /// Parse a `macro-string`, returning [`None`] if it's malformed.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        Self::parse_parts(text).map(|(parsed, _)| parsed)
    }

    /// Parse a `domain-spec`, which must end with a macro or something that
    /// could be a top-level domain.
    pub(crate) fn parse_domain(text: &str) -> Option<Self> {
        let (parsed, end) = Self::parse_parts(text)?;
        let end_allowed = if end.is_empty() {
            !text.is_empty()
        } else {
            let end = end.strip_suffix('.').unwrap_or(end);
            end.rsplit_once('.')
                .is_some_and(|(_, label)| is_top_label(label))
        };
        end_allowed.then_some(parsed)
    }

    /// Parse the text, and also return whatever came after the last macro.
    fn parse_parts(text: &str) -> Option<(Self, &str)> {
        let mut parts = Vec::new();
        let mut rest = text;
        while let Some((literal, tail)) = rest.split_once('%') {
            parts.push(Part::Literal(literal.to_owned()));
            let (part, tail) = parse_macro(tail)?;
            parts.push(part);
            rest = tail;
        }
        parts.push(Part::Literal(rest.to_owned()));
        Some((Self(parts), rest))
    }

    /// Does this use `p`, which takes several lookups to find?
    pub(crate) fn uses_client_name(&self) -> bool {
        self.0.iter().any(|part| {
            matches!(
                part,
                Part::Macro {
                    letter: Letter::ClientName,
                    ..
                }
            )
        })
    }

    /// Replace the macros with their values.
    pub(crate) fn expand(&self, values: &Values<'_>) -> String {
        self.0.iter().map(|part| part.expand(values)).collect()
    }
}

impl Part {
    fn expand(&self, values: &Values<'_>) -> String {
        match self {
            Self::Literal(text) => text.clone(),
            Self::Macro {
                letter,
                escape,
                count,
                reverse,
                delimiters,
            } => {
                let value = letter.value(values);
                let mut parts: Vec<_> = value.split(|c| delimiters.contains(c)).collect();
                if *reverse {
                    parts.reverse();
                }
                let joined = parts[parts.len().saturating_sub(*count)..].join(".");
                if *escape { url_escape(&joined) } else { joined }
            }
        }
    }
}

impl Letter {
    /// The letters `c`, `r` and `t` only work in explanations, which we don't
    /// use.
    const fn parse(letter: char) -> Option<Self> {
        Some(match letter.to_ascii_lowercase() {
            's' => Self::Sender,
            'l' => Self::LocalPart,
            'o' => Self::SenderDomain,
            'd' => Self::Domain,
            'i' => Self::Address,
            'p' => Self::ClientName,
            'v' => Self::AddressType,
            'h' => Self::Helo,
            _ => return None,
        })
    }

    fn value(self, values: &Values<'_>) -> String {
        match self {
            Self::Sender => format!("{}@{}", values.local_part, values.sender_domain),
            Self::LocalPart => values.local_part.to_owned(),
            Self::SenderDomain => values.sender_domain.to_owned(),
            Self::Domain => values.domain.to_owned(),
            Self::Address => dotted(values.address),
            Self::ClientName => values.client_name.to_owned(),
            Self::AddressType => address_type(values.address).to_owned(),
            Self::Helo => values.helo.to_owned(),
        }
    }
}

/// Parse what comes after a `%`, and also return the text that follows it.
fn parse_macro(text: &str) -> Option<(Part, &str)> {
    let mut chars = text.chars();
    let literal = match chars.next()? {
        '%' => "%",
        '_' => " ",
        '-' => "%20",
        '{' => {
            let (body, rest) = chars.as_str().split_once('}')?;
            return Some((parse_braces(body)?, rest));
        }
        _ => return None,
    };
    Some((Part::Literal(literal.to_owned()), chars.as_str()))
}

/// Parse the contents of a macro's braces, such as `ir` or `l1r-`.
fn parse_braces(body: &str) -> Option<Part> {
    let mut chars = body.chars();
    let letter = chars.next()?;
    let rest = chars.as_str();

    let delimiters = rest.trim_start_matches(|c: char| c.is_ascii_digit());
    let digits = &rest[..rest.len() - delimiters.len()];
    let count = if digits.is_empty() {
        usize::MAX
    } else {
        // The only way to fail is to be too big, which means all of them.
        digits.parse().unwrap_or(usize::MAX)
    };
    let reversed = delimiters.strip_prefix(['r', 'R']);
    let delimiters = reversed.unwrap_or(delimiters);
    if count == 0 || !delimiters.chars().all(|c| DELIMITERS.contains(c)) {
        return None;
    }
    Some(Part::Macro {
        letter: Letter::parse(letter)?,
        escape: letter.is_ascii_uppercase(),
        count,
        reverse: reversed.is_some(),
        delimiters: if delimiters.is_empty() {
            ".".to_owned()
        } else {
            delimiters.to_owned()
        },
    })
}

/// Is this a `toplabel` (RFC 7208 §7.1)? It can't be only digits, so that an
/// address isn't mistaken for a name.
fn is_top_label(label: &str) -> bool {
    label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        && !label.chars().all(|c| c.is_ascii_digit())
        && !label.starts_with('-')
        && !label.ends_with('-')
}

fn url_escape(text: &str) -> String {
    use std::fmt::Write as _;

    let mut escaped = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            escaped.push(byte.into());
        } else {
            // Writing to a string can't fail.
            let _ = write!(escaped, "%{byte:02X}");
        }
    }
    escaped
}

/// An address in the form used for reverse lookups, but not reversed.
fn dotted(address: IpAddr) -> String {
    match address {
        IpAddr::V4(address) => address.to_string(),
        IpAddr::V6(address) => address
            .octets()
            .iter()
            .flat_map(|octet| [octet >> 4, octet & 0xf])
            .map(|digit| format!("{digit:x}"))
            .collect::<Vec<_>>()
            .join("."),
    }
}

const fn address_type(address: IpAddr) -> &'static str {
    match address {
        IpAddr::V4(_) => "in-addr",
        IpAddr::V6(_) => "ip6",
    }
}

/// The name whose PTR records say who an address belongs to.
pub(crate) fn reverse_name(address: IpAddr) -> String {
    let dotted = dotted(address);
    let mut parts: Vec<_> = dotted.split('.').collect();
    parts.reverse();
    format!("{}.{}.arpa", parts.join("."), address_type(address))
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::{MacroString, Values, reverse_name};

    fn expand(text: &str, address: &str) -> String {
        let values = Values {
            local_part: "strong-bad",
            sender_domain: "email.example.com",
            domain: "example.org",
            address: address.parse().expect("valid address"),
            client_name: "mx.example.org",
            helo: "a b/c",
        };
        let parsed = MacroString::parse(text).expect("valid macros");
        parsed.expand(&values)
    }

    /// RFC 7208 §7.4: the examples, except that `d` differs from `o`.
    #[test]
    fn examples() {
        for (text, expected) in [
            ("%{s}", "strong-bad@email.example.com"),
            ("%{o}", "email.example.com"),
            ("%{d}", "example.org"),
            ("%{o4}", "email.example.com"),
            ("%{o3}", "email.example.com"),
            ("%{o2}", "example.com"),
            ("%{o1}", "com"),
            ("%{or}", "com.example.email"),
            ("%{o2r}", "example.email"),
            ("%{l}", "strong-bad"),
            ("%{l-}", "strong.bad"),
            ("%{lr}", "strong-bad"),
            ("%{lr-}", "bad.strong"),
            ("%{l1r-}", "strong"),
            (
                "%{ir}.%{v}._spf.%{d2}",
                "3.2.0.192.in-addr._spf.example.org",
            ),
            ("%{lr-}.lp._spf.%{d2}", "bad.strong.lp._spf.example.org"),
            ("%{p}", "mx.example.org"),
        ] {
            assert_eq!(expand(text, "192.0.2.3"), expected, "{text}");
        }
        assert_eq!(
            expand("%{ir}.%{v}._spf.%{d2}", "2001:db8::cb01"),
            "1.0.b.c.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.\
             ip6._spf.example.org"
        );
    }

    /// RFC 7208 §7.2 and §7.3: escapes, upper case letters, and unusual
    /// transformers.
    #[test]
    fn unusual() {
        for (text, expected) in [
            ("a%%b%_c%-d", "a%b c%20d"),
            ("%{h}", "a b/c"),
            ("%{H}", "a%20b%2Fc"),
            ("%{h/}", "a b.c"),
            ("%{S}", "strong-bad%40email.example.com"),
            ("%{OR}", "com.example.email"),
            ("%{s2r-.}", "bad@email.strong"),
            ("%{o99999999999999999999999}", "email.example.com"),
        ] {
            assert_eq!(expand(text, "192.0.2.3"), expected, "{text}");
        }
    }

    /// RFC 7208 §7.1: the grammar of a `macro-string`.
    #[test]
    fn malformed() {
        for text in [
            "%", "%a", "%{", "%{}", "%{d", "%{x}", "%{c}", "%{r}", "%{t}", "%{d0}", "%{dr2}",
            "%{d2x}", "%{d.r}", "a%{d}%",
        ] {
            assert_eq!(MacroString::parse(text), None, "{text}");
        }
    }

    /// RFC 7208 §7.1: a `domain-spec` ends with a macro, or with a dot and a
    /// `toplabel`.
    #[test]
    fn domains() {
        for (text, valid) in [
            ("example.com", true),
            ("example.com.", true),
            ("example.a-1", true),
            ("example.1-1", true),
            ("%{d}", true),
            ("a%%", true),
            ("%{i}.example.com", true),
            ("", false),
            (".", false),
            ("com", false),
            ("com.", false),
            ("%{d}com", false),
            ("a.%{d}com", false),
            ("example..", false),
            ("example.-a", false),
            ("example.a-", false),
            ("example.a_b", false),
            ("192.0.2.1", false),
        ] {
            assert_eq!(MacroString::parse_domain(text).is_some(), valid, "{text}");
        }
    }

    /// RFC 7208 §5.5: finding out a client's name takes extra lookups.
    #[test]
    fn client_name_use() {
        for (text, uses) in [("%{d}.a", false), ("%{d}.%{p}.a", true), ("%{P2}", true)] {
            let parsed = MacroString::parse(text).expect("valid macros");
            assert_eq!(parsed.uses_client_name(), uses, "{text}");
        }
    }

    /// RFC 1035 §3.5 and RFC 3596 §2.5: the names for reverse lookups.
    #[test]
    fn reverse_names() {
        let reverse = |text: &str| reverse_name(text.parse::<IpAddr>().expect("valid address"));
        assert_eq!(reverse("192.0.2.3"), "3.2.0.192.in-addr.arpa");
        assert_eq!(
            reverse("2001:db8::1"),
            format!("1.{}8.b.d.0.1.0.0.2.ip6.arpa", "0.".repeat(23))
        );
    }
}
