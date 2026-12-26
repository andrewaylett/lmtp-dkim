//! Envelope addresses.

use std::fmt;

use email_primitives::EmailAddress;

/// The reverse-path in a `MAIL` command or the forward-path in a `RCPT` command
/// (RFC 5321 §4.1.2).
///
/// This keeps exactly what the client sent. We're only passing it on, and mail
/// would be lost if we refused an address because it isn't one that the RFC
/// allows. Domains with underscores and local parts with stray dots are both in
/// real use, for example. Whether an address is acceptable is up to the MTAs on
/// either side of us.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Path(String);

impl Path {
    /// Take a path from the start of `input`. Returns whatever follows it too.
    ///
    /// The angle brackets may be missing. The path never contains a control
    /// character, or anything that would make it end early when it's written.
    #[must_use]
    pub fn parse(input: &str) -> Option<(Self, &str)> {
        let (path, rest) = if let Some(bracketed) = input.strip_prefix('<') {
            let end = closing_bracket(bracketed)?;
            (&bracketed[..end], &bracketed[end + 1..])
        } else {
            let end = input.find(' ').unwrap_or(input.len());
            let (path, rest) = input.split_at(end);
            // It's written out in brackets, so must not escape the closing one.
            let escapes_bracket = path.bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 1;
            if path.is_empty() || path.contains(['<', '>', '"']) || escapes_bracket {
                return None;
            }
            (path, rest)
        };
        if path.contains(char::is_control) || !(rest.is_empty() || rest.starts_with(' ')) {
            return None;
        }
        Some((Self(path.to_owned()), rest.trim_start()))
    }

    /// Whether this is the null path, `<>`, which bounces are sent from.
    #[must_use]
    pub const fn is_null(&self) -> bool {
        self.0.is_empty()
    }

    /// The address, if this is one that RFC 5321 allows.
    #[must_use]
    pub fn address(&self) -> Option<EmailAddress> {
        EmailAddress::parse(&self.0).ok()
    }

    /// The local part and domain, unless this is a path without a domain. They
    /// aren't necessarily valid.
    #[must_use]
    pub fn mailbox(&self) -> Option<(&str, &str)> {
        // RFC 5321 §4.1.1.3: a source route is ignored.
        let mailbox = match self.0.split_once(':') {
            Some((route, mailbox)) if route.starts_with('@') => mailbox,
            _ => &self.0,
        };
        mailbox.rsplit_once('@')
    }
}

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{}>", self.0)
    }
}

/// Find the first `>` that isn't in a quoted string.
fn closing_bracket(input: &str) -> Option<usize> {
    let mut quoted = false;
    let mut escaped = false;
    for (index, b) in input.bytes().enumerate() {
        match b {
            _ if escaped => escaped = false,
            b'\\' => escaped = true,
            b'"' => quoted = !quoted,
            b'>' if !quoted => return Some(index),
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::Path;

    /// Addresses that Postfix accepts are passed on as they are, even if they
    /// aren't valid.
    #[test]
    fn unusual_paths_kept() {
        for path in [
            "<>",
            "<alice@example.com>",
            "<Alice@Example.COM>",
            "<alice@foo_bar.example.com>",
            "<alice..b.@example.com>",
            "<alice@[192.0.2.1]>",
            "<postmaster>",
            "<@relay.example.com:alice@example.com>",
            "<\"a > b\"@example.com>",
            "<\"a \\\" > b\"@example.com>",
            "<a\\>b@example.com>",
            "<\u{e9}@example.com>",
        ] {
            let (parsed, rest) = Path::parse(path).expect(path);
            assert_eq!(parsed.to_string(), path);
            assert_eq!(rest, "");
        }
    }

    /// RFC 5321 §4.1.2: parameters follow the path after a space.
    #[test]
    fn parameters_follow() {
        for input in ["<a@example.com> SIZE=1 X", "a@example.com SIZE=1 X"] {
            let (path, rest) = Path::parse(input).expect(input);
            assert_eq!(path.to_string(), "<a@example.com>");
            assert_eq!(rest, "SIZE=1 X");
        }
    }

    /// Nothing gets through that the next hop might split up differently.
    #[test]
    fn ambiguous_paths_refused() {
        for input in [
            "",
            " SIZE=1",
            "<a@example.com",
            "<\"a>",
            "<a@example.com>SIZE=1",
            "<a\rb@example.com>",
            "<a\0b@example.com>",
            "a>b",
            "a<b",
            "\\",
            "a@example.com\\",
            "a@example.com\\\\\\",
            "\"a b\"@example.com",
        ] {
            assert_eq!(Path::parse(input), None, "{input:?}");
        }
    }

    /// An address doesn't have to be valid to have a domain.
    #[test]
    fn mailbox() {
        for (path, expected) in [
            ("<>", None),
            ("<postmaster>", None),
            ("<a..b@foo_bar.example>", Some(("a..b", "foo_bar.example"))),
            ("<\"a@b\"@example.com>", Some(("\"a@b\"", "example.com"))),
            (
                "<@r.example,@s.example:a@example.com>",
                Some(("a", "example.com")),
            ),
            ("<a:b@example.com>", Some(("a:b", "example.com"))),
        ] {
            assert_eq!(Path::parse(path).expect(path).0.mailbox(), expected);
        }
    }

    #[test]
    fn address() {
        let parse = |input| Path::parse(input).expect(input).0;
        assert!(parse("<>").is_null());
        let path = parse("<alice@example.com>");
        assert!(!path.is_null());
        assert_eq!(
            path.address().expect("address").domain().as_str(),
            "example.com"
        );
        assert_eq!(parse("<alice@foo_bar.example.com>").address(), None);
    }
}
