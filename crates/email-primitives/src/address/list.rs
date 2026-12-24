//! Address lists, as found in header fields such as `From:` and `To:`.

use crate::{Error, Result, address::EmailAddress};

/// Extract the addresses from the value of an address header.
pub(super) fn parse(value: &str) -> Result<Vec<EmailAddress>> {
    let invalid = || Error::InvalidAddress(value.to_owned(), None);

    let mut addresses = Vec::new();
    // What has been seen of the current mailbox outside angle brackets, which
    // is its display name or, if there are no angle brackets, its address.
    let mut text = String::new();
    let mut bracketed = None;

    let mut rest = value;
    while !rest.is_empty() {
        let (token, tail) = token_len(rest)
            .and_then(|len| rest.split_at_checked(len))
            .ok_or_else(invalid)?;
        rest = tail;
        match token.as_bytes()[0] {
            b',' | b';' => {
                addresses.extend(finish(&text, bracketed.take())?);
                text.clear();
            }
            // That was the name of a group, whose members follow.
            b':' if bracketed.is_none() => text.clear(),
            b'<' if bracketed.is_none() => bracketed = Some(EmailAddress::parse(token)?),
            b'(' | b' ' | b'\t' | b'\r' | b'\n' if bracketed.is_some() => {}
            b'(' => text.push(' '),
            // Only white space and comments may come after the angle brackets.
            b'>' | b')' => return Err(invalid()),
            _ if bracketed.is_some() => return Err(invalid()),
            _ => text.push_str(token),
        }
    }
    addresses.extend(finish(&text, bracketed)?);
    Ok(addresses)
}

/// The address from one element of the list, if the element isn't empty.
fn finish(text: &str, bracketed: Option<EmailAddress>) -> Result<Option<EmailAddress>> {
    if bracketed.is_some() || text.trim().is_empty() {
        Ok(bracketed)
    } else {
        EmailAddress::parse(text).map(Some)
    }
}

/// The length of the quoted string, comment, bracketed address or single
/// character at the start of `input`.
///
/// Returns `None` if a delimiter is never closed.
fn token_len(input: &str) -> Option<usize> {
    // The delimiters still to be closed. Comments nest to any depth (RFC 5322
    // §3.2.2), so recursion would let a hostile message exhaust the stack.
    let mut closers = Vec::new();
    let mut chars = input.char_indices();
    while let Some((at, c)) = chars.next() {
        match (closers.last(), c) {
            (Some('"' | ')'), '\\') => {
                chars.next()?;
            }
            (Some(&closer), _) if c == closer => {
                closers.pop();
            }
            (None | Some('>'), '"') => closers.push('"'),
            (None | Some('>' | ')'), '(') => closers.push(')'),
            (None, '<') => closers.push('>'),
            _ => {}
        }
        if closers.is_empty() {
            return Some(at + c.len_utf8());
        }
    }
    None
}

#[cfg(test)]
mod rfc5322_address_list {
    use crate::address::EmailAddress;

    fn parse(value: &str) -> Vec<String> {
        EmailAddress::parse_list(value)
            .expect(value)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// RFC 5322 §3.4: a mailbox is a bare address, or one in angle brackets with
    /// an optional display name.
    #[test]
    fn single_mailbox() {
        for value in [
            "alice@example.com",
            " alice@example.com\r\n",
            "<alice@example.com>",
            "Alice <alice@example.com>",
            "Alice B. Example\r\n\t<alice@example.com> ",
            "Zoë <alice@example.com>",
            "=?utf-8?q?Zo=C3=AB?= <alice@example.com>",
        ] {
            assert_eq!(parse(value), ["alice@example.com"], "{value:?}");
        }
    }

    /// RFC 5322 §3.2.4: specials in a quoted string mean nothing, so a display
    /// name can't pass itself off as the address.
    #[test]
    fn quoted_strings() {
        for value in [
            "\"bob@evil.example, <bob@evil.example>\" <alice@example.com>",
            "\"Alice \\\" <bob@evil.example>\" <alice@example.com>",
            "\"Alice (\" <alice@example.com>",
        ] {
            assert_eq!(parse(value), ["alice@example.com"], "{value:?}");
        }
        for value in ["\"a,>b\"@example.com", "<\"a,>b\"@example.com>"] {
            assert_eq!(parse(value), ["\"a,>b\"@example.com"], "{value:?}");
        }
    }

    /// RFC 5322 §3.2.2: comments may be nested, contain quoted pairs, and appear
    /// between tokens. A quotation mark in one means nothing.
    #[test]
    fn comments() {
        for value in [
            "alice@example.com (Alice, \"at home)",
            "(<bob@evil.example>) alice@example.com",
            "Alice (a (nested \\) one) here) <alice@example.com> (:-\\))",
        ] {
            assert_eq!(parse(value), ["alice@example.com"], "{value:?}");
        }
    }

    /// Comments nest to any depth without exhausting the stack.
    #[test]
    fn deeply_nested_comment() {
        let depth = 100_000;
        let value = format!("{}{} a@example.com", "(".repeat(depth), ")".repeat(depth));
        assert_eq!(parse(&value), ["a@example.com"]);
    }

    /// RFC 5322 §3.4: several mailboxes, in order. Empty elements are obsolete
    /// syntax that must be accepted (§4.4).
    #[test]
    fn several_mailboxes() {
        assert_eq!(
            parse("Alice <alice@example.com>, , bob@example.org,"),
            ["alice@example.com", "bob@example.org"]
        );
    }

    /// RFC 5322 §3.4 and RFC 6854: groups, which may be empty.
    #[test]
    fn groups() {
        assert_eq!(
            parse("Team: Alice <alice@example.com>, bob@example.org; carol@example.net"),
            ["alice@example.com", "bob@example.org", "carol@example.net"]
        );
        assert_eq!(parse("Undisclosed:;"), Vec::<String>::new());
        assert_eq!(parse(""), Vec::<String>::new());
    }

    /// Anything ambiguous is refused rather than guessed at.
    #[test]
    fn malformed() {
        for value in [
            "Alice",
            "Alice alice@example.com",
            "Alice <alice@example.com",
            "alice@example.com>",
            "alice@example.com)",
            "\"Alice <alice@example.com>",
            "\"Alice\\",
            "(Alice <alice@example.com>",
            "<alice@example.com> <bob@example.org>",
            "<alice@example.com> bob@example.org",
            "<alice@example.com>:",
            "<alice@example.com>: bob@example.org;",
            "Alice <>",
            "alice@(comment)example.com",
        ] {
            EmailAddress::parse_list(value).expect_err(value);
        }
    }
}
