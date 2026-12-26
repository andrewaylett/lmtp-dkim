//! The contents of the `Authentication-Results` header field (RFC 8601).
//!
//! It records the outcome of the checks that a receiver made:
//!
//! ```text
//! Authentication-Results: mx.example.com;
//!     dkim=fail reason="body hash mismatch"
//!         header.d=example.com header.i=@example.com header.s=selector;
//!     spf=pass smtp.mailfrom=example.com;
//!     dmarc=pass header.from=example.com
//! ```
//!
//! `ARC-Authentication-Results` has the same contents, preceded by an instance
//! number (RFC 8617 §4.1.1).
//!
//! # Trust
//!
//! Anyone can add this header field to a message. It means something only if the
//! `authserv-id` is that of a trusted server, and if that server deletes other
//! people's claims to be it (RFC 8601 §5).

use std::fmt;
use std::iter::Peekable;
use std::str::Chars;

use crate::{Error, Result};

/// Preferred maximum line length, excluding CRLF (RFC 5322 §2.1.1).
const MAX_LINE: usize = 78;

/// The value of an `Authentication-Results` header field.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticationResults {
    /// The server that made the checks, usually given as its domain name.
    pub authserv_id: String,

    /// The result of each check. Empty if there were none.
    pub results: Vec<MethodResult>,
}

impl AuthenticationResults {
    /// Construct a value with no results.
    #[must_use]
    pub fn new<S: Into<String>>(authserv_id: S) -> Self {
        Self {
            authserv_id: authserv_id.into(),
            results: Vec::new(),
        }
    }

    /// Parse the value of the header field, folded or not. Comments are dropped.
    ///
    /// Values that ought to be quoted but aren't are accepted if there is only
    /// one way to read them, as some large providers write them.
    ///
    /// # Errors
    ///
    /// Returns [`Error::MalformedMessage`] if the value is malformed.
    pub fn parse(value: &str) -> Result<Self> {
        let mut parser = Parser(value.chars().peekable());
        parser.skip_space()?;
        let mut parsed = Self::new(parser.word("=")?);
        parser.skip_space()?;
        // The version number, which can only be 1.
        parser.0.next_if_eq(&'1');
        parser.skip_space()?;
        while parser.0.peek().is_some() {
            parser.expect(';')?;
            // Not allowed at the end, but harmless.
            if parser.0.peek().is_some()
                && let Some(result) = parser.result()?
            {
                parsed.results.push(result);
            }
        }
        Ok(parsed)
    }
}

/// Formats the value for use in a header field, folded to fit within 78 columns
/// where possible.
impl fmt::Display for AuthenticationResults {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&quote_if_needed(&self.authserv_id))?;
        if self.results.is_empty() {
            return f.write_str("; none");
        }
        for result in &self.results {
            f.write_str(";\r\n\t")?;
            let mut column = 1;
            for (index, word) in result.words().iter().enumerate() {
                if index > 0 {
                    // Leave room for the space, and the semicolon that may follow.
                    let fits = column + word.len() + 2 <= MAX_LINE;
                    f.write_str(if fits { " " } else { "\r\n\t" })?;
                    column = if fits { column + 1 } else { 1 };
                }
                f.write_str(word)?;
                column += word.len();
            }
        }
        Ok(())
    }
}

/// The result of one check, such as `spf=pass smtp.mailfrom=example.com`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodResult {
    /// What was checked, in lower case, such as `dkim` or `spf`.
    pub method: String,

    /// The result code, in lower case, such as `pass` or `temperror`.
    pub result: String,

    /// Why the result is what it is, for people to read.
    pub reason: Option<String>,

    /// What the result applies to, as pairs such as `header.d` and
    /// `example.com`. The names are in lower case.
    pub properties: Vec<(String, String)>,
}

impl MethodResult {
    /// Construct a result that has no reason or properties.
    #[must_use]
    pub fn new(method: &str, result: &str) -> Self {
        Self {
            method: method.to_ascii_lowercase(),
            result: result.to_ascii_lowercase(),
            reason: None,
            properties: Vec::new(),
        }
    }

    /// Add a property, such as `header.d`.
    #[must_use]
    pub fn with_property<S: Into<String>>(mut self, name: &str, value: S) -> Self {
        self.properties
            .push((name.to_ascii_lowercase(), value.into()));
        self
    }

    /// The parts that may be separated by folding whitespace.
    fn words(&self) -> Vec<String> {
        let mut words = vec![format!("{}={}", self.method, self.result)];
        if let Some(reason) = &self.reason {
            words.push(format!("reason={}", quote(reason)));
        }
        words.extend(
            self.properties
                .iter()
                .map(|(name, value)| format!("{name}={}", quote_if_needed(value))),
        );
        words
    }
}

impl fmt::Display for MethodResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.words().join(" "))
    }
}

struct Parser<'a>(Peekable<Chars<'a>>);

impl Parser<'_> {
    /// Skip whitespace and comments, which can be nested (RFC 5322 §3.2.2).
    fn skip_space(&mut self) -> Result<()> {
        let mut depth = 0_usize;
        while let Some(c) = self
            .0
            .next_if(|&c| depth > 0 || c == '(' || c.is_ascii_whitespace())
        {
            match c {
                '(' => depth += 1,
                ')' => depth -= 1,
                '\\' => {
                    self.0.next();
                }
                _ => {}
            }
        }
        if depth > 0 {
            return Err(malformed("unterminated comment"));
        }
        Ok(())
    }

    fn expect(&mut self, wanted: char) -> Result<()> {
        self.skip_space()?;
        if self.0.next_if_eq(&wanted).is_none() {
            return Err(malformed(&format!("expected {wanted:?}")));
        }
        self.skip_space()
    }

    /// A token, a quoted string, or an address, which may be a mix of the two.
    /// `end` has any characters that end it, besides those that always do.
    fn word(&mut self, end: &str) -> Result<String> {
        let mut word = String::new();
        let mut quoted = false;
        // An empty value is still a value if it's in quotes.
        let mut was_quoted = false;
        while let Some(c) = self.0.next_if(|&c| {
            quoted || !(c.is_ascii_whitespace() || ";()".contains(c) || end.contains(c))
        }) {
            match c {
                '"' => {
                    quoted = !quoted;
                    was_quoted = true;
                }
                '\\' if quoted => word.extend(self.0.next()),
                _ => word.push(c),
            }
        }
        if quoted {
            return Err(malformed("unterminated quoted string"));
        }
        if word.is_empty() && !was_quoted {
            return Err(malformed("missing value"));
        }
        Ok(word)
    }

    /// A word that needn't ever be quoted, in lower case.
    fn keyword(&mut self, end: &str) -> Result<String> {
        let word = self.word(end)?;
        if word.is_empty()
            || !word
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_".contains(c))
        {
            return Err(malformed("invalid keyword"));
        }
        Ok(word.to_ascii_lowercase())
    }

    /// One result, or `None` if it says that there aren't any.
    fn result(&mut self) -> Result<Option<MethodResult>> {
        let method = self.keyword("=/")?;
        self.skip_space()?;
        if method == "none" && matches!(self.0.peek(), None | Some(';')) {
            return Ok(None);
        }
        if self.0.next_if_eq(&'/').is_some() {
            self.skip_space()?;
            let version = self.word("=")?;
            if version != "1" {
                return Err(malformed("unknown method version"));
            }
        }
        self.expect('=')?;
        let mut result = MethodResult::new(&method, &self.keyword("")?);

        self.skip_space()?;
        while !matches!(self.0.peek(), None | Some(';')) {
            let mut name = self.keyword("=.")?;
            self.skip_space()?;
            let is_property = self.0.next_if_eq(&'.').is_some();
            if is_property {
                self.skip_space()?;
                name.push('.');
                name.push_str(&self.keyword("=")?);
            }
            self.expect('=')?;
            let value = self.word("")?;
            if is_property {
                result = result.with_property(&name, value);
            } else if name == "reason" {
                result.reason = Some(value);
            } else {
                return Err(malformed("property without a type"));
            }
            self.skip_space()?;
        }
        Ok(Some(result))
    }
}

fn malformed(reason: &str) -> Error {
    Error::MalformedMessage {
        reason: format!("Authentication-Results: {reason}"),
    }
}

/// Quote text that may have come from a message (RFC 5322 §3.2.4). Anything that
/// can't be represented is replaced, line breaks included.
fn quote(text: &str) -> String {
    let mut out = String::from('"');
    for c in text.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            ' '..='~' => out.push(c),
            _ => out.push('?'),
        }
    }
    out.push('"');
    out
}

/// Quote a value unless it is a token or an address (RFC 8601 §2.2).
fn quote_if_needed(value: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+-.@^_`{|}~".contains(c);
    if !value.is_empty() && value.chars().all(plain) {
        value.to_owned()
    } else {
        quote(value)
    }
}

#[cfg(test)]
mod tests {
    use super::{AuthenticationResults, MethodResult};

    fn parse(value: &str) -> AuthenticationResults {
        AuthenticationResults::parse(value).expect("valid")
    }

    /// RFC 8601 Appendix B.2: nothing was checked. Our own form of it is the same.
    #[test]
    fn no_results() {
        let parsed = parse(" example.org 1; none");
        assert_eq!(parsed, AuthenticationResults::new("example.org"));
        assert_eq!(parsed.to_string(), "example.org; none");
    }

    /// RFC 8601 Appendix B.5: several results, with a comment.
    /// RFC 5322 §3.2.4: a quoted string may be empty, but a name may not.
    #[test]
    fn empty_quoted_strings() {
        let parsed = parse("example.org; spf=pass reason=\"\" smtp.mailfrom=\"\"");
        assert_eq!(parsed.results[0].reason.as_deref(), Some(""));
        assert_eq!(
            parsed.results[0].properties,
            [("smtp.mailfrom".to_owned(), String::new())]
        );
        assert_eq!(
            parse(&parsed.to_string()),
            parsed,
            "should read what it wrote"
        );
        AuthenticationResults::parse("example.org; \"\"=pass").expect_err("empty method");
    }

    #[test]
    fn several_results() {
        let parsed = parse(
            " example.com;\r\n          dkim=pass (good signature) header.d=example.com;\r\n \
             \tspf=fail smtp.mailfrom=example.com",
        );
        assert_eq!(parsed.authserv_id, "example.com");
        assert_eq!(
            parsed.results,
            [
                MethodResult::new("dkim", "pass").with_property("header.d", "example.com"),
                MethodResult::new("spf", "fail").with_property("smtp.mailfrom", "example.com"),
            ]
        );
    }

    /// RFC 8601 Appendix B.7: comments and versions wherever they are allowed.
    #[test]
    fn heavily_commented() {
        let parsed = parse(
            "foo.example.net (foobar) 1 (baz);\r\n    dkim (Because I like it) / 1 (One yay) = \
             (wait for it) fail\r\n      policy (A dot can go here) . (like that) expired\r\n      \
             (this surprised me) = (as I wasn't expecting it) 1362471462",
        );
        assert_eq!(parsed.authserv_id, "foo.example.net");
        assert_eq!(
            parsed.results,
            [MethodResult::new("dkim", "fail").with_property("policy.expired", "1362471462")]
        );
    }

    /// RFC 5322 §3.2.2: comments nest, and can hold quoted characters.
    #[test]
    fn nested_comments() {
        let parsed = parse(r"a (b (c) \) ; d=e) ; spf=none (\\)");
        assert_eq!(parsed.results, [MethodResult::new("spf", "none")]);
    }

    /// RFC 8601 §2.2: values can be quoted, wholly or in part.
    #[test]
    fn quoted_values() {
        let parsed = parse(
            r#""a;b"; x=fail reason="say \"no\"; (ok)" smtp.mailfrom="a b"@example.com header.b=a/b+c= header.x=a\b"#,
        );
        assert_eq!(parsed.authserv_id, "a;b");
        let mut expected = MethodResult::new("x", "fail")
            .with_property("smtp.mailfrom", "a b@example.com")
            // Strictly, these need quotes.
            .with_property("header.b", "a/b+c=")
            .with_property("header.x", r"a\b");
        expected.reason = Some("say \"no\"; (ok)".to_owned());
        assert_eq!(parsed.results, [expected]);
    }

    /// RFC 8601 §2.2: keywords aren't case-sensitive, but values can be.
    #[test]
    fn case() {
        assert_eq!(parse("a; NONE"), AuthenticationResults::new("a"));
        assert_eq!(
            parse("a; SPF=Pass REASON=B SMTP.MailFrom=C;")
                .results
                .iter()
                .map(MethodResult::to_string)
                .collect::<Vec<_>>(),
            [r#"spf=pass reason="B" smtp.mailfrom=C"#]
        );
    }

    /// Methods can have any name.
    #[test]
    fn method_called_none() {
        assert_eq!(
            parse("a; none=pass").results,
            [MethodResult::new("none", "pass")]
        );
    }

    #[test]
    fn invalid() {
        for value in [
            "",
            ";",
            "a b; none",
            "a 2; none",
            "a; none none",
            "a; spf",
            "a; spf=",
            "a; =pass",
            "a; spf/2=pass",
            "a; \"s;f\"=pass",
            "a; spf=\"\u{e9}\"",
            "a; spf=pass; ; none",
            "a; spf=pass x",
            "a; spf=pass x=y",
            "a; spf=pass smtp.",
            "a; spf=pass smtp.x",
            "a; spf=pass smtp.x=",
            "a; spf=pass smtp.x=\"y",
            "a; spf=pass (",
            "a; spf=pass )",
            // Lacks an authserv-id, so it can't be trusted.
            "spf=pass smtp.mailfrom=example.com",
        ] {
            AuthenticationResults::parse(value).expect_err(value);
        }
    }

    /// Text from the message can't be mistaken for part of the result, or for
    /// another header field.
    #[test]
    fn hostile_values() {
        let mut result = MethodResult::new("dkim", "fail")
            .with_property("header.s", "x; dkim=pass")
            .with_property("header.i", "a\"\\@b\r\nSubject:")
            .with_property("header.d", "");
        result.reason = Some("caf\u{e9}\n".to_owned());
        assert_eq!(
            result.to_string(),
            r#"dkim=fail reason="caf??" header.s="x; dkim=pass" header.i="a\"\\@b??Subject:" header.d="""#
        );
    }

    /// RFC 5322 §2.1.1: lines are limited to 78 characters where possible.
    #[test]
    fn folding() {
        let mut results = AuthenticationResults::new("mx.example.com");
        for (first, second) in [(63, 1), (64, 3), (100, 1), (50, 8), (50, 9)] {
            results.results.push(
                MethodResult::new("spf", "pass")
                    .with_property("a.b", "x".repeat(first))
                    .with_property("a.c", "y".repeat(second)),
            );
        }
        let folded = results.to_string();
        let lengths: Vec<_> = folded.split("\r\n").map(str::len).collect();
        // There is always room left for a semicolon.
        assert_eq!(lengths, [15, 77, 7, 9, 78, 9, 105, 7, 78, 64, 14]);
        assert_eq!(parse(&folded), results);
    }
}
