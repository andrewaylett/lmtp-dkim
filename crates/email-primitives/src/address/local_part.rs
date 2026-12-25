use crate::address;
use winnow::Parser;
use winnow::combinator::alt;

/// The local part of an email address (left of `@`).
///
/// Per RFC 5321 section 4.1.2, the local part is either a `dot-atom` or a
/// `quoted-string`. We preserve the original representation including any
/// quoting. Two local parts that compare equal as strings are equal.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LocalPart(pub(crate) String);

impl LocalPart {
    /// The raw string value, preserving original quoting.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// What this stands for, without any quoting (RFC 5321 section 4.1.2).
    #[must_use]
    pub fn unquoted(&self) -> String {
        let Some(quoted) = self.0.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
            return self.0.clone();
        };
        let mut chars = quoted.chars();
        let mut unquoted = String::new();
        while let Some(c) = chars.next() {
            if c == '\\' {
                unquoted.extend(chars.next());
            } else {
                unquoted.push(c);
            }
        }
        unquoted
    }
}

impl std::fmt::Display for LocalPart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Parse the local-part of an address (dot-atom or quoted-string).
pub(crate) fn parse_local_part(s: &str) -> Option<LocalPart> {
    let mut input = s;
    let result = alt((address::dot_atom, address::quoted_string)).parse_next(&mut input);
    match result {
        Ok(matched) if input.is_empty() && matched == s => Some(LocalPart(s.to_owned())),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::parse_local_part;

    /// RFC 5321 §4.1.2: quotes and the backslashes in quoted pairs aren't part
    /// of the name.
    #[test]
    fn unquoted() {
        for (local_part, expected) in [
            ("alice", "alice"),
            ("\"alice\"", "alice"),
            ("\"a\\\"b\\\\ c\"", "a\"b\\ c"),
        ] {
            let parsed = parse_local_part(local_part).expect("valid local part");
            assert_eq!(parsed.unquoted(), expected);
        }
    }
}
