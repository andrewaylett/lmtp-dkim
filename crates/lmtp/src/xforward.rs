//! Postfix's `XFORWARD` extension, which tells us about the client that sent
//! a message to the MTA that's now sending it to us.
//!
//! The specification is Postfix's [XFORWARD_README]. It isn't an RFC. Postfix
//! uses the extension with a before-queue filter (`smtpd_proxy_filter`), but
//! otherwise only if `lmtp_send_xforward_command = yes`.
//!
//! We only use the two attributes that SPF needs, but ask for them all so that we
//! can pass them on. Otherwise, the next hop would log every message as having
//! come from us.
//!
//! # Trust
//!
//! The specification says to accept the command only from authorised clients.
//! We take every client that can connect to be authorised, so the listener must
//! be out of reach of anything else.
//!
//! [XFORWARD_README]: https://www.postfix.org/XFORWARD_README.html

use std::fmt;
use std::net::IpAddr;

/// The keyword and attributes to announce in the reply to `LHLO`.
pub(crate) const EXTENSION: &str = "XFORWARD NAME ADDR PORT PROTO HELO IDENT SOURCE";

const UNAVAILABLE: &str = "[UNAVAILABLE]";

/// What's known about the client that a message originally came from.
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Origin {
    /// The client's address.
    pub address: Option<IpAddr>,
    /// The name that the client gave in `HELO` or `EHLO`.
    ///
    /// It can be any printable ASCII. Anything else is replaced with `?`.
    pub helo: Option<String>,
    /// Everything we were told, to be passed on.
    attributes: Vec<Attribute>,
}

/// An attribute in an `XFORWARD` command.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    name: &'static str,
    /// The value as it was sent.
    encoded: String,
    value: Value,
}

/// What an attribute means to us.
///
/// The value is [`None`] if it was given as `[UNAVAILABLE]`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    /// `ADDR`, for [`Origin::address`].
    Address(Option<IpAddr>),
    /// `HELO`, for [`Origin::helo`].
    Helo(Option<String>),
    /// An attribute that we don't use.
    Other,
}

impl fmt::Display for Attribute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}={}", self.name, self.encoded)
    }
}

impl Origin {
    /// Set the given attributes, leaving any others as they were.
    pub(crate) fn update(&mut self, attributes: Vec<Attribute>) {
        for attribute in attributes {
            match &attribute.value {
                Value::Address(address) => self.address = *address,
                Value::Helo(helo) => self.helo.clone_from(helo),
                Value::Other => {}
            }
            self.attributes.retain(|old| old.name != attribute.name);
            self.attributes.push(attribute);
        }
    }

    /// The commands that pass this on to a server that accepts the attributes in
    /// `offered`, which is a list separated by spaces.
    pub(crate) fn commands(&self, offered: &str) -> impl Iterator<Item = String> {
        self.attributes
            .iter()
            .filter(|attribute| {
                offered
                    .split_ascii_whitespace()
                    .any(|name| name.eq_ignore_ascii_case(attribute.name))
            })
            // One at a time, so that no command is too long.
            .map(|attribute| format!("XFORWARD {attribute}"))
    }
}

/// Parse the parameters of the command.
///
/// Returns [`None`] if they're malformed.
pub(crate) fn parse(parameters: &str) -> Option<Vec<Attribute>> {
    let attributes: Vec<_> = parameters
        .split_ascii_whitespace()
        .map(parse_attribute)
        .collect::<Option<_>>()?;
    (!attributes.is_empty()).then_some(attributes)
}

fn parse_attribute(parameter: &str) -> Option<Attribute> {
    let (name, encoded) = parameter.split_once('=')?;
    let name = EXTENSION
        .split(' ')
        .skip(1)
        .find(|known| name.eq_ignore_ascii_case(known))?;
    let decoded = decode_xtext(encoded)?;
    let decoded = Some(decoded).filter(|value| !value.eq_ignore_ascii_case(UNAVAILABLE));
    let value = match (name, decoded) {
        ("ADDR", None) => Value::Address(None),
        ("ADDR", Some(address)) => Value::Address(Some(parse_address(&address)?)),
        ("HELO", helo) => Value::Helo(helo),
        _ => Value::Other,
    };
    Some(Attribute {
        name,
        encoded: encoded.to_owned(),
        value,
    })
}

fn parse_address(value: &str) -> Option<IpAddr> {
    match value.split_at_checked(5) {
        Some((prefix, address)) if prefix.eq_ignore_ascii_case("IPV6:") => {
            address.parse().ok().map(IpAddr::V6)
        }
        _ => value.parse().ok().map(IpAddr::V4),
    }
}

/// Decode a non-empty `xtext` value (RFC 3461 §4), in which `+` comes before
/// the hexadecimal form of a byte.
fn decode_xtext(value: &str) -> Option<String> {
    if !value.bytes().all(|byte| byte.is_ascii_graphic()) {
        return None;
    }
    let mut bytes = value.bytes();
    let mut decoded = String::new();
    while let Some(byte) = bytes.next() {
        let byte = if byte == b'+' {
            let mut digit = || char::from(bytes.next()?).to_digit(16);
            u8::try_from(digit()? * 16 + digit()?).ok()?
        } else {
            byte
        };
        decoded.push(if byte.is_ascii_graphic() {
            byte.into()
        } else {
            '?'
        });
    }
    (!decoded.is_empty()).then_some(decoded)
}

#[cfg(test)]
mod tests {
    use super::{Origin, Value, parse};

    fn address(value: &str) -> Value {
        Value::Address(Some(value.parse().expect("valid address")))
    }

    fn helo(value: &str) -> Value {
        Value::Helo(Some(value.to_owned()))
    }

    fn values(parameters: &str) -> Vec<Value> {
        let attributes = parse(parameters).expect(parameters);
        attributes.into_iter().map(|a| a.value).collect()
    }

    /// `XFORWARD_README`: the names of attributes are case-insensitive, and an
    /// IPv6 address has a prefix.
    #[test]
    fn attributes() {
        for (parameters, expected) in [
            ("ADDR=192.0.2.1", vec![address("192.0.2.1")]),
            ("addr=ipv6:2001:db8::1", vec![address("2001:db8::1")]),
            ("ADDR=[UNAVAILABLE]", vec![Value::Address(None)]),
            ("HELO=[unavailable]", vec![Value::Helo(None)]),
            (
                "ADDR=192.0.2.1 HELO=mail.example.com",
                vec![address("192.0.2.1"), helo("mail.example.com")],
            ),
            (
                "NAME=a PORT=1 PROTO=ESMTP IDENT=x SOURCE=REMOTE",
                vec![Value::Other; 5],
            ),
        ] {
            assert_eq!(values(parameters), expected, "{parameters}");
        }
    }

    /// `XFORWARD_README`: anything else is an error.
    #[test]
    fn malformed() {
        for parameters in [
            "",
            "ADDR",
            "ADDR=",
            "ADDR=2001:db8::1",
            "ADDR=IPV6:192.0.2.1",
            "ADDR=mail.example.com",
            "HELO=+4",
            "HELO=a\0",
            "HELO=\u{e9}",
            "HELO=+4g",
            "OTHER=1",
            "ADDR=192.0.2.1 OTHER=1",
        ] {
            assert_eq!(parse(parameters), None, "{parameters}");
        }
    }

    /// RFC 3461 §4: `+` comes before the hexadecimal form of a byte. The client
    /// chooses the name, so it might decode to something that isn't safe.
    #[test]
    fn xtext() {
        for (encoded, decoded) in [
            ("a+2Bb", "a+b"),
            ("a+3Db+7Ec", "a=b~c"),
            ("a+0Db+20c+C3+A9", "a?b?c??"),
        ] {
            let parsed = values(&format!("HELO={encoded}"));
            assert_eq!(parsed, [helo(decoded)], "{encoded}");
        }
    }

    /// `XFORWARD_README`: each command only updates the attributes it has.
    #[test]
    fn update() {
        let mut origin = Origin::default();
        let mut update = |parameters| {
            origin.update(parse(parameters).expect(parameters));
            origin.clone()
        };
        update("ADDR=192.0.2.1 HELO=a");
        let origin = update("HELO=b");
        assert_eq!(origin.address, "192.0.2.1".parse().ok());
        assert_eq!(origin.helo.as_deref(), Some("b"));
        assert_eq!(update("ADDR=[UNAVAILABLE]").address, None);
    }

    /// `XFORWARD_README`: only attributes that the server announces can be sent.
    /// They're passed on exactly as they came.
    #[test]
    fn commands() {
        let mut origin = Origin::default();
        for parameters in [
            "name=[UNAVAILABLE] ADDR=192.0.2.1 HELO=a",
            "HELO=a+2Bb PORT=25",
        ] {
            origin.update(parse(parameters).expect(parameters));
        }
        let commands: Vec<_> = origin.commands(" NAME helo ADDR OTHER").collect();
        assert_eq!(
            commands,
            [
                "XFORWARD NAME=[UNAVAILABLE]",
                "XFORWARD ADDR=192.0.2.1",
                "XFORWARD HELO=a+2Bb"
            ]
        );
        assert_eq!(origin.commands("").count(), 0);
    }
}
