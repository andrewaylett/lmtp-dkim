//! Postfix's `XFORWARD` extension, which tells us about the client that sent
//! a message to the MTA that's now sending it to us.
//!
//! The specification is Postfix's [XFORWARD_README]. It isn't an RFC. Postfix
//! uses the extension with a before-queue filter (`smtpd_proxy_filter`), but
//! otherwise only if `lmtp_send_xforward_command = yes`.
//!
//! There are other attributes, but we only ask for the two that SPF needs, by
//! listing them in the reply to `LHLO` or `EHLO`.
//!
//! # Trust
//!
//! The specification says to accept the command only from authorised clients.
//! We take every client that can connect to be authorised, so the listener must
//! be out of reach of anything else.
//!
//! [XFORWARD_README]: https://www.postfix.org/XFORWARD_README.html

use std::net::IpAddr;

/// The keyword and attributes to announce in the reply to `LHLO`.
pub(crate) const EXTENSION: &str = "XFORWARD ADDR HELO";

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
}

/// An attribute in an `XFORWARD` command.
///
/// The value is [`None`] if it was given as `[UNAVAILABLE]`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attribute {
    /// `ADDR`, for [`Origin::address`].
    Address(Option<IpAddr>),
    /// `HELO`, for [`Origin::helo`].
    Helo(Option<String>),
    /// An attribute that we don't use.
    Other,
}

impl Origin {
    /// Set the given attributes, leaving any others as they were.
    pub(crate) fn update(&mut self, attributes: Vec<Attribute>) {
        for attribute in attributes {
            match attribute {
                Attribute::Address(address) => self.address = address,
                Attribute::Helo(helo) => self.helo = helo,
                Attribute::Other => {}
            }
        }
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
    let (name, value) = parameter.split_once('=')?;
    let value = decode_xtext(value)?;
    let value = Some(value).filter(|value| !value.eq_ignore_ascii_case(UNAVAILABLE));
    match name.to_ascii_uppercase().as_str() {
        "ADDR" => match value {
            Some(value) => parse_address(&value).map(|address| Attribute::Address(Some(address))),
            None => Some(Attribute::Address(None)),
        },
        "HELO" => Some(Attribute::Helo(value)),
        "NAME" | "PORT" | "PROTO" | "IDENT" | "SOURCE" => Some(Attribute::Other),
        _ => None,
    }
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
    use super::{Attribute, Origin, parse};

    fn address(value: &str) -> Attribute {
        Attribute::Address(Some(value.parse().expect("valid address")))
    }

    fn helo(value: &str) -> Attribute {
        Attribute::Helo(Some(value.to_owned()))
    }

    /// `XFORWARD_README`: the names of attributes are case-insensitive, and an
    /// IPv6 address has a prefix.
    #[test]
    fn attributes() {
        for (parameters, expected) in [
            ("ADDR=192.0.2.1", vec![address("192.0.2.1")]),
            ("addr=ipv6:2001:db8::1", vec![address("2001:db8::1")]),
            ("ADDR=[UNAVAILABLE]", vec![Attribute::Address(None)]),
            ("HELO=[unavailable]", vec![Attribute::Helo(None)]),
            (
                "ADDR=192.0.2.1 HELO=mail.example.com",
                vec![address("192.0.2.1"), helo("mail.example.com")],
            ),
            (
                "NAME=a PORT=1 PROTO=ESMTP IDENT=x SOURCE=REMOTE",
                vec![Attribute::Other; 5],
            ),
        ] {
            assert_eq!(parse(parameters), Some(expected), "{parameters}");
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
            let parsed = parse(&format!("HELO={encoded}"));
            assert_eq!(parsed, Some(vec![helo(decoded)]), "{encoded}");
        }
    }

    /// `XFORWARD_README`: each command only updates the attributes it has.
    #[test]
    fn update() {
        let mut origin = Origin::default();
        origin.update(vec![address("192.0.2.1"), helo("a")]);
        origin.update(vec![helo("b")]);
        assert_eq!(origin.address, "192.0.2.1".parse().ok());
        assert_eq!(origin.helo.as_deref(), Some("b"));
        origin.update(vec![Attribute::Address(None)]);
        assert_eq!(origin.address, None);
    }
}
