//! The DNS lookups that SPF needs.

use std::net::{IpAddr, SocketAddr};

use hickory_resolver::TokioResolver;
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use thiserror::Error;
use tracing::debug;

/// The longest name that can be looked up (RFC 7208 §7.3).
const MAX_NAME: usize = 253;

/// The resolver could not be set up.
#[derive(Debug, Error)]
#[error("DNS resolver: {0}")]
pub struct SetupError(#[from] NetError);

/// The DNS couldn't give an answer, but might if asked again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LookupFailed;

/// Looks up DNS records, and caches them.
pub struct Resolver {
    inner: TokioResolver,
}

impl Resolver {
    /// Construct a resolver that uses the system's DNS configuration.
    ///
    /// # Errors
    ///
    /// Returns an error if the configuration can't be read.
    pub fn from_system_conf() -> Result<Self, SetupError> {
        let inner = TokioResolver::builder_tokio()?.build()?;
        Ok(Self { inner })
    }

    /// Construct a resolver that uses only the DNS server at `address`.
    ///
    /// # Errors
    ///
    /// Returns an error if the resolver can't be set up.
    pub fn with_server(address: SocketAddr) -> Result<Self, SetupError> {
        let connections = [ConnectionConfig::udp(), ConnectionConfig::tcp()]
            .map(|mut connection| {
                connection.port = address.port();
                connection
            })
            .to_vec();
        let server = NameServerConfig::new(address.ip(), true, connections);
        let config = ResolverConfig::from_parts(None, Vec::new(), vec![server]);
        let inner =
            TokioResolver::builder_with_config(config, TokioRuntimeProvider::default()).build()?;
        Ok(Self { inner })
    }

    /// The contents of each TXT record, with its strings joined together
    /// (RFC 7208 §3.3).
    pub(crate) async fn texts(&self, name: &Name) -> Result<Vec<Vec<u8>>, LookupFailed> {
        self.lookup(name, RecordType::TXT, |data| match data {
            RData::TXT(txt) => Some(txt.txt_data.concat()),
            _ => None,
        })
        .await
    }

    /// The addresses of a host that are of the same kind as `like`.
    pub(crate) async fn addresses(
        &self,
        name: &Name,
        like: IpAddr,
    ) -> Result<Vec<IpAddr>, LookupFailed> {
        let record_type = match like {
            IpAddr::V4(_) => RecordType::A,
            IpAddr::V6(_) => RecordType::AAAA,
        };
        self.lookup(name, record_type, |data| match data {
            RData::A(address) => Some(IpAddr::V4(address.0)),
            RData::AAAA(address) => Some(IpAddr::V6(address.0)),
            _ => None,
        })
        .await
    }

    /// The names of the hosts that receive mail for a domain.
    pub(crate) async fn mail_exchangers(&self, name: &Name) -> Result<Vec<Name>, LookupFailed> {
        self.lookup(name, RecordType::MX, |data| match data {
            RData::MX(mx) => Some(mx.exchange.clone()),
            _ => None,
        })
        .await
    }

    /// The names that the owner of an address claims for it.
    pub(crate) async fn pointers(&self, name: &Name) -> Result<Vec<Name>, LookupFailed> {
        self.lookup(name, RecordType::PTR, |data| match data {
            RData::PTR(name) => Some(name.0.clone()),
            _ => None,
        })
        .await
    }

    /// Look up a name, and return the data that `extract` picks out.
    ///
    /// There's none if the name doesn't exist, or has no records of this type.
    async fn lookup<T>(
        &self,
        name: &Name,
        record_type: RecordType,
        extract: fn(&RData) -> Option<T>,
    ) -> Result<Vec<T>, LookupFailed> {
        match self.inner.lookup(name.clone(), record_type).await {
            Ok(found) => Ok(found
                .answers()
                .iter()
                .filter_map(|record| extract(&record.data))
                .collect()),
            Err(NetError::Dns(DnsError::NoRecordsFound(_))) => Ok(Vec::new()),
            Err(error) => {
                debug!(%name, %record_type, %error, "DNS lookup failed");
                Err(LookupFailed)
            }
        }
    }
}

/// Make a policy's domain name fit for a lookup, by removing any dot from the
/// end and then as many labels as it takes from the start (RFC 7208 §7.3).
pub(crate) fn trim_name(name: &str) -> &str {
    let mut name = name.strip_suffix('.').unwrap_or(name);
    while name.len() > MAX_NAME
        && let Some((_, parent)) = name.split_once('.')
    {
        name = parent;
    }
    name
}

/// Convert a name for use in a lookup, unless it's one that can't exist.
///
/// This accepts more than hostnames can have, as macros can expand to anything.
pub(crate) fn to_name(name: &str) -> Option<Name> {
    if name.len() > MAX_NAME {
        return None;
    }
    // Fully qualified, or the system's search domains could supply a policy.
    Name::from_labels(name.split('.').map(str::as_bytes)).ok()
}

#[cfg(test)]
mod tests {
    use super::{to_name, trim_name};

    /// RFC 7208 §7.3: labels are removed from the left until it fits.
    #[test]
    fn long_names() {
        let label = "a".repeat(62);
        let longest = [label.as_str(); 4].join(".") + "ab";
        assert_eq!(longest.len(), 253);
        for (name, expected) in [
            ("example.com", "example.com"),
            ("example.com.", "example.com"),
            (&longest, &longest),
            (&format!("{longest}."), &longest),
            (&format!("b.{longest}"), &longest),
            (&format!("b.c.{longest}"), &longest),
        ] {
            assert_eq!(trim_name(name), expected, "{name}");
        }
    }

    /// RFC 1035 §2.3.4: the limits on names. An empty label isn't possible
    /// either.
    #[test]
    fn possible_names() {
        let longest = "a.".repeat(126) + "a";
        for (name, possible) in [
            ("example.com", true),
            ("_spf.example.com", true),
            ("a%b c.example.com", true),
            (&"a".repeat(63), true),
            (&"a".repeat(64), false),
            (&longest, true),
            (&format!("{longest}a"), false),
            ("", false),
            ("example..com", false),
            (".example.com", false),
        ] {
            assert_eq!(to_name(name).is_some(), possible, "{name}");
        }
        assert!(
            to_name("example.com").is_some_and(|name| name.is_fqdn()),
            "should be fully qualified"
        );
    }
}
