//! Key records without a DNS server, so that fuzzing stays off the network.

use std::net::{Ipv4Addr, SocketAddr};

use hickory_resolver::proto::rr::Name;

use super::{DkimDnsRecord, DkimResolver};
use crate::{Error, Result};

/// TXT records, given as name and value.
pub(super) type Records = &'static [(&'static str, &'static str)];

impl DkimResolver {
    /// Construct a resolver that knows only `records`. Other names don't exist.
    ///
    /// # Errors
    ///
    /// Returns an error if the resolver cannot be set up.
    pub fn canned(records: Records) -> Result<Self> {
        let mut resolver = Self::with_server(SocketAddr::from((Ipv4Addr::LOCALHOST, 9)))?;
        resolver.canned = Some(records);
        Ok(resolver)
    }
}

pub(super) fn answer(records: Records, name: &Name) -> Result<DkimDnsRecord> {
    let name = name.to_string();
    let (_, txt) = records
        .iter()
        .find(|(record, _)| {
            name.strip_suffix('.')
                .is_some_and(|name| name.eq_ignore_ascii_case(record))
        })
        .ok_or_else(|| Error::DnsPermError("no TXT record found".to_owned()))?;
    DkimDnsRecord::parse(txt)
}
