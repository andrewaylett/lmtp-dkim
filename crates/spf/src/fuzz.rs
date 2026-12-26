//! What the fuzz target needs to reach, which is otherwise private.

use std::net::IpAddr;

use crate::macros::Values;
use crate::record::{Mechanism, Record};

/// Parse a policy, and expand every macro in it.
pub fn policy(text: &[u8], local_part: &str, domain: &str, client: IpAddr) {
    let Some(record) = Record::parse(text) else {
        return;
    };
    let targets = record
        .directives
        .iter()
        .filter_map(|directive| match &directive.mechanism {
            Mechanism::Include(target) | Mechanism::Exists(target) => Some(target),
            Mechanism::Host(target, _)
            | Mechanism::MailExchanger(target, _)
            | Mechanism::ClientName(target) => target.as_ref(),
            Mechanism::All | Mechanism::Network(..) => None,
        })
        .chain(record.redirect.as_ref());
    for target in targets {
        let _ = target.expand(&Values {
            local_part,
            sender_domain: domain,
            domain,
            address: client,
            client_name: domain,
            helo: domain,
        });
    }
}
