//! The limits on the work that a policy can cause, over arbitrary policies.

#[cfg(test)]
#[path = "support/dns.rs"]
mod dns;

#[cfg(test)]
mod properties {
    use std::net::{IpAddr, Ipv4Addr};

    use super::dns;
    use proptest::collection::vec;
    use proptest::option;
    use proptest::prelude::*;
    use spf::{Outcome, Resolver, Verifier};

    /// How many terms may need lookups (RFC 7208 §4.6.4).
    const MAX_LOOKUPS: usize = 10;

    #[derive(Debug, Clone)]
    struct Policy {
        terms: Vec<Term>,
        end: End,
    }

    #[derive(Debug, Clone)]
    enum End {
        All,
        Nothing,
        Redirect(prop::sample::Index),
    }

    #[derive(Debug, Clone)]
    enum Term {
        /// Needs a lookup, and doesn't match.
        Host,
        Include(prop::sample::Index),
        /// Matches the client or not, without a lookup.
        Network(bool),
    }

    /// What RFC 7208 says the answer is, or [`None`] if it takes too much work.
    fn expected(policies: &[Policy], index: usize, lookups_left: &mut usize) -> Option<Outcome> {
        let policy = &policies[index];
        for term in &policy.terms {
            match term {
                Term::Host => *lookups_left = lookups_left.checked_sub(1)?,
                Term::Include(target) => {
                    *lookups_left = lookups_left.checked_sub(1)?;
                    let target = target.index(policies.len());
                    if expected(policies, target, lookups_left)? == Outcome::Pass {
                        return Some(Outcome::Pass);
                    }
                }
                Term::Network(true) => return Some(Outcome::Pass),
                Term::Network(false) => {}
            }
        }
        match &policy.end {
            End::All => Some(Outcome::Fail),
            End::Nothing => Some(Outcome::Neutral),
            End::Redirect(target) => {
                *lookups_left = lookups_left.checked_sub(1)?;
                expected(policies, target.index(policies.len()), lookups_left)
            }
        }
    }

    fn policy() -> impl Strategy<Value = Policy> {
        let term = prop_oneof![
            3 => Just(Term::Host),
            3 => any::<prop::sample::Index>().prop_map(Term::Include),
            1 => proptest::bool::weighted(0.2).prop_map(Term::Network),
        ];
        let end =
            option::of(any::<prop::sample::Index>()).prop_flat_map(|redirect| match redirect {
                Some(target) => Just(End::Redirect(target)).boxed(),
                None => prop_oneof![Just(End::All), Just(End::Nothing)].boxed(),
            });
        (vec(term, 0..5), end).prop_map(|(terms, end)| Policy { terms, end })
    }

    /// The records for the policies, `d0.test` and up.
    fn zone(policies: &[Policy]) -> Vec<Vec<String>> {
        let name = |index: prop::sample::Index| format!("d{}.test", index.index(policies.len()));
        let mut records = vec![vec![
            "host.test".to_owned(),
            "A".to_owned(),
            "192.0.2.200".to_owned(),
        ]];
        for (index, policy) in policies.iter().enumerate() {
            let mut terms = vec!["v=spf1".to_owned()];
            terms.extend(policy.terms.iter().map(|term| match term {
                Term::Host => "a:host.test".to_owned(),
                Term::Include(target) => format!("include:{}", name(*target)),
                Term::Network(true) => "ip4:192.0.2.1".to_owned(),
                Term::Network(false) => "ip4:192.0.2.2".to_owned(),
            }));
            match policy.end {
                End::All => terms.push("-all".to_owned()),
                End::Nothing => {}
                End::Redirect(target) => terms.push(format!("redirect={}", name(target))),
            }
            let text = terms.join(" ");
            records.push(vec![format!("d{index}.test"), "TXT".to_owned(), text]);
        }
        records
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        /// RFC 7208 §4.6.4: however policies refer to each other, including in
        /// circles, evaluation ends, and gives up after ten lookups.
        #[test]
        fn lookups_are_limited(policies in vec(policy(), 1..8)) {
            let server = dns::serve(&zone(&policies));
            let runtime = tokio::runtime::Runtime::new().expect("runtime");
            let verdict = runtime.block_on(async {
                let resolver = Resolver::with_server(server).expect("resolver");
                let client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
                Verifier::new(resolver)
                    .verify_mail_from(client, "alice", "d0.test", "client.test")
                    .await
            });
            let mut lookups_left = MAX_LOOKUPS;
            let want = expected(&policies, 0, &mut lookups_left).unwrap_or(Outcome::PermError);
            prop_assert_eq!(verdict.outcome, want);
        }
    }
}
