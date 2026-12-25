//! Evaluation of a domain's policy (RFC 7208 §4).

use std::fmt;
use std::net::IpAddr;
use std::pin::Pin;
use std::time::Duration;

use hickory_resolver::proto::rr::Name;
use tokio::time::timeout;

use crate::dns::{LookupFailed, Resolver, to_name, trim_name};
use crate::macros::{MacroString, Values, reverse_name};
use crate::record::{Mechanism, Record, in_network};

/// How many terms may need lookups, how many hosts may receive mail for a
/// domain, and how many of a client's names are considered (RFC 7208 §4.6.4).
const MAX_LOOKUPS: usize = 10;

/// How many lookups may find nothing (RFC 7208 §4.6.4).
const MAX_VOID_LOOKUPS: usize = 2;

/// How long to spend on a policy (RFC 7208 §4.6.4).
const TIME_LIMIT: Duration = Duration::from_secs(20);

/// A client that has no name in the DNS is given this one (RFC 7208 §7.3).
const UNKNOWN_CLIENT: &str = "unknown";

/// What a policy says about a client (RFC 7208 §2.6).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// There is no policy, or no domain that could have one.
    None,
    /// The domain makes no claim about the client.
    Neutral,
    /// The client may use the domain.
    Pass,
    /// The client may not use the domain.
    Fail,
    /// The client probably may not use the domain.
    SoftFail,
    /// The DNS didn't answer. It might if we tried again.
    TempError,
    /// The policy is invalid.
    PermError,
}

impl Outcome {
    /// The outcome as it's written in an `Authentication-Results` header
    /// (RFC 8601 §2.7.2).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Neutral => "neutral",
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::SoftFail => "softfail",
            Self::TempError => "temperror",
            Self::PermError => "permerror",
        }
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The outcome of a check, and why if it's an error.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict {
    /// What the policy says.
    pub outcome: Outcome,
    /// What went wrong, for people to read. It never has text from the policy.
    pub reason: Option<&'static str>,
}

/// Checks clients against the policies of the domains that they use.
pub struct Verifier {
    resolver: Resolver,
}

impl Verifier {
    /// Construct a verifier. Use the same one for every check, so that the
    /// resolver's cache is shared.
    #[must_use]
    pub const fn new(resolver: Resolver) -> Self {
        Self { resolver }
    }

    /// Check the name that a client gave in `HELO` (RFC 7208 §2.3).
    ///
    /// If the reverse-path is null, this is the only check there is to make
    /// (RFC 7208 §2.4).
    pub async fn verify_helo(&self, client: IpAddr, helo: &str) -> Verdict {
        self.verify(client, "", helo, helo).await
    }

    /// Check the address that a client gave in `MAIL FROM` (RFC 7208 §2.4).
    ///
    /// A policy can also depend on the name given in `HELO`.
    pub async fn verify_mail_from(
        &self,
        client: IpAddr,
        local_part: &str,
        domain: &str,
        helo: &str,
    ) -> Verdict {
        self.verify(client, local_part, domain, helo).await
    }

    async fn verify(&self, client: IpAddr, local_part: &str, domain: &str, helo: &str) -> Verdict {
        let mut evaluation = Evaluation {
            resolver: &self.resolver,
            // IPv4 even if it arrived over IPv6 (RFC 7208 §5).
            client: client.to_canonical(),
            local_part: if local_part.is_empty() {
                "postmaster"
            } else {
                local_part
            },
            sender_domain: domain,
            helo,
            lookups_left: MAX_LOOKUPS,
            void_lookups_left: MAX_VOID_LOOKUPS,
            client_names: None,
        };
        // A name with a single label isn't anyone's domain (RFC 7208 §4.3).
        let result = if domain.contains('.') {
            timeout(TIME_LIMIT, evaluation.check_host(domain.to_owned()))
                .await
                .unwrap_or(Err(Stop::TempError("took too long")))
        } else {
            Err(Stop::NoPolicy)
        };
        let (outcome, reason) = match result {
            Ok(outcome) => (outcome, None),
            Err(Stop::NoPolicy) => (Outcome::None, None),
            Err(Stop::TempError(reason)) => (Outcome::TempError, Some(reason)),
            Err(Stop::PermError(reason)) => (Outcome::PermError, Some(reason)),
        };
        Verdict { outcome, reason }
    }
}

/// Why an evaluation ended without the policy saying anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    NoPolicy,
    TempError(&'static str),
    PermError(&'static str),
}

impl Stop {
    /// A policy that refers to a domain without one is invalid (RFC 7208 §5.2
    /// and §6.1).
    const fn in_reference(self) -> Self {
        match self {
            Self::NoPolicy => Self::PermError("refers to a domain that has no policy"),
            other => other,
        }
    }
}

impl From<LookupFailed> for Stop {
    fn from(_: LookupFailed) -> Self {
        Self::TempError("DNS lookup failed")
    }
}

/// One check, including those of any other policies that it leads to.
struct Evaluation<'a> {
    resolver: &'a Resolver,
    client: IpAddr,
    local_part: &'a str,
    sender_domain: &'a str,
    helo: &'a str,
    /// How many more terms can need lookups.
    lookups_left: usize,
    /// How many more lookups can find nothing.
    void_lookups_left: usize,
    /// The client's validated names, once something has needed them.
    client_names: Option<Vec<Name>>,
}

impl Evaluation<'_> {
    /// The `check_host()` function (RFC 7208 §4).
    fn check_host(
        &mut self,
        mut domain: String,
    ) -> Pin<Box<dyn Future<Output = Result<Outcome, Stop>> + Send + '_>> {
        // Boxed because policies can include others.
        Box::pin(async move {
            let mut record = self.policy(&domain).await?;
            loop {
                for directive in &record.directives {
                    if self.matches(&directive.mechanism, &domain).await? {
                        return Ok(directive.outcome);
                    }
                }
                let Some(redirect) = record.redirect else {
                    return Ok(Outcome::Neutral);
                };
                self.count_lookup()?;
                domain = self.expand(&redirect, &domain).await;
                record = self.policy(&domain).await.map_err(Stop::in_reference)?;
            }
        })
    }

    /// Look up a domain's policy (RFC 7208 §4.4 and §4.5).
    async fn policy(&self, domain: &str) -> Result<Record, Stop> {
        let name = to_name(domain).ok_or(Stop::NoPolicy)?;
        let texts = self.resolver.texts(&name).await?;
        let mut policies = texts.iter().filter(|text| Record::is_policy(text));
        let policy = policies.next().ok_or(Stop::NoPolicy)?;
        if policies.next().is_some() {
            return Err(Stop::PermError("domain has more than one policy"));
        }
        Record::parse(policy).ok_or(Stop::PermError("policy is malformed"))
    }

    /// Does the client match a mechanism (RFC 7208 §5)?
    async fn matches(&mut self, mechanism: &Mechanism, domain: &str) -> Result<bool, Stop> {
        let target = match mechanism {
            Mechanism::All => return Ok(true),
            Mechanism::Network(network, length) => {
                return Ok(in_network(self.client, *network, *length));
            }
            Mechanism::Include(target) | Mechanism::Exists(target) => Some(target),
            Mechanism::Host(target, _)
            | Mechanism::MailExchanger(target, _)
            | Mechanism::ClientName(target) => target.as_ref(),
        };
        self.count_lookup()?;
        let target = match target {
            Some(target) => self.expand(target, domain).await,
            None => domain.to_owned(),
        };
        if matches!(mechanism, Mechanism::Include(_)) {
            let included = self.check_host(target).await;
            return Ok(included.map_err(Stop::in_reference)? == Outcome::Pass);
        }

        // Macros can make names that aren't possible, which match nothing.
        let Some(target) = to_name(&target) else {
            return Ok(false);
        };
        match mechanism {
            Mechanism::Host(_, lengths) => {
                let addresses = self.addresses(&target, self.client).await?;
                Ok(addresses
                    .iter()
                    .any(|&address| lengths.matches(self.client, address)))
            }
            Mechanism::MailExchanger(_, lengths) => {
                let hosts = self.resolver.mail_exchangers(&target).await?;
                self.count_void(&hosts)?;
                if hosts.len() > MAX_LOOKUPS {
                    return Err(Stop::PermError("too many MX records"));
                }
                for host in hosts {
                    let addresses = self.addresses(&host, self.client).await?;
                    if addresses
                        .iter()
                        .any(|&address| lengths.matches(self.client, address))
                    {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Mechanism::ClientName(_) => Ok(self
                .client_names()
                .await
                .iter()
                .any(|name| target.zone_of(name))),
            // Always an IPv4 lookup, whatever the client is (RFC 7208 §5.7).
            _ => {
                let any = IpAddr::from([0, 0, 0, 0]);
                Ok(!self.addresses(&target, any).await?.is_empty())
            }
        }
    }

    /// Look up a host that the policy refers to.
    async fn addresses(&mut self, host: &Name, like: IpAddr) -> Result<Vec<IpAddr>, Stop> {
        let addresses = self.resolver.addresses(host, like).await?;
        self.count_void(&addresses)?;
        Ok(addresses)
    }

    /// The client's names, from its PTR records, if they lead back to its
    /// address (RFC 7208 §5.5).
    ///
    /// Failures only mean fewer names. They don't count towards the policy's
    /// limits, because the domain has no say in the client's records.
    async fn client_names(&mut self) -> &[Name] {
        if self.client_names.is_none() {
            let mut valid = Vec::new();
            if let Some(reverse) = to_name(&reverse_name(self.client)) {
                let names = self.resolver.pointers(&reverse).await.unwrap_or_default();
                for name in names.into_iter().take(MAX_LOOKUPS) {
                    let addresses = self.resolver.addresses(&name, self.client).await;
                    if addresses.is_ok_and(|addresses| addresses.contains(&self.client)) {
                        valid.push(name);
                    }
                }
            }
            self.client_names = Some(valid);
        }
        self.client_names.as_deref().unwrap_or_default()
    }

    /// The name to use for the client in macros. The best is the domain itself,
    /// and the next best is one below it (RFC 7208 §7.3).
    async fn client_name(&mut self, domain: &str) -> String {
        let domain = to_name(domain);
        let names = self.client_names().await;
        let same = names.iter().find(|name| Some(*name) == domain.as_ref());
        let below = || {
            let domain = domain.as_ref()?;
            names.iter().find(|name| domain.zone_of(name))
        };
        same.or_else(below).or_else(|| names.first()).map_or_else(
            || UNKNOWN_CLIENT.to_owned(),
            |name| trim_name(&name.to_string()).to_owned(),
        )
    }

    /// Expand the macros in a name that's in `domain`'s policy.
    async fn expand(&mut self, target: &MacroString, domain: &str) -> String {
        let client_name = if target.uses_client_name() {
            self.client_name(domain).await
        } else {
            String::new()
        };
        let expanded = target.expand(&Values {
            local_part: self.local_part,
            sender_domain: self.sender_domain,
            domain,
            address: self.client,
            client_name: &client_name,
            helo: self.helo,
        });
        trim_name(&expanded).to_owned()
    }

    const fn count_lookup(&mut self) -> Result<(), Stop> {
        let Some(left) = self.lookups_left.checked_sub(1) else {
            return Err(Stop::PermError("too many DNS lookups"));
        };
        self.lookups_left = left;
        Ok(())
    }

    const fn count_void<T>(&mut self, found: &[T]) -> Result<(), Stop> {
        if !found.is_empty() {
            return Ok(());
        }
        let Some(left) = self.void_lookups_left.checked_sub(1) else {
            return Err(Stop::PermError("too many DNS lookups that found nothing"));
        };
        self.void_lookups_left = left;
        Ok(())
    }
}
