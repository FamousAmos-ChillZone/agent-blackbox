//! The egress proxy: the ONE way a sandboxed agent reaches the internet when its internet limit
//! is on (design DEC-142, LOOP-001). OS-neutral: only `std::net`.
//!
//! Each sandboxed agent's sandbox refuses every network connection but one: its own port on
//! 127.0.0.1, where [`serve::serve_on`] listens for that agent alone (the port IS the agent's
//! identity — no other sandbox may reach it). The agent's launcher points its tools here
//! (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`). For each request the proxy:
//!
//! 1. reads the head ([`request`]): `CONNECT host:port`, or plain HTTP in absolute form;
//! 2. decides ([`decide`]): a known-bad destination (the same lists DNS Shield and the Threat
//!    Firewall use) is refused; with an allow-list, only its hosts; port 22 (git over ssh) only
//!    to hosts the agent's rules allow ([`AgentRules::ssh_hosts`]);
//! 3. resolves the name and refuses an address of this machine or no-one's ([`address_refused`]
//!    before connecting, the local-equals-peer check after) — a tunnel to localhost would walk
//!    around the sandbox's own refusals (ssh into this Mac, the local services);
//! 4. relays bytes both ways; a refusal answers `403` with the reason in words, so the tool's
//!    error says what Blackbox refused and why.
//!
//! Working defaults until the founder answers DEC-142: everything but known-bad, an optional
//! allow-list per agent, ssh only to allowed hosts.
//!
//! Pattern: **Strategy** — the known-bad check is a function the daemon hands in
//! ([`serve::Proxy::new`]), so the core never owns the lists.

pub mod request;
pub mod serve;

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// The ssh port: a tunnel to it is git over ssh (or a login) and is allowed only to the hosts the
/// agent's rules allow.
pub const SSH_PORT: u16 = 22;
/// The ssh hosts an agent with no allow-list may reach: the common git hosts (ssh.github.com is
/// GitHub's ssh-over-443 name).
pub const DEFAULT_SSH_HOSTS: &[&str] = &["github.com", "ssh.github.com", "gitlab.com", "bitbucket.org", "codeberg.org"];

/// One agent's internet rules, as the plan states them.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AgentRules {
    /// The agent's sandbox policy digest (what its events are reported under).
    pub digest: String,
    /// The agent's own port on 127.0.0.1.
    pub port: u16,
    /// Hosts (and their sub-domains) the agent may reach; empty: every host but known-bad.
    pub allow: Vec<String>,
}

impl AgentRules {
    /// The hosts a tunnel to port 22 may reach: the allow-list when there is one, else
    /// [`DEFAULT_SSH_HOSTS`].
    pub fn ssh_hosts(&self) -> Vec<&str> {
        if self.allow.is_empty() {
            DEFAULT_SSH_HOSTS.to_vec()
        } else {
            self.allow.iter().map(String::as_str).collect()
        }
    }
}

/// Why the proxy refused a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    /// The head was not a request the proxy serves.
    BadRequest,
    /// The host or one of its addresses is on a threat list.
    KnownBad,
    /// The agent has an allow-list and the host is not on it.
    NotAllowed,
    /// A tunnel to port 22 for a host the agent's rules do not allow.
    SshHost,
    /// This machine, or an address that is no-one's (loopback, link-local, multicast …).
    ThisMachine,
    /// The name did not resolve or no address answered.
    Unreachable,
    /// Too many open connections for this agent.
    Busy,
}

impl Refusal {
    /// The reason in words, as the tool shows it.
    pub fn words(self) -> &'static str {
        match self {
            Refusal::BadRequest => "only CONNECT and plain http:// requests go through Blackbox's internet limit",
            Refusal::KnownBad => "the destination is on Blackbox's threat lists",
            Refusal::NotAllowed => "the destination is not on this agent's allow-list",
            Refusal::SshHost => "ssh goes only to hosts this agent's rules allow",
            Refusal::ThisMachine => "the agent's internet limit never reaches this computer itself",
            Refusal::Unreachable => "the destination did not resolve or answer",
            Refusal::Busy => "this agent has too many connections open",
        }
    }

    /// The HTTP status a refusal answers with.
    pub fn status(self) -> &'static str {
        match self {
            Refusal::BadRequest => "400 Bad Request",
            Refusal::Unreachable => "502 Bad Gateway",
            Refusal::Busy => "503 Service Unavailable",
            _ => "403 Forbidden",
        }
    }
}

/// Whether *host* is *entry* or one of its sub-domains.
fn under(host: &str, entry: &str) -> bool {
    let entry = entry.trim_end_matches('.').to_ascii_lowercase();
    host == entry || host.strip_suffix(entry.as_str()).is_some_and(|head| head.ends_with('.'))
}

/// The decision on *host*:*port* before anything is resolved. *known_bad* answers for a name or an
/// address written as text.
pub fn decide(rules: &AgentRules, known_bad: &dyn Fn(&str) -> bool, host: &str, port: u16) -> Result<(), Refusal> {
    let host = host.trim_end_matches('.');
    if host.parse::<IpAddr>().is_ok_and(address_refused) {
        return Err(Refusal::ThisMachine);
    }
    if host == "localhost" || host.ends_with(".localhost") {
        return Err(Refusal::ThisMachine);
    }
    if known_bad(host) {
        return Err(Refusal::KnownBad);
    }
    if !rules.allow.is_empty() && !rules.allow.iter().any(|entry| under(host, entry)) {
        return Err(Refusal::NotAllowed);
    }
    if port == SSH_PORT && !rules.ssh_hosts().iter().any(|entry| under(host, entry)) {
        return Err(Refusal::SshHost);
    }
    Ok(())
}

/// Whether an address is never a destination: this machine (loopback), no-one (unspecified),
/// the link (link-local: also the cloud metadata service), multicast or broadcast. An IPv4
/// address written as IPv6 is judged as the IPv4 address it is.
pub fn address_refused(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified() || v4.is_link_local() || v4.is_multicast() || v4.is_broadcast(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => address_refused(IpAddr::V4(v4)),
            None => v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || (v6.segments()[0] & 0xffc0) == 0xfe80,
        },
    }
}

#[cfg(test)]
mod tests;
