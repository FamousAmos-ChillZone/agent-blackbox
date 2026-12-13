//! The agents' internet-limit proxies on macOS (DEC-142, DEC-157).
//!
//! A sandboxed agent whose `internet` permission is blocked reaches the internet only through its
//! own port on 127.0.0.1 (its Seatbelt profile refuses everything else). This loop holds the WHOLE
//! port range from the helper's start, before any agent runs, so no other program can take a port
//! first and relay an agent everywhere (a squatter). Each port's proxy refuses everything until the
//! plan names the agent it belongs to ([`AgentRules::unassigned`]).
//!
//! * at start: bind every port of the range; a port that can not be bound is FAILED;
//! * [`STATUS`]: the ports held and failed, one per line (`held 47800`, `failed 47801`), root's and
//!   readable by everyone: the agent's launcher (run as the person) reads it, and starts an agent
//!   whose port failed with its internet closed (fail closed);
//! * every [`PLAN_EVERY`]: the watch plan's `egress` list sets each port's rules, and a failed port is
//!   tried again (it is served from the moment it binds).
//!
//! Pattern: **Observer** of the plan (the rules follow it; the listeners never move).

use std::collections::BTreeMap;
use std::io;
use std::net::TcpListener;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use crate::egress::serve::{serve_on, KnownBad, Proxy};
use crate::egress::AgentRules;

/// The range's first port and its size: the plugin assigns exactly these
/// (shields/files/sandbox/permissions/egress_ports.py FIRST_PORT / PORT_COUNT): change both together.
pub const FIRST_PORT: u16 = 47_800;
pub const PORT_COUNT: u16 = 64;
/// The ports held and failed, for the launcher. Beside the helper's private folder, not in it: the
/// person must read it, and only root may write here.
pub const STATUS: &str = "/Library/Application Support/Blackbox/egress-ports";
const PLAN_PATH: &str = "/api/shields/file-shield/api/watch-plan";
pub const PLAN_EVERY: Duration = Duration::from_secs(2);
const TIMEOUT: Duration = Duration::from_secs(10);

/// The part of the watch plan this loop reads.
#[derive(Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct EgressPlan {
    pub egress: Vec<AgentRules>,
}

/// Every port of the range.
pub fn range() -> impl Iterator<Item = u16> {
    FIRST_PORT..FIRST_PORT + PORT_COUNT
}

/// *port*'s rules in *plan*: the first entry naming it, else none (everything refused). An entry for
/// a port outside the range is never used.
pub fn rules_for(plan: &EgressPlan, port: u16) -> AgentRules {
    plan.egress.iter().find(|rules| rules.port == port).cloned().unwrap_or_else(|| AgentRules::unassigned(port))
}

/// Binds each of *ports* with *bind*: the listeners bound, and the ports that failed.
pub fn bind_all(ports: impl Iterator<Item = u16>, bind: impl Fn(u16) -> io::Result<TcpListener>) -> (Vec<(u16, TcpListener)>, Vec<u16>) {
    let (mut held, mut failed) = (vec![], vec![]);
    for port in ports {
        match bind(port) {
            Ok(listener) => held.push((port, listener)),
            Err(_) => failed.push(port),
        }
    }
    (held, failed)
}

/// The [`STATUS`] text for *held* and *failed* ports.
pub fn status_text(held: impl Iterator<Item = u16>, failed: &[u16]) -> String {
    let mut text: String = held.map(|port| format!("held {port}\n")).collect();
    text.extend(failed.iter().map(|port| format!("failed {port}\n")));
    text
}

fn loopback(port: u16) -> io::Result<TcpListener> {
    TcpListener::bind(("127.0.0.1", port))
}

/// Writes [`STATUS`] whole (temporary file, then rename) as root's, readable by everyone.
fn write_status(text: &str) {
    use std::os::unix::fs::PermissionsExt;
    let path = Path::new(STATUS);
    let temporary = path.with_extension("new");
    let written = std::fs::write(&temporary, text)
        .and_then(|()| std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o644)))
        .and_then(|()| std::fs::rename(&temporary, path));
    if let Err(error) = written {
        eprintln!("blackbox-netd: {STATUS}: {error}");
    }
}

/// Serves *listener* with a proxy refusing everything until the plan names its agent.
fn serve(port: u16, listener: TcpListener, known_bad: &KnownBad) -> Arc<Proxy> {
    let proxy = Proxy::new(AgentRules::unassigned(port), known_bad.clone());
    let served = proxy.clone();
    let _ = std::thread::Builder::new().name(format!("blackbox-egress-{port}")).spawn(move || {
        if let Err(error) = serve_on(served, listener) {
            eprintln!("blackbox-netd: the internet-limit proxy on port {port} stopped: {error}");
        }
    });
    proxy
}

/// The loop (see the module doc). Runs until the process ends.
pub fn run(known_bad: KnownBad) {
    let (held, mut failed) = bind_all(range(), loopback);
    let mut proxies: BTreeMap<u16, Arc<Proxy>> = held.into_iter().map(|(port, listener)| (port, serve(port, listener, &known_bad))).collect();
    let mut written = String::new();
    let Ok(mut link) = crate::link::Link::new(Path::new(super::HOME)) else { return };
    let mut plan = EgressPlan::default();
    loop {
        let (again, still) = bind_all(failed.into_iter(), loopback);
        proxies.extend(again.into_iter().map(|(port, listener)| (port, serve(port, listener, &known_bad))));
        failed = still;
        let text = status_text(proxies.keys().copied(), &failed);
        if text != written {
            if !failed.is_empty() {
                eprintln!("blackbox-netd: the internet limit could not hold ports {failed:?}: those agents start with the internet closed");
            }
            write_status(&text);
            written = text;
        }
        if let crate::link::Fetched::Plan(fresh) = link.plan::<EgressPlan>(PLAN_PATH, "", TIMEOUT) {
            plan = fresh;   // an unreachable plugin keeps the last plan
        }
        for (port, proxy) in &proxies {
            proxy.set_rules(rules_for(&plan, *port));
        }
        std::thread::sleep(PLAN_EVERY);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_range_is_the_one_the_plugin_assigns() {
        assert_eq!((FIRST_PORT, PORT_COUNT), (47_800, 64));
        assert_eq!(range().count(), 64);
    }

    #[test]
    fn a_port_gets_its_agents_rules_and_any_other_refuses_everything() {
        let plan: EgressPlan = serde_json::from_str(r#"{"watch": true, "egress": [
            {"digest": "codex", "port": 47800, "allow": []},
            {"digest": "claude-code", "port": 47801, "allow": ["github.com"]}]}"#).unwrap();
        assert_eq!(rules_for(&plan, 47_800).digest, "codex");
        assert!(!rules_for(&plan, 47_800).unassigned);
        assert_eq!(rules_for(&plan, 47_801).allow, vec!["github.com".to_string()]);
        assert!(rules_for(&plan, 47_802).unassigned, "no agent: everything refused");
        assert!(rules_for(&EgressPlan::default(), 47_800).unassigned, "an empty or old plan assigns nothing");
    }

    #[test]
    fn a_port_another_program_holds_is_failed_and_said_so() {
        let squatter = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let taken = squatter.local_addr().unwrap().port();
        let free = { let probe = TcpListener::bind(("127.0.0.1", 0)).unwrap(); probe.local_addr().unwrap().port() };
        let (held, failed) = bind_all([taken, free].into_iter(), loopback);
        assert_eq!(held.iter().map(|(port, _)| *port).collect::<Vec<_>>(), vec![free]);
        assert_eq!(failed, vec![taken]);
        assert_eq!(status_text(held.iter().map(|(port, _)| *port), &failed), format!("held {free}\nfailed {taken}\n"));
    }
}
