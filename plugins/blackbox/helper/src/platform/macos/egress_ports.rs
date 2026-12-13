//! The agents' internet-limit proxies on macOS (DEC-142, DEC-157).
//!
//! A sandboxed agent whose `internet` permission is blocked reaches the internet only through its
//! own port on 127.0.0.1 (its Seatbelt profile refuses everything else). This loop holds the WHOLE
//! port range from the helper's start, before any agent runs, so no other program can take a port
//! first and relay an agent everywhere (a squatter). Each port's proxy refuses everything until the
//! plan names the agent it belongs to ([`AgentRules::unassigned`]).
//!
//! WHY every address, not 127.0.0.1 (BB-047): Seatbelt's `localhost` also matches ::1 and every
//! address of this Mac, so an agent allowed `localhost:P` reaches a program on [::1]:P or a LAN
//! address:P too. Each port is held as ONE dual-stack wildcard ([`hold`], `[::]:P`, which also takes
//! 0.0.0.0:P): no program can then bind P on an address the wildcard covers without SO_REUSEADDR,
//! and XNU refuses another user's (the person's) conflicting bind against root's socket even with it.
//! The proxy answers only connections from this Mac ([`crate::egress::serve::is_this_machine`]).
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
/// Every port something on this Mac listens on (TCP) or is bound to (UDP), one per line, sorted,
/// root's and 0644: the snapshot the launcher reads when an agent starts, so it can refuse every
/// service that was already there while letting through the ports the agent opens itself (smart
/// local ports, the founder's safer default). WHY the helper: macOS 27 shows a non-root user no
/// other program's sockets (net.inet.tcp.pcblist_n answers empty), so only root can list them.
pub const LISTENING: &str = "/Library/Application Support/Blackbox/listening-ports";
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

/// Holds *port* on every address of this Mac, IPv4 and IPv6, with one dual-stack socket bound
/// WITHOUT SO_REUSEADDR. WHY not `TcpListener::bind`: std sets SO_REUSEADDR, and with it root's
/// wildcard binds beside a squatter already on 127.0.0.1:P, which then gets every connection to it;
/// without it the bind fails while any socket holds P at any address, so the port reads FAILED.
/// Cost: a port with connections still in TIME_WAIT at a helper restart fails until the retry.
pub fn hold(port: u16) -> io::Result<TcpListener> {
    use std::os::fd::FromRawFd;
    let check = |result: libc::c_int| if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) };
    // SAFETY: plain socket calls on a descriptor this function owns; the listener it is handed to
    // at once closes it on every error path.
    unsafe {
        let fd = check(libc::socket(libc::AF_INET6, libc::SOCK_STREAM, 0))?;
        let listener = TcpListener::from_raw_fd(fd);
        let off: libc::c_int = 0;
        let size = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        check(libc::setsockopt(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, (&off as *const libc::c_int).cast(), size))?;
        check(libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC))?;
        let mut address: libc::sockaddr_in6 = std::mem::zeroed();
        address.sin6_len = std::mem::size_of::<libc::sockaddr_in6>() as u8;
        address.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        address.sin6_port = port.to_be();
        let length = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        check(libc::bind(fd, (&address as *const libc::sockaddr_in6).cast(), length))?;
        check(libc::listen(fd, 128))?;
        Ok(listener)
    }
}

/// The [`LISTENING`] text for *sockets*: every TCP listener's and bound UDP socket's local port, once.
pub fn listening_text(sockets: &[crate::platform::sockets::Socket]) -> String {
    let ports: std::collections::BTreeSet<u16> = sockets.iter()
        .filter(|socket| socket.local_port > 0 && (socket.listening() || (socket.protocol.starts_with("udp") && socket.remote_port == 0)))
        .map(|socket| socket.local_port).collect();
    ports.iter().map(|port| format!("{port}\n")).collect()
}

/// Writes [`STATUS`] whole (temporary file, then rename) as root's, readable by everyone.
fn write_status(text: &str) {
    if let Err(error) = write_status_into(Path::new(STATUS), text) {
        eprintln!("blackbox-netd: {STATUS}: {error}");
    }
}

/// [`write_status`] at *path*. WHY the folder's mode too: the daemon runs with Umask 077 (its
/// LaunchDaemon), so a folder over the file it had to make again (deleted since the install) would be
/// 0700, root's alone, and every launcher would read "no status" and close its agent's internet.
/// The folder is made traversable (0755) whenever it can not be crossed by everyone; its own symlink is
/// refused.
fn write_status_into(path: &Path, text: &str) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let folder = path.parent().ok_or_else(|| io::Error::other("the status has no folder"))?;
    std::fs::create_dir_all(folder)?;
    let meta = std::fs::symlink_metadata(folder)?;
    if !meta.is_dir() {
        return Err(io::Error::other("the status folder is not a folder"));
    }
    if meta.mode() & 0o055 != 0o055 {
        std::fs::set_permissions(folder, std::fs::Permissions::from_mode((meta.mode() & 0o7777) | 0o755))?;
    }
    let temporary = path.with_extension("new");
    std::fs::write(&temporary, text)?;
    std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o644))?;
    std::fs::rename(&temporary, path)
}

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
    let (held, mut failed) = bind_all(range(), hold);
    let mut proxies: BTreeMap<u16, Arc<Proxy>> = held.into_iter().map(|(port, listener)| (port, serve(port, listener, &known_bad))).collect();
    let mut written = String::new();
    let Ok(mut link) = crate::link::Link::new(Path::new(super::HOME)) else { return };
    let mut plan = EgressPlan::default();
    let mut reader = super::sockets::Reader::default();
    let mut listening = String::new();
    loop {
        let (again, still) = bind_all(failed.into_iter(), hold);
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
        let ports = listening_text(&reader.sockets());
        if ports != listening {
            if let Err(error) = write_status_into(Path::new(LISTENING), &ports) {
                eprintln!("blackbox-netd: {LISTENING}: {error}");
            }
            listening = ports;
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
    #[test]
    fn the_listening_snapshot_names_each_listener_and_bound_udp_port_once() {
        use crate::platform::sockets::Socket;
        let socket = |protocol: &str, port: u16, state: &'static str, remote: u16| Socket {
            pid: 1, protocol: protocol.into(), local_ip: "127.0.0.1".parse().unwrap(), local_port: port,
            remote_ip: "0.0.0.0".parse().unwrap(), remote_port: remote, state };
        let text = listening_text(&[socket("tcp4", 5432, "Listen", 0), socket("tcp6", 5432, "Listen", 0), socket("tcp4", 51000, "Established", 443),
                                    socket("udp4", 5353, "", 0), socket("udp4", 60000, "", 53), socket("tcp4", 9700, "Listen", 0)]);
        assert_eq!(text, "5353\n5432\n9700\n", "listeners and bound udp, never a client's port");
    }

    /// The snapshot sees other programs' listeners (root reads every process; this test sees at
    /// least its own process's listener as this user).
    #[test]
    fn the_listening_snapshot_sees_a_real_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let text = listening_text(&super::super::sockets::Reader::default().sockets());
        assert!(text.lines().any(|line| line == port.to_string()), "{port} not in {text}");
    }

    #[test]
    fn the_status_and_its_folder_stay_readable_under_a_private_umask() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("bb-egress-status-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let folder = root.join("Blackbox");
        std::fs::create_dir(&folder).unwrap();
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).unwrap();   // as Umask 077 would make it
        let path = folder.join("egress-ports");
        write_status_into(&path, "held 47800\n").unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&folder), 0o755, "every launcher crosses the folder");
        assert_eq!(mode(&path), 0o644);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "held 47800\n");
        let linked = root.join("linked");
        std::os::unix::fs::symlink(&folder, &linked).unwrap();
        assert!(write_status_into(&linked.join("egress-ports"), "x").is_err(), "a symlinked folder is refused");
        let _ = std::fs::remove_dir_all(&root);
    }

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
        // Port 0 asks the kernel for a free port as it binds: a port probed free and bound later can be
        // taken in between by a test running in parallel (flaky under load).
        let (held, failed) = bind_all([taken, 0].into_iter(), hold);
        assert_eq!(held.iter().map(|(port, _)| *port).collect::<Vec<_>>(), vec![0]);
        assert_ne!(held[0].1.local_addr().unwrap().port(), 0, "the kernel gave a real port");
        assert_eq!(failed, vec![taken]);
        assert_eq!(status_text([7].into_iter(), &failed), format!("held 7\nfailed {taken}\n"));
    }

    #[test]
    fn a_squatter_on_any_one_address_fails_the_hold() {
        for address in ["127.0.0.1", "::1"] {
            let squatter = TcpListener::bind((address, 0)).unwrap();   // std: with SO_REUSEADDR
            let port = squatter.local_addr().unwrap().port();
            assert!(hold(port).is_err(), "a program on {address}:{port} must fail the hold, not be shadowed");
        }
    }

    #[test]
    fn a_held_port_is_held_on_every_address_without_address_reuse() {
        // BB-047: a squatter on 0.0.0.0 or [::] of a held port. (A same-user test could sit beside its
        // own wildcard with SO_REUSEADDR on one address; XNU refuses the person that against root's
        // socket: proved on the VM.)
        let held = hold(0).unwrap();
        let port = held.local_addr().unwrap().port();
        for address in ["0.0.0.0", "::"] {
            assert!(TcpListener::bind((address, port)).is_err(), "{address}:{port} must stay taken");
        }
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_ok(), "IPv4 reaches the dual-stack hold");
        assert!(std::net::TcpStream::connect(("::1", port)).is_ok(), "IPv6 reaches it too");
    }
}
