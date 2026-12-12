//! One agent's proxy listener: accepts on the agent's own port, decides each request
//! ([`super::decide`]), connects and relays. Threads, like the rest of the helper (the resolver in
//! `dns.rs`): one per connection and direction, bounded by [`MAX_OPEN`] per agent.
//!
//! Usage::
//!
//! ```ignore
//! let proxy = Proxy::new(rules, Arc::new(|host: &str| lists.verdict(host).is_some()));
//! let listener = TcpListener::bind(("127.0.0.1", proxy.port()))?;
//! thread::spawn(move || serve_on(proxy, listener));
//! ```

use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use super::request::{read_head, Kind};
use super::{address_refused, decide, AgentRules, Refusal};

/// How long a tool has to send its request head.
pub const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a connection to the destination may take.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// A tunnel quiet for this long is closed (a long download keeps it busy, so it stays open).
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// Open connections one agent may hold at once.
pub const MAX_OPEN: usize = 256;
/// Refusals kept for the next report (older ones are dropped, and counted).
pub const MAX_EVENTS: usize = 500;

/// The known-bad check the daemon hands in: a name or an address, as text.
pub type KnownBad = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// One refused request, reported to the plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EgressEvent {
    pub digest: String,
    pub host: String,
    pub port: u16,
    pub refusal: Refusal,
    pub at: u64,
}

/// One agent's proxy: its rules (replaced when the plan changes), the known-bad check, counts and
/// the refusals not yet reported.
pub struct Proxy {
    rules: RwLock<AgentRules>,
    known_bad: KnownBad,
    open: AtomicUsize,
    pub allowed: AtomicU64,
    pub refused: AtomicU64,
    /// Refusals dropped because [`MAX_EVENTS`] were already waiting.
    pub dropped: AtomicU64,
    pending: Mutex<Vec<EgressEvent>>,
}

impl Proxy {
    pub fn new(rules: AgentRules, known_bad: KnownBad) -> Arc<Proxy> {
        Arc::new(Proxy { rules: RwLock::new(rules), known_bad, open: AtomicUsize::new(0), allowed: AtomicU64::new(0),
                         refused: AtomicU64::new(0), dropped: AtomicU64::new(0), pending: Mutex::new(Vec::new()) })
    }

    /// The agent's port.
    pub fn port(&self) -> u16 {
        self.rules.read().map(|rules| rules.port).unwrap_or(0)
    }

    /// New rules for the same agent (a changed allow-list), taking effect for the next request.
    pub fn set_rules(&self, rules: AgentRules) {
        if let Ok(mut current) = self.rules.write() {
            *current = rules;
        }
    }

    /// The refusals since the last call.
    pub fn drain(&self) -> Vec<EgressEvent> {
        self.pending.lock().map(|mut pending| std::mem::take(&mut *pending)).unwrap_or_default()
    }

    fn refuse(&self, client: &mut TcpStream, host: &str, port: u16, refusal: Refusal) {
        self.refused.fetch_add(1, Relaxed);
        let digest = self.rules.read().map(|rules| rules.digest.clone()).unwrap_or_default();
        let at = SystemTime::now().duration_since(UNIX_EPOCH).map(|since| since.as_secs()).unwrap_or(0);
        if let Ok(mut pending) = self.pending.lock() {
            if pending.len() < MAX_EVENTS {
                pending.push(EgressEvent { digest, host: host.into(), port, refusal, at });
            } else {
                self.dropped.fetch_add(1, Relaxed);
            }
        }
        let body = format!("Blackbox refused {host}:{port}: {}.\n", refusal.words());
        let answer = format!("HTTP/1.1 {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\
                              X-Blackbox-Refusal: {}\r\n\r\n{body}", refusal.status(), body.len(), refusal.words());
        let _ = client.write_all(answer.as_bytes());   // the tool may already be gone: nothing to tell it then
    }
}

/// Accepts on *listener* until it fails, one thread per connection.
pub fn serve_on(proxy: Arc<Proxy>, listener: TcpListener) -> io::Result<()> {
    for client in listener.incoming() {
        let Ok(client) = client else { continue };   // a client that hung up while queued
        let proxy = Arc::clone(&proxy);
        thread::spawn(move || handle(&proxy, client));
    }
    Ok(())
}

/// Decrements the open count when a connection ends, whichever way it ends.
struct Slot<'a>(&'a AtomicUsize);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

fn handle(proxy: &Proxy, mut client: TcpStream) {
    let _slot = Slot(&proxy.open);
    if proxy.open.fetch_add(1, Relaxed) >= MAX_OPEN {
        return proxy.refuse(&mut client, "-", 0, Refusal::Busy);
    }
    let _ = client.set_read_timeout(Some(HEAD_TIMEOUT));
    let head = match read_head(&mut client) {
        Ok(Some(head)) => head,
        _ => return proxy.refuse(&mut client, "-", 0, Refusal::BadRequest),
    };
    let rules = match proxy.rules.read() { Ok(rules) => rules.clone(), Err(_) => return };
    if let Err(refusal) = decide(&rules, proxy.known_bad.as_ref(), &head.host, head.port) {
        return proxy.refuse(&mut client, &head.host, head.port, refusal);
    }
    let upstream = match connect(proxy, &head.host, head.port) {
        Ok(upstream) => upstream,
        Err(refusal) => return proxy.refuse(&mut client, &head.host, head.port, refusal),
    };
    proxy.allowed.fetch_add(1, Relaxed);
    let opening: &[u8] = if head.kind == Kind::Connect { b"HTTP/1.1 200 Connection established\r\n\r\n" } else { &[] };
    let first = if head.kind == Kind::Connect { head.rest } else { [head.raw, head.rest].concat() };
    if client.write_all(opening).is_err() {
        return;
    }
    relay(client, upstream, &first);
}

/// A connection to *host*:*port* at an address that is neither refused nor known-bad, and not
/// this machine once connected.
fn connect(proxy: &Proxy, host: &str, port: u16) -> Result<TcpStream, Refusal> {
    let addresses: Vec<SocketAddr> = (host, port).to_socket_addrs().map_err(|_| Refusal::Unreachable)?.collect();
    let mut refusal = Refusal::Unreachable;
    for address in addresses {
        let ip = address.ip();
        if address_refused(ip) {
            refusal = Refusal::ThisMachine;
            continue;
        }
        if (proxy.known_bad)(&ip.to_string()) {
            refusal = Refusal::KnownBad;
            continue;
        }
        let Ok(stream) = TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) else { continue };
        if is_this_machine(&stream) {
            refusal = Refusal::ThisMachine;
            continue;
        }
        return Ok(stream);
    }
    Err(refusal)
}

/// A connection to one of this machine's own addresses (any interface): the kernel gives it the
/// same address at both ends. WHY this test and not a list of the machine's addresses: it needs no
/// system call, and it holds for an address added after the list was read.
fn is_this_machine(stream: &TcpStream) -> bool {
    let local: Option<IpAddr> = stream.local_addr().ok().map(|address| address.ip());
    local.is_some() && local == stream.peer_addr().ok().map(|address| address.ip())
}

/// Copies both ways until either side closes or goes quiet for [`IDLE_TIMEOUT`]; *first* (bytes
/// the tool already sent) goes to the destination first.
fn relay(client: TcpStream, upstream: TcpStream, first: &[u8]) {
    let first = first.to_vec();
    let (Ok(client_back), Ok(upstream_back)) = (client.try_clone(), upstream.try_clone()) else { return };
    for stream in [&client, &upstream] {
        let _ = stream.set_read_timeout(Some(IDLE_TIMEOUT));
    }
    let up = thread::spawn(move || {
        let mut upstream = upstream;
        if upstream.write_all(&first).is_ok() {
            copy(client_back, &mut upstream);
        }
        let _ = upstream.shutdown(Shutdown::Write);
    });
    let mut client = client;
    copy(upstream_back, &mut client);
    let _ = client.shutdown(Shutdown::Both);
    let _ = up.join();
}

/// [`relay`] for the module's tests (the proxy itself never relays to a loopback destination).
#[cfg(test)]
pub(super) fn relay_for_tests(client: TcpStream, upstream: TcpStream, first: &[u8]) {
    relay(client, upstream, first);
}

fn copy(mut from: TcpStream, to: &mut TcpStream) {
    let mut buffer = [0u8; 16 * 1024];
    loop {
        match from.read(&mut buffer) {
            Ok(0) | Err(_) => return,
            Ok(read) => {
                if to.write_all(&buffer[..read]).is_err() {
                    return;
                }
            }
        }
    }
}
