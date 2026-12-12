//! The egress proxy's contracts (DEC-142, LOOP-001): what is refused before anything resolves,
//! what a tool is told, and — with real sockets — that a tunnel to this machine is refused
//! whatever address names it, and that an allowed tunnel relays both ways.

use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::thread;

use super::serve::{serve_on, Proxy};
use super::*;

fn rules(allow: &[&str]) -> AgentRules {
    AgentRules { digest: "0123456789ab".into(), port: 0, allow: allow.iter().map(|host| host.to_string()).collect() }
}

fn bad(host: &str) -> bool {
    host == "evil.test" || host.ends_with(".evil.test") || host == "203.0.113.66"
}

#[test]
fn everything_but_known_bad_without_an_allow_list() {
    let open = rules(&[]);
    assert_eq!(decide(&open, &bad, "registry.npmjs.org", 443), Ok(()));
    assert_eq!(decide(&open, &bad, "cdn.evil.test", 443), Err(Refusal::KnownBad));
    assert_eq!(decide(&open, &bad, "203.0.113.66", 443), Err(Refusal::KnownBad));
}

#[test]
fn an_allow_list_lets_only_its_hosts_and_their_sub_domains_through() {
    let listed = rules(&["github.com", "pypi.org."]);
    assert_eq!(decide(&listed, &bad, "api.github.com", 443), Ok(()));
    assert_eq!(decide(&listed, &bad, "pypi.org", 443), Ok(()));
    assert_eq!(decide(&listed, &bad, "notgithub.com", 443), Err(Refusal::NotAllowed));
    assert_eq!(decide(&listed, &bad, "github.com.evil.example", 443), Err(Refusal::NotAllowed));
}

#[test]
fn ssh_goes_only_to_hosts_the_rules_allow() {
    assert_eq!(decide(&rules(&[]), &bad, "github.com", SSH_PORT), Ok(()));
    assert_eq!(decide(&rules(&[]), &bad, "my-server.example", SSH_PORT), Err(Refusal::SshHost));
    assert_eq!(decide(&rules(&["my-server.example"]), &bad, "my-server.example", SSH_PORT), Ok(()));
    assert_eq!(decide(&rules(&["my-server.example"]), &bad, "github.com", SSH_PORT), Err(Refusal::NotAllowed));
}

#[test]
fn this_machine_and_no_ones_addresses_are_never_destinations() {
    for host in ["127.0.0.1", "127.8.8.8", "::1", "0.0.0.0", "169.254.169.254", "fe80::1", "::ffff:127.0.0.1", "224.0.0.1",
                 "255.255.255.255", "localhost", "api.localhost"] {
        assert_eq!(decide(&rules(&[]), &bad, host, 443), Err(Refusal::ThisMachine), "{host}");
    }
    assert!(!address_refused("192.168.1.10".parse().unwrap()));   // the LAN is the internet to an agent
}

#[test]
fn every_refusal_says_why_in_words() {
    for refusal in [Refusal::BadRequest, Refusal::KnownBad, Refusal::NotAllowed, Refusal::SshHost, Refusal::ThisMachine,
                    Refusal::Unreachable, Refusal::Busy] {
        assert!(refusal.words().len() > 20 && refusal.status().len() > 5, "{refusal:?}");
    }
}

/// A proxy for *rules* on a free port, served in the background.
fn running(rules: AgentRules) -> (Arc<Proxy>, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let proxy = Proxy::new(AgentRules { port, ..rules }, Arc::new(bad));
    let serving = Arc::clone(&proxy);
    thread::spawn(move || serve_on(serving, listener));
    (proxy, port)
}

fn ask(port: u16, head: &str) -> String {
    let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    client.write_all(head.as_bytes()).unwrap();
    let mut answer = String::new();
    let _ = client.read_to_string(&mut answer);
    answer
}

#[test]
fn a_refused_tunnel_answers_403_with_the_reason_and_is_reported() {
    let (proxy, port) = running(rules(&[]));
    let answer = ask(port, "CONNECT evil.test:443 HTTP/1.1\r\n\r\n");
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    assert!(answer.contains("Blackbox refused evil.test:443: the destination is on Blackbox's threat lists."), "{answer}");
    let events = proxy.drain();
    assert_eq!((events.len(), events[0].refusal, events[0].digest.as_str()), (1, Refusal::KnownBad, "0123456789ab"));
    assert!(proxy.drain().is_empty());
}

/// This machine's own address on a network interface (not loopback), if it has one: a UDP
/// "connect" only picks the route, it sends nothing.
fn own_lan_address() -> Option<IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    socket.local_addr().ok().map(|address| address.ip()).filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
}

#[test]
fn a_tunnel_to_this_machines_own_network_address_is_refused_once_connected() {
    let Some(own) = own_lan_address() else { return };   // a machine with no network interface: nothing to name
    let service = TcpListener::bind((own, 0)).unwrap();   // a service on this machine, reachable at its LAN address
    let target = service.local_addr().unwrap().port();
    thread::spawn(move || { for _ in service.incoming() {} });
    let (_proxy, port) = running(rules(&[]));
    let answer = ask(port, &format!("CONNECT {own}:{target} HTTP/1.1\r\n\r\n"));
    assert!(answer.starts_with("HTTP/1.1 403") && answer.contains("never reaches this computer"), "{answer}");
}

#[test]
fn a_head_the_proxy_does_not_serve_is_refused_as_a_bad_request() {
    let (_proxy, port) = running(rules(&[]));
    assert!(ask(port, "GET https://example.org/ HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 400"));
}

#[test]
fn an_allowed_tunnel_relays_both_ways() {
    // relay() itself, over real sockets (the proxy refuses loopback destinations, so this calls it directly)
    let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_address = upstream_listener.local_addr().unwrap();
    let echo = thread::spawn(move || {
        let (mut stream, _) = upstream_listener.accept().unwrap();
        let mut got = [0u8; 5];
        stream.read_exact(&mut got).unwrap();
        stream.write_all(&[got.as_slice(), b"-back"].concat()).unwrap();
    });
    let client_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut tool = TcpStream::connect(client_listener.local_addr().unwrap()).unwrap();
    let (proxy_side, _) = client_listener.accept().unwrap();
    let upstream = TcpStream::connect(upstream_address).unwrap();
    let relaying = thread::spawn(move || super::serve::relay_for_tests(proxy_side, upstream, b"he"));
    tool.write_all(b"llo").unwrap();
    let mut answer = [0u8; 10];
    tool.read_exact(&mut answer).unwrap();
    assert_eq!(&answer, b"hello-back");
    echo.join().unwrap();
    drop(tool);
    relaying.join().unwrap();
}
