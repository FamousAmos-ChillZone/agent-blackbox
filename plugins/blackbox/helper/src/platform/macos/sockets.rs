//! Every process's sockets and the interfaces' 64-bit byte and packet counters, read natively
//! (native/sockets.c: libproc + the routing socket's NET_RT_IFLIST2) — no program started, a few milliseconds a pass. The helper's watches
//! read it as root; a live collector (an add-on) may read it as the person (fast tier).
//!
//! Only processes this user may inspect are listed (root's and other users' are not); the slow
//! tier's `nettop` snapshot still covers those. The C side flattens libproc's unions into the two
//! `#[repr(C)]` records below; [`layouts_match`] checks both sides agree.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

// The records are OS-neutral (platform/sockets.rs); this file is macOS's reader of them.
pub use crate::platform::sockets::{Iface, Socket};

/// The most sockets read per pass, and descriptors looked at per process (bounded work).
const MAX_SOCKETS: usize = 8192;
const MAX_FDS_PER_PROCESS: i32 = 4096;
const MAX_IFACES: usize = 64;

#[repr(C)]
#[derive(Clone, Copy)]
struct RawSocket {
    pid: i32,
    family: u8,
    protocol: u8,
    tcp_state: i16,
    local_port: u16,
    remote_port: u16,
    local_addr: [u8; 16],
    remote_addr: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawIface {
    name: [u8; 16],
    loopback: u8,
    up: u8,
    _pad: [u8; 6],
    bytes_in: u64,
    bytes_out: u64,
    packets_in: u64,
    packets_out: u64,
}

extern "C" {
    fn bb_list_sockets(out: *mut RawSocket, cap: i32, fd_cap: i32) -> i32;
    fn bb_list_ifaces(out: *mut RawIface, cap: i32) -> i32;
    fn bb_sandbox_refuses_name(pid: i32, name: *const std::ffi::c_char) -> i32;
    fn bb_socket_size() -> usize;
    fn bb_iface_size() -> usize;
}

/// nettop's names for the TCP states (sys/proc_info.h TSI_S_*), so both tiers read alike.
pub fn tcp_state_name(state: i16) -> &'static str {
    match state {
        0 => "Closed", 1 => "Listen", 2 => "SynSent", 3 => "SynReceived", 4 => "Established", 5 => "CloseWait",
        6 => "FinWait1", 7 => "Closing", 8 => "LastAck", 9 => "FinWait2", 10 => "TimeWait", _ => "",
    }
}

fn address(family: u8, bytes: &[u8; 16]) -> IpAddr {
    if family == 4 {
        IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
    } else {
        let v6 = Ipv6Addr::from(*bytes);
        v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4)
    }
}

fn socket_of(raw: &RawSocket) -> Socket {
    let tcp = raw.protocol == 6;
    Socket {
        pid: raw.pid.max(0) as u32,
        protocol: format!("{}{}", if tcp { "tcp" } else { "udp" }, raw.family),
        local_ip: address(raw.family, &raw.local_addr),
        local_port: raw.local_port,
        remote_ip: address(raw.family, &raw.remote_addr),
        remote_port: raw.remote_port,
        state: if tcp { tcp_state_name(raw.tcp_state) } else { "" },
    }
}

/// Reuses its buffers between passes (no allocation per tick).
pub struct Reader {
    sockets: Vec<RawSocket>,
    ifaces: Vec<RawIface>,
}

impl Default for Reader {
    fn default() -> Self {
        let empty_socket = RawSocket { pid: 0, family: 0, protocol: 0, tcp_state: 0, local_port: 0, remote_port: 0, local_addr: [0; 16], remote_addr: [0; 16] };
        let empty_iface = RawIface { name: [0; 16], loopback: 0, up: 0, _pad: [0; 6], bytes_in: 0, bytes_out: 0, packets_in: 0, packets_out: 0 };
        Reader { sockets: vec![empty_socket; MAX_SOCKETS], ifaces: vec![empty_iface; MAX_IFACES] }
    }
}

impl Reader {
    /// Every socket of every process this user may inspect.
    pub fn sockets(&mut self) -> Vec<Socket> {
        // SAFETY: the buffer holds MAX_SOCKETS records of the layout the C side writes
        // (checked by layouts_match); C writes at most `cap` of them and answers how many.
        let count = unsafe { bb_list_sockets(self.sockets.as_mut_ptr(), MAX_SOCKETS as i32, MAX_FDS_PER_PROCESS) };
        self.sockets[..count.clamp(0, MAX_SOCKETS as i32) as usize].iter().map(socket_of).collect()
    }

    /// Every interface's counters.
    pub fn ifaces(&mut self) -> Vec<Iface> {
        // SAFETY: as above, MAX_IFACES records of the checked layout.
        let count = unsafe { bb_list_ifaces(self.ifaces.as_mut_ptr(), MAX_IFACES as i32) };
        self.ifaces[..count.clamp(0, MAX_IFACES as i32) as usize].iter().map(|raw| {
            let end = raw.name.iter().position(|&b| b == 0).unwrap_or(raw.name.len());
            Iface { name: String::from_utf8_lossy(&raw.name[..end]).into_owned(), loopback: raw.loopback != 0, up: raw.up != 0,
                    bytes_in: raw.bytes_in, bytes_out: raw.bytes_out, packets_in: raw.packets_in, packets_out: raw.packets_out }
        }).collect()
    }
}

/// True when process *pid* runs in a sandbox that refuses the Mach service *name* (asked of the
/// kernel without a log line; false for an unsandboxed process or one that can not be asked).
pub fn sandbox_refuses_name(pid: u32, name: &str) -> bool {
    let (Ok(pid), Ok(name)) = (i32::try_from(pid), std::ffi::CString::new(name)) else { return false };
    // SAFETY: name is NUL-ended and outlives the call.
    unsafe { bb_sandbox_refuses_name(pid, name.as_ptr()) == 1 }
}

/// fcntl.h's close-on-fork flag (the libc crate does not name it).
const FD_CLOFORK: libc::c_int = 2;

/// Closes *socket* in every program this process starts from now on, before that program begins (see the contract,
/// `platform::keep_from_children`). WHY close-on-exec is not enough (BB-389): until it runs its own program, a child
/// started with posix_spawn holds every descriptor of this process, and when anything lists that child's sockets just
/// then (this helper's own [`Reader`], netstat, lsof) macOS marks them: from then on every read or accept that has to
/// wait fails with EBADF in THIS process, for as long as the socket is open. A listener passes the mark on to each
/// connection it accepts. A duplicate (`try_clone`) does not carry the flag: mark it too.
pub fn keep_from_children(socket: &impl std::os::fd::AsRawFd) {
    // SAFETY: sets the flags of a descriptor *socket* owns.
    if unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC | FD_CLOFORK) } < 0 {
        eprintln!("blackbox-netd: a socket stays open in the programs the helper starts: {}", std::io::Error::last_os_error());
    }
}

/// True when the Rust records and the C records have the same size.
pub fn layouts_match() -> bool {
    // SAFETY: plain functions answering sizeof.
    unsafe { bb_socket_size() == std::mem::size_of::<RawSocket>() && bb_iface_size() == std::mem::size_of::<RawIface>() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rust_and_c_records_agree() {
        assert!(layouts_match());
    }

    #[test]
    fn a_raw_record_becomes_a_socket_in_nettops_spelling() {
        let mut remote = [0u8; 16];
        remote[..4].copy_from_slice(&[45, 130, 148, 102]);
        let raw = RawSocket { pid: 812, family: 4, protocol: 6, tcp_state: 4, local_port: 50000, remote_port: 443, local_addr: [0; 16], remote_addr: remote };
        let socket = socket_of(&raw);
        assert_eq!(socket.protocol, "tcp4");
        assert_eq!(socket.remote_ip, "45.130.148.102".parse::<IpAddr>().unwrap());
        assert_eq!(socket.state, "Established");
        assert!(socket.connected());
        let listen = RawSocket { tcp_state: 1, remote_port: 0, remote_addr: [0; 16], ..raw };
        assert!(socket_of(&listen).listening() && !socket_of(&listen).connected());
    }

    #[test]
    fn an_ipv4_mapped_ipv6_address_reads_as_ipv4() {
        let mapped: Ipv6Addr = "::ffff:127.0.0.1".parse().unwrap();
        assert_eq!(address(6, &mapped.octets()), "127.0.0.1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn this_macs_own_sockets_and_interfaces_are_read() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut reader = Reader::default();
        let mine = reader.sockets().into_iter().any(|s| s.pid == std::process::id() && s.local_port == port && s.listening());
        assert!(mine, "this test's own listening socket is seen");
        assert!(reader.ifaces().iter().any(|i| i.loopback), "lo0 is listed");
    }

    /// How many of this process's sockets a child started now would hold whose own or whose peer's port is *port*.
    fn held_by_a_child(port: u16) -> i32 {
        // SAFETY: the child calls only getsockname, getpeername and _exit, on its own memory, then is reaped.
        unsafe {
            let child = libc::fork();
            assert!(child >= 0);
            if child == 0 {
                let asks: [unsafe extern "C" fn(i32, *mut libc::sockaddr, *mut libc::socklen_t) -> i32; 2] = [libc::getsockname, libc::getpeername];
                let mut held = 0;
                for fd in 0..1024 {
                    held += i32::from(asks.iter().any(|ask| {
                        let mut address: libc::sockaddr_in6 = std::mem::zeroed();   // its port is where IPv4's is
                        let mut size = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
                        ask(fd, (&mut address as *mut libc::sockaddr_in6).cast(), &mut size) == 0 && u16::from_be(address.sin6_port) == port
                    }));
                }
                libc::_exit(held.min(100));
            }
            let mut status = 0;
            libc::waitpid(child, &mut status, 0);
            assert!(libc::WIFEXITED(status));
            libc::WEXITSTATUS(status)
        }
    }

    /// Waits (5 s at most) until a child would hold none of *port*'s sockets, and answers how many it still would.
    fn settled(port: u16) -> i32 {
        let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let held = held_by_a_child(port);
            if held == 0 || std::time::Instant::now() > until {
                return held;
            }
            std::thread::yield_now();
        }
    }

    /// BB-389: one agent's port died while the helper ran on: a program it had just started was looked at while it
    /// still held the port's socket. Nothing the proxy serves with may be in a child's hands.
    #[test]
    fn a_program_the_helper_starts_never_holds_an_agents_port_or_its_connections() {
        use crate::egress::{serve::{serve_on, Limits, Proxy}, AgentRules};
        use std::io::{Read, Write};
        let destination = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let there = destination.local_addr().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert_eq!(held_by_a_child(port), 1, "what this test looks for is there to find");
        let rules = AgentRules { unassigned: false, ..AgentRules::unassigned(port) };
        let proxy = Proxy::for_tests(rules, std::sync::Arc::new(|_: &str| false), std::sync::Arc::new(move |_: &str, _| Ok(vec![there])), Limits::default(), true);
        std::thread::spawn(move || serve_on(proxy, listener));
        assert_eq!(settled(port), 0, "the port itself");
        let mut tool = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        keep_from_children(&tool);   // this test's own ends are not the helper's
        tool.write_all(format!("CONNECT site.example:{} HTTP/1.1\r\n\r\n", there.port()).as_bytes()).unwrap();
        let (mut far, _) = destination.accept().unwrap();
        keep_from_children(&far);
        keep_from_children(&destination);
        far.write_all(b"hello").unwrap();
        let mut answer = Vec::new();
        while !answer.ends_with(b"hello") {
            let mut byte = [0u8];
            tool.read_exact(&mut byte).unwrap();
            answer.push(byte[0]);
        }
        assert_eq!((settled(port), settled(there.port())), (0, 0), "an open tunnel: the tool's side and the destination's");
    }

    /// BB-389: the same for the resolver's two sockets, which the whole Mac's DNS goes through.
    #[test]
    fn a_program_the_helper_starts_never_holds_the_resolvers_sockets() {
        let port = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let resolver = crate::dns::Resolver::new(vec![]);
        let serving = resolver.clone();
        std::thread::spawn(move || crate::dns::serve_on(serving, &format!("127.0.0.1:{port}")));
        let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !resolver.alive.load(std::sync::atomic::Ordering::SeqCst) && std::time::Instant::now() < until {
            std::thread::yield_now();
        }
        assert!(resolver.alive.load(std::sync::atomic::Ordering::SeqCst) && settled(port) == 0);
    }

    /// KI-588: the counters carry packets and are 64-bit (getifaddrs' were 32-bit bytes only).
    #[test]
    fn the_loopback_counts_the_packets_this_test_sends() {
        let lo0 = |reader: &mut Reader| reader.ifaces().into_iter().find(|i| i.loopback).expect("lo0 is listed");
        let mut reader = Reader::default();
        let before = lo0(&mut reader);
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        for _ in 0..50 {
            sender.send_to(&[0u8; 512], receiver.local_addr().unwrap()).unwrap();
        }
        let after = lo0(&mut reader);
        assert!(after.packets_out >= before.packets_out + 50, "{before:?} -> {after:?}");
        assert!(after.bytes_out >= before.bytes_out + 50 * 512, "{before:?} -> {after:?}");
        assert!(after.up && !after.name.is_empty());
    }
}
