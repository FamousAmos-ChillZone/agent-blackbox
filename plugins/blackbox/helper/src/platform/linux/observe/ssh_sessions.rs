//! Live SSH sessions on Linux, for SSH access: each session's privileged sshd process (`sshd: ops
//! [priv]`, `sshd-session: ops [priv]` from OpenSSH 9.8) found in `/proc`, and how it logged in
//! read from sshd's own "Accepted …" line for that pid — the journal first (`journalctl _PID=`,
//! bounded), else the auth log's tail. A session whose line is not found reads method "" (could
//! not tell): it is never ended and never trips a freeze.
//!
//! Lines read are cached per (pid, start): each session is looked up once.

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;

use crate::command;
use crate::platform::linux::procfs;
use crate::ssh_access::judge::SessionSeen;

pub const JOURNALCTL: &str = "journalctl";
pub const AUTH_LOGS: &[&str] = &["/var/log/auth.log", "/var/log/secure"];
const AUTH_TAIL: u64 = 1 << 20;
const PROGRAMS: &[&str] = &["sshd", "sshd-session"];

/// How one session logged in, from its "Accepted" line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Accepted {
    pub method: String,
    pub user: String,
    pub remote_ip: String,
    pub remote_port: u16,
    pub fingerprint: String,
    pub ca_fingerprint: String,
}

/// Parses `Accepted <method> for <user> from <ip> port <port> ssh2[: <TYPE> <fp> [ID … CA <TYPE> <cafp>]]`.
pub fn parse_accepted(line: &str) -> Option<Accepted> {
    let rest = &line[line.find("Accepted ")? + 9..];
    let words: Vec<&str> = rest.split_whitespace().collect();
    let method = words.first()?.split('/').next()?.to_string();
    (words.get(1) == Some(&"for")).then_some(())?;
    let from = words.iter().position(|word| *word == "from")?;
    let user = words[2..from].join(" ");
    let remote_ip = words.get(from + 1)?.to_string();
    let remote_port = words.get(from + 3)?.parse().ok()?;
    let fingerprints: Vec<&str> = words.iter().copied().filter(|word| word.starts_with("SHA256:")).collect();
    let is_cert = words.iter().any(|word| word.ends_with("-CERT"));
    let (fingerprint, ca_fingerprint) = match (is_cert, fingerprints.as_slice()) {
        (true, [key, ca, ..]) => (key.to_string(), ca.to_string()),
        (_, [key, ..]) => (key.to_string(), String::new()),
        _ => (String::new(), String::new()),
    };
    Some(Accepted { method, user, remote_ip, remote_port, fingerprint, ca_fingerprint })
}

/// The user a privileged session process's title names (`sshd: ops [priv]` → `ops`); None for the
/// listener, a pre-login process, or anything else.
pub fn session_user(title: &str) -> Option<String> {
    let rest = PROGRAMS.iter().find_map(|program| title.strip_prefix(&format!("{program}: ")))?;
    let user = rest.strip_suffix(" [priv]")?.trim();
    (!user.is_empty() && !user.contains(' ') && user != "unknown").then(|| user.to_string())
}

fn journal_line(pid: u32) -> Option<String> {
    let out = command::output(Command::new(JOURNALCTL).args(["-o", "cat", "-n", "50", "--no-pager", &format!("_PID={pid}")]), command::TIMEOUT).ok()?;
    String::from_utf8_lossy(&out.stdout).lines().find(|line| line.contains("Accepted ")).map(str::to_string)
}

fn auth_log_line(pid: u32) -> Option<String> {
    let marker = format!("[{pid}]: Accepted ");
    AUTH_LOGS.iter().find_map(|path| {
        let (mut file, size) = crate::safe_read::open_regular(Path::new(path))?;
        use std::io::{Read, Seek, SeekFrom};
        file.seek(SeekFrom::Start(size.saturating_sub(AUTH_TAIL))).ok()?;
        let mut bytes = Vec::new();
        file.take(AUTH_TAIL).read_to_end(&mut bytes).ok()?;
        String::from_utf8_lossy(&bytes).lines().rev().find(|line| line.contains(&marker)).map(str::to_string)
    })
}

fn clock_ticks() -> u64 {
    // SAFETY: sysconf reads a constant.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if ticks > 0 { ticks as u64 } else { 100 }
}

/// When *pid* started (unix seconds), None when it is gone.
pub fn started(pid: u32) -> Option<u64> {
    let proc = Path::new(procfs::PROC);
    procfs::stat(proc, pid).map(|stat| procfs::boot_time(proc) + stat.start_ticks / clock_ticks())
}

/// The sessions reader (its cache of "Accepted" lines).
#[derive(Debug, Default)]
pub struct Reader {
    accepted: Mutex<HashMap<(u32, u64), Accepted>>,
}

impl Reader {
    /// Every live SSH session.
    pub fn sessions(&self) -> Vec<SessionSeen> {
        let proc = Path::new(procfs::PROC);
        let mut cache = self.accepted.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut live = HashMap::new();
        let mut found = Vec::new();
        for pid in procfs::pids(proc) {
            let Some(stat) = procfs::stat(proc, pid).filter(|stat| PROGRAMS.contains(&stat.comm.as_str())) else { continue };
            let Some(user) = procfs::cmdline(proc, pid).first().and_then(|title| session_user(title)) else { continue };
            let start = procfs::boot_time(proc) + stat.start_ticks / clock_ticks();
            let accepted = cache.remove(&(pid, start)).or_else(|| journal_line(pid).or_else(|| auth_log_line(pid)).and_then(|l| parse_accepted(&l)))
                .filter(|accepted| accepted.user == user).unwrap_or_default();
            found.push(SessionSeen { id: format!("ssh-{pid}-{}-{}", accepted.remote_ip, accepted.remote_port), pid, started: start, user,
                                     remote_ip: accepted.remote_ip.clone(), method: accepted.method.clone(),
                                     fingerprint: accepted.fingerprint.clone(), ca_fingerprint: accepted.ca_fingerprint.clone() });
            if !accepted.method.is_empty() {
                live.insert((pid, start), accepted);
            }
        }
        *cache = live;   // only live sessions stay cached
        found
    }
}

/// Every live SSH session, through the helper's one reader (its cache lives as long as the helper).
pub fn live() -> Vec<SessionSeen> {
    static READER: std::sync::OnceLock<Reader> = std::sync::OnceLock::new();
    READER.get_or_init(Reader::default).sessions()
}

/// Ends *session*: its privileged sshd process, only while it is still that process.
pub fn end(session: &SessionSeen) -> Result<(), String> {
    let proc = Path::new(procfs::PROC);
    let same = procfs::stat(proc, session.pid).is_some_and(|stat| PROGRAMS.contains(&stat.comm.as_str()))
        && started(session.pid) == Some(session.started);
    if !same {
        return Err("the session's process is gone or is another process now".into());
    }
    // SAFETY: kill sends a signal to a pid checked just above.
    if unsafe { libc::kill(session.pid as libc::pid_t, libc::SIGTERM) } == 0 { Ok(()) } else { Err(std::io::Error::last_os_error().to_string()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepted_lines_give_method_key_and_certificate_authority() {
        let key = parse_accepted("sshd[812]: Accepted publickey for ops from 10.0.0.2 port 51234 ssh2: ED25519 SHA256:K+saOvCuCHNdu2ozdsc/Uf3iorV0y8+y5TXImCSp4YQ").unwrap();
        assert_eq!((key.method.as_str(), key.user.as_str(), key.remote_ip.as_str(), key.remote_port), ("publickey", "ops", "10.0.0.2", 51234));
        assert_eq!((key.fingerprint.as_str(), key.ca_fingerprint.as_str()), ("SHA256:K+saOvCuCHNdu2ozdsc/Uf3iorV0y8+y5TXImCSp4YQ", ""));
        let cert = parse_accepted("Accepted publickey for ops from 10.0.0.2 port 5 ssh2: ED25519-CERT SHA256:aaa ID ops@laptop (serial 7) CA ED25519 SHA256:bbb").unwrap();
        assert_eq!((cert.fingerprint.as_str(), cert.ca_fingerprint.as_str()), ("SHA256:aaa", "SHA256:bbb"));
        let password = parse_accepted("Accepted password for root from 192.0.2.9 port 4022 ssh2").unwrap();
        assert_eq!((password.method.as_str(), password.fingerprint.as_str()), ("password", ""));
        assert_eq!(parse_accepted("Accepted keyboard-interactive/pam for ops from ::1 port 1 ssh2").unwrap().method, "keyboard-interactive");
        assert!(parse_accepted("Failed password for root from 1.2.3.4 port 1 ssh2").is_none());
    }

    #[test]
    fn only_a_logged_in_session_s_privileged_process_is_a_session() {
        assert_eq!(session_user("sshd: ops [priv]").as_deref(), Some("ops"));
        assert_eq!(session_user("sshd-session: deploy [priv]").as_deref(), Some("deploy"));
        for other in ["sshd: ops@pts/0", "sshd: ops [preauth]", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", "sshd: unknown [priv]", "bash"] {
            assert_eq!(session_user(other), None, "{other}");
        }
    }
}
