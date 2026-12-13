//! Who is in this machine over SSH right now, and who keeps failing to get in — the remote watch
//! on Linux (the macOS one is `platform/macos/observe/remote.rs`; the report's shape is the same,
//! `shields/network/monitor/remote_access/records.py`).
//!
//! Each look ([`Remote::tick`]) takes the live SSH sessions ([`super::ssh_sessions`]: each
//! session's privileged sshd process, placed by its own connection, with how it logged in) and
//! sshd's failed logins since the last look ([`Failures`]: the journal followed by its cursor, else
//! the auth log's new lines), and queues what changed: a session opened or ended, a failed login,
//! Remote Login switched on or off. The first look is the baseline: a restart does not alert on
//! sessions already open, nor on old failures. Observing only.
//!
//! Failed logins are what brute-force auto-block counts (on at SSH access strict and above): one
//! per "Failed <method> for …" line, and one for a connection that gave up while authenticating
//! with no such line (a refused key logs only "Connection closed by authenticating user …").
//! They never freeze anything.

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::path::Path;
use std::process::Command;

use serde_json::{json, Value};

use crate::command;
use crate::platform::report_user;
use crate::ssh_access::judge::SessionSeen;

use super::ssh_sessions::{AUTH_LOGS, JOURNALCTL};
/// The most journal entries read per look (a scanner's burst past this is read at the next look).
const MAX_ENTRIES: &str = "1000";
/// The most auth-log bytes read per look.
const MAX_LOG_READ: u64 = 1 << 20;
const MAX_PENDING: usize = 200;
const MAX_SESSIONS: usize = 100;
/// Connections remembered as already counted (their "Failed" line came first).
const MAX_COUNTED: usize = 512;
/// Lines remembered as taken (a few reads' worth).
const MAX_SEEN: usize = 2048;
/// The methods the report knows (anything else reads as "").
const METHODS: &[&str] = &["publickey", "password", "keyboard-interactive"];

/// One failed login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failed {
    pub method: String,
    pub user: String,
    pub remote_ip: IpAddr,
    /// The sshd process of that connection (one connection, one count when it logged no "Failed").
    pub pid: u32,
}

fn method_of(word: &str) -> String {
    let method = word.split('/').next().unwrap_or("");
    if METHODS.contains(&method) { method.to_string() } else { String::new() }
}

/// What one sshd log message says about a failed login: `Some((failed, counts_alone))` — a
/// "Failed …" line counts alone; a "closed/disconnected by authenticating|invalid user … [preauth]"
/// line counts only when its connection logged no "Failed" line.
pub fn parse_failure(message: &str, pid: u32) -> Option<(Failed, bool)> {
    let words: Vec<&str> = message.split_whitespace().collect();
    let ip_after = |position: usize| words.get(position).and_then(|word| word.parse::<IpAddr>().ok());
    // WHY the LAST "from … port" and the LAST "port" (review: the macOS parser's finding): the user
    // name comes before the address and is the client's to choose, so "x from 203.0.113.9 port 1"
    // as a name put another address first and steered the auto-block onto it. The line still
    // counts, at the address sshd wrote at its end: refusing such lines would let an attacker dodge
    // the block by its choice of name.
    if words.first() == Some(&"Failed") && words.get(2) == Some(&"for") {
        let from = (3..words.len()).rev().find(|&at| words[at] == "from" && words.get(at + 2) == Some(&"port")
            && words.get(at + 4).is_some_and(|word| word.starts_with("ssh2")))?;
        let user = words[3..from].iter().copied().filter(|word| !matches!(*word, "invalid" | "user")).collect::<Vec<_>>().join(" ");
        return Some((Failed { method: method_of(words[1]), user, remote_ip: ip_after(from + 1)?, pid }, true));
    }
    let closing = (message.starts_with("Connection closed by ") || message.starts_with("Disconnected from "))
        && message.ends_with("[preauth]");
    let who = words.iter().position(|word| *word == "authenticating" || *word == "invalid")?;
    if !closing || words.get(who + 1) != Some(&"user") {
        return None;
    }
    let port = words.iter().rposition(|word| *word == "port")?;
    let ip = ip_after(port.checked_sub(1)?)?;
    let user = words[who + 2..port - 1].join(" ");
    Some((Failed { method: String::new(), user, remote_ip: ip, pid }, false))
}

/// sshd's failed logins since the last read: the journal by its cursor and the auth log by its
/// offset, both followed ([`newest`]). The first read only finds where "now" is (old failures are
/// not news).
#[derive(Debug, Default)]
pub struct Failures {
    cursor: Option<String>,
    log: Option<(String, u64)>,
    started: bool,
    counted: VecDeque<u32>,
    /// The last lines taken, whichever source brought them: a line rsyslog wrote a moment after
    /// the journal gave it is not counted twice.
    seen: VecDeque<(u32, String)>,
}

/// `(message, pid)` of each journal entry in `journalctl -o json` *output*, and the last cursor.
pub fn journal_entries(output: &str) -> (Vec<(String, u32)>, Option<String>) {
    let mut entries = Vec::new();
    let mut cursor = None;
    for line in output.lines() {
        let Ok(entry) = serde_json::from_str::<Value>(line) else { continue };
        cursor = entry["__CURSOR"].as_str().map(str::to_string).or(cursor);
        let pid = entry["_PID"].as_str().and_then(|pid| pid.parse().ok()).unwrap_or(0);
        // Belt and braces for the query's own `_UID=0`: an entry not from root is never counted.
        if entry["_UID"].as_str() != Some("0") {
            continue;
        }
        if let Some(message) = entry["MESSAGE"].as_str() {
            entries.push((message.to_string(), pid));
        }
    }
    (entries, cursor)
}

/// `(message, pid)` of each sshd line of an auth log's *text* (`… sshd[812]: Failed …`).
pub fn log_entries(text: &str) -> Vec<(String, u32)> {
    text.lines().filter_map(|line| {
        let start = line.find("sshd[").or_else(|| line.find("sshd-session["))?;
        let rest = &line[start..];
        let open = rest.find('[')?;
        let close = rest.find("]: ")?;
        Some((rest[close + 3..].to_string(), rest[open + 1..close].parse().ok()?))
    }).collect()
}

/// The auth log's lines whose process is, right now, root's sshd (*is_root_sshd*). WHY (review): the
/// auth log is text anyone can write a line into (`logger -t 'sshd[1]'` makes "sshd[1]: Failed
/// password … from <address>"), so its tag proves nothing; the pid it names must be a live process
/// of root's whose name is sshd's. A line whose process has already gone is not counted (the
/// journal, which proves its sender, is the source that keeps those).
pub fn from_root_sshd(entries: Vec<(String, u32)>, is_root_sshd: &dyn Fn(u32) -> bool) -> Vec<(String, u32)> {
    entries.into_iter().filter(|(_, pid)| *pid > 0 && is_root_sshd(*pid)).collect()
}

/// Whether *pid* under *proc* is a process of root's (real uid 0) named sshd or sshd-session.
pub fn root_sshd(proc: &Path, pid: u32) -> bool {
    let Ok(status) = std::fs::read_to_string(proc.join(pid.to_string()).join("status")) else { return false };
    let field = |name: &str| status.lines().find_map(|line| line.strip_prefix(name)).map(str::trim);
    let name_ok = field("Name:").is_some_and(|name| name == "sshd" || name == "sshd-session");
    let root = field("Uid:").and_then(|uids| uids.split_whitespace().next()) == Some("0");
    name_ok && root
}

/// Which source's new lines to count this read: the journal's when it has any, else the auth
/// log's. Both are followed every read (the auth log's offset always moves on, so no line is
/// counted twice: journald hands sshd's lines to syslog, never the other way round). WHY: a
/// journal that STOPPED keeping (`Storage=none`, live round 1) still answers from its old files,
/// so "the journal answered" never meant it is still written — failed logins went uncounted.
pub fn newest(journal: Option<Vec<(String, u32)>>, auth_log: Vec<(String, u32)>) -> Vec<(String, u32)> {
    match journal {
        Some(entries) if !entries.is_empty() => entries,
        _ => auth_log,
    }
}

impl Failures {
    fn journal(&mut self) -> Option<Vec<(String, u32)>> {
        // The first read asks only for the newest entry: its cursor is where "now" is.
        let count = if self.cursor.is_some() { MAX_ENTRIES } else { "1" };
        // `_UID=0` (journald sets it from the sender's credentials, never the sender): only root's
        // sshd counts. WHY (review: macOS BB-055's class): `_COMM` is a process NAME, and any user can
        // run a program named sshd that logs "Failed password … from <address>" to steer the
        // auto-block onto an address of its choice. Fields of one name are ORed, of two names ANDed.
        let mut args: Vec<String> = ["--no-pager", "-o", "json", "-n", count, "_COMM=sshd", "_COMM=sshd-session", "_UID=0"]
            .map(String::from).to_vec();
        if let Some(cursor) = &self.cursor {
            args.push(format!("--after-cursor={cursor}"));
        }
        let out = command::output(Command::new(JOURNALCTL).args(&args), command::TIMEOUT).ok().filter(|out| out.status.success())?;
        let (entries, cursor) = journal_entries(&String::from_utf8_lossy(&out.stdout));
        if cursor.is_none() && self.cursor.is_none() {
            return None;   // nothing in the journal from sshd at all: the auth log is the source
        }
        self.cursor = cursor.or(self.cursor.take());
        Some(entries)
    }

    fn auth_log(&mut self) -> Vec<(String, u32)> {
        use std::io::{Read, Seek, SeekFrom};
        for path in AUTH_LOGS {
            let Some((mut file, size)) = crate::safe_read::open_regular(Path::new(path)) else { continue };
            let from = match &self.log {
                Some((was, offset)) if was == path && *offset <= size => *offset,
                Some(_) => 0,   // rotated, or another file now
                None => size,   // first read: from now on
            };
            let mut bytes = Vec::new();
            if file.seek(SeekFrom::Start(from)).is_err() || file.take(MAX_LOG_READ).read_to_end(&mut bytes).is_err() {
                continue;
            }
            let whole = bytes.iter().rposition(|byte| *byte == b'\n').map_or(0, |at| at + 1);
            self.log = Some((path.to_string(), from + whole as u64));
            return log_entries(&String::from_utf8_lossy(&bytes[..whole]));
        }
        vec![]
    }

    /// *entries* minus the lines already taken (remembered: the last [`MAX_SEEN`]).
    fn unseen(&mut self, entries: Vec<(String, u32)>) -> Vec<(String, u32)> {
        let fresh: Vec<_> = entries.into_iter().filter(|(message, pid)| !self.seen.iter().any(|(p, m)| p == pid && m == message)).collect();
        self.seen.extend(fresh.iter().map(|(message, pid)| (*pid, message.clone())));
        let extra = self.seen.len().saturating_sub(MAX_SEEN);
        self.seen.drain(..extra);
        fresh
    }

    /// The failed logins since the last read (none on the first: the baseline).
    pub fn read(&mut self) -> Vec<Failed> {
        let auth_log = from_root_sshd(self.auth_log(), &|pid| root_sshd(Path::new("/proc"), pid));
        let journal = self.journal();
        let entries = self.unseen(newest(journal, auth_log));
        let first = !self.started;
        self.started = true;
        if first {
            return vec![];
        }
        self.count(entries)
    }

    /// One count per "Failed" line, and per connection that gave up with none.
    pub fn count(&mut self, entries: Vec<(String, u32)>) -> Vec<Failed> {
        let mut out = Vec::new();
        for (message, pid) in entries {
            let Some((failed, alone)) = parse_failure(&message, pid) else { continue };
            if alone {
                self.counted.push_back(pid);
                if self.counted.len() > MAX_COUNTED {
                    self.counted.pop_front();
                }
                out.push(failed);
            } else if !self.counted.contains(&pid) {
                out.push(failed);
            }
        }
        out
    }
}

/// The sessions and Remote Login's state of the last look, and the events not yet reported.
#[derive(Debug, Default)]
pub struct Remote {
    started: bool,
    sessions: BTreeMap<String, (SessionSeen, u64)>,
    listening: Option<bool>,
    pending: Vec<Value>,
}

fn session_event(kind: &str, session: &SessionSeen, now: u64, reason: &str) -> Value {
    json!({"kind": kind, "ts": now, "session_id": session.id, "how": "ssh", "method": method_of(&session.method),
           "user": report_user(&session.user), "remote_ip": session.remote_ip, "remote_port": session.remote_port, "reason": reason})
}

impl Remote {
    /// One look: the *live* SSH sessions (only those placed by an address are reported), the
    /// *failed* logins since the last look, whether sshd *listens* (None: could not tell). Answers
    /// true when it queued news.
    pub fn tick(&mut self, live: Vec<SessionSeen>, failed: Vec<Failed>, listens: Option<bool>, now: u64) -> bool {
        let before = self.pending.len();
        if self.started {
            for failure in &failed {
                self.push(json!({"kind": "remote-auth-failed", "ts": now, "how": "ssh", "method": failure.method,
                                 "user": report_user(&failure.user), "remote_ip": failure.remote_ip.to_string()}));
            }
            if let (Some(was), Some(now_on)) = (self.listening, listens) {
                if was != now_on {
                    self.push(json!({"kind": "remote-service-changed", "ts": now, "service": "remote_login", "on": now_on}));
                }
            }
        }
        let current: BTreeMap<String, (SessionSeen, u64)> = live.into_iter()
            .filter(|session| session.remote_ip.parse::<IpAddr>().is_ok())
            .take(MAX_SESSIONS)
            .map(|session| {
                // When its sshd process started (from /proc), so a helper restart or upgrade never
                // re-dates a login (live round 3: an intruder's session read as starting at the upgrade).
                // The first look's time only when the process start could not be read.
                let first_seen = if session.started > 0 { session.started } else { now };
                let started = self.sessions.get(&session.id).map_or(first_seen, |(_, started)| *started);
                (session.id.clone(), (session, started))
            }).collect();
        if self.started {
            let new: Vec<Value> = current.iter().filter(|(id, _)| !self.sessions.contains_key(*id))
                .map(|(_, (session, _))| session_event("remote-session-new", session, now, "")).collect();
            let gone: Vec<Value> = self.sessions.iter().filter(|(id, _)| !current.contains_key(*id))
                .map(|(_, (session, _))| session_event("remote-session-ended", session, now, "closed")).collect();
            for event in new.into_iter().chain(gone) {
                self.push(event);
            }
        }
        self.sessions = current;
        self.listening = listens.or(self.listening);
        self.started = true;
        self.pending.len() > before
    }

    fn push(&mut self, event: Value) {
        self.pending.push(event);
        let extra = self.pending.len().saturating_sub(MAX_PENDING);
        self.pending.drain(..extra);
    }

    pub fn drain(&mut self) -> Vec<Value> {
        std::mem::take(&mut self.pending)
    }

    /// Puts back events a report could not deliver (ahead of newer ones).
    pub fn requeue(&mut self, events: Vec<Value>) {
        let newer = std::mem::replace(&mut self.pending, events);
        for event in newer {
            self.push(event);
        }
    }

    /// The report's `remote` snapshot; None before the first look.
    pub fn snapshot(&self) -> Option<Value> {
        if !self.started {
            return None;
        }
        let sessions: Vec<Value> = self.sessions.values().map(|(s, started)| json!({
            "id": s.id, "how": "ssh", "method": method_of(&s.method), "fingerprint": s.fingerprint, "ca_fingerprint": s.ca_fingerprint,
            "user": report_user(&s.user), "remote_ip": s.remote_ip, "remote_port": s.remote_port, "local_port": s.local_port,
            "pid": s.pid, "started": started, "processes": [],
        })).collect();
        let mut services = serde_json::Map::new();
        if let Some(on) = self.listening {
            services.insert("remote_login".into(), json!(on));
        }
        Some(json!({"sessions": sessions, "services": services}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(pid: u32, ip: &str, method: &str) -> SessionSeen {
        SessionSeen { id: format!("ssh-{pid}-{ip}-5000"), pid, user: "ops".into(), remote_ip: ip.into(), remote_port: 5000,
                      local_port: 22, method: method.into(), fingerprint: "SHA256:abc".into(), ..Default::default() }
    }

    /// Captured verbatim from sshd on Ubuntu 24.04 (OpenSSH 9.6p1), bench round 1 (LES-145).
    #[test]
    fn sshd_s_failure_lines_are_counted_once_per_attempt() {
        let mut failures = Failures::default();
        let lines = vec![
            ("Failed password for ops from 192.168.64.112 port 40112 ssh2".to_string(), 10),
            ("Failed password for invalid user scan from 192.168.64.112 port 40114 ssh2".to_string(), 11),
            ("Connection closed by authenticating user ops 192.168.64.112 port 40112 [preauth]".to_string(), 10),
            ("Connection closed by authenticating user ops 192.168.64.112 port 40116 [preauth]".to_string(), 12),
            ("Disconnected from invalid user scan 192.168.64.112 port 40118 [preauth]".to_string(), 13),
            ("Accepted publickey for ops from 192.168.64.112 port 40120 ssh2: ED25519 SHA256:abc".to_string(), 14),
            ("Received disconnect from 192.168.64.112 port 40120:11: disconnected by user".to_string(), 14),
        ];
        let counted = failures.count(lines);
        let pids: Vec<u32> = counted.iter().map(|failed| failed.pid).collect();
        assert_eq!(pids, [10, 11, 12, 13], "pid 10's closing line is not a second count; the refused key (12) and the scanner (13) count");
        assert_eq!((counted[1].user.as_str(), counted[1].method.as_str()), ("scan", "password"));
        assert!(counted.iter().all(|failed| failed.remote_ip.to_string() == "192.168.64.112"));
    }

    #[test]
    fn journal_and_auth_log_lines_are_read() {
        let json = r#"{"__CURSOR":"s=1;i=2","_PID":"812","_UID":"0","MESSAGE":"Failed password for ops from 10.0.0.9 port 1 ssh2"}
{"__CURSOR":"s=1;i=3","_PID":"813","_UID":"0","MESSAGE":"Server listening on :: port 22."}"#;
        let (entries, cursor) = journal_entries(json);
        assert_eq!((entries.len(), entries[0].1, cursor.as_deref()), (2, 812, Some("s=1;i=3")));
        let log = "2026-12-10T14:13:12.809250+00:00 bb sshd[812]: Failed password for ops from 10.0.0.9 port 1 ssh2\nnot sshd\n";
        assert_eq!(log_entries(log), [("Failed password for ops from 10.0.0.9 port 1 ssh2".to_string(), 812)]);
    }

    /// Live round 3: after an upgrade the helper's new watch dated an intruder's 14-minute-old session
    /// to the moment it restarted; the incident report and the organisation then had the login wrong.
    #[test]
    fn a_session_is_dated_by_its_process_start_not_by_when_the_watch_first_saw_it() {
        let mut remote = Remote::default();
        let mut old = session(7, "192.168.64.112", "publickey");
        old.started = 50;
        remote.tick(vec![old], vec![], Some(true), 900);
        assert_eq!(remote.snapshot().unwrap()["sessions"][0]["started"], 50);
    }

    #[test]
    fn sessions_open_and_end_after_the_baseline_and_failures_are_events() {
        let mut remote = Remote::default();
        assert!(!remote.tick(vec![session(7, "192.168.64.1", "publickey")], vec![], Some(true), 100), "the first look is the baseline");
        let failed = Failed { method: "password".into(), user: "ops".into(), remote_ip: "192.168.64.112".parse().unwrap(), pid: 9 };
        assert!(remote.tick(vec![session(7, "192.168.64.1", "publickey"), session(8, "192.168.64.112", "password")], vec![failed], Some(true), 101));
        let kinds: Vec<String> = remote.drain().iter().map(|event| event["kind"].as_str().unwrap().to_string()).collect();
        assert_eq!(kinds, ["remote-auth-failed", "remote-session-new"]);
        let snapshot = remote.snapshot().unwrap();
        assert_eq!(snapshot["sessions"].as_array().unwrap().len(), 2);
        assert_eq!(snapshot["sessions"][0]["started"], 100, "a session keeps the time it was first seen");
        assert_eq!(snapshot["services"]["remote_login"], true);
        remote.tick(vec![], vec![], Some(false), 102);
        let kinds: Vec<String> = remote.drain().iter().map(|event| event["kind"].as_str().unwrap().to_string()).collect();
        assert_eq!(kinds, ["remote-service-changed", "remote-session-ended", "remote-session-ended"]);
    }

    /// The user of a failed login is whatever the person trying typed; the plugin refuses a whole
    /// report over a user it can not take, and what it carried is lost — a scanner trying `a$b` hid
    /// its own failed logins from auto-block (BB-LINUX-049 review).
    #[test]
    fn a_typed_user_name_reaches_the_report_only_in_the_form_the_plugin_takes() {
        let mut failures = Failures::default();
        let counted = failures.count(vec![
            ("Failed password for invalid user a$b{x} from 192.168.64.112 port 40114 ssh2".to_string(), 11),
            ("Failed password for invalid user test name from 192.168.64.112 port 40116 ssh2".to_string(), 12),
        ]);
        let mut remote = Remote::default();
        remote.tick(vec![], vec![], Some(true), 100);
        let mut odd = session(7, "192.168.64.1", "publickey");
        odd.user = "svc$".into();
        remote.tick(vec![odd], counted, Some(true), 101);
        let users: Vec<String> = remote.drain().iter().map(|event| event["user"].as_str().unwrap().to_string()).collect();
        assert_eq!(users, ["a_b_x_", "test_name", "svc_"]);
        assert_eq!(remote.snapshot().unwrap()["sessions"][0]["user"], "svc_");
    }

    #[test]
    fn a_session_no_address_places_is_not_reported_and_odd_methods_read_blank() {
        let mut remote = Remote::default();
        remote.tick(vec![session(7, "", ""), session(8, "10.0.0.2", "gssapi-with-mic")], vec![], None, 1);
        let snapshot = remote.snapshot().unwrap();
        assert_eq!(snapshot["sessions"].as_array().unwrap().len(), 1, "an id without an address would refuse the whole report");
        assert_eq!(snapshot["sessions"][0]["method"], "");
        assert!(snapshot["services"].as_object().unwrap().is_empty(), "could not tell: not reported as off");
    }

    /// Review (macOS BB-055's class and its parser finding): a client-chosen user name holding
    /// "from <address> port" never moves the count onto that address; the journal counts only root's
    /// entries; the auth log only lines whose pid is root's sshd now.
    #[test]
    fn a_crafted_name_never_steers_the_address_and_only_roots_sshd_counts() {
        let crafted = "Failed password for invalid user x from 203.0.113.9 port 1 from 192.168.64.112 port 40114 ssh2";
        let (failed, _) = parse_failure(crafted, 11).unwrap();
        assert_eq!(failed.remote_ip, "192.168.64.112".parse::<IpAddr>().unwrap(), "the address sshd wrote last");
        let closing = "Connection closed by invalid user y port 1 192.168.64.112 port 40118 [preauth]";
        assert_eq!(parse_failure(closing, 12).unwrap().0.remote_ip, "192.168.64.112".parse::<IpAddr>().unwrap());
        let json = concat!(r#"{"__CURSOR":"a","_PID":"5","_UID":"1000","MESSAGE":"Failed password for ops from 10.0.0.9 port 1 ssh2"}"#, "\n",
                           r#"{"__CURSOR":"b","_PID":"6","_UID":"0","MESSAGE":"Failed password for ops from 10.0.0.8 port 1 ssh2"}"#);
        let (entries, cursor) = journal_entries(json);
        assert_eq!(entries, [("Failed password for ops from 10.0.0.8 port 1 ssh2".to_string(), 6)], "a non-root sender never counts");
        assert_eq!(cursor.as_deref(), Some("b"));
        let lines = vec![("Failed password for ops from 10.0.0.7 port 1 ssh2".to_string(), 812), ("forged".to_string(), 999)];
        assert_eq!(from_root_sshd(lines, &|pid| pid == 812).len(), 1);
        let proc = std::env::temp_dir().join(format!("bb-root-sshd-{}", std::process::id()));
        for (pid, name, uid) in [(812u32, "sshd", "0"), (813, "sshd", "1000"), (814, "bash", "0")] {
            std::fs::create_dir_all(proc.join(pid.to_string())).unwrap();
            std::fs::write(proc.join(pid.to_string()).join("status"), format!("Name:\t{name}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")).unwrap();
        }
        assert!(root_sshd(&proc, 812) && !root_sshd(&proc, 813) && !root_sshd(&proc, 814) && !root_sshd(&proc, 815));
        let _ = std::fs::remove_dir_all(&proc);
    }

    /// Live round 1: journald set to keep nothing still answered from its old files, and the auth
    /// log (where the failures were) was never read.
    #[test]
    fn a_journal_with_nothing_new_hands_over_to_the_auth_log() {
        let failed = vec![("Invalid user nosuchuser2 from 192.168.64.111 port 39148".to_string(), 130872)];
        assert_eq!(newest(Some(vec![]), failed.clone()), failed, "the journal stopped keeping: the auth log counts");
        assert_eq!(newest(None, failed.clone()), failed, "no journal at all");
        let journal = vec![("Failed password for ops from 192.0.2.4 port 1 ssh2".to_string(), 7)];
        assert_eq!(newest(Some(journal.clone()), failed.clone()), journal, "a live journal is the one source counted");
        let mut failures = Failures::default();
        assert_eq!(failures.unseen(journal.clone()), journal);
        assert!(failures.unseen(journal).is_empty(), "the same line from the auth log a moment later is not counted again");
        assert_eq!(failures.unseen(failed.clone()), failed);
    }

}
