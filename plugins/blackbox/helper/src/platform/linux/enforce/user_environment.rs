//! The user manager's environment kept clean (review of audit #14, the lasting control behind the
//! command rules, LES-238). `systemctl --user set-environment`, the bus's SetEnvironment, a
//! `dbus-update-activation-environment --systemd` or a library call can put LD_PRELOAD (or BASH_ENV)
//! into every service the person's user manager starts afterwards — with no file written, and by
//! routes no text rule can list.
//!
//! Every [`EVERY`], for each person whose user manager runs:
//! * the session's own values are its SNAPSHOT: taken when the helper first meets that manager, and
//!   updated while the manager is younger than [`SETTLE`] (gnome-session and
//!   `dbus-update-activation-environment` export the person's own LD_LIBRARY_PATH or ENV — a CUDA
//!   setup — while the session starts; review: they read as a HIGH at every login);
//! * every [`WATCHED`] key is compared by VALUE with the snapshot (review: keyed on the name, an agent
//!   could rewrite a kept variable). A changed [`RESTORED`] key (LD_PRELOAD, LD_AUDIT: never a
//!   session's own) is put back to the snapshot's value and reported (`user-environment-restored`,
//!   or `…-restore-failed`); a changed [`REPORTED`] key is reported only (`user-environment-changed`);
//! * the race (review): a service started between a plant and its removal keeps the library. Each
//!   of the person's processes under their user manager whose own environment holds a RESTORED key
//!   with a value the snapshot does not is reported, once (`user-environment-in-service`).
//!
//! Residual (stated): the helper restarting while a planted value is set takes it into the snapshot
//! of a manager it meets for the first time after [`SETTLE`]. The snapshot lives in memory.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use serde_json::{json, Value};

use super::super::procfs;

/// Put back to the session's own value when changed: no session sets these by itself.
pub const RESTORED: &[&str] = &["LD_PRELOAD", "LD_AUDIT"];
/// Reported when changed: a session may set these itself (a CUDA LD_LIBRARY_PATH).
pub const REPORTED: &[&str] = &["LD_LIBRARY_PATH", "BASH_ENV", "ENV"];
/// Every key the helper compares (the plugin's `USER_ENVIRONMENT_KEYS`, a drift test holds them).
pub const WATCHED: &[&str] = &["LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "BASH_ENV", "ENV"];
/// How often the managers are read. WHY 10 s: one `systemctl` per logged-in person; a planted value
/// takes effect only when a service starts, and the race check reports the services that did.
pub const EVERY: Duration = Duration::from_secs(10);
/// A manager younger than this is still starting its session: what it gets is the session's own.
pub const SETTLE: u64 = 120;
const SYSTEMCTL: &[&str] = &["/usr/bin/systemctl", "/bin/systemctl"];
const TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ENVIRON: u64 = 256 * 1024;
const MAX_PROCESSES: usize = 4096;

/// The [`WATCHED`] keys in `show-environment`'s *text* (or a process's environment, NUL-separated).
pub fn watched_values(text: &str) -> BTreeMap<String, String> {
    text.split(['\n', '\0']).filter_map(|line| line.split_once('='))
        .filter(|(key, _)| WATCHED.contains(key)).map(|(key, value)| (key.to_string(), value.to_string())).collect()
}

/// What changed against *snapshot*: the RESTORED keys to put back (key, the snapshot's value or None
/// to unset) and the REPORTED keys to report (key, the new value or "" when unset).
pub fn judge(snapshot: &BTreeMap<String, String>, now: &BTreeMap<String, String>) -> (Vec<(String, Option<String>)>, Vec<(String, String)>) {
    let (mut restore, mut report) = (Vec::new(), Vec::new());
    for key in WATCHED {
        let (was, is) = (snapshot.get(*key), now.get(*key));
        if was == is {
            continue;
        }
        if RESTORED.contains(key) {
            restore.push((key.to_string(), was.cloned()));
        } else {
            report.push((key.to_string(), is.cloned().unwrap_or_default()));
        }
    }
    (restore, report)
}

/// The RESTORED keys a process's *environ* holds with a value the *snapshot* does not.
pub fn planted_in(environ: &str, snapshot: &BTreeMap<String, String>) -> Vec<String> {
    watched_values(environ).into_iter().filter(|(key, value)| RESTORED.contains(&key.as_str()) && snapshot.get(key) != Some(value))
        .map(|(key, _)| key).collect()
}

/// One person's session as the helper last saw it.
#[derive(Debug, Default)]
struct Session {
    manager: (u32, u64),
    snapshot: BTreeMap<String, String>,
    reported: BTreeSet<(String, String)>,
    services: BTreeSet<(u32, u64)>,
}

/// The watcher the system watch keeps between looks.
#[derive(Debug, Default)]
pub struct UserEnvironment {
    sessions: BTreeMap<String, Session>,
}

impl UserEnvironment {
    /// One look at every running user manager: the events of what changed and what was done.
    pub fn look(&mut self, at: u64) -> Vec<Value> {
        let root = Path::new(procfs::PROC);
        let uptime = std::fs::read_to_string("/proc/uptime").ok()
            .and_then(|text| text.split('.').next()?.parse::<u64>().ok()).unwrap_or(0);
        // SAFETY: sysconf has no failure mode that matters here (a non-positive answer means 100).
        let hz = u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) }).ok().filter(|hz| *hz > 0).unwrap_or(100);
        let passwd = crate::safe_read::read_regular(Path::new("/etc/passwd"), 4 << 20).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
        let mut events = Vec::new();
        let mut seen = BTreeSet::new();
        for (person, uid) in people(&passwd) {
            let Some(manager) = manager_of(root, uid) else { continue };
            let Some(shown) = systemctl(&person, &["show-environment"]).filter(|out| out.status.success()) else { continue };
            seen.insert(person.clone());
            let now = watched_values(&String::from_utf8_lossy(&shown.stdout));
            let young = uptime.saturating_sub(manager.1 / hz) < SETTLE;
            let session = self.sessions.entry(person.clone()).or_default();
            if session.manager != manager || young {
                *session = Session { manager, snapshot: now, ..Default::default() };
                continue;
            }
            let (restore, report) = judge(&session.snapshot, &now);
            if !restore.is_empty() {
                let done = restore.iter().all(|(key, old)| match old {
                    Some(value) => systemctl(&person, &["set-environment", &format!("{key}={value}")]),
                    None => systemctl(&person, &["unset-environment", key]),
                }.is_some_and(|out| out.status.success()));
                let kind = if done { "user-environment-restored" } else { "user-environment-restore-failed" };
                events.push(json!({"kind": kind, "ts": at, "user": person, "keys": restore.iter().map(|(key, _)| key).collect::<Vec<_>>()}));
            }
            let fresh: Vec<&(String, String)> = report.iter().filter(|change| !session.reported.contains(*change)).collect();
            if !fresh.is_empty() {
                events.push(json!({"kind": "user-environment-changed", "ts": at, "user": person, "keys": fresh.iter().map(|(key, _)| key).collect::<Vec<_>>()}));
                session.reported.extend(fresh.into_iter().cloned());
            }
            for (pid, start, keys) in planted_services(root, uid, &session.snapshot) {
                if session.services.insert((pid, start)) {
                    events.push(json!({"kind": "user-environment-in-service", "ts": at, "user": person, "keys": keys, "pid": pid}));
                }
            }
        }
        self.sessions.retain(|person, _| seen.contains(person));
        events
    }
}

/// `(name, uid)` of every person in *passwd* (uid 1000 and up, a plain name).
pub fn people(passwd: &str) -> Vec<(String, u32)> {
    passwd.lines().filter_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        let uid: u32 = fields.get(2)?.parse().ok()?;
        let plain = |name: &str| !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
        (fields.len() >= 7 && uid >= 1000 && plain(fields[0])).then(|| (fields[0].to_string(), uid))
    }).collect()
}

/// The person's user manager (`systemd --user` in `user@<uid>.service/init.scope`): (pid, start ticks).
fn manager_of(root: &Path, uid: u32) -> Option<(u32, u64)> {
    let scope = format!("user@{uid}.service/init.scope");
    procfs::pids(root).into_iter().take(MAX_PROCESSES).find(|pid| procfs::cgroup(root, *pid).trim_end().ends_with(&scope))
        .and_then(|pid| procfs::stat(root, pid).map(|stat| (pid, stat.start_ticks)))
}

/// The person's processes under their user manager whose environment holds a planted RESTORED value.
fn planted_services(root: &Path, uid: u32, snapshot: &BTreeMap<String, String>) -> Vec<(u32, u64, Vec<String>)> {
    let manager = format!("user@{uid}.service/");
    procfs::pids(root).into_iter().take(MAX_PROCESSES).filter(|pid| procfs::cgroup(root, *pid).contains(&manager)).filter_map(|pid| {
        let environ = crate::safe_read::read_regular(&root.join(pid.to_string()).join("environ"), MAX_ENVIRON)?;
        let keys = planted_in(&String::from_utf8_lossy(&environ), snapshot);
        (!keys.is_empty()).then(|| (pid, procfs::stat(root, pid).map(|stat| stat.start_ticks).unwrap_or(0), keys))
    }).collect()
}

fn systemctl(person: &str, args: &[&str]) -> Option<std::process::Output> {
    let program = SYSTEMCTL.iter().find(|path| Path::new(path).exists())?;
    let machine = format!("--machine={person}@.host");
    crate::command::output(Command::new(program).args(["--user", &machine]).args(args), TIMEOUT).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect()
    }

    /// Review (a): the session's own CUDA LD_LIBRARY_PATH, in the snapshot, raises nothing.
    #[test]
    fn the_sessions_own_values_raise_nothing() {
        let snapshot = values(&[("LD_LIBRARY_PATH", "/usr/local/cuda/lib64"), ("ENV", "/home/me/.shrc")]);
        assert_eq!(judge(&snapshot, &snapshot.clone()), (vec![], vec![]));
    }

    /// Review (b): a kept variable REWRITTEN is a change (compared by value, never by name); only
    /// LD_PRELOAD and LD_AUDIT are put back automatically, to the snapshot's own value.
    #[test]
    fn a_rewritten_value_is_a_change_and_only_the_loader_keys_are_put_back() {
        let snapshot = values(&[("LD_LIBRARY_PATH", "/usr/local/cuda/lib64"), ("LD_PRELOAD", "/usr/lib/libjemalloc.so")]);
        let now = values(&[("LD_LIBRARY_PATH", "/tmp/evil"), ("LD_PRELOAD", "/tmp/x.so"), ("LD_AUDIT", "/tmp/a.so"), ("BASH_ENV", "/tmp/rc")]);
        let (restore, report) = judge(&snapshot, &now);
        assert_eq!(restore, vec![("LD_PRELOAD".into(), Some("/usr/lib/libjemalloc.so".into())), ("LD_AUDIT".into(), None)]);
        assert_eq!(report, vec![("LD_LIBRARY_PATH".into(), "/tmp/evil".into()), ("BASH_ENV".into(), "/tmp/rc".into())]);
    }

    /// Review (c): a service started between the plant and its removal is found by its own environment.
    #[test]
    fn a_service_carrying_a_planted_loader_value_is_found() {
        let snapshot = values(&[("LD_PRELOAD", "/usr/lib/libjemalloc.so")]);
        assert_eq!(planted_in("HOME=/home/me\0LD_PRELOAD=/tmp/x.so\0PATH=/usr/bin\0", &snapshot), vec!["LD_PRELOAD".to_string()]);
        assert!(planted_in("LD_PRELOAD=/usr/lib/libjemalloc.so\0LD_LIBRARY_PATH=/tmp/evil\0", &snapshot).is_empty(),
                "the session's own value, and a reported-only key, are not a planted service");
    }

    #[test]
    fn only_people_with_a_plain_name_are_read() {
        let passwd = "root:x:0:0::/root:/bin/bash\nme:x:1000:1000::/home/me:/bin/bash\nbad name:x:1002:1002::/home/b:/bin/sh\n";
        assert_eq!(people(passwd), vec![("me".to_string(), 1000)]);
    }
}
