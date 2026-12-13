//! The user manager's environment kept clean (review of audit #14, the lasting control behind the
//! command rules, LES-238). `systemctl --user set-environment`, the bus's SetEnvironment, a
//! `dbus-update-activation-environment --systemd` or a library call can put LD_PRELOAD (or BASH_ENV)
//! into every service the person's user manager starts afterwards — with no file written, and by
//! routes no text rule can list. Every [`EVERY`], for each person whose user manager runs, the helper
//! reads that environment (`systemctl --user --machine=<person>@.host show-environment`), unsets every
//! [`WATCHED`] key found, and reports a HIGH event (`user-environment-restored`, or
//! `…-restore-failed`).
//!
//! The person's OWN setting is kept: a key their `~/.config/environment.d/*.conf` sets (a folder
//! closed to agents' writes) is theirs — a CUDA LD_LIBRARY_PATH among them.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde_json::{json, Value};

/// The variables that make every later program load or run something of the setter's.
pub const WATCHED: &[&str] = &["LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "BASH_ENV", "ENV"];
/// How often the managers are read. WHY 10 s: one `systemctl` per logged-in person; a planted value
/// takes effect only when a service starts, so this bounds how many starts can carry it.
pub const EVERY: Duration = Duration::from_secs(10);
const SYSTEMCTL: &[&str] = &["/usr/bin/systemctl", "/bin/systemctl"];
const TIMEOUT: Duration = Duration::from_secs(5);
const RUN_USER: &str = "/run/user";
const MAX_READ: u64 = 64 * 1024;

/// The [`WATCHED`] keys set in `show-environment`'s *text*, but the person's *own*.
pub fn planted(text: &str, own: &[String]) -> Vec<String> {
    let mut keys: Vec<String> = text.lines().filter_map(|line| line.split_once('=').map(|(key, _)| key.trim()))
        .filter(|key| WATCHED.contains(key) && !own.iter().any(|mine| mine == key)).map(String::from).collect();
    keys.dedup();
    keys
}

/// The [`WATCHED`] keys the person's own `environment.d` files set (`KEY=` at a line's start).
pub fn own_keys(home: &Path) -> Vec<String> {
    let folder = home.join(".config/environment.d");
    let Ok(entries) = std::fs::read_dir(&folder) else { return Vec::new() };
    let mut keys = Vec::new();
    for entry in entries.flatten().take(64) {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("conf") {
            continue;
        }
        let Some(bytes) = crate::safe_read::read_regular(&path, MAX_READ) else { continue };
        for line in String::from_utf8_lossy(&bytes).lines() {
            if let Some((key, _)) = line.trim().split_once('=') {
                if WATCHED.contains(&key.trim()) && !keys.iter().any(|known: &String| known == key.trim()) {
                    keys.push(key.trim().to_string());
                }
            }
        }
    }
    keys
}

/// `(name, home)` of each person whose user manager runs now (`/run/user/<uid>/systemd`), from *passwd*.
pub fn managers(passwd: &str, running: &dyn Fn(u32) -> bool) -> Vec<(String, PathBuf)> {
    passwd.lines().filter_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        let uid: u32 = fields.get(2)?.parse().ok()?;
        let safe = |name: &str| !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
        (fields.len() >= 7 && uid >= 1000 && safe(fields[0]) && fields[5].starts_with('/') && running(uid))
            .then(|| (fields[0].to_string(), PathBuf::from(fields[5])))
    }).collect()
}

fn systemctl(person: &str, args: &[&str]) -> Option<std::process::Output> {
    let program = SYSTEMCTL.iter().find(|path| Path::new(path).exists())?;
    let machine = format!("--machine={person}@.host");
    crate::command::output(Command::new(program).args(["--user", &machine]).args(args), TIMEOUT).ok()
}

/// One look at every running user manager: the events of what was found and put back.
pub fn look(at: u64) -> Vec<Value> {
    let passwd = crate::safe_read::read_regular(Path::new("/etc/passwd"), 4 << 20).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    let mut events = Vec::new();
    for (person, home) in managers(&passwd, &|uid| Path::new(RUN_USER).join(uid.to_string()).join("systemd").is_dir()) {
        let Some(shown) = systemctl(&person, &["show-environment"]).filter(|out| out.status.success()) else { continue };
        let keys = planted(&String::from_utf8_lossy(&shown.stdout), &own_keys(&home));
        if keys.is_empty() {
            continue;
        }
        let mut args = vec!["unset-environment"];
        args.extend(keys.iter().map(String::as_str));
        let restored = systemctl(&person, &args).is_some_and(|out| out.status.success());
        let kind = if restored { "user-environment-restored" } else { "user-environment-restore-failed" };
        events.push(json!({"kind": kind, "ts": at, "user": person, "keys": keys}));
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_planted_variable_is_found_and_the_persons_own_is_kept() {
        let shown = "HOME=/home/me\nLD_PRELOAD=/tmp/x.so\nBASH_ENV=/tmp/rc\nLD_LIBRARY_PATH=/usr/local/cuda/lib64\nPATH=/usr/bin\n";
        assert_eq!(planted(shown, &["LD_LIBRARY_PATH".into()]), vec!["LD_PRELOAD".to_string(), "BASH_ENV".to_string()]);
        assert!(planted("HOME=/home/me\nPATH=/usr/bin\n", &[]).is_empty());
    }

    #[test]
    fn only_people_with_a_running_manager_and_a_plain_name_are_read() {
        let passwd = "root:x:0:0::/root:/bin/bash\nme:x:1000:1000::/home/me:/bin/bash\nidle:x:1001:1001::/home/idle:/bin/sh\nbad name:x:1002:1002::/home/b:/bin/sh\n";
        let found = managers(passwd, &|uid| uid != 1001);
        assert_eq!(found, vec![("me".to_string(), PathBuf::from("/home/me"))]);
    }

    #[test]
    fn the_persons_environment_d_names_their_own_keys() {
        let home = std::env::temp_dir().join(format!("bb-user-env-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join(".config/environment.d")).unwrap();
        std::fs::write(home.join(".config/environment.d/cuda.conf"), "LD_LIBRARY_PATH=/usr/local/cuda/lib64\nFOO=1\n").unwrap();
        std::fs::write(home.join(".config/environment.d/notes.txt"), "LD_PRELOAD=/x\n").unwrap();
        assert_eq!(own_keys(&home), vec!["LD_LIBRARY_PATH".to_string()]);
        let _ = std::fs::remove_dir_all(&home);
    }
}
