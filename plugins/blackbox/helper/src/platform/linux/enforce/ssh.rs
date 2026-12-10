//! sshd on Linux for SSH access: its own check (`sshd -t`), its effective configuration
//! (`sshd -T`), a RELOAD of the running service (never a restart: open sessions stay, and a reload
//! with a configuration that passed `sshd -t` cannot leave sshd down), the revoked list built by
//! `ssh-keygen -k`, and the accounts of `/etc/passwd`. The files themselves are written by the
//! shared `platform::sshd_files` (the same on every OS).
//!
//! Debian/Ubuntu name the unit `ssh`, Fedora/RHEL/Arch `sshd`; a socket-activated sshd (Ubuntu
//! 24.04's `ssh.socket`) has no running service to reload and reads the files on the next login.

use std::path::Path;
use std::process::Command;

use crate::command;
use crate::platform::linux::inspect::account;
use crate::platform::sshd_files::{self, Root, Written};
use crate::platform::ssh_keys::{self, passwd_accounts};
use crate::ssh_access::{Control, Inventory};

pub const SSHD: &[&str] = &["/usr/sbin/sshd", "/usr/bin/sshd", "/sbin/sshd"];
pub const SSH_KEYGEN: &[&str] = &["/usr/bin/ssh-keygen", "/usr/sbin/ssh-keygen"];
pub const SYSTEMCTL: &str = "systemctl";
pub const UNITS: &[&str] = &["ssh.service", "sshd.service"];
pub const PASSWD: &str = "/etc/passwd";
pub const NO_SSHD: &str = "sshd is not installed on this machine: there is nothing to control";

fn first(paths: &[&'static str]) -> Option<&'static str> {
    paths.iter().copied().find(|path| Path::new(path).exists())
}

fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let out = command::output(Command::new(program).args(args), command::TIMEOUT).map_err(|error| format!("{program}: {error}"))?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    if out.status.success() { Ok(text) } else { Err(format!("{program} {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim())) }
}

/// Whether sshd is installed here.
pub fn present() -> bool {
    first(SSHD).is_some()
}

/// sshd's own check of the configuration now on disk.
pub fn test() -> Result<(), String> {
    run(first(SSHD).ok_or(NO_SSHD)?, &["-t"]).map(|_| ())
}

/// sshd's effective configuration (`sshd -T`), lower-case keywords.
pub fn effective() -> Option<String> {
    run(first(SSHD)?, &["-T"]).ok()
}

/// Reloads the running sshd (every active unit of [`UNITS`]); nothing to do when none runs.
pub fn reload() -> Result<(), String> {
    for unit in UNITS {
        if run(SYSTEMCTL, &["is-active", "--quiet", unit]).is_ok() {
            run(SYSTEMCTL, &["reload", unit])?;
        }
    }
    Ok(())
}

/// The revoked list for *control* as a KRL (None when nothing is revoked).
fn krl(control: &Control) -> Result<Option<Vec<u8>>, String> {
    if control.revoked.is_empty() {
        return Ok(None);
    }
    let keygen = first(SSH_KEYGEN).ok_or("ssh-keygen is not installed: the revoked list can not be built")?;
    let home = Path::new(crate::HOME);
    let (spec, out) = (home.join("ssh-revoked.spec"), home.join("ssh-revoked.krl"));
    crate::private_files::write(&spec, control.revoked_spec().as_bytes()).map_err(|error| error.to_string())?;
    let _ = std::fs::remove_file(&out);
    run(keygen, &["-k", "-f", &out.to_string_lossy(), &spec.to_string_lossy()])?;
    crate::safe_read::read_regular(&out, 1 << 20).map(Some).ok_or_else(|| "ssh-keygen wrote no revoked list".into())
}

/// Gives sshd *control* (None: takes it out), checked by `sshd -t`, then reloads it. While the
/// control enables inspections the `blackbox-inspect` account and collector are made first (the
/// `Match` block names them); when it no longer does they are taken out after the reload — each
/// only when *written* says Blackbox added it (`inspect::account`).
pub fn apply(control: Option<&Control>, written: &Written) -> Result<Written, String> {
    first(SSHD).ok_or(NO_SSHD)?;
    let root = Root::system();
    let owned = account::Placed { account_added: written.inspect_account_added, program_placed: written.inspect_program_placed, note: None };
    let inspect = control.is_some_and(|control| control.inspect);
    let placed = if inspect { account::ensure(&owned)? } else { account::Placed::default() };
    let result = match control {
        Some(control) => sshd_files::write(&root, control, krl(control)?, &test),
        None => sshd_files::remove(&root, written, &test).map(|_| Written::default()),
    };
    let mut result = match result {
        Ok(result) => result,
        Err(error) => {
            if inspect && !owned.account_added {
                let _ = account::remove(&account::Placed { program_placed: false, ..placed });   // only what this call made
            }
            return Err(error);
        }
    };
    reload()?;
    if !inspect && (owned.account_added || owned.program_placed) {
        account::remove(&owned)?;
    }
    if let Some(note) = &placed.note {
        eprintln!("blackbox-netd: {note}");
    }
    result.inspect_account_added = placed.account_added;
    result.inspect_program_placed = placed.program_placed;
    Ok(result)
}

pub fn intact(control: &Control) -> Option<bool> {
    present().then(|| sshd_files::intact(&Root::system(), control, !control.revoked.is_empty()))
}

pub fn in_effect() -> Option<bool> {
    effective().map(|text| sshd_files::in_effect(&Root::system(), &text))
}

/// The ports sshd listens on per its effective configuration.
pub fn ports() -> Option<Vec<u16>> {
    let text = effective()?;
    Some(text.lines().filter_map(|line| line.strip_prefix("port ")?.trim().parse().ok()).collect())
}

fn accounts() -> Vec<ssh_keys::Account> {
    crate::safe_read::read_regular(Path::new(PASSWD), 4 << 20).map(|bytes| passwd_accounts(&String::from_utf8_lossy(&bytes))).unwrap_or_default()
}

/// Every key of every account's own keys files (sshd's patterns from its effective configuration,
/// ignoring Blackbox's own folder: the person's files are what is inventoried).
pub fn keys(now: u64) -> Inventory {
    let base = Root::system().base_text();
    let patterns: Vec<String> = effective().map(|text| ssh_keys::patterns_from(&text)).unwrap_or_default().into_iter()
        .filter(|pattern| !pattern.starts_with(&base)).collect();
    let patterns = if patterns.is_empty() { ssh_keys::DEFAULT_FILES.iter().map(|item| item.to_string()).collect() } else { patterns };
    let accounts = accounts();
    if accounts.is_empty() {
        return Inventory { complete: false, reason: "the accounts could not be read".into(), read_at: now, ..Default::default() };
    }
    ssh_keys::read(&accounts, &patterns, now)
}

/// Takes *fingerprint* out of *user*'s own keys files.
pub fn remove_key(user: &str, fingerprint: &str) -> Result<usize, String> {
    let account = accounts().into_iter().find(|account| account.name == user).ok_or_else(|| format!("no account named {user}"))?;
    let mut gone = 0;
    for pattern in ssh_keys::DEFAULT_FILES {
        if let Some(path) = ssh_keys::expand(pattern, &account).filter(|path| path.exists()) {
            gone += ssh_keys::remove_key(&path, fingerprint)?;
        }
    }
    Ok(gone)
}
