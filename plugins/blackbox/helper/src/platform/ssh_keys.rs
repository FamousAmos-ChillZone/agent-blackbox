//! Reading every account's `authorized_keys` as root, and taking one key out of one — the same on
//! Linux and macOS once each OS has listed its accounts. Files are opened without following a
//! link and bounded ([`crate::safe_read`]): an account's file is the account's to plant, so a link
//! to `/etc/shadow` reads as "not a key file", never as its contents.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::ssh_access::keys::{parse_file, Inventory};

/// sshd's default `AuthorizedKeysFile`.
pub const DEFAULT_FILES: &[&str] = &[".ssh/authorized_keys", ".ssh/authorized_keys2"];
/// The largest keys file read.
const MAX_FILE: u64 = 1 << 20;
/// The most keys reported.
const MAX_KEYS: usize = 2000;

/// One account: its name and home folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub home: PathBuf,
}

/// The accounts of `/etc/passwd`'s *text* (name and home; lines that do not parse are skipped).
pub fn passwd_accounts(text: &str) -> Vec<Account> {
    text.lines().filter_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        (fields.len() >= 7 && !fields[0].is_empty() && fields[5].starts_with('/'))
            .then(|| Account { name: fields[0].to_string(), home: PathBuf::from(fields[5]) })
    }).collect()
}

/// sshd's `AuthorizedKeysFile` patterns from `sshd -T`'s *effective* output (the defaults when absent).
pub fn patterns_from(effective: &str) -> Vec<String> {
    effective.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        words.next().filter(|word| word.eq_ignore_ascii_case("authorizedkeysfile")).map(|_| words.map(str::to_string).collect::<Vec<_>>())
    }).filter(|found| !found.is_empty()).unwrap_or_else(|| DEFAULT_FILES.iter().map(|item| item.to_string()).collect())
}

/// *pattern* for *account* (`%h`, `%u`, `%%`; relative to the home folder); None for a token it can not expand.
pub fn expand(pattern: &str, account: &Account) -> Option<PathBuf> {
    let mut out = String::new();
    let mut chars = pattern.chars();
    while let Some(char) = chars.next() {
        if char != '%' {
            out.push(char);
            continue;
        }
        match chars.next()? {
            'h' => out.push_str(&account.home.to_string_lossy()),
            'u' => out.push_str(&account.name),
            '%' => out.push('%'),
            _ => return None,
        }
    }
    Some(if out.starts_with('/') { PathBuf::from(out) } else { account.home.join(out) })
}

/// Every key of every account's files at *now*. A file that exists but can not be read (a link, a
/// FIFO, too large) makes the inventory incomplete, with why — never "no keys".
pub fn read(accounts: &[Account], patterns: &[String], now: u64) -> Inventory {
    let mut inventory = Inventory { complete: true, read_at: now, ..Default::default() };
    for account in accounts {
        for path in patterns.iter().filter_map(|pattern| expand(pattern, account)) {
            if fs::symlink_metadata(&path).is_err() {
                continue;
            }
            match crate::safe_read::read_regular(&path, MAX_FILE) {
                Some(bytes) => inventory.keys.extend(parse_file(&account.name, &path.to_string_lossy(), &String::from_utf8_lossy(&bytes))),
                None => {
                    inventory.complete = false;
                    inventory.reason = format!("{} could not be read (a link, not a file, or too large)", path.display());
                }
            }
        }
    }
    if inventory.keys.len() > MAX_KEYS {
        inventory.keys.truncate(MAX_KEYS);
        inventory.complete = false;
        inventory.reason = format!("more than {MAX_KEYS} keys: only the first are shown");
    }
    inventory
}

/// Takes every line holding *fingerprint* out of the keys file *path*, keeping its other lines,
/// owner and mode. Answers how many lines went. The new file is created beside it (never through
/// a link) and swapped in by rename.
pub fn remove_key(path: &Path, fingerprint: &str) -> Result<usize, String> {
    let bytes = crate::safe_read::read_regular(path, MAX_FILE).ok_or_else(|| format!("{} is not a readable keys file", path.display()))?;
    let meta = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    let text = String::from_utf8_lossy(&bytes);
    let mut gone = 0;
    let kept: String = text.split_inclusive('\n').filter(|line| {
        let hit = crate::ssh_access::keys::parse_line("", "", line).is_some_and(|key| key.fingerprint == fingerprint);
        gone += usize::from(hit);
        !hit
    }).collect();
    if gone == 0 {
        return Ok(0);
    }
    let aside = path.with_extension("blackbox-new");
    let _ = fs::remove_file(&aside);
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&aside)
        .map_err(|error| error.to_string())?;
    file.write_all(kept.as_bytes()).and_then(|_| file.sync_all()).map_err(|error| error.to_string())?;
    std::os::unix::fs::fchown(&file, Some(meta.uid()), Some(meta.gid())).map_err(|error| error.to_string())?;
    fs::set_permissions(&aside, fs::Permissions::from_mode(meta.mode() & 0o7777)).map_err(|error| error.to_string())?;
    fs::rename(&aside, path).map_err(|error| error.to_string())?;
    Ok(gone)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAPTOP: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL06HzReaXIJpmjhfpz2hVDqGVjsTsAGJ41BcfiSHFvA laptop";
    const LAPTOP_FP: &str = "SHA256:K+saOvCuCHNdu2ozdsc/Uf3iorV0y8+y5TXImCSp4YQ";
    const CA: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHwp/mxeZyfcH//aRReihS1OV2FGaeE6ivPOxvP4nLqr ca";

    fn home(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("bb-keys-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".ssh")).unwrap();
        dir
    }

    #[test]
    fn accounts_patterns_and_tokens_are_read() {
        let accounts = passwd_accounts("root:x:0:0:root:/root:/bin/bash\nops:x:1000:1000::/home/ops:/bin/sh\nbroken line\n");
        assert_eq!(accounts.iter().map(|a| a.name.as_str()).collect::<Vec<_>>(), ["root", "ops"]);
        assert_eq!(patterns_from("port 22\nauthorizedkeysfile .ssh/authorized_keys /etc/keys/%u\n"), [".ssh/authorized_keys", "/etc/keys/%u"]);
        assert_eq!(patterns_from("port 22\n"), DEFAULT_FILES);
        assert_eq!(expand("/etc/keys/%u", &accounts[1]), Some(PathBuf::from("/etc/keys/ops")));
        assert_eq!(expand(".ssh/authorized_keys", &accounts[1]), Some(PathBuf::from("/home/ops/.ssh/authorized_keys")));
        assert_eq!(expand("%i", &accounts[1]), None);
    }

    #[test]
    fn a_planted_link_makes_the_inventory_incomplete_not_empty() {
        let dir = home("link");
        fs::write(dir.join(".ssh/authorized_keys"), format!("{LAPTOP}\n")).unwrap();
        std::os::unix::fs::symlink("/etc/hosts", dir.join(".ssh/authorized_keys2")).unwrap();
        let found = read(&[Account { name: "ops".into(), home: dir.clone() }], &patterns_from(""), 5);
        assert_eq!(found.keys.len(), 1);
        assert!(!found.complete && found.reason.contains("authorized_keys2"));
    }

    #[test]
    fn removing_a_key_keeps_every_other_line_and_the_mode() {
        let dir = home("remove");
        let file = dir.join(".ssh/authorized_keys");
        fs::write(&file, format!("# mine\n{LAPTOP}\n{CA}\n")).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(remove_key(&file, LAPTOP_FP), Ok(1));
        assert_eq!(fs::read_to_string(&file).unwrap(), format!("# mine\n{CA}\n"));
        assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
        assert_eq!(remove_key(&file, LAPTOP_FP), Ok(0));
    }
}
