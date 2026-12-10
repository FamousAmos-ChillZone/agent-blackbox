//! sshd's files for SSH access, the same on Linux and macOS (both read
//! `/etc/ssh/sshd_config.d/*.conf`): the drop-in, the root-owned keys / principals / authorities
//! / revoked files under [`BASE`], and the `Include` line in `sshd_config` when it has none.
//!
//! **Never a broken sshd** ([`write`]): every file is written aside and swapped in by rename, then
//! sshd's own check (`sshd -t`, the caller's *test*) must pass; if it does not, EVERY file is put
//! back as it was and nothing is reloaded. Undo ([`remove`]) takes out exactly what was added —
//! the `Include` line only when Blackbox added it. The system tools (`sshd -t`, the reload, the
//! revoked list's `ssh-keygen -k`) are each OS's; they are handed in, so this file names none and
//! its tests run anywhere on a temporary root.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::ssh_access::Control;

pub const SSHD_CONFIG: &str = "etc/ssh/sshd_config";
pub const DROPIN_DIR: &str = "etc/ssh/sshd_config.d";
pub const DROPIN: &str = "etc/ssh/sshd_config.d/00-blackbox.conf";
/// Where Blackbox's sshd files live (written into the drop-in as an absolute path).
pub const BASE: &str = "etc/blackbox/ssh";
const BASE_AUTHORIZED: &str = "etc/blackbox/ssh/authorized";
const BASE_PRINCIPALS: &str = "etc/blackbox/ssh/principals";
const BASE_PARENT: &str = "etc/blackbox";
pub const INCLUDE_LINE: &str = "Include /etc/ssh/sshd_config.d/*.conf";
const FILE_MODE: u32 = 0o644;
const DIR_MODE: u32 = 0o755;
/// The largest sshd_config read (a real one is a few KB).
const MAX_CONFIG: u64 = 1 << 20;

/// Where the files are: `/` on a real system, a temporary folder in tests.
#[derive(Debug, Clone)]
pub struct Root(pub PathBuf);

impl Root {
    pub fn system() -> Root {
        Root(PathBuf::from("/"))
    }

    fn at(&self, relative: &str) -> PathBuf {
        self.0.join(relative)
    }

    /// The absolute folder sshd is told about (always `/etc/blackbox/ssh` on a real system).
    pub fn base_text(&self) -> String {
        self.at(BASE).to_string_lossy().into_owned()
    }
}

/// What a [`write`] did: whether it added the `Include` line (only then does undo remove it) and
/// the digest of what sshd was given.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Written {
    pub include_added: bool,
    pub digest: String,
    /// The `blackbox-inspect` account was made by Blackbox (only then is it removed).
    pub inspect_account_added: bool,
    /// The collector program was placed by Blackbox.
    pub inspect_program_placed: bool,
}

/// Every file Blackbox writes for *control*: path -> contents (None = must not exist).
fn files(root: &Root, control: &Control, krl: Option<Vec<u8>>) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    let mut out = BTreeMap::new();
    for (folder, wanted) in [("authorized", &control.authorized), ("principals", &control.principals)] {
        let dir = root.at(BASE).join(folder);
        for existing in fs::read_dir(&dir).into_iter().flatten().flatten() {
            out.insert(existing.path(), None);   // an account no longer given keys loses its file
        }
        for (user, text) in wanted {
            out.insert(dir.join(user), Some(text.clone().into_bytes()));
        }
    }
    out.insert(root.at(BASE).join("ca.pub"), (!control.authorities.is_empty()).then(|| control.authorities.clone().into_bytes()));
    out.insert(root.at(BASE).join("revoked"), krl);
    out.insert(root.at(DROPIN), Some(control.dropin(&root.base_text()).into_bytes()));
    out
}

/// Creates *dir* and every missing folder above it, each widened to [`DIR_MODE`] (LES-206): sshd
/// opens a keys file AS THE ACCOUNT (and `StrictModes` checks every folder above it), so a level
/// created 0700 under a tight umask would lock every account out.
fn make_dirs(dir: &Path) -> std::io::Result<()> {
    let missing: Vec<&Path> = dir.ancestors().take_while(|level| !level.exists()).collect();
    fs::create_dir_all(dir)?;
    for level in missing.iter().chain(std::iter::once(&dir)) {
        fs::set_permissions(level, fs::Permissions::from_mode(DIR_MODE))?;
    }
    Ok(())
}

fn put(path: &Path, bytes: Option<&[u8]>) -> std::io::Result<()> {
    let Some(bytes) = bytes else {
        return match fs::remove_file(path) { Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error), _ => Ok(()) };
    };
    if let Some(parent) = path.parent() {
        make_dirs(parent)?;
    }
    let aside = path.with_extension("blackbox-new");
    let _ = fs::remove_file(&aside);
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(FILE_MODE).open(&aside)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&aside, path)
}

fn read(path: &Path) -> Option<Vec<u8>> {
    crate::safe_read::read_regular(path, MAX_CONFIG)
}

/// Whether *config* already includes the drop-in folder.
pub fn includes_dropins(config: &str) -> bool {
    config.lines().any(|line| {
        let mut words = line.split_whitespace();
        words.next().is_some_and(|word| word.eq_ignore_ascii_case("include")) && words.any(|word| word.contains("sshd_config.d"))
    })
}

/// Swaps every planned file in; on any failure, or when *test* fails, puts back what was there.
fn swap(planned: BTreeMap<PathBuf, Option<Vec<u8>>>, test: &dyn Fn() -> Result<(), String>) -> Result<(), String> {
    let before: Vec<(PathBuf, Option<Vec<u8>>)> = planned.keys().map(|path| (path.clone(), read(path))).collect();
    let mut result = Ok(());
    for (path, bytes) in &planned {
        if let Err(error) = put(path, bytes.as_deref()) {
            result = Err(format!("{}: {error}", path.display()));
            break;
        }
    }
    let result = result.and_then(|_| test());
    if result.is_err() {
        for (path, bytes) in &before {
            let _ = put(path, bytes.as_deref());
        }
    }
    result
}

/// Gives sshd *control* (see the module doc). *krl*: the revoked list built by the OS (None when
/// there is none). *earlier*: what the last write did (default when nothing is written): an
/// `Include` line an earlier write added stays Blackbox's to take out, though this write finds it
/// already there. *test*: sshd's own check of the files now in place.
pub fn write(root: &Root, control: &Control, krl: Option<Vec<u8>>, earlier: &Written,
             test: &dyn Fn() -> Result<(), String>) -> Result<Written, String> {
    let mut planned = files(root, control, krl);
    let config_path = root.at(SSHD_CONFIG);
    let config = read(&config_path).map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .ok_or_else(|| "sshd_config could not be read: SSH access was not tightened".to_string())?;
    let include_added = !includes_dropins(&config);
    if include_added {
        planned.insert(config_path, Some(format!("{INCLUDE_LINE}\n{config}").into_bytes()));
    }
    swap(planned, test).map_err(|error| format!("sshd's configuration was left as it was: {error}"))?;
    // WHY carried: a second write finds the line the first one added and would otherwise forget
    // it was Blackbox's, and undo would then leave it in sshd_config.
    Ok(Written { include_added: include_added || earlier.include_added, digest: control.digest(&root.base_text()), ..Default::default() })
}

/// Takes out what [`write`] added (the `Include` line only when *written* says it added it), and
/// the folders it made once they are empty (live round 1: undo left `/etc/blackbox/ssh/…`).
pub fn remove(root: &Root, written: &Written, test: &dyn Fn() -> Result<(), String>) -> Result<(), String> {
    let mut planned = files(root, &Control::default(), None);
    planned.insert(root.at(DROPIN), None);
    if written.include_added {
        if let Some(config) = read(&root.at(SSHD_CONFIG)).map(|bytes| String::from_utf8_lossy(&bytes).into_owned()) {
            if let Some(rest) = config.strip_prefix(&format!("{INCLUDE_LINE}\n")) {
                planned.insert(root.at(SSHD_CONFIG), Some(rest.as_bytes().to_vec()));
            }
        }
    }
    swap(planned, test)?;
    // remove_dir takes out only an EMPTY folder: anything another program keeps there stays.
    for folder in [BASE_AUTHORIZED, BASE_PRINCIPALS, BASE, BASE_PARENT] {
        let _ = fs::remove_dir(root.at(folder));
    }
    Ok(())
}

/// Whether sshd still has what *control* gave it (the drop-in, every keys file, the `Include`);
/// cheap: a few small reads.
pub fn intact(root: &Root, control: &Control, krl_present: bool) -> bool {
    let config_ok = read(&root.at(SSHD_CONFIG)).is_some_and(|bytes| includes_dropins(&String::from_utf8_lossy(&bytes)));
    config_ok && files(root, control, None).into_iter().all(|(path, wanted)| match wanted {
        Some(bytes) => read(&path).as_deref() == Some(bytes.as_slice()),
        None if path.ends_with("revoked") => krl_present == read(&path).is_some(),
        None => !path.exists(),
    })
}

/// Whether `sshd -T`'s *effective* configuration shows the control in force.
pub fn in_effect(root: &Root, effective: &str) -> bool {
    let wanted = format!("authorizedkeysfile {}/authorized/%u", root.base_text().trim_end_matches('/'));
    let lines: Vec<String> = effective.lines().map(|line| line.trim().to_ascii_lowercase()).collect();
    lines.iter().any(|line| line == &wanted.to_ascii_lowercase()) && lines.iter().any(|line| line == "passwordauthentication no")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(name: &str) -> Root {
        let dir = std::env::temp_dir().join(format!("bb-sshd-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/ssh")).unwrap();
        fs::write(dir.join(SSHD_CONFIG), "Port 22\nPasswordAuthentication yes\n").unwrap();
        Root(dir)
    }

    fn control() -> Control {
        Control { authorized: [("ops".to_string(), "ssh-ed25519 AAAA blackbox-approved\n".to_string())].into(), ..Default::default() }
    }

    #[test]
    fn a_failed_sshd_check_puts_every_file_back() {
        let root = root("refused");
        let refused = write(&root, &control(), None, &Written::default(), &|| Err("line 3: Bad configuration option".into()));
        assert!(refused.unwrap_err().contains("left as it was"));
        assert_eq!(fs::read_to_string(root.at(SSHD_CONFIG)).unwrap(), "Port 22\nPasswordAuthentication yes\n");
        assert!(!root.at(DROPIN).exists() && !root.at(BASE).join("authorized/ops").exists());
    }

    #[test]
    fn written_then_removed_leaves_sshd_config_exactly_as_it_was() {
        let root = root("undo");
        let written = write(&root, &control(), None, &Written::default(), &|| Ok(())).unwrap();
        assert!(written.include_added && intact(&root, &control(), false));
        for level in ["etc/blackbox", "etc/blackbox/ssh", "etc/blackbox/ssh/authorized"] {
            assert_eq!(fs::metadata(root.at(level)).unwrap().permissions().mode() & 0o777, 0o755, "{level} reachable by the account");
        }
        assert_eq!(fs::metadata(root.at(BASE).join("authorized/ops")).unwrap().permissions().mode() & 0o777, 0o644);
        assert!(fs::read_to_string(root.at(SSHD_CONFIG)).unwrap().starts_with(INCLUDE_LINE));
        assert!(fs::read_to_string(root.at(DROPIN)).unwrap().contains(&format!("AuthorizedKeysFile {}/authorized/%u", root.base_text())));
        fs::write(root.at(DROPIN), "PasswordAuthentication yes\n").unwrap();
        assert!(!intact(&root, &control(), false), "someone else's change is seen");
        remove(&root, &written, &|| Ok(())).unwrap();
        assert_eq!(fs::read_to_string(root.at(SSHD_CONFIG)).unwrap(), "Port 22\nPasswordAuthentication yes\n");
        assert!(!root.at(DROPIN).exists() && !root.at(BASE).join("authorized/ops").exists());
        assert!(!root.at(BASE_PARENT).exists(), "the folders it made went too (live round 1)");
    }

    /// Live round 1 (reported by the incident-report build): a second write forgot the line the
    /// first had added, and going back to flag left Blackbox's `Include` in sshd_config.
    #[test]
    fn a_second_write_still_takes_out_the_include_the_first_one_added() {
        let root = root("rewrite");
        let first = write(&root, &control(), None, &Written::default(), &|| Ok(())).unwrap();
        let mut changed = control();
        changed.authorized.insert("deploy".into(), "ssh-ed25519 BBBB blackbox-approved\n".into());
        let second = write(&root, &changed, None, &first, &|| Ok(())).unwrap();
        assert!(second.include_added, "the line is still Blackbox's");
        remove(&root, &second, &|| Ok(())).unwrap();
        assert_eq!(fs::read_to_string(root.at(SSHD_CONFIG)).unwrap(), "Port 22\nPasswordAuthentication yes\n");
    }

    #[test]
    fn an_existing_include_is_kept_and_never_removed() {
        let root = root("include");
        fs::write(root.at(SSHD_CONFIG), "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n").unwrap();
        let written = write(&root, &control(), None, &Written::default(), &|| Ok(())).unwrap();
        assert!(!written.include_added);
        remove(&root, &written, &|| Ok(())).unwrap();
        assert_eq!(fs::read_to_string(root.at(SSHD_CONFIG)).unwrap(), "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n");
    }

    #[test]
    fn sshd_s_effective_configuration_proves_it_in_force() {
        let root = Root::system();
        assert!(in_effect(&root, "port 22\nauthorizedkeysfile /etc/blackbox/ssh/authorized/%u\npasswordauthentication no\n"));
        assert!(!in_effect(&root, "authorizedkeysfile .ssh/authorized_keys\npasswordauthentication no\n"));
    }
}
