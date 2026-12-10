//! Files, read for an inspection without being tricked and without ever reporting their contents:
//! a content hash of an open file ([`sha256_of`], capped; withheld for a file not every account may
//! read, [`anyone_may_read`]), the files changed lately under a list
//! of places ([`recent`], never through a link, bounded in folders and entries), and Blackbox's own
//! findings logs read as data ([`findings`], whitelisted fields only).
//!
//! Opening a file the investigator named is the platform's (it refuses every link on the way);
//! everything here takes paths it found itself, from `symlink_metadata` and `read_dir`, which never
//! follow a link.

use std::fs::{self, File, Metadata};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::answer::{plain, Section};

/// The largest file hashed (a larger one is listed with `hash_note`).
pub const MAX_HASHED: u64 = 50 * 1024 * 1024;
/// The most files [`recent`] lists.
pub const MAX_RECENT: usize = 500;
/// The most folder entries [`recent`] looks at in one pass.
pub const MAX_SCANNED: usize = 100_000;
/// How deep below each place [`recent`] goes.
pub const MAX_DEPTH: usize = 4;
/// The largest findings log tail read.
pub const MAX_LOG_TAIL: u64 = 4 * 1024 * 1024;
/// The most findings listed.
pub const MAX_FINDINGS: usize = 1000;

/// The SHA-256 (hex) of *file*, or why it was not hashed.
pub fn sha256_of(mut file: File, size: u64) -> Result<String, String> {
    if size > MAX_HASHED {
        return Err(format!("larger than {} MB: not hashed", MAX_HASHED / (1024 * 1024)));
    }
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut left = MAX_HASHED + 1;
    loop {
        let read = file.read(&mut buffer).map_err(|error| format!("could not be read: {error}"))?;
        if read == 0 {
            break;
        }
        left = left.saturating_sub(read as u64);
        if left == 0 {
            return Err("grew past the hash cap while it was read".into());
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Unix seconds of *meta*'s modification time (0 when unknown).
pub fn mtime(meta: &Metadata) -> u64 {
    meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0)
}

/// Why a file not every account may read is listed without its hash.
pub const PRIVATE_NOTE: &str = "not readable by every account: its hash is withheld, so it can not be tested against guesses of what it holds";

/// Whether every account on the machine could read *path* without special rights: the file is
/// readable by others (`o+r`) and every folder above it may be entered by others (`o+x`). A folder
/// that can not be looked at counts as closed (the protective answer).
///
/// WHY: the collector reads past file permissions (it runs with the right to read any file), so
/// a hash of a private file — a password file, a stored network key — would let whoever asked test
/// guesses of its contents offline: a format known but for one human password falls to that
/// (review round 3, #13). A file anyone can read already shows its contents to every account, so
/// its hash gives nothing away.
pub fn anyone_may_read(path: &Path, meta: &Metadata) -> bool {
    meta.mode() & 0o004 != 0
        && path.ancestors().skip(1).all(|folder| {
            fs::symlink_metadata(folder).map(|m| m.file_type().is_dir() && m.mode() & 0o001 != 0).unwrap_or(false)
        })
}

/// One file as an item: path, size, mtime, mode, owner, and its hash — or why not, and never for
/// a file not every account may read ([`anyone_may_read`]).
pub fn file_item(path: &str, file: File, meta: &Metadata) -> Value {
    let (sha256, note) = if !anyone_may_read(Path::new(path), meta) {
        (String::new(), PRIVATE_NOTE.to_string())
    } else {
        match sha256_of(file, meta.len()) {
            Ok(hash) => (hash, String::new()),
            Err(why) => (String::new(), why),
        }
    };
    json!({"path": plain(path, 1024), "size": meta.len(), "mtime": mtime(meta), "mode": format!("{:o}", meta.mode() & 0o7777),
           "uid": meta.uid(), "sha256": sha256, "hash_note": note})
}

/// *path* as an item ([`file_item`]) if it is itself a regular file (a link is never followed).
pub fn item_at(path: &Path) -> Option<Value> {
    let (file, meta) = open_found(path)?;
    Some(file_item(&path.to_string_lossy(), file, &meta))
}

/// *path* opened for hashing if it is itself a regular file (a link is never followed).
fn open_found(path: &Path) -> Option<(File, Metadata)> {
    let (file, _) = crate::safe_read::open_regular(path)?;
    let meta = file.metadata().ok()?;
    Some((file, meta))
}

/// One place [`recent`] looks in: a label, the folder, and how many levels below it are read
/// (1: the folder's own files only; at most [`MAX_DEPTH`]).
pub type Place = (String, PathBuf, usize);

/// The regular files changed at *since* or later under each of *places*, newest first: walked
/// without following a link, at most each place's depth, [`MAX_SCANNED`] entries and
/// [`MAX_RECENT`] files; hitting a bound makes the section incomplete with why.
pub fn recent(places: &[Place], since: u64) -> Section {
    let mut found: Vec<(u64, String, PathBuf)> = Vec::new();
    let mut scanned = 0usize;
    let mut incomplete: Option<String> = None;
    for (label, root, levels) in places {
        let levels = (*levels).clamp(1, MAX_DEPTH);
        let mut stack: Vec<(PathBuf, usize)> = vec![(root.clone(), 0)];
        while let Some((dir, depth)) = stack.pop() {
            let Ok(entries) = fs::read_dir(&dir) else { continue };
            for entry in entries.flatten() {
                scanned += 1;
                if scanned > MAX_SCANNED {
                    incomplete.get_or_insert_with(|| format!("more than {MAX_SCANNED} entries in the watched places: the rest were not looked at"));
                    break;
                }
                let Ok(meta) = fs::symlink_metadata(entry.path()) else { continue };
                if meta.file_type().is_dir() && depth + 1 < levels {
                    stack.push((entry.path(), depth + 1));
                } else if meta.file_type().is_file() && mtime(&meta) >= since {
                    found.push((mtime(&meta), label.clone(), entry.path()));
                }
            }
        }
    }
    found.sort_by(|a, b| b.0.cmp(&a.0).then(a.2.cmp(&b.2)));
    let mut section = Section::of(Vec::new());
    for (_, label, path) in found.iter().take(MAX_RECENT) {
        if let Some((file, meta)) = open_found(path) {
            let mut item = file_item(&path.to_string_lossy(), file, &meta);
            item["place"] = json!(label);
            section.items.push(item);
        }
    }
    if found.len() > MAX_RECENT {
        section = section.incomplete(&format!("more than {MAX_RECENT} files changed: only the newest are listed"));
        section.truncated = true;
    }
    match incomplete {
        Some(why) => section.incomplete(&why),
        None => section,
    }
}

/// The fields of a findings log line that are reported (never a title, evidence or command).
const FINDING_FIELDS: &[&str] = &["identifier", "category", "severity", "source", "tool_name", "found_in"];

/// One findings-log line as an item, when it is at *since* or later.
fn finding_item(line: &str, since: f64, log: &str) -> Option<Value> {
    let record: Value = serde_json::from_str(line).ok()?;
    let ts = record["ts"].as_f64()?;
    if ts < since {
        return None;
    }
    let finding = &record["finding"];
    let mut item = json!({"ts": ts as u64, "log": log, "event": plain(record["event"].as_str().unwrap_or(""), 64),
                          "framework": plain(record["framework"].as_str().or(finding["framework"].as_str()).unwrap_or("hermes"), 64),
                          "confirmed": finding["confirmed"].as_bool().unwrap_or(true)});
    for field in FINDING_FIELDS {
        if let Some(text) = finding[*field].as_str() {
            item[*field] = json!(plain(text, 128));
        }
    }
    Some(item)
}

/// The findings in Blackbox's findings logs (`findings*.jsonl` in each of *homes*) at *since* or
/// later, newest first: the tail of each log, its SHA-256 beside it (so a log rewritten since the
/// machine's own report can be told).
pub fn findings(homes: &[PathBuf], since: f64) -> Section {
    let mut logs = Vec::new();
    for home in homes {
        let Ok(entries) = fs::read_dir(home) else { continue };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("findings") && name.ends_with(".jsonl") {
                logs.push(entry.path());
            }
        }
    }
    logs.sort();
    let mut status = Section::of(Vec::new());
    let (mut log_items, mut found) = (Vec::new(), Vec::new());
    for log in &logs {
        let name = log.to_string_lossy().into_owned();
        let Some((mut file, meta)) = open_found(log) else {
            status = status.incomplete(&format!("{name} is not a regular file"));
            continue;
        };
        use std::io::{Seek, SeekFrom};
        let start = meta.len().saturating_sub(MAX_LOG_TAIL);
        if start > 0 {
            status = status.incomplete("a findings log is longer than the tail read: older findings may be left out");
        }
        let mut bytes = Vec::new();
        if file.seek(SeekFrom::Start(start)).is_err() || file.take(MAX_LOG_TAIL).read_to_end(&mut bytes).is_err() {
            status = status.incomplete(&format!("{name} could not be read"));
            continue;
        }
        found.extend(String::from_utf8_lossy(&bytes).lines().filter_map(|line| finding_item(line, since, &name)));
        let sha256 = open_found(log).and_then(|(f, m)| sha256_of(f, m.len()).ok()).unwrap_or_default();
        log_items.push(json!({"kind": "log", "log": name, "size": meta.len(), "mtime": mtime(&meta), "sha256": sha256}));
    }
    found.sort_by(|a, b| b["ts"].as_u64().cmp(&a["ts"].as_u64()));
    found.iter_mut().for_each(|item| item["kind"] = json!("finding"));
    let capped = Section::of(found).capped(MAX_FINDINGS, "findings");
    log_items.extend(capped.items);
    let mut section = Section { items: log_items, truncated: capped.truncated, ..status };
    if !capped.complete {
        section = section.incomplete(&capped.reason);
    }
    section
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("bb-inspect-{name}-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_file_hash_is_its_sha256_and_a_link_is_never_followed() {
        let dir = temp("hash");
        fs::write(dir.join("a"), b"abc").unwrap();
        let (file, meta) = with_mode(&dir.join("a"), 0o644);
        assert_eq!(file_item("/a", file, &meta)["sha256"], json!("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
        std::os::unix::fs::symlink("/etc/hosts", dir.join("link")).unwrap();
        assert!(open_found(&dir.join("link")).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    fn with_mode(path: &Path, mode: u32) -> (File, Metadata) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        open_found(path).unwrap()
    }

    /// Review round 3, #13: the collector may read past file permissions, so a hash of a file not
    /// every account can read would let an investigator test guesses of its secret offline.
    #[test]
    fn a_file_not_every_account_may_read_is_listed_without_its_hash() {
        let dir = temp("private");
        fs::write(dir.join("secret"), b"abc").unwrap();
        let (file, meta) = with_mode(&dir.join("secret"), 0o600);
        let item = file_item("/secret", file, &meta);
        assert_eq!(item["sha256"], json!(""), "{item}");
        assert!(item["hash_note"].as_str().unwrap().contains("not readable by every account"), "{item}");
        assert_eq!((item["size"].clone(), item["mode"].clone()), (json!(3), json!("600")), "the rest is still listed");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_world_readable_file_in_a_folder_others_can_not_enter_is_listed_without_its_hash() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp("closed");
        fs::create_dir_all(dir.join("closed")).unwrap();
        fs::write(dir.join("closed/file"), b"abc").unwrap();
        let (file, meta) = with_mode(&dir.join("closed/file"), 0o644);
        fs::set_permissions(dir.join("closed"), fs::Permissions::from_mode(0o700)).unwrap();
        let item = file_item(&dir.join("closed/file").to_string_lossy(), file, &meta);
        assert_eq!(item["sha256"], json!(""), "{item}");
        fs::set_permissions(dir.join("closed"), fs::Permissions::from_mode(0o755)).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recent_files_are_listed_newest_first_and_links_are_not_walked() {
        let dir = temp("recent");
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("sub/new"), b"x").unwrap();
        std::os::unix::fs::symlink("/etc", dir.join("etc-link")).unwrap();
        let section = recent(&[("tmp".into(), dir.clone(), 4)], 0);
        let paths: Vec<&str> = section.items.iter().map(|item| item["path"].as_str().unwrap()).collect();
        assert!(section.complete, "{}", section.reason);
        assert_eq!(paths.len(), 1, "{paths:?}");
        assert!(paths[0].ends_with("sub/new") && section.items[0]["place"] == json!("tmp"));
        assert!(recent(&[("tmp".into(), dir.clone(), 4)], u64::MAX).items.is_empty(), "nothing changed since then");
        assert!(recent(&[("tmp".into(), dir.clone(), 1)], 0).items.is_empty(), "one level: the folder's own files only");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn findings_logs_give_whitelisted_fields_only_within_the_window() {
        let dir = temp("findings");
        let line = |ts: f64| json!({"ts": ts, "event": "pre_tool_call", "framework": "claude-code", "detail": {"command": "curl secret"},
                                    "finding": {"identifier": "evil.example", "severity": "high", "title": "Do not run curl secret",
                                                "evidence": "curl secret", "category": "domain", "source": "public"}}).to_string();
        fs::write(dir.join("findings.claude-code.jsonl"), format!("{}\n{}\nnot json\n", line(100.0), line(500.0))).unwrap();
        let section = findings(&[dir.clone()], 200.0);
        let found: Vec<&Value> = section.items.iter().filter(|item| item["kind"] == json!("finding")).collect();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0]["identifier"], json!("evil.example"));
        let text = serde_json::to_string(&section.items).unwrap();
        assert!(!text.contains("curl secret") && !text.contains("Do not run"), "{text}");
        assert_eq!(section.items.iter().filter(|item| item["kind"] == json!("log")).count(), 1, "the log itself, with its hash");
        let _ = fs::remove_dir_all(&dir);
    }
}
