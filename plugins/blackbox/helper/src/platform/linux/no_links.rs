//! A folder opened by the root helper part by part, never through a link (LOOP-003 N16, CWE-59).
//!
//! The helper's readers refuse a link as the last part of a path only (`safe_read`). Every part
//! before it is followed, so a person who made `~/.config` a link to `/root/.config` had root read
//! and report root's own units and autostart entries as theirs. [`open_folder`] walks from `/`
//! with `openat(O_NOFOLLOW)` at every part and keeps the folder's descriptor: listing and reading
//! through [`Pinned::path`] (`/proc/self/fd/<n>/…`) reaches the folder that was checked, never one
//! swapped for a link since.
//!
//! Usage:
//! ```ignore
//! let pinned = no_links::open_below("/home/me", ".config/systemd/user")?;
//! let unit = pinned.path().join("evil.service");   // read through the held folder
//! ```
//!
//! [`open_below`] opens the BASE as the system names it (a home may sit behind a system link:
//! Fedora Silverblue's /home is /var/home) and refuses a link only below it, where the person can
//! plant one.

use std::ffi::CString;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::PathBuf;

/// A folder held open: its entries are named through [`Pinned::path`].
#[derive(Debug)]
pub struct Pinned {
    handle: File,
}

impl Pinned {
    /// The folder as a path that resolves to the held descriptor (`/proc/self/fd/<n>`).
    pub fn path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.handle.as_raw_fd()))
    }
}

/// Opens the folder *path* (absolute) with no part of it a link; Err says why (a link, missing, not
/// a folder).
pub fn open_folder(path: &str) -> Result<Pinned, String> {
    if !path.starts_with('/') {
        return Err("not an absolute path".into());
    }
    walk(libc::AT_FDCWD, "/", path)
}

/// Opens *base* (absolute, links in it followed: the system's own) and then the folder *relative*
/// below it. A link below the base is followed only into a folder owned by the base's owner (review:
/// a person's own stow-style link, or an agent's planted one, still runs units and must be seen);
/// a link into anyone else's folder (`~/.config` → /root/.config) is refused.
pub fn open_below(base: &str, relative: &str) -> Result<Pinned, String> {
    if !base.starts_with('/') || relative.starts_with('/') {
        return Err("an absolute base and a relative folder".into());
    }
    let base_c = CString::new(base).map_err(|_| "a path holds no NUL".to_string())?;
    // SAFETY: a valid C string; the descriptor is owned by `held` below.
    let fd = unsafe { libc::open(base_c.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    // SAFETY: fd is ours; File closes it on every path from here.
    let mut held = unsafe { File::from_raw_fd(fd) };
    let owner = owner_of(held.as_raw_fd())?;
    for part in relative.split('/').filter(|part| !part.is_empty() && *part != ".") {
        if part == ".." {
            return Err("a path holds no ..".into());
        }
        let next = match openat(held.as_raw_fd(), part, true) {
            Ok(fd) => fd,
            // A link (ELOOP) or a non-folder (ENOTDIR): followed only into the owner's own folder.
            Err(error) if matches!(error.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) => {
                let fd = openat(held.as_raw_fd(), part, false).map_err(|error| error.to_string())?;
                if owner_of(fd) != Ok(owner) {
                    // SAFETY: our own descriptor.
                    unsafe { libc::close(fd) };
                    return Err("a part of the path is a link to a folder its owner does not own: not followed".into());
                }
                fd
            }
            Err(error) => return Err(error.to_string()),
        };
        // SAFETY: next is ours; the previous File is dropped (closed) by the assignment.
        held = unsafe { File::from_raw_fd(next) };
    }
    Ok(Pinned { handle: held })
}

fn openat(dir: libc::c_int, name: &str, no_follow: bool) -> std::io::Result<libc::c_int> {
    let name = CString::new(name).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC | if no_follow { libc::O_NOFOLLOW } else { 0 };
    // SAFETY: a valid C string relative to an open directory descriptor.
    let fd = unsafe { libc::openat(dir, name.as_ptr(), flags) };
    if fd < 0 { Err(std::io::Error::last_os_error()) } else { Ok(fd) }
}

fn owner_of(fd: libc::c_int) -> Result<u32, String> {
    // SAFETY: fstat into a zeroed buffer owned here, on an open descriptor.
    let mut facts: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut facts) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(facts.st_uid)
}

/// Opens *first* relative to *start* (AT_FDCWD and "/"), then each part of *rest* with no link
/// followed.
fn walk(start: libc::c_int, first: &str, rest: &str) -> Result<Pinned, String> {
    let open = |dir: libc::c_int, name: &str| -> Result<libc::c_int, String> {
        let name = CString::new(name).map_err(|_| "a path holds no NUL".to_string())?;
        // SAFETY: a valid C string relative to an open directory descriptor.
        let fd = unsafe { libc::openat(dir, name.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        if fd < 0 { Err(std::io::Error::last_os_error().to_string()) } else { Ok(fd) }
    };
    let mut dir = open(start, first)?;
    for part in rest.split('/').filter(|part| !part.is_empty() && *part != ".") {
        if part == ".." {
            // SAFETY: our own descriptor.
            unsafe { libc::close(dir) };
            return Err("a path holds no ..".into());
        }
        let next = open(dir, part);
        // SAFETY: our own descriptor, replaced or given up below.
        unsafe { libc::close(dir) };
        dir = next.map_err(|why| if why.contains("os error 40") || why.contains("os error 20") {
            "a part of the path is a link or not a folder: links are never followed".to_string()
        } else { why })?;
    }
    // SAFETY: dir is an open O_PATH descriptor owned from here on; dropping it closes it.
    Ok(Pinned { handle: unsafe { File::from_raw_fd(dir) } })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_behind_a_linked_parent_is_never_opened() {
        let root = std::env::temp_dir().join(format!("bb-no-links-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("elsewhere/systemd/user")).unwrap();
        std::fs::write(root.join("elsewhere/systemd/user/x.service"), "[Unit]\n").unwrap();
        std::fs::create_dir_all(root.join("home")).unwrap();
        std::os::unix::fs::symlink(root.join("elsewhere"), root.join("home/.config")).unwrap();
        let through_link = format!("{}/home/.config/systemd/user", root.display());
        assert!(open_folder(&through_link).is_err(), "a linked parent is never followed");
        let real = format!("{}/elsewhere/systemd/user", root.display());
        let pinned = open_folder(&real).unwrap();
        assert!(pinned.path().join("x.service").is_file(), "entries are read through the held folder");
        assert!(open_folder("relative/path").is_err() && open_folder(&format!("{}/home/../elsewhere", root.display())).is_err());
        // A base behind a system link is fine. A link BELOW the base into a folder the base's owner
        // owns (this test's own folders: the same user) is followed: the person's stow-style link.
        std::os::unix::fs::symlink(root.join("home"), root.join("linked-home")).unwrap();
        assert!(open_below(&format!("{}/linked-home", root.display()), ".config/systemd/user").unwrap().path().join("x.service").is_file(),
                "a link into the owner's own folder is followed");
        if unsafe { libc::geteuid() } != 0 {
            std::os::unix::fs::symlink("/etc", root.join("home/.etc")).unwrap();
            assert!(open_below(&format!("{}/home", root.display()), ".etc").is_err(), "a link into root's folder is not followed");
        }
        assert!(open_below(&format!("{}/linked-elsewhere", root.display()), "x").is_err(), "a missing base");
        std::os::unix::fs::symlink(root.join("elsewhere"), root.join("linked-elsewhere")).unwrap();
        assert!(open_below(&format!("{}/linked-elsewhere", root.display()), "systemd/user").is_ok(), "the base's own link is the system's");
        std::fs::remove_dir_all(&root).unwrap();
    }
}
