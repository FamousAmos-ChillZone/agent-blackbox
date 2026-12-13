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
/// below it with no part of *relative* a link.
pub fn open_below(base: &str, relative: &str) -> Result<Pinned, String> {
    if !base.starts_with('/') || relative.starts_with('/') {
        return Err("an absolute base and a relative folder".into());
    }
    let base_c = CString::new(base).map_err(|_| "a path holds no NUL".to_string())?;
    // SAFETY: a valid C string; the descriptor is handed to walk, which owns and closes it.
    let fd = unsafe { libc::open(base_c.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    walk(fd, ".", relative)
}

/// Opens *first* relative to *start* (no link followed unless *start* is AT_FDCWD and *first* is
/// "/"), then each part of *rest* with no link followed.
fn walk(start: libc::c_int, first: &str, rest: &str) -> Result<Pinned, String> {
    let open = |dir: libc::c_int, name: &str| -> Result<libc::c_int, String> {
        let name = CString::new(name).map_err(|_| "a path holds no NUL".to_string())?;
        // SAFETY: a valid C string relative to an open directory descriptor.
        let fd = unsafe { libc::openat(dir, name.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        if fd < 0 { Err(std::io::Error::last_os_error().to_string()) } else { Ok(fd) }
    };
    let mut dir = open(start, first)?;
    if start != libc::AT_FDCWD {
        // SAFETY: the base descriptor handed in by open_below, replaced by its "." twin above.
        unsafe { libc::close(start) };
    }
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
        // A base behind a system link is fine; a link BELOW the base is not.
        std::os::unix::fs::symlink(root.join("home"), root.join("linked-home")).unwrap();
        assert!(open_below(&format!("{}/linked-home", root.display()), ".config/systemd/user").is_err(), "the link below the base");
        assert!(open_below(&format!("{}/linked-elsewhere", root.display()), "x").is_err(), "a missing base");
        std::os::unix::fs::symlink(root.join("elsewhere"), root.join("linked-elsewhere")).unwrap();
        assert!(open_below(&format!("{}/linked-elsewhere", root.display()), "systemd/user").is_ok(), "the base's own link is the system's");
        std::fs::remove_dir_all(&root).unwrap();
    }
}
