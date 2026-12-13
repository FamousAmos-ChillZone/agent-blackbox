//! Linux: the [`super::Enforcer`] and [`super::Observer`] for a Linux machine (design: Linux deep
//! layers). In: `/proc` ([`procfs`]), the kernel's socket table ([`sock_diag`], [`sockets`]), the
//! firewall (one nftables table) and DNS Shield's settings ([`enforce`]), the observe readers
//! ([`observe`]) and the system watch loop that runs them (`system_guard`), and the systemd
//! install ([`install`]: `blackbox-netd install` / `uninstall`). Later steps: SSH and remote
//! sessions, File Shield's real-time watch, the agent sandbox launcher (`sandbox`).
//! Compiled only for Linux (`super`'s `#[cfg(target_os)]`).

pub mod agent_guard;
pub mod enforce;
mod enforcer;
pub mod inspect;
pub mod install;
pub mod observe;
mod observer;
pub mod procfs;
pub mod sandbox;
pub mod sock_diag;
pub mod sockets;
mod systemd;
pub(crate) mod system_guard;

pub use enforcer::LinuxEnforcer as SystemEnforcer;
pub use observer::LinuxObserver as SystemObserver;

/// The helper runs on Linux: nftables, DNS Shield, the system watch and the systemd install are in,
/// and the plugin and the installer install, find and remove it (`kernel/system_helper/platform/linux.py`).
pub const SUPPORTED: bool = true;
/// The helper's root-owned folder.
pub const HOME: &str = "/var/lib/blackbox/netd";
/// The systemd unit the install writes.
pub const UNIT: &str = "/etc/systemd/system/blackbox-netd.service";
/// Where the install puts the helper's program.
pub const BINARY: &str = "/usr/local/libexec/blackbox/blackbox-netd";
/// What a change the Linux helper cannot make yet answers (ending a remote session: build step 11).
pub const NOT_YET: &str = "Blackbox's system protection helper is not ready on Linux yet";

pub use install::subcommand;

/// Runs *body* in a child copy of this test binary whose umask is 077 (the helper's systemd unit's
/// UMask=0077), so the process-wide umask never reaches the tests running beside it. *test* is the
/// test's full name; the child runs only that test, and *body* there.
#[cfg(test)]
pub(crate) fn under_private_umask(test: &str, body: impl FnOnce()) {
    const CHILD: &str = "BLACKBOX_TEST_PRIVATE_UMASK";
    if std::env::var_os(CHILD).is_some() {
        // SAFETY: umask has no failure mode; this child process runs this one test only.
        unsafe { libc::umask(0o077) };
        return body();
    }
    let done = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--test-threads=1", "--nocapture"]).env(CHILD, "1").output().unwrap();
    let said = String::from_utf8_lossy(&done.stdout).into_owned() + &String::from_utf8_lossy(&done.stderr);
    assert!(done.status.success() && said.contains("1 passed"), "{test} under umask 077:\n{said}");
}
