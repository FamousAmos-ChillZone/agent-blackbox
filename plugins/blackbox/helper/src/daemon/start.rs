//! The helper's start: the last plan it applied, again, before the first one arrives — so a restart or an upgrade leaves
//! no gap in which DNS Shield refuses nothing and the firewall's table is empty (E2E 2026-11-21: ~60 s).
//!
//! The order is the protection (BB-LINUX-168, BB-LINUX-176):
//!
//! 1. [`Helper::load_saved_lists`] — the lists into the resolver BEFORE it serves: a resolver that answers first answers
//!    for a blocked name too;
//! 2. the resolver's thread;
//! 3. [`Helper::apply_saved`] — once the resolver answers, the rest of the plan. WHY waited for: the loop's first check
//!    found no resolver yet, took it for a dead one and put the system's own DNS back until the next plan.

#[allow(unused_imports)]
use super::*;

/// The longest the start waits for the resolver to listen. A port another program holds never comes: the checks then
/// put the system's DNS back and say why, as for a resolver that died.
const RESOLVER_WAIT: Duration = Duration::from_secs(2);
const RESOLVER_POLL: Duration = Duration::from_millis(20);

/// Whether *ready* came true within *limit*; asked at least once.
fn came_up(ready: impl Fn() -> bool, limit: Duration) -> bool {
    let until = std::time::Instant::now() + limit;
    loop {
        if ready() {
            return true;
        }
        if std::time::Instant::now() >= until {
            return false;
        }
        thread::sleep(RESOLVER_POLL);
    }
}

impl Helper {
    /// The last plan applied, its lists already in the resolver; None when none was saved.
    pub(super) fn load_saved_lists(&self) -> Option<Plan> {
        let (mut plan, kept) = last_plan::at_start(Path::new(HOME))?;
        plan.remote.end.clear();          // a session the person ended before the restart is not ended again by an old plan
        plan.ssh_access.remove.clear();   // nor a key removed again
        *self.kept.lock().unwrap() = kept;
        self.take_lists(&mut plan);
        Some(plan)
    }

    /// Puts *saved* in force once the resolver answers.
    pub(super) fn apply_saved(&self, saved: Option<Plan>) {
        came_up(|| self.resolver.alive.load(Ordering::SeqCst) || STOPPING.load(Ordering::SeqCst), RESOLVER_WAIT);
        if let Some(plan) = saved {
            self.put_in_force(&plan);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn a_resolver_that_is_a_moment_late_is_waited_for_and_one_that_never_comes_is_not() {
        let asked = Cell::new(0);
        assert!(came_up(|| { asked.set(asked.get() + 1); asked.get() == 3 }, Duration::from_secs(10)));
        assert!(!came_up(|| false, Duration::ZERO), "given up at the limit");
    }
}
