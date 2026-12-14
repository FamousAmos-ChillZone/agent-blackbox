//! Each home's look (what starts by itself there, what runs later) on a thread of its own, with
//! one deadline for all (DOM-006 N32; the manager's order). WHY: the root watch read every home in
//! its own loop, and one read that never answers — a FUSE folder the person mounted with
//! `allow_other`, a hung network home — stalled the whole system watch (persistence, run-later,
//! tampering, the DNS guard) for good. `O_NONBLOCK` does not help: a FUSE open or read waits on
//! the person's own file server.
//!
//! A home that does not answer by the deadline keeps its last items (so nothing in it reads as
//! removed), is not looked at again until its thread comes back (no pile of stuck threads), and is
//! named ONCE per episode as timed out: the caller reports a `look-timed-out` event, could-not-tell
//! for that home. The threads are plain detached threads (LES-PENDING-e2d16b): nothing joins them,
//! so a stuck one never holds the helper's exit.

use std::collections::BTreeMap;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::platform::system_watch::items::Item;

/// How long one look waits for every home.
pub const LOOK_DEADLINE: Duration = Duration::from_secs(3);
/// The event kind for a home whose look did not answer (sent only once announced, LES-226).
pub const KIND: &str = "look-timed-out";
/// One home's items: (what starts by itself, what runs later).
pub type Found = (Vec<Item>, Vec<Item>);

/// The homes' looks: each home's last answer, and the homes whose thread has not come back.
#[derive(Default)]
pub struct HomeLooks {
    last: BTreeMap<String, Found>,
    stuck: BTreeMap<String, Receiver<Found>>,
}

/// What one look found in every home, and the homes that just timed out.
pub struct Look {
    pub persistence: Vec<Item>,
    pub run_later: Vec<Item>,
    pub timed_out: Vec<String>,
}

impl HomeLooks {
    /// Reads each of *homes* with *read* on its own thread and waits at most *deadline* for all.
    pub fn look<R>(&mut self, homes: &[String], deadline: Duration, read: R) -> Look
    where
        R: Fn(&str) -> Found + Send + Clone + 'static,
    {
        let mut waiting = Vec::new();
        for home in homes {
            if let Some(answer) = self.stuck.get(home) {
                match answer.try_recv() {
                    Ok(found) => { self.last.insert(home.clone(), found); }
                    Err(TryRecvError::Empty) => continue,   // still stuck: keep its last items
                    Err(TryRecvError::Disconnected) => {}
                }
                self.stuck.remove(home);
            }
            let (send, answer) = mpsc::channel();
            let (read, place) = (read.clone(), home.clone());
            let started = std::thread::Builder::new().name("blackbox-home-look".into())
                .stack_size(crate::platform::system_watch::plan::STACK_BYTES)
                .spawn(move || { let _ = send.send(read(&place)); });
            if started.is_ok() {
                waiting.push((home.clone(), answer));
            }
        }
        let until = Instant::now() + deadline;
        let mut timed_out = Vec::new();
        for (home, answer) in waiting {
            match answer.recv_timeout(until.saturating_duration_since(Instant::now())) {
                Ok(found) => { self.last.insert(home, found); }
                Err(_) => {
                    timed_out.push(home.clone());
                    self.stuck.insert(home, answer);
                }
            }
        }
        self.last.retain(|home, _| homes.contains(home));
        Look {
            persistence: self.last.values().flat_map(|found| found.0.iter().cloned()).collect(),
            run_later: self.last.values().flat_map(|found| found.1.iter().cloned()).collect(),
            timed_out,
        }
    }
}

/// *found* (a whole look's items) kept to those under *home*: a home's thread reads the system's
/// own places too, and those are taken once from the system look.
pub fn under(home: &str, found: Vec<Item>) -> Vec<Item> {
    let prefix = format!("{}/", home.trim_end_matches('/'));
    found.into_iter().filter(|item| item.id.starts_with(&prefix)).collect()
}

/// One `look-timed-out` event per home in *timed_out*, naming its owner's uid.
pub fn events(timed_out: &[String], at: u64) -> Vec<Value> {
    use std::os::unix::fs::MetadataExt;
    timed_out.iter().map(|home| {
        let uid = std::fs::metadata(home).map(|meta| meta.uid()).ok();
        json!({"kind": KIND, "ts": at, "uid": uid})
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn item(id: &str) -> Item {
        Item { kind: "user-unit", id: id.into(), label: String::new(), program: String::new(), mark: "1".into() }
    }

    #[test]
    fn a_home_that_does_not_answer_keeps_its_last_items_and_is_named_once() {
        let hang = Arc::new(Mutex::new(false));
        let gate = Arc::new(Mutex::new(()));
        let homes = vec!["/home/a".to_string(), "/home/b".to_string()];
        let read = {
            let (hang, gate) = (Arc::clone(&hang), Arc::clone(&gate));
            move |home: &str| {
                if home == "/home/b" && *hang.lock().unwrap() {
                    drop(gate.lock().unwrap());   // blocks while the test holds the gate
                }
                (vec![item(&format!("{home}/.config/systemd/user/x.service"))], vec![])
            }
        };
        let mut looks = HomeLooks::default();
        let first = looks.look(&homes, Duration::from_secs(5), read.clone());
        assert_eq!((first.persistence.len(), first.timed_out.len()), (2, 0));
        *hang.lock().unwrap() = true;
        let held = gate.lock().unwrap();
        let stuck = looks.look(&homes, Duration::from_millis(200), read.clone());
        assert_eq!(stuck.timed_out, vec!["/home/b".to_string()], "the stuck home is named");
        assert_eq!(stuck.persistence.len(), 2, "its last items stay: nothing reads as removed");
        let again = looks.look(&homes, Duration::from_millis(200), read.clone());
        assert!(again.timed_out.is_empty(), "named once per episode, never started again while stuck");
        assert_eq!(again.persistence.len(), 2);
        *hang.lock().unwrap() = false;
        drop(held);
        // Each look takes the stuck home's answer once its thread has sent it (no sleep: the look
        // itself waits on the other home's answer).
        for _ in 0..500 {
            if looks.stuck.is_empty() {
                break;
            }
            looks.look(&homes, Duration::from_millis(10), read.clone());
        }
        assert!(looks.stuck.is_empty(), "the home is looked at again once its thread came back");
    }

    #[test]
    fn a_homes_answer_keeps_only_what_is_under_it() {
        let found = vec![item("/home/a/.bashrc"), item("/usr/local/bin/tool"), item("/home/ab/.bashrc")];
        assert_eq!(under("/home/a", found).iter().map(|i| i.id.as_str()).collect::<Vec<_>>(), ["/home/a/.bashrc"]);
    }
}
