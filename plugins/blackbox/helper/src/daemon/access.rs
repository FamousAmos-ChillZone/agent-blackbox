//! SSH access and the freeze in the running helper: one [`cycle`] per plan loop (bounded to
//! [`ACCESS_EVERY`] unless something was asked), over the OS's [`AccessControl`].
//!
//! Order each cycle: the freeze requests (a freeze, a release, the timer) → sshd's control (the
//! level and the approved keys; the lockout guard) → the keys the person asked removed → what is
//! seen (unapproved keys and sessions, sshd's files changed, an unknown port) and, at maximum,
//! the automatic freeze → the freeze firewall kept in place (`freeze_tampered`). What is reported
//! is MEASURED: control `in_effect` from sshd's effective configuration, the freeze from the
//! firewall's own listing — a freeze that can not be confirmed reads as not in effect.
//!
//! Pattern: **State** — the freeze record in root's [`State`] is the state; requests are events
//! that move it, each acted on once (`freeze_seen`, the request ids answered).

use std::collections::BTreeSet;

use serde_json::{json, Map, Value};

use crate::platform::AccessControl;
use crate::ssh_access::control::CLOSED_EMPTY;
use crate::ssh_access::{judge, Closing, Control, FreezeRecord, Inventory};
use crate::ssh_access::plan::{AccessPlan, FreezePlan, MAXIMUM, STRICT};
use crate::State;

/// Why control reads not in effect once giving it again did not help.
pub const UNREAD: &str = "sshd's files are written, but the running sshd could not be shown to have read them (no reload in its logs)";

/// How often the whole cycle runs when nothing was asked (it spawns `sshd -T` and reads every
/// account's keys files; the freeze firewall check is cheaper and also runs each time).
pub const ACCESS_EVERY: u64 = 15;
/// How often the daemon runs [`cycle`] on its own thread: the pace of the cheap parts (the mark, the
/// freeze firewall check). WHY its own thread: on the plan loop it ran every 15 s while Network
/// Shield was off (a machine an organisation manages for SSH access only), so a change waited for the loop.
pub const ACCESS_TICK: std::time::Duration = std::time::Duration::from_secs(1);
const MAX_SEEN: usize = 64;
const MAX_KEYS_SEEN: usize = 4000;
const MAX_EVENTS: usize = 200;
const MAX_ANSWERED: usize = 16;

/// What the running helper keeps between cycles (the durable part is in [`State`]).
#[derive(Debug, Default)]
pub struct Access {
    pub plan: AccessPlan,
    pub freeze_plan: FreezePlan,
    pub control: Option<Control>,
    pub control_error: Option<String>,
    pub in_effect: bool,
    pub inventory: Option<Inventory>,
    pub freeze_in_effect: bool,
    pub freeze_error: Option<String>,
    /// Request ids acted on, to report (the plugin then forgets them).
    pub answered: Vec<String>,
    /// Request ids already acted on (each once).
    pub handled: BTreeSet<String>,
    pub events: Vec<Value>,
    pub sessions_flagged: BTreeSet<String>,
    pub last_run: u64,
    /// Something was asked: the next cycle runs at once.
    pub due: bool,
    /// A plan has been taken since the helper started. Until then only the freeze firewall is
    /// kept: an empty plan is not "nothing approved" (live round 1: a helper restart while frozen
    /// judged every session against the empty start-up plan and ended the person's approved one;
    /// with the dashboard down, as on a server rebooted with nobody logged in, it would also
    /// have rewritten sshd closed).
    pub planned: bool,
    /// Control was given again because the running sshd had not read it. Once is enough: when
    /// it still can not be proven, it is reported not in effect (with why) rather than reloading
    /// sshd every cycle (live round 1, a machine whose logs could not show the reload).
    pub unread_retried: bool,
    /// The cheap SSH mark at the last look ([`AccessControl::ssh_mark`]): a different one makes the
    /// cycle look at once (a login, a planted key, sshd's files touched), not at [`ACCESS_EVERY`].
    pub mark: Option<u64>,
    /// The freeze's covert-attempt count already reported (the firewall's counter restarts at 0
    /// with each load).
    pub covert_seen: u64,
}

/// One event, with only the fields given that hold text.
pub fn event(kind: &str, now: u64, fields: &[(&str, &str)]) -> Value {
    let mut event = Map::new();
    event.insert("kind".into(), json!(kind));
    event.insert("ts".into(), json!(now));
    for (name, value) in fields.iter().filter(|(_, value)| !value.is_empty()) {
        event.insert(name.to_string(), json!(value.chars().filter(|c| (' '..='~').contains(c)).take(200).collect::<String>()));
    }
    Value::Object(event)
}

impl Access {
    pub fn note(&mut self, event: Value) {
        self.events.push(event);
        let extra = self.events.len().saturating_sub(MAX_EVENTS);
        self.events.drain(..extra);
    }

    fn answer(&mut self, request_id: &str) {
        self.handled.insert(request_id.to_string());
        self.answered.push(request_id.to_string());
    }

    /// A new plan's parts (the next cycle runs at once).
    pub fn take_plan(&mut self, plan: AccessPlan, freeze_plan: FreezePlan) {
        self.due = self.plan != plan || self.freeze_plan != freeze_plan || self.due || !self.planned;
        self.planned = true;
        self.plan = plan;
        self.freeze_plan = freeze_plan;
    }

    /// The report's `ssh_access` part (events and answered ids taken: put back by [`Access::put_back`]).
    pub fn report(&mut self, enforcer: &impl AccessControl, state: &State) -> Value {
        let level = if [STRICT, MAXIMUM].contains(&self.plan.level.as_str()) { self.plan.level.as_str() } else { "flag" };
        let supported = enforcer.ssh_supported();
        let applied = state.sshd_written.is_some();
        let freeze = match &state.freeze {
            Some(record) => record.report(self.freeze_in_effect, enforcer.freeze_supported(), self.freeze_error.clone()),
            None => json!({"frozen": false, "freeze_id": state.freeze_last, "supported": enforcer.freeze_supported(), "applied": false,
                           "in_effect": false, "error": self.freeze_error}),
        };
        let answered: Vec<String> = self.answered.drain(..self.answered.len().min(MAX_ANSWERED)).collect();
        // `inspections`: sshd holds the organisation's read-only inspection rule (and its account) now.
        let inspections = applied && self.control.as_ref().is_some_and(|control| control.inspect);
        json!({"level": level, "control": {"supported": supported, "applied": applied, "in_effect": applied && self.in_effect, "inspections": inspections,
                                            "error": if supported { self.control_error.clone() } else { Some(crate::platform::access::SSH_NOT_SUPPORTED.to_string()) }},
               "inventory": self.inventory.as_ref().map(Inventory::report), "freeze": freeze, "answered": answered,
               "events": std::mem::take(&mut self.events)})
    }

    /// Puts back what a report could not deliver.
    pub fn put_back(&mut self, part: &Value) {
        let mut events: Vec<Value> = part["events"].as_array().cloned().unwrap_or_default();
        events.append(&mut self.events);
        self.events = events;
        let mut answered: Vec<String> = part["answered"].as_array().into_iter().flatten().filter_map(|id| id.as_str().map(str::to_string)).collect();
        answered.append(&mut self.answered);
        self.answered = answered;
    }
}

fn remember(list: &mut Vec<String>, id: &str, most: usize) {
    if !list.iter().any(|seen| seen == id) {
        list.push(id.to_string());
        let extra = list.len().saturating_sub(most);
        list.drain(..extra);
    }
}

fn fresh_id() -> String {
    let mut bytes = [0u8; 16];
    let _ = getrandom::getrandom(&mut bytes);
    hex::encode(bytes)
}

fn freeze_fields(record: &FreezeRecord) -> Vec<(&str, &str)> {
    vec![("freeze_id", record.freeze_id.as_str()), ("level", record.level.as_str()), ("by", record.by.as_str()),
         ("trigger", record.trigger.as_str()), ("reason", record.reason.as_str())]
}

/// Starts *record* (the firewall loaded at once; kept by [`keep_freeze`] when that failed).
fn start_freeze(enforcer: &impl AccessControl, access: &mut Access, state: &mut State, record: FreezeRecord, now: u64) {
    remember(&mut state.freeze_seen, &record.freeze_id, MAX_SEEN);
    access.note(event("freeze_started", now, &freeze_fields(&record)));
    let applied = enforcer.freeze_apply(Some(&record));
    access.covert_seen = 0;
    access.freeze_in_effect = applied.is_ok();
    access.freeze_error = applied.err();
    state.freeze = Some(record);
}

/// Lifts the freeze held (*by* who released it).
fn end_freeze(enforcer: &impl AccessControl, access: &mut Access, state: &mut State, by: &str, now: u64) {
    let Some(record) = state.freeze.clone() else { return };
    match enforcer.freeze_apply(None) {
        Ok(()) => {
            access.note(event("freeze_ended", now, &[("freeze_id", &record.freeze_id), ("level", &record.level), ("by", by)]));
            state.freeze_last = record.freeze_id;
            state.freeze = None;
            access.freeze_in_effect = false;
            access.freeze_error = None;
        }
        Err(error) => access.freeze_error = Some(format!("the freeze could not be lifted: {error}")),
    }
}

/// The freeze requests of the plan: a freeze asked, a release asked, the timer.
fn freeze_requests(enforcer: &impl AccessControl, access: &mut Access, state: &mut State, now: u64) {
    if let Some(request) = access.freeze_plan.request.clone() {
        if state.freeze.is_none() && !state.freeze_seen.contains(&request.freeze_id) {
            match FreezeRecord::from_request(&request, now) {
                Some(record) => start_freeze(enforcer, access, state, record, now),
                None => {
                    remember(&mut state.freeze_seen, &request.freeze_id, MAX_SEEN);
                    access.freeze_error = Some("a freeze request was not in the expected form and was refused".into());
                }
            }
        }
    }
    if let Some(request) = access.freeze_plan.unfreeze.clone().filter(|request| !access.handled.contains(&request.request_id)) {
        access.answer(&request.request_id);
        if let Some(record) = state.freeze.clone() {
            match record.release(&request) {
                Ok(by) => end_freeze(enforcer, access, state, &by, now),
                Err(why) => access.note(event("freeze_release_refused", now, &[("freeze_id", &record.freeze_id), ("by", &request.by), ("reason", &why)])),
            }
        }
    }
    if state.freeze.as_ref().is_some_and(|record| record.due(now)) {
        end_freeze(enforcer, access, state, "timer", now);
    }
}

/// sshd's control for the level (or a freeze); Some(true) when its files were found changed.
fn control(enforcer: &impl AccessControl, access: &mut Access, state: &mut State, inventory: &Inventory, now: u64) -> bool {
    let wanted = access.plan.controlled() || state.freeze.is_some();
    if !enforcer.ssh_supported() {
        return false;
    }
    if !wanted {
        if let Some(written) = state.sshd_written.clone() {
            match enforcer.ssh_apply(None, &written) {
                Ok(_) => { state.sshd_written = None; access.control = None; access.control_error = None; }
                Err(error) => access.control_error = Some(error),
            }
        }
        return false;
    }
    // WHY Held while frozen or already held (live round 1, gaps a and c): the lockout guard only
    // stops sshd being CLOSED with nothing approved. A freeze refuses every login not approved even
    // with nothing approved, and a held sshd whose last entry expired or was removed must drop it,
    // not keep the old files (that kept the expired / removed key working).
    let closing = if state.freeze.is_some() || state.sshd_written.is_some() { Closing::Held } else { Closing::Fresh };
    let control = match crate::ssh_access::control::build(&access.plan, inventory, now, closing, None) {
        Ok(control) => control,
        Err(why) => { access.control_error = Some(why); return false; }   // the lockout guard: sshd stays as it is
    };
    let changed = state.sshd_written.is_some() && access.control.as_ref() == Some(&control) && enforcer.ssh_intact(&control, state.sshd_written.as_ref().unwrap_or(&Default::default())) == Some(false);
    // Written but the running sshd never read it (a reload that did not reach it): written and
    // reloaded again — the files alone are not protection (LES-166).
    let unread = state.sshd_written.is_some() && access.control.as_ref() == Some(&control) && !changed
        && !access.unread_retried && enforcer.ssh_in_effect(&control) == Some(false);
    let new_control = access.control.as_ref() != Some(&control) || state.sshd_written.is_none();
    if changed || unread || new_control {
        access.unread_retried = unread;
        match enforcer.ssh_apply(Some(&control), &state.sshd_written.clone().unwrap_or_default()) {
            Ok(written) => { state.sshd_written = Some(written); access.control = Some(control.clone()); access.control_error = None; }
            Err(error) => access.control_error = Some(error),
        }
    }
    if access.control_error.is_none() && control.is_empty() {
        access.control_error = Some(CLOSED_EMPTY.into());
    }
    access.in_effect = enforcer.ssh_in_effect(&control) == Some(true);
    if access.in_effect {
        access.unread_retried = false;
    } else if access.unread_retried && access.control_error.is_none() {
        access.control_error = Some(UNREAD.into());
    }
    changed
}

/// The keys the person asked removed (each request once).
fn removals(enforcer: &impl AccessControl, access: &mut Access, now: u64) {
    let asked: Vec<_> = access.plan.remove.iter().filter(|request| !access.handled.contains(&request.request_id)).cloned().collect();
    for request in asked {
        access.answer(&request.request_id);
        let what = match enforcer.ssh_remove_key(&request.user, &request.fingerprint) {
            Ok(count) => format!("removed {count} line(s) at the person's request"),
            Err(error) => format!("could not be removed: {error}"),
        };
        access.note(event("ssh_config_changed", now, &[("user", &request.user), ("fingerprint", &request.fingerprint), ("what", &what)]));
    }
}

/// New unapproved keys (an event each, once; the count of NEW ones trips a maximum freeze).
fn new_keys(access: &mut Access, state: &mut State, inventory: &Inventory, now: u64) -> usize {
    let unapproved = judge::unapproved_keys(&access.plan, inventory, now);
    let first = state.ssh_keys_seen.is_none();
    let seen = state.ssh_keys_seen.get_or_insert_with(Vec::new);
    let mut new = 0;
    for key in unapproved {
        let id = format!("{} {}", key.user, key.fingerprint);
        if seen.contains(&id) {
            continue;
        }
        remember(seen, &id, MAX_KEYS_SEEN);
        access.note(event("ssh_unapproved_key", now, &[("user", &key.user), ("fingerprint", &key.fingerprint), ("file", &key.file)]));
        new += usize::from(!first);   // what was there before the first look is not "new"
    }
    new
}

/// Live unapproved sessions: flagged once each; ENDED at strict and maximum and while frozen
/// (contract: strict refuses anything unapproved, a key removed from the list stops working and
/// its session ends). The person switching a level on is never cut off by it: the plugin refuses
/// to raise the level while the asker's OWN SSH session is unapproved, and names its key. Answers the method of
/// each judged unapproved and who it was ("ops from 192.0.2.7, key SHA256:…", for a freeze's reason) — a
/// "could not tell" session is never a freeze trigger, and is ended only while frozen: a freeze ends every
/// session not proven approved (LES-159, the unknown takes the protective branch).
fn sessions(enforcer: &impl AccessControl, access: &mut Access, state: &State, now: u64) -> Vec<(String, String)> {
    let Some(live) = enforcer.ssh_sessions() else { return vec![] };
    let frozen = state.freeze.is_some();
    let end = access.plan.controlled() || frozen;
    let mut methods = vec![];
    let judged: Vec<_> = live.iter().map(|session| (session, judge::session_approved(&access.plan, session, now))).collect();
    let unapproved = judged.iter().filter(|(_, verdict)| *verdict == Some(false) || (frozen && verdict.is_none()));
    for (session, verdict) in unapproved {
        if verdict.is_some() {
            let key = if session.fingerprint.is_empty() { String::new() } else { format!(", key {}", session.fingerprint) };
            methods.push((session.method.clone(), format!("{} from {} by {}{key}", session.user, session.remote_ip, session.method)));
        }
        let fields = [("user", session.user.as_str()), ("remote_ip", session.remote_ip.as_str()), ("method", session.method.as_str()),
                      ("fingerprint", session.fingerprint.as_str())];
        if access.sessions_flagged.insert(session.id.clone()) {
            access.note(event("ssh_unapproved_session", now, &fields));
        }
        if end && enforcer.ssh_end(session).is_ok() {
            access.note(event("ssh_session_ended", now, &fields));
        }
    }
    let live_ids: BTreeSet<&String> = live.iter().map(|session| &session.id).collect();
    access.sessions_flagged.retain(|id| live_ids.contains(id));
    methods
}

/// The freeze firewall kept in place: loaded again (and `freeze_tampered`) when it is not.
fn keep_freeze(enforcer: &impl AccessControl, access: &mut Access, state: &State, now: u64) {
    let Some(record) = &state.freeze else { return };
    let intact = enforcer.freeze_intact(record);
    if intact == Some(true) {
        access.freeze_in_effect = true;
        access.freeze_error = None;
        // Review round 3 (E8): a connection opened from the SSH port while frozen is something
        // getting round the freeze (a server never opens one), refused and reported.
        if let Some(count) = enforcer.freeze_covert().filter(|count| *count > access.covert_seen) {
            access.note(event("freeze_tampered", now, &[("freeze_id", &record.freeze_id),
                ("what", "a connection opened from the SSH port was refused while frozen (a way round the freeze)")]));
            access.covert_seen = count;
        }
        return;
    }
    if access.freeze_in_effect && intact == Some(false) {
        access.note(event("freeze_tampered", now, &[("freeze_id", &record.freeze_id), ("what", "the freeze firewall was changed or removed; put back")]));
    }
    let applied = enforcer.freeze_apply(Some(record));
    access.covert_seen = 0;
    access.freeze_in_effect = applied.is_ok() && enforcer.freeze_intact(record) == Some(true);
    access.freeze_error = applied.err().or_else(|| (!access.freeze_in_effect).then(|| "the freeze could not be confirmed in effect".into()));
}

/// One cycle (see the module doc). Cheap parts every call (the freeze firewall, the SSH mark); the
/// rest every [`ACCESS_EVERY`], when asked, or when the mark changed; before the first plan only the
/// freeze firewall ([`Access::planned`]). The daemon calls it every [`ACCESS_TICK`].
pub fn cycle(enforcer: &impl AccessControl, access: &mut Access, state: &mut State, now: u64) {
    if !access.planned {
        keep_freeze(enforcer, access, state, now);
        return;
    }
    freeze_requests(enforcer, access, state, now);
    // WHY the mark (live round 3): on the pace alone a planted key was judged 10 s late, and a
    // maximum machine left an unapproved login up to ACCESS_EVERY before it froze.
    let files: Vec<String> = access.inventory.as_ref().map(|inventory| inventory.keys.iter().map(|key| key.file.clone()).collect()).unwrap_or_default();
    let mark = enforcer.ssh_mark(&files);
    let changed_since = mark.is_some() && access.mark.is_some() && mark != access.mark;
    if access.due || changed_since || now.saturating_sub(access.last_run) >= ACCESS_EVERY {
        access.due = false;
        access.last_run = now;
        // The mark from BEFORE this look: what the look itself changes (sshd's files written, a
        // session ended) makes one more look, never a missed change.
        access.mark = mark;
        let inventory = enforcer.ssh_keys(now);
        let changed = control(enforcer, access, state, &inventory, now);
        if changed {
            access.note(event("ssh_config_changed", now, &[("what", "sshd's files were changed outside Blackbox; put back")]));
        }
        removals(enforcer, access, now);
        let new = if inventory.complete || !inventory.keys.is_empty() { new_keys(access, state, &inventory, now) } else { 0 };
        let unapproved = sessions(enforcer, access, state, now);
        let maximum = access.plan.level == MAXIMUM;
        let ports = if maximum { enforcer.ssh_ports() } else { None };
        let methods = unapproved.iter().map(|(method, _)| method.clone()).collect();
        let seen = judge::Seen { maximum, unapproved_methods: methods, new_unapproved_keys: new, control_changed: changed, ports };
        if let (Some(trigger), None) = (judge::trigger(&seen), &state.freeze) {
            // WHY who (live round 3): the freeze ends the session that tripped it before its report is
            // collected, so the report and the organisation saw "unapproved session" and no session.
            let who: Vec<&str> = unapproved.iter().map(|(_, who)| who.as_str()).collect();
            let record = FreezeRecord::automatic(&access.freeze_plan.auto, trigger, &who.join("; "), fresh_id(), now);
            start_freeze(enforcer, access, state, record, now);
            // The freeze holds sshd and ends what is not approved NOW, not one cycle later.
            control(enforcer, access, state, &inventory, now);
            sessions(enforcer, access, state, now);
        }
        access.inventory = Some(inventory);
    }
    keep_freeze(enforcer, access, state, now);
}

#[cfg(test)]
#[path = "access_tests.rs"]
mod tests;
