//! The freeze's half of the access cycle ([`super::access::cycle`]): the freeze requests of the
//! plan (a freeze, a release, the timer), starting and lifting a freeze, and keeping its firewall
//! in place. Split from `access` (size); the cycle's order and the State pattern are documented there.

use crate::platform::AccessControl;
use crate::ssh_access::FreezeRecord;
use crate::State;

use super::access::{event, Access, MAX_SEEN};

pub(super) fn remember(list: &mut Vec<String>, id: &str, most: usize) {
    if !list.iter().any(|seen| seen == id) {
        list.push(id.to_string());
        let extra = list.len().saturating_sub(most);
        list.drain(..extra);
    }
}

pub(super) fn fresh_id() -> String {
    let mut bytes = [0u8; 16];
    let _ = getrandom::getrandom(&mut bytes);
    hex::encode(bytes)
}

pub(super) fn freeze_fields(record: &FreezeRecord) -> Vec<(&str, &str)> {
    vec![("freeze_id", record.freeze_id.as_str()), ("level", record.level.as_str()), ("by", record.by.as_str()),
         ("trigger", record.trigger.as_str()), ("reason", record.reason.as_str())]
}

/// Starts *record* (the firewall loaded at once; kept by [`keep_freeze`] when that failed).
pub(super) fn start_freeze(enforcer: &impl AccessControl, access: &mut Access, state: &mut State, record: FreezeRecord, now: u64) {
    remember(&mut state.freeze_seen, &record.freeze_id, MAX_SEEN);
    access.note(event("freeze_started", now, &freeze_fields(&record)));
    let applied = enforcer.freeze_apply(Some(&record));
    access.covert_seen = 0;
    access.freeze_in_effect = applied.is_ok();
    access.freeze_error = applied.err();
    state.freeze = Some(record);
}

/// Lifts the freeze held (*by* who released it).
pub(super) fn end_freeze(enforcer: &impl AccessControl, access: &mut Access, state: &mut State, by: &str, now: u64) {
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
pub(super) fn freeze_requests(enforcer: &impl AccessControl, access: &mut Access, state: &mut State, now: u64) {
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

/// The freeze firewall kept in place: loaded again (and `freeze_tampered`) when it is not.
pub(super) fn keep_freeze(enforcer: &impl AccessControl, access: &mut Access, state: &State, now: u64) {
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
