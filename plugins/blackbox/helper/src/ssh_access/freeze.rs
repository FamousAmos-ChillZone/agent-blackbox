//! The freeze the helper alone holds (in its root state file, never the person's), and what lifts
//! it. The plugin only ASKS; a request is checked here.
//!
//! * a freeze is started by a valid request, or by an automatic trigger at maximum level; one
//!   already held is never replaced;
//! * a `trusted` freeze lifts for any release request (the person's own);
//! * a `full` one lifts only for an ed25519 signature by its release key over
//!   `b"blackbox-release-v1:" + freeze_id` ([`RELEASE_PREFIX`]), or the release code whose hash
//!   ([`release_code_hash`]: the organisation's rule) it holds — never for `local`;
//! * an automatic release time lifts it when due.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::plan::{AutoFreeze, FreezeRequest, UnfreezeRequest};

pub const RELEASE_PREFIX: &[u8] = b"blackbox-release-v1:";
pub const RELEASE_CODE_PREFIX: &[u8] = b"blackbox-release:";
pub const LEVELS: &[&str] = &["trusted", "full"];
pub const BY: &[&str] = &["local", "organisation", "auto"];
const MAX_TEXT: usize = 200;
const MAX_REACHABLE: usize = 32;

/// The freeze held now (stored in the helper's state; the release material never leaves it).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FreezeRecord {
    pub freeze_id: String,
    pub level: String,
    pub by: String,
    pub reason: String,
    pub trigger: String,
    pub since: u64,
    pub auto_release_at: u64,
    pub organisation: String,
    pub release_code_hash: String,
    pub release_public_key: String,
    /// Addresses and networks that stay reachable (already checked by `platform::source`).
    pub keep_reachable: Vec<String>,
}

fn text(value: &str) -> String {
    value.chars().filter(|c| (' '..='~').contains(c)).take(MAX_TEXT).collect()
}

fn hex64(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

fn reachable(list: &[String]) -> Vec<String> {
    list.iter().filter_map(|item| crate::platform::source(item)).take(MAX_REACHABLE).collect()
}

/// The hash a release code is checked by: SHA-256 hex of `blackbox-release:` and the code with
/// only ASCII letters and digits kept, upper-cased (the organisation's server hashes the same way).
pub fn release_code_hash(code: &str) -> String {
    let kept: String = code.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_uppercase()).collect();
    let mut hash = Sha256::new();
    hash.update(RELEASE_CODE_PREFIX);
    hash.update(kept.as_bytes());
    hex::encode(hash.finalize())
}

/// Whether *signature_hex* is the release key's signature over this freeze's release message.
pub fn signature_releases(public_key_hex: &str, signature_hex: &str, freeze_id: &str) -> bool {
    let (Ok(key), Ok(signature)) = (hex::decode(public_key_hex), hex::decode(signature_hex)) else { return false };
    let (Ok(key), Ok(signature)) = (<[u8; 32]>::try_from(key.as_slice()), <[u8; 64]>::try_from(signature.as_slice())) else { return false };
    let Ok(key) = VerifyingKey::from_bytes(&key) else { return false };
    let message = [RELEASE_PREFIX, freeze_id.as_bytes()].concat();
    key.verify_strict(&message, &Signature::from_bytes(&signature)).is_ok()
}

impl FreezeRecord {
    /// A freeze from the plugin's *request* at *now*; None when it is malformed or a full freeze
    /// that nothing could lift.
    pub fn from_request(request: &FreezeRequest, now: u64) -> Option<FreezeRecord> {
        let id_ok = request.freeze_id.len() == 32 && request.freeze_id.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase());
        let code = if hex64(&request.release_code_hash) { request.release_code_hash.clone() } else { String::new() };
        let key = if hex64(&request.release_public_key) { request.release_public_key.clone() } else { String::new() };
        if !id_ok || !LEVELS.contains(&request.level.as_str()) || !BY.contains(&request.by.as_str())
            || (request.level == "full" && code.is_empty() && key.is_empty()) {
            return None;
        }
        let release_at = if request.auto_release_at > now as f64 { request.auto_release_at as u64 } else { 0 };
        Some(FreezeRecord { freeze_id: request.freeze_id.clone(), level: request.level.clone(), by: request.by.clone(),
                            reason: text(&request.reason), trigger: String::new(), since: now, auto_release_at: release_at,
                            organisation: text(&request.organisation), release_code_hash: code, release_public_key: key,
                            keep_reachable: reachable(&request.keep_reachable) })
    }

    /// An automatic freeze for *trigger* under *auto*'s rules; *who* names what tripped it (the sessions,
    /// "" when nothing names it), kept in the reason because the freeze ends those sessions; *id* is a
    /// fresh 128-bit hex id.
    pub fn automatic(auto: &AutoFreeze, trigger: &str, who: &str, id: String, now: u64) -> FreezeRecord {
        let key = if hex64(&auto.release_public_key) { auto.release_public_key.clone() } else { String::new() };
        // A full freeze nothing could lift is never made: with no release key it is trusted.
        let level = if auto.level == "full" && !key.is_empty() { "full" } else { "trusted" };
        let what = trigger.replace('_', " ");
        let reason = if who.is_empty() { format!("automatic: {what}") } else { format!("automatic: {what}: {who}") };
        FreezeRecord { freeze_id: id, level: level.into(), by: "auto".into(), reason: text(&reason),
                       trigger: trigger.into(), since: now, organisation: text(&auto.organisation), release_public_key: key,
                       keep_reachable: reachable(&auto.keep_reachable), ..Default::default() }
    }

    /// Whether *request* lifts this freeze: Ok(by) when it does, Err(why) when it does not.
    pub fn release(&self, request: &UnfreezeRequest) -> Result<String, String> {
        if request.freeze_id != self.freeze_id {
            return Err("the request names another freeze".into());
        }
        if self.level == "trusted" {
            return Ok(request.by.clone());
        }
        let lifted = match request.by.as_str() {
            "organisation" => !self.release_public_key.is_empty() && signature_releases(&self.release_public_key, &request.signature_hex, &self.freeze_id),
            "code" => !self.release_code_hash.is_empty() && !request.release_code.is_empty()
                && constant_eq(&release_code_hash(&request.release_code), &self.release_code_hash),
            _ => false,
        };
        if lifted { Ok(request.by.clone()) } else { Err(format!("a {} release does not lift this full freeze", text(&request.by))) }
    }

    /// Whether its automatic release time has come.
    pub fn due(&self, now: u64) -> bool {
        self.auto_release_at != 0 && now >= self.auto_release_at
    }

    /// The report's shape (never the release material).
    pub fn report(&self, in_effect: bool, supported: bool, error: Option<String>) -> Value {
        json!({"frozen": true, "freeze_id": self.freeze_id, "level": self.level, "by": self.by, "reason": self.reason,
               "trigger": self.trigger, "since": self.since, "auto_release_at": self.auto_release_at,
               "organisation": self.organisation, "in_effect": in_effect, "applied": in_effect, "supported": supported, "error": error})
    }
}

fn constant_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The organisation's vector: sha256(b"blackbox-release:K7QX2M9PWD4R8TZH").
    const CODE_HASH: &str = "d9f8aa9eaaebb07433ccdaa9eb4ebda7896de24ca291c82826f1668c1088cd35";
    /// The ed25519 key from the seed bytes 0..32, and its signature over this freeze id's release message.
    const KEY: &str = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
    const ID: &str = "00112233445566778899aabbccddeeff";
    const SIGNATURE: &str = "762082ab8e86b76a4ee5ae90a3aac34ec94155bf38e346886e6984b1a15d55a33885900d47dff9febad6139ecdfd0ce39475a92271495027dc90a4c0ba003900";

    fn request(level: &str, code: &str, key: &str) -> FreezeRequest {
        FreezeRequest { freeze_id: ID.into(), level: level.into(), by: "organisation".into(), release_code_hash: code.into(),
                        release_public_key: key.into(), keep_reachable: vec!["203.0.113.5".into(), "nonsense".into()], ..Default::default() }
    }

    fn unfreeze(by: &str, signature: &str, code: &str) -> UnfreezeRequest {
        UnfreezeRequest { request_id: "r".into(), freeze_id: ID.into(), by: by.into(), signature_hex: signature.into(), release_code: code.into() }
    }

    #[test]
    fn the_release_code_is_hashed_the_organisation_s_way() {
        assert_eq!(release_code_hash("K7QX-2M9P-WD4R-8TZH"), CODE_HASH);
        assert_eq!(release_code_hash("k7qx 2m9p wd4r 8tzh"), CODE_HASH);
    }

    #[test]
    fn a_full_freeze_lifts_only_for_its_signature_or_its_code() {
        let full = FreezeRecord::from_request(&request("full", CODE_HASH, KEY), 10).unwrap();
        assert_eq!(full.keep_reachable, ["203.0.113.5"], "anything else never reaches the firewall");
        assert!(full.release(&unfreeze("local", "", "")).is_err());
        assert!(full.release(&unfreeze("code", "", "WRONG")).is_err());
        assert!(full.release(&unfreeze("organisation", &SIGNATURE.replace('7', "8"), "")).is_err());
        assert_eq!(full.release(&unfreeze("code", "", "k7qx-2m9p-wd4r-8tzh")), Ok("code".into()));
        assert_eq!(full.release(&unfreeze("organisation", SIGNATURE, "")), Ok("organisation".into()));
        let other = UnfreezeRequest { freeze_id: "ff".repeat(16), ..unfreeze("organisation", SIGNATURE, "") };
        assert!(full.release(&other).is_err(), "a signature is for one freeze only");
    }

    #[test]
    fn a_trusted_freeze_lifts_for_the_person_and_a_timer_when_due() {
        let trusted = FreezeRecord::from_request(&FreezeRequest { auto_release_at: 100.0, ..request("trusted", "", "") }, 10).unwrap();
        assert_eq!(trusted.release(&unfreeze("local", "", "")), Ok("local".into()));
        assert!(!trusted.due(99) && trusted.due(100));
    }

    #[test]
    fn a_malformed_request_or_a_full_freeze_nothing_could_lift_is_refused() {
        assert!(FreezeRecord::from_request(&request("full", "", ""), 10).is_none());
        assert!(FreezeRecord::from_request(&FreezeRequest { freeze_id: "x".into(), ..request("trusted", "", "") }, 10).is_none());
        assert!(FreezeRecord::from_request(&request("melted", "", ""), 10).is_none());
        let auto = FreezeRecord::automatic(&AutoFreeze { level: "full".into(), ..Default::default() }, "unapproved_key", "", ID.into(), 10);
        assert_eq!(auto.level, "trusted", "an automatic full freeze with no release key would never lift");
    }
}
