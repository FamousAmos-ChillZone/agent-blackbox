//! What sshd must be given while SSH access is strict or maximum, or the machine is frozen — built
//! from the plan's approved entries and the keys the accounts' own files hold. Pure: the platform
//! writes it (`platform::sshd_files`).
//!
//! sshd reads ONLY Blackbox's files then (`AuthorizedKeysFile <base>/authorized/%u`), so a key
//! someone adds to an account's own `authorized_keys` can not log in until it is approved. Each
//! account's file holds the approved keys found in its own file (options kept as written: a
//! `command=` restriction is never dropped; an entry's sources become `from="…"` unless the line
//! already restricts that) and the organisation's keys named for that account. Certificate
//! authorities go to `ca.pub`; when an authority names accounts, `principals/<account>` lists the
//! account's own name (so a certificate logs in only as the accounts its authority allows).
//! Passwords and keyboard-interactive logins are off.
//!
//! **Lockout guard:** with no approved entry alive, nothing is built ([`LOCKOUT`]) and sshd stays
//! as it is — the plugin refuses the same at write time.

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};

use super::keys::{fingerprint_of, Inventory};
use super::plan::{AccessPlan, Approved};

pub const LOCKOUT: &str = "SSH access was not tightened: no approved key or certificate authority, so nobody could log in";
/// The marker every line Blackbox writes carries (its comment), so a person reading the file knows.
pub const MARK: &str = "blackbox-approved";

/// One account's keys file: its lines, in order.
pub type KeysFile = String;

/// What sshd is given.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Control {
    /// Account name -> the keys file sshd reads for it.
    pub authorized: BTreeMap<String, KeysFile>,
    /// The certificate authorities' public keys, one per line ("" for none).
    pub authorities: String,
    /// Account name -> its principals file (only when an authority names accounts).
    pub principals: BTreeMap<String, String>,
    /// Revoked fingerprints (sshd refuses those keys and certificates).
    pub revoked: Vec<String>,
}

/// An account name sshd's `%u` can be, and safe as a file name.
pub fn valid_user(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some('a'..='z' | '_')) && name.len() <= 32
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | '-'))
}

fn valid_fingerprint(text: &str) -> bool {
    text.len() == 50 && text.starts_with("SHA256:") && text[7..].chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/')
}

fn usable<'a>(plan: &'a AccessPlan, now: u64) -> Vec<&'a Approved> {
    let revoked: BTreeSet<&str> = plan.revoked.iter().map(String::as_str).collect();
    plan.approved.iter().filter(|entry| entry.alive(now) && !revoked.contains(entry.fingerprint.as_str())).collect()
}

fn with_sources(options: &str, sources: &[String]) -> String {
    let restricted = options.split(',').any(|option| option.trim_start().to_ascii_lowercase().starts_with("from="));
    let valid: Vec<&str> = sources.iter().map(String::as_str).filter(|s| crate::platform::source(s).is_some()).collect();
    match (valid.is_empty() || restricted, options.is_empty()) {
        (true, _) => options.to_string(),
        (false, true) => format!("from=\"{}\"", valid.join(",")),
        (false, false) => format!("from=\"{}\",{options}", valid.join(",")),
    }
}

fn line(options: &str, public_key: &str) -> String {
    if options.is_empty() { format!("{public_key} {MARK}\n") } else { format!("{options} {public_key} {MARK}\n") }
}

/// The control for *plan* and the keys found (*inventory*) at *now*; Err with why when nothing
/// may be applied (the lockout guard, or the plugin's own refusal).
pub fn build(plan: &AccessPlan, inventory: &Inventory, now: u64) -> Result<Control, String> {
    if let Some(refused) = plan.refused.as_ref().filter(|text| !text.is_empty()) {
        return Err(refused.clone());
    }
    let entries = usable(plan, now);
    if entries.is_empty() {
        return Err(LOCKOUT.into());
    }
    let mut control = Control::default();
    for key in inventory.keys.iter().filter(|key| valid_user(&key.user)) {
        if let Some(entry) = entries.iter().find(|e| e.fingerprint == key.fingerprint && e.is_authority() == key.cert_authority && e.lets_in(&key.user)) {
            control.authorized.entry(key.user.clone()).or_default().push_str(&line(&with_sources(&key.options, &entry.sources), &key.public_key()));
        }
    }
    for entry in entries.iter().filter(|e| !e.is_authority() && !e.public_key.is_empty()) {
        if fingerprint_of(&entry.public_key).as_deref() != Some(entry.fingerprint.as_str()) {
            continue;   // a key that is not the one approved never reaches sshd
        }
        for user in entry.users.iter().filter(|user| valid_user(user)) {
            let file = control.authorized.entry(user.clone()).or_default();
            if !file.contains(&entry.public_key) {
                file.push_str(&line(&with_sources("", &entry.sources), &entry.public_key));
            }
        }
    }
    let authorities: Vec<&&Approved> = entries.iter()
        .filter(|e| e.is_authority() && fingerprint_of(&e.public_key).as_deref() == Some(e.fingerprint.as_str())).collect();
    control.authorities = authorities.iter().map(|e| format!("{} {MARK}\n", e.public_key)).collect();
    if authorities.iter().any(|e| !e.users.is_empty()) {
        for user in authorities.iter().flat_map(|e| e.users.iter()).filter(|user| valid_user(user)) {
            control.principals.insert(user.clone(), format!("{user}\n"));
        }
    }
    control.revoked = plan.revoked.iter().filter(|fp| valid_fingerprint(fp)).cloned().collect::<BTreeSet<_>>().into_iter().collect();
    Ok(control)
}

impl Control {
    /// The sshd drop-in for files under *base* (e.g. `/etc/blackbox/ssh`).
    pub fn dropin(&self, base: &str) -> String {
        let mut text = format!("# Written by Blackbox (SSH access): sshd lets in only the keys and certificate authorities\n\
                                # approved in Blackbox. Removed when SSH access goes back to flag. Do not edit.\n\
                                AuthorizedKeysFile {base}/authorized/%u\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n");
        if !self.authorities.is_empty() {
            text.push_str(&format!("TrustedUserCAKeys {base}/ca.pub\n"));
        }
        if !self.principals.is_empty() {
            text.push_str(&format!("AuthorizedPrincipalsFile {base}/principals/%u\n"));
        }
        if !self.revoked.is_empty() {
            text.push_str(&format!("RevokedKeys {base}/revoked\n"));
        }
        text
    }

    /// The `ssh-keygen -k` spec of the revoked list (one `hash:` line per fingerprint).
    pub fn revoked_spec(&self) -> String {
        self.revoked.iter().map(|fingerprint| format!("hash: {fingerprint}\n")).collect()
    }

    /// One digest of everything sshd is given (what is written is compared by it).
    pub fn digest(&self, base: &str) -> String {
        let mut hash = Sha256::new();
        hash.update(self.dropin(base));
        for (user, text) in self.authorized.iter().chain(self.principals.iter()) {
            hash.update(format!("{user}\0{text}\0"));
        }
        hash.update(&self.authorities);
        hash.update(self.revoked_spec());
        hex::encode(hash.finalize())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh_access::keys::parse_file;

    const LAPTOP: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL06HzReaXIJpmjhfpz2hVDqGVjsTsAGJ41BcfiSHFvA";
    const LAPTOP_FP: &str = "SHA256:K+saOvCuCHNdu2ozdsc/Uf3iorV0y8+y5TXImCSp4YQ";
    const CA: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHwp/mxeZyfcH//aRReihS1OV2FGaeE6ivPOxvP4nLqr";
    const CA_FP: &str = "SHA256:NQHDJuCxt9icvkF7hlMInR0fq9kTgwqVINS9BPmo1LE";

    fn inventory(text: &str) -> Inventory {
        let mut keys = parse_file("ops", "/home/ops/.ssh/authorized_keys", text);
        keys.extend(parse_file("root", "/root/.ssh/authorized_keys", text));
        Inventory { keys, complete: true, ..Default::default() }
    }

    fn key(fingerprint: &str, users: &[&str], sources: &[&str]) -> Approved {
        Approved { fingerprint: fingerprint.into(), kind: "key".into(), users: users.iter().map(|u| u.to_string()).collect(),
                   sources: sources.iter().map(|s| s.to_string()).collect(), ..Default::default() }
    }

    #[test]
    fn nothing_approved_or_all_expired_is_a_lockout_and_nothing_is_built() {
        let plan = AccessPlan { level: "strict".into(), ..Default::default() };
        assert_eq!(build(&plan, &Inventory::default(), 100), Err(LOCKOUT.to_string()));
        let expired = AccessPlan { level: "strict".into(), approved: vec![Approved { expires_at: 50, ..key(LAPTOP_FP, &[], &[]) }], ..Default::default() };
        assert!(build(&expired, &Inventory::default(), 100).is_err());
        let revoked = AccessPlan { revoked: vec![LAPTOP_FP.into()], ..AccessPlan { approved: vec![key(LAPTOP_FP, &[], &[])], ..Default::default() } };
        assert!(build(&revoked, &Inventory::default(), 100).is_err(), "a revoked entry is not approved");
        let refused = AccessPlan { refused: Some("nobody".into()), approved: vec![key(LAPTOP_FP, &[], &[])], ..Default::default() };
        assert_eq!(build(&refused, &Inventory::default(), 100), Err("nobody".to_string()));
    }

    #[test]
    fn only_approved_keys_reach_each_account_with_their_options_kept() {
        let other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHwp/mxeZyfcH//aRReihS1OV2FGaeE6ivPOxvP4nLqr";
        let text = format!("command=\"backup\" {LAPTOP} laptop\n{other} someone\n");
        let plan = AccessPlan { approved: vec![key(LAPTOP_FP, &["ops"], &["10.0.0.0/8"])], ..Default::default() };
        let control = build(&plan, &inventory(&text), 100).unwrap();
        assert_eq!(control.authorized.keys().collect::<Vec<_>>(), ["ops"], "root is not in the entry's users");
        assert_eq!(control.authorized["ops"], format!("from=\"10.0.0.0/8\",command=\"backup\" {LAPTOP} {MARK}\n"));
        let dropin = control.dropin("/etc/blackbox/ssh");
        assert!(dropin.contains("AuthorizedKeysFile /etc/blackbox/ssh/authorized/%u\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"));
        assert!(!dropin.contains("TrustedUserCAKeys") && !dropin.contains("RevokedKeys"));
    }

    #[test]
    fn authorities_principals_and_revoked_keys_are_given_to_sshd() {
        let ca = Approved { kind: "authority".into(), public_key: CA.into(), ..key(CA_FP, &["ops"], &[]) };
        let wrong = Approved { kind: "authority".into(), public_key: LAPTOP.into(), ..key(CA_FP, &[], &[]) };
        let plan = AccessPlan { approved: vec![ca, wrong], revoked: vec![LAPTOP_FP.into(), "junk".into()], ..Default::default() };
        let control = build(&plan, &Inventory::default(), 100).unwrap();
        assert_eq!(control.authorities, format!("{CA} {MARK}\n"), "a key that is not the approved fingerprint is dropped");
        assert_eq!(control.principals.get("ops").map(String::as_str), Some("ops\n"));
        assert_eq!(control.revoked_spec(), format!("hash: {LAPTOP_FP}\n"));
        let dropin = control.dropin("/b");
        assert!(dropin.contains("TrustedUserCAKeys /b/ca.pub") && dropin.contains("AuthorizedPrincipalsFile /b/principals/%u")
                && dropin.contains("RevokedKeys /b/revoked"));
    }

    #[test]
    fn an_organisation_key_with_its_public_key_reaches_the_accounts_it_names() {
        let org = Approved { public_key: LAPTOP.into(), ..key(LAPTOP_FP, &["deploy", "../etc"], &[]) };
        let control = build(&AccessPlan { approved: vec![org], ..Default::default() }, &Inventory::default(), 100).unwrap();
        assert_eq!(control.authorized.keys().collect::<Vec<_>>(), ["deploy"], "an unsafe account name is never a file name");
    }
}
