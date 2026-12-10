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
//! Passwords, keyboard-interactive, key and principal commands, GSSAPI and host-based logins are
//! off: each is a way in that never reads Blackbox's files (review round 3, E2).
//!
//! **Inspections** (an organisation's investigators): an authority from the organisation whose
//! users include `blackbox-inspect` turns them on ([`inspections_enabled`]). The drop-in then ends
//! with a `Match User blackbox-inspect` block — the read-only collector forced, no TTY, no
//! forwarding of any kind, certificates only (`AuthorizedKeysFile none`) — and the platform keeps
//! the account and the collector only while this holds. A person's own entry never turns it on.
//!
//! **Lockout guard:** with no approved entry alive, nothing is built ([`LOCKOUT`]) and sshd stays
//! as it is — the plugin refuses the same at write time. The guard only stops sshd being CLOSED
//! with nothing approved; it never re-opens sshd once Blackbox holds it ([`Closing::Held`]: the
//! last entry expired or an organisation removed it) or while the machine is frozen: then the
//! files are written with what is still approved, even nothing ([`CLOSED_EMPTY`]) — an expired
//! or removed key must stop working, not stay in sshd's files.

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};

use super::keys::{fingerprint_of, Inventory};
use crate::inspect::INSPECT_USER;
use super::plan::{AccessPlan, Approved};

pub const LOCKOUT: &str = "SSH access was not tightened: no approved key or certificate authority, so nobody could log in";
/// Said when sshd is held (or frozen) and nothing approved is left: every SSH login is refused.
pub const CLOSED_EMPTY: &str = "no approved key or certificate authority is valid now: sshd refuses every SSH login";

/// Whether sshd may be closed with nothing approved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Closing {
    /// sshd is not held yet: the lockout guard applies (nothing approved, nothing written).
    Fresh,
    /// sshd is held already, or the machine is frozen: what is approved now is written, even nothing.
    Held,
}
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
    /// The organisation enables inspections: the `blackbox-inspect` rule is given to sshd.
    pub inspect: bool,
}

/// True when an organisation authority alive at *now*, not revoked and valid, names the
/// `blackbox-inspect` account (a person's own entry never does: the plugin refuses it too).
pub fn inspections_enabled(plan: &AccessPlan, now: u64) -> bool {
    usable(plan, now).iter().any(|entry| entry.is_authority() && entry.origin == "organisation"
        && entry.users.iter().any(|user| user == INSPECT_USER) && fingerprint_of(&entry.public_key).as_deref() == Some(entry.fingerprint.as_str()))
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
/// may be applied (the lockout guard, or the plugin's own refusal — both only while *closing* is
/// [`Closing::Fresh`]; a held or frozen sshd gets what is approved now, even nothing).
pub fn build(plan: &AccessPlan, inventory: &Inventory, now: u64, closing: Closing) -> Result<Control, String> {
    let entries = usable(plan, now);
    if closing == Closing::Fresh {
        if let Some(refused) = plan.refused.as_ref().filter(|text| !text.is_empty()) {
            return Err(refused.clone());
        }
        if entries.is_empty() {
            return Err(LOCKOUT.into());
        }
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
    control.inspect = inspections_enabled(plan, now);
    control.revoked = plan.revoked.iter().filter(|fp| valid_fingerprint(fp)).cloned().collect::<BTreeSet<_>>().into_iter().collect();
    Ok(control)
}

impl Control {
    /// True when it lets nobody in (no key, no authority).
    pub fn is_empty(&self) -> bool {
        self.authorized.values().all(|text| text.is_empty()) && self.authorities.is_empty()
    }

    /// The sshd drop-in for files under *base* (e.g. `/etc/blackbox/ssh`), the collector at this
    /// OS's place ([`crate::platform::INSPECT_PROGRAM`]).
    pub fn dropin(&self, base: &str) -> String {
        self.dropin_for(base, crate::platform::INSPECT_PROGRAM)
    }

    /// The drop-in with the collector at *inspect_program* ("" on a system without inspections: no
    /// inspection rule is written). The `Match` block comes LAST: it holds to the end of the file.
    pub fn dropin_for(&self, base: &str, inspect_program: &str) -> String {
        let mut text = format!("# Written by Blackbox (SSH access): sshd lets in only the keys and certificate authorities\n\
                                # approved in Blackbox. Removed when SSH access goes back to flag. Do not edit.\n\
                                AuthorizedKeysFile {base}/authorized/%u\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n\
                                AuthorizedKeysCommand none\nAuthorizedPrincipalsCommand none\nGSSAPIAuthentication no\nHostbasedAuthentication no\n");
        if !self.authorities.is_empty() {
            text.push_str(&format!("TrustedUserCAKeys {base}/ca.pub\n"));
        }
        if !self.principals.is_empty() {
            text.push_str(&format!("AuthorizedPrincipalsFile {base}/principals/%u\n"));
        }
        if !self.revoked.is_empty() {
            text.push_str(&format!("RevokedKeys {base}/revoked\n"));
        }
        if self.inspect && !inspect_program.is_empty() {
            text.push_str(&format!("# An organisation's read-only inspections: certificates only, the collector forced, nothing else.\n\
                                    Match User {INSPECT_USER}\n\
                                    \tAuthorizedKeysFile none\n\tForceCommand {inspect_program}\n\tPermitTTY no\n\
                                    \tAllowTcpForwarding no\n\tAllowStreamLocalForwarding no\n\tX11Forwarding no\n\
                                    \tAllowAgentForwarding no\n\tPermitTunnel no\n"));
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
        assert_eq!(build(&plan, &Inventory::default(), 100, Closing::Fresh), Err(LOCKOUT.to_string()));
        let expired = AccessPlan { level: "strict".into(), approved: vec![Approved { expires_at: 50, ..key(LAPTOP_FP, &[], &[]) }], ..Default::default() };
        assert!(build(&expired, &Inventory::default(), 100, Closing::Fresh).is_err());
        let revoked = AccessPlan { revoked: vec![LAPTOP_FP.into()], ..AccessPlan { approved: vec![key(LAPTOP_FP, &[], &[])], ..Default::default() } };
        assert!(build(&revoked, &Inventory::default(), 100, Closing::Fresh).is_err(), "a revoked entry is not approved");
        let refused = AccessPlan { refused: Some("nobody".into()), approved: vec![key(LAPTOP_FP, &[], &[])], ..Default::default() };
        assert_eq!(build(&refused, &Inventory::default(), 100, Closing::Fresh), Err("nobody".to_string()));
    }

    /// Live round 1 gap (c): the last approved key expiring (or an organisation removing it) left
    /// it in sshd's files, because the lockout guard kept sshd "as it is".
    #[test]
    fn a_held_sshd_drops_an_expired_key_even_when_nothing_is_left() {
        let expired = AccessPlan { level: "strict".into(), approved: vec![Approved { expires_at: 50, ..key(LAPTOP_FP, &[], &[]) }],
                                   refused: Some(LOCKOUT.into()), ..Default::default() };
        let control = build(&expired, &inventory(&format!("{LAPTOP} laptop\n")), 100, Closing::Held).unwrap();
        assert!(control.authorized.is_empty() && control.authorities.is_empty(), "the expired key is gone from sshd's files");
        assert!(control.dropin("/b").contains("PasswordAuthentication no"), "and passwords stay off: nobody gets in");
        let alive = AccessPlan { approved: vec![key(LAPTOP_FP, &[], &[]), Approved { expires_at: 50, ..key(CA_FP, &[], &[]) }], ..expired };
        assert_eq!(build(&alive, &inventory(&format!("{LAPTOP} laptop\n{CA} other\n")), 100, Closing::Held).unwrap().authorized["ops"],
                   format!("{LAPTOP} {MARK}\n"), "only the expired one goes");
    }

    #[test]
    fn only_approved_keys_reach_each_account_with_their_options_kept() {
        let other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHwp/mxeZyfcH//aRReihS1OV2FGaeE6ivPOxvP4nLqr";
        let text = format!("command=\"backup\" {LAPTOP} laptop\n{other} someone\n");
        let plan = AccessPlan { approved: vec![key(LAPTOP_FP, &["ops"], &["10.0.0.0/8"])], ..Default::default() };
        let control = build(&plan, &inventory(&text), 100, Closing::Fresh).unwrap();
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
        let control = build(&plan, &Inventory::default(), 100, Closing::Fresh).unwrap();
        assert_eq!(control.authorities, format!("{CA} {MARK}\n"), "a key that is not the approved fingerprint is dropped");
        assert_eq!(control.principals.get("ops").map(String::as_str), Some("ops\n"));
        assert_eq!(control.revoked_spec(), format!("hash: {LAPTOP_FP}\n"));
        let dropin = control.dropin("/b");
        assert!(dropin.contains("TrustedUserCAKeys /b/ca.pub") && dropin.contains("AuthorizedPrincipalsFile /b/principals/%u")
                && dropin.contains("RevokedKeys /b/revoked"));
    }

    fn inspect_authority(origin: &str) -> Approved {
        Approved { kind: "authority".into(), public_key: CA.into(), origin: origin.into(), ..key(CA_FP, &[INSPECT_USER], &[]) }
    }

    #[test]
    fn an_organisation_authority_for_blackbox_inspect_writes_the_forced_read_only_rule_last() {
        let plan = AccessPlan { approved: vec![inspect_authority("organisation"), key(LAPTOP_FP, &["ops"], &[])], ..Default::default() };
        let inventory = inventory(&format!("{LAPTOP} laptop\n"));
        let control = build(&plan, &inventory, 100, Closing::Fresh).unwrap();
        assert!(control.inspect);
        assert_eq!(control.principals.get(INSPECT_USER).map(String::as_str), Some("blackbox-inspect\n"), "the certificate's principal");
        let dropin = control.dropin_for("/etc/blackbox/ssh", "/usr/local/libexec/blackbox/blackbox-inspect");
        let block = dropin.split("Match User blackbox-inspect\n").nth(1).expect("the Match block");
        for line in ["AuthorizedKeysFile none", "ForceCommand /usr/local/libexec/blackbox/blackbox-inspect", "PermitTTY no", "AllowTcpForwarding no",
                     "X11Forwarding no", "AllowAgentForwarding no", "PermitTunnel no", "AllowStreamLocalForwarding no"] {
            assert!(block.contains(&format!("\t{line}\n")), "{line} in the Match block");
        }
        let global = dropin.split("Match User").next().unwrap();
        assert!(global.contains("PasswordAuthentication no") && global.contains("TrustedUserCAKeys"), "the global part comes before the Match");
        assert!(!block.contains("PasswordAuthentication"), "nothing global after the Match");
        assert!(!control.dropin_for("/b", "").contains("Match"), "no inspection rule where the system has no collector");
    }

    #[test]
    fn a_person_s_own_or_an_expired_or_revoked_authority_never_enables_inspections() {
        let local = AccessPlan { approved: vec![inspect_authority("local")], ..Default::default() };
        assert!(!build(&local, &Inventory::default(), 100, Closing::Fresh).unwrap().inspect, "a local entry never enables inspections");
        let expired = AccessPlan { approved: vec![Approved { expires_at: 50, ..inspect_authority("organisation") }, key(LAPTOP_FP, &[], &[])], ..Default::default() };
        assert!(!inspections_enabled(&expired, 100));
        let revoked = AccessPlan { approved: vec![inspect_authority("organisation")], revoked: vec![CA_FP.into()], ..Default::default() };
        assert!(!inspections_enabled(&revoked, 100));
        let key_not_authority = AccessPlan { approved: vec![Approved { origin: "organisation".into(), ..key(LAPTOP_FP, &[INSPECT_USER], &[]) }], ..Default::default() };
        assert!(!inspections_enabled(&key_not_authority, 100), "only a certificate authority");
        let plain = build(&AccessPlan { approved: vec![key(LAPTOP_FP, &[], &[])], ..Default::default() }, &Inventory::default(), 100, Closing::Fresh).unwrap();
        assert!(!plain.inspect && !plain.dropin_for("/b", "/x").contains("Match"));
    }

    #[test]
    fn an_organisation_key_with_its_public_key_reaches_the_accounts_it_names() {
        let org = Approved { public_key: LAPTOP.into(), ..key(LAPTOP_FP, &["deploy", "../etc"], &[]) };
        let control = build(&AccessPlan { approved: vec![org], ..Default::default() }, &Inventory::default(), 100, Closing::Fresh).unwrap();
        assert_eq!(control.authorized.keys().collect::<Vec<_>>(), ["deploy"], "an unsafe account name is never a file name");
    }
}
