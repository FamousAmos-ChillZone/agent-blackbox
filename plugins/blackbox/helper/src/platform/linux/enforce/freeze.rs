//! The freeze firewall on Linux: its own nftables table, `inet blackbox_freeze`, apart from
//! Network Shield's (`nft.rs`), so lifting a freeze never touches the shield's rules and the
//! shield's apply never lifts a freeze.
//!
//! While loaded, BOTH directions default to drop; what stays open:
//! * loopback (the machine's own services, Blackbox's dashboard and resolver);
//! * connections already set up (`ct state established,related`) — the SSH session of whoever
//!   unfreezes it, the link to the organisation; unapproved SSH sessions are ended by the helper;
//! * the addresses the freeze keeps reachable (the organisation's server), both ways;
//! * inbound SSH (TCP 22): sshd itself then lets in only approved keys;
//! * what keeps the machine ON the network: IPv6 neighbour discovery and DHCP (v4 and v6).
//!
//! A packet this machine sends that is not allowed is REFUSED, not dropped (LES-154/LES-156): TCP
//! with a reset, the rest with an ICMP "administratively prohibited" — so a program fails at once
//! instead of hanging. One `nft -f -` transaction replaces the table (never half-loaded).
//!
//! **Tamper check** ([`intact`]): both chains listed (two small answers, never the sets) and
//! checked for their policy and their rule count; anything else reads as not intact and the
//! helper loads it again and reports `freeze_tampered`.

use std::collections::BTreeSet;

use serde_json::Value;

use super::nft;
use crate::ssh_access::FreezeRecord;

pub const TABLE: &str = "inet blackbox_freeze";
const FAMILY: &str = "inet";
const NAME: &str = "blackbox_freeze";
const PRIORITY: &str = "filter - 20";
/// Keeps the machine on its network while frozen: IPv6 neighbour discovery.
const NEIGHBOUR: &str = "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } accept";

fn elements(list: &[String]) -> (Vec<String>, Vec<String>) {
    let unique: BTreeSet<&String> = list.iter().collect();
    unique.into_iter().cloned().partition(|item| !item.contains(':'))
}

fn set_line(name: &str, kind: &str, items: &[String]) -> String {
    let items = if items.is_empty() { String::new() } else { format!(" elements = {{ {} }}", items.join(", ")) };
    format!("\tset {name} {{ type {kind}; flags interval; auto-merge;{items} }}\n")
}

/// The rules of `(input, output)`.
pub fn rules() -> (Vec<String>, Vec<String>) {
    let input = vec![
        "iif \"lo\" accept".to_string(), "ct state established,related accept".into(), "ip saddr @keep4 accept".into(),
        "ip6 saddr @keep6 accept".into(), NEIGHBOUR.into(), "udp sport 67 udp dport 68 accept".into(),
        "udp sport 547 udp dport 546 accept".into(), "tcp dport 22 accept".into(), "counter drop".into(),
    ];
    let output = vec![
        "oif \"lo\" accept".to_string(), "ct state established,related accept".into(), "ip daddr @keep4 accept".into(),
        "ip6 daddr @keep6 accept".into(), NEIGHBOUR.into(), "udp sport 68 udp dport 67 accept".into(),
        "udp sport 546 udp dport 547 accept".into(), format!("{} counter {}", nft::REFUSE_TCP, nft::REFUSE_TCP_WITH),
        format!("counter {}", nft::REFUSE_OTHER),
    ];
    (input, output)
}

fn chain(name: &str, hook: &str, rules: &[String]) -> String {
    let body: String = rules.iter().map(|rule| format!("\t\t{rule}\n")).collect();
    format!("\tchain {name} {{\n\t\ttype filter hook {hook} priority {PRIORITY}; policy drop;\n{body}\t}}\n")
}

/// The `nft -f` script that loads the freeze for *freeze* (replacing any loaded one).
pub fn ruleset(freeze: &FreezeRecord) -> String {
    let (keep4, keep6) = elements(&freeze.keep_reachable);
    let (input, output) = rules();
    format!("table {TABLE}\ndelete table {TABLE}\ntable {TABLE} {{\n{}{}{}{}}}\n", set_line("keep4", "ipv4_addr", &keep4),
            set_line("keep6", "ipv6_addr", &keep6), chain("input", "input", &input), chain("output", "output", &output))
}

/// The script that removes it.
pub fn delete_script() -> String {
    format!("table {TABLE}\ndelete table {TABLE}\n")
}

/// Whether a `nft -j list chain` answer is the chain as loaded: its policy drop and *rules* rules.
pub fn chain_intact(json: Option<&str>, rules: usize) -> bool {
    let Some(json) = json else { return false };
    let parsed: Value = serde_json::from_str(json).unwrap_or(Value::Null);
    let policy_drop = parsed["nftables"].as_array().into_iter().flatten()
        .any(|item| item["chain"]["policy"].as_str() == Some("drop"));
    policy_drop && nft::rules_of(json).len() == rules
}

/// Whether nftables is here to freeze with.
pub fn supported() -> bool {
    nft::first(nft::NFT_COMMANDS).is_some()
}

/// Loads (Some) or removes (None) the freeze firewall.
pub fn apply(freeze: Option<&FreezeRecord>) -> Result<(), String> {
    match freeze {
        Some(freeze) => {
            nft::load(&ruleset(freeze))?;
            (intact() == Some(true)).then_some(()).ok_or_else(|| "the freeze firewall was loaded but is not in place".to_string())
        }
        None if nft::first(nft::NFT_COMMANDS).is_none() => Ok(()),
        None => nft::load(&delete_script()),
    }
}

/// Whether the table is loaded as [`ruleset`] made it (None when nftables cannot be asked).
pub fn intact() -> Option<bool> {
    nft::first(nft::NFT_COMMANDS)?;
    let (input, output) = rules();
    let list = |chain: &str| nft::nft(&["-j", "list", "chain", FAMILY, NAME, chain], None).ok();
    Some(chain_intact(list("input").as_deref(), input.len()) && chain_intact(list("output").as_deref(), output.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_freeze_keeps_ssh_in_the_reachable_list_and_the_network_and_refuses_the_rest() {
        let freeze = FreezeRecord { keep_reachable: vec!["203.0.113.5".into(), "2001:db8::/32".into()], ..Default::default() };
        let script = ruleset(&freeze);
        assert!(script.starts_with("table inet blackbox_freeze\ndelete table inet blackbox_freeze\n"), "one replacing transaction");
        assert!(script.contains("set keep4 { type ipv4_addr; flags interval; auto-merge; elements = { 203.0.113.5 } }"));
        assert!(script.contains("elements = { 2001:db8::/32 }"));
        assert_eq!(script.matches("policy drop;").count(), 2, "both directions closed by default");
        for rule in ["tcp dport 22 accept", "ct state established,related accept", "iif \"lo\" accept", "ip daddr @keep4 accept",
                     "meta l4proto tcp counter reject with tcp reset", "counter reject with icmpx admin-prohibited"] {
            assert!(script.contains(rule), "{rule}");
        }
        let out = script.split("chain output").nth(1).unwrap();
        assert!(!out.contains("dport 22 accept"), "only inbound SSH stays open, nothing outbound to port 22");
    }

    #[test]
    fn a_flushed_or_loosened_chain_is_not_intact() {
        let (input, _) = rules();
        let loaded = r#"{"nftables":[{"chain":{"name":"input","policy":"drop"}},{"rule":{}},{"rule":{}}]}"#;
        assert!(chain_intact(Some(loaded), 2));
        assert!(!chain_intact(Some(loaded), input.len()), "a rule gone");
        assert!(!chain_intact(Some(&loaded.replace("drop", "accept")), 2), "policy changed to accept");
        assert!(!chain_intact(None, 2), "table deleted");
    }

    /// The real nft accepts the freeze, lists both chains as [`intact`] reads them, and the delete
    /// script removes it (CI's helper job runs this in a private network namespace).
    #[test]
    fn the_freeze_loads_reads_intact_and_is_removed_in_a_private_network_namespace() {
        let nft = nft::first(nft::NFT_COMMANDS).unwrap_or("nft");
        let freeze = FreezeRecord { keep_reachable: vec!["203.0.113.5".into(), "2001:db8::1".into()], ..Default::default() };
        let script = format!("{nft} -f - && {nft} -j list chain inet blackbox_freeze input && echo SPLIT && {nft} -j list chain inet blackbox_freeze output");
        let Some(loaded) = nft::tests::in_private_netns(&script, &ruleset(&freeze)) else { return };
        assert!(loaded.status.success(), "nft refused the freeze: {}", String::from_utf8_lossy(&loaded.stderr));
        let out = String::from_utf8_lossy(&loaded.stdout);
        let (input, output) = out.split_once("SPLIT").unwrap();
        let (want_in, want_out) = rules();
        assert!(chain_intact(Some(input.trim()), want_in.len()) && chain_intact(Some(output.trim()), want_out.len()), "{out}");
        let twice = format!("{}{}", ruleset(&freeze), delete_script());
        let removed = nft::tests::in_private_netns(&format!("{nft} -f - && ! {nft} list table {TABLE} 2>/dev/null"), &twice).unwrap();
        assert!(removed.status.success(), "{}", String::from_utf8_lossy(&removed.stderr));
    }
}
