//! pf's table limits, kept large enough for what Blackbox's anchor loads (N2, pf table capacity).
//!
//! pf caps how many tables exist and how many addresses all tables hold together (`tables`,
//! `table-entries`; XNU's defaults `PFR_KTABLE_HIWAT` 1000 and `PFR_KENTRY_HIWAT` 200,000, 100,000 on
//! a machine with 256 MB or less, bsd/net/pfvar.h). A `pfctl -T replace` builds the new table beside
//! the old one before it swaps them (bsd/net/pf_table.c `pfr_set_addrs`), so for a moment both are
//! counted. With the verified graph's addresses near the cap, the replace ran out (ENOMEM) and the
//! whole Threat Firewall failed to load instead of holding what fits.
//!
//! Before the tables are replaced, [`raise_text`] says which limits to raise, and only ever up:
//! twice what the anchor loads (old and new side by side) plus room for every other program's
//! tables. The text is merged as options only (`pfctl -m -O -f -`): the main ruleset and every
//! other anchor are left as they are. A limit pf did not report is left alone (could-not-tell).
//!
//! Not put back when Blackbox releases pf: a raised cap allocates nothing and limits nothing anyone
//! relies on; it lasts until the next boot or the next load of `/etc/pf.conf`, which sets its own.

use crate::platform::Filter;

/// Table entries left for every other program's tables beside Blackbox's.
pub const TABLE_ENTRIES_HEADROOM: u64 = 50_000;
/// Tables left for every other program's anchors beside Blackbox's.
pub const TABLES_HEADROOM: u64 = 200;
/// The most addresses the anchor's tables may hold, all together. WHY a ceiling: the count comes from
/// the local rule store, which local programs can still write (FIX-0811, DEC-140), and every address
/// raises pf's limit and wires kernel memory (twice over while a replace holds old and new). The
/// verified graph holds about 225,000 addresses; a little over four times that leaves room to grow,
/// and anything beyond is refused whole, never loaded in part.
pub const MAX_ENTRIES: u64 = 1_000_000;
/// The tables Blackbox's anchor declares (`bb_threats`, `bb_cut`, `bb_ssh_allow`, `bb_remote_block`).
pub const OWN_TABLES: u64 = 4;

/// pf's current hard limits as `pfctl -s memory` shows them (None: not reported).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub tables: Option<u64>,
    pub table_entries: Option<u64>,
}

/// The limits in `pfctl -s memory` output (`table-entries hard limit   200000`).
pub fn parse(text: &str) -> Limits {
    let mut limits = Limits::default();
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        if let [name, "hard", "limit", value] = words.as_slice() {
            let value = value.parse().ok();
            match *name {
                "tables" => limits.tables = value,
                "table-entries" => limits.table_entries = value,
                _ => {}
            }
        }
    }
    limits
}

/// How many addresses *filter* puts in the anchor's tables.
pub fn entries(filter: &Filter) -> u64 {
    let count = |list: Option<usize>| list.unwrap_or(0) as u64;
    count(filter.threats.as_ref().map(Vec::len)) + count(filter.cut.as_ref().map(Vec::len))
        + count(filter.ssh_allow.as_ref().map(Vec::len)) + count(filter.remote_block.as_ref().map(Vec::len))
}

/// Err naming the count when *filter* puts more than [`MAX_ENTRIES`] addresses in the tables: the
/// Threat Firewall is then not loaded at all (the error is the helper's reported failure).
pub fn within_ceiling(filter: &Filter) -> Result<(), String> {
    let count = entries(filter);
    if count > MAX_ENTRIES {
        return Err(format!("the firewall's lists hold {count} addresses, over the ceiling of {MAX_ENTRIES}: nothing was loaded \
                            (a list this size is not the threat graph's; check the rule store)"));
    }
    Ok(())
}

/// The `set limit` options to merge so *entries* addresses load under *current*, or None when the
/// limits already suffice or were not reported. Never lowers a limit.
pub fn raise_text(current: Limits, entries: u64) -> Option<String> {
    let want_entries = 2 * entries + TABLE_ENTRIES_HEADROOM;
    let want_tables = OWN_TABLES + TABLES_HEADROOM;
    let mut parts = vec![];
    if current.tables.is_some_and(|have| have < want_tables) {
        parts.push(format!("tables {want_tables}"));
    }
    if current.table_entries.is_some_and(|have| have < want_entries) {
        parts.push(format!("table-entries {want_entries}"));
    }
    (!parts.is_empty()).then(|| format!("set limit {{ {} }}\n", parts.join(", ")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    const SHOWN: &str = "states        hard limit    10000\napp-states    hard limit    10000\n\
                         src-nodes     hard limit    10000\nfrags         hard limit     5000\n\
                         tables        hard limit     1000\ntable-entries hard limit   200000\n";

    fn threats(n: u32) -> Filter {
        Filter { threats: Some((0..n).map(|i| IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i))).collect()), ..Default::default() }
    }

    #[test]
    fn the_limits_are_read_from_pfctl_s_memory() {
        assert_eq!(parse(SHOWN), Limits { tables: Some(1000), table_entries: Some(200_000) });
        assert_eq!(parse("pfctl: /dev/pf: Permission denied\n"), Limits::default());
    }

    #[test]
    fn a_graph_near_the_default_cap_raises_table_entries_for_old_and_new_side_by_side() {
        // 120,000 addresses fit 200,000 at rest, but not while the replace holds old and new.
        let filter = threats(120_000);
        assert_eq!(entries(&filter), 120_000);
        assert_eq!(raise_text(parse(SHOWN), entries(&filter)).as_deref(), Some("set limit { table-entries 290000 }\n"));
    }

    #[test]
    fn enough_room_or_an_unreported_limit_changes_nothing_and_a_limit_is_never_lowered() {
        assert_eq!(raise_text(parse(SHOWN), 1_000), None);
        assert_eq!(raise_text(Limits::default(), 500_000), None, "could-not-tell: leave pf alone");
        let big = Limits { tables: Some(5_000), table_entries: Some(2_000_000) };
        assert_eq!(raise_text(big, 120_000), None);
    }

    #[test]
    fn a_list_over_the_ceiling_is_refused_whole_naming_its_count() {
        assert!(within_ceiling(&threats(225_000)).is_ok(), "the real graph's size loads");
        assert!(within_ceiling(&threats(MAX_ENTRIES as u32)).is_ok());
        let error = within_ceiling(&threats(MAX_ENTRIES as u32 + 1)).unwrap_err();
        assert!(error.contains("1000001") && error.contains("nothing was loaded"), "{error}");
        let mut split = threats(600_000);   // the ceiling counts every table together
        split.cut = threats(400_001).threats;
        assert!(within_ceiling(&split).is_err());
    }

    #[test]
    fn too_few_tables_are_raised_too() {
        let small = Limits { tables: Some(100), table_entries: Some(1_000_000) };
        assert_eq!(raise_text(small, 10).as_deref(), Some("set limit { tables 204 }\n"));
    }
}
