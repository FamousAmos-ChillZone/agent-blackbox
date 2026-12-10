//! `blackbox-inspect` on Linux: each inspection of `crate::inspect::grammar` answered by the
//! readers in [`system`] (the machine, processes, sockets) and [`places`] (logins, SSH, what
//! starts by itself, recently changed files, findings logs, the journal), and the account and
//! program the helper keeps for it while an organisation enables inspections ([`account`]).
//!
//! The same [`collect`] answers the program and the root helper's collection for the engine's
//! incident report (`report <hours>`).

pub mod account;
pub mod places;
pub mod system;

use serde_json::Value;

use crate::inspect::{self, envelope, Inspection, Section};

fn since(now: u64, hours: u32) -> u64 {
    now.saturating_sub(u64::from(hours) * 3600)
}

/// The answer to *inspection* at *now*.
pub fn collect(inspection: &Inspection, now: u64) -> Value {
    let sections: Vec<(&str, Section)> = match inspection {
        Inspection::Report { hours } => vec![
            ("machine", system::machine()), ("processes", system::processes()),
            ("connections", system::sockets_section(false, None)), ("listening", system::sockets_section(true, None)),
            ("logins", places::logins(since(now, *hours))), ("ssh", places::ssh(now)),
            ("persistence", places::persistence_section(since(now, *hours))), ("recent_files", places::recent_files(since(now, *hours))),
            ("findings", places::findings(since(now, *hours) as f64)),
        ],
        Inspection::Processes => vec![("processes", system::processes())],
        Inspection::Process { pid } => system::process(*pid),
        Inspection::Connections => vec![("connections", system::sockets_section(false, None))],
        Inspection::Listening => vec![("listening", system::sockets_section(true, None))],
        Inspection::Logins => vec![("logins", places::logins(since(now, inspect::grammar::DEFAULT_HOURS)))],
        Inspection::Ssh => vec![("ssh", places::ssh(now))],
        Inspection::Persistence => vec![("persistence", places::persistence_section(since(now, inspect::grammar::DEFAULT_HOURS)))],
        Inspection::FileHash { path } => vec![("file", places::file_hash(path))],
        Inspection::RecentFiles { hours } => vec![("recent_files", places::recent_files(since(now, *hours)))],
        Inspection::Findings { hours } => vec![("findings", places::findings(since(now, *hours) as f64))],
        Inspection::Journal { unit, lines } => vec![("journal", places::journal(unit, *lines))],
    };
    envelope(inspection.name(), &inspection.args(), now, sections)
}
