//! The Linux helper's ENFORCE side — what it changes, each change reversible: the firewall
//! ([`nft`]: one nftables table of Blackbox's own, its integrity lookups through [`set_lookup`])
//! DNS Shield's system settings ([`dns`]),
//! sshd's SSH access control ([`ssh`]) and the freeze firewall ([`freeze`]: its own table).
//! Nothing here decides policy: the plan says what.

pub mod dns;
pub mod freeze;
pub mod nft;
pub mod set_lookup;
pub mod ssh;
pub mod user_environment;
