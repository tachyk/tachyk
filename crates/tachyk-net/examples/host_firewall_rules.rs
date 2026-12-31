//! Prints the nftables host firewall ruleset for live testing.
//!
//! Usage: `host_firewall_rules <peer-ip>...`

use tachyk_net::host_firewall::{HostFirewallConfig, render_host_firewall_nftables_rules};

fn main() {
    let cluster_peers = std::env::args()
        .skip(1)
        .map(|a| a.parse().expect("peer IP address"))
        .collect();
    let cfg = HostFirewallConfig {
        cluster_peers,
        ..Default::default()
    };
    print!("{}", render_host_firewall_nftables_rules(&cfg));
}
