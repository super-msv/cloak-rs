//! The macOS kill switch's pf rules, as text (tested on every system).

use std::collections::BTreeSet;

use super::Allowed;
use crate::config::Config;

/// Anchors inside cloak's for what cloak itself reaches: on port 53, and
/// not.
pub const DNS_ANCHOR: &str = "dns";
pub const ALLOW_ANCHOR: &str = "allow";

/// The pf rules: the kill switch and IPv6 block.
pub fn pf_rules(config: &Config, interface: &str) -> String {
    let mut rules = vec![
        "pass out quick on lo0 all".to_string(),
        format!("pass out quick on {interface} all"),
    ];
    if config.block_ipv6 {
        rules.push("pass out quick inet6 to { fe80::/10, ff00::/8 }".into());
        rules.push("block return out quick inet6 all".into());
    }
    if config.kill_switch {
        // DNS must go through cloak, even to a server on the local network:
        // only the direct DNS servers cloak itself asks get past this.
        rules.push(format!("anchor \"{DNS_ANCHOR}\""));
        rules.push("block return out quick proto { tcp, udp } to any port 53".into());
        rules.push(format!("anchor \"{ALLOW_ANCHOR}\""));
        // DHCP from the client's own port, which only root can use.
        rules.push("pass out quick inet proto udp from any port 68 to any port 67".into());
        rules.push(
            "pass out quick inet to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, \
             169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 }"
                .into(),
        );
        rules.push("block return out quick inet all".into());
        // IPv6 too, when it isn't blocked outright: only the local network.
        rules.push("pass out quick inet6 to { fe80::/10, ff00::/8, fc00::/7 }".into());
        rules.push("block return out quick inet6 all".into());
    }
    rules.join("\n") + "\n"
}

/// The rules for one of the two anchors of what cloak itself reaches: the
/// DNS one (port 53) or the other. Each lets through one protocol to one
/// address and port, nothing more.
pub fn allow_rules(entries: &BTreeSet<Allowed>, dns: bool) -> String {
    entries
        .iter()
        .filter(|e| e.addr.is_ipv4() && (e.addr.port() == 53) == dns)
        .map(|e| {
            format!(
                "pass out quick inet proto {} to {} port {}\n",
                if e.tcp { "tcp" } else { "udp" },
                e.addr.ip(),
                e.addr.port()
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pf_rules_text() {
        let c = Config::parse("").unwrap();
        let r = pf_rules(&c, "utun7");
        assert!(r.contains("pass out quick on utun7 all"), "{r}");
        assert!(r.contains("block return out quick inet6 all"));
        assert!(r.contains("block return out quick inet all"));
        // DNS is blocked before anything of cloak's but its DNS servers.
        let at = |s: &str| r.find(s).unwrap_or_else(|| panic!("{s} in {r}"));
        assert!(at("anchor \"dns\"") < at("to any port 53"));
        assert!(at("to any port 53") < at("anchor \"allow\""));
        assert!(!r.contains("table"), "{r}");
        let c = Config::parse("kill_switch = false").unwrap();
        let r = pf_rules(&c, "utun7");
        assert!(!r.contains("block return out quick inet all"));
        assert!(!r.contains("anchor"));
    }

    #[test]
    fn cloaks_own_destinations_are_exact() {
        let entries: BTreeSet<Allowed> = [
            Allowed::udp("185.1.2.3:51820".parse().unwrap()),
            Allowed::tcp("185.1.2.4:443".parse().unwrap()),
            Allowed::udp("9.9.9.9:53".parse().unwrap()),
            Allowed::udp("[2001:db8::1]:51820".parse().unwrap()),
        ]
        .into();
        assert_eq!(
            allow_rules(&entries, false),
            "pass out quick inet proto udp to 185.1.2.3 port 51820\n\
             pass out quick inet proto tcp to 185.1.2.4 port 443\n"
        );
        assert_eq!(
            allow_rules(&entries, true),
            "pass out quick inet proto udp to 9.9.9.9 port 53\n"
        );
        assert_eq!(allow_rules(&BTreeSet::new(), false), "");
    }
}
