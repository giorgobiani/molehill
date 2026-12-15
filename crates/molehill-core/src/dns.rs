//! The DNS settings a VPN server asks for, as plain data.
//!
//! OpenVPN 2.7 does not apply `dns server …` options on Windows itself: it
//! hands them to its own interactive service, which Molehill doesn't use. So
//! Molehill works out what OpenVPN ended up with (the profile's `dns` lines
//! merged with the pushed ones, exactly as OpenVPN merges them) and applies
//! it. Everything here comes from a server or a profile and ends up in the
//! registry of the machine, so it is parsed strictly: addresses must be IP
//! addresses, domains may only hold hostname characters.

use std::collections::BTreeMap;
use std::net::IpAddr;

use crate::ovpn;

/// Most name servers OpenVPN keeps for one `dns server`.
const MAX_ADDRESSES: usize = 8;

/// What to set up for one tunnel.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DnsSettings {
    pub servers: Vec<IpAddr>,
    /// Only names under these domains go to `servers` (split DNS). Empty
    /// means every name does.
    pub resolve_domains: Vec<String>,
    /// Suffixes tried for short names.
    pub search_domains: Vec<String>,
    pub dnssec: bool,
}

/// A DNS domain made of hostname characters, without a leading or trailing dot.
pub fn valid_domain(d: &str) -> bool {
    (1..=253).contains(&d.len())
        && d.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && d.split('.').all(|label| (1..=63).contains(&label.len()))
}

/// Splits a list of domains on commas, semicolons and whitespace, keeping the
/// valid ones once each.
pub fn domain_list(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for d in text.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        let d = d.trim_matches('.').to_ascii_lowercase();
        if valid_domain(&d) && !out.contains(&d) {
            out.push(d);
        }
    }
    out
}

/// Splits a list of addresses on commas, semicolons and whitespace.
pub fn address_list(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for a in text.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        if let Ok(ip) = a.parse::<IpAddr>()
            && !out.contains(&ip)
        {
            out.push(ip);
        }
    }
    out
}

#[derive(Debug, Clone, Default)]
struct Server {
    addresses: Vec<(IpAddr, u16)>,
    domains: Vec<String>,
    dnssec: bool,
    /// DNS over TLS or HTTPS, which Windows can't be given this way.
    encrypted: bool,
}

#[derive(Debug, Default)]
struct Options {
    /// By priority, lowest first.
    servers: BTreeMap<i64, Server>,
    search: Vec<String>,
}

/// `1.2.3.4`, `1.2.3.4:53`, `fd00::1`, `[fd00::1]` or `[fd00::1]:53`.
fn parse_address(a: &str) -> Option<(IpAddr, u16)> {
    if let Some(rest) = a.strip_prefix('[') {
        let (ip, port) = rest.split_once(']')?;
        let port = match port {
            "" => 0,
            p => p.strip_prefix(':')?.parse().ok().filter(|p| *p != 0)?,
        };
        return Some((IpAddr::V6(ip.parse().ok()?), port));
    }
    if let Ok(ip) = a.parse::<IpAddr>() {
        return Some((ip, 0));
    }
    let (ip, port) = a.rsplit_once(':')?;
    Some((IpAddr::V4(ip.parse().ok()?), port.parse().ok().filter(|p| *p != 0)?))
}

fn append_domains(list: &mut Vec<String>, domains: &[String]) -> bool {
    if domains.is_empty() || !domains.iter().all(|d| valid_domain(d)) {
        return false;
    }
    for d in domains {
        let d = d.to_ascii_lowercase();
        if !list.contains(&d) {
            list.push(d);
        }
    }
    true
}

/// Applies one `dns …` option (its arguments, without the `dns`). Returns
/// false for an option OpenVPN would refuse, which then changes nothing.
fn apply(o: &mut Options, args: &[String], pulled: bool) -> bool {
    let arg = |i: usize| args.get(i).map(String::as_str);
    match arg(0) {
        Some("search-domains") => append_domains(&mut o.search, &args[1..]),
        Some("server") if args.len() >= 4 => {
            let Some(priority) = args[1].parse::<i64>().ok().filter(|p| (if pulled { 0 } else { -128 }..=127).contains(p)) else {
                return false;
            };
            // Work on a copy, so a refused option leaves no trace.
            let mut server = o.servers.get(&priority).cloned().unwrap_or_default();
            let values = &args[3..];
            let ok = match (args[2].as_str(), values) {
                ("address", _) => values.iter().all(|a| match parse_address(a) {
                    Some(addr) if server.addresses.len() < MAX_ADDRESSES => {
                        server.addresses.push(addr);
                        true
                    }
                    _ => false,
                }),
                ("resolve-domains", _) => append_domains(&mut server.domains, values),
                ("dnssec", [v]) => match v.as_str() {
                    "yes" => {
                        server.dnssec = true;
                        true
                    }
                    "no" | "optional" => {
                        server.dnssec = false;
                        true
                    }
                    _ => false,
                },
                ("transport", [v]) => match v.as_str() {
                    "plain" => {
                        server.encrypted = false;
                        true
                    }
                    "DoH" | "DoT" => {
                        server.encrypted = true;
                        true
                    }
                    _ => false,
                },
                ("sni", [v]) => valid_domain(v),
                _ => false,
            };
            if ok {
                o.servers.insert(priority, server);
            }
            ok
        }
        _ => false,
    }
}

/// The options of one `PUSH: Received control message: 'PUSH_REPLY,…'` log
/// line, and whether the server said more follow (`push-continuation 2`).
pub fn pushed_options(log_message: &str) -> Option<(Vec<String>, bool)> {
    let rest = log_message.trim().strip_prefix("PUSH: Received control message: '")?;
    let rest = rest.strip_suffix('\'').unwrap_or(rest).strip_prefix("PUSH_REPLY")?;
    let mut more = false;
    let mut options = Vec::new();
    for opt in rest.split(',').map(str::trim).filter(|o| !o.is_empty()) {
        match opt.strip_prefix("push-continuation") {
            Some(n) => more = n.trim() == "2",
            None => options.push(opt.to_string()),
        }
    }
    Some((options, more))
}

/// The DNS settings OpenVPN has after reading `config` and being pushed
/// `pushed`, or `None` when there is no server it could have used.
pub fn openvpn(config: &str, pushed: &[String]) -> Option<DnsSettings> {
    let mut local = Options::default();
    // (action, prefix), in profile order.
    let mut filters: Vec<(String, String)> = Vec::new();
    let mut nopull = false;
    for (name, args) in ovpn::directives(config) {
        match name.as_str() {
            "dns" => {
                apply(&mut local, &args, false);
            }
            "pull-filter" if args.len() == 2 => filters.push((args[0].clone(), args[1].clone())),
            // Keeps pushed routes, DNS and DHCP options out.
            "route-nopull" => nopull = true,
            _ => {}
        }
    }

    let mut pulled = Options::default();
    if !nopull {
        for opt in pushed {
            // The first filter whose text the option starts with decides.
            let dropped = filters.iter().find(|(_, prefix)| opt.starts_with(prefix.as_str())).is_some_and(|(action, _)| action != "accept");
            if dropped {
                continue;
            }
            let toks = ovpn::tokens(opt);
            if toks.first().map(String::as_str) == Some("dns") {
                apply(&mut pulled, &toks[1..], true);
            }
        }
    }

    // A pushed server replaces the profile's server of the same priority;
    // search domains add up.
    let mut servers = local.servers;
    servers.extend(pulled.servers);
    let mut search = local.search;
    for d in pulled.search {
        if !search.contains(&d) {
            search.push(d);
        }
    }

    // Like OpenVPN on Windows: the first server that is plain DNS on port 53.
    let server = servers.into_values().find(|s| !s.addresses.is_empty() && !s.encrypted && s.addresses.iter().all(|(_, port)| matches!(port, 0 | 53)))?;
    let mut addresses = Vec::new();
    for (ip, _) in server.addresses {
        if !addresses.contains(&ip) {
            addresses.push(ip);
        }
    }
    Some(DnsSettings { servers: addresses, resolve_domains: server.domains, search_domains: search, dnssec: server.dnssec })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn pushed(reply: &str) -> Vec<String> {
        pushed_options(&format!("PUSH: Received control message: '{reply}'")).unwrap().0
    }

    #[test]
    fn split_dns_from_a_real_push_reply() {
        let reply = "PUSH_REPLY,explicit-exit-notify,topology subnet,route-delay 5 30,dhcp-pre-release,dhcp-renew,dhcp-release,\
                     route-metric 101,ping 12,ping-restart 50,redirect-gateway def1,redirect-gateway bypass-dhcp,\
                     redirect-gateway autolocal,route-gateway 10.8.0.1,dhcp-option NBT 1,dns server 10 address 10.20.0.5,\
                     dns server 10 resolve-domains vpn.example.com,block-ipv6,ifconfig 10.8.0.2 255.255.255.128,peer-id 0,\
                     cipher AES-256-GCM,protocol-flags cc-exit tls-ekm dyn-tls-crypt,tun-mtu 1420";
        let dns = openvpn("client\nremote vpn.example.com 1194\n", &pushed(reply)).unwrap();
        assert_eq!(dns.servers, vec![ip("10.20.0.5")]);
        assert_eq!(dns.resolve_domains, vec!["vpn.example.com"]);
        assert!(dns.search_domains.is_empty());
        assert!(!dns.dnssec);
    }

    #[test]
    fn nothing_without_a_dns_server() {
        assert_eq!(openvpn("client\n", &pushed("PUSH_REPLY,route 10.0.0.0 255.0.0.0,dhcp-option DNS 10.0.0.1")), None);
        // Search domains alone give OpenVPN nothing to set up either.
        assert_eq!(openvpn("dns search-domains corp.example\n", &[]), None);
    }

    #[test]
    fn continuation_is_reported() {
        let (opts, more) = pushed_options("PUSH: Received control message: 'PUSH_REPLY,dns server 0 address 10.0.0.1,push-continuation 2'").unwrap();
        assert_eq!(opts, vec!["dns server 0 address 10.0.0.1"]);
        assert!(more);
        let (_, more) = pushed_options("PUSH: Received control message: 'PUSH_REPLY,ping 10,push-continuation 1'").unwrap();
        assert!(!more);
        assert!(pushed_options("PUSH: Received control message: 'PUSH_UPDATE,ping 10'").is_none());
        assert!(pushed_options("Initialization Sequence Completed").is_none());
    }

    #[test]
    fn pushed_server_replaces_the_profile_one_of_the_same_priority() {
        let cfg = "dns server 5 address 192.0.2.1\ndns server 5 resolve-domains old.example\ndns search-domains a.example\n";
        let dns = openvpn(cfg, &pushed("PUSH_REPLY,dns server 5 address 10.0.0.1 [fd00::1]:53,dns search-domains b.example a.example")).unwrap();
        assert_eq!(dns.servers, vec![ip("10.0.0.1"), ip("fd00::1")]);
        assert!(dns.resolve_domains.is_empty());
        assert_eq!(dns.search_domains, vec!["a.example", "b.example"]);
    }

    #[test]
    fn lowest_priority_usable_server_wins() {
        let reply = "PUSH_REPLY,dns server 1 address 10.0.0.1,dns server 1 transport DoT,dns server 2 address 10.0.0.2:5353,\
                     dns server 3 address 10.0.0.3,dns server 3 dnssec yes";
        let dns = openvpn("dns server -1 address 192.0.2.9\ndns server -1 transport DoH\n", &pushed(reply)).unwrap();
        assert_eq!(dns.servers, vec![ip("10.0.0.3")]);
        assert!(dns.dnssec);
    }

    #[test]
    fn pull_filter_and_route_nopull_are_honoured() {
        let reply = pushed("PUSH_REPLY,dns server 0 address 10.0.0.1,dns search-domains corp.example");
        assert_eq!(openvpn("pull-filter ignore \"dns \"\n", &reply), None);
        assert_eq!(openvpn("route-nopull\n", &reply), None);
        // The first match decides.
        let dns = openvpn("pull-filter accept \"dns server\"\npull-filter ignore dns\n", &reply).unwrap();
        assert_eq!(dns.servers, vec![ip("10.0.0.1")]);
        assert!(dns.search_domains.is_empty());
    }

    #[test]
    fn hostile_values_are_refused() {
        // None of these may reach the registry.
        for bad in [
            "dns server 0 address 10.0.0.1;evil",
            "dns server 0 address vpn.example.com",
            "dns server 0 address 10.0.0.1:0",
            "dns server -1 address 10.0.0.1",
            "dns server 999 address 10.0.0.1",
            "dns server 0 bogus 10.0.0.1",
        ] {
            assert_eq!(openvpn("", &[bad.to_string()]), None, "{bad}");
        }
        let reply = pushed("PUSH_REPLY,dns server 0 address 10.0.0.1,dns server 0 resolve-domains ok.example \"bad domain\",dns search-domains ..,dns search-domains a\\b.example");
        let dns = openvpn("", &reply).unwrap();
        // One bad domain refuses the whole option, as OpenVPN does.
        assert!(dns.resolve_domains.is_empty());
        assert!(dns.search_domains.is_empty());
    }

    #[test]
    fn lists() {
        assert_eq!(domain_list("Corp.Example, lab.example;corp.example  .x.example. bad/one"), vec!["corp.example", "lab.example", "x.example"]);
        assert_eq!(address_list("10.0.0.1 10.0.0.1,fd00::1 nope"), vec![ip("10.0.0.1"), ip("fd00::1")]);
        assert!(!valid_domain(""));
        assert!(!valid_domain(".example"));
        assert!(!valid_domain("a..b"));
    }
}
