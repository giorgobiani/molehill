//! Applies a tunnel's DNS settings to Windows, and takes them back.
//!
//! This is the part of OpenVPN's interactive service (`openvpnserv`,
//! `HandleDNSConfigNrptMessage`) that Molehill has to do itself, because it
//! runs the engines directly:
//!
//! - a Name Resolution Policy Table (NRPT) rule sends the server's domains,
//!   or every name when it names none, to the VPN's name servers;
//! - when every name goes to the VPN, extra rules keep the domains of the
//!   other connected networks (the home router's `lan`, say) with their own
//!   name servers;
//! - the name servers are set on the tunnel adapter and the search domains
//!   are added to the search list.
//!
//! What was changed is written to `run\<id>.dns` first, so a tunnel that ends
//! badly, or a service that is killed, still gets cleaned up ([`sweep`]).

use std::net::IpAddr;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use molehill_core::dns::{DnsSettings, address_list, domain_list, valid_domain};
use molehill_core::paths;
use serde::{Deserialize, Serialize};
use windows_registry::Key;

/// NRPT rules live here when group policy has ever set one; Windows then
/// ignores the other place.
const NRPT_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";
const NRPT_SYSTEM: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
const DNSCLIENT_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
const TCPIP: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
const TCPIP6: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters";
/// Every NRPT rule Molehill writes starts with this.
const RULE_PREFIX: &str = "MolehillDns";
/// Other networks that get a rule of their own next to a catch-all rule.
const MAX_EXCLUSIONS: usize = 8;

/// What to set up for one tunnel.
#[derive(Debug, Clone, Default)]
pub struct Plan {
    /// The tunnel adapter's name, as in Network Connections.
    pub alias: String,
    /// Its interface index, which is used instead when known.
    pub index: Option<u32>,
    pub servers: Vec<IpAddr>,
    /// Only names under these go to `servers`.
    pub resolve_domains: Vec<String>,
    pub search_domains: Vec<String>,
    pub dnssec: bool,
    /// Without `resolve_domains`, send every name to `servers`.
    pub route_all: bool,
    /// Set `servers` on the adapter too.
    pub adapter_servers: bool,
}

impl Plan {
    /// What OpenVPN's own service does with `dns server …` options.
    pub fn openvpn(alias: &str, dns: &DnsSettings) -> Self {
        let split = !dns.resolve_domains.is_empty();
        Plan {
            alias: alias.to_string(),
            index: None,
            servers: dns.servers.clone(),
            resolve_domains: dns.resolve_domains.clone(),
            search_domains: dns.search_domains.clone(),
            dnssec: dns.dnssec,
            route_all: !split,
            // With split DNS the adapter only needs name servers for the
            // search domains to work; other names stay off the VPN.
            adapter_servers: !split || !dns.search_domains.is_empty(),
        }
    }

    /// What OpenConnect's script leaves undone: it sets the name servers on
    /// the adapter, but not the split-DNS domains or the search domain.
    pub fn openconnect(alias: &str, dns: &DnsSettings) -> Self {
        Plan {
            alias: alias.to_string(),
            index: None,
            servers: dns.servers.clone(),
            resolve_domains: dns.resolve_domains.clone(),
            search_domains: dns.search_domains.clone(),
            dnssec: false,
            route_all: false,
            adapter_servers: false,
        }
    }

    fn is_empty(&self) -> bool {
        let rule = !self.servers.is_empty() && (self.route_all || !self.resolve_domains.is_empty());
        let adapter = self.adapter_servers && !self.servers.is_empty();
        !rule && !adapter && self.search_domains.is_empty()
    }
}

/// Everything changed for one tunnel, so it can be undone.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Applied {
    nrpt_key: Option<String>,
    rules: Vec<String>,
    /// The adapter (`{GUID}`) whose name servers were set.
    adapter: Option<String>,
    v4: bool,
    v6: bool,
    search_key: Option<String>,
    search_added: Vec<String>,
    /// The search list as it was (`None`: there was none) and as written,
    /// to put it back exactly.
    search_before: Option<String>,
    search_written: String,
    /// A group-policy key was touched, which needs its own notification.
    policy: bool,
}

// Tests run un-elevated, against a copy of the layout under HKCU.
#[cfg(not(test))]
fn root() -> (&'static Key, String) {
    (windows_registry::LOCAL_MACHINE, String::new())
}

#[cfg(test)]
fn root() -> (&'static Key, String) {
    (windows_registry::CURRENT_USER, format!(r"Software\MolehillTest\{}\", tests::scope()))
}

fn open(path: &str) -> Option<Key> {
    let (root, prefix) = root();
    root.open(format!("{prefix}{path}")).ok()
}

fn open_rw(path: &str) -> Result<Key> {
    let (root, prefix) = root();
    root.options().read().write().open(format!("{prefix}{path}")).with_context(|| format!("opening {path}"))
}

fn create(path: &str) -> Result<Key> {
    let (root, prefix) = root();
    root.create(format!("{prefix}{path}")).with_context(|| format!("creating {path}"))
}

#[cfg(not(test))]
fn state_dir() -> PathBuf {
    paths::service_dir().join("run")
}

#[cfg(test)]
fn state_dir() -> PathBuf {
    let _ = paths::service_dir;
    std::env::temp_dir().join(format!("molehill-dns-{}", tests::scope()))
}

fn state_file(id: &str) -> PathBuf {
    state_dir().join(format!("{id}.dns"))
}

fn save(id: &str, st: &Applied) -> Result<()> {
    std::fs::write(state_file(id), serde_json::to_vec(st)?).context("recording the DNS changes")
}

/// Sets `plan` up for tunnel `id`, replacing what was set for it before.
/// Returns what was set, for the connection's log; `None` if the plan asks
/// for nothing.
pub fn apply(id: &str, plan: &Plan) -> Result<Option<String>> {
    remove(id);
    if plan.is_empty() {
        return Ok(None);
    }
    let adapter = adapter_guid(&plan.alias, plan.index).with_context(|| format!("finding the adapter “{}”", plan.alias))?;
    let mut st = Applied::default();
    match apply_plan(id, &adapter, plan, &mut st, &connected) {
        Ok(summary) => {
            notify(st.policy);
            Ok(Some(summary))
        }
        Err(e) => {
            remove(id);
            Err(e)
        }
    }
}

fn apply_plan(id: &str, adapter: &str, plan: &Plan, st: &mut Applied, connected: &dyn Fn(&str) -> bool) -> Result<String> {
    if plan.resolve_domains.iter().chain(&plan.search_domains).any(|d| !valid_domain(d)) {
        bail!("refusing a DNS domain with unexpected characters");
    }
    let mut summary = Vec::new();
    let servers: Vec<String> = plan.servers.iter().map(IpAddr::to_string).collect();

    if !servers.is_empty() && (plan.route_all || !plan.resolve_domains.is_empty()) {
        let (path, policy) = if open(NRPT_POLICY).is_some() { (NRPT_POLICY, true) } else { (NRPT_SYSTEM, false) };
        let key = create(path)?;
        st.nrpt_key = Some(path.to_string());
        st.policy |= policy;
        if plan.resolve_domains.is_empty() {
            for (n, (servers, names)) in exclusions(adapter, &plan.search_domains, connected).iter().enumerate() {
                let rule = format!("{RULE_PREFIX}X-{:02}-{id}", n + 1);
                st.rules.push(rule.clone());
                save(id, st)?;
                set_rule(&key, &rule, servers, names, false)?;
            }
        }
        let rule = format!("{RULE_PREFIX}-{id}");
        st.rules.push(rule.clone());
        save(id, st)?;
        let names: Vec<String> = match plan.resolve_domains.as_slice() {
            [] => vec![".".to_string()],
            domains => domains.iter().map(|d| format!(".{d}")).collect(),
        };
        set_rule(&key, &rule, &servers.join(";"), &names, plan.dnssec)?;
        let what = if plan.resolve_domains.is_empty() { "all names".to_string() } else { plan.resolve_domains.join(", ") };
        summary.push(format!("{what} via {}", servers.join(", ")));
    }

    if plan.adapter_servers && !servers.is_empty() {
        st.adapter = Some(adapter.to_string());
        for (v6, base) in [(false, TCPIP), (true, TCPIP6)] {
            let list: Vec<String> = plan.servers.iter().filter(|a| a.is_ipv6() == v6).map(IpAddr::to_string).collect();
            if list.is_empty() {
                continue;
            }
            if v6 {
                st.v6 = true;
            } else {
                st.v4 = true;
            }
            save(id, st)?;
            open_rw(&format!(r"{base}\Interfaces\{adapter}"))?.set_string("NameServer", list.join(",")).context("setting the adapter's name servers")?;
        }
    }

    if !plan.search_domains.is_empty() {
        let (path, policy) = search_list_key(adapter);
        let key = open_rw(&path)?;
        // The list is someone else's: it is only added to, never rewritten.
        let before = key.get_string("SearchList").ok();
        let present = domain_list(before.as_deref().unwrap_or_default());
        let added: Vec<String> = plan.search_domains.iter().filter(|d| !present.contains(d)).cloned().collect();
        if !added.is_empty() {
            let written = match before.as_deref().map(|b| b.trim_end_matches([',', ' '])) {
                Some(b) if !b.is_empty() => format!("{b},{}", added.join(",")),
                _ => added.join(","),
            };
            st.search_key = Some(path);
            st.search_added = added;
            st.search_before = before;
            st.search_written = written.clone();
            st.policy |= policy;
            save(id, st)?;
            key.set_string("SearchList", written).context("setting the DNS search list")?;
        }
        summary.push(format!("search {}", plan.search_domains.join(", ")));
    }
    Ok(summary.join("; "))
}

/// One NRPT rule, with the values `openvpnserv` writes.
fn set_rule(nrpt: &Key, name: &str, servers: &str, names: &[String], dnssec: bool) -> Result<()> {
    let write = || -> windows_registry::Result<()> {
        let rule = nrpt.create(name)?;
        rule.set_multi_string("Name".to_string(), names)?;
        rule.set_string("GenericDNSServers", servers)?;
        if dnssec {
            rule.set_u32("DNSSECValidationRequired", 1)?;
            rule.set_u32("DNSSECQueryIPSECRequired", 0)?;
            rule.set_u32("DNSSECQueryIPSECEncryption", 0)?;
        }
        rule.set_u32("ConfigOptions", if dnssec { 0xA } else { 0x8 })?;
        rule.set_u32("Version", 2)
    };
    write().map_err(|e| {
        let _ = nrpt.remove_tree(name);
        anyhow::anyhow!("writing the DNS rule {name}: {e}")
    })
}

fn has_search_list(path: &str) -> bool {
    open(path).and_then(|k| k.get_string("SearchList").ok()).is_some_and(|l| !domain_list(&l).is_empty())
}

/// Where the search list in force is kept: group policy, the machine-wide
/// list, or (when neither is set) the tunnel adapter's own. The flag says
/// whether it is the group-policy one.
fn search_list_key(adapter: &str) -> (String, bool) {
    if has_search_list(DNSCLIENT_POLICY) {
        (DNSCLIENT_POLICY.to_string(), true)
    } else if has_search_list(TCPIP) {
        (TCPIP.to_string(), false)
    } else {
        (format!(r"{TCPIP}\Interfaces\{adapter}"), false)
    }
}

/// The name servers of one adapter, from its static or DHCP settings.
fn adapter_servers(guid: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    if let Some(k) = open(&format!(r"{TCPIP}\Interfaces\{guid}")) {
        let dhcp = k.get_u32("EnableDHCP").unwrap_or(0) != 0;
        let mut v4 = address_list(&k.get_string("NameServer").unwrap_or_default());
        if v4.is_empty() && dhcp {
            v4 = address_list(&k.get_string("DhcpNameServer").unwrap_or_default());
        }
        out.extend(v4.into_iter().filter(IpAddr::is_ipv4));
    }
    if let Some(k) = open(&format!(r"{TCPIP6}\Interfaces\{guid}")) {
        let mut v6 = address_list(&k.get_string("NameServer").unwrap_or_default());
        if v6.is_empty() && k.get_u32("EnableDHCP").unwrap_or(0) != 0 {
            // DHCPv6 keeps them as raw 16-byte addresses.
            let raw = k.get_bytes("Dhcpv6DNSServers").unwrap_or_default();
            v6 = raw.as_chunks::<16>().0.iter().map(|c| IpAddr::from(*c)).collect();
        }
        out.extend(v6.into_iter().filter(IpAddr::is_ipv6));
    }
    out
}

/// For a catch-all rule: the DNS domains of the other connected networks
/// with their own name servers, as (servers, rule names), so local names
/// keep resolving locally.
fn exclusions(own: &str, search: &[String], connected: &dyn Fn(&str) -> bool) -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    let Some(adapters) = open(&format!(r"{TCPIP}\Interfaces")) else { return out };
    let Ok(guids) = adapters.keys() else { return out };
    for guid in guids {
        if out.len() >= MAX_EXCLUSIONS {
            break;
        }
        if guid.eq_ignore_ascii_case(own) || !connected(&guid) {
            continue;
        }
        let Ok(k) = adapters.open(&guid) else { continue };
        let domains = ["SearchList", "Domain", "DhcpDomainSearchList", "DhcpDomain"]
            .iter()
            .filter_map(|v| k.get_string(v).ok())
            .find(|v| v.contains('.'))
            .map(|v| domain_list(&v))
            .unwrap_or_default();
        // A domain the VPN also searches belongs to the VPN.
        let names: Vec<String> = domains.iter().filter(|d| !search.contains(d)).map(|d| format!(".{d}")).collect();
        let servers: Vec<String> = adapter_servers(&guid).iter().map(IpAddr::to_string).collect();
        if !names.is_empty() && !servers.is_empty() {
            out.push((servers.join(";"), names));
        }
    }
    out
}

/// Takes back what [`apply`] set for tunnel `id`. True if there was anything.
pub fn remove(id: &str) -> bool {
    let file = state_file(id);
    let Ok(bytes) = std::fs::read(&file) else { return false };
    let st: Applied = serde_json::from_slice(&bytes).unwrap_or_default();
    undo(&st);
    let _ = std::fs::remove_file(&file);
    notify(st.policy);
    true
}

fn undo(st: &Applied) {
    if let Some(key) = st.nrpt_key.as_deref().and_then(|p| open_rw(p).ok()) {
        for rule in st.rules.iter().filter(|r| r.starts_with(RULE_PREFIX)) {
            let _ = key.remove_tree(rule);
        }
    }
    // The adapter may be gone by now, and its settings with it.
    if let Some(adapter) = &st.adapter {
        for (set, base) in [(st.v4, TCPIP), (st.v6, TCPIP6)] {
            if set && let Ok(k) = open_rw(&format!(r"{base}\Interfaces\{adapter}")) {
                let _ = k.set_string("NameServer", "");
            }
        }
    }
    if let Some(key) = st.search_key.as_deref().and_then(|p| open_rw(p).ok()) {
        let now = key.get_string("SearchList").unwrap_or_default();
        let _ = if now == st.search_written {
            match &st.search_before {
                Some(before) => key.set_string("SearchList", before),
                None => key.remove_value("SearchList"),
            }
        } else {
            // Changed meanwhile: take out Molehill's entries, keep the rest as it is.
            let kept: Vec<&str> = now.split(',').filter(|e| !st.search_added.contains(&e.trim().to_ascii_lowercase())).collect();
            key.set_string("SearchList", kept.join(","))
        };
    }
}

/// At service start: undoes whatever an earlier run left behind.
pub fn sweep() {
    let mut cleaned = 0;
    if let Ok(entries) = std::fs::read_dir(state_dir()) {
        for path in entries.flatten().map(|e| e.path()) {
            if path.extension().is_some_and(|x| x == "dns")
                && let Some(id) = path.file_stem().and_then(|s| s.to_str())
                && remove(id)
            {
                cleaned += 1;
            }
        }
    }
    // Rules without a record (a lost state file) can only be Molehill's.
    for (path, policy) in [(NRPT_POLICY, true), (NRPT_SYSTEM, false)] {
        let Ok(key) = open_rw(path) else { continue };
        let stale: Vec<String> = key.keys().map(|k| k.filter(|n| n.starts_with(RULE_PREFIX)).collect()).unwrap_or_default();
        for rule in &stale {
            let _ = key.remove_tree(rule);
        }
        if !stale.is_empty() {
            cleaned += stale.len();
            notify(policy);
        }
    }
    if cleaned > 0 {
        tracing::info!("removed DNS settings left by an earlier run ({cleaned})");
    }
}

/// `{GUID}` of the adapter with this interface index, or else called
/// `alias`: the name of its registry keys.
fn system_adapter_guid(alias: &str, index: Option<u32>) -> Result<String> {
    use windows::Win32::NetworkManagement::IpHelper::{ConvertInterfaceAliasToLuid, ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToGuid};
    use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows::core::{GUID, HSTRING};
    let mut luid = NET_LUID_LH::default();
    let mut guid = GUID::default();
    unsafe {
        match index {
            Some(index) => ConvertInterfaceIndexToLuid(index, &mut luid).ok()?,
            None => ConvertInterfaceAliasToLuid(&HSTRING::from(alias), &mut luid).ok()?,
        }
        ConvertInterfaceLuidToGuid(&luid, &mut guid).ok()?;
    }
    Ok(format!("{{{guid:?}}}"))
}

#[cfg(not(test))]
use {system_adapter_guid as adapter_guid, system_connected as connected};

#[cfg(test)]
fn adapter_guid(_alias: &str, _index: Option<u32>) -> Result<String> {
    Ok(tests::ADAPTER.to_string())
}

/// Whether the adapter `{GUID}` is up and has a link.
fn system_connected(guid: &str) -> bool {
    use windows::Win32::NetworkManagement::IpHelper::{ConvertInterfaceGuidToLuid, GetIfEntry2, MIB_IF_ROW2};
    use windows::Win32::NetworkManagement::Ndis::{IfOperStatusUp, MediaConnectStateConnected};
    use windows::core::GUID;
    let Ok(guid) = GUID::try_from(guid.trim_matches(['{', '}'])) else { return false };
    let mut row = MIB_IF_ROW2::default();
    unsafe {
        if ConvertInterfaceGuidToLuid(&guid, &mut row.InterfaceLuid).is_err() || GetIfEntry2(&mut row).is_err() {
            return false;
        }
    }
    row.MediaConnectState == MediaConnectStateConnected && row.OperStatus == IfOperStatusUp
}

#[cfg(test)]
fn connected(guid: &str) -> bool {
    !guid.eq_ignore_ascii_case(tests::UNPLUGGED)
}

/// Makes the DNS client read its settings again.
#[cfg(not(test))]
fn notify(policy: bool) {
    use windows::Win32::System::Services::{CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT, SERVICE_CONTROL_PARAMCHANGE, SERVICE_PAUSE_CONTINUE, SERVICE_STATUS};
    use windows::core::w;
    if policy {
        // What `gpupdate` sends when policy settings changed.
        const WNF_GPOL_SYSTEM_CHANGES: u64 = 0x0D89_1E2A_A3BC_0875;
        type Publish = unsafe extern "system" fn(u64, *const core::ffi::c_void, *const core::ffi::c_void, u32, *const core::ffi::c_void) -> i32;
        unsafe {
            if let Ok(ntdll) = libloading::Library::new(crate::security::system32("ntdll.dll"))
                && let Ok(publish) = ntdll.get::<Publish>(b"RtlPublishWnfStateData\0")
            {
                publish(WNF_GPOL_SYSTEM_CHANGES, std::ptr::null(), std::ptr::null(), 0, std::ptr::null());
            }
        }
    }
    unsafe {
        let Ok(scm) = OpenSCManagerW(None, None, SC_MANAGER_CONNECT) else { return };
        if let Ok(dnscache) = OpenServiceW(scm, w!("Dnscache"), SERVICE_PAUSE_CONTINUE) {
            let mut status = SERVICE_STATUS::default();
            if let Err(e) = ControlService(dnscache, SERVICE_CONTROL_PARAMCHANGE, &mut status) {
                tracing::warn!("the DNS client did not take the new settings: {e}");
            }
            let _ = CloseServiceHandle(dnscache);
        }
        let _ = CloseServiceHandle(scm);
    }
}

#[cfg(test)]
fn notify(_policy: bool) {}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub const ADAPTER: &str = "{11111111-1111-1111-1111-111111111111}";
    const WIFI: &str = "{22222222-2222-2222-2222-222222222222}";
    pub const UNPLUGGED: &str = "{33333333-3333-3333-3333-333333333333}";

    thread_local! {
        static SCOPE: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
    }

    /// Each test gets its own registry tree and state directory.
    pub fn scope() -> String {
        SCOPE.with(|s| s.borrow().clone())
    }

    struct Sandbox;

    impl Sandbox {
        fn new(name: &str) -> Self {
            SCOPE.with(|s| *s.borrow_mut() = format!("{name}-{}", std::process::id()));
            let _ = windows_registry::CURRENT_USER.remove_tree(format!(r"Software\MolehillTest\{}", scope()));
            std::fs::create_dir_all(state_dir()).unwrap();
            for base in [TCPIP, TCPIP6] {
                create(&format!(r"{base}\Interfaces\{ADAPTER}")).unwrap();
            }
            Sandbox
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = windows_registry::CURRENT_USER.remove_tree(format!(r"Software\MolehillTest\{}", scope()));
            let _ = std::fs::remove_dir_all(state_dir());
        }
    }

    fn settings(servers: &[&str], resolve: &[&str], search: &[&str]) -> DnsSettings {
        DnsSettings {
            servers: servers.iter().map(|s| s.parse().unwrap()).collect(),
            resolve_domains: resolve.iter().map(|s| s.to_string()).collect(),
            search_domains: search.iter().map(|s| s.to_string()).collect(),
            dnssec: false,
        }
    }

    fn rules() -> Vec<String> {
        let mut names: Vec<String> = open(NRPT_SYSTEM).map(|k| k.keys().unwrap().collect()).unwrap_or_default();
        names.sort();
        names
    }

    fn adapter_value(base: &str, guid: &str, name: &str) -> String {
        open(&format!(r"{base}\Interfaces\{guid}")).and_then(|k| k.get_string(name).ok()).unwrap_or_default()
    }

    #[test]
    fn split_dns_is_one_rule_and_leaves_the_adapter_alone() {
        let _sandbox = Sandbox::new("split");
        let plan = Plan::openvpn("tun", &settings(&["10.20.0.5"], &["vpn.example.com"], &[]));
        let line = apply("t1", &plan).unwrap();
        assert_eq!(line.as_deref(), Some("vpn.example.com via 10.20.0.5"));
        assert_eq!(rules(), vec!["MolehillDns-t1"]);
        let rule = open(&format!(r"{NRPT_SYSTEM}\MolehillDns-t1")).unwrap();
        assert_eq!(rule.get_multi_string("Name").unwrap(), vec![".vpn.example.com"]);
        assert_eq!(rule.get_string("GenericDNSServers").unwrap(), "10.20.0.5");
        assert_eq!(rule.get_u32("ConfigOptions").unwrap(), 8);
        assert_eq!(rule.get_u32("Version").unwrap(), 2);
        assert_eq!(adapter_value(TCPIP, ADAPTER, "NameServer"), "");

        assert!(remove("t1"));
        assert!(rules().is_empty());
        assert!(!remove("t1"));
    }

    #[test]
    fn all_names_keeps_other_networks_domains_local() {
        let _sandbox = Sandbox::new("all");
        let wifi = create(&format!(r"{TCPIP}\Interfaces\{WIFI}")).unwrap();
        wifi.set_u32("EnableDHCP", 1).unwrap();
        wifi.set_string("DhcpDomain", "home.lan").unwrap();
        wifi.set_string("DhcpNameServer", "192.168.68.1 192.168.68.2").unwrap();
        let unplugged = create(&format!(r"{TCPIP}\Interfaces\{UNPLUGGED}")).unwrap();
        unplugged.set_string("Domain", "office.example").unwrap();
        unplugged.set_string("NameServer", "172.16.0.1").unwrap();

        let plan = Plan::openvpn("tun", &settings(&["10.0.0.1", "fd00::1"], &[], &["corp.example"]));
        apply("t2", &plan).unwrap();
        assert_eq!(rules(), vec!["MolehillDns-t2", "MolehillDnsX-01-t2"]);
        let all = open(&format!(r"{NRPT_SYSTEM}\MolehillDns-t2")).unwrap();
        assert_eq!(all.get_multi_string("Name").unwrap(), vec!["."]);
        assert_eq!(all.get_string("GenericDNSServers").unwrap(), "10.0.0.1;fd00::1");
        let local = open(&format!(r"{NRPT_SYSTEM}\MolehillDnsX-01-t2")).unwrap();
        assert_eq!(local.get_multi_string("Name").unwrap(), vec![".home.lan"]);
        assert_eq!(local.get_string("GenericDNSServers").unwrap(), "192.168.68.1;192.168.68.2");
        assert_eq!(adapter_value(TCPIP, ADAPTER, "NameServer"), "10.0.0.1");
        assert_eq!(adapter_value(TCPIP6, ADAPTER, "NameServer"), "fd00::1");
        // No machine-wide list, so the adapter gets its own.
        assert_eq!(adapter_value(TCPIP, ADAPTER, "SearchList"), "corp.example");

        assert!(remove("t2"));
        assert!(rules().is_empty());
        assert_eq!(adapter_value(TCPIP, ADAPTER, "NameServer"), "");
        assert_eq!(adapter_value(TCPIP6, ADAPTER, "NameServer"), "");
        // It had no search list before, and has none again.
        assert!(open(&format!(r"{TCPIP}\Interfaces\{ADAPTER}")).unwrap().get_string("SearchList").is_err());
    }

    #[test]
    fn search_domains_join_an_existing_list_and_leave_it_as_it_was() {
        let _sandbox = Sandbox::new("search");
        // Somebody's own list, odd entry and all; it must come back as it was.
        const MINE: &str = "Mine.Example, corp.example,not a domain";
        create(TCPIP).unwrap().set_string("SearchList", MINE).unwrap();
        let plan = Plan::openconnect("tun", &settings(&["10.0.0.1"], &["corp.example", "lab.example"], &["corp.example", "lab.example"]));
        let line = apply("t3", &plan).unwrap();
        assert_eq!(line.as_deref(), Some("corp.example, lab.example via 10.0.0.1; search corp.example, lab.example"));
        let list = || open(TCPIP).unwrap().get_string("SearchList").unwrap();
        assert_eq!(list(), format!("{MINE},lab.example"));
        // OpenConnect's script owns the adapter's name servers.
        assert_eq!(adapter_value(TCPIP, ADAPTER, "NameServer"), "");
        assert_eq!(rules(), vec!["MolehillDns-t3"]);

        // Applying again replaces, it doesn't pile up.
        apply("t3", &plan).unwrap();
        assert_eq!(list(), format!("{MINE},lab.example"));
        remove("t3");
        // The domain that was already there stays.
        assert_eq!(list(), MINE);

        // Changed by someone else while connected: only Molehill's entry goes.
        apply("t3", &plan).unwrap();
        create(TCPIP).unwrap().set_string("SearchList", format!("first.example,{MINE},lab.example,Last.Example")).unwrap();
        remove("t3");
        assert_eq!(list(), format!("first.example,{MINE},Last.Example"));
    }

    /// The lookups the sandboxed tests replace, against this machine.
    #[test]
    fn finds_a_real_adapter_and_its_registry_key() {
        use windows::Win32::NetworkManagement::IpHelper::{ConvertInterfaceGuidToLuid, ConvertInterfaceLuidToAlias, ConvertInterfaceLuidToIndex};
        use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
        let adapters = windows_registry::LOCAL_MACHINE.open(format!(r"{TCPIP}\Interfaces")).unwrap();
        let guids: Vec<String> = adapters.keys().unwrap().collect();
        assert!(!system_connected("{00000000-0000-0000-0000-000000000000}"));
        assert!(!system_connected("nonsense"));
        // A machine with no network at all has nothing to check.
        let Some(guid) = guids.iter().find(|g| system_connected(g)) else { return };
        let (mut luid, mut index, mut alias) = (NET_LUID_LH::default(), 0u32, [0u16; 257]);
        unsafe {
            ConvertInterfaceGuidToLuid(&windows::core::GUID::try_from(guid.trim_matches(['{', '}'])).unwrap(), &mut luid).ok().unwrap();
            ConvertInterfaceLuidToIndex(&luid, &mut index).ok().unwrap();
            ConvertInterfaceLuidToAlias(&luid, &mut alias).ok().unwrap();
        }
        let alias = String::from_utf16_lossy(&alias[..alias.iter().position(|c| *c == 0).unwrap()]);
        assert!(system_adapter_guid(&alias, None).unwrap().eq_ignore_ascii_case(guid), "{alias}");
        assert!(system_adapter_guid("", Some(index)).unwrap().eq_ignore_ascii_case(guid));
        assert!(system_adapter_guid("Molehill-no-such-adapter", None).is_err());
    }

    #[test]
    fn sweep_cleans_up_after_a_crash() {
        let _sandbox = Sandbox::new("sweep");
        apply("t4", &Plan::openvpn("tun", &settings(&["10.0.0.1"], &[], &[]))).unwrap();
        // A rule whose record was lost, and one that isn't Molehill's.
        let nrpt = create(NRPT_SYSTEM).unwrap();
        nrpt.create("MolehillDns-lost").unwrap();
        nrpt.create("OpenVPNDNSRouting-1234").unwrap();
        sweep();
        assert_eq!(rules(), vec!["OpenVPNDNSRouting-1234"]);
        assert_eq!(adapter_value(TCPIP, ADAPTER, "NameServer"), "");
        assert!(!state_file("t4").exists());
    }

    #[test]
    fn nothing_to_do_changes_nothing() {
        let _sandbox = Sandbox::new("empty");
        // OpenConnect without split DNS or a domain: the script did it all.
        let line = apply("t5", &Plan::openconnect("tun", &settings(&["10.0.0.1"], &[], &[]))).unwrap();
        assert_eq!(line, None);
        assert!(rules().is_empty());
        assert!(!state_file("t5").exists());
    }
}
