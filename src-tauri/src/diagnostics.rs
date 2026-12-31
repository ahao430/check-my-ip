use crate::ip::{country_code_to_flag, parse_ipsb_json, GeoIpInfo, SystemProxyInfo};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DetectedProxyTool {
    pub name: String,
    /// One of: "proxy" | "vpn" | "debugger"
    pub category: String,
    pub processes: Vec<String>,
    pub core: Option<String>,
    /// One of: "process" | "port"
    pub via: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DevPortInfo {
    pub port: u16,
    /// True when bound to 0.0.0.0 / :: / LAN IPv4; false when bound only to 127.0.0.1 / ::1
    pub lan_accessible: bool,
    pub bind_addr: String,
    pub label: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpPurityInfo {
    pub ip: String,
    pub purity_score: u8,
    pub risk_score: u8,
    pub peak_risk_score: u8,
    /// One of: "pure" | "good" | "moderate" | "risky"
    pub level: String,
    pub level_label: String,
    /// One of: "safe" | "caution" | "high"
    pub ai_risk_level: String,
    pub usage_verdict: String,
    pub risk_factors: Vec<String>,
    pub ip_type: String,
    pub is_native: Option<bool>,
    pub is_residential: Option<bool>,
    pub is_datacenter: bool,
    pub is_proxy: bool,
    pub is_vpn: bool,
    pub is_tor: bool,
    pub is_mobile: bool,
    pub ippure_fraud_score: Option<u8>,
    pub proxycheck_risk: Option<u8>,
    pub ipquery_risk_score: Option<u8>,
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProbeTargetResult {
    pub name: String,
    pub ok: bool,
    pub status_code: Option<u16>,
    pub latency_ms: Option<u64>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeQualityInfo {
    /// One of: "excellent" | "good" | "fair" | "poor"
    pub grade: String,
    pub grade_label: String,
    pub avg_latency_ms: Option<u64>,
    pub reachable_count: usize,
    pub total_count: usize,
    pub summary: String,
    pub probes: Vec<ProbeTargetResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalDnsServer {
    pub ip: String,
    pub label: String,
    pub interface: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExitDnsInfo {
    pub ip: String,
    pub geo: String,
    pub edns_ip: Option<String>,
    pub edns_geo: Option<String>,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsInfo {
    pub local_servers: Vec<LocalDnsServer>,
    pub exit_dns: Option<ExitDnsInfo>,
    pub exit_error: Option<String>,
    /// One of: "direct" | "safe" | "leaked" | "unknown"
    pub leak_status: String,
    pub leak_label: String,
    pub leak_detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicIpv6Info {
    pub supported: bool,
    pub direct: Option<GeoIpInfo>,
    pub proxy: Option<GeoIpInfo>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GoogleRegionInfo {
    /// One of: "normal" | "sent_to_cn" | "mismatch" | "unknown"
    pub status: String,
    pub label: String,
    pub detail: String,
    pub google_country: Option<String>,
    pub google_flag: String,
    pub youtube_gl: Option<String>,
    pub google_home_country: Option<String>,
    pub youtube_premium_blocked: bool,
    pub latency_ms: Option<u64>,
}

// ---------- Proxy Tool Detection ----------

fn is_ignored_helper_name(name: &str) -> bool {
    matches!(
        name,
        "autoupdate" | "updater" | "crashpad_handler" | "helper" | "sparkle"
    ) || name.contains("updater")
        || name.contains("autoupdate")
        || name.contains("crashpad")
}

fn match_tool_rule(base: &str) -> Option<(&'static str, &'static str, Option<&'static str>)> {
    match base {
        "clash-verge" | "clash-verge-service" => Some(("Clash Verge", "proxy", None)),
        "verge-mihomo" => Some(("Clash Verge", "proxy", Some("Mihomo"))),
        "clashx" | "clashx pro" | "clashx meta" => {
            let core = if base == "clashx meta" {
                Some("Mihomo")
            } else {
                None
            };
            Some(("ClashX", "proxy", core))
        }
        "clash-nyanpasu" => Some(("Clash Nyanpasu", "proxy", None)),
        "clash-party" | "mihomo-party" | "party-mihomo" => {
            Some(("Mihomo Party", "proxy", Some("Mihomo")))
        }
        "flclash" | "flclashcore" => Some(("FlClash", "proxy", Some("Mihomo"))),
        "atlascore" | "atlascore_amd64" | "atlascore_arm64" | "wmsxwda" => {
            Some(("我們所嚮往的", "proxy", Some("Atlas / Mihomo")))
        }
        "mihomo" | "clash-meta" => Some(("Mihomo", "proxy", Some("Mihomo"))),
        "clash" | "clash-win64" | "clash for windows" => Some(("Clash", "proxy", None)),
        "surge" | "surge-cli" => Some(("Surge", "proxy", None)),
        "stash" => Some(("Stash", "proxy", None)),
        "shadowrocket" => Some(("Shadowrocket", "proxy", None)),
        "v2rayn" => Some(("v2rayN", "proxy", None)),
        "v2rayu" => Some(("v2rayU", "proxy", None)),
        "v2raya" => Some(("v2rayA", "proxy", None)),
        "xray" => Some(("Xray", "proxy", Some("Xray"))),
        "v2ray" => Some(("V2Ray", "proxy", Some("V2Ray"))),
        "sing-box" | "sfi" | "sfm" => Some(("sing-box", "proxy", Some("sing-box"))),
        "nekobox" | "nekobox_core" | "nekoray" => Some(("NekoBox / NekoRay", "proxy", None)),
        "hiddify" | "hiddifycli" => Some(("Hiddify", "proxy", None)),
        "karing" => Some(("Karing", "proxy", None)),
        "shadowsocksx-ng" | "shadowsocks" | "ss-local" | "sslocal" => {
            Some(("Shadowsocks", "proxy", None))
        }
        "trojan" | "trojan-go" => Some(("Trojan", "proxy", None)),
        "hysteria" => Some(("Hysteria", "proxy", None)),
        "tuic-client" => Some(("TUIC", "proxy", None)),
        "tailscale" | "tailscaled" | "ipnextension" => Some(("Tailscale", "vpn", None)),
        "wireguard" | "wireguard-go" => Some(("WireGuard", "vpn", None)),
        "openvpn" | "tunnelblick" => Some(("OpenVPN", "vpn", None)),
        "warp-svc" | "cloudflare warp" => Some(("Cloudflare WARP", "vpn", None)),
        "zerotier-one" => Some(("ZeroTier", "vpn", None)),
        "charles" => Some(("Charles", "debugger", None)),
        "proxyman" => Some(("Proxyman", "debugger", None)),
        "mitmproxy" | "mitmdump" | "mitmweb" => Some(("mitmproxy", "debugger", None)),
        "whistle" => Some(("Whistle", "debugger", None)),
        "fiddler" => Some(("Fiddler", "debugger", None)),
        "reqable" => Some(("Reqable", "debugger", None)),
        _ => None,
    }
}

pub fn extract_port_from_url(url: &str) -> Option<u16> {
    let without_scheme = url.split("://").nth(1).unwrap_or(url);
    let authority = without_scheme.split('/').next()?;
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let port_str = host_port.rsplit(':').next()?;
    port_str.parse::<u16>().ok()
}

fn port_hint_rule(port: u16) -> Option<(&'static str, &'static str)> {
    match port {
        7890 | 7897 => Some(("Clash (端口推断)", "proxy")),
        6152 | 6153 => Some(("Surge (端口推断)", "proxy")),
        10808 | 10809 => Some(("v2rayN (端口推断)", "proxy")),
        2080 | 2081 => Some(("NekoBox (端口推断)", "proxy")),
        8888 => Some(("Charles / Fiddler (端口推断)", "debugger")),
        9090 => Some(("Proxyman (端口推断)", "debugger")),
        _ => None,
    }
}

fn category_rank(category: &str) -> u8 {
    match category {
        "proxy" => 0,
        "vpn" => 1,
        "debugger" => 2,
        _ => 3,
    }
}

pub fn match_proxy_tools_from_names(
    names: &[String],
    effective_proxy_url: Option<&str>,
) -> Vec<DetectedProxyTool> {
    let mut grouped: BTreeMap<String, DetectedProxyTool> = BTreeMap::new();

    for raw in names {
        let base = raw.trim().to_ascii_lowercase();
        if base.is_empty() || is_ignored_helper_name(&base) {
            continue;
        }
        let Some((tool_name, category, core)) = match_tool_rule(&base) else {
            continue;
        };
        let entry = grouped
            .entry(tool_name.to_string())
            .or_insert_with(|| DetectedProxyTool {
                name: tool_name.to_string(),
                category: category.to_string(),
                processes: Vec::new(),
                core: None,
                via: "process".to_string(),
            });
        if !entry.processes.iter().any(|p| p == &base) {
            entry.processes.push(base);
        }
        if let Some(c) = core {
            entry.core = Some(c.to_string());
        }
    }

    let has_proxy_or_debugger = grouped
        .values()
        .any(|t| t.category == "proxy" || t.category == "debugger");

    if !has_proxy_or_debugger {
        if let Some(url) = effective_proxy_url {
            if let Some(port) = extract_port_from_url(url) {
                if let Some((hint_name, hint_cat)) = port_hint_rule(port) {
                    grouped.insert(
                        hint_name.to_string(),
                        DetectedProxyTool {
                            name: hint_name.to_string(),
                            category: hint_cat.to_string(),
                            processes: vec![format!("port:{}", port)],
                            core: None,
                            via: "port".to_string(),
                        },
                    );
                }
            }
        }
    }

    let mut result: Vec<DetectedProxyTool> = grouped.into_values().collect();
    for item in &mut result {
        item.processes.sort();
    }
    result.sort_by(|a, b| {
        category_rank(&a.category)
            .cmp(&category_rank(&b.category))
            .then_with(|| a.name.cmp(&b.name))
    });
    result
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn list_process_basenames() -> Vec<String> {
    let Ok(out) = std::process::Command::new("ps")
        .args(["-axo", "comm"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return None;
            }
            Path::new(trimmed)
                .file_name()
                .and_then(|f| f.to_str())
                .map(|s| s.to_ascii_lowercase())
        })
        .collect()
}

#[cfg(target_os = "windows")]
fn list_process_basenames() -> Vec<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;

    let Ok(out) = std::process::Command::new("tasklist")
        .args(["/FO", "CSV", "/NH"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .filter_map(|line| {
            let first = line.split(',').next()?.trim().trim_matches('"');
            let lower = first.to_ascii_lowercase();
            let stripped = lower.strip_suffix(".exe").unwrap_or(&lower);
            if stripped.is_empty() {
                None
            } else {
                Some(stripped.to_string())
            }
        })
        .collect()
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn list_process_basenames() -> Vec<String> {
    Vec::new()
}

pub fn detect_proxy_tools(system_proxy: &SystemProxyInfo) -> Vec<DetectedProxyTool> {
    let names = list_process_basenames();
    match_proxy_tools_from_names(&names, system_proxy.effective_url.as_deref())
}

// ---------- Local Web / Dev Port Auto-Discovery ----------

pub fn dev_port_label(port: u16) -> Option<&'static str> {
    match port {
        1313 => Some("Hugo"),
        1420 => Some("Tauri Dev"),
        3000..=3010 => Some("Node / Next"),
        3333 => Some("Web Dev"),
        4000 => Some("Hexo / Web"),
        4173 => Some("Vite Preview"),
        4200 => Some("Angular"),
        4321 => Some("Astro"),
        5000..=5005 => Some("Web / API"),
        5173..=5180 => Some("Vite"),
        5500..=5505 => Some("Live Server"),
        6006 => Some("Storybook"),
        7000 => Some("Dev Server"),
        8000..=8010 => Some("Python / API"),
        8080..=8090 => Some("HTTP / Web"),
        8501 => Some("Streamlit"),
        8787 => Some("Wrangler"),
        8888 => Some("Jupyter / Web"),
        9000 => Some("Web / Service"),
        _ => None,
    }
}

fn split_host_port_token(raw: &str) -> Option<(String, u16)> {
    let trimmed = raw.trim();
    let (host_part, port_part) = trimmed.rsplit_once(':')?;
    let port = port_part.parse::<u16>().ok()?;
    let host = host_part
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim()
        .to_string();
    if host.is_empty() {
        return None;
    }
    Some((host, port))
}

pub fn parse_listening_endpoints_netstat(output: &str) -> Vec<(String, u16)> {
    let mut endpoints = Vec::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        if !parts[0].eq_ignore_ascii_case("TCP") && !parts[0].eq_ignore_ascii_case("TCP6") {
            continue;
        }
        let is_listening = parts
            .iter()
            .any(|p| p.eq_ignore_ascii_case("LISTENING") || *p == "侦听");
        if !is_listening {
            continue;
        }
        if let Some(ep) = split_host_port_token(parts[1]) {
            endpoints.push(ep);
        }
    }
    endpoints
}

pub fn parse_listening_endpoints_lsof(output: &str) -> Vec<(String, u16)> {
    let mut endpoints = Vec::new();
    for line in output.lines() {
        if !line.contains("(LISTEN)") {
            continue;
        }
        for token in line.split_whitespace() {
            if token.contains(':') && !token.starts_with("0x") {
                let addr_part = token.split("->").next().unwrap_or(token);
                if let Some(ep) = split_host_port_token(addr_part) {
                    endpoints.push(ep);
                }
            }
        }
    }
    endpoints
}

pub fn parse_listening_endpoints_ss(output: &str) -> Vec<(String, u16)> {
    let mut endpoints = Vec::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        if !parts[0].eq_ignore_ascii_case("LISTEN") {
            continue;
        }
        // ss -lnt columns: State Recv-Q Send-Q Local_Address:Port Peer_Address:Port
        if let Some(ep) = split_host_port_token(parts[3]) {
            // Normalize IPv4-mapped IPv6 prefix like ::ffff:127.0.0.1 or *:port
            let clean_host = ep
                .0
                .split('%')
                .next()
                .unwrap_or(&ep.0)
                .strip_prefix("::ffff:")
                .unwrap_or(&ep.0)
                .to_string();
            endpoints.push((clean_host, ep.1));
        }
    }
    endpoints
}

fn is_loopback_bind(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == "127.0.0.1"
        || h.starts_with("127.")
        || h == "::1"
        || h == "localhost"
        || h == "0:0:0:0:0:0:0:1"
}

pub fn build_dev_ports_from_endpoints(
    endpoints: &[(String, u16)],
    local_ipv4: Option<&str>,
    excluded_ports: &BTreeSet<u16>,
) -> Vec<DevPortInfo> {
    let mut grouped: BTreeMap<u16, (bool, BTreeSet<String>, &'static str)> = BTreeMap::new();

    for (host, port) in endpoints {
        if excluded_ports.contains(port) {
            continue;
        }
        let Some(label) = dev_port_label(*port) else {
            continue;
        };
        let is_lan = host == "0.0.0.0"
            || host == "*"
            || host == "::"
            || host == "0:0:0:0:0:0:0:0"
            || (!is_loopback_bind(host)
                && local_ipv4.is_some_and(|lip| lip.eq_ignore_ascii_case(host)));

        let entry = grouped
            .entry(*port)
            .or_insert_with(|| (false, BTreeSet::new(), label));
        if is_lan {
            entry.0 = true;
        }
        entry.1.insert(host.clone());
    }

    let mut result: Vec<DevPortInfo> = grouped
        .into_iter()
        .map(|(port, (lan_accessible, _hosts, label))| {
            let (url, bind_addr) = if lan_accessible {
                let target_host = local_ipv4.unwrap_or("127.0.0.1");
                (
                    format!("http://{}:{}", target_host, port),
                    "0.0.0.0 (局域网可访问)".to_string(),
                )
            } else {
                (
                    format!("http://127.0.0.1:{}", port),
                    "127.0.0.1 (仅本机 · 需 --host)".to_string(),
                )
            };
            DevPortInfo {
                port,
                lan_accessible,
                bind_addr,
                label: label.to_string(),
                url,
            }
        })
        .collect();

    result.sort_by(|a, b| {
        b.lan_accessible
            .cmp(&a.lan_accessible)
            .then_with(|| a.port.cmp(&b.port))
    });
    result
}

#[cfg(target_os = "windows")]
fn collect_raw_listening_endpoints() -> Vec<(String, u16)> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;

    let Ok(out) = std::process::Command::new("netstat")
        .args(["-ano"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_listening_endpoints_netstat(&text)
}

#[cfg(target_os = "macos")]
fn collect_raw_listening_endpoints() -> Vec<(String, u16)> {
    let Ok(out) = std::process::Command::new("lsof")
        .args(["-nP", "-iTCP", "-sTCP:LISTEN"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_listening_endpoints_lsof(&text)
}

#[cfg(target_os = "linux")]
fn collect_raw_listening_endpoints() -> Vec<(String, u16)> {
    let Ok(out) = std::process::Command::new("ss").args(["-lnt"]).output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_listening_endpoints_ss(&text)
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
fn collect_raw_listening_endpoints() -> Vec<(String, u16)> {
    Vec::new()
}

pub fn collect_local_dev_ports(
    local_ipv4: Option<&str>,
    system_proxy: &SystemProxyInfo,
    detected_tools: &[DetectedProxyTool],
) -> Vec<DevPortInfo> {
    let mut excluded: BTreeSet<u16> = [
        7890, 7891, 7897, 6152, 6153, 1080, 10808, 10809, 2080, 2081, 9090, 9097,
    ]
    .into_iter()
    .collect();

    for url in [
        system_proxy.effective_url.as_deref(),
        system_proxy.http_proxy.as_deref(),
        system_proxy.https_proxy.as_deref(),
        system_proxy.socks_proxy.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(p) = extract_port_from_url(url) {
            excluded.insert(p);
        }
    }

    if detected_tools.iter().any(|t| t.category == "debugger") {
        excluded.insert(8888);
    }

    let endpoints = collect_raw_listening_endpoints();
    build_dev_ports_from_endpoints(&endpoints, local_ipv4, &excluded)
}

// ---------- IP Purity & Risk Intelligence (Short-Board Fuse + Scenario Verdict) ----------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct IpPureRaw {
    pub fraud_score: Option<u8>,
    pub is_residential: Option<bool>,
    pub is_broadcast: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct ProxyCheckRaw {
    pub risk: Option<u8>,
    pub is_proxy: bool,
    pub ip_type: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct IpQueryRaw {
    pub risk_score: Option<u8>,
    pub is_mobile: bool,
    pub is_vpn: bool,
    pub is_tor: bool,
    pub is_proxy: bool,
    pub is_datacenter: bool,
}

fn clamp_u8_score(v: f64) -> u8 {
    v.round().clamp(0.0, 100.0) as u8
}

pub(crate) fn synthesize_ip_purity(
    ip: &str,
    ippure: Option<IpPureRaw>,
    proxycheck: Option<ProxyCheckRaw>,
    ipquery: Option<IpQueryRaw>,
) -> Option<IpPurityInfo> {
    if ippure.is_none() && proxycheck.is_none() && ipquery.is_none() {
        return None;
    }

    let mut sources = Vec::new();
    let ippure_fraud_score = ippure.as_ref().and_then(|r| r.fraud_score);
    let proxycheck_risk = proxycheck.as_ref().and_then(|r| r.risk);
    let ipquery_risk_score = ipquery.as_ref().and_then(|r| r.risk_score);

    if ippure.is_some() {
        sources.push("IPPure".to_string());
    }
    if proxycheck.is_some() {
        sources.push("ProxyCheck".to_string());
    }
    if ipquery.is_some() {
        sources.push("IPQuery".to_string());
    }

    let is_residential = ippure.as_ref().and_then(|r| r.is_residential);
    let is_native = ippure
        .as_ref()
        .and_then(|r| r.is_broadcast)
        .map(|broadcast| !broadcast);
    let proxycheck_type = proxycheck.as_ref().and_then(|r| r.ip_type.as_deref());
    let is_proxy = proxycheck.as_ref().is_some_and(|r| r.is_proxy)
        || ipquery.as_ref().is_some_and(|r| r.is_proxy);
    let is_vpn = ipquery.as_ref().is_some_and(|r| r.is_vpn);
    let is_tor = ipquery.as_ref().is_some_and(|r| r.is_tor);
    let is_mobile = ipquery.as_ref().is_some_and(|r| r.is_mobile);
    let is_datacenter = ipquery.as_ref().is_some_and(|r| r.is_datacenter)
        || matches!(proxycheck_type, Some("Hosting"))
        || is_residential == Some(false);

    // Normalized weighted score across all 3 intelligence sources (IPPure 0.55, ProxyCheck 0.30, IPQuery 0.15)
    let mut weighted_sum = 0.0f64;
    let mut total_weight = 0.0f64;
    let mut peak_risk_score = 0u8;

    if let Some(a) = ippure_fraud_score {
        weighted_sum += 0.55 * (a as f64);
        total_weight += 0.55;
        peak_risk_score = peak_risk_score.max(a);
    }
    if let Some(b) = proxycheck_risk {
        weighted_sum += 0.30 * (b as f64);
        total_weight += 0.30;
        peak_risk_score = peak_risk_score.max(b);
    }
    if let Some(c) = ipquery_risk_score {
        weighted_sum += 0.15 * (c as f64);
        total_weight += 0.15;
        peak_risk_score = peak_risk_score.max(c);
    }

    let weighted = if total_weight > 0.0 {
        clamp_u8_score(weighted_sum / total_weight)
    } else {
        0
    };

    // Short-Board Fuse (木桶短板熔断): prevent clean secondary blacklists from masking extreme ASN/bot fraud
    let mut risk = weighted;
    if peak_risk_score >= 70 {
        let short_board = clamp_u8_score(0.75 * (peak_risk_score as f64) + 0.25 * (weighted as f64));
        risk = risk.max(short_board);
        if is_datacenter && ippure_fraud_score.unwrap_or(0) >= 70 {
            risk = risk.max(68);
        }
    } else if peak_risk_score >= 55 {
        let mild_fuse = clamp_u8_score(0.55 * (peak_risk_score as f64) + 0.45 * (weighted as f64));
        risk = risk.max(mild_fuse);
    }

    if is_tor {
        risk = risk.max(82);
    }
    if is_proxy {
        risk = risk.max(55);
    }
    if is_vpn {
        risk = risk.max(45);
    }
    risk = risk.min(100);
    let purity_score = 100u8.saturating_sub(risk);

    let (level, level_label) = if risk <= 15 {
        ("pure", "极纯净")
    } else if risk <= 35 {
        ("good", "较纯净")
    } else if risk <= 65 {
        ("moderate", "一般 / 轻度风险")
    } else {
        ("risky", "高风险 / 强风控易拦截")
    };

    let ip_type = if is_mobile {
        "移动网络"
    } else if is_residential == Some(true) || proxycheck_type == Some("Residential") {
        "住宅 IP"
    } else if proxycheck_type == Some("Business") {
        "商业宽带"
    } else if is_datacenter {
        "机房 / 数据中心"
    } else {
        "未知类型"
    };

    let mut risk_factors = Vec::new();
    if let Some(s) = ippure_fraud_score {
        if s >= 70 {
            risk_factors.push(format!("IPPure 欺诈分高达 {} (高机器流量/风控段)", s));
        } else if s >= 50 {
            risk_factors.push(format!("IPPure 欺诈分偏高 ({})", s));
        }
    }
    if let Some(s) = proxycheck_risk {
        if s >= 60 {
            risk_factors.push(format!("ProxyCheck 风险黑名单 ({})", s));
        }
    }
    if let Some(s) = ipquery_risk_score {
        if s >= 60 {
            risk_factors.push(format!("IPQuery 高风险标记 ({})", s));
        }
    }
    if is_datacenter {
        risk_factors.push("机房 / 数据中心 ASN".to_string());
    }
    if is_native == Some(false) {
        risk_factors.push("广播 IP (地区易漂移)".to_string());
    }
    if is_tor {
        risk_factors.push("Tor 出口节点".to_string());
    } else if is_proxy || is_vpn {
        risk_factors.push("公开代理 / VPN 特征已标记".to_string());
    }

    let (ai_risk_level, usage_verdict) = if is_tor || risk > 65 || peak_risk_score >= 70 {
        (
            "high".to_string(),
            "日常浏览可用 · Claude / ChatGPT / 社媒易弹盾或封号，建议切换".to_string(),
        )
    } else if (is_residential == Some(true) || is_mobile) && risk <= 25 {
        if is_native == Some(false) {
            (
                "safe".to_string(),
                "广播家宽 · AI 与社媒较友好，部分平台地区可能微漂".to_string(),
            )
        } else {
            (
                "safe".to_string(),
                "原生家宽 · Claude / ChatGPT / 海外社媒极佳".to_string(),
            )
        }
    } else if risk <= 35 && !is_datacenter {
        (
            "safe".to_string(),
            "纯净度良好 · 日常开发与 AI 服务均可稳定使用".to_string(),
        )
    } else if risk <= 35 && is_datacenter {
        (
            "caution".to_string(),
            "低风险机房节点 · 日常开发与 AI 对话可用，注册养号慎用".to_string(),
        )
    } else {
        (
            "caution".to_string(),
            "轻度风控节点 · 普通网页与开发正常，严格风控平台易出验证码".to_string(),
        )
    };

    Some(IpPurityInfo {
        ip: ip.to_string(),
        purity_score,
        risk_score: risk,
        peak_risk_score,
        level: level.to_string(),
        level_label: level_label.to_string(),
        ai_risk_level,
        usage_verdict,
        risk_factors,
        ip_type: ip_type.to_string(),
        is_native,
        is_residential,
        is_datacenter,
        is_proxy,
        is_vpn,
        is_tor,
        is_mobile,
        ippure_fraud_score,
        proxycheck_risk,
        ipquery_risk_score,
        sources,
    })
}

fn json_u8(v: Option<&Value>) -> Option<u8> {
    v.and_then(|x| x.as_u64().or_else(|| x.as_f64().map(|f| f.round() as u64)))
        .map(|n| n.min(100) as u8)
}

pub(crate) async fn fetch_ippure_full(client: &Client) -> Option<(GeoIpInfo, IpPureRaw)> {
    let start = Instant::now();
    let resp = client
        .get("https://my.ippure.com/v1/info")
        .timeout(Duration::from_millis(4200))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val = resp.json::<Value>().await.ok()?;
    let latency_ms = start.elapsed().as_millis() as u64;
    let ip = val.get("ip").and_then(|v| v.as_str()).map(|s| s.trim())?;
    if ip.is_empty() {
        return None;
    }
    let country = val
        .get("country")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let country_code = val
        .get("countryCode")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let flag = country_code
        .as_deref()
        .map(country_code_to_flag)
        .unwrap_or_else(|| "🌐".to_string());
    let region = val
        .get("region")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let city = val
        .get("city")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let org = val
        .get("asOrganization")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let asn = match val.get("asn") {
        Some(Value::Number(n)) => Some(format!("AS{}", n)),
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        _ => None,
    };
    let timezone = val
        .get("timezone")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let geo = GeoIpInfo {
        ip: ip.to_string(),
        country,
        country_code,
        flag,
        region,
        city,
        isp: org.clone(),
        org,
        asn,
        timezone,
        source: "ippure.com".to_string(),
        latency_ms,
    };
    let raw = IpPureRaw {
        fraud_score: json_u8(val.get("fraudScore")),
        is_residential: val.get("isResidential").and_then(|v| v.as_bool()),
        is_broadcast: val.get("isBroadcast").and_then(|v| v.as_bool()),
    };
    Some((geo, raw))
}

async fn fetch_ippure(client: &Client, expected_ip: &str) -> Option<IpPureRaw> {
    let (geo, raw) = fetch_ippure_full(client).await?;
    if geo.ip != expected_ip {
        return None;
    }
    Some(raw)
}

pub(crate) async fn fetch_proxycheck(client: &Client, ip: &str) -> Option<ProxyCheckRaw> {
    let url = format!("https://proxycheck.io/v2/{}?vpn=1&asn=1&risk=1", ip);
    let resp = client
        .get(&url)
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val = resp.json::<Value>().await.ok()?;
    let status = val.get("status").and_then(|v| v.as_str()).unwrap_or("");
    if status != "ok" && status != "warning" {
        return None;
    }
    let entry = val.get(ip)?;
    Some(ProxyCheckRaw {
        risk: json_u8(entry.get("risk")),
        is_proxy: entry
            .get("proxy")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("yes")),
        ip_type: entry
            .get("type")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
    })
}

pub(crate) async fn fetch_ipquery(client: &Client, ip: &str) -> Option<IpQueryRaw> {
    let url = format!("https://api.ipquery.io/{}", ip);
    let resp = client
        .get(&url)
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val = resp.json::<Value>().await.ok()?;
    let risk = val.get("risk")?;
    Some(IpQueryRaw {
        risk_score: json_u8(risk.get("risk_score")),
        is_mobile: risk
            .get("is_mobile")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        is_vpn: risk
            .get("is_vpn")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        is_tor: risk
            .get("is_tor")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        is_proxy: risk
            .get("is_proxy")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        is_datacenter: risk
            .get("is_datacenter")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    })
}

pub async fn fetch_ip_purity(client: &Client, ip: &str) -> Option<IpPurityInfo> {
    let (ippure, proxycheck, ipquery) = tokio::join!(
        fetch_ippure(client, ip),
        fetch_proxycheck(client, ip),
        fetch_ipquery(client, ip)
    );
    synthesize_ip_purity(ip, ippure, proxycheck, ipquery)
}

pub(crate) async fn fetch_ip_purity_with_pre_ippure(
    client: &Client,
    ip: &str,
    pre_ippure: Option<IpPureRaw>,
) -> Option<IpPurityInfo> {
    let (proxycheck, ipquery) =
        tokio::join!(fetch_proxycheck(client, ip), fetch_ipquery(client, ip));
    synthesize_ip_purity(ip, pre_ippure, proxycheck, ipquery)
}

// ---------- Node Quality & AI / Developer Unlock Matrix ----------

#[derive(Clone, Copy)]
enum ProbeKind {
    Generate204,
    GitHub,
    ChatGpt,
    Claude,
}

async fn probe_target(
    client: &Client,
    name: &str,
    url: &str,
    kind: ProbeKind,
    timeout_ms: u64,
) -> ProbeTargetResult {
    let start = Instant::now();
    let res = client
        .get(url)
        .timeout(Duration::from_millis(timeout_ms))
        .send()
        .await;

    match res {
        Ok(resp) => {
            let code = resp.status().as_u16();
            let latency = start.elapsed().as_millis() as u64;
            match kind {
                ProbeKind::Generate204 => {
                    let ok = code == 204 || resp.status().is_success();
                    let note = if ok {
                        format!("{} ms", latency)
                    } else {
                        format!("HTTP {}", code)
                    };
                    ProbeTargetResult {
                        name: name.to_string(),
                        ok,
                        status_code: Some(code),
                        latency_ms: Some(latency),
                        note,
                    }
                }
                ProbeKind::GitHub => {
                    let ok = resp.status().is_success();
                    let note = match code {
                        200..=299 => format!("{} ms", latency),
                        429 => "限流(429)".to_string(),
                        other => format!("HTTP {}", other),
                    };
                    ProbeTargetResult {
                        name: name.to_string(),
                        ok,
                        status_code: Some(code),
                        latency_ms: Some(latency),
                        note,
                    }
                }
                ProbeKind::ChatGpt => {
                    if resp.status().is_success() {
                        let body = resp.text().await.unwrap_or_default().to_ascii_lowercase();
                        let region_blocked = body.contains("unsupported_country")
                            || body.contains("cf-chl-bypass")
                            || body.contains("attention required! | cloudflare");
                        let ok = !region_blocked;
                        let note = if region_blocked {
                            "地区受限".to_string()
                        } else {
                            format!("解锁 · {}ms", latency)
                        };
                        ProbeTargetResult {
                            name: name.to_string(),
                            ok,
                            status_code: Some(code),
                            latency_ms: Some(latency),
                            note,
                        }
                    } else {
                        let note = match code {
                            403 => "风控受限(403)".to_string(),
                            429 => "限流(429)".to_string(),
                            other => format!("HTTP {}", other),
                        };
                        ProbeTargetResult {
                            name: name.to_string(),
                            ok: false,
                            status_code: Some(code),
                            latency_ms: Some(latency),
                            note,
                        }
                    }
                }
                ProbeKind::Claude => {
                    let ok = resp.status().is_success();
                    let note = match code {
                        200..=299 => format!("可连 · {}ms", latency),
                        403 => "盾拦截(403)".to_string(),
                        429 => "限流(429)".to_string(),
                        other => format!("HTTP {}", other),
                    };
                    ProbeTargetResult {
                        name: name.to_string(),
                        ok,
                        status_code: Some(code),
                        latency_ms: Some(latency),
                        note,
                    }
                }
            }
        }
        Err(_) => ProbeTargetResult {
            name: name.to_string(),
            ok: false,
            status_code: None,
            latency_ms: None,
            note: "不可达".to_string(),
        },
    }
}

pub fn grade_node_quality(probes: Vec<ProbeTargetResult>) -> NodeQualityInfo {
    let total_count = probes.len();
    let latencies: Vec<u64> = probes
        .iter()
        .filter(|p| p.ok)
        .filter_map(|p| p.latency_ms)
        .collect();
    let reachable_count = probes.iter().filter(|p| p.ok).count();
    let avg_latency_ms = if latencies.is_empty() {
        None
    } else {
        Some(latencies.iter().sum::<u64>() / latencies.len() as u64)
    };

    let (grade, grade_label) = match avg_latency_ms {
        None => ("poor", "不可达"),
        Some(avg) if reachable_count == total_count && avg <= 350 => ("excellent", "极佳"),
        Some(avg) if total_count > 0 && reachable_count * 4 >= total_count * 3 && avg <= 800 => {
            ("good", "良好")
        }
        Some(avg) if total_count > 0 && reachable_count * 2 >= total_count && avg <= 1600 => {
            ("fair", "一般")
        }
        _ => ("poor", "较差"),
    };

    let summary = match avg_latency_ms {
        Some(avg) => format!("{}/{} 可达 · 均延迟 {} ms", reachable_count, total_count, avg),
        None => format!("0/{} 可达", total_count),
    };

    NodeQualityInfo {
        grade: grade.to_string(),
        grade_label: grade_label.to_string(),
        avg_latency_ms,
        reachable_count,
        total_count,
        summary,
        probes,
    }
}

pub async fn measure_node_quality(client: &Client) -> NodeQualityInfo {
    let (google, github, chatgpt, claude, youtube, cloudflare) = tokio::join!(
        probe_target(
            client,
            "Google",
            "https://www.gstatic.com/generate_204",
            ProbeKind::Generate204,
            4500
        ),
        probe_target(
            client,
            "GitHub",
            "https://github.com/robots.txt",
            ProbeKind::GitHub,
            4800
        ),
        probe_target(
            client,
            "ChatGPT",
            "https://ios.chat.openai.com/public-api/mobile/server_status/v1",
            ProbeKind::ChatGpt,
            5200
        ),
        probe_target(
            client,
            "Claude",
            "https://claude.ai/favicon.ico",
            ProbeKind::Claude,
            5500
        ),
        probe_target(
            client,
            "YouTube",
            "https://www.youtube.com/generate_204",
            ProbeKind::Generate204,
            4500
        ),
        probe_target(
            client,
            "Cloudflare",
            "https://cp.cloudflare.com/generate_204",
            ProbeKind::Generate204,
            4500
        ),
    );
    grade_node_quality(vec![google, github, chatgpt, claude, youtube, cloudflare])
}

// ---------- Local DNS & Exit DNS / Leak Detection ----------

pub fn label_dns_ip(ip: &str) -> String {
    let trimmed = ip.trim();
    match trimmed {
        "100.100.100.100" => return "Tailscale MagicDNS".to_string(),
        "1.1.1.1" | "1.0.0.1" => return "Cloudflare".to_string(),
        "8.8.8.8" | "8.8.4.4" => return "Google".to_string(),
        "9.9.9.9" | "149.112.112.112" => return "Quad9".to_string(),
        "223.5.5.5" | "223.6.6.6" => return "阿里 DNS".to_string(),
        "119.29.29.29" | "182.254.116.116" => return "腾讯 DNSPod".to_string(),
        "114.114.114.114" | "114.114.115.115" => return "114 DNS".to_string(),
        "127.0.0.1" | "::1" => return "本机代理 DNS".to_string(),
        _ => {}
    }

    if let Ok(addr) = trimmed.parse::<IpAddr>() {
        match addr {
            IpAddr::V4(v4) => {
                let octets = v4.octets();
                if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) {
                    return "Clash / TUN Fake-IP".to_string();
                }
                if v4.is_loopback() {
                    return "本机代理 DNS".to_string();
                }
                if v4.is_private() {
                    return "内网 DNS".to_string();
                }
                return "公共 DNS".to_string();
            }
            IpAddr::V6(v6) => {
                if v6.is_loopback() {
                    return "本机代理 DNS".to_string();
                }
                let seg0 = v6.segments()[0];
                if (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80 {
                    return "内网 DNS".to_string();
                }
                return "公共 DNS".to_string();
            }
        }
    }

    "公共 DNS".to_string()
}

pub fn parse_scutil_dns(output: &str) -> Vec<LocalDnsServer> {
    let mut servers = Vec::new();
    let mut seen = BTreeSet::new();
    let mut in_block = false;
    let mut block_has_domain = false;
    let mut block_is_mdns = false;
    let mut block_servers: Vec<String> = Vec::new();
    let mut block_iface: Option<String> = None;

    let flush = |servers: &mut Vec<LocalDnsServer>,
                 seen: &mut BTreeSet<String>,
                 has_domain: bool,
                 is_mdns: bool,
                 b_servers: &mut Vec<String>,
                 b_iface: &mut Option<String>| {
        if !b_servers.is_empty() && !is_mdns && !has_domain {
            for ip in b_servers.drain(..) {
                if seen.insert(ip.clone()) {
                    servers.push(LocalDnsServer {
                        label: label_dns_ip(&ip),
                        ip,
                        interface: b_iface.clone(),
                    });
                }
            }
        } else {
            b_servers.clear();
        }
        *b_iface = None;
    };

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("resolver #") {
            if in_block {
                flush(
                    &mut servers,
                    &mut seen,
                    block_has_domain,
                    block_is_mdns,
                    &mut block_servers,
                    &mut block_iface,
                );
            }
            in_block = true;
            block_has_domain = false;
            block_is_mdns = false;
            continue;
        }
        if !in_block {
            continue;
        }
        if trimmed.starts_with("nameserver[") {
            if let Some((_, ip)) = trimmed.split_once(':') {
                let ip = ip.trim();
                if ip.parse::<IpAddr>().is_ok() {
                    block_servers.push(ip.to_string());
                }
            }
        } else if trimmed.starts_with("domain") {
            block_has_domain = true;
        } else if trimmed.starts_with("options") && trimmed.contains("mdns") {
            block_is_mdns = true;
        } else if trimmed.starts_with("if_index") {
            if let (Some(l), Some(r)) = (trimmed.find('('), trimmed.find(')')) {
                if r > l + 1 {
                    block_iface = Some(trimmed[l + 1..r].to_string());
                }
            }
        }
    }
    if in_block {
        flush(
            &mut servers,
            &mut seen,
            block_has_domain,
            block_is_mdns,
            &mut block_servers,
            &mut block_iface,
        );
    }

    servers
}

#[cfg(target_os = "macos")]
pub fn collect_local_dns() -> Vec<LocalDnsServer> {
    let Ok(out) = std::process::Command::new("scutil")
        .arg("--dns")
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_scutil_dns(&text)
}

#[cfg(target_os = "windows")]
pub fn collect_local_dns() -> Vec<LocalDnsServer> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;

    let Ok(out) = std::process::Command::new("netsh")
        .args(["interface", "ip", "show", "dnsservers"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut servers = Vec::new();
    let mut seen = BTreeSet::new();
    for line in text.lines() {
        for token in line.split_whitespace() {
            let candidate = token.trim_matches(|c: char| c == ',' || c == ';');
            if candidate.parse::<IpAddr>().is_ok() && seen.insert(candidate.to_string()) {
                servers.push(LocalDnsServer {
                    label: label_dns_ip(candidate),
                    ip: candidate.to_string(),
                    interface: None,
                });
            }
        }
    }
    servers
}

#[cfg(target_os = "linux")]
pub fn collect_local_dns() -> Vec<LocalDnsServer> {
    let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };
    let mut servers = Vec::new();
    let mut seen = BTreeSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("nameserver") {
            let ip = rest.trim();
            if ip.parse::<IpAddr>().is_ok() && seen.insert(ip.to_string()) {
                servers.push(LocalDnsServer {
                    label: label_dns_ip(ip),
                    ip: ip.to_string(),
                    interface: None,
                });
            }
        }
    }
    servers
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub fn collect_local_dns() -> Vec<LocalDnsServer> {
    Vec::new()
}

pub async fn fetch_dns_exit(client: &Client) -> Result<ExitDnsInfo, String> {
    let urls = ["https://edns.ip-api.com/json", "http://edns.ip-api.com/json"];
    let mut last_err = String::new();

    for url in urls {
        let start = Instant::now();
        match client
            .get(url)
            .timeout(Duration::from_secs(5))
            .send()
            .await
        {
            Ok(resp) => {
                if !resp.status().is_success() {
                    last_err = format!("HTTP {}", resp.status());
                    continue;
                }
                match resp.json::<Value>().await {
                    Ok(val) => {
                        let dns = match val.get("dns") {
                            Some(d) => d,
                            None => {
                                last_err = "缺少 dns 字段".to_string();
                                continue;
                            }
                        };
                        let ip = match dns.get("ip").and_then(|v| v.as_str()) {
                            Some(s) if !s.trim().is_empty() => s.trim().to_string(),
                            _ => {
                                last_err = "缺少 dns.ip".to_string();
                                continue;
                            }
                        };
                        let geo = dns
                            .get("geo")
                            .and_then(|v| v.as_str())
                            .unwrap_or("未知位置")
                            .trim()
                            .to_string();
                        let edns_ip = val
                            .get("edns")
                            .and_then(|e| e.get("ip"))
                            .and_then(|v| v.as_str())
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty());
                        let edns_geo = val
                            .get("edns")
                            .and_then(|e| e.get("geo"))
                            .and_then(|v| v.as_str())
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty());

                        return Ok(ExitDnsInfo {
                            ip,
                            geo,
                            edns_ip,
                            edns_geo,
                            latency_ms: start.elapsed().as_millis() as u64,
                        });
                    }
                    Err(e) => last_err = format!("解析失败: {}", e),
                }
            }
            Err(e) => last_err = format!("请求失败: {}", e),
        }
    }

    Err(if last_err.is_empty() {
        "DNS 出口探测失败".to_string()
    } else {
        last_err
    })
}

fn is_china_geo(geo: &str) -> bool {
    let lower = geo.to_ascii_lowercase();
    const KEYWORDS: &[&str] = &[
        "china",
        "中国",
        "chinatelecom",
        "china unicom",
        "china mobile",
        "cernet",
        "chinanet",
    ];
    KEYWORDS.iter().any(|kw| lower.contains(kw))
}

pub fn classify_dns_leak(
    proxy_status: &str,
    proxy_country_code: Option<&str>,
    exit_dns: Option<&ExitDnsInfo>,
) -> (String, String, String) {
    if proxy_status == "direct" {
        return (
            "direct".to_string(),
            "直连 DNS".to_string(),
            "当前未使用代理，走本地默认 DNS 解析".to_string(),
        );
    }

    let Some(dns) = exit_dns else {
        return (
            "unknown".to_string(),
            "未获取到 DNS 出口".to_string(),
            "DNS 出口探测超时或不可达".to_string(),
        );
    };

    if proxy_country_code != Some("CN") && is_china_geo(&dns.geo) {
        return (
            "leaked".to_string(),
            "疑似 DNS 泄漏".to_string(),
            "代理出口在海外，但 DNS 请求仍由国内运营商解析".to_string(),
        );
    }

    (
        "safe".to_string(),
        "无 DNS 泄漏".to_string(),
        "DNS 解析经由海外 / 代理通道，未泄漏至本地运营商".to_string(),
    )
}

// ---------- Public IPv6 Detection ----------

pub fn parse_ipv6_ipify_json(val: &Value, latency_ms: u64) -> Option<GeoIpInfo> {
    let raw = val.get("ip").and_then(|v| v.as_str())?.trim();
    if raw.parse::<Ipv6Addr>().is_err() {
        return None;
    }
    Some(GeoIpInfo {
        ip: raw.to_string(),
        country: None,
        country_code: None,
        flag: "🌐".to_string(),
        region: None,
        city: None,
        isp: None,
        org: None,
        asn: None,
        timezone: None,
        source: "ipify".to_string(),
        latency_ms,
    })
}

pub fn parse_ipv6_plain_text(text: &str, source: &str, latency_ms: u64) -> Option<GeoIpInfo> {
    let raw = text.trim();
    if raw.parse::<Ipv6Addr>().is_err() {
        return None;
    }
    Some(GeoIpInfo {
        ip: raw.to_string(),
        country: None,
        country_code: None,
        flag: "🌐".to_string(),
        region: None,
        city: None,
        isp: None,
        org: None,
        asn: None,
        timezone: None,
        source: source.to_string(),
        latency_ms,
    })
}

async fn probe_single_ipv6(client: &Client) -> Option<GeoIpInfo> {
    let start = Instant::now();
    if let Ok(resp) = client
        .get("https://api-ipv6.ip.sb/geoip")
        .timeout(Duration::from_millis(3500))
        .send()
        .await
    {
        if resp.status().is_success() {
            if let Ok(val) = resp.json::<Value>().await {
                if let Ok(info) = parse_ipsb_json(&val, start.elapsed().as_millis() as u64) {
                    if info.ip.parse::<Ipv6Addr>().is_ok() {
                        return Some(info);
                    }
                }
            }
        }
    }

    let start = Instant::now();
    if let Ok(resp) = client
        .get("https://api6.ipify.org?format=json")
        .timeout(Duration::from_millis(3500))
        .send()
        .await
    {
        if resp.status().is_success() {
            if let Ok(val) = resp.json::<Value>().await {
                if let Some(info) = parse_ipv6_ipify_json(&val, start.elapsed().as_millis() as u64)
                {
                    return Some(info);
                }
            }
        }
    }

    let start = Instant::now();
    if let Ok(resp) = client
        .get("https://v6.ident.me")
        .timeout(Duration::from_millis(3500))
        .send()
        .await
    {
        if resp.status().is_success() {
            if let Ok(text) = resp.text().await {
                if let Some(info) =
                    parse_ipv6_plain_text(&text, "ident.me", start.elapsed().as_millis() as u64)
                {
                    return Some(info);
                }
            }
        }
    }

    None
}

pub async fn fetch_public_ipv6(direct_client: &Client, global_client: &Client) -> PublicIpv6Info {
    let (direct, proxy) = tokio::join!(
        probe_single_ipv6(direct_client),
        probe_single_ipv6(global_client)
    );
    let supported = direct.is_some() || proxy.is_some();
    let note = match (&direct, &proxy) {
        (Some(d), Some(p)) if d.ip != p.ip => "IPv6 可用（代理与直连出口不同）".to_string(),
        (Some(_), _) | (_, Some(_)) => "公网 IPv6 连通正常".to_string(),
        (None, None) => "当前网络或代理未开启公网 IPv6".to_string(),
    };
    PublicIpv6Info {
        supported,
        direct,
        proxy,
        note,
    }
}

// ---------- Google / YouTube Region & "Sent to China" Detection ----------

fn extract_quoted_cc(haystack: &str, key_prefix: &str) -> Option<String> {
    let mut rest = haystack;
    while let Some(pos) = rest.find(key_prefix) {
        let after = &rest[pos + key_prefix.len()..];
        let bytes = after.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1].is_ascii_alphabetic()
            && bytes[2] == b'"'
        {
            return Some(format!(
                "{}{}",
                (bytes[0] as char).to_ascii_uppercase(),
                (bytes[1] as char).to_ascii_uppercase()
            ));
        }
        rest = after;
    }
    None
}

fn normalize_cc(raw: &str) -> Option<String> {
    if raw.len() != 2 || !raw.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let upper = raw.to_ascii_uppercase();
    if upper == "UK" {
        Some("GB".to_string())
    } else {
        Some(upper)
    }
}

pub fn parse_youtube_region(html: &str) -> (Option<String>, bool) {
    let gl = extract_quoted_cc(html, "\"INNERTUBE_CONTEXT_GL\":\"")
        .or_else(|| extract_quoted_cc(html, "\"GL\":\""))
        .or_else(|| extract_quoted_cc(html, "\"countryCode\":\""));
    let blocked = html
        .to_ascii_lowercase()
        .contains("youtube premium is not available in your country");
    (gl, blocked)
}

pub fn parse_google_home_country(html: &str, final_url: &str) -> Option<String> {
    let final_lower = final_url.to_ascii_lowercase();
    if final_lower.contains("://www.google.cn") || final_lower.contains("://google.cn") {
        return Some("CN".to_string());
    }
    let html_lower = html.to_ascii_lowercase();
    if html_lower.contains("https://www.google.cn/") || html_lower.contains("http://www.google.cn/")
    {
        return Some("CN".to_string());
    }

    let mut rest = html_lower.as_str();
    while let Some(pos) = rest.find("/intl/") {
        let after = &rest[pos + 6..];
        if let Some(slash_pos) = after.find("/ads") {
            let segment = &after[..slash_pos];
            if segment.len() <= 16 {
                if let Some((_, cc_part)) = segment.rsplit_once('_') {
                    if let Some(cc) = normalize_cc(cc_part) {
                        return Some(cc);
                    }
                }
            }
        }
        rest = after;
    }

    for marker in ["https://www.google.com.", "https://www.google.co."] {
        let mut s = html_lower.as_str();
        while let Some(pos) = s.find(marker) {
            let after = &s[pos + marker.len()..];
            if after.len() >= 8 && after[2..].starts_with("/intl/") {
                if let Some(cc) = normalize_cc(&after[..2]) {
                    return Some(cc);
                }
            }
            s = after;
        }
    }

    None
}

pub fn classify_google_region(
    proxy_country_code: Option<&str>,
    youtube_gl: Option<String>,
    google_home_country: Option<String>,
    youtube_premium_blocked: bool,
    latency_ms: Option<u64>,
) -> GoogleRegionInfo {
    let detected_cn =
        youtube_gl.as_deref() == Some("CN") || google_home_country.as_deref() == Some("CN");
    let google_country = if detected_cn {
        Some("CN".to_string())
    } else {
        youtube_gl.clone().or_else(|| google_home_country.clone())
    };
    let google_flag = google_country
        .as_deref()
        .map(country_code_to_flag)
        .unwrap_or_else(|| "🌐".to_string());

    let Some(g_cc) = google_country.as_deref() else {
        return GoogleRegionInfo {
            status: "unknown".to_string(),
            label: "未获取到 Google 定位".to_string(),
            detail: "Google / YouTube 地区探测超时或受限".to_string(),
            google_country: None,
            google_flag,
            youtube_gl,
            google_home_country,
            youtube_premium_blocked,
            latency_ms,
        };
    };

    if g_cc == "CN" && proxy_country_code.is_some_and(|c| !c.eq_ignore_ascii_case("CN")) {
        let p_cc = proxy_country_code.unwrap_or("").to_ascii_uppercase();
        return GoogleRegionInfo {
            status: "sent_to_cn".to_string(),
            label: "疑似已送中 (Google: CN)".to_string(),
            detail: format!("节点 IP 位于 {}，但 Google 服务被定位为中国大陆 (CN)", p_cc),
            google_country,
            google_flag,
            youtube_gl,
            google_home_country,
            youtube_premium_blocked,
            latency_ms,
        };
    }

    if proxy_country_code.is_some_and(|c| !c.eq_ignore_ascii_case(g_cc)) {
        let p_cc = proxy_country_code.unwrap_or("").to_ascii_uppercase();
        return GoogleRegionInfo {
            status: "mismatch".to_string(),
            label: format!("Google 定位漂移 ({})", g_cc),
            detail: format!("节点 IP 位于 {}，Google 服务判定地区为 {}", p_cc, g_cc),
            google_country,
            google_flag,
            youtube_gl,
            google_home_country,
            youtube_premium_blocked,
            latency_ms,
        };
    }

    let detail = if youtube_premium_blocked {
        format!("Google 判定地区 {}（该地区不支持 YouTube Premium）", g_cc)
    } else {
        format!("Google / YouTube 判定地区与出口一致 ({})", g_cc)
    };
    GoogleRegionInfo {
        status: "normal".to_string(),
        label: format!("Google 定位正常 ({})", g_cc),
        detail,
        google_country,
        google_flag,
        youtube_gl,
        google_home_country,
        youtube_premium_blocked,
        latency_ms,
    }
}

async fn fetch_youtube_region_probe(client: &Client) -> (Option<String>, bool, Option<u64>) {
    let start = Instant::now();
    let Ok(mut resp) = client
        .get("https://www.youtube.com/premium")
        .header("Accept-Language", "en-US,en;q=0.9")
        .timeout(Duration::from_secs(5))
        .send()
        .await
    else {
        return (None, false, None);
    };
    if !resp.status().is_success() {
        return (None, false, Some(start.elapsed().as_millis() as u64));
    }

    let max_bytes = 512 * 1024;
    let mut buf: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut found_gl: Option<String> = None;
    let mut blocked = false;

    while let Ok(Some(chunk)) = resp.chunk().await {
        buf.extend_from_slice(&chunk);
        let text = String::from_utf8_lossy(&buf);
        let (gl, is_blocked) = parse_youtube_region(&text);
        if gl.is_some() {
            found_gl = gl;
        }
        if is_blocked {
            blocked = true;
        }
        if found_gl.is_some() && (blocked || buf.len() >= 196 * 1024) {
            break;
        }
        if buf.len() >= max_bytes {
            break;
        }
    }

    (found_gl, blocked, Some(start.elapsed().as_millis() as u64))
}

async fn fetch_google_home_probe(client: &Client) -> (Option<String>, Option<u64>) {
    let start = Instant::now();
    let Ok(mut resp) = client
        .get("https://www.google.com/")
        .header("Accept-Language", "en-US,en;q=0.9")
        .timeout(Duration::from_secs(5))
        .send()
        .await
    else {
        return (None, None);
    };
    if !resp.status().is_success() {
        return (None, Some(start.elapsed().as_millis() as u64));
    }
    let final_url = resp.url().to_string();

    let max_bytes = 256 * 1024;
    let mut buf: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut found_cc: Option<String> = None;

    while let Ok(Some(chunk)) = resp.chunk().await {
        buf.extend_from_slice(&chunk);
        let text = String::from_utf8_lossy(&buf);
        if let Some(cc) = parse_google_home_country(&text, &final_url) {
            found_cc = Some(cc);
            break;
        }
        if buf.len() >= max_bytes {
            break;
        }
    }

    if found_cc.is_none() {
        let text = String::from_utf8_lossy(&buf);
        found_cc = parse_google_home_country(&text, &final_url);
    }

    (found_cc, Some(start.elapsed().as_millis() as u64))
}

pub async fn fetch_google_region_raw(
    client: &Client,
) -> (Option<String>, Option<String>, bool, Option<u64>) {
    let ((yt_gl, yt_blocked, yt_ms), (g_home_cc, g_ms)) = tokio::join!(
        fetch_youtube_region_probe(client),
        fetch_google_home_probe(client)
    );
    let latency_ms = match (yt_ms, g_ms) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    (yt_gl, g_home_cc, yt_blocked, latency_ms)
}

#[allow(dead_code)]
fn _unused_ipv4_ref(_: Ipv4Addr) {}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_match_proxy_tools_and_ignore_sparkle() {
        let names = vec![
            "clash-verge".to_string(),
            "verge-mihomo".to_string(),
            "clash-verge-service".to_string(),
            "tailscale".to_string(),
            "autoupdate".to_string(),
            "updater".to_string(),
            "sparkle".to_string(),
            "proxyman".to_string(),
        ];
        let tools = match_proxy_tools_from_names(&names, Some("http://127.0.0.1:7897"));
        assert_eq!(tools.len(), 3);
        assert_eq!(tools[0].name, "Clash Verge");
        assert_eq!(tools[0].category, "proxy");
        assert_eq!(tools[0].core.as_deref(), Some("Mihomo"));
        assert_eq!(tools[0].via, "process");

        assert_eq!(tools[1].name, "Tailscale");
        assert_eq!(tools[1].category, "vpn");

        assert_eq!(tools[2].name, "Proxyman");
        assert_eq!(tools[2].category, "debugger");

        let fallback = match_proxy_tools_from_names(&[], Some("http://127.0.0.1:7890"));
        assert_eq!(fallback.len(), 1);
        assert_eq!(fallback[0].name, "Clash (端口推断)");
        assert_eq!(fallback[0].via, "port");
    }

    #[test]
    fn test_parse_dev_ports_and_lan_accessibility() {
        let netstat_sample = r#"
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:5173           0.0.0.0:0              LISTENING       1234
  TCP    127.0.0.1:3000         0.0.0.0:0              LISTENING       2345
  TCP    [::1]:3000             [::]:0                 LISTENING       2345
  TCP    [::]:8080              [::]:0                 LISTENING       3456
  TCP    127.0.0.1:6864         0.0.0.0:0              LISTENING       9999
"#;
        let eps = parse_listening_endpoints_netstat(netstat_sample);
        let mut excluded = BTreeSet::new();
        excluded.insert(6864);
        let ports = build_dev_ports_from_endpoints(&eps, Some("192.168.1.25"), &excluded);
        assert_eq!(ports.len(), 3);

        // LAN accessible ports come first (5173, 8080), followed by localhost-only (3000)
        assert_eq!(ports[0].port, 5173);
        assert!(ports[0].lan_accessible);
        assert_eq!(ports[0].label, "Vite");
        assert_eq!(ports[0].url, "http://192.168.1.25:5173");

        assert_eq!(ports[1].port, 8080);
        assert!(ports[1].lan_accessible);
        assert_eq!(ports[1].url, "http://192.168.1.25:8080");

        assert_eq!(ports[2].port, 3000);
        assert!(!ports[2].lan_accessible);
        assert_eq!(ports[2].url, "http://127.0.0.1:3000");

        let lsof_sample =
            "node 101 user 22u IPv4 0x11 0t0 TCP *:5174 (LISTEN)\nnode 102 user 23u IPv4 0x12 0t0 TCP 127.0.0.1:4321 (LISTEN)\n";
        let lsof_eps = parse_listening_endpoints_lsof(lsof_sample);
        assert_eq!(lsof_eps.len(), 2);

        let ss_sample = "LISTEN 0 511 0.0.0.0:4173 0.0.0.0:*\nLISTEN 0 511 [::1]:6006 [::]:*\n";
        let ss_eps = parse_listening_endpoints_ss(ss_sample);
        assert_eq!(ss_eps.len(), 2);
    }

    #[test]
    fn test_parse_scutil_dns() {
        let sample = r#"
DNS configuration

resolver #1
  nameserver[0] : 172.31.21.22
  nameserver[1] : 198.18.0.2
  nameserver[2] : 1.1.1.1
  if_index : 13 (en0)
  flags    : Request A records

resolver #2
  domain   : local
  options  : mdns
  nameserver[0] : 224.0.0.251

resolver #3
  domain   : example.com
  nameserver[0] : 8.8.8.8
"#;
        let servers = parse_scutil_dns(sample);
        assert_eq!(servers.len(), 3);
        assert_eq!(servers[0].ip, "172.31.21.22");
        assert_eq!(servers[0].label, "内网 DNS");
        assert_eq!(servers[0].interface.as_deref(), Some("en0"));
        assert_eq!(servers[1].ip, "198.18.0.2");
        assert_eq!(servers[1].label, "Clash / TUN Fake-IP");
        assert_eq!(servers[2].ip, "1.1.1.1");
        assert_eq!(servers[2].label, "Cloudflare");
    }

    #[test]
    fn test_synthesize_ip_purity_short_board_and_scenarios() {
        // Case 1: High-fraud datacenter IP (like 154.12.38.247: IPPure 71, ProxyCheck 33, IPQuery 0)
        // Must trigger Short-Board Fuse instead of diluting to "moderate"!
        let dirty_dc = synthesize_ip_purity(
            "154.12.38.247",
            Some(IpPureRaw {
                fraud_score: Some(71),
                is_residential: Some(false),
                is_broadcast: Some(false),
            }),
            Some(ProxyCheckRaw {
                risk: Some(33),
                is_proxy: false,
                ip_type: Some("Hosting".to_string()),
            }),
            Some(IpQueryRaw {
                risk_score: Some(0),
                is_datacenter: true,
                ..Default::default()
            }),
        )
        .unwrap();

        assert_eq!(dirty_dc.peak_risk_score, 71);
        assert!(dirty_dc.risk_score >= 68);
        assert_eq!(dirty_dc.level, "risky");
        assert_eq!(dirty_dc.ai_risk_level, "high");
        assert_eq!(dirty_dc.ip_type, "机房 / 数据中心");
        assert_eq!(dirty_dc.is_native, Some(true));
        assert_eq!(dirty_dc.sources, vec!["IPPure", "ProxyCheck", "IPQuery"]);

        // Case 2: Clean native residential IP
        let clean_res = synthesize_ip_purity(
            "73.15.20.10",
            Some(IpPureRaw {
                fraud_score: Some(8),
                is_residential: Some(true),
                is_broadcast: Some(false),
            }),
            Some(ProxyCheckRaw {
                risk: Some(0),
                is_proxy: false,
                ip_type: Some("Residential".to_string()),
            }),
            Some(IpQueryRaw {
                risk_score: Some(0),
                ..Default::default()
            }),
        )
        .unwrap();
        assert!(clean_res.risk_score <= 10);
        assert_eq!(clean_res.level, "pure");
        assert_eq!(clean_res.ai_risk_level, "safe");
        assert_eq!(clean_res.ip_type, "住宅 IP");

        // Case 3: Safety floor for Tor
        let tor = synthesize_ip_purity(
            "1.2.3.4",
            None,
            None,
            Some(IpQueryRaw {
                risk_score: Some(10),
                is_tor: true,
                ..Default::default()
            }),
        )
        .unwrap();
        assert_eq!(tor.risk_score, 82);
        assert_eq!(tor.purity_score, 18);
        assert_eq!(tor.level, "risky");
        assert_eq!(tor.ai_risk_level, "high");
    }

    #[test]
    fn test_grade_node_quality() {
        let probes = vec![
            ProbeTargetResult {
                name: "Google".to_string(),
                ok: true,
                status_code: Some(204),
                latency_ms: Some(150),
                note: "150 ms".to_string(),
            },
            ProbeTargetResult {
                name: "GitHub".to_string(),
                ok: true,
                status_code: Some(200),
                latency_ms: Some(180),
                note: "180 ms".to_string(),
            },
            ProbeTargetResult {
                name: "ChatGPT".to_string(),
                ok: true,
                status_code: Some(200),
                latency_ms: Some(200),
                note: "解锁 · 200ms".to_string(),
            },
            ProbeTargetResult {
                name: "Claude".to_string(),
                ok: true,
                status_code: Some(200),
                latency_ms: Some(210),
                note: "可连 · 210ms".to_string(),
            },
            ProbeTargetResult {
                name: "YouTube".to_string(),
                ok: true,
                status_code: Some(204),
                latency_ms: Some(230),
                note: "230 ms".to_string(),
            },
            ProbeTargetResult {
                name: "Cloudflare".to_string(),
                ok: true,
                status_code: Some(204),
                latency_ms: Some(230),
                note: "230 ms".to_string(),
            },
        ];
        let q = grade_node_quality(probes);
        assert_eq!(q.grade, "excellent");
        assert_eq!(q.avg_latency_ms, Some(200));
        assert_eq!(q.reachable_count, 6);

        let down = grade_node_quality(vec![ProbeTargetResult {
            name: "Google".to_string(),
            ok: false,
            status_code: None,
            latency_ms: None,
            note: "不可达".to_string(),
        }]);
        assert_eq!(down.grade, "poor");
        assert_eq!(down.grade_label, "不可达");
        assert_eq!(down.avg_latency_ms, None);
    }

    #[test]
    fn test_classify_dns_leak() {
        let cn_dns = ExitDnsInfo {
            ip: "113.57.1.1".to_string(),
            geo: "China - China Unicom".to_string(),
            edns_ip: None,
            edns_geo: None,
            latency_ms: 40,
        };
        let sg_dns = ExitDnsInfo {
            ip: "104.23.177.88".to_string(),
            geo: "Singapore - Cloudflare, Inc.".to_string(),
            edns_ip: None,
            edns_geo: None,
            latency_ms: 120,
        };

        assert_eq!(
            classify_dns_leak("direct", Some("CN"), Some(&cn_dns)).0,
            "direct"
        );
        assert_eq!(
            classify_dns_leak("tun_or_vpn", Some("SG"), Some(&cn_dns)).0,
            "leaked"
        );
        assert_eq!(
            classify_dns_leak("tun_or_vpn", Some("SG"), Some(&sg_dns)).0,
            "safe"
        );
        assert_eq!(classify_dns_leak("system_proxy", Some("SG"), None).0, "unknown");
    }

    #[test]
    fn test_parse_ipv6_plain_and_json() {
        let j = json!({"ip": "2408:824e:1234::1"});
        let parsed = parse_ipv6_ipify_json(&j, 88).unwrap();
        assert_eq!(parsed.ip, "2408:824e:1234::1");
        assert_eq!(parsed.source, "ipify");

        let plain = parse_ipv6_plain_text("  2001:db8::1 \n", "ident.me", 66).unwrap();
        assert_eq!(plain.ip, "2001:db8::1");
        assert_eq!(plain.source, "ident.me");

        assert!(parse_ipv6_plain_text("1.2.3.4", "ident.me", 10).is_none());
        assert!(parse_ipv6_ipify_json(&json!({"ip": "1.2.3.4"}), 10).is_none());
    }

    #[test]
    fn test_parse_youtube_and_google_home_region() {
        let yt_sg = r#"{"INNERTUBE_CONTEXT_GL":"SG","GL":"SG"}"#;
        assert_eq!(parse_youtube_region(yt_sg), (Some("SG".to_string()), false));

        let yt_cn_blocked =
            r#"{"countryCode":"CN"} YouTube Premium is not available in your country"#;
        assert_eq!(
            parse_youtube_region(yt_cn_blocked),
            (Some("CN".to_string()), true)
        );
    }

    #[test]
    fn test_classify_google_region_sent_to_cn_and_mismatch() {
        let sent = classify_google_region(
            Some("US"),
            Some("CN".to_string()),
            Some("US".to_string()),
            true,
            Some(320),
        );
        assert_eq!(sent.status, "sent_to_cn");
        assert_eq!(sent.google_country.as_deref(), Some("CN"));
        assert_eq!(sent.google_flag, "🇨🇳");

        let drift = classify_google_region(
            Some("US"),
            Some("SG".to_string()),
            Some("SG".to_string()),
            false,
            Some(280),
        );
        assert_eq!(drift.status, "mismatch");
        assert_eq!(drift.google_country.as_deref(), Some("SG"));

        let ok_sg = classify_google_region(
            Some("SG"),
            Some("SG".to_string()),
            Some("SG".to_string()),
            false,
            Some(190),
        );
        assert_eq!(ok_sg.status, "normal");

        let ok_cn = classify_google_region(
            Some("CN"),
            Some("CN".to_string()),
            Some("CN".to_string()),
            true,
            Some(210),
        );
        assert_eq!(ok_cn.status, "normal");
    }
}
