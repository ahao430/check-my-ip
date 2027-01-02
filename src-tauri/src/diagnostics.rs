use crate::ip::{country_code_to_flag, parse_ipsb_json, GeoIpInfo, SystemProxyInfo};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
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
pub struct IpPurityInfo {
    pub ip: String,
    pub purity_score: u8,
    pub risk_score: u8,
    /// One of: "pure" | "good" | "moderate" | "risky"
    pub level: String,
    pub level_label: String,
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
        "clash-party" => Some(("Clash Party", "proxy", None)),
        "flclash" => Some(("FlClash", "proxy", None)),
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

fn extract_port_from_url(url: &str) -> Option<u16> {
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

// ---------- IP Purity & Risk Intelligence ----------

#[derive(Debug, Default)]
struct IpPureRaw {
    fraud_score: Option<u8>,
    is_residential: Option<bool>,
    is_broadcast: Option<bool>,
}

#[derive(Debug, Default)]
struct ProxyCheckRaw {
    risk: Option<u8>,
    is_proxy: bool,
    ip_type: Option<String>,
}

#[derive(Debug, Default)]
struct IpQueryRaw {
    risk_score: Option<u8>,
    is_mobile: bool,
    is_vpn: bool,
    is_tor: bool,
    is_proxy: bool,
    is_datacenter: bool,
}

fn clamp_u8_score(v: f64) -> u8 {
    v.round().clamp(0.0, 100.0) as u8
}

fn synthesize_ip_purity(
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

    let mut risk = match (ippure_fraud_score, proxycheck_risk, ipquery_risk_score) {
        (Some(a), Some(b), _) => clamp_u8_score(0.6 * a as f64 + 0.4 * b as f64),
        (Some(a), None, _) => a.min(100),
        (None, Some(b), _) => b.min(100),
        (None, None, Some(c)) => c.min(100),
        (None, None, None) => 0,
    };

    if is_tor {
        risk = risk.max(80);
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
        ("risky", "高风险 / 脏 IP")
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

    Some(IpPurityInfo {
        ip: ip.to_string(),
        purity_score,
        risk_score: risk,
        level: level.to_string(),
        level_label: level_label.to_string(),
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

async fn fetch_ippure(client: &Client, expected_ip: &str) -> Option<IpPureRaw> {
    let resp = client
        .get("https://my.ippure.com/v1/info")
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val = resp.json::<Value>().await.ok()?;
    let resp_ip = val.get("ip").and_then(|v| v.as_str()).map(|s| s.trim())?;
    if resp_ip != expected_ip {
        return None;
    }
    Some(IpPureRaw {
        fraud_score: json_u8(val.get("fraudScore")),
        is_residential: val.get("isResidential").and_then(|v| v.as_bool()),
        is_broadcast: val.get("isBroadcast").and_then(|v| v.as_bool()),
    })
}

async fn fetch_proxycheck(client: &Client, ip: &str) -> Option<ProxyCheckRaw> {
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

async fn fetch_ipquery(client: &Client, ip: &str) -> Option<IpQueryRaw> {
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

// ---------- Node Quality Benchmarks ----------

async fn probe_target(
    client: &Client,
    name: &str,
    url: &str,
    is_chatgpt: bool,
) -> ProbeTargetResult {
    if !is_chatgpt {
        // Request #1 warms up the proxy CONNECT tunnel & TLS handshake.
        let warm_start = Instant::now();
        let res1 = client
            .get(url)
            .timeout(Duration::from_millis(4500))
            .send()
            .await;

        let (cold_code, cold_latency, cold_ok) = match res1 {
            Ok(resp) => {
                let code = resp.status().as_u16();
                let ok = code == 204 || resp.status().is_success();
                let latency = warm_start.elapsed().as_millis() as u64;
                let _ = resp.bytes().await;
                (code, latency, ok)
            }
            Err(_) => {
                return ProbeTargetResult {
                    name: name.to_string(),
                    ok: false,
                    status_code: None,
                    latency_ms: None,
                    note: "不可达".to_string(),
                };
            }
        };

        if !cold_ok {
            return ProbeTargetResult {
                name: name.to_string(),
                ok: false,
                status_code: Some(cold_code),
                latency_ms: Some(cold_latency),
                note: format!("HTTP {}", cold_code),
            };
        }

        // Request #2 measures pure HTTP RTT over the reused keep-alive connection,
        // matching Clash's unified-delay methodology.
        let rtt_start = Instant::now();
        let res2 = client
            .get(url)
            .timeout(Duration::from_millis(4000))
            .send()
            .await;

        let (final_code, final_latency) = match res2 {
            Ok(resp2) if resp2.status().as_u16() == 204 || resp2.status().is_success() => {
                let code2 = resp2.status().as_u16();
                let latency2 = rtt_start.elapsed().as_millis() as u64;
                let _ = resp2.bytes().await;
                (code2, latency2)
            }
            _ => (cold_code, cold_latency),
        };

        return ProbeTargetResult {
            name: name.to_string(),
            ok: true,
            status_code: Some(final_code),
            latency_ms: Some(final_latency),
            note: format!("{} ms", final_latency),
        };
    }

    let start = Instant::now();
    let res = client
        .get(url)
        .timeout(Duration::from_millis(4500))
        .send()
        .await;

    match res {
        Ok(resp) => {
            let code = resp.status().as_u16();
            let latency = start.elapsed().as_millis() as u64;
            let ok = resp.status().is_success();
            let _ = resp.bytes().await;
            let note = match code {
                200..=299 => "可访问".to_string(),
                403 => "受限(403)".to_string(),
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
    // Average only lightweight 204 probes so high-latency WAF endpoints (ChatGPT)
    // do not skew the reported node ping.
    let probe_204_latencies: Vec<u64> = probes
        .iter()
        .filter(|p| p.ok && p.name != "ChatGPT")
        .filter_map(|p| p.latency_ms)
        .collect();
    let latencies: Vec<u64> = if !probe_204_latencies.is_empty() {
        probe_204_latencies
    } else {
        probes
            .iter()
            .filter(|p| p.ok)
            .filter_map(|p| p.latency_ms)
            .collect()
    };
    let reachable_count = probes.iter().filter(|p| p.ok).count();
    let avg_latency_ms = if latencies.is_empty() {
        None
    } else {
        Some(latencies.iter().sum::<u64>() / latencies.len() as u64)
    };

    let (grade, grade_label) = match avg_latency_ms {
        None => ("poor", "不可达"),
        Some(avg) if reachable_count == total_count && avg <= 300 => ("excellent", "极佳"),
        Some(avg) if reachable_count >= 3 && avg <= 700 => ("good", "良好"),
        Some(avg) if reachable_count >= 2 && avg <= 1500 => ("fair", "一般"),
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
    let (google, cloudflare, youtube, chatgpt) = tokio::join!(
        probe_target(client, "Google", "https://www.gstatic.com/generate_204", false),
        probe_target(
            client,
            "Cloudflare",
            "https://cp.cloudflare.com/generate_204",
            false
        ),
        probe_target(
            client,
            "YouTube",
            "https://www.youtube.com/generate_204",
            false
        ),
        probe_target(client, "ChatGPT", "https://chatgpt.com/cdn-cgi/trace", true),
    );
    grade_node_quality(vec![google, cloudflare, youtube, chatgpt])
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
    // 1. api-ipv6.ip.sb/geoip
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

    // 2. api6.ipify.org?format=json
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

    // 3. v6.ident.me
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

    // Parse /intl/<lang>_<cc>/ads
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

    // Parse https://www.google.com.<cc>/intl/ or https://www.google.co.<cc>/intl/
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

// Keep unused-import safety for Ipv4Addr in case of platform cfgs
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

        // Port hint fallback when no proxy/debugger process is matched
        let fallback = match_proxy_tools_from_names(&[], Some("http://127.0.0.1:7890"));
        assert_eq!(fallback.len(), 1);
        assert_eq!(fallback[0].name, "Clash (端口推断)");
        assert_eq!(fallback[0].via, "port");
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
    fn test_synthesize_ip_purity() {
        let purity = synthesize_ip_purity(
            "129.227.75.121",
            Some(IpPureRaw {
                fraud_score: Some(85),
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
                is_mobile: false,
                is_vpn: false,
                is_tor: false,
                is_proxy: false,
                is_datacenter: true,
            }),
        )
        .unwrap();

        // 0.6 * 85 + 0.4 * 33 = 51 + 13.2 = 64.2 -> 64
        assert_eq!(purity.risk_score, 64);
        assert_eq!(purity.purity_score, 36);
        assert_eq!(purity.level, "moderate");
        assert_eq!(purity.ip_type, "机房 / 数据中心");
        assert_eq!(purity.is_native, Some(true));
        assert_eq!(purity.sources, vec!["IPPure", "ProxyCheck", "IPQuery"]);

        // Safety floor for Tor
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
        assert_eq!(tor.risk_score, 80);
        assert_eq!(tor.purity_score, 20);
        assert_eq!(tor.level, "risky");
    }

    #[test]
    fn test_grade_node_quality() {
        let probes = vec![
            ProbeTargetResult {
                name: "Google".to_string(),
                ok: true,
                status_code: Some(204),
                latency_ms: Some(180),
                note: "180 ms".to_string(),
            },
            ProbeTargetResult {
                name: "Cloudflare".to_string(),
                ok: true,
                status_code: Some(204),
                latency_ms: Some(200),
                note: "200 ms".to_string(),
            },
            ProbeTargetResult {
                name: "YouTube".to_string(),
                ok: true,
                status_code: Some(204),
                latency_ms: Some(220),
                note: "220 ms".to_string(),
            },
            ProbeTargetResult {
                name: "ChatGPT".to_string(),
                ok: true,
                status_code: Some(200),
                latency_ms: Some(950),
                note: "可访问".to_string(),
            },
        ];
        let q = grade_node_quality(probes);
        assert_eq!(q.grade, "excellent");
        assert_eq!(q.avg_latency_ms, Some(200));
        assert_eq!(q.reachable_count, 4);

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

        // Must reject IPv4 addresses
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

        let g_ads_sg = r#"<a href="https://www.google.com/intl/en_sg/ads/?subid=1">Ads</a>"#;
        assert_eq!(
            parse_google_home_country(g_ads_sg, "https://www.google.com/"),
            Some("SG".to_string())
        );

        let g_jp = r#"<a href="https://www.google.co.jp/intl/en/about/products">Products</a>"#;
        assert_eq!(
            parse_google_home_country(g_jp, "https://www.google.com/"),
            Some("JP".to_string())
        );

        assert_eq!(
            parse_google_home_country("", "https://www.google.cn/"),
            Some("CN".to_string())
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
