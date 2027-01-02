use crate::diagnostics::{
    classify_dns_leak, classify_google_region, collect_local_dns, detect_proxy_tools,
    fetch_dns_exit, fetch_google_region_raw, fetch_ip_purity, fetch_public_ipv6,
    measure_node_quality, DetectedProxyTool, DnsInfo, GoogleRegionInfo, IpPurityInfo,
    NodeQualityInfo, PublicIpv6Info,
};
use reqwest::{redirect::Policy, Client, Proxy};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const REQUEST_TIMEOUT_SECS: u64 = 6;
const BROWSER_USER_AGENT: &str =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const CURL_USER_AGENT: &str = "curl/8.7.1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkInterfaceInfo {
    pub name: String,
    pub ip: String,
    pub family: String,
    pub is_primary: bool,
    pub is_tun: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GeoIpInfo {
    pub ip: String,
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub flag: String,
    pub region: Option<String>,
    pub city: Option<String>,
    pub isp: Option<String>,
    pub org: Option<String>,
    pub asn: Option<String>,
    pub timezone: Option<String>,
    pub source: String,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct SystemProxyInfo {
    pub enabled: bool,
    pub http_proxy: Option<String>,
    pub https_proxy: Option<String>,
    pub socks_proxy: Option<String>,
    pub pac_url: Option<String>,
    pub effective_url: Option<String>,
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyDetectionResult {
    /// One of: "direct" | "system_proxy" | "tun_or_vpn" | "system_proxy_error"
    pub status: String,
    pub label: String,
    pub detail: String,
    pub system_proxy: SystemProxyInfo,
    pub tun_interfaces: Vec<String>,
    pub exit_differs_from_direct: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpSnapshot {
    pub checked_at_ms: u64,
    pub local_ipv4: Option<String>,
    pub local_ipv6: Option<String>,
    pub primary_interface: Option<String>,
    pub interfaces: Vec<NetworkInterfaceInfo>,
    pub direct_ip: Option<GeoIpInfo>,
    pub proxy_ip: Option<GeoIpInfo>,
    pub direct_error: Option<String>,
    pub proxy_error: Option<String>,
    pub proxy_detection: ProxyDetectionResult,
    pub detected_tools: Vec<DetectedProxyTool>,
    pub public_ipv6: PublicIpv6Info,
    pub google_region: GoogleRegionInfo,
    pub ip_purity: Option<IpPurityInfo>,
    pub node_quality: Option<NodeQualityInfo>,
    pub dns: DnsInfo,
}

pub fn normalize_custom_proxy_input(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(port) = trimmed.parse::<u16>() {
            if port > 0 {
                return Some(format!("http://127.0.0.1:{}", port));
            }
        }
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("socks5://") {
        return Some(format!("socks5h://{}", rest));
    }
    if trimmed.contains("://") {
        Some(trimmed.to_string())
    } else {
        Some(format!("http://{}", trimmed))
    }
}

fn build_manual_proxy_info(url: String) -> SystemProxyInfo {
    let is_socks = url.to_ascii_lowercase().starts_with("socks");
    SystemProxyInfo {
        enabled: true,
        http_proxy: if is_socks { None } else { Some(url.clone()) },
        https_proxy: if is_socks { None } else { Some(url.clone()) },
        socks_proxy: if is_socks { Some(url.clone()) } else { None },
        pac_url: None,
        effective_url: Some(url),
        source: Some("手动指定代理".to_string()),
    }
}

use tauri::Emitter;

pub(crate) fn resolve_effective_proxy(custom_proxy: Option<&str>) -> SystemProxyInfo {
    match custom_proxy.and_then(normalize_custom_proxy_input) {
        Some(url) => build_manual_proxy_info(url),
        None => detect_system_proxy(),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct IpProgressPayload {
    pub request_id: u64,
    /// One of: "local" | "ips" | "complete"
    pub stage: String,
    pub snapshot: IpSnapshot,
}

#[tauri::command]
pub async fn refresh_ip_stream(
    app: tauri::AppHandle,
    custom_proxy: Option<String>,
    request_id: u64,
) -> Result<(), String> {
    let checked_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let (local_ipv4, local_ipv6, primary_interface, interfaces, tun_interfaces) =
        collect_local_network();
    let system_proxy = resolve_effective_proxy(custom_proxy.as_deref());
    let detected_tools = detect_proxy_tools(&system_proxy);
    let local_dns = collect_local_dns();

    let initial_detection = if system_proxy.enabled {
        let endpoint = system_proxy
            .effective_url
            .clone()
            .or_else(|| system_proxy.pac_url.clone())
            .unwrap_or_else(|| "未知地址".to_string());
        let src = system_proxy.source.as_deref().unwrap_or("系统代理");
        let is_manual = src == "手动指定代理";
        ProxyDetectionResult {
            status: "system_proxy".to_string(),
            label: if is_manual {
                "手动代理已启用".to_string()
            } else {
                "系统代理已开启".to_string()
            },
            detail: format!("{} · {}", src, endpoint),
            system_proxy: system_proxy.clone(),
            tun_interfaces: tun_interfaces.clone(),
            exit_differs_from_direct: false,
        }
    } else if !tun_interfaces.is_empty() {
        ProxyDetectionResult {
            status: "tun_or_vpn".to_string(),
            label: "检测到虚拟网卡 / VPN".to_string(),
            detail: format!("活跃虚拟网卡: {}", tun_interfaces.join(", ")),
            system_proxy: system_proxy.clone(),
            tun_interfaces: tun_interfaces.clone(),
            exit_differs_from_direct: false,
        }
    } else {
        ProxyDetectionResult {
            status: "direct".to_string(),
            label: "正在检测代理状态…".to_string(),
            detail: "正在并发探测国内外出口、纯净度、节点质量与 DNS".to_string(),
            system_proxy: system_proxy.clone(),
            tun_interfaces: tun_interfaces.clone(),
            exit_differs_from_direct: false,
        }
    };

    let mut snapshot = IpSnapshot {
        checked_at_ms,
        local_ipv4,
        local_ipv6,
        primary_interface,
        interfaces,
        direct_ip: None,
        proxy_ip: None,
        direct_error: None,
        proxy_error: None,
        proxy_detection: initial_detection,
        detected_tools,
        public_ipv6: PublicIpv6Info {
            supported: false,
            direct: None,
            proxy: None,
            note: "正在检测 IPv6…".to_string(),
        },
        google_region: GoogleRegionInfo {
            status: "unknown".to_string(),
            label: "正在检测 Google 定位…".to_string(),
            detail: "".to_string(),
            google_country: None,
            google_flag: "🌐".to_string(),
            youtube_gl: None,
            google_home_country: None,
            youtube_premium_blocked: false,
            latency_ms: None,
        },
        ip_purity: None,
        node_quality: None,
        dns: DnsInfo {
            local_servers: local_dns,
            exit_dns: None,
            exit_error: None,
            leak_status: "unknown".to_string(),
            leak_label: "检测中…".to_string(),
            leak_detail: "正在探测 DNS 出口与泄漏状态".to_string(),
        },
    };

    // Stage 1: emit local LAN + proxy config + detected tools + local DNS immediately.
    let _ = app.emit(
        "ip-snapshot-update",
        IpProgressPayload {
            request_id,
            stage: "local".to_string(),
            snapshot: snapshot.clone(),
        },
    );

    let direct_client = build_direct_client()?;
    let global_client = build_proxy_client(system_proxy.effective_url.as_deref())?;

    // Kick off secondary diagnostics concurrently right away (defer node quality until
    // after primary IPv4 completes so it does not compete with initial tunnel traffic).
    let v6_direct = direct_client.clone();
    let v6_global = global_client.clone();
    let v6_handle = tokio::spawn(async move { fetch_public_ipv6(&v6_direct, &v6_global).await });

    let dns_global = global_client.clone();
    let dns_handle = tokio::spawn(async move { fetch_dns_exit(&dns_global).await });

    let g_global = global_client.clone();
    let g_handle = tokio::spawn(async move { fetch_google_region_raw(&g_global).await });

    // Wait for primary IPv4 direct + proxy first.
    let (direct_res, proxy_res) = tokio::join!(
        fetch_direct_ip_with_client(&direct_client),
        fetch_proxy_ip_with_client(&global_client),
    );

    let (direct_ip, direct_error) = match direct_res {
        Ok(info) => (Some(info), None),
        Err(err) => (None, Some(err)),
    };
    let (proxy_ip, proxy_error) = match proxy_res {
        Ok(info) => (Some(info), None),
        Err(err) => (None, Some(err)),
    };

    let proxy_detection = classify_proxy(
        &system_proxy,
        &tun_interfaces,
        direct_ip.as_ref(),
        proxy_ip.as_ref(),
        proxy_error.as_deref(),
    );

    snapshot.direct_ip = direct_ip;
    snapshot.direct_error = direct_error;
    snapshot.proxy_ip = proxy_ip;
    snapshot.proxy_error = proxy_error;
    snapshot.proxy_detection = proxy_detection;

    // Stage 2: emit primary public & proxy IPs as soon as available.
    let _ = app.emit(
        "ip-snapshot-update",
        IpProgressPayload {
            request_id,
            stage: "ips".to_string(),
            snapshot: snapshot.clone(),
        },
    );

    // Stage 3: fetch purity for resolved exit IP alongside awaiting secondary tasks.
    let target_ip_for_purity = if system_proxy.enabled {
        snapshot.proxy_ip.as_ref().map(|g| g.ip.clone())
    } else {
        snapshot
            .proxy_ip
            .as_ref()
            .or(snapshot.direct_ip.as_ref())
            .map(|g| g.ip.clone())
    };
    let purity_fut = async {
        match target_ip_for_purity.as_deref() {
            Some(ip) => fetch_ip_purity(&global_client, ip).await,
            None => None,
        }
    };

    let q_global = global_client.clone();
    let q_handle = tokio::spawn(async move { measure_node_quality(&q_global).await });

    let (ip_purity, v6_join, q_join, dns_join, g_join) =
        tokio::join!(purity_fut, v6_handle, q_handle, dns_handle, g_handle);

    if let Ok(public_ipv6) = v6_join {
        snapshot.public_ipv6 = public_ipv6;
    }
    if let Ok(node_quality) = q_join {
        snapshot.node_quality = Some(node_quality);
    }
    if let Ok((yt_gl, g_home_cc, yt_blocked, g_latency)) = g_join {
        snapshot.google_region = classify_google_region(
            snapshot
                .proxy_ip
                .as_ref()
                .and_then(|g| g.country_code.as_deref()),
            yt_gl,
            g_home_cc,
            yt_blocked,
            g_latency,
        );
    }
    snapshot.ip_purity = ip_purity;

    if let Ok(dns_exit_res) = dns_join {
        let (exit_dns, exit_error) = match dns_exit_res {
            Ok(info) => (Some(info), None),
            Err(err) => (None, Some(err)),
        };
        let (leak_status, leak_label, leak_detail) = classify_dns_leak(
            &snapshot.proxy_detection.status,
            snapshot
                .proxy_ip
                .as_ref()
                .and_then(|g| g.country_code.as_deref()),
            exit_dns.as_ref(),
        );
        snapshot.dns.exit_dns = exit_dns;
        snapshot.dns.exit_error = exit_error;
        snapshot.dns.leak_status = leak_status;
        snapshot.dns.leak_label = leak_label;
        snapshot.dns.leak_detail = leak_detail;
    }

    let _ = app.emit(
        "ip-snapshot-update",
        IpProgressPayload {
            request_id,
            stage: "complete".to_string(),
            snapshot,
        },
    );

    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct LightStatusSnapshot {
    pub checked_at_ms: u64,
    /// One of: "proxy" | "direct" | "proxy_error"
    pub status: String,
    pub ip: Option<String>,
    pub flag: String,
    pub country: Option<String>,
    pub latency_ms: Option<u64>,
    pub detail: String,
}

async fn warm_probe_204(client: &Client, url: &str) -> Option<u64> {
    // Request #1 warms up the proxy CONNECT tunnel & TLS handshake.
    let warm_start = Instant::now();
    let resp1 = client
        .get(url)
        .timeout(Duration::from_millis(4500))
        .send()
        .await
        .ok()?;
    let code1 = resp1.status().as_u16();
    let ok1 = code1 == 204 || resp1.status().is_success();
    let cold_ms = warm_start.elapsed().as_millis() as u64;
    let _ = resp1.bytes().await;
    if !ok1 {
        return None;
    }

    // Request #2 measures pure HTTP RTT over the reused keep-alive connection.
    let rtt_start = Instant::now();
    match client
        .get(url)
        .timeout(Duration::from_millis(4000))
        .send()
        .await
    {
        Ok(resp2) if resp2.status().as_u16() == 204 || resp2.status().is_success() => {
            let rtt_ms = rtt_start.elapsed().as_millis() as u64;
            let _ = resp2.bytes().await;
            Some(rtt_ms)
        }
        _ => Some(cold_ms),
    }
}

async fn probe_light_latency(client: &Client) -> Option<u64> {
    if let Some(ms) = warm_probe_204(client, "https://www.gstatic.com/generate_204").await {
        return Some(ms);
    }
    warm_probe_204(client, "https://cp.cloudflare.com/generate_204").await
}

async fn fetch_light_exit_ip(client: &Client) -> Option<GeoIpInfo> {
    if let Ok(info) = fetch_cloudflare_trace(client).await {
        return Some(info);
    }
    if let Ok((val, latency)) =
        fetch_json_with_ua(client, "https://ipwho.is/?lang=zh-CN", None).await
    {
        if let Ok(info) = parse_ipwho_json(&val, latency) {
            return Some(info);
        }
    }
    if let Ok((val, latency)) =
        fetch_json_with_ua(client, "https://ipinfo.io/json", Some(CURL_USER_AGENT)).await
    {
        if let Ok(info) = parse_ipinfo_json(&val, latency) {
            return Some(info);
        }
    }
    None
}

#[tauri::command]
pub async fn check_tray_light(
    custom_proxy: Option<String>,
) -> Result<LightStatusSnapshot, String> {
    let checked_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let system_proxy = resolve_effective_proxy(custom_proxy.as_deref());
    let global_client = build_proxy_client(system_proxy.effective_url.as_deref())?;

    let (geo_opt, ping_ms) = tokio::join!(
        fetch_light_exit_ip(&global_client),
        probe_light_latency(&global_client),
    );

    if let Some(geo) = geo_opt {
        let status = if system_proxy.enabled {
            "proxy"
        } else {
            "direct"
        };
        let detail = system_proxy
            .effective_url
            .unwrap_or_else(|| "默认路由".to_string());
        Ok(LightStatusSnapshot {
            checked_at_ms,
            status: status.to_string(),
            ip: Some(geo.ip),
            flag: geo.flag,
            country: geo.country,
            latency_ms: ping_ms.or(Some(geo.latency_ms)),
            detail,
        })
    } else if system_proxy.enabled {
        Ok(LightStatusSnapshot {
            checked_at_ms,
            status: "proxy_error".to_string(),
            ip: None,
            flag: "⚠".to_string(),
            country: None,
            latency_ms: None,
            detail: format!(
                "{} 连接异常",
                system_proxy.effective_url.unwrap_or_default()
            ),
        })
    } else {
        Ok(LightStatusSnapshot {
            checked_at_ms,
            status: "direct".to_string(),
            ip: None,
            flag: "🌐".to_string(),
            country: None,
            latency_ms: None,
            detail: "网络暂不可达".to_string(),
        })
    }
}

#[tauri::command]
pub async fn get_ip_info(custom_proxy: Option<String>) -> Result<IpSnapshot, String> {
    let checked_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let (local_ipv4, local_ipv6, primary_interface, interfaces, tun_interfaces) =
        collect_local_network();
    let system_proxy = resolve_effective_proxy(custom_proxy.as_deref());
    let detected_tools = detect_proxy_tools(&system_proxy);
    let local_dns = collect_local_dns();

    let direct_client = build_direct_client()?;
    let global_client = build_proxy_client(system_proxy.effective_url.as_deref())?;

    let (
        direct_res,
        proxy_res,
        public_ipv6,
        node_quality,
        dns_exit_res,
        (yt_gl, g_home_cc, yt_blocked, g_latency),
    ) = tokio::join!(
        fetch_direct_ip_with_client(&direct_client),
        fetch_proxy_ip_with_client(&global_client),
        fetch_public_ipv6(&direct_client, &global_client),
        measure_node_quality(&global_client),
        fetch_dns_exit(&global_client),
        fetch_google_region_raw(&global_client),
    );

    let (direct_ip, direct_error) = match direct_res {
        Ok(info) => (Some(info), None),
        Err(err) => (None, Some(err)),
    };
    let (proxy_ip, proxy_error) = match proxy_res {
        Ok(info) => (Some(info), None),
        Err(err) => (None, Some(err)),
    };

    let proxy_detection = classify_proxy(
        &system_proxy,
        &tun_interfaces,
        direct_ip.as_ref(),
        proxy_ip.as_ref(),
        proxy_error.as_deref(),
    );

    let google_region = classify_google_region(
        proxy_ip.as_ref().and_then(|g| g.country_code.as_deref()),
        yt_gl,
        g_home_cc,
        yt_blocked,
        g_latency,
    );

    let target_ip_for_purity = if system_proxy.enabled {
        proxy_ip.as_ref().map(|g| g.ip.as_str())
    } else {
        proxy_ip.as_ref().or(direct_ip.as_ref()).map(|g| g.ip.as_str())
    };
    let ip_purity = match target_ip_for_purity {
        Some(ip) => fetch_ip_purity(&global_client, ip).await,
        None => None,
    };

    let (exit_dns, exit_error) = match dns_exit_res {
        Ok(info) => (Some(info), None),
        Err(err) => (None, Some(err)),
    };
    let (leak_status, leak_label, leak_detail) = classify_dns_leak(
        &proxy_detection.status,
        proxy_ip.as_ref().and_then(|g| g.country_code.as_deref()),
        exit_dns.as_ref(),
    );
    let dns = DnsInfo {
        local_servers: local_dns,
        exit_dns,
        exit_error,
        leak_status,
        leak_label,
        leak_detail,
    };

    Ok(IpSnapshot {
        checked_at_ms,
        local_ipv4,
        local_ipv6,
        primary_interface,
        interfaces,
        direct_ip,
        proxy_ip,
        direct_error,
        proxy_error,
        proxy_detection,
        detected_tools,
        public_ipv6,
        google_region,
        ip_purity,
        node_quality: Some(node_quality),
        dns,
    })
}

fn is_tun_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const PREFIXES: &[&str] = &[
        "utun",
        "tun",
        "wg",
        "tailscale",
        "tap",
        "ppp",
        "clash",
        "mihomo",
        "meta",
    ];
    PREFIXES.iter().any(|prefix| lower.starts_with(prefix))
}

fn is_usable_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified()
}

fn is_usable_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() {
        return false;
    }
    let seg0 = ip.segments()[0];
    // Filter out fe80::/10 link-local addresses
    (seg0 & 0xffc0) != 0xfe80
}

fn collect_local_network() -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Vec<NetworkInterfaceInfo>,
    Vec<String>,
) {
    let primary_v4 = local_ip_address::local_ip().ok().and_then(|ip| match ip {
        IpAddr::V4(v4) if is_usable_ipv4(v4) => Some(v4),
        _ => None,
    });
    let primary_v6 = local_ip_address::local_ipv6()
        .ok()
        .and_then(|ip| match ip {
            IpAddr::V6(v6) if is_usable_ipv6(v6) => Some(v6),
            _ => None,
        });

    let primary_v4_str = primary_v4.map(|v| v.to_string());
    let primary_v6_str = primary_v6.map(|v| v.to_string());
    let mut primary_interface: Option<String> = None;
    let mut interfaces: Vec<NetworkInterfaceInfo> = Vec::new();
    let mut tun_set: BTreeSet<String> = BTreeSet::new();

    if let Ok(netifas) = local_ip_address::list_afinet_netifas() {
        for (name, ip) in netifas {
            let is_tun = is_tun_name(&name);
            match ip {
                IpAddr::V4(v4) if is_usable_ipv4(v4) => {
                    let ip_str = v4.to_string();
                    let is_primary = primary_v4_str.as_deref() == Some(ip_str.as_str());
                    if is_primary {
                        primary_interface = Some(name.clone());
                    }
                    if is_tun {
                        tun_set.insert(name.clone());
                    }
                    interfaces.push(NetworkInterfaceInfo {
                        name,
                        ip: ip_str,
                        family: "IPv4".to_string(),
                        is_primary,
                        is_tun,
                    });
                }
                IpAddr::V6(v6) if is_usable_ipv6(v6) => {
                    let ip_str = v6.to_string();
                    let is_primary = primary_v6_str.as_deref() == Some(ip_str.as_str());
                    interfaces.push(NetworkInterfaceInfo {
                        name,
                        ip: ip_str,
                        family: "IPv6".to_string(),
                        is_primary,
                        is_tun,
                    });
                }
                _ => {}
            }
        }
    }

    // Deduplicate and sort: primary first, then IPv4 before IPv6, then non-TUN, then name
    let mut seen = BTreeSet::new();
    interfaces.retain(|item| seen.insert((item.name.clone(), item.ip.clone())));
    interfaces.sort_by(|a, b| {
        b.is_primary
            .cmp(&a.is_primary)
            .then_with(|| a.family.cmp(&b.family))
            .then_with(|| a.is_tun.cmp(&b.is_tun))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.ip.cmp(&b.ip))
    });

    let tun_interfaces: Vec<String> = tun_set.into_iter().collect();
    (
        primary_v4_str,
        primary_v6_str,
        primary_interface,
        interfaces,
        tun_interfaces,
    )
}

pub fn normalize_proxy_url(raw: &str, default_scheme: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("://") {
        Some(trimmed.to_string())
    } else {
        Some(format!("{}://{}", default_scheme, trimmed))
    }
}

fn compute_effective_proxy(info: &mut SystemProxyInfo) {
    info.effective_url = info
        .https_proxy
        .as_deref()
        .and_then(|s| normalize_proxy_url(s, "http"))
        .or_else(|| {
            info.http_proxy
                .as_deref()
                .and_then(|s| normalize_proxy_url(s, "http"))
        })
        .or_else(|| {
            info.socks_proxy
                .as_deref()
                .and_then(|s| normalize_proxy_url(s, "socks5h"))
        });

    info.enabled = info.effective_url.is_some() || info.pac_url.is_some();
}

fn detect_env_proxy() -> SystemProxyInfo {
    let mut info = SystemProxyInfo::default();
    let get_env = |keys: &[&str]| -> Option<String> {
        keys.iter()
            .find_map(|k| std::env::var(k).ok())
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };

    if let Some(v) = get_env(&["HTTPS_PROXY", "https_proxy"]) {
        info.https_proxy = normalize_proxy_url(&v, "http");
    }
    if let Some(v) = get_env(&["HTTP_PROXY", "http_proxy"]) {
        info.http_proxy = normalize_proxy_url(&v, "http");
    }
    if let Some(v) = get_env(&["ALL_PROXY", "all_proxy"]) {
        let normalized = normalize_proxy_url(&v, "socks5h");
        if normalized
            .as_deref()
            .is_some_and(|s| s.starts_with("socks"))
        {
            info.socks_proxy = normalized;
        } else if info.https_proxy.is_none() {
            info.https_proxy = normalized;
        }
    }

    compute_effective_proxy(&mut info);
    if info.enabled {
        info.source = Some("环境变量".to_string());
    }
    info
}

pub fn parse_scutil_proxy(output: &str) -> SystemProxyInfo {
    let mut http_enable = false;
    let mut http_host: Option<String> = None;
    let mut http_port: Option<String> = None;

    let mut https_enable = false;
    let mut https_host: Option<String> = None;
    let mut https_port: Option<String> = None;

    let mut socks_enable = false;
    let mut socks_host: Option<String> = None;
    let mut socks_port: Option<String> = None;

    let mut pac_enable = false;
    let mut pac_url: Option<String> = None;

    for line in output.lines() {
        let trimmed = line.trim();
        let Some((key, val)) = trimmed.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        match key {
            "HTTPEnable" => http_enable = val == "1",
            "HTTPProxy" => http_host = Some(val.to_string()),
            "HTTPPort" => http_port = Some(val.to_string()),
            "HTTPSEnable" => https_enable = val == "1",
            "HTTPSProxy" => https_host = Some(val.to_string()),
            "HTTPSPort" => https_port = Some(val.to_string()),
            "SOCKSEnable" => socks_enable = val == "1",
            "SOCKSProxy" => socks_host = Some(val.to_string()),
            "SOCKSPort" => socks_port = Some(val.to_string()),
            "ProxyAutoConfigEnable" => pac_enable = val == "1",
            "ProxyAutoConfigURLString" => pac_url = Some(val.to_string()),
            _ => {}
        }
    }

    let format_host_port = |host: Option<String>, port: Option<String>, scheme: &str| -> Option<String> {
        let host = host.filter(|h| !h.is_empty())?;
        let endpoint = match port.filter(|p| !p.is_empty()) {
            Some(p) => format!("{}:{}", host, p),
            None => host,
        };
        normalize_proxy_url(&endpoint, scheme)
    };

    let mut info = SystemProxyInfo {
        http_proxy: if http_enable {
            format_host_port(http_host, http_port, "http")
        } else {
            None
        },
        https_proxy: if https_enable {
            format_host_port(https_host, https_port, "http")
        } else {
            None
        },
        socks_proxy: if socks_enable {
            format_host_port(socks_host, socks_port, "socks5h")
        } else {
            None
        },
        pac_url: if pac_enable {
            pac_url.filter(|u| !u.is_empty())
        } else {
            None
        },
        ..Default::default()
    };

    compute_effective_proxy(&mut info);
    if info.enabled {
        info.source = Some("macOS 系统代理".to_string());
    }
    info
}

#[cfg(target_os = "macos")]
fn detect_os_proxy() -> SystemProxyInfo {
    let output = std::process::Command::new("scutil")
        .arg("--proxy")
        .output();
    match output {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            parse_scutil_proxy(&text)
        }
        _ => SystemProxyInfo::default(),
    }
}

#[cfg(target_os = "windows")]
fn detect_os_proxy() -> SystemProxyInfo {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;

    let output = std::process::Command::new("reg")
        .args([
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    let Ok(out) = output else {
        return SystemProxyInfo::default();
    };
    if !out.status.success() {
        return SystemProxyInfo::default();
    }

    let text = String::from_utf8_lossy(&out.stdout);
    let mut proxy_enable = false;
    let mut proxy_server: Option<String> = None;
    let mut pac_url: Option<String> = None;

    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        match parts[0] {
            "ProxyEnable" => {
                proxy_enable = parts[2] == "0x1" || parts[2] == "1";
            }
            "ProxyServer" => {
                proxy_server = Some(parts[2..].join(" "));
            }
            "AutoConfigURL" => {
                pac_url = Some(parts[2..].join(" "));
            }
            _ => {}
        }
    }

    let mut info = SystemProxyInfo {
        pac_url: pac_url.filter(|u| !u.is_empty()),
        ..Default::default()
    };

    if proxy_enable {
        if let Some(server) = proxy_server {
            if server.contains('=') {
                for entry in server.split(';') {
                    let Some((proto, addr)) = entry.split_once('=') else {
                        continue;
                    };
                    match proto.trim().to_ascii_lowercase().as_str() {
                        "http" => info.http_proxy = normalize_proxy_url(addr, "http"),
                        "https" => info.https_proxy = normalize_proxy_url(addr, "http"),
                        "socks" => info.socks_proxy = normalize_proxy_url(addr, "socks5h"),
                        _ => {}
                    }
                }
            } else {
                let normalized = normalize_proxy_url(&server, "http");
                info.http_proxy = normalized.clone();
                info.https_proxy = normalized;
            }
        }
    }

    compute_effective_proxy(&mut info);
    if info.enabled {
        info.source = Some("Windows 系统代理".to_string());
    }
    info
}

#[cfg(target_os = "linux")]
fn detect_os_proxy() -> SystemProxyInfo {
    let run_gsettings = |schema: &str, key: &str| -> Option<String> {
        let out = std::process::Command::new("gsettings")
            .args(["get", schema, key])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let val = String::from_utf8_lossy(&out.stdout)
            .trim()
            .trim_matches('\'')
            .trim()
            .to_string();
        if val.is_empty() {
            None
        } else {
            Some(val)
        }
    };

    let mode = run_gsettings("org.gnome.system.proxy", "mode");
    let mut info = SystemProxyInfo::default();

    match mode.as_deref() {
        Some("manual") => {
            let build_url = |sub: &str, scheme: &str| -> Option<String> {
                let schema = format!("org.gnome.system.proxy.{}", sub);
                let host = run_gsettings(&schema, "host")?;
                let port = run_gsettings(&schema, "port").unwrap_or_default();
                if host.is_empty() || port == "0" || port.is_empty() {
                    return None;
                }
                normalize_proxy_url(&format!("{}:{}", host, port), scheme)
            };
            info.http_proxy = build_url("http", "http");
            info.https_proxy = build_url("https", "http");
            info.socks_proxy = build_url("socks", "socks5h");
        }
        Some("auto") => {
            info.pac_url = run_gsettings("org.gnome.system.proxy", "autoconfig-url");
        }
        _ => {}
    }

    compute_effective_proxy(&mut info);
    if info.enabled {
        info.source = Some("GNOME 系统代理".to_string());
    }
    info
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
fn detect_os_proxy() -> SystemProxyInfo {
    SystemProxyInfo::default()
}

fn detect_system_proxy() -> SystemProxyInfo {
    let os_proxy = detect_os_proxy();
    if os_proxy.enabled {
        return os_proxy;
    }
    detect_env_proxy()
}

pub fn country_code_to_flag(code: &str) -> String {
    let upper = code.trim().to_ascii_uppercase();
    let chars: Vec<char> = upper.chars().collect();
    if chars.len() != 2 || !chars.iter().all(|c| c.is_ascii_alphabetic()) {
        return "🌐".to_string();
    }
    let first = 0x1F1E6u32 + (chars[0] as u32 - 'A' as u32);
    let second = 0x1F1E6u32 + (chars[1] as u32 - 'A' as u32);
    match (char::from_u32(first), char::from_u32(second)) {
        (Some(a), Some(b)) => {
            let mut s = String::with_capacity(8);
            s.push(a);
            s.push(b);
            s
        }
        _ => "🌐".to_string(),
    }
}

fn non_empty_str(v: Option<&str>) -> Option<String> {
    v.map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
}

pub fn parse_ipip_net_json(val: &Value, latency_ms: u64) -> Result<GeoIpInfo, String> {
    if val.get("ret").and_then(|v| v.as_str()) != Some("ok") {
        return Err("ipip.net 返回状态异常".to_string());
    }
    let data = val
        .get("data")
        .ok_or_else(|| "ipip.net 缺少 data 字段".to_string())?;
    let ip = non_empty_str(data.get("ip").and_then(|v| v.as_str()))
        .ok_or_else(|| "ipip.net 缺少 IP".to_string())?;

    let locations: Vec<String> = data
        .get("location")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .map(|x| x.as_str().unwrap_or("").trim().to_string())
                .collect()
        })
        .unwrap_or_default();

    let country = locations.first().and_then(|s| non_empty_str(Some(s)));
    let region = locations.get(1).and_then(|s| non_empty_str(Some(s)));
    let city = locations.get(2).and_then(|s| non_empty_str(Some(s)));
    let isp = locations.get(4).and_then(|s| non_empty_str(Some(s)));

    let country_code = match country.as_deref() {
        Some("中国") => Some("CN".to_string()),
        Some("中国香港") | Some("香港") => Some("HK".to_string()),
        Some("中国台湾") | Some("台湾") => Some("TW".to_string()),
        Some("中国澳门") | Some("澳门") => Some("MO".to_string()),
        _ => None,
    };
    let flag = country_code
        .as_deref()
        .map(country_code_to_flag)
        .unwrap_or_else(|| "🌐".to_string());

    Ok(GeoIpInfo {
        ip,
        country,
        country_code,
        flag,
        region,
        city,
        isp,
        org: None,
        asn: None,
        timezone: None,
        source: "ipip.net".to_string(),
        latency_ms,
    })
}

pub fn parse_ipwho_json(val: &Value, latency_ms: u64) -> Result<GeoIpInfo, String> {
    if val.get("success").and_then(|v| v.as_bool()) == Some(false) {
        let msg = val
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("查询失败");
        return Err(format!("ipwho.is: {}", msg));
    }
    let ip = non_empty_str(val.get("ip").and_then(|v| v.as_str()))
        .ok_or_else(|| "ipwho.is 缺少 IP".to_string())?;
    let country = non_empty_str(val.get("country").and_then(|v| v.as_str()));
    let country_code = non_empty_str(val.get("country_code").and_then(|v| v.as_str()));
    let flag = country_code
        .as_deref()
        .map(country_code_to_flag)
        .unwrap_or_else(|| "🌐".to_string());
    let region = non_empty_str(val.get("region").and_then(|v| v.as_str()));
    let city = non_empty_str(val.get("city").and_then(|v| v.as_str()));
    let conn = val.get("connection");
    let isp = conn.and_then(|c| non_empty_str(c.get("isp").and_then(|v| v.as_str())));
    let org = conn.and_then(|c| non_empty_str(c.get("org").and_then(|v| v.as_str())));
    let asn = conn.and_then(|c| match c.get("asn") {
        Some(Value::Number(n)) => Some(format!("AS{}", n)),
        Some(Value::String(s)) => non_empty_str(Some(s)),
        _ => None,
    });
    let timezone = val
        .get("timezone")
        .and_then(|t| non_empty_str(t.get("id").and_then(|v| v.as_str())));

    Ok(GeoIpInfo {
        ip,
        country,
        country_code,
        flag,
        region,
        city,
        isp,
        org,
        asn,
        timezone,
        source: "ipwho.is".to_string(),
        latency_ms,
    })
}

pub fn parse_ipsb_json(val: &Value, latency_ms: u64) -> Result<GeoIpInfo, String> {
    let ip = non_empty_str(val.get("ip").and_then(|v| v.as_str()))
        .ok_or_else(|| "ip.sb 缺少 IP".to_string())?;
    let country = non_empty_str(val.get("country").and_then(|v| v.as_str()));
    let country_code = non_empty_str(val.get("country_code").and_then(|v| v.as_str()));
    let flag = country_code
        .as_deref()
        .map(country_code_to_flag)
        .unwrap_or_else(|| "🌐".to_string());
    let region = non_empty_str(val.get("region").and_then(|v| v.as_str()));
    let city = non_empty_str(val.get("city").and_then(|v| v.as_str()));
    let isp = non_empty_str(val.get("isp").and_then(|v| v.as_str()));
    let org = non_empty_str(
        val.get("asn_organization")
            .or_else(|| val.get("organization"))
            .and_then(|v| v.as_str()),
    );
    let asn = match val.get("asn") {
        Some(Value::Number(n)) => Some(format!("AS{}", n)),
        Some(Value::String(s)) => non_empty_str(Some(s)),
        _ => None,
    };
    let timezone = non_empty_str(val.get("timezone").and_then(|v| v.as_str()));

    Ok(GeoIpInfo {
        ip,
        country,
        country_code,
        flag,
        region,
        city,
        isp,
        org,
        asn,
        timezone,
        source: "ip.sb".to_string(),
        latency_ms,
    })
}

pub fn parse_ipinfo_json(val: &Value, latency_ms: u64) -> Result<GeoIpInfo, String> {
    let ip = non_empty_str(val.get("ip").and_then(|v| v.as_str()))
        .ok_or_else(|| "ipinfo.io 缺少 IP".to_string())?;
    let country_code = non_empty_str(val.get("country").and_then(|v| v.as_str()));
    let flag = country_code
        .as_deref()
        .map(country_code_to_flag)
        .unwrap_or_else(|| "🌐".to_string());
    let region = non_empty_str(val.get("region").and_then(|v| v.as_str()));
    let city = non_empty_str(val.get("city").and_then(|v| v.as_str()));
    let raw_org = non_empty_str(val.get("org").and_then(|v| v.as_str()));
    let (asn, org) = match raw_org {
        Some(s) if s.starts_with("AS") => match s.split_once(' ') {
            Some((a, o)) => (Some(a.to_string()), non_empty_str(Some(o))),
            None => (Some(s), None),
        },
        other => (None, other),
    };
    let timezone = non_empty_str(val.get("timezone").and_then(|v| v.as_str()));

    Ok(GeoIpInfo {
        ip,
        country: country_code.clone(),
        country_code,
        flag,
        region,
        city,
        isp: org.clone(),
        org,
        asn,
        timezone,
        source: "ipinfo.io".to_string(),
        latency_ms,
    })
}

pub fn parse_ippure_geo_json(val: &Value, latency_ms: u64) -> Result<GeoIpInfo, String> {
    let ip = non_empty_str(val.get("ip").and_then(|v| v.as_str()))
        .ok_or_else(|| "ippure 缺少 IP".to_string())?;
    let country = non_empty_str(val.get("country").and_then(|v| v.as_str()));
    let country_code = non_empty_str(val.get("countryCode").and_then(|v| v.as_str()));
    let flag = country_code
        .as_deref()
        .map(country_code_to_flag)
        .unwrap_or_else(|| "🌐".to_string());
    let region = non_empty_str(val.get("region").and_then(|v| v.as_str()));
    let city = non_empty_str(val.get("city").and_then(|v| v.as_str()));
    let org = non_empty_str(val.get("asOrganization").and_then(|v| v.as_str()));
    let asn = match val.get("asn") {
        Some(Value::Number(n)) => Some(format!("AS{}", n)),
        Some(Value::String(s)) => non_empty_str(Some(s)),
        _ => None,
    };
    let timezone = non_empty_str(val.get("timezone").and_then(|v| v.as_str()));

    Ok(GeoIpInfo {
        ip,
        country,
        country_code,
        flag,
        region,
        city,
        isp: org.clone(),
        org,
        asn,
        timezone,
        source: "ippure".to_string(),
        latency_ms,
    })
}

pub fn parse_ipquery_geo_json(val: &Value, latency_ms: u64) -> Result<GeoIpInfo, String> {
    let ip = non_empty_str(val.get("ip").and_then(|v| v.as_str()))
        .ok_or_else(|| "ipquery 缺少 IP".to_string())?;
    let loc = val.get("location");
    let isp_obj = val.get("isp");
    let country = loc.and_then(|l| non_empty_str(l.get("country").and_then(|v| v.as_str())));
    let country_code =
        loc.and_then(|l| non_empty_str(l.get("country_code").and_then(|v| v.as_str())));
    let flag = country_code
        .as_deref()
        .map(country_code_to_flag)
        .unwrap_or_else(|| "🌐".to_string());
    let region = loc.and_then(|l| non_empty_str(l.get("state").and_then(|v| v.as_str())));
    let city = loc.and_then(|l| non_empty_str(l.get("city").and_then(|v| v.as_str())));
    let timezone = loc.and_then(|l| non_empty_str(l.get("timezone").and_then(|v| v.as_str())));
    let isp = isp_obj.and_then(|o| non_empty_str(o.get("isp").and_then(|v| v.as_str())));
    let org = isp_obj.and_then(|o| non_empty_str(o.get("org").and_then(|v| v.as_str())));
    let asn = isp_obj.and_then(|o| non_empty_str(o.get("asn").and_then(|v| v.as_str())));

    Ok(GeoIpInfo {
        ip,
        country,
        country_code,
        flag,
        region,
        city,
        isp,
        org,
        asn,
        timezone,
        source: "ipquery".to_string(),
        latency_ms,
    })
}

pub fn parse_cloudflare_trace(text: &str, latency_ms: u64) -> Result<GeoIpInfo, String> {
    let mut ip: Option<String> = None;
    let mut loc: Option<String> = None;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("ip=") {
            ip = non_empty_str(Some(v));
        } else if let Some(v) = line.strip_prefix("loc=") {
            loc = non_empty_str(Some(v));
        }
    }
    let ip = ip.ok_or_else(|| "cloudflare trace 缺少 IP".to_string())?;
    let flag = loc
        .as_deref()
        .map(country_code_to_flag)
        .unwrap_or_else(|| "🌐".to_string());
    Ok(GeoIpInfo {
        ip,
        country: loc.clone(),
        country_code: loc,
        flag,
        region: None,
        city: None,
        isp: None,
        org: None,
        asn: None,
        timezone: None,
        source: "cloudflare".to_string(),
        latency_ms,
    })
}

pub(crate) fn build_direct_client() -> Result<Client, String> {
    Client::builder()
        .no_proxy()
        .tcp_nodelay(true)
        .pool_idle_timeout(Duration::from_secs(30))
        .redirect(Policy::limited(5))
        .user_agent(BROWSER_USER_AGENT)
        .timeout(Duration::from_secs(REQUEST_TIMEOUT_SECS))
        .build()
        .map_err(|e| format!("创建直连客户端失败: {}", e))
}

pub(crate) fn build_proxy_client(proxy_url: Option<&str>) -> Result<Client, String> {
    let mut builder = Client::builder()
        .tcp_nodelay(true)
        .pool_idle_timeout(Duration::from_secs(30))
        .redirect(Policy::limited(5))
        .user_agent(BROWSER_USER_AGENT)
        .timeout(Duration::from_secs(REQUEST_TIMEOUT_SECS));
    if let Some(url) = proxy_url {
        let proxy = Proxy::all(url).map_err(|e| format!("无效代理地址 {}: {}", url, e))?;
        builder = builder.proxy(proxy);
    }
    builder
        .build()
        .map_err(|e| format!("创建代理客户端失败: {}", e))
}

async fn fetch_json_with_ua(
    client: &Client,
    url: &str,
    ua_override: Option<&str>,
) -> Result<(Value, u64), String> {
    let start = Instant::now();
    let mut req = client.get(url).header(reqwest::header::ACCEPT, "application/json");
    if let Some(ua) = ua_override {
        req = req.header(reqwest::header::USER_AGENT, ua);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("{} 请求失败: {}", url, e))?;
    if !resp.status().is_success() {
        return Err(format!("{} HTTP {}", url, resp.status()));
    }
    let val = resp
        .json::<Value>()
        .await
        .map_err(|e| format!("{} JSON 解析失败: {}", url, e))?;
    Ok((val, start.elapsed().as_millis() as u64))
}

async fn fetch_cloudflare_trace(client: &Client) -> Result<GeoIpInfo, String> {
    let url = "https://www.cloudflare.com/cdn-cgi/trace";
    let start = Instant::now();
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("{} 请求失败: {}", url, e))?;
    if !resp.status().is_success() {
        return Err(format!("{} HTTP {}", url, resp.status()));
    }
    let text = resp
        .text()
        .await
        .map_err(|e| format!("{} 读取失败: {}", url, e))?;
    parse_cloudflare_trace(&text, start.elapsed().as_millis() as u64)
}

type GeoJsonChainEntry = (
    &'static str,
    fn(&Value, u64) -> Result<GeoIpInfo, String>,
    Option<&'static str>,
);

async fn fetch_from_chain(
    client: &Client,
    chain: &[GeoJsonChainEntry],
) -> Result<GeoIpInfo, String> {
    let mut errors = Vec::new();
    for (url, parser, ua_override) in chain {
        match fetch_json_with_ua(client, url, *ua_override).await {
            Ok((val, latency)) => match parser(&val, latency) {
                Ok(info) => return Ok(info),
                Err(e) => errors.push(e),
            },
            Err(e) => errors.push(e),
        }
    }
    match fetch_cloudflare_trace(client).await {
        Ok(info) => return Ok(info),
        Err(e) => errors.push(e),
    }
    Err(errors.join(" | "))
}

async fn fetch_direct_ip_with_client(client: &Client) -> Result<GeoIpInfo, String> {
    let chain: &[GeoJsonChainEntry] = &[
        ("https://myip.ipip.net/json", parse_ipip_net_json, None),
        ("https://ipwho.is/?lang=zh-CN", parse_ipwho_json, None),
        ("https://my.ippure.com/v1/info", parse_ippure_geo_json, None),
        (
            "https://api.ipquery.io/?format=json",
            parse_ipquery_geo_json,
            None,
        ),
        (
            "https://ipinfo.io/json",
            parse_ipinfo_json,
            Some(CURL_USER_AGENT),
        ),
        ("https://api.ip.sb/geoip", parse_ipsb_json, None),
    ];
    fetch_from_chain(client, chain).await
}

async fn fetch_proxy_ip_with_client(client: &Client) -> Result<GeoIpInfo, String> {
    let chain: &[GeoJsonChainEntry] = &[
        ("https://ipwho.is/?lang=zh-CN", parse_ipwho_json, None),
        ("https://my.ippure.com/v1/info", parse_ippure_geo_json, None),
        (
            "https://api.ipquery.io/?format=json",
            parse_ipquery_geo_json,
            None,
        ),
        (
            "https://ipinfo.io/json",
            parse_ipinfo_json,
            Some(CURL_USER_AGENT),
        ),
        ("https://api.ip.sb/geoip", parse_ipsb_json, None),
    ];
    fetch_from_chain(client, chain).await
}

pub fn classify_proxy(
    system_proxy: &SystemProxyInfo,
    tun_interfaces: &[String],
    direct_ip: Option<&GeoIpInfo>,
    proxy_ip: Option<&GeoIpInfo>,
    proxy_error: Option<&str>,
) -> ProxyDetectionResult {
    let exit_differs_from_direct = match (direct_ip, proxy_ip) {
        (Some(d), Some(p)) => d.ip != p.ip,
        _ => false,
    };

    if system_proxy.enabled {
        let endpoint = system_proxy
            .effective_url
            .clone()
            .or_else(|| system_proxy.pac_url.clone())
            .unwrap_or_else(|| "未知地址".to_string());
        let src = system_proxy.source.as_deref().unwrap_or("系统代理");
        let is_manual = src == "手动指定代理";
        if proxy_ip.is_some() {
            return ProxyDetectionResult {
                status: "system_proxy".to_string(),
                label: if is_manual {
                    "手动代理已启用".to_string()
                } else {
                    "系统代理已开启".to_string()
                },
                detail: format!("{} · {}", src, endpoint),
                system_proxy: system_proxy.clone(),
                tun_interfaces: tun_interfaces.to_vec(),
                exit_differs_from_direct,
            };
        }
        let err_hint = proxy_error.unwrap_or("无法通过代理连接外网接口");
        return ProxyDetectionResult {
            status: "system_proxy_error".to_string(),
            label: if is_manual {
                "手动代理连接异常".to_string()
            } else {
                "系统代理连接异常".to_string()
            },
            detail: format!("{} ({}) · {}", src, endpoint, err_hint),
            system_proxy: system_proxy.clone(),
            tun_interfaces: tun_interfaces.to_vec(),
            exit_differs_from_direct: false,
        };
    }

    if exit_differs_from_direct {
        let tun_hint = if tun_interfaces.is_empty() {
            "国内外出口 IP 不同".to_string()
        } else {
            format!("国内外出口 IP 不同 · 网卡: {}", tun_interfaces.join(", "))
        };
        return ProxyDetectionResult {
            status: "tun_or_vpn".to_string(),
            label: "代理 / 分流生效 (TUN/VPN)".to_string(),
            detail: tun_hint,
            system_proxy: system_proxy.clone(),
            tun_interfaces: tun_interfaces.to_vec(),
            exit_differs_from_direct: true,
        };
    }

    if !tun_interfaces.is_empty() {
        return ProxyDetectionResult {
            status: "tun_or_vpn".to_string(),
            label: "检测到虚拟网卡 / VPN".to_string(),
            detail: format!("活跃虚拟网卡: {}", tun_interfaces.join(", ")),
            system_proxy: system_proxy.clone(),
            tun_interfaces: tun_interfaces.to_vec(),
            exit_differs_from_direct: false,
        };
    }

    ProxyDetectionResult {
        status: "direct".to_string(),
        label: "直连网络 (未检测到代理)".to_string(),
        detail: "未检测到系统代理、TUN 分流或活跃 VPN 网卡".to_string(),
        system_proxy: system_proxy.clone(),
        tun_interfaces: tun_interfaces.to_vec(),
        exit_differs_from_direct: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_country_code_to_flag() {
        assert_eq!(country_code_to_flag("CN"), "🇨🇳");
        assert_eq!(country_code_to_flag("sg"), "🇸🇬");
        assert_eq!(country_code_to_flag("US"), "🇺🇸");
        assert_eq!(country_code_to_flag("bad"), "🌐");
        assert_eq!(country_code_to_flag(""), "🌐");
    }

    #[test]
    fn test_parse_scutil_proxy() {
        let enabled = r#"
<dictionary> {
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7890
  HTTPSProxy : 127.0.0.1
  SOCKSEnable : 1
  SOCKSPort : 7891
  SOCKSProxy : 127.0.0.1
}
"#;
        let info = parse_scutil_proxy(enabled);
        assert!(info.enabled);
        assert_eq!(info.https_proxy.as_deref(), Some("http://127.0.0.1:7890"));
        assert_eq!(info.http_proxy.as_deref(), Some("http://127.0.0.1:7890"));
        assert_eq!(info.socks_proxy.as_deref(), Some("socks5h://127.0.0.1:7891"));
        assert_eq!(info.effective_url.as_deref(), Some("http://127.0.0.1:7890"));

        let disabled = r#"
<dictionary> {
  HTTPEnable : 0
  HTTPSEnable : 0
  ProxyAutoConfigEnable : 0
  SOCKSEnable : 0
}
"#;
        let off = parse_scutil_proxy(disabled);
        assert!(!off.enabled);
        assert!(off.effective_url.is_none());
    }

    #[test]
    fn test_parse_ipip_net_json() {
        let payload = json!({
            "ret": "ok",
            "data": {
                "ip": "113.57.100.15",
                "location": ["中国", "湖北", "武汉", "", "联通"]
            }
        });
        let info = parse_ipip_net_json(&payload, 42).unwrap();
        assert_eq!(info.ip, "113.57.100.15");
        assert_eq!(info.country.as_deref(), Some("中国"));
        assert_eq!(info.country_code.as_deref(), Some("CN"));
        assert_eq!(info.flag, "🇨🇳");
        assert_eq!(info.region.as_deref(), Some("湖北"));
        assert_eq!(info.city.as_deref(), Some("武汉"));
        assert_eq!(info.isp.as_deref(), Some("联通"));
        assert_eq!(info.latency_ms, 42);
    }

    #[test]
    fn test_parse_ipwho_json() {
        let payload = json!({
            "ip": "129.227.75.121",
            "success": true,
            "country": "新加坡",
            "country_code": "SG",
            "region": "中区",
            "city": "新加坡",
            "connection": {
                "asn": 21859,
                "org": "Zenlayer Inc",
                "isp": "Zenlayer"
            },
            "timezone": {
                "id": "Asia/Singapore"
            }
        });
        let info = parse_ipwho_json(&payload, 128).unwrap();
        assert_eq!(info.ip, "129.227.75.121");
        assert_eq!(info.country_code.as_deref(), Some("SG"));
        assert_eq!(info.flag, "🇸🇬");
        assert_eq!(info.asn.as_deref(), Some("AS21859"));
        assert_eq!(info.org.as_deref(), Some("Zenlayer Inc"));
        assert_eq!(info.timezone.as_deref(), Some("Asia/Singapore"));
    }

    #[test]
    fn test_classify_proxy_modes() {
        let direct_geo = GeoIpInfo {
            ip: "113.57.100.15".to_string(),
            country: Some("中国".to_string()),
            country_code: Some("CN".to_string()),
            flag: "🇨🇳".to_string(),
            region: None,
            city: Some("武汉".to_string()),
            isp: None,
            org: None,
            asn: None,
            timezone: None,
            source: "ipip.net".to_string(),
            latency_ms: 40,
        };
        let proxy_geo = GeoIpInfo {
            ip: "129.227.75.121".to_string(),
            ..direct_geo.clone()
        };

        let off = SystemProxyInfo::default();
        let res_direct = classify_proxy(&off, &[], Some(&direct_geo), Some(&direct_geo), None);
        assert_eq!(res_direct.status, "direct");
        assert!(!res_direct.exit_differs_from_direct);

        let res_split = classify_proxy(&off, &[], Some(&direct_geo), Some(&proxy_geo), None);
        assert_eq!(res_split.status, "tun_or_vpn");
        assert!(res_split.exit_differs_from_direct);

        let res_tun = classify_proxy(
            &off,
            &["utun4".to_string()],
            Some(&direct_geo),
            Some(&direct_geo),
            None,
        );
        assert_eq!(res_tun.status, "tun_or_vpn");
        assert!(!res_tun.exit_differs_from_direct);

        let on = SystemProxyInfo {
            enabled: true,
            https_proxy: Some("http://127.0.0.1:7890".to_string()),
            effective_url: Some("http://127.0.0.1:7890".to_string()),
            source: Some("macOS 系统代理".to_string()),
            ..Default::default()
        };
        let res_sys = classify_proxy(&on, &[], Some(&direct_geo), Some(&proxy_geo), None);
        assert_eq!(res_sys.status, "system_proxy");
        assert!(res_sys.exit_differs_from_direct);

        let res_err = classify_proxy(&on, &[], Some(&direct_geo), None, Some("timeout"));
        assert_eq!(res_err.status, "system_proxy_error");
    }

    #[test]
    fn test_normalize_custom_proxy_input() {
        assert_eq!(normalize_custom_proxy_input(""), None);
        assert_eq!(normalize_custom_proxy_input("   "), None);
        assert_eq!(
            normalize_custom_proxy_input("7890"),
            Some("http://127.0.0.1:7890".to_string())
        );
        assert_eq!(
            normalize_custom_proxy_input("127.0.0.1:7897"),
            Some("http://127.0.0.1:7897".to_string())
        );
        assert_eq!(
            normalize_custom_proxy_input("socks5://127.0.0.1:10808"),
            Some("socks5h://127.0.0.1:10808".to_string())
        );
        assert_eq!(
            normalize_custom_proxy_input("http://127.0.0.1:6152"),
            Some("http://127.0.0.1:6152".to_string())
        );
    }

    #[test]
    fn test_parse_ippure_ipquery_and_cloudflare_trace() {
        let ippure = json!({
            "ip": "104.238.220.195",
            "asn": 23470,
            "asOrganization": "ReliableSite.Net LLC",
            "country": "United States",
            "countryCode": "US",
            "city": "Los Angeles",
            "timezone": "America/Los_Angeles"
        });
        let g1 = parse_ippure_geo_json(&ippure, 120).unwrap();
        assert_eq!(g1.ip, "104.238.220.195");
        assert_eq!(g1.country_code.as_deref(), Some("US"));
        assert_eq!(g1.flag, "🇺🇸");
        assert_eq!(g1.asn.as_deref(), Some("AS23470"));
        assert_eq!(g1.source, "ippure");

        let ipquery = json!({
            "ip": "129.227.75.121",
            "isp": { "asn": "AS21859", "org": "Zenlayer Inc", "isp": "Zenlayer Inc" },
            "location": {
                "country": "Singapore",
                "country_code": "SG",
                "state": "Central Singapore",
                "city": "Singapore",
                "timezone": "Asia/Singapore"
            }
        });
        let g2 = parse_ipquery_geo_json(&ipquery, 95).unwrap();
        assert_eq!(g2.country_code.as_deref(), Some("SG"));
        assert_eq!(g2.city.as_deref(), Some("Singapore"));
        assert_eq!(g2.source, "ipquery");

        let trace = "fl=1164f29\nh=www.cloudflare.com\nip=104.238.220.195\nloc=US\n";
        let g3 = parse_cloudflare_trace(trace, 80).unwrap();
        assert_eq!(g3.ip, "104.238.220.195");
        assert_eq!(g3.country_code.as_deref(), Some("US"));
        assert_eq!(g3.source, "cloudflare");
    }
}
