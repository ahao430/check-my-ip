use crate::diagnostics::{
    extract_port_from_url, fetch_ip_purity_with_pre_ippure, fetch_ippure_full, IpPureRaw,
    IpPurityInfo,
};
use crate::ip::{detect_system_proxy, parse_ipsb_json, GeoIpInfo};
use reqwest::{header, redirect::Policy, Client, Proxy};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter, Manager};

static BATCH_RUNNING: AtomicBool = AtomicBool::new(false);
static BATCH_CANCEL: AtomicBool = AtomicBool::new(false);

const PURITY_CACHE_TTL_MS: u64 = 12 * 60 * 60 * 1000;
const BROWSER_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

pub fn is_batch_running() -> bool {
    BATCH_RUNNING.load(Ordering::Relaxed)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ControllerConfig {
    pub url: String,
    pub secret: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyGroupSummary {
    pub name: String,
    pub now: Option<String>,
    pub all: Vec<String>,
    pub real_nodes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControllerDiscoveryResult {
    pub found: bool,
    pub authenticated: bool,
    pub needs_secret: bool,
    pub controller_url: Option<String>,
    pub has_secret: bool,
    pub version: Option<String>,
    pub mode: Option<String>,
    pub source_hint: String,
    pub groups: Vec<ProxyGroupSummary>,
    pub recommended_group: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchProgressEvent {
    pub stage: String,
    pub message: String,
    pub current: usize,
    pub total: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchNodeResult {
    pub node_name: String,
    pub is_current: bool,
    pub alive: bool,
    pub delay_ms: Option<u64>,
    pub exit_ip: Option<String>,
    pub country: Option<String>,
    pub flag: String,
    pub asn_org: Option<String>,
    pub shared_ip_count: usize,
    pub purity_score: Option<u8>,
    pub risk_score: Option<u8>,
    pub level: Option<String>,
    pub level_label: Option<String>,
    pub ai_risk_level: Option<String>,
    pub ip_type: Option<String>,
    pub is_native: Option<bool>,
    pub usage_verdict: Option<String>,
    pub recommend_score: i32,
    pub is_anomaly: bool,
    pub anomaly_reason: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchCheckReport {
    pub group_name: String,
    pub restored_node: Option<String>,
    pub checked_at_ms: u64,
    pub total_nodes: usize,
    pub alive_nodes: usize,
    pub unique_exit_ips: usize,
    pub anomaly_nodes: usize,
    pub recommended_node: Option<String>,
    pub cancelled: bool,
    pub items: Vec<BatchNodeResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedPurityEntry {
    cached_at_ms: u64,
    purity: IpPurityInfo,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn controller_config_path(app: &AppHandle) -> Option<PathBuf> {
    app.path()
        .app_data_dir()
        .ok()
        .map(|d| d.join("controller_config.json"))
}

fn purity_cache_path(app: &AppHandle) -> Option<PathBuf> {
    app.path()
        .app_data_dir()
        .ok()
        .map(|d| d.join("batch_purity_cache.json"))
}

fn load_saved_controller(app: &AppHandle) -> Option<ControllerConfig> {
    let path = controller_config_path(app)?;
    let bytes = std::fs::read(path).ok()?;
    let cfg: ControllerConfig = serde_json::from_slice(&bytes).ok()?;
    if cfg.url.trim().is_empty() {
        None
    } else {
        Some(cfg)
    }
}

fn save_controller_config_disk(app: &AppHandle, cfg: &ControllerConfig) {
    let Some(path) = controller_config_path(app) else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(bytes) = serde_json::to_vec_pretty(cfg) {
        let _ = std::fs::write(path, bytes);
    }
}

fn load_purity_cache(app: &AppHandle) -> BTreeMap<String, CachedPurityEntry> {
    let Some(path) = purity_cache_path(app) else {
        return BTreeMap::new();
    };
    let Ok(bytes) = std::fs::read(path) else {
        return BTreeMap::new();
    };
    let raw: BTreeMap<String, CachedPurityEntry> =
        serde_json::from_slice(&bytes).unwrap_or_default();
    let now = now_ms();
    raw.into_iter()
        .filter(|(_, v)| now.saturating_sub(v.cached_at_ms) <= PURITY_CACHE_TTL_MS)
        .collect()
}

fn save_purity_cache(app: &AppHandle, cache: &BTreeMap<String, CachedPurityEntry>) {
    let Some(path) = purity_cache_path(app) else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(bytes) = serde_json::to_vec(cache) {
        let _ = std::fs::write(path, bytes);
    }
}

pub fn normalize_controller_url(raw: &str) -> Option<String> {
    let mut s = raw.trim().trim_matches('"').trim_matches('\'').trim().to_string();
    if s.is_empty() {
        return None;
    }
    if s.starts_with(':') {
        s = format!("127.0.0.1{}", s);
    }
    if !s.contains("://") {
        s = format!("http://{}", s);
    }
    s = s
        .replace("://0.0.0.0:", "://127.0.0.1:")
        .replace("://[::]:", "://127.0.0.1:")
        .trim_end_matches('/')
        .to_string();
    Some(s)
}

/// Extract `external-controller` and `secret` from a Clash / Mihomo YAML configuration text.
pub fn parse_clash_yaml_controller(yaml_text: &str) -> Option<(String, Option<String>)> {
    let mut controller: Option<String> = None;
    let mut secret: Option<String> = None;

    for line in yaml_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let without_comment = match trimmed.find(" #") {
            Some(idx) => trimmed[..idx].trim(),
            None => trimmed,
        };
        if let Some(rest) = without_comment.strip_prefix("external-controller:") {
            let val = rest.trim().trim_matches('"').trim_matches('\'').trim();
            if !val.is_empty() && val != "null" && val != "~" {
                controller = normalize_controller_url(val);
            }
        } else if let Some(rest) = without_comment.strip_prefix("secret:") {
            let val = rest.trim().trim_matches('"').trim_matches('\'').trim();
            if !val.is_empty() && val != "null" && val != "~" {
                secret = Some(val.to_string());
            }
        }
    }

    controller.map(|url| (url, secret))
}

fn candidate_clash_yaml_paths() -> Vec<(PathBuf, &'static str)> {
    let mut paths = Vec::new();

    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            let base = Path::new(&appdata);
            for (rel, label) in [
                ("io.github.clash-verge-rev.clash-verge-rev\\clash-verge.yaml", "Clash Verge 配置"),
                ("io.github.clash-verge-rev.clash-verge-rev\\config.yaml", "Clash Verge 内核配置"),
                ("clash-verge\\config.yaml", "Clash Verge 配置"),
                ("mihomo-party\\work\\config.yaml", "Mihomo Party 配置"),
                ("mihomo-party\\config.yaml", "Mihomo Party 配置"),
                ("FlClash\\config.yaml", "FlClash 配置"),
                ("clash_nyanpasu\\clash-config.yaml", "Clash Nyanpasu 配置"),
                ("clash_win\\config.yaml", "Clash 配置"),
            ] {
                paths.push((base.join(rel), label));
            }
        }
        if let Ok(home) = std::env::var("USERPROFILE") {
            let base = Path::new(&home);
            for (rel, label) in [
                (".config\\clash\\config.yaml", "Clash 默认配置"),
                (".config\\mihomo\\config.yaml", "Mihomo 默认配置"),
                (".config\\clash-verge\\config.yaml", "Clash Verge 配置"),
            ] {
                paths.push((base.join(rel), label));
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            let base = Path::new(&home);
            for (rel, label) in [
                (
                    "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/config.yaml",
                    "Clash Verge 配置",
                ),
                (
                    "Library/Application Support/mihomo-party/work/config.yaml",
                    "Mihomo Party 配置",
                ),
                (
                    "Library/Application Support/FlClash/config.yaml",
                    "FlClash 配置",
                ),
                (".config/clash/config.yaml", "ClashX / Clash 配置"),
                (".config/mihomo/config.yaml", "Mihomo 配置"),
            ] {
                paths.push((base.join(rel), label));
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(home) = std::env::var("HOME") {
            let base = Path::new(&home);
            for (rel, label) in [
                (
                    ".local/share/io.github.clash-verge-rev.clash-verge-rev/config.yaml",
                    "Clash Verge 配置",
                ),
                (".config/mihomo-party/work/config.yaml", "Mihomo Party 配置"),
                (".config/FlClash/config.yaml", "FlClash 配置"),
                (".config/clash/config.yaml", "Clash 配置"),
                (".config/mihomo/config.yaml", "Mihomo 配置"),
            ] {
                paths.push((base.join(rel), label));
            }
        }
    }

    paths
}

/// Discover sibling loopback ports owned by the exact same process that listens on `proxy_port`.
/// This catches custom/rebranded Mihomo/Clash cores using random/non-9090 controller ports!
pub fn parse_sibling_loopback_ports_netstat(output: &str, proxy_port: u16) -> Vec<u16> {
    let mut target_pids = BTreeSet::new();
    let mut rows: Vec<(String, u16, String)> = Vec::new();

    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 5 {
            continue;
        }
        if !parts[0].eq_ignore_ascii_case("TCP") && !parts[0].eq_ignore_ascii_case("TCP6") {
            continue;
        }
        if !parts[3].eq_ignore_ascii_case("LISTENING") && parts[3] != "侦听" {
            continue;
        }
        let Some((host_raw, port_raw)) = parts[1].rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port_raw.parse::<u16>() else {
            continue;
        };
        let host = host_raw.trim_start_matches('[').trim_end_matches(']').to_string();
        let pid = parts[4].to_string();
        if port == proxy_port && pid != "0" {
            target_pids.insert(pid.clone());
        }
        rows.push((host, port, pid));
    }

    let mut ports = BTreeSet::new();
    for (host, port, pid) in rows {
        if !target_pids.contains(&pid) {
            continue;
        }
        if port == proxy_port || port == 53 || port == 1053 {
            continue;
        }
        if host == "127.0.0.1" || host == "::1" || host == "0.0.0.0" || host == "::" {
            ports.insert(port);
        }
    }
    ports.into_iter().collect()
}

#[cfg(target_os = "windows")]
fn discover_sibling_controller_ports(proxy_port: u16) -> Vec<u16> {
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
    parse_sibling_loopback_ports_netstat(&text, proxy_port)
}

#[cfg(target_os = "macos")]
fn discover_sibling_controller_ports(proxy_port: u16) -> Vec<u16> {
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
    let mut pids = BTreeSet::new();
    let mut entries: Vec<(String, u16)> = Vec::new();
    for line in text.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 9 {
            continue;
        }
        let pid = parts[1].to_string();
        for tok in &parts[7..] {
            if let Some((_, p_str)) = tok.rsplit_once(':') {
                if let Ok(port) = p_str.parse::<u16>() {
                    if port == proxy_port {
                        pids.insert(pid.clone());
                    }
                    entries.push((pid.clone(), port));
                }
            }
        }
    }
    entries
        .into_iter()
        .filter(|(pid, p)| pids.contains(pid) && *p != proxy_port && *p != 53 && *p != 1053)
        .map(|(_, p)| p)
        .collect::<BTreeSet<u16>>()
        .into_iter()
        .collect()
}

#[cfg(target_os = "linux")]
fn discover_sibling_controller_ports(_proxy_port: u16) -> Vec<u16> {
    Vec::new()
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
fn discover_sibling_controller_ports(_proxy_port: u16) -> Vec<u16> {
    Vec::new()
}

fn build_local_controller_client() -> Result<Client, String> {
    Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(2200))
        .build()
        .map_err(|e| format!("创建本地控制客户端失败: {}", e))
}

fn auth_headers(secret: Option<&str>) -> header::HeaderMap {
    let mut map = header::HeaderMap::new();
    if let Some(s) = secret.map(|x| x.trim()).filter(|x| !x.is_empty()) {
        if let Ok(val) = header::HeaderValue::from_str(&format!("Bearer {}", s)) {
            map.insert(header::AUTHORIZATION, val);
        }
    }
    map
}

fn url_encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            other => {
                out.push_str(&format!("%{:02X}", other));
            }
        }
    }
    out
}

fn is_meta_or_group_type(proxy_type: &str) -> bool {
    matches!(
        proxy_type.to_ascii_lowercase().as_str(),
        "selector"
            | "urltest"
            | "fallback"
            | "loadbalance"
            | "relay"
            | "direct"
            | "reject"
            | "rejectdrop"
            | "pass"
            | "compatible"
    )
}

pub fn extract_selector_groups_from_proxies_json(
    proxies_root: &Value,
    mode: Option<&str>,
) -> (Vec<ProxyGroupSummary>, Option<String>) {
    let Some(proxies_obj) = proxies_root.get("proxies").and_then(|v| v.as_object()) else {
        return (Vec::new(), None);
    };

    let mut non_leaf_names = BTreeSet::new();
    for (name, item) in proxies_obj {
        let ptype = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if is_meta_or_group_type(ptype) {
            non_leaf_names.insert(name.clone());
        }
    }
    for builtin in ["DIRECT", "REJECT", "REJECT-DROP", "PASS", "GLOBAL"] {
        non_leaf_names.insert(builtin.to_string());
    }

    let is_global_mode = mode.is_some_and(|m| m.eq_ignore_ascii_case("global"));
    let mut groups = Vec::new();

    for (name, item) in proxies_obj {
        let ptype = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if !ptype.eq_ignore_ascii_case("Selector") {
            continue;
        }
        if name == "GLOBAL" && !is_global_mode {
            continue;
        }
        let now = item
            .get("now")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let all: Vec<String> = item
            .get("all")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        let real_nodes: Vec<String> = all
            .iter()
            .filter(|n| !non_leaf_names.contains(*n))
            .cloned()
            .collect();

        if !real_nodes.is_empty() {
            groups.push(ProxyGroupSummary {
                name: name.clone(),
                now,
                all,
                real_nodes,
            });
        }
    }

    let group_rank = |g: &ProxyGroupSummary| -> (u8, usize) {
        let lower = g.name.to_ascii_lowercase();
        let prio = if is_global_mode && g.name == "GLOBAL" {
            0
        } else if g.name == "PROXY"
            || g.name.contains("节点选择")
            || g.name.contains("手动切换")
            || g.name.contains("代理模式")
            || lower == "proxy"
            || lower.contains("select")
        {
            1
        } else {
            2
        };
        (prio, usize::MAX - g.real_nodes.len())
    };

    groups.sort_by_key(group_rank);
    let recommended = groups.first().map(|g| g.name.clone());
    (groups, recommended)
}

async fn probe_controller_candidate(
    client: &Client,
    url: &str,
    secret: Option<&str>,
    source_hint: &str,
) -> Option<ControllerDiscoveryResult> {
    let headers = auth_headers(secret);
    let ver_resp = client
        .get(format!("{}/version", url))
        .headers(headers.clone())
        .send()
        .await
        .ok()?;

    let status = ver_resp.status().as_u16();
    if status == 401 || status == 403 {
        return Some(ControllerDiscoveryResult {
            found: true,
            authenticated: false,
            needs_secret: true,
            controller_url: Some(url.to_string()),
            has_secret: secret.is_some_and(|s| !s.trim().is_empty()),
            version: None,
            mode: None,
            source_hint: source_hint.to_string(),
            groups: Vec::new(),
            recommended_group: None,
            message: format!("已发现控制接口 {}，需要填写访问密钥 (Secret)", url),
        });
    }

    if !ver_resp.status().is_success() {
        return None;
    }

    let ver_json: Value = ver_resp.json().await.ok()?;
    let version = ver_json
        .get("version")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    if version.is_none() && ver_json.get("hello").is_none() {
        return None;
    }

    let mode = match client
        .get(format!("{}/configs", url))
        .headers(headers.clone())
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r
            .json::<Value>()
            .await
            .ok()
            .and_then(|j| j.get("mode").and_then(|m| m.as_str()).map(|s| s.to_string())),
        _ => None,
    };

    let proxies_json = match client
        .get(format!("{}/proxies", url))
        .headers(headers)
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r.json::<Value>().await.ok(),
        _ => None,
    };

    let (groups, recommended_group) = match &proxies_json {
        Some(j) => extract_selector_groups_from_proxies_json(j, mode.as_deref()),
        None => (Vec::new(), None),
    };

    let total_nodes = recommended_group
        .as_deref()
        .and_then(|rg| groups.iter().find(|g| g.name == rg))
        .map(|g| g.real_nodes.len())
        .unwrap_or(0);

    Some(ControllerDiscoveryResult {
        found: true,
        authenticated: true,
        needs_secret: false,
        controller_url: Some(url.to_string()),
        has_secret: secret.is_some_and(|s| !s.trim().is_empty()),
        version,
        mode,
        source_hint: source_hint.to_string(),
        groups,
        recommended_group,
        message: format!("已连接代理内核 ({}) · 可检节点 {} 个", source_hint, total_nodes),
    })
}

async fn resolve_active_controller(
    app: &AppHandle,
    override_url: Option<String>,
    override_secret: Option<String>,
) -> Result<ControllerDiscoveryResult, String> {
    let client = build_local_controller_client()?;

    if let Some(raw_url) = override_url.filter(|s| !s.trim().is_empty()) {
        let url = normalize_controller_url(&raw_url)
            .ok_or_else(|| "控制接口地址格式无效".to_string())?;
        let clean_secret = override_secret.filter(|s| !s.trim().is_empty());
        if let Some(res) =
            probe_controller_candidate(&client, &url, clean_secret.as_deref(), "手动配置").await
        {
            if res.authenticated {
                save_controller_config_disk(
                    app,
                    &ControllerConfig {
                        url: url.clone(),
                        secret: clean_secret,
                    },
                );
            }
            return Ok(res);
        }
        return Err(format!("无法连接控制接口 {}，请确认代理客户端已开启 External Controller", url));
    }

    let mut candidates: Vec<(String, Option<String>, String)> = Vec::new();
    let mut seen_urls = BTreeSet::new();

    if let Some(saved) = load_saved_controller(app) {
        if let Some(u) = normalize_controller_url(&saved.url) {
            seen_urls.insert(u.clone());
            candidates.push((u, saved.secret, "已保存配置".to_string()));
        }
    }

    for (path, label) in candidate_clash_yaml_paths() {
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Some((url, secret)) = parse_clash_yaml_controller(&text) {
                if seen_urls.insert(url.clone()) || secret.is_some() {
                    candidates.push((url, secret, label.to_string()));
                }
            }
        }
    }

    let sys_proxy = detect_system_proxy();
    if let Some(proxy_url) = sys_proxy.effective_url.as_deref() {
        if let Some(proxy_port) = extract_port_from_url(proxy_url) {
            for port in discover_sibling_controller_ports(proxy_port) {
                let u = format!("http://127.0.0.1:{}", port);
                if seen_urls.insert(u.clone()) {
                    candidates.push((u, None, format!("代理进程本地端口 :{}", port)));
                }
            }
        }
    }

    for default_port in [9090u16, 9097, 6170, 9091] {
        let u = format!("http://127.0.0.1:{}", default_port);
        if seen_urls.insert(u.clone()) {
            candidates.push((u, None, format!("默认端口 :{}", default_port)));
        }
    }

    let mut unauthorized_fallback: Option<ControllerDiscoveryResult> = None;
    for (url, secret, hint) in candidates {
        if let Some(res) =
            probe_controller_candidate(&client, &url, secret.as_deref(), &hint).await
        {
            if res.authenticated {
                return Ok(res);
            }
            if unauthorized_fallback.is_none() {
                unauthorized_fallback = Some(res);
            }
        }
    }

    if let Some(unauth) = unauthorized_fallback {
        return Ok(unauth);
    }

    Ok(ControllerDiscoveryResult {
        found: false,
        authenticated: false,
        needs_secret: false,
        controller_url: None,
        has_secret: false,
        version: None,
        mode: None,
        source_hint: "未发现".to_string(),
        groups: Vec::new(),
        recommended_group: None,
        message: "未自动发现 Clash / Mihomo 本地控制端口，可在下方手动填入地址与密钥".to_string(),
    })
}

#[tauri::command]
pub async fn discover_proxy_controller(
    app: AppHandle,
    controller_url: Option<String>,
    secret: Option<String>,
) -> Result<ControllerDiscoveryResult, String> {
    resolve_active_controller(&app, controller_url, secret).await
}

async fn set_clash_group_node(
    client: &Client,
    controller_url: &str,
    secret: Option<&str>,
    group_name: &str,
    node_name: &str,
) -> Result<(), String> {
    let url = format!(
        "{}/proxies/{}",
        controller_url,
        url_encode_segment(group_name)
    );
    let resp = client
        .put(&url)
        .headers(auth_headers(secret))
        .json(&json!({ "name": node_name }))
        .send()
        .await
        .map_err(|e| format!("切换节点请求失败: {}", e))?;

    if resp.status().is_success() || resp.status().as_u16() == 204 {
        Ok(())
    } else {
        Err(format!("切换节点返回 HTTP {}", resp.status()))
    }
}

async fn probe_clash_node_delay(
    client: &Client,
    controller_url: &str,
    secret: Option<&str>,
    node_name: &str,
) -> Option<u64> {
    let url = format!(
        "{}/proxies/{}/delay?url=http%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=2400",
        controller_url,
        url_encode_segment(node_name)
    );
    let resp = client
        .get(&url)
        .headers(auth_headers(secret))
        .timeout(Duration::from_millis(2800))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val: Value = resp.json().await.ok()?;
    val.get("delay").and_then(|d| d.as_u64()).filter(|d| *d > 0)
}

fn build_fresh_connection_proxy_client(proxy_url: Option<&str>) -> Result<Client, String> {
    let mut default_headers = header::HeaderMap::new();
    default_headers.insert(header::CONNECTION, header::HeaderValue::from_static("close"));

    let mut builder = Client::builder()
        .pool_max_idle_per_host(0)
        .default_headers(default_headers)
        .redirect(Policy::limited(3))
        .user_agent(BROWSER_UA)
        .timeout(Duration::from_millis(3800));

    if let Some(url) = proxy_url {
        let proxy = Proxy::all(url).map_err(|e| format!("无效代理端口 {}: {}", url, e))?;
        builder = builder.proxy(proxy);
    }
    builder
        .build()
        .map_err(|e| format!("创建节点拨测客户端失败: {}", e))
}

async fn probe_single_switched_exit(proxy_client: &Client) -> Option<(GeoIpInfo, Option<IpPureRaw>)> {
    if let Some((geo, raw)) = fetch_ippure_full(proxy_client).await {
        return Some((geo, Some(raw)));
    }
    let start = Instant::now();
    let resp = proxy_client
        .get("https://api.ip.sb/geoip")
        .timeout(Duration::from_millis(3200))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val: Value = resp.json().await.ok()?;
    let geo = parse_ipsb_json(&val, start.elapsed().as_millis() as u64).ok()?;
    Some((geo, None))
}

#[tauri::command]
pub fn cancel_batch_node_check() {
    BATCH_CANCEL.store(true, Ordering::Relaxed);
}

#[tauri::command]
pub async fn switch_proxy_node(
    app: AppHandle,
    group_name: String,
    node_name: String,
    controller_url: Option<String>,
    secret: Option<String>,
) -> Result<(), String> {
    let client = build_local_controller_client()?;
    let (base_url, resolved_secret) = if let Some(u) = controller_url
        .as_deref()
        .and_then(normalize_controller_url)
    {
        (u, secret.or_else(|| load_saved_controller(&app).and_then(|c| c.secret)))
    } else {
        let disc = resolve_active_controller(&app, None, None).await?;
        let u = disc
            .controller_url
            .ok_or_else(|| "未找到可用的代理控制端口".to_string())?;
        let s = secret.or_else(|| load_saved_controller(&app).and_then(|c| c.secret));
        (u, s)
    };

    set_clash_group_node(
        &client,
        &base_url,
        resolved_secret.as_deref(),
        &group_name,
        &node_name,
    )
    .await
}

#[tauri::command]
pub async fn run_batch_node_check(
    app: AppHandle,
    group_name: String,
    controller_url: Option<String>,
    secret: Option<String>,
) -> Result<BatchCheckReport, String> {
    if BATCH_RUNNING
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("节点批量体检正在进行中，请稍候".to_string());
    }
    BATCH_CANCEL.store(false, Ordering::Relaxed);

    struct RunningGuard;
    impl Drop for RunningGuard {
        fn drop(&mut self) {
            BATCH_RUNNING.store(false, Ordering::SeqCst);
        }
    }
    let _guard = RunningGuard;

    let saved_secret = load_saved_controller(&app).and_then(|c| c.secret);
    let effective_secret = secret
        .filter(|s| !s.trim().is_empty())
        .or(saved_secret);

    let discovery =
        resolve_active_controller(&app, controller_url, effective_secret.clone()).await?;
    if !discovery.authenticated {
        return Err(discovery.message);
    }
    let base_url = discovery
        .controller_url
        .ok_or_else(|| "未获取到控制接口地址".to_string())?;

    let group = discovery
        .groups
        .into_iter()
        .find(|g| g.name == group_name)
        .ok_or_else(|| format!("未找到策略分组 {}", group_name))?;

    let nodes = group.real_nodes;
    if nodes.is_empty() {
        return Err("该分组下没有可检测的真实节点".to_string());
    }
    let original_now = group.now.clone();
    let total_nodes = nodes.len();

    let ctrl_client = build_local_controller_client()?;
    let emit_progress = |stage: &str, msg: String, current: usize, total: usize| {
        let _ = app.emit(
            "batch-check-progress",
            BatchProgressEvent {
                stage: stage.to_string(),
                message: msg,
                current,
                total,
            },
        );
    };

    // Stage 0: Zero-switch parallel delay sweep via Clash native /delay endpoint
    emit_progress(
        "delay",
        format!("第 1/3 步：并发测速筛查连通节点 (共 {} 个)…", total_nodes),
        0,
        total_nodes,
    );

    let delay_sem = Arc::new(tokio::sync::Semaphore::new(10));
    let mut delay_handles = Vec::with_capacity(total_nodes);
    for node in &nodes {
        let sem = delay_sem.clone();
        let c = ctrl_client.clone();
        let u = base_url.clone();
        let s = effective_secret.clone();
        let n = node.clone();
        delay_handles.push(tokio::spawn(async move {
            let _permit = sem.acquire().await.ok();
            let ms = probe_clash_node_delay(&c, &u, s.as_deref(), &n).await;
            (n, ms)
        }));
    }

    let mut delay_map: BTreeMap<String, Option<u64>> = BTreeMap::new();
    for (idx, h) in delay_handles.into_iter().enumerate() {
        if let Ok((name, ms)) = h.await {
            delay_map.insert(name, ms);
        }
        if (idx + 1) % 4 == 0 || idx + 1 == total_nodes {
            emit_progress(
                "delay",
                format!("第 1/3 步：已完成连通性测速 ({}/{})", idx + 1, total_nodes),
                idx + 1,
                total_nodes,
            );
        }
    }

    let alive_list: Vec<String> = nodes
        .iter()
        .filter(|n| delay_map.get(*n).and_then(|x| *x).is_some())
        .cloned()
        .collect();

    // Stage 1: Fast exit-IP & IPPure single-shot sweep on alive nodes, then immediately restore original node
    let sys_proxy = detect_system_proxy();
    let probe_client = build_fresh_connection_proxy_client(sys_proxy.effective_url.as_deref())?;
    let mut node_exit_map: BTreeMap<String, (GeoIpInfo, Option<IpPureRaw>)> = BTreeMap::new();

    for (i, node) in alive_list.iter().enumerate() {
        if BATCH_CANCEL.load(Ordering::Relaxed) {
            break;
        }
        emit_progress(
            "exit_ip",
            format!(
                "第 2/3 步：探测出口 IP 与欺诈分 ({}/{}) · {}",
                i + 1,
                alive_list.len(),
                node
            ),
            i + 1,
            alive_list.len(),
        );
        if set_clash_group_node(
            &ctrl_client,
            &base_url,
            effective_secret.as_deref(),
            &group_name,
            node,
        )
        .await
        .is_ok()
        {
            tokio::time::sleep(Duration::from_millis(85)).await;
            if let Some(exit_res) = probe_single_switched_exit(&probe_client).await {
                node_exit_map.insert(node.clone(), exit_res);
            }
        }
    }

    // Guaranteed restoration of user's original selected node BEFORE Stage 2 enrichment!
    if let Some(orig) = original_now.as_deref() {
        let _ = set_clash_group_node(
            &ctrl_client,
            &base_url,
            effective_secret.as_deref(),
            &group_name,
            orig,
        )
        .await;
    }

    let cancelled = BATCH_CANCEL.load(Ordering::Relaxed);

    // Stage 2: Deduplicate unique exit IPs + 12h disk cache + concurrent multi-source purity enrichment
    let mut ip_occurrence: BTreeMap<String, usize> = BTreeMap::new();
    let mut unique_ips: BTreeMap<String, Option<IpPureRaw>> = BTreeMap::new();
    for (geo, raw) in node_exit_map.values() {
        *ip_occurrence.entry(geo.ip.clone()).or_insert(0) += 1;
        unique_ips
            .entry(geo.ip.clone())
            .and_modify(|existing| {
                if existing.is_none() && raw.is_some() {
                    *existing = raw.clone();
                }
            })
            .or_insert_with(|| raw.clone());
    }

    let unique_total = unique_ips.len();
    let mut purity_cache = load_purity_cache(&app);
    let mut resolved_purity: BTreeMap<String, IpPurityInfo> = BTreeMap::new();
    let mut uncached_targets: Vec<(String, Option<IpPureRaw>)> = Vec::new();

    for (ip, pre_ippure) in &unique_ips {
        if let Some(cached) = purity_cache.get(ip) {
            resolved_purity.insert(ip.clone(), cached.purity.clone());
        } else {
            uncached_targets.push((ip.clone(), pre_ippure.clone()));
        }
    }

    if !uncached_targets.is_empty() && !cancelled {
        emit_progress(
            "purity",
            format!(
                "第 3/3 步：去重后仅需深度核验 {} 个独立落地 IP (原节点已恢复)…",
                uncached_targets.len()
            ),
            0,
            uncached_targets.len(),
        );
        let enrich_client =
            crate::ip::build_proxy_client(sys_proxy.effective_url.as_deref())?;
        let sem = Arc::new(tokio::sync::Semaphore::new(4));
        let mut tasks = Vec::with_capacity(uncached_targets.len());

        for (ip, pre_raw) in uncached_targets {
            let sem_c = sem.clone();
            let cli_c = enrich_client.clone();
            tasks.push(tokio::spawn(async move {
                let _permit = sem_c.acquire().await.ok();
                let info = fetch_ip_purity_with_pre_ippure(&cli_c, &ip, pre_raw).await;
                (ip, info)
            }));
        }

        let task_total = tasks.len();
        for (idx, t) in tasks.into_iter().enumerate() {
            if let Ok((ip, Some(info))) = t.await {
                purity_cache.insert(
                    ip.clone(),
                    CachedPurityEntry {
                        cached_at_ms: now_ms(),
                        purity: info.clone(),
                    },
                );
                resolved_purity.insert(ip, info);
            }
            emit_progress(
                "purity",
                format!("第 3/3 步：已完成纯净度评估 ({}/{})", idx + 1, task_total),
                idx + 1,
                task_total,
            );
        }
        save_purity_cache(&app, &purity_cache);
    }

    // Assemble & rank final report
    let mut items: Vec<BatchNodeResult> = Vec::with_capacity(total_nodes);
    for node in &nodes {
        let is_current = original_now.as_deref() == Some(node.as_str());
        let delay_ms = delay_map.get(node).and_then(|x| *x);

        if delay_ms.is_none() {
            items.push(BatchNodeResult {
                node_name: node.clone(),
                is_current,
                alive: false,
                delay_ms: None,
                exit_ip: None,
                country: None,
                flag: "⚪".to_string(),
                asn_org: None,
                shared_ip_count: 0,
                purity_score: None,
                risk_score: None,
                level: None,
                level_label: None,
                ai_risk_level: None,
                ip_type: None,
                is_native: None,
                usage_verdict: None,
                recommend_score: -1000,
                is_anomaly: true,
                anomaly_reason: Some("节点超时不可达".to_string()),
                error: Some("超时不可达".to_string()),
            });
            continue;
        }

        let Some((geo, _)) = node_exit_map.get(node) else {
            items.push(BatchNodeResult {
                node_name: node.clone(),
                is_current,
                alive: true,
                delay_ms,
                exit_ip: None,
                country: None,
                flag: "🌐".to_string(),
                asn_org: None,
                shared_ip_count: 0,
                purity_score: None,
                risk_score: None,
                level: None,
                level_label: None,
                ai_risk_level: None,
                ip_type: None,
                is_native: None,
                usage_verdict: None,
                recommend_score: -100,
                is_anomaly: cancelled,
                anomaly_reason: Some(if cancelled {
                    "已取消检测".to_string()
                } else {
                    "出口探测超时".to_string()
                }),
                error: Some("未获取到落地 IP".to_string()),
            });
            continue;
        };

        let shared_count = ip_occurrence.get(&geo.ip).copied().unwrap_or(1);
        let purity = resolved_purity.get(&geo.ip);

        let purity_val = purity.map(|p| p.purity_score as i32).unwrap_or(50);
        let latency_bonus = match delay_ms.unwrap_or(1500) {
            0..=220 => 30,
            221..=450 => 22,
            451..=800 => 12,
            801..=1300 => 3,
            _ => -10,
        };
        let native_res_bonus = match purity {
            Some(p) if p.is_residential == Some(true) && p.is_native == Some(true) => 18,
            Some(p) if p.is_residential == Some(true) => 10,
            Some(p) if p.is_native == Some(true) => 4,
            _ => 0,
        };
        let ai_penalty = match purity.map(|p| p.ai_risk_level.as_str()) {
            Some("high") => -35,
            Some("caution") => -6,
            _ => 0,
        };
        let recommend_score = purity_val + latency_bonus + native_res_bonus + ai_penalty;

        let (is_anomaly, anomaly_reason) = match purity {
            Some(p) if p.risk_score > 65 || p.peak_risk_score >= 70 => (
                true,
                Some(format!("高危脏 IP (风险 {} · {})", p.risk_score, p.ip_type)),
            ),
            _ if delay_ms.unwrap_or(0) > 1500 => {
                (true, Some(format!("延迟过高 ({} ms)", delay_ms.unwrap_or(0))))
            }
            _ => (false, None),
        };

        items.push(BatchNodeResult {
            node_name: node.clone(),
            is_current,
            alive: true,
            delay_ms,
            exit_ip: Some(geo.ip.clone()),
            country: geo.country.clone().or_else(|| geo.country_code.clone()),
            flag: geo.flag.clone(),
            asn_org: geo.org.clone().or_else(|| geo.asn.clone()),
            shared_ip_count: shared_count,
            purity_score: purity.map(|p| p.purity_score),
            risk_score: purity.map(|p| p.risk_score),
            level: purity.map(|p| p.level.clone()),
            level_label: purity.map(|p| p.level_label.clone()),
            ai_risk_level: purity.map(|p| p.ai_risk_level.clone()),
            ip_type: purity.map(|p| p.ip_type.clone()),
            is_native: purity.and_then(|p| p.is_native),
            usage_verdict: purity.map(|p| p.usage_verdict.clone()),
            recommend_score,
            is_anomaly,
            anomaly_reason,
            error: None,
        });
    }

    items.sort_by(|a, b| {
        b.alive
            .cmp(&a.alive)
            .then_with(|| b.recommend_score.cmp(&a.recommend_score))
            .then_with(|| {
                a.delay_ms
                    .unwrap_or(u64::MAX)
                    .cmp(&b.delay_ms.unwrap_or(u64::MAX))
            })
    });

    let recommended_node = items
        .iter()
        .find(|i| i.alive && !i.is_anomaly)
        .or_else(|| items.iter().find(|i| i.alive))
        .map(|i| i.node_name.clone());

    let anomaly_nodes = items.iter().filter(|i| i.is_anomaly).count();

    Ok(BatchCheckReport {
        group_name,
        restored_node: original_now,
        checked_at_ms: now_ms(),
        total_nodes,
        alive_nodes: alive_list.len(),
        unique_exit_ips: unique_total,
        anomaly_nodes,
        recommended_node,
        cancelled,
        items,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_clash_yaml_controller() {
        let yaml = r#"
mixed-port: 7897
allow-lan: true
external-controller: '0.0.0.0:9097' # local controller
secret: "my-secret-token"
"#;
        let (url, secret) = parse_clash_yaml_controller(yaml).unwrap();
        assert_eq!(url, "http://127.0.0.1:9097");
        assert_eq!(secret.as_deref(), Some("my-secret-token"));

        let short_yaml = "external-controller: :9090\nsecret: \"\"\n";
        let (url2, sec2) = parse_clash_yaml_controller(short_yaml).unwrap();
        assert_eq!(url2, "http://127.0.0.1:9090");
        assert!(sec2.is_none());
    }

    #[test]
    fn test_parse_sibling_loopback_ports_netstat() {
        let sample = r#"
  TCP    0.0.0.0:6864           0.0.0.0:0              LISTENING       21104
  TCP    0.0.0.0:1053           0.0.0.0:0              LISTENING       21104
  TCP    127.0.0.1:19432        0.0.0.0:0              LISTENING       21104
  TCP    127.0.0.1:5173         0.0.0.0:0              LISTENING       9988
"#;
        let ports = parse_sibling_loopback_ports_netstat(sample, 6864);
        assert_eq!(ports, vec![19432]);
    }

    #[test]
    fn test_extract_selector_groups_filters_meta_nodes() {
        let sample = json!({
            "proxies": {
                "节点选择": {
                    "type": "Selector",
                    "now": "美国 01",
                    "all": ["自动选择", "DIRECT", "REJECT", "香港 01", "美国 01"]
                },
                "自动选择": {
                    "type": "URLTest",
                    "now": "香港 01",
                    "all": ["香港 01", "美国 01"]
                },
                "香港 01": { "type": "Shadowsocks" },
                "美国 01": { "type": "Vless" },
                "DIRECT": { "type": "Direct" },
                "REJECT": { "type": "Reject" }
            }
        });
        let (groups, rec) = extract_selector_groups_from_proxies_json(&sample, Some("rule"));
        assert_eq!(groups.len(), 1);
        assert_eq!(rec.as_deref(), Some("节点选择"));
        assert_eq!(groups[0].real_nodes, vec!["香港 01", "美国 01"]);
    }
}
