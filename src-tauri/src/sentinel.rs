use crate::ip::{build_proxy_client, collect_ip_snapshot, collect_local_network, resolve_effective_proxy, IpSnapshot};
use crate::tray::update_tray_indicator;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter, Manager};

const SENTINEL_POLL_SECS: u64 = 25;
const FORCE_REFRESH_MS: u64 = 15 * 60 * 1000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SentinelConfig {
    pub enabled: bool,
    pub notify_enabled: bool,
    pub strict_ai_mode: bool,
}

impl Default for SentinelConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            notify_enabled: true,
            strict_ai_mode: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SentinelAlert {
    pub code: String,
    /// "danger" | "warn"
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub exit_ip: Option<String>,
    pub triggered_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SentinelStatus {
    pub enabled: bool,
    pub notify_enabled: bool,
    pub strict_ai_mode: bool,
    /// "healthy" | "warn" | "danger" | "idle"
    pub health: String,
    pub health_label: String,
    pub last_exit_ip: Option<String>,
    pub last_checked_ms: u64,
    pub active_alerts: Vec<SentinelAlert>,
}

struct SentinelInner {
    config: SentinelConfig,
    health: String,
    health_label: String,
    last_exit_ip: Option<String>,
    last_probe_sig: Option<String>,
    last_checked_ms: u64,
    active_alerts: Vec<SentinelAlert>,
    notified_keys: BTreeSet<String>,
}

impl Default for SentinelInner {
    fn default() -> Self {
        Self {
            config: SentinelConfig::default(),
            health: "idle".to_string(),
            health_label: "等待首次巡检".to_string(),
            last_exit_ip: None,
            last_probe_sig: None,
            last_checked_ms: 0,
            active_alerts: Vec::new(),
            notified_keys: BTreeSet::new(),
        }
    }
}

fn state_lock() -> &'static Mutex<SentinelInner> {
    static STATE: OnceLock<Mutex<SentinelInner>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(SentinelInner::default()))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn config_file_path(app: &AppHandle) -> Option<PathBuf> {
    app.path()
        .app_data_dir()
        .ok()
        .map(|dir| dir.join("sentinel_config.json"))
}

fn load_persisted_config(app: &AppHandle) -> SentinelConfig {
    let Some(path) = config_file_path(app) else {
        return SentinelConfig::default();
    };
    let Ok(bytes) = std::fs::read(path) else {
        return SentinelConfig::default();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

fn save_persisted_config(app: &AppHandle, cfg: &SentinelConfig) {
    let Some(path) = config_file_path(app) else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_vec_pretty(cfg) {
        let _ = std::fs::write(path, json);
    }
}

pub fn evaluate_snapshot_alerts(
    snap: &IpSnapshot,
    strict_ai_mode: bool,
) -> (String, String, Vec<SentinelAlert>) {
    let mut alerts = Vec::new();
    let ts = snap.checked_at_ms;
    let exit_ip = snap
        .proxy_ip
        .as_ref()
        .or(snap.direct_ip.as_ref())
        .map(|g| g.ip.clone());

    if snap.proxy_detection.status == "system_proxy_error" {
        alerts.push(SentinelAlert {
            code: "proxy_error".to_string(),
            severity: "danger".to_string(),
            title: "系统代理连接异常".to_string(),
            detail: snap.proxy_detection.detail.clone(),
            exit_ip: exit_ip.clone(),
            triggered_at_ms: ts,
        });
    }

    if snap.dns.leak_status == "leaked" {
        alerts.push(SentinelAlert {
            code: "dns_leaked".to_string(),
            severity: "danger".to_string(),
            title: "疑似发生 DNS 泄漏".to_string(),
            detail: snap.dns.leak_detail.clone(),
            exit_ip: exit_ip.clone(),
            triggered_at_ms: ts,
        });
    }

    if snap.google_region.status == "sent_to_cn" {
        alerts.push(SentinelAlert {
            code: "sent_to_cn".to_string(),
            severity: "danger".to_string(),
            title: "节点已被 Google 送中 (CN)".to_string(),
            detail: snap.google_region.detail.clone(),
            exit_ip: exit_ip.clone(),
            triggered_at_ms: ts,
        });
    }

    if let Some(purity) = &snap.ip_purity {
        let is_proxy_mode = snap.proxy_detection.status != "direct";
        if purity.risk_score > 65 || (strict_ai_mode && purity.peak_risk_score >= 70) {
            alerts.push(SentinelAlert {
                code: "dirty_ip".to_string(),
                severity: "danger".to_string(),
                title: format!(
                    "节点风控高危 (风险 {} · {})",
                    purity.risk_score, purity.ip_type
                ),
                detail: purity.usage_verdict.clone(),
                exit_ip: Some(purity.ip.clone()),
                triggered_at_ms: ts,
            });
        } else if is_proxy_mode && strict_ai_mode && purity.risk_score >= 48 {
            alerts.push(SentinelAlert {
                code: "moderate_risk_ip".to_string(),
                severity: "warn".to_string(),
                title: format!("节点存在轻度风控风险 (风险 {})", purity.risk_score),
                detail: purity.usage_verdict.clone(),
                exit_ip: Some(purity.ip.clone()),
                triggered_at_ms: ts,
            });
        }
    }

    if snap.proxy_detection.status != "direct" {
        if let Some(nq) = &snap.node_quality {
            let google_ok = nq.probes.iter().any(|p| p.name == "Google" && p.ok);
            let blocked_ai: Vec<&str> = nq
                .probes
                .iter()
                .filter(|p| {
                    (p.name == "ChatGPT" || p.name == "Claude")
                        && (!p.ok && (p.status_code == Some(403) || google_ok))
                })
                .map(|p| p.name.as_str())
                .collect();

            if !blocked_ai.is_empty() {
                alerts.push(SentinelAlert {
                    code: "ai_blocked".to_string(),
                    severity: "warn".to_string(),
                    title: format!("AI 服务受限 ({})", blocked_ai.join(" / ")),
                    detail: "当前节点外网已通，但访问 AI 平台受阻或触发 403 风控盾".to_string(),
                    exit_ip: exit_ip.clone(),
                    triggered_at_ms: ts,
                });
            }
        }
    }

    let has_danger = alerts.iter().any(|a| a.severity == "danger");
    let has_warn = alerts.iter().any(|a| a.severity == "warn");
    let slow_latency = snap
        .node_quality
        .as_ref()
        .and_then(|q| q.avg_latency_ms)
        .is_some_and(|ms| ms > 1200);

    let (health, health_label) = if has_danger {
        ("danger".to_string(), "发现高危网络异常".to_string())
    } else if has_warn || slow_latency {
        ("warn".to_string(), "轻度风险 / 延迟偏高".to_string())
    } else {
        ("healthy".to_string(), "网络健康纯净".to_string())
    };

    (health, health_label, alerts)
}

fn format_tray_tooltip(snap: &IpSnapshot, health: &str, health_label: &str) -> String {
    let ip_part = if let Some(p) = &snap.proxy_ip {
        format!("{} {}", p.flag, p.ip)
    } else if let Some(d) = &snap.direct_ip {
        format!("{} {}", d.flag, d.ip)
    } else {
        "未获取出口 IP".to_string()
    };

    let purity_part = match &snap.ip_purity {
        Some(p) => format!("纯净 {}/100", p.purity_score),
        None => health_label.to_string(),
    };

    let prefix = match health {
        "danger" => "Check My IP [告警]",
        "warn" => "Check My IP [注意]",
        _ => "Check My IP",
    };

    format!("{} · {} · {}", prefix, ip_part, purity_part)
}

#[cfg(target_os = "windows")]
fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn send_native_os_notification(title: &str, body: &str) {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        let xml_title = escape_xml(title);
        let xml_body = escape_xml(body);
        let script = r#"
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] > $null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$payload = "<toast><visual><binding template='ToastGeneric'><text>$($env:CMI_TOAST_TITLE)</text><text>$($env:CMI_TOAST_BODY)</text></binding></visual></toast>"
$xml.LoadXml($payload)
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe').Show($toast)
"#;
        let _ = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .env("CMI_TOAST_TITLE", xml_title)
            .env("CMI_TOAST_BODY", xml_body)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }

    #[cfg(target_os = "macos")]
    {
        let safe_title = title.replace('\\', "\\\\").replace('"', "\\\"");
        let safe_body = body.replace('\\', "\\\\").replace('"', "\\\"");
        let osa = format!(
            "display notification \"{}\" with title \"{}\"",
            safe_body, safe_title
        );
        let _ = std::process::Command::new("osascript")
            .args(["-e", &osa])
            .spawn();
    }

    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("notify-send")
            .args(["-a", "Check My IP", title, body])
            .spawn();
    }
}

fn build_status(inner: &SentinelInner) -> SentinelStatus {
    SentinelStatus {
        enabled: inner.config.enabled,
        notify_enabled: inner.config.notify_enabled,
        strict_ai_mode: inner.config.strict_ai_mode,
        health: inner.health.clone(),
        health_label: inner.health_label.clone(),
        last_exit_ip: inner.last_exit_ip.clone(),
        last_checked_ms: inner.last_checked_ms,
        active_alerts: inner.active_alerts.clone(),
    }
}

pub fn apply_snapshot_to_sentinel(app: &AppHandle, snap: &IpSnapshot, allow_os_notify: bool) {
    let exit_ip = snap
        .proxy_ip
        .as_ref()
        .or(snap.direct_ip.as_ref())
        .map(|g| g.ip.clone());

    let mut to_notify: Vec<(String, String)> = Vec::new();
    let (status_payload, tooltip, tray_health) = {
        let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        let (health, health_label, alerts) =
            evaluate_snapshot_alerts(snap, guard.config.strict_ai_mode);

        // Reset deduplication cache when exit IP changes so switching back to a dirty IP warns again
        if guard.last_exit_ip != exit_ip {
            guard.notified_keys.clear();
        }

        if allow_os_notify && guard.config.enabled && guard.config.notify_enabled {
            for alert in &alerts {
                if alert.severity == "danger" || alert.code == "ai_blocked" {
                    let key = format!(
                        "{}:{}",
                        alert.exit_ip.as_deref().unwrap_or("none"),
                        alert.code
                    );
                    if guard.notified_keys.insert(key) {
                        to_notify.push((
                            format!("Check My IP · {}", alert.title),
                            alert.detail.clone(),
                        ));
                    }
                }
            }
        }

        guard.health = if guard.config.enabled {
            health.clone()
        } else {
            "idle".to_string()
        };
        guard.health_label = health_label.clone();
        guard.last_exit_ip = exit_ip.clone();
        guard.last_checked_ms = snap.checked_at_ms;
        guard.active_alerts = alerts;

        let tooltip = format_tray_tooltip(snap, &health, &health_label);
        let tray_h = guard.health.clone();
        (build_status(&guard), tooltip, tray_h)
    };

    update_tray_indicator(app, &tray_health, &tooltip);
    crate::history::record_snapshot_to_history(app, snap);
    let _ = app.emit("sentinel-status-updated", &status_payload);

    // Send at most the primary alert notification per switch to avoid toast stacking
    if let Some((title, body)) = to_notify.into_iter().next() {
        send_native_os_notification(&title, &body);
    }
}

pub fn on_manual_snapshot(app: &AppHandle, snap: &IpSnapshot) {
    apply_snapshot_to_sentinel(app, snap, true);
}

async fn fast_probe_signature() -> String {
    let sys_proxy = resolve_effective_proxy(None);
    let (local_v4, _, _, _, tuns) = collect_local_network();
    let proxy_url = sys_proxy.effective_url.clone().unwrap_or_default();

    let fast_ip = if let Ok(client) = build_proxy_client(sys_proxy.effective_url.as_deref()) {
        let mut got: Option<String> = None;
        for url in ["https://api.ip.sb/ip", "https://api.ipify.org"] {
            if let Ok(resp) = client
                .get(url)
                .timeout(Duration::from_millis(3000))
                .send()
                .await
            {
                if resp.status().is_success() {
                    if let Ok(txt) = resp.text().await {
                        let trimmed = txt.trim().to_string();
                        if !trimmed.is_empty() && trimmed.len() <= 45 {
                            got = Some(trimmed);
                            break;
                        }
                    }
                }
            }
        }
        got.unwrap_or_else(|| "err".to_string())
    } else {
        "client_err".to_string()
    };

    format!(
        "v4={}|px={}|url={}|tun={}|exit={}",
        local_v4.unwrap_or_default(),
        sys_proxy.enabled,
        proxy_url,
        tuns.join(","),
        fast_ip
    )
}

pub fn spawn_sentinel(app: AppHandle) {
    let persisted = load_persisted_config(&app);
    {
        let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        guard.config = persisted;
    }

    tauri::async_runtime::spawn(async move {
        // Allow initial UI launch snapshot to run first
        tokio::time::sleep(Duration::from_secs(12)).await;

        loop {
            let enabled = {
                let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                guard.config.enabled
            };

            if enabled && !crate::batch_check::is_batch_running() {
                let sig = fast_probe_signature().await;
                let should_full_refresh = {
                    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                    let stale = now_ms().saturating_sub(guard.last_checked_ms) >= FORCE_REFRESH_MS;
                    let changed = guard.last_probe_sig.as_deref() != Some(sig.as_str());
                    if changed {
                        guard.last_probe_sig = Some(sig);
                    }
                    changed || stale || guard.last_checked_ms == 0
                };

                if should_full_refresh && !crate::batch_check::is_batch_running() {
                    if let Ok(snap) = collect_ip_snapshot().await {
                        apply_snapshot_to_sentinel(&app, &snap, true);
                        let _ = app.emit("ip-snapshot-updated", &snap);
                    }
                }
            }

            tokio::time::sleep(Duration::from_secs(SENTINEL_POLL_SECS)).await;
        }
    });
}

#[tauri::command]
pub fn get_sentinel_status() -> Result<SentinelStatus, String> {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    Ok(build_status(&guard))
}

#[tauri::command]
pub async fn update_sentinel_config(
    app: AppHandle,
    enabled: bool,
    notify_enabled: bool,
    strict_ai_mode: bool,
) -> Result<SentinelStatus, String> {
    let new_cfg = SentinelConfig {
        enabled,
        notify_enabled,
        strict_ai_mode,
    };
    save_persisted_config(&app, &new_cfg);

    let status = {
        let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        guard.config = new_cfg;
        if !enabled {
            guard.health = "idle".to_string();
            guard.health_label = "网络哨兵已暂停".to_string();
        }
        build_status(&guard)
    };

    if !enabled {
        update_tray_indicator(&app, "idle", "Check My IP · 网络哨兵已暂停");
    } else if let Ok(snap) = collect_ip_snapshot().await {
        apply_snapshot_to_sentinel(&app, &snap, false);
        let _ = app.emit("ip-snapshot-updated", &snap);
        let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        return Ok(build_status(&guard));
    }

    let _ = app.emit("sentinel-status-updated", &status);
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostics::{
        DnsInfo, GoogleRegionInfo, IpPurityInfo, NodeQualityInfo, ProbeTargetResult, PublicIpv6Info,
    };
    use crate::ip::{GeoIpInfo, ProxyDetectionResult, SystemProxyInfo};

    fn dummy_snapshot() -> IpSnapshot {
        IpSnapshot {
            checked_at_ms: 1000,
            local_ipv4: Some("192.168.1.10".to_string()),
            local_ipv6: None,
            primary_interface: Some("wlan0".to_string()),
            interfaces: Vec::new(),
            dev_ports: Vec::new(),
            direct_ip: None,
            proxy_ip: Some(GeoIpInfo {
                ip: "154.12.38.247".to_string(),
                country: Some("美国".to_string()),
                country_code: Some("US".to_string()),
                flag: "🇺🇸".to_string(),
                region: None,
                city: None,
                isp: None,
                org: None,
                asn: Some("AS979".to_string()),
                timezone: None,
                source: "ipwho.is".to_string(),
                latency_ms: 200,
            }),
            direct_error: None,
            proxy_error: None,
            proxy_detection: ProxyDetectionResult {
                status: "system_proxy".to_string(),
                label: "系统代理已开启".to_string(),
                detail: "127.0.0.1:7890".to_string(),
                system_proxy: SystemProxyInfo::default(),
                tun_interfaces: Vec::new(),
                exit_differs_from_direct: true,
            },
            detected_tools: Vec::new(),
            public_ipv6: PublicIpv6Info {
                supported: false,
                direct: None,
                proxy: None,
                note: String::new(),
            },
            google_region: GoogleRegionInfo {
                status: "normal".to_string(),
                label: "Google 定位正常 (US)".to_string(),
                detail: String::new(),
                google_country: Some("US".to_string()),
                google_flag: "🇺🇸".to_string(),
                youtube_gl: Some("US".to_string()),
                google_home_country: Some("US".to_string()),
                youtube_premium_blocked: false,
                latency_ms: Some(200),
            },
            ip_purity: Some(IpPurityInfo {
                ip: "154.12.38.247".to_string(),
                purity_score: 32,
                risk_score: 68,
                peak_risk_score: 71,
                level: "risky".to_string(),
                level_label: "高风险".to_string(),
                ai_risk_level: "high".to_string(),
                usage_verdict: "AI 高危".to_string(),
                risk_factors: Vec::new(),
                ip_type: "机房 / 数据中心".to_string(),
                is_native: Some(true),
                is_residential: Some(false),
                is_datacenter: true,
                is_proxy: false,
                is_vpn: false,
                is_tor: false,
                is_mobile: false,
                ippure_fraud_score: Some(71),
                proxycheck_risk: Some(33),
                ipquery_risk_score: Some(0),
                sources: vec!["IPPure".to_string()],
            }),
            node_quality: Some(NodeQualityInfo {
                grade: "good".to_string(),
                grade_label: "良好".to_string(),
                avg_latency_ms: Some(250),
                reachable_count: 6,
                total_count: 6,
                summary: String::new(),
                probes: vec![ProbeTargetResult {
                    name: "Google".to_string(),
                    ok: true,
                    status_code: Some(204),
                    latency_ms: Some(200),
                    note: "200 ms".to_string(),
                }],
            }),
            dns: DnsInfo {
                local_servers: Vec::new(),
                exit_dns: None,
                exit_error: None,
                leak_status: "safe".to_string(),
                leak_label: "无 DNS 泄漏".to_string(),
                leak_detail: String::new(),
            },
        }
    }

    #[test]
    fn test_sentinel_evaluates_dirty_ip_and_dns_leak() {
        let mut snap = dummy_snapshot();
        let (health, _, alerts) = evaluate_snapshot_alerts(&snap, true);
        assert_eq!(health, "danger");
        assert!(alerts.iter().any(|a| a.code == "dirty_ip"));

        snap.dns.leak_status = "leaked".to_string();
        snap.google_region.status = "sent_to_cn".to_string();
        let (_, _, alerts2) = evaluate_snapshot_alerts(&snap, true);
        assert!(alerts2.iter().any(|a| a.code == "dns_leaked"));
        assert!(alerts2.iter().any(|a| a.code == "sent_to_cn"));
    }
}
