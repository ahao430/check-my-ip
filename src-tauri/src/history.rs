use crate::ip::IpSnapshot;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use tauri::{AppHandle, Emitter, Manager};

const MAX_HISTORY_ITEMS: usize = 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeHistoryEntry {
    pub ip: String,
    pub label: Option<String>,
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub flag: String,
    pub asn_org: Option<String>,
    pub purity_score: Option<u8>,
    pub risk_score: Option<u8>,
    pub peak_risk_score: Option<u8>,
    pub level: Option<String>,
    pub level_label: Option<String>,
    pub ai_risk_level: Option<String>,
    pub usage_verdict: Option<String>,
    pub ip_type: Option<String>,
    pub is_native: Option<bool>,
    pub is_residential: Option<bool>,
    pub avg_latency_ms: Option<u64>,
    pub chatgpt_ok: Option<bool>,
    pub claude_ok: Option<bool>,
    pub google_region_status: String,
    pub dns_leak_status: String,
    pub recommend_score: i32,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub seen_count: u32,
}

fn history_lock() -> &'static Mutex<Vec<NodeHistoryEntry>> {
    static STORE: OnceLock<Mutex<Vec<NodeHistoryEntry>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(Vec::new()))
}

fn history_file_path(app: &AppHandle) -> Option<PathBuf> {
    app.path()
        .app_data_dir()
        .ok()
        .map(|d| d.join("node_history.json"))
}

pub fn load_node_history_from_disk(app: &AppHandle) {
    let Some(path) = history_file_path(app) else {
        return;
    };
    let Ok(bytes) = std::fs::read(path) else {
        return;
    };
    if let Ok(mut items) = serde_json::from_slice::<Vec<NodeHistoryEntry>>(&bytes) {
        sort_entries(&mut items);
        let mut guard = history_lock().lock().unwrap_or_else(|e| e.into_inner());
        *guard = items;
    }
}

fn save_node_history_to_disk(app: &AppHandle, items: &[NodeHistoryEntry]) {
    let Some(path) = history_file_path(app) else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(bytes) = serde_json::to_vec_pretty(items) {
        let _ = std::fs::write(path, bytes);
    }
}

pub fn compute_entry_score(e: &NodeHistoryEntry) -> i32 {
    let purity_val = e.purity_score.map(|p| p as i32).unwrap_or(45);
    let latency_bonus = match e.avg_latency_ms.unwrap_or(1200) {
        0..=300 => 28,
        301..=600 => 20,
        601..=1000 => 10,
        1001..=1500 => 2,
        _ => -10,
    };
    let type_bonus = match (e.is_residential, e.is_native) {
        (Some(true), Some(true)) => 18,
        (Some(true), _) => 10,
        (_, Some(true)) => 4,
        _ => 0,
    };
    let ai_penalty = match e.ai_risk_level.as_deref() {
        Some("high") => -32,
        Some("caution") => -6,
        _ => 0,
    };
    let cn_penalty = if e.google_region_status == "sent_to_cn" {
        -25
    } else {
        0
    };
    let dns_penalty = if e.dns_leak_status == "leaked" {
        -20
    } else {
        0
    };
    let unlock_bonus =
        (if e.chatgpt_ok == Some(true) { 6 } else { -8 })
            + (if e.claude_ok == Some(true) { 6 } else { -6 });

    purity_val + latency_bonus + type_bonus + ai_penalty + cn_penalty + dns_penalty + unlock_bonus
}

fn sort_entries(items: &mut [NodeHistoryEntry]) {
    items.sort_by(|a, b| {
        b.recommend_score
            .cmp(&a.recommend_score)
            .then_with(|| {
                a.avg_latency_ms
                    .unwrap_or(u64::MAX)
                    .cmp(&b.avg_latency_ms.unwrap_or(u64::MAX))
            })
            .then_with(|| b.last_seen_ms.cmp(&a.last_seen_ms))
    });
}

pub fn build_entry_from_snapshot(
    snap: &IpSnapshot,
    existing: Option<&NodeHistoryEntry>,
) -> Option<NodeHistoryEntry> {
    let geo = snap.proxy_ip.as_ref().or(snap.direct_ip.as_ref())?;
    let purity = snap.ip_purity.as_ref();
    let nq = snap.node_quality.as_ref();
    let chatgpt_ok = nq
        .and_then(|q| q.probes.iter().find(|p| p.name == "ChatGPT"))
        .map(|p| p.ok);
    let claude_ok = nq
        .and_then(|q| q.probes.iter().find(|p| p.name == "Claude"))
        .map(|p| p.ok);

    let mut entry = NodeHistoryEntry {
        ip: geo.ip.clone(),
        label: existing.and_then(|e| e.label.clone()),
        country: geo.country.clone(),
        country_code: geo.country_code.clone(),
        region: geo.region.clone(),
        city: geo.city.clone(),
        flag: geo.flag.clone(),
        asn_org: geo.org.clone().or_else(|| geo.isp.clone()).or_else(|| geo.asn.clone()),
        purity_score: purity.map(|p| p.purity_score).or_else(|| existing.and_then(|e| e.purity_score)),
        risk_score: purity.map(|p| p.risk_score).or_else(|| existing.and_then(|e| e.risk_score)),
        peak_risk_score: purity
            .map(|p| p.peak_risk_score)
            .or_else(|| existing.and_then(|e| e.peak_risk_score)),
        level: purity
            .map(|p| p.level.clone())
            .or_else(|| existing.and_then(|e| e.level.clone())),
        level_label: purity
            .map(|p| p.level_label.clone())
            .or_else(|| existing.and_then(|e| e.level_label.clone())),
        ai_risk_level: purity
            .map(|p| p.ai_risk_level.clone())
            .or_else(|| existing.and_then(|e| e.ai_risk_level.clone())),
        usage_verdict: purity
            .map(|p| p.usage_verdict.clone())
            .or_else(|| existing.and_then(|e| e.usage_verdict.clone())),
        ip_type: purity
            .map(|p| p.ip_type.clone())
            .or_else(|| existing.and_then(|e| e.ip_type.clone())),
        is_native: purity
            .and_then(|p| p.is_native)
            .or_else(|| existing.and_then(|e| e.is_native)),
        is_residential: purity
            .and_then(|p| p.is_residential)
            .or_else(|| existing.and_then(|e| e.is_residential)),
        avg_latency_ms: nq.and_then(|q| q.avg_latency_ms),
        chatgpt_ok,
        claude_ok,
        google_region_status: snap.google_region.status.clone(),
        dns_leak_status: snap.dns.leak_status.clone(),
        recommend_score: 0,
        first_seen_ms: existing.map(|e| e.first_seen_ms).unwrap_or(snap.checked_at_ms),
        last_seen_ms: snap.checked_at_ms,
        seen_count: existing.map(|e| e.seen_count.saturating_add(1)).unwrap_or(1),
    };
    entry.recommend_score = compute_entry_score(&entry);
    Some(entry)
}

pub fn record_snapshot_to_history(app: &AppHandle, snap: &IpSnapshot) {
    // Only auto-record when exit IP is present (prefer proxy exits; also allow direct when no proxy is configured)
    let snapshot_list = {
        let mut guard = history_lock().lock().unwrap_or_else(|e| e.into_inner());
        let target_ip = snap
            .proxy_ip
            .as_ref()
            .or(snap.direct_ip.as_ref())
            .map(|g| g.ip.clone());
        let Some(ip) = target_ip else {
            return;
        };
        let existing_idx = guard.iter().position(|e| e.ip == ip);
        let existing_ref = existing_idx.map(|i| guard[i].clone());
        let Some(updated) = build_entry_from_snapshot(snap, existing_ref.as_ref()) else {
            return;
        };
        if let Some(i) = existing_idx {
            guard[i] = updated;
        } else {
            guard.push(updated);
        }
        sort_entries(&mut guard);
        if guard.len() > MAX_HISTORY_ITEMS {
            guard.sort_by(|a, b| b.last_seen_ms.cmp(&a.last_seen_ms));
            guard.truncate(MAX_HISTORY_ITEMS);
            sort_entries(&mut guard);
        }
        guard.clone()
    };

    save_node_history_to_disk(app, &snapshot_list);
    let _ = app.emit("node-history-updated", &snapshot_list);
}

#[tauri::command]
pub fn get_node_history() -> Vec<NodeHistoryEntry> {
    let guard = history_lock().lock().unwrap_or_else(|e| e.into_inner());
    guard.clone()
}

#[tauri::command]
pub fn clear_node_history(app: AppHandle) -> Vec<NodeHistoryEntry> {
    let empty: Vec<NodeHistoryEntry> = Vec::new();
    {
        let mut guard = history_lock().lock().unwrap_or_else(|e| e.into_inner());
        guard.clear();
    }
    save_node_history_to_disk(&app, &empty);
    let _ = app.emit("node-history-updated", &empty);
    empty
}

#[tauri::command]
pub fn remove_node_history_item(app: AppHandle, ip: String) -> Vec<NodeHistoryEntry> {
    let updated = {
        let mut guard = history_lock().lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|e| e.ip != ip);
        guard.clone()
    };
    save_node_history_to_disk(&app, &updated);
    let _ = app.emit("node-history-updated", &updated);
    updated
}

#[tauri::command]
pub fn rename_node_history_item(
    app: AppHandle,
    ip: String,
    label: String,
) -> Vec<NodeHistoryEntry> {
    let trimmed = label.trim().to_string();
    let updated = {
        let mut guard = history_lock().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.iter_mut().find(|e| e.ip == ip) {
            entry.label = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            };
        }
        guard.clone()
    };
    save_node_history_to_disk(&app, &updated);
    let _ = app.emit("node-history-updated", &updated);
    updated
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_entry_score_prefers_clean_low_latency_node() {
        let clean = NodeHistoryEntry {
            ip: "1.1.1.1".to_string(),
            label: Some("洛杉矶家宽".to_string()),
            country: Some("US".to_string()),
            country_code: Some("US".to_string()),
            region: None,
            city: None,
            flag: "🇺🇸".to_string(),
            asn_org: None,
            purity_score: Some(92),
            risk_score: Some(8),
            peak_risk_score: Some(8),
            level: Some("pure".to_string()),
            level_label: Some("极纯净".to_string()),
            ai_risk_level: Some("safe".to_string()),
            usage_verdict: None,
            ip_type: Some("住宅 IP".to_string()),
            is_native: Some(true),
            is_residential: Some(true),
            avg_latency_ms: Some(260),
            chatgpt_ok: Some(true),
            claude_ok: Some(true),
            google_region_status: "normal".to_string(),
            dns_leak_status: "safe".to_string(),
            recommend_score: 0,
            first_seen_ms: 1,
            last_seen_ms: 1,
            seen_count: 1,
        };
        let dirty = NodeHistoryEntry {
            ip: "2.2.2.2".to_string(),
            purity_score: Some(32),
            risk_score: Some(68),
            peak_risk_score: Some(71),
            ai_risk_level: Some("high".to_string()),
            is_residential: Some(false),
            avg_latency_ms: Some(1150),
            chatgpt_ok: Some(false),
            claude_ok: Some(false),
            google_region_status: "sent_to_cn".to_string(),
            dns_leak_status: "leaked".to_string(),
            ..clean.clone()
        };
        assert!(compute_entry_score(&clean) > compute_entry_score(&dirty) + 100);
    }
}
