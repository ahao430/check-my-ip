use crate::diagnostics::parse_youtube_region;
use crate::ip::{build_direct_client, build_proxy_client, resolve_effective_proxy};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnlockServiceResult {
    pub name: String,
    /// One of: "unlocked" | "originals_only" | "blocked" | "unknown"
    pub status: String,
    pub label: String,
    pub region: Option<String>,
    pub latency_ms: Option<u64>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StabilityResult {
    pub sent: u8,
    pub received: u8,
    pub loss_percent: u8,
    pub min_ms: Option<u64>,
    pub avg_ms: Option<u64>,
    pub max_ms: Option<u64>,
    pub jitter_ms: Option<u64>,
    pub samples: Vec<Option<u64>>,
    /// One of: "stable" | "fair" | "unstable"
    pub grade: String,
    pub grade_label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DomainProbeResult {
    pub ok: bool,
    pub status_code: Option<u16>,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DomainRouteResult {
    pub host: String,
    pub resolved_ips: Vec<String>,
    pub is_fake_ip: bool,
    pub direct: DomainProbeResult,
    pub proxy: DomainProbeResult,
    pub route_hint: String,
}

// ---------- AI & Streaming Unlock ----------

async fn probe_chatgpt_unlock(client: &Client) -> UnlockServiceResult {
    let start = Instant::now();
    let (trace_res, api_res) = tokio::join!(
        client
            .get("https://chatgpt.com/cdn-cgi/trace")
            .timeout(Duration::from_millis(5500))
            .send(),
        client
            .get("https://api.openai.com/v1/models")
            .timeout(Duration::from_millis(5500))
            .send(),
    );
    let latency = Some(start.elapsed().as_millis() as u64);

    let mut region: Option<String> = None;
    let trace_ok = match trace_res {
        Ok(resp) if resp.status().is_success() => {
            if let Ok(text) = resp.text().await {
                for line in text.lines() {
                    if let Some(loc) = line.strip_prefix("loc=") {
                        let t = loc.trim();
                        if !t.is_empty() {
                            region = Some(t.to_string());
                        }
                    }
                }
            }
            true
        }
        _ => false,
    };

    match api_res {
        Ok(resp) => {
            let code = resp.status().as_u16();
            if code == 401 && trace_ok {
                return UnlockServiceResult {
                    name: "ChatGPT".to_string(),
                    status: "unlocked".to_string(),
                    label: "完整解锁".to_string(),
                    region,
                    latency_ms: latency,
                    detail: "Web 与 API 均支持当前地区".to_string(),
                };
            }
            let body = resp.text().await.unwrap_or_default().to_ascii_lowercase();
            if body.contains("unsupported_country_region_territory") {
                return UnlockServiceResult {
                    name: "ChatGPT".to_string(),
                    status: "blocked".to_string(),
                    label: "地区不支持".to_string(),
                    region,
                    latency_ms: latency,
                    detail: "OpenAI 明确屏蔽当前出口地区".to_string(),
                };
            }
            if code == 403 || code == 429 {
                return UnlockServiceResult {
                    name: "ChatGPT".to_string(),
                    status: "blocked".to_string(),
                    label: "风控/受限".to_string(),
                    region,
                    latency_ms: latency,
                    detail: format!("HTTP {}", code),
                };
            }
            if trace_ok {
                UnlockServiceResult {
                    name: "ChatGPT".to_string(),
                    status: "unlocked".to_string(),
                    label: "可访问".to_string(),
                    region,
                    latency_ms: latency,
                    detail: format!("API HTTP {}", code),
                }
            } else {
                UnlockServiceResult {
                    name: "ChatGPT".to_string(),
                    status: "unknown".to_string(),
                    label: "状态未知".to_string(),
                    region,
                    latency_ms: latency,
                    detail: format!("HTTP {}", code),
                }
            }
        }
        Err(_) => UnlockServiceResult {
            name: "ChatGPT".to_string(),
            status: "blocked".to_string(),
            label: "不可达".to_string(),
            region,
            latency_ms: None,
            detail: "请求超时或连接失败".to_string(),
        },
    }
}

async fn probe_claude_unlock(client: &Client) -> UnlockServiceResult {
    let start = Instant::now();
    match client
        .get("https://claude.ai/login")
        .header("Accept-Language", "en-US,en;q=0.9")
        .timeout(Duration::from_millis(5500))
        .send()
        .await
    {
        Ok(resp) => {
            let code = resp.status().as_u16();
            let final_url = resp.url().to_string().to_ascii_lowercase();
            let latency = Some(start.elapsed().as_millis() as u64);
            if final_url.contains("app-unavailable") {
                UnlockServiceResult {
                    name: "Claude".to_string(),
                    status: "blocked".to_string(),
                    label: "地区不支持".to_string(),
                    region: None,
                    latency_ms: latency,
                    detail: "跳转至地区不可用页面".to_string(),
                }
            } else if code == 403 || code == 429 {
                UnlockServiceResult {
                    name: "Claude".to_string(),
                    status: "blocked".to_string(),
                    label: "风控/受限".to_string(),
                    region: None,
                    latency_ms: latency,
                    detail: format!("HTTP {}", code),
                }
            } else if resp.status().is_success() || (300..400).contains(&code) {
                UnlockServiceResult {
                    name: "Claude".to_string(),
                    status: "unlocked".to_string(),
                    label: "可访问".to_string(),
                    region: None,
                    latency_ms: latency,
                    detail: "未触发地区拦截".to_string(),
                }
            } else {
                UnlockServiceResult {
                    name: "Claude".to_string(),
                    status: "unknown".to_string(),
                    label: format!("HTTP {}", code),
                    region: None,
                    latency_ms: latency,
                    detail: "返回非预期状态码".to_string(),
                }
            }
        }
        Err(_) => UnlockServiceResult {
            name: "Claude".to_string(),
            status: "blocked".to_string(),
            label: "不可达".to_string(),
            region: None,
            latency_ms: None,
            detail: "请求超时或连接失败".to_string(),
        },
    }
}

async fn probe_gemini_unlock(client: &Client) -> UnlockServiceResult {
    let start = Instant::now();
    let Ok(mut resp) = client
        .get("https://gemini.google.com/app")
        .header("Accept-Language", "en-US,en;q=0.9")
        .timeout(Duration::from_millis(5500))
        .send()
        .await
    else {
        return UnlockServiceResult {
            name: "Gemini".to_string(),
            status: "blocked".to_string(),
            label: "不可达".to_string(),
            region: None,
            latency_ms: None,
            detail: "请求超时或连接失败".to_string(),
        };
    };

    let code = resp.status().as_u16();
    let final_url = resp.url().to_string().to_ascii_lowercase();
    let latency = Some(start.elapsed().as_millis() as u64);

    if final_url.contains("google.cn") || final_url.contains("unavailable") {
        return UnlockServiceResult {
            name: "Gemini".to_string(),
            status: "blocked".to_string(),
            label: "地区不支持".to_string(),
            region: None,
            latency_ms: latency,
            detail: "被重定向至不可用区域".to_string(),
        };
    }

    let mut buf: Vec<u8> = Vec::with_capacity(64 * 1024);
    while let Ok(Some(chunk)) = resp.chunk().await {
        buf.extend_from_slice(&chunk);
        if buf.len() >= 160 * 1024 {
            break;
        }
    }
    let body = String::from_utf8_lossy(&buf).to_ascii_lowercase();

    if body.contains("gemini isn’t currently supported")
        || body.contains("gemini isn't currently supported")
        || body.contains("not available in your country")
    {
        return UnlockServiceResult {
            name: "Gemini".to_string(),
            status: "blocked".to_string(),
            label: "地区不支持".to_string(),
            region: None,
            latency_ms: latency,
            detail: "页面提示当前地区不支持 Gemini".to_string(),
        };
    }

    if resp.status().is_success()
        && (body.contains("45631641,null,true") || body.contains("gemini") || body.contains("bard"))
    {
        UnlockServiceResult {
            name: "Gemini".to_string(),
            status: "unlocked".to_string(),
            label: "可访问".to_string(),
            region: None,
            latency_ms: latency,
            detail: "未检测到地区限制".to_string(),
        }
    } else {
        UnlockServiceResult {
            name: "Gemini".to_string(),
            status: "unknown".to_string(),
            label: format!("HTTP {}", code),
            region: None,
            latency_ms: latency,
            detail: "无法确认解锁状态".to_string(),
        }
    }
}

async fn probe_netflix_unlock(client: &Client) -> UnlockServiceResult {
    let start = Instant::now();
    let (orig_res, licensed_res) = tokio::join!(
        client
            .get("https://www.netflix.com/title/80018499")
            .header("Accept-Language", "en-US,en;q=0.9")
            .timeout(Duration::from_millis(5500))
            .send(),
        client
            .get("https://www.netflix.com/title/70143836")
            .header("Accept-Language", "en-US,en;q=0.9")
            .timeout(Duration::from_millis(5500))
            .send(),
    );
    let latency = Some(start.elapsed().as_millis() as u64);

    let orig_ok = matches!(&orig_res, Ok(r) if r.status().as_u16() == 200);
    let licensed_ok = matches!(&licensed_res, Ok(r) if r.status().as_u16() == 200);

    if orig_ok && licensed_ok {
        UnlockServiceResult {
            name: "Netflix".to_string(),
            status: "unlocked".to_string(),
            label: "完整解锁".to_string(),
            region: None,
            latency_ms: latency,
            detail: "自制剧与非自制版权剧均可观看".to_string(),
        }
    } else if orig_ok {
        UnlockServiceResult {
            name: "Netflix".to_string(),
            status: "originals_only".to_string(),
            label: "仅自制剧".to_string(),
            region: None,
            latency_ms: latency,
            detail: "仅解锁 Netflix 原创内容".to_string(),
        }
    } else {
        let code = licensed_res
            .ok()
            .map(|r| format!("HTTP {}", r.status().as_u16()))
            .unwrap_or_else(|| "超时/拦截".to_string());
        UnlockServiceResult {
            name: "Netflix".to_string(),
            status: "blocked".to_string(),
            label: "不支持".to_string(),
            region: None,
            latency_ms: latency,
            detail: code,
        }
    }
}

async fn probe_disney_unlock(client: &Client) -> UnlockServiceResult {
    let start = Instant::now();
    match client
        .get("https://www.disneyplus.com/")
        .header("Accept-Language", "en-US,en;q=0.9")
        .timeout(Duration::from_millis(5500))
        .send()
        .await
    {
        Ok(resp) => {
            let code = resp.status().as_u16();
            let final_url = resp.url().to_string().to_ascii_lowercase();
            let latency = Some(start.elapsed().as_millis() as u64);
            if final_url.contains("unavailable") || code == 403 {
                UnlockServiceResult {
                    name: "Disney+".to_string(),
                    status: "blocked".to_string(),
                    label: "不支持/受限".to_string(),
                    region: None,
                    latency_ms: latency,
                    detail: format!("HTTP {}", code),
                }
            } else if resp.status().is_success() || (300..400).contains(&code) {
                UnlockServiceResult {
                    name: "Disney+".to_string(),
                    status: "unlocked".to_string(),
                    label: "可访问".to_string(),
                    region: None,
                    latency_ms: latency,
                    detail: "未检测到地区限制".to_string(),
                }
            } else {
                UnlockServiceResult {
                    name: "Disney+".to_string(),
                    status: "unknown".to_string(),
                    label: format!("HTTP {}", code),
                    region: None,
                    latency_ms: latency,
                    detail: "返回非预期状态码".to_string(),
                }
            }
        }
        Err(_) => UnlockServiceResult {
            name: "Disney+".to_string(),
            status: "blocked".to_string(),
            label: "不可达".to_string(),
            region: None,
            latency_ms: None,
            detail: "请求超时或连接失败".to_string(),
        },
    }
}

async fn probe_youtube_premium_unlock(client: &Client) -> UnlockServiceResult {
    let start = Instant::now();
    let Ok(mut resp) = client
        .get("https://www.youtube.com/premium")
        .header("Accept-Language", "en-US,en;q=0.9")
        .timeout(Duration::from_millis(5500))
        .send()
        .await
    else {
        return UnlockServiceResult {
            name: "YouTube".to_string(),
            status: "blocked".to_string(),
            label: "不可达".to_string(),
            region: None,
            latency_ms: None,
            detail: "请求超时或连接失败".to_string(),
        };
    };

    let latency = Some(start.elapsed().as_millis() as u64);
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
        if (found_gl.is_some() && (blocked || buf.len() >= 196 * 1024)) || buf.len() >= 512 * 1024 {
            break;
        }
    }

    if let Some(gl) = found_gl {
        if !blocked && gl != "CN" {
            UnlockServiceResult {
                name: "YouTube".to_string(),
                status: "unlocked".to_string(),
                label: "Premium 可用".to_string(),
                region: Some(gl),
                latency_ms: latency,
                detail: "支持 YouTube Premium".to_string(),
            }
        } else {
            UnlockServiceResult {
                name: "YouTube".to_string(),
                status: "blocked".to_string(),
                label: "Premium 受限".to_string(),
                region: Some(gl),
                latency_ms: latency,
                detail: "当前判定地区不支持 Premium".to_string(),
            }
        }
    } else {
        UnlockServiceResult {
            name: "YouTube".to_string(),
            status: "unknown".to_string(),
            label: "状态未知".to_string(),
            region: None,
            latency_ms: latency,
            detail: "未能解析 YouTube 地区码".to_string(),
        }
    }
}

async fn probe_tiktok_unlock(client: &Client) -> UnlockServiceResult {
    let start = Instant::now();
    match client
        .get("https://www.tiktok.com/api/v1/web-cookie-privacy/config?appId=1988")
        .header("Accept-Language", "en-US,en;q=0.9")
        .timeout(Duration::from_millis(5500))
        .send()
        .await
    {
        Ok(resp) => {
            let latency = Some(start.elapsed().as_millis() as u64);
            let text = resp.text().await.unwrap_or_default();
            let region = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| {
                    v.get("body")
                        .and_then(|b| b.get("appProps"))
                        .and_then(|a| a.get("region"))
                        .and_then(|r| r.as_str())
                        .map(|s| s.trim().to_ascii_uppercase())
                })
                .filter(|r| r.len() == 2 && r.bytes().all(|b| b.is_ascii_alphabetic()));

            match region {
                Some(r) if r != "CN" => UnlockServiceResult {
                    name: "TikTok".to_string(),
                    status: "unlocked".to_string(),
                    label: "可访问".to_string(),
                    region: Some(r),
                    latency_ms: latency,
                    detail: "已识别 TikTok 归属区".to_string(),
                },
                Some(r) => UnlockServiceResult {
                    name: "TikTok".to_string(),
                    status: "blocked".to_string(),
                    label: "地区受限".to_string(),
                    region: Some(r),
                    latency_ms: latency,
                    detail: "识别为中国大陆 (CN)".to_string(),
                },
                None => UnlockServiceResult {
                    name: "TikTok".to_string(),
                    status: "unknown".to_string(),
                    label: "未识别".to_string(),
                    region: None,
                    latency_ms: latency,
                    detail: "未能读取地区信息".to_string(),
                },
            }
        }
        Err(_) => UnlockServiceResult {
            name: "TikTok".to_string(),
            status: "blocked".to_string(),
            label: "不可达".to_string(),
            region: None,
            latency_ms: None,
            detail: "请求超时或连接失败".to_string(),
        },
    }
}

#[tauri::command]
pub async fn check_media_unlock(
    custom_proxy: Option<String>,
) -> Result<Vec<UnlockServiceResult>, String> {
    let system_proxy = resolve_effective_proxy(custom_proxy.as_deref());
    let client = build_proxy_client(system_proxy.effective_url.as_deref())?;

    let (chatgpt, claude, gemini, netflix, disney, youtube, tiktok) = tokio::join!(
        probe_chatgpt_unlock(&client),
        probe_claude_unlock(&client),
        probe_gemini_unlock(&client),
        probe_netflix_unlock(&client),
        probe_disney_unlock(&client),
        probe_youtube_premium_unlock(&client),
        probe_tiktok_unlock(&client),
    );

    Ok(vec![
        chatgpt, claude, gemini, netflix, disney, youtube, tiktok,
    ])
}

// ---------- Node Stability (Jitter & Loss) ----------

pub fn compute_stability_stats(samples: Vec<Option<u64>>) -> StabilityResult {
    let sent = samples.len() as u8;
    let ok_vals: Vec<u64> = samples.iter().filter_map(|v| *v).collect();
    let received = ok_vals.len() as u8;
    let loss_percent = if sent == 0 {
        100
    } else {
        (((sent - received) as f64 / sent as f64) * 100.0).round() as u8
    };

    let min_ms = ok_vals.iter().copied().min();
    let max_ms = ok_vals.iter().copied().max();
    let avg_ms = if ok_vals.is_empty() {
        None
    } else {
        Some(ok_vals.iter().sum::<u64>() / ok_vals.len() as u64)
    };

    let jitter_ms = if ok_vals.is_empty() {
        None
    } else if ok_vals.len() == 1 {
        Some(0)
    } else {
        let mut diffs = 0u64;
        for w in ok_vals.windows(2) {
            diffs += w[1].abs_diff(w[0]);
        }
        Some(diffs / (ok_vals.len() - 1) as u64)
    };

    let (grade, grade_label) = match (avg_ms, jitter_ms) {
        (Some(avg), Some(jit)) if loss_percent == 0 && jit <= 40 && avg <= 450 => {
            ("stable", "非常稳定")
        }
        (Some(_), Some(jit)) if loss_percent <= 20 && jit <= 120 => ("fair", "较稳定"),
        _ => ("unstable", "波动较大"),
    };

    StabilityResult {
        sent,
        received,
        loss_percent,
        min_ms,
        avg_ms,
        max_ms,
        jitter_ms,
        samples,
        grade: grade.to_string(),
        grade_label: grade_label.to_string(),
    }
}

#[tauri::command]
pub async fn measure_node_stability(
    custom_proxy: Option<String>,
    rounds: Option<u8>,
) -> Result<StabilityResult, String> {
    let total_rounds = rounds.unwrap_or(5).clamp(3, 10);
    let system_proxy = resolve_effective_proxy(custom_proxy.as_deref());
    let client = build_proxy_client(system_proxy.effective_url.as_deref())?;

    // Warm up keep-alive tunnel once so sample #1 does not include cold proxy CONNECT + TLS RTT.
    let mut active_url = "https://www.gstatic.com/generate_204";
    if let Ok(resp) = client
        .get(active_url)
        .timeout(Duration::from_secs(4))
        .send()
        .await
    {
        let ok = resp.status().as_u16() == 204 || resp.status().is_success();
        let _ = resp.bytes().await;
        if !ok {
            active_url = "https://cp.cloudflare.com/generate_204";
            if let Ok(resp2) = client
                .get(active_url)
                .timeout(Duration::from_secs(4))
                .send()
                .await
            {
                let _ = resp2.bytes().await;
            }
        }
    } else {
        active_url = "https://cp.cloudflare.com/generate_204";
        if let Ok(resp2) = client
            .get(active_url)
            .timeout(Duration::from_secs(4))
            .send()
            .await
        {
            let _ = resp2.bytes().await;
        }
    }

    let fallback_url = if active_url == "https://www.gstatic.com/generate_204" {
        "https://cp.cloudflare.com/generate_204"
    } else {
        "https://www.gstatic.com/generate_204"
    };

    let mut samples = Vec::with_capacity(total_rounds as usize);

    for i in 0..total_rounds {
        let start = Instant::now();
        let res = client
            .get(active_url)
            .timeout(Duration::from_secs(4))
            .send()
            .await;
        match res {
            Ok(resp) if resp.status().as_u16() == 204 || resp.status().is_success() => {
                let elapsed = start.elapsed().as_millis() as u64;
                let _ = resp.bytes().await;
                samples.push(Some(elapsed));
            }
            _ => {
                let start2 = Instant::now();
                let res2 = client
                    .get(fallback_url)
                    .timeout(Duration::from_secs(4))
                    .send()
                    .await;
                match res2 {
                    Ok(resp2) if resp2.status().as_u16() == 204 || resp2.status().is_success() => {
                        let elapsed2 = start2.elapsed().as_millis() as u64;
                        let _ = resp2.bytes().await;
                        samples.push(Some(elapsed2));
                    }
                    _ => samples.push(None),
                }
            }
        }
        if i + 1 < total_rounds {
            tokio::time::sleep(Duration::from_millis(180)).await;
        }
    }

    Ok(compute_stability_stats(samples))
}

// ---------- Domain Routing Diagnostics ----------

pub fn clean_domain_host(raw: &str) -> Result<String, String> {
    let mut s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Err("请输入域名".to_string());
    }
    if let Some(after) = s.strip_prefix("https://") {
        s = after.to_string();
    } else if let Some(after) = s.strip_prefix("http://") {
        s = after.to_string();
    }
    let host = s.split('/').next().unwrap_or("").split('?').next().unwrap_or("");
    let host = host.split(':').next().unwrap_or("").trim();
    if host.is_empty() || !host.contains('.') || host.contains(' ') {
        return Err(format!("无效域名: {}", raw));
    }
    Ok(host.to_string())
}

pub fn is_fake_ip_addr(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 198 && (o[1] == 18 || o[1] == 19)
        }
        IpAddr::V6(_) => false,
    }
}

async fn probe_domain_http(client: &Client, url: &str) -> DomainProbeResult {
    let start = Instant::now();
    match client
        .head(url)
        .timeout(Duration::from_secs(5))
        .send()
        .await
    {
        Ok(resp) if resp.status().as_u16() == 405 => {
            let start2 = Instant::now();
            match client
                .get(url)
                .timeout(Duration::from_secs(5))
                .send()
                .await
            {
                Ok(r) => DomainProbeResult {
                    ok: r.status().as_u16() < 500,
                    status_code: Some(r.status().as_u16()),
                    latency_ms: Some(start2.elapsed().as_millis() as u64),
                    error: None,
                },
                Err(e) => DomainProbeResult {
                    ok: false,
                    status_code: None,
                    latency_ms: None,
                    error: Some(e.to_string()),
                },
            }
        }
        Ok(resp) => DomainProbeResult {
            ok: resp.status().as_u16() < 500,
            status_code: Some(resp.status().as_u16()),
            latency_ms: Some(start.elapsed().as_millis() as u64),
            error: None,
        },
        Err(e) => DomainProbeResult {
            ok: false,
            status_code: None,
            latency_ms: None,
            error: Some(e.to_string()),
        },
    }
}

#[tauri::command]
pub async fn test_domain_routing(
    domain: String,
    custom_proxy: Option<String>,
) -> Result<DomainRouteResult, String> {
    let host = clean_domain_host(&domain)?;
    let url = format!("https://{}", host);
    let system_proxy = resolve_effective_proxy(custom_proxy.as_deref());
    let direct_client = build_direct_client()?;
    let proxy_client = build_proxy_client(system_proxy.effective_url.as_deref())?;

    let host_for_dns = host.clone();
    let dns_fut = tokio::time::timeout(
        Duration::from_millis(2500),
        tokio::net::lookup_host((host_for_dns.as_str(), 443)),
    );

    let (dns_res, direct, proxy) = tokio::join!(
        dns_fut,
        probe_domain_http(&direct_client, &url),
        probe_domain_http(&proxy_client, &url),
    );

    let mut seen = BTreeSet::new();
    let mut is_fake_ip = false;
    if let Ok(Ok(addrs)) = dns_res {
        for addr in addrs {
            let ip = addr.ip();
            if is_fake_ip_addr(&ip) {
                is_fake_ip = true;
            }
            seen.insert(ip.to_string());
        }
    }
    let resolved_ips: Vec<String> = seen.into_iter().take(4).collect();

    let route_hint = if is_fake_ip {
        "命中 TUN Fake-IP（由代理内核接管分流）".to_string()
    } else if !direct.ok && proxy.ok {
        "直连不可达，必须通过代理访问".to_string()
    } else if direct.ok && !proxy.ok {
        "仅直连可达，建议将此域名加入直连规则".to_string()
    } else if direct.ok && proxy.ok {
        match (direct.latency_ms, proxy.latency_ms) {
            (Some(d), Some(p)) if d + 80 < p => "直连明显更快，建议走直连".to_string(),
            (Some(d), Some(p)) if p + 80 < d => "代理明显更快，建议走代理".to_string(),
            _ => "直连与代理均可访问，延迟相近".to_string(),
        }
    } else {
        "直连与代理当前均不可达".to_string()
    };

    Ok(DomainRouteResult {
        host,
        resolved_ips,
        is_fake_ip,
        direct,
        proxy,
        route_hint,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_stability_stats() {
        let s = compute_stability_stats(vec![Some(100), Some(120), Some(110), Some(130), Some(120)]);
        assert_eq!(s.sent, 5);
        assert_eq!(s.received, 5);
        assert_eq!(s.loss_percent, 0);
        assert_eq!(s.min_ms, Some(100));
        assert_eq!(s.max_ms, Some(130));
        assert_eq!(s.avg_ms, Some(116));
        assert_eq!(s.jitter_ms, Some(15));
        assert_eq!(s.grade, "stable");

        let bad = compute_stability_stats(vec![Some(100), None, Some(500), None, None]);
        assert_eq!(bad.loss_percent, 60);
        assert_eq!(bad.grade, "unstable");
    }

    #[test]
    fn test_clean_domain_host_and_fake_ip() {
        assert_eq!(
            clean_domain_host("https://api.openai.com/v1/models").unwrap(),
            "api.openai.com"
        );
        assert_eq!(clean_domain_host("GitHub.COM:443").unwrap(), "github.com");
        assert!(clean_domain_host("invalid").is_err());

        assert!(is_fake_ip_addr(&"198.18.0.12".parse().unwrap()));
        assert!(!is_fake_ip_addr(&"1.1.1.1".parse().unwrap()));
    }
}
