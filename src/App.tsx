import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getVersion } from "@tauri-apps/api/app";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { openUrl } from "@tauri-apps/plugin-opener";
import { check, type Update } from "@tauri-apps/plugin-updater";
import { exit, relaunch } from "@tauri-apps/plugin-process";
import { UpdateBanner } from "./components/UpdateBanner";
import type { DetectedProxyTool, GeoIpInfo, IpSnapshot, UpdateState } from "./types";
import "./App.css";

const STALE_AFTER_MS = 30_000;
const GITHUB_REPO_URL = "https://github.com/ahao430/check-my-ip";
const CUSTOM_PROXY_STORAGE_KEY = "check-my-ip.custom-proxy";
const PROXY_PRESETS = ["7890", "7897", "10808", "6152"];

function formatLocation(geo: GeoIpInfo): string {
  const parts: string[] = [];
  if (geo.country) parts.push(geo.country);
  if (geo.region && geo.region !== geo.country) parts.push(geo.region);
  if (geo.city && geo.city !== geo.region && geo.city !== geo.country) {
    parts.push(geo.city);
  }
  return parts.length > 0 ? parts.join(" · ") : "未知地区";
}

function formatTime(ms: number): string {
  const d = new Date(ms);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  return `${hh}:${mm}:${ss}`;
}

function toolIcon(category: DetectedProxyTool["category"]): string {
  if (category === "vpn") return "🔒";
  if (category === "debugger") return "🛠";
  return "⚡";
}

async function copyToClipboard(text: string): Promise<void> {
  try {
    await writeText(text);
  } catch {
    await navigator.clipboard.writeText(text);
  }
}

export default function App() {
  const [snapshot, setSnapshot] = useState<IpSnapshot | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [showInterfaces, setShowInterfaces] = useState<boolean>(false);
  const [customProxy, setCustomProxy] = useState<string>(() => {
    try {
      return window.localStorage.getItem(CUSTOM_PROXY_STORAGE_KEY) ?? "";
    } catch {
      return "";
    }
  });
  const [proxyInput, setProxyInput] = useState<string>(customProxy);
  const [showProxyConfig, setShowProxyConfig] = useState<boolean>(false);
  const [appVersion, setAppVersion] = useState<string>("");
  const [toast, setToast] = useState<string | null>(null);
  const [updateState, setUpdateState] = useState<UpdateState>({ phase: "idle" });

  const lastCheckedRef = useRef<number>(0);
  const inFlightRef = useRef<boolean>(false);
  const customProxyRef = useRef<string>(customProxy);
  const pendingUpdateRef = useRef<Update | null>(null);
  const toastTimerRef = useRef<number | null>(null);

  useEffect(() => {
    customProxyRef.current = customProxy;
  }, [customProxy]);

  const showToast = useCallback((message: string) => {
    setToast(message);
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => {
      setToast(null);
      toastTimerRef.current = null;
    }, 1800);
  }, []);

  const handleCopy = useCallback(
    async (value: string, label?: string) => {
      try {
        await copyToClipboard(value);
        showToast(label ? `已复制 ${label}` : `已复制 ${value}`);
      } catch {
        showToast("复制失败");
      }
    },
    [showToast]
  );

  const handleOpenRepo = useCallback(async () => {
    try {
      await openUrl(GITHUB_REPO_URL);
    } catch {
      window.open(GITHUB_REPO_URL, "_blank", "noopener,noreferrer");
    }
  }, []);

  const refreshIp = useCallback(async (overrideProxy?: string) => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    setLoading(true);
    setError(null);
    const activeProxy = (
      overrideProxy !== undefined ? overrideProxy : customProxyRef.current
    ).trim();
    try {
      const data = await invoke<IpSnapshot>("get_ip_info", {
        customProxy: activeProxy || null,
      });
      setSnapshot(data);
      lastCheckedRef.current = Date.now();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
      inFlightRef.current = false;
    }
  }, []);

  const applyCustomProxy = useCallback(
    (value: string) => {
      const trimmed = value.trim();
      customProxyRef.current = trimmed;
      setCustomProxy(trimmed);
      setProxyInput(trimmed);
      setShowProxyConfig(false);
      try {
        if (trimmed) {
          window.localStorage.setItem(CUSTOM_PROXY_STORAGE_KEY, trimmed);
        } else {
          window.localStorage.removeItem(CUSTOM_PROXY_STORAGE_KEY);
        }
      } catch {
        // ignore storage errors
      }
      showToast(trimmed ? `已切换代理: ${trimmed}` : "已切回自动检测系统代理");
      void refreshIp(trimmed);
    },
    [refreshIp, showToast]
  );

  const resetAutoProxy = useCallback(() => {
    applyCustomProxy("");
  }, [applyCustomProxy]);

  const checkForUpdate = useCallback(
    async (manual = false) => {
      setUpdateState((prev) =>
        prev.phase === "downloading" || prev.phase === "installing"
          ? prev
          : { phase: "checking" }
      );
      try {
        const update = await check();
        if (update) {
          pendingUpdateRef.current = update;
          setUpdateState({
            phase: "available",
            version: update.version,
            body: update.body ?? "",
          });
        } else {
          pendingUpdateRef.current = null;
          if (manual) {
            const ver = appVersion || (await getVersion().catch(() => ""));
            setUpdateState({ phase: "up-to-date", version: ver || "当前" });
          } else {
            setUpdateState({ phase: "idle" });
          }
        }
      } catch (err) {
        if (manual) {
          const msg = err instanceof Error ? err.message : String(err);
          setUpdateState({ phase: "error", message: msg });
        } else {
          setUpdateState({ phase: "idle" });
        }
      }
    },
    [appVersion]
  );

  const installUpdate = useCallback(async () => {
    const update = pendingUpdateRef.current;
    if (!update) return;
    const version = update.version;
    let downloaded = 0;
    let total: number | null = null;
    setUpdateState({
      phase: "downloading",
      version,
      progress: 0,
      downloaded: 0,
      total: null,
    });
    try {
      await update.downloadAndInstall((event) => {
        if (event.event === "Started") {
          total = event.data.contentLength ?? null;
          setUpdateState({
            phase: "downloading",
            version,
            progress: total ? 0 : null,
            downloaded: 0,
            total,
          });
        } else if (event.event === "Progress") {
          downloaded += event.data.chunkLength;
          const progress = total ? Math.min(100, (downloaded / total) * 100) : null;
          setUpdateState({
            phase: "downloading",
            version,
            progress,
            downloaded,
            total,
          });
        } else if (event.event === "Finished") {
          setUpdateState({ phase: "installing", version });
        }
      });
      setUpdateState({ phase: "ready", version });
      await relaunch();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setUpdateState({ phase: "error", message: msg });
    }
  }, []);

  const handleCopySummary = useCallback(async () => {
    if (!snapshot) return;
    const lines = ["Check My IP 检测摘要"];
    lines.push(`代理状态: ${snapshot.proxy_detection.label}`);
    if (snapshot.proxy_detection.detail) {
      lines.push(`状态详情: ${snapshot.proxy_detection.detail}`);
    }
    if (snapshot.detected_tools.length > 0) {
      const toolStr = snapshot.detected_tools
        .map((t) => (t.core ? `${t.name} (${t.core})` : t.name))
        .join(", ");
      lines.push(`代理工具: ${toolStr}`);
    }
    if (snapshot.direct_ip) {
      lines.push(
        `公网 IPv4 (直连): ${snapshot.direct_ip.ip} (${formatLocation(snapshot.direct_ip)}${
          snapshot.direct_ip.isp ? ` · ${snapshot.direct_ip.isp}` : ""
        })`
      );
    }
    if (snapshot.proxy_ip) {
      lines.push(
        `出口 IPv4 (代理/全球): ${snapshot.proxy_ip.ip} (${formatLocation(snapshot.proxy_ip)}${
          snapshot.proxy_ip.org || snapshot.proxy_ip.isp
            ? ` · ${snapshot.proxy_ip.org || snapshot.proxy_ip.isp}`
            : ""
        })`
      );
    }
    if (snapshot.public_ipv6.proxy) {
      lines.push(`公网 IPv6 (代理/全球): ${snapshot.public_ipv6.proxy.ip}`);
    }
    if (
      snapshot.public_ipv6.direct &&
      snapshot.public_ipv6.direct.ip !== snapshot.public_ipv6.proxy?.ip
    ) {
      lines.push(`公网 IPv6 (直连): ${snapshot.public_ipv6.direct.ip}`);
    }
    if (!snapshot.public_ipv6.supported) {
      lines.push("公网 IPv6: 未启用");
    }
    lines.push(`Google 定位: ${snapshot.google_region.label}`);
    if (snapshot.ip_purity) {
      lines.push(
        `IP 纯净度: ${snapshot.ip_purity.purity_score}/100 (${snapshot.ip_purity.level_label}) · ${snapshot.ip_purity.ip_type}`
      );
    }
    if (snapshot.node_quality) {
      lines.push(
        `节点质量: ${snapshot.node_quality.grade_label} (${snapshot.node_quality.summary})`
      );
    }
    lines.push(`DNS 状态: ${snapshot.dns.leak_label}`);
    if (snapshot.dns.exit_dns) {
      lines.push(`DNS 出口: ${snapshot.dns.exit_dns.ip} (${snapshot.dns.exit_dns.geo})`);
    }
    if (snapshot.dns.local_servers.length > 0) {
      lines.push(
        `本地 DNS: ${snapshot.dns.local_servers
          .map((s) => `${s.ip} (${s.label})`)
          .join(", ")}`
      );
    }
    if (snapshot.local_ipv4) {
      lines.push(
        `局域网 IPv4: ${snapshot.local_ipv4}${
          snapshot.primary_interface ? ` (${snapshot.primary_interface})` : ""
        }`
      );
    }
    if (snapshot.local_ipv6) {
      lines.push(`局域网 IPv6: ${snapshot.local_ipv6}`);
    }
    await handleCopy(lines.join("\n"), "全部检测摘要");
  }, [snapshot, handleCopy]);

  useEffect(() => {
    void getVersion()
      .then((v) => setAppVersion(v))
      .catch(() => {});
    void refreshIp();

    const timer = window.setTimeout(() => {
      void checkForUpdate(false);
    }, 3000);

    const unlisteners: Array<() => void> = [];
    void Promise.all([
      listen("tray-opened", () => {
        if (!lastCheckedRef.current || Date.now() - lastCheckedRef.current > STALE_AFTER_MS) {
          void refreshIp();
        }
      }),
      listen("refresh-ip", () => {
        void refreshIp();
      }),
      listen("check-update", () => {
        void checkForUpdate(true);
      }),
    ]).then((fns) => {
      unlisteners.push(...fns);
    });

    return () => {
      window.clearTimeout(timer);
      if (toastTimerRef.current !== null) {
        window.clearTimeout(toastTimerRef.current);
      }
      unlisteners.forEach((fn) => fn());
    };
  }, [refreshIp, checkForUpdate]);

  const proxyStatus = snapshot?.proxy_detection.status ?? "direct";
  const sameExit =
    snapshot?.direct_ip &&
    snapshot?.proxy_ip &&
    snapshot.direct_ip.ip === snapshot.proxy_ip.ip;

  const directV6 =
    snapshot?.public_ipv6.direct ??
    (!snapshot?.proxy_detection.exit_differs_from_direct
      ? snapshot?.public_ipv6.proxy ?? null
      : null);
  const proxyV6 =
    snapshot?.public_ipv6.proxy && snapshot.public_ipv6.proxy.ip !== directV6?.ip
      ? snapshot.public_ipv6.proxy
      : null;

  return (
    <div className="popover">
      <header className="header">
        <div className="brand">
          <div className="brand-badge" aria-hidden="true">
            <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round">
              <circle cx="12" cy="12" r="9" />
              <ellipse cx="12" cy="12" rx="4.2" ry="9" />
              <line x1="3.6" y1="9.2" x2="20.4" y2="9.2" />
              <line x1="3.6" y1="14.8" x2="20.4" y2="14.8" />
            </svg>
          </div>
          <div className="brand-text">
            <div className="brand-title">Check My IP</div>
            <div className="brand-sub">
              {loading
                ? "正在检测网络与质量…"
                : snapshot
                ? `更新于 ${formatTime(snapshot.checked_at_ms)}`
                : "等待检测"}
            </div>
          </div>
        </div>
        <div className="header-actions">
          <button
            className="icon-btn"
            onClick={() => void refreshIp()}
            disabled={loading}
            title="刷新检测"
            type="button"
          >
            <svg
              className={loading ? "spin" : ""}
              viewBox="0 0 24 24"
              width="14"
              height="14"
              fill="none"
              stroke="currentColor"
              strokeWidth="2.1"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <path d="M21 12a9 9 0 1 1-2.64-6.36" />
              <polyline points="21 3 21 9 15 9" />
            </svg>
          </button>
          <button
            className="icon-btn"
            onClick={() => void handleCopySummary()}
            disabled={!snapshot}
            title="复制全部信息"
            type="button"
          >
            <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <rect x="9" y="9" width="13" height="13" rx="2" />
              <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
            </svg>
          </button>
          <button
            className="icon-btn"
            onClick={() => void handleOpenRepo()}
            title="打开 GitHub 仓库"
            aria-label="打开 GitHub 仓库"
            type="button"
          >
            <svg viewBox="0 0 24 24" width="15" height="15" fill="currentColor" aria-hidden="true">
              <path d="M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12" />
            </svg>
          </button>
          <button
            className="icon-btn icon-btn-danger"
            onClick={() => void exit(0)}
            title="退出应用"
            type="button"
          >
            <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round">
              <path d="M18.36 6.64a9 9 0 1 1-12.73 0" />
              <line x1="12" y1="2" x2="12" y2="12" />
            </svg>
          </button>
        </div>
      </header>

      <main className="content">
        {error && <div className="error-box">检测失败：{error}</div>}

        {/* 1. 局域网 */}
        <section className="card">
          <div className="card-head">
            <span className="card-label">局域网 IP</span>
            {snapshot?.primary_interface && (
              <span className="pill">{snapshot.primary_interface}</span>
            )}
          </div>
          {snapshot?.local_ipv4 ? (
            <button
              className="ip-value"
              onClick={() => void handleCopy(snapshot.local_ipv4!, "局域网 IPv4")}
              title="点击复制"
              type="button"
            >
              <span className="ip-mono">{snapshot.local_ipv4}</span>
              <span className="copy-hint">复制</span>
            </button>
          ) : loading ? (
            <div className="skeleton" />
          ) : (
            <div className="empty-text">未检测到局域网 IPv4</div>
          )}

          {snapshot?.local_ipv6 && (
            <button
              className="compact-ip-row local-v6-row"
              onClick={() => void handleCopy(snapshot.local_ipv6!, "局域网 IPv6")}
              title="点击复制"
              type="button"
            >
              <div className="compact-ip-main">
                <span className="row-tag">IPv6</span>
                <span className="ip-mono-sm">{snapshot.local_ipv6}</span>
              </div>
              <span className="copy-hint-inline">复制</span>
            </button>
          )}

          {snapshot && snapshot.interfaces.length > 0 && (
            <div className="if-section">
              <button
                className="if-toggle"
                onClick={() => setShowInterfaces((v) => !v)}
                type="button"
              >
                <span>
                  {showInterfaces
                    ? "收起网卡列表"
                    : `查看全部活跃网卡 (${snapshot.interfaces.length})`}
                </span>
                <span>{showInterfaces ? "▲" : "▼"}</span>
              </button>
              {showInterfaces && (
                <div className="if-list">
                  {snapshot.interfaces.map((item) => (
                    <button
                      key={`${item.name}-${item.ip}`}
                      className="if-row"
                      onClick={() => void handleCopy(item.ip, `${item.name} IP`)}
                      title="点击复制"
                      type="button"
                    >
                      <span className="if-name">
                        {item.name}
                        {item.is_tun && <span className="tun-tag">TUN</span>}
                        {item.is_primary && <span className="primary-tag">主</span>}
                      </span>
                      <span className="if-ip">{item.ip}</span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}
        </section>

        {/* 2. 公网（IPv4 + 可选 IPv6 合并） */}
        <section className="card">
          <div className="card-head">
            <span className="card-label">公网 IP · 直连出口</span>
            {snapshot?.direct_ip && (
              <span className="pill">{snapshot.direct_ip.latency_ms} ms</span>
            )}
          </div>
          {snapshot?.direct_ip ? (
            <>
              <button
                className="ip-value"
                onClick={() => void handleCopy(snapshot.direct_ip!.ip, "直连公网 IP")}
                title="点击复制"
                type="button"
              >
                <span className="ip-mono">{snapshot.direct_ip.ip}</span>
                <span className="copy-hint">复制</span>
              </button>
              <div className="geo-line">
                <span className="geo-flag">{snapshot.direct_ip.flag}</span>
                <span className="geo-text">{formatLocation(snapshot.direct_ip)}</span>
              </div>
              <div className="meta-line">
                <span>
                  {snapshot.direct_ip.isp || snapshot.direct_ip.org || "未知运营商"}
                </span>
                <span className="source-tag">{snapshot.direct_ip.source}</span>
              </div>
            </>
          ) : loading ? (
            <div className="skeleton" />
          ) : (
            <div className="empty-text">
              {snapshot?.direct_error || "未能获取直连公网 IP"}
            </div>
          )}

          {directV6 && (
            <button
              className="compact-ip-row public-v6-row"
              onClick={() => void handleCopy(directV6.ip, "公网 IPv6")}
              title="点击复制"
              type="button"
            >
              <div className="compact-ip-main">
                <span className="row-tag">IPv6</span>
                <span className="ip-mono-sm">{directV6.ip}</span>
              </div>
              <div className="compact-ip-meta">
                <span>{directV6.flag}</span>
                {directV6.country && <span>{directV6.country}</span>}
                <span>{directV6.latency_ms} ms</span>
              </div>
            </button>
          )}
        </section>

        {/* 3. 代理（状态 + 工具 + 出口 IP/IPv6 + IP 纯净度 + 节点质量） */}
        <section className={`card ${proxyStatus !== "direct" ? "card-accent" : ""}`}>
          <div className="card-head">
            <span className="card-label">
              代理
              <span className={`proxy-status-pill status-${proxyStatus}`}>
                <span className="status-dot" />
                <span>{snapshot ? snapshot.proxy_detection.label : "检测中…"}</span>
              </span>
            </span>
            <div className="card-head-right">
              <button
                className={`proxy-cfg-btn ${customProxy ? "is-manual" : ""}`}
                onClick={() => {
                  setProxyInput(customProxy);
                  setShowProxyConfig((v) => !v);
                }}
                title="配置代理端口（默认自动检测系统代理）"
                type="button"
              >
                {customProxy ? "手动" : "端口"}
              </button>
              {snapshot?.proxy_ip && (
                <span className="pill">{snapshot.proxy_ip.latency_ms} ms</span>
              )}
            </div>
          </div>

          {showProxyConfig && (
            <div className="proxy-config-box">
              <div className="proxy-config-hint">
                默认自动读取系统代理；可输入端口（如 7890）或完整地址
              </div>
              <div className="proxy-presets">
                <button
                  className={`preset-chip ${!customProxy ? "is-active" : ""}`}
                  onClick={resetAutoProxy}
                  type="button"
                >
                  自动
                </button>
                {PROXY_PRESETS.map((port) => (
                  <button
                    key={port}
                    className={`preset-chip ${customProxy === port ? "is-active" : ""}`}
                    onClick={() => applyCustomProxy(port)}
                    type="button"
                  >
                    {port}
                  </button>
                ))}
              </div>
              <form
                className="proxy-form"
                onSubmit={(e) => {
                  e.preventDefault();
                  applyCustomProxy(proxyInput);
                }}
              >
                <input
                  className="proxy-input"
                  value={proxyInput}
                  onChange={(e) => setProxyInput(e.target.value)}
                  placeholder="如 7890 或 socks5://127.0.0.1:7891"
                  spellCheck={false}
                />
                <button className="btn-primary-xs" type="submit">
                  应用
                </button>
              </form>
            </div>
          )}

          <div className="status-detail">
            {snapshot
              ? snapshot.proxy_detection.detail
              : "并发探测代理工具、IP 纯净度、节点质量、DNS 与 IPv6"}
          </div>

          {snapshot && snapshot.detected_tools.length > 0 && (
            <div className="tool-chips">
              {snapshot.detected_tools.map((tool) => (
                <span
                  key={`${tool.name}-${tool.via}`}
                  className={`tool-chip tool-${tool.category}`}
                  title={tool.processes.join(", ")}
                >
                  <span aria-hidden="true">{toolIcon(tool.category)}</span>
                  <span>
                    {tool.name}
                    {tool.core && tool.core !== tool.name ? ` · ${tool.core}` : ""}
                  </span>
                </span>
              ))}
            </div>
          )}

          <div className="card-divider">
            <div className="sub-head">
              <span className="sub-label">
                出口 IP
                {snapshot?.proxy_detection.exit_differs_from_direct && (
                  <span className="diff-badge">与直连不同</span>
                )}
                {sameExit && <span className="same-badge">与直连一致</span>}
              </span>
              {snapshot?.proxy_ip && (
                <span className="source-tag">{snapshot.proxy_ip.source}</span>
              )}
            </div>
            {snapshot?.proxy_ip ? (
              <>
                <button
                  className="ip-value"
                  onClick={() => void handleCopy(snapshot.proxy_ip!.ip, "代理/全球出口 IP")}
                  title="点击复制"
                  type="button"
                >
                  <span className="ip-mono">{snapshot.proxy_ip.ip}</span>
                  <span className="copy-hint">复制</span>
                </button>
                <div className="geo-line">
                  <span className="geo-flag">{snapshot.proxy_ip.flag}</span>
                  <span className="geo-text">{formatLocation(snapshot.proxy_ip)}</span>
                </div>
                <div className="meta-line">
                  <span>
                    {[snapshot.proxy_ip.org || snapshot.proxy_ip.isp, snapshot.proxy_ip.asn]
                      .filter(Boolean)
                      .join(" · ") || "未知网络"}
                  </span>
                  {snapshot.proxy_ip.timezone && (
                    <span className="source-tag">{snapshot.proxy_ip.timezone}</span>
                  )}
                </div>
              </>
            ) : loading ? (
              <div className="skeleton" />
            ) : (
              <div className="empty-text">
                {snapshot?.proxy_error || "未能获取代理/全球出口 IP"}
              </div>
            )}

            {proxyV6 && (
              <button
                className="compact-ip-row public-v6-row"
                onClick={() => void handleCopy(proxyV6.ip, "代理 IPv6")}
                title="点击复制"
                type="button"
              >
                <div className="compact-ip-main">
                  <span className="row-tag">IPv6</span>
                  <span className="ip-mono-sm">{proxyV6.ip}</span>
                </div>
                <div className="compact-ip-meta">
                  <span>{proxyV6.flag}</span>
                  {proxyV6.country && <span>{proxyV6.country}</span>}
                  <span>{proxyV6.latency_ms} ms</span>
                </div>
              </button>
            )}

            {snapshot && (
              <div className={`google-region-row google-${snapshot.google_region.status}`}>
                <div className="google-region-head">
                  <span className="google-region-label">
                    <span aria-hidden="true">{snapshot.google_region.google_flag}</span>
                    <span>{snapshot.google_region.label}</span>
                  </span>
                  {snapshot.google_region.latency_ms !== null && (
                    <span className="google-region-latency">
                      {snapshot.google_region.latency_ms} ms
                    </span>
                  )}
                </div>
                <div className="google-region-detail">{snapshot.google_region.detail}</div>
              </div>
            )}
          </div>

          <div className="card-divider">
            <div className="sub-head">
              <span className="sub-label">IP 纯净度</span>
              {snapshot?.ip_purity && (
                <span className={`badge-xs purity-${snapshot.ip_purity.level}`}>
                  {snapshot.ip_purity.level_label}
                </span>
              )}
            </div>
            {snapshot?.ip_purity ? (
              <div className="purity-block">
                <div className="purity-head">
                  <div className="purity-score-line">
                    <span className="purity-score">{snapshot.ip_purity.purity_score}</span>
                    <span className="purity-unit">/ 100 纯净</span>
                  </div>
                  <span className="meta-sub">风险分 {snapshot.ip_purity.risk_score}</span>
                </div>
                <div className="purity-track">
                  <div
                    className={`purity-fill purity-fill-${snapshot.ip_purity.level}`}
                    style={{ width: `${snapshot.ip_purity.purity_score}%` }}
                  />
                </div>
                <div className="tag-row">
                  <span className="info-tag">{snapshot.ip_purity.ip_type}</span>
                  {snapshot.ip_purity.is_native !== null && (
                    <span className={`info-tag ${snapshot.ip_purity.is_native ? "tag-good" : "tag-warn"}`}>
                      {snapshot.ip_purity.is_native ? "原生 IP" : "广播 IP"}
                    </span>
                  )}
                  {snapshot.ip_purity.is_vpn && <span className="info-tag tag-warn">VPN</span>}
                  {snapshot.ip_purity.is_proxy && <span className="info-tag tag-warn">Proxy</span>}
                  {snapshot.ip_purity.is_tor && <span className="info-tag tag-bad">Tor</span>}
                  {snapshot.ip_purity.is_mobile && <span className="info-tag tag-good">Mobile</span>}
                </div>
                <div className="source-scores">
                  {snapshot.ip_purity.ippure_fraud_score !== null && (
                    <span>IPPure 欺诈 {snapshot.ip_purity.ippure_fraud_score}</span>
                  )}
                  {snapshot.ip_purity.proxycheck_risk !== null && (
                    <span>ProxyCheck 风险 {snapshot.ip_purity.proxycheck_risk}</span>
                  )}
                  {snapshot.ip_purity.ipquery_risk_score !== null && (
                    <span>IPQuery 风险 {snapshot.ip_purity.ipquery_risk_score}</span>
                  )}
                </div>
              </div>
            ) : loading ? (
              <div className="skeleton" />
            ) : (
              <div className="empty-text">暂无纯净度评分数据</div>
            )}
          </div>

          {snapshot?.node_quality && (
            <div className="quality-block">
              <div className="quality-head">
                <span className="sub-label">节点质量 · {snapshot.node_quality.summary}</span>
                <span className={`badge-xs grade-${snapshot.node_quality.grade}`}>
                  {snapshot.node_quality.grade_label}
                </span>
              </div>
              <div className="probe-grid">
                {snapshot.node_quality.probes.map((probe) => (
                  <div key={probe.name} className={`probe-cell ${probe.ok ? "is-ok" : "is-fail"}`}>
                    <span className="probe-name">
                      <span className={`probe-dot ${probe.ok ? "dot-ok" : "dot-fail"}`} />
                      {probe.name}
                    </span>
                    <span className="probe-note">{probe.note}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>

        {/* 4. DNS */}
        <section className="card">
          <div className="card-head">
            <span className="card-label">DNS 检测</span>
            {snapshot && (
              <span className={`badge-xs dns-${snapshot.dns.leak_status}`}>
                {snapshot.dns.leak_label}
              </span>
            )}
          </div>
          {snapshot ? (
            <>
              {snapshot.dns.exit_dns ? (
                <button
                  className="compact-ip-row"
                  onClick={() =>
                    void handleCopy(snapshot.dns.exit_dns!.ip, "DNS 出口 IP")
                  }
                  title="点击复制"
                  type="button"
                >
                  <div className="compact-ip-main">
                    <span className="row-tag">出口</span>
                    <span className="ip-mono-sm">{snapshot.dns.exit_dns.ip}</span>
                  </div>
                  <div className="compact-ip-meta">
                    <span>{snapshot.dns.exit_dns.latency_ms} ms</span>
                  </div>
                </button>
              ) : (
                <div className="empty-text">
                  {snapshot.dns.exit_error || "未能获取 DNS 出口"}
                </div>
              )}
              {snapshot.dns.exit_dns && (
                <div className="meta-sub dns-geo">{snapshot.dns.exit_dns.geo}</div>
              )}
              {snapshot.dns.exit_dns?.edns_ip && (
                <div className="meta-sub">
                  EDNS: {snapshot.dns.exit_dns.edns_ip}
                  {snapshot.dns.exit_dns.edns_geo
                    ? ` · ${snapshot.dns.exit_dns.edns_geo}`
                    : ""}
                </div>
              )}
              <div className="meta-sub dns-detail">{snapshot.dns.leak_detail}</div>
              {snapshot.dns.local_servers.length > 0 && (
                <div className="dns-chips">
                  {snapshot.dns.local_servers.map((srv) => (
                    <button
                      key={srv.ip}
                      className="dns-chip"
                      onClick={() => void handleCopy(srv.ip, `本地 DNS ${srv.ip}`)}
                      title="点击复制"
                      type="button"
                    >
                      <span className="dns-chip-ip">{srv.ip}</span>
                      <span className="dns-chip-label">{srv.label}</span>
                    </button>
                  ))}
                </div>
              )}
            </>
          ) : (
            <div className="skeleton" />
          )}
        </section>

        <UpdateBanner
          state={updateState}
          onInstall={() => void installUpdate()}
          onRetry={() => void checkForUpdate(true)}
          onDismiss={() => setUpdateState({ phase: "idle" })}
          onRelaunch={() => void relaunch()}
        />
      </main>

      <footer className="footer">
        <span className="footer-ver">v{appVersion || "—"}</span>
        <button
          className="btn-link"
          onClick={() => void checkForUpdate(true)}
          disabled={updateState.phase === "checking" || updateState.phase === "downloading"}
          type="button"
        >
          {updateState.phase === "checking" ? "正在检查更新…" : "检查更新"}
        </button>
      </footer>

      {toast && <div className="toast">{toast}</div>}
    </div>
  );
}
