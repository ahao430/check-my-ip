import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getVersion } from "@tauri-apps/api/app";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { check, type Update } from "@tauri-apps/plugin-updater";
import { exit, relaunch } from "@tauri-apps/plugin-process";
import { UpdateBanner } from "./components/UpdateBanner";
import type { GeoIpInfo, IpSnapshot, UpdateState } from "./types";
import "./App.css";

const STALE_AFTER_MS = 30_000;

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
  const [appVersion, setAppVersion] = useState<string>("");
  const [toast, setToast] = useState<string | null>(null);
  const [updateState, setUpdateState] = useState<UpdateState>({ phase: "idle" });

  const lastCheckedRef = useRef<number>(0);
  const inFlightRef = useRef<boolean>(false);
  const pendingUpdateRef = useRef<Update | null>(null);
  const toastTimerRef = useRef<number | null>(null);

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

  const refreshIp = useCallback(async () => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    setLoading(true);
    setError(null);
    try {
      const data = await invoke<IpSnapshot>("get_ip_info");
      setSnapshot(data);
      lastCheckedRef.current = Date.now();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
      inFlightRef.current = false;
    }
  }, []);

  const checkForUpdate = useCallback(async (manual = false) => {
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
  }, [appVersion]);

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
    if (snapshot.direct_ip) {
      lines.push(
        `公网 IP (直连): ${snapshot.direct_ip.ip} (${formatLocation(snapshot.direct_ip)}${
          snapshot.direct_ip.isp ? ` · ${snapshot.direct_ip.isp}` : ""
        })`
      );
    }
    if (snapshot.proxy_ip) {
      lines.push(
        `出口 IP (代理/全球): ${snapshot.proxy_ip.ip} (${formatLocation(snapshot.proxy_ip)}${
          snapshot.proxy_ip.org || snapshot.proxy_ip.isp
            ? ` · ${snapshot.proxy_ip.org || snapshot.proxy_ip.isp}`
            : ""
        })`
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
    await handleCopy(lines.join("\n"), "全部 IP 信息");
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
                ? "正在检测网络…"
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
            title="刷新 IP"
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
        {error && (
          <div className="error-box">
            检测失败：{error}
          </div>
        )}

        <section className={`status-banner status-${proxyStatus}`}>
          <span className="status-dot" />
          <div className="status-body">
            <div className="status-label">
              {snapshot ? snapshot.proxy_detection.label : "正在检测代理状态…"}
            </div>
            <div className="status-detail">
              {snapshot
                ? snapshot.proxy_detection.detail
                : "并发探测系统代理、虚拟网卡与国内外出口"}
            </div>
          </div>
        </section>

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
        </section>

        <section className={`card ${snapshot?.proxy_detection.exit_differs_from_direct ? "card-accent" : ""}`}>
          <div className="card-head">
            <span className="card-label">
              出口 IP · 代理 / 全球
              {snapshot?.proxy_detection.exit_differs_from_direct && (
                <span className="diff-badge">与直连不同</span>
              )}
              {sameExit && <span className="same-badge">与直连一致</span>}
            </span>
            {snapshot?.proxy_ip && (
              <span className="pill">{snapshot.proxy_ip.latency_ms} ms</span>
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
                <span className="source-tag">{snapshot.proxy_ip.source}</span>
              </div>
              {snapshot.proxy_ip.timezone && (
                <div className="meta-sub">时区：{snapshot.proxy_ip.timezone}</div>
              )}
            </>
          ) : loading ? (
            <div className="skeleton" />
          ) : (
            <div className="empty-text">
              {snapshot?.proxy_error || "未能获取代理/全球出口 IP"}
            </div>
          )}
        </section>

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

          {snapshot && snapshot.interfaces.length > 0 && (
            <div className="if-section">
              <button
                className="if-toggle"
                onClick={() => setShowInterfaces((v) => !v)}
                type="button"
              >
                <span>
                  {showInterfaces ? "收起网卡列表" : `查看全部活跃网卡 (${snapshot.interfaces.length})`}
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
