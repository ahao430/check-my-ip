import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getVersion } from "@tauri-apps/api/app";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { openUrl } from "@tauri-apps/plugin-opener";
import { check, type Update } from "@tauri-apps/plugin-updater";
import { exit, relaunch } from "@tauri-apps/plugin-process";
import { UpdateBanner } from "./components/UpdateBanner";
import { BatchCheckPanel } from "./components/BatchCheckPanel";
import { ToolboxPanel } from "./components/ToolboxPanel";
import type {
  DetectedProxyTool,
  GeoIpInfo,
  IpSnapshot,
  NodeHistoryEntry,
  SentinelStatus,
  UpdateState,
} from "./types";
import "./App.css";

const STALE_AFTER_MS = 30_000;
const GITHUB_REPO_URL = "https://github.com/2879966312/check-my-ip";

type MainTab = "overview" | "nodes" | "tools" | "details";
type NodesSubTab = "history" | "batch";

function formatLocation(geo: GeoIpInfo, privacy: boolean): string {
  if (privacy) return "地区已隐藏";
  const parts: string[] = [];
  if (geo.country) parts.push(geo.country);
  if (geo.region && geo.region !== geo.country) parts.push(geo.region);
  if (geo.city && geo.city !== geo.region && geo.city !== geo.country) {
    parts.push(geo.city);
  }
  return parts.length > 0 ? parts.join(" · ") : "未知地区";
}

function formatHistoryLoc(entry: NodeHistoryEntry, privacy: boolean): string {
  if (privacy) return "地区已隐藏";
  const parts = [entry.country, entry.city].filter(Boolean);
  return parts.length > 0 ? parts.join(" · ") : "未知地区";
}

function formatTime(ms: number): string {
  const d = new Date(ms);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  return `${hh}:${mm}:${ss}`;
}

function maskIpAddress(ip: string): string {
  if (ip.includes(":")) {
    const segs = ip.split(":");
    return `${segs.slice(0, 2).join(":")}:*:*:*`;
  }
  const parts = ip.split(".");
  if (parts.length === 4) {
    return `${parts[0]}.${parts[1]}.*.*`;
  }
  return "***.***";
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
  const [sentinel, setSentinel] = useState<SentinelStatus | null>(null);
  const [history, setHistory] = useState<NodeHistoryEntry[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const [activeTab, setActiveTab] = useState<MainTab>("overview");
  const [nodesSubTab, setNodesSubTab] = useState<NodesSubTab>("history");
  const [showSettings, setShowSettings] = useState<boolean>(false);
  const [showInterfaces, setShowInterfaces] = useState<boolean>(false);

  const [pinned, setPinned] = useState<boolean>(false);
  const [privacyMode, setPrivacyMode] = useState<boolean>(false);
  const [showTrayStatus, setShowTrayStatus] = useState<boolean>(() => {
    try {
      return localStorage.getItem("cmi_show_tray_status") !== "0";
    } catch {
      return true;
    }
  });
  const [customProxy, setCustomProxy] = useState<string>("");
  const [customProxyDraft, setCustomProxyDraft] = useState<string>("");
  const [editingIp, setEditingIp] = useState<string | null>(null);
  const [editingLabel, setEditingLabel] = useState<string>("");

  const [appVersion, setAppVersion] = useState<string>("");
  const [toast, setToast] = useState<string | null>(null);
  const [updateState, setUpdateState] = useState<UpdateState>({ phase: "idle" });

  const lastCheckedRef = useRef<number>(0);
  const inFlightRef = useRef<boolean>(false);
  const pendingUpdateRef = useRef<Update | null>(null);
  const toastTimerRef = useRef<number | null>(null);

  const displayIp = useCallback(
    (ip: string) => (privacyMode ? maskIpAddress(ip) : ip),
    [privacyMode]
  );

  const displayFlag = useCallback(
    (flag: string) => (privacyMode ? "🔒" : flag),
    [privacyMode]
  );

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
    setShowSettings(false);
    try {
      await openUrl(GITHUB_REPO_URL);
    } catch {
      window.open(GITHUB_REPO_URL, "_blank", "noopener,noreferrer");
    }
  }, []);

  const refreshIp = useCallback(async (overrideProxy?: string | null) => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    setLoading(true);
    setError(null);
    try {
      const proxyArg =
        overrideProxy === undefined
          ? customProxy.trim() || null
          : overrideProxy?.trim() || null;
      const data = await invoke<IpSnapshot>("get_ip_info", {
        customProxy: proxyArg,
      });
      setSnapshot(data);
      lastCheckedRef.current = Date.now();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
      inFlightRef.current = false;
    }
  }, [customProxy]);

  const applyCustomProxy = useCallback(
    async (raw: string) => {
      const trimmed = raw.trim();
      try {
        const saved = await invoke<string | null>("set_custom_proxy", {
          proxy: trimmed || null,
        });
        const nextVal = saved ?? "";
        setCustomProxy(nextVal);
        setCustomProxyDraft(nextVal);
        showToast(nextVal ? `已指定代理：${nextVal}` : "已切回自动识别系统代理");
        await refreshIp(nextVal || null);
      } catch (err) {
        showToast(`代理格式无效：${err instanceof Error ? err.message : String(err)}`);
      }
    },
    [refreshIp, showToast]
  );

  const syncTrayStatus = useCallback(
    (snap: IpSnapshot | null, showTitle: boolean, privacy: boolean) => {
      if (!snap) return;
      let title: string | null = null;
      let tooltip = "Check My IP · 网络哨兵运行中";
      if (snap.proxy_detection.status === "system_proxy_error") {
        title = "⚠ 异常";
        tooltip = `Check My IP · ${snap.proxy_detection.label}`;
      } else if (snap.proxy_ip) {
        const ms = snap.node_quality?.avg_latency_ms ?? snap.proxy_ip.latency_ms;
        const sentTag = snap.google_region.status === "sent_to_cn" ? " ⚠CN" : "";
        const purityTag = snap.ip_purity ? ` · 纯净 ${snap.ip_purity.purity_score}` : "";
        if (privacy) {
          title = `🔒 ${ms}ms${sentTag}`;
          tooltip = `Check My IP · 隐私模式 · ${ms}ms${purityTag}`;
        } else {
          const flag = snap.proxy_ip.flag || "🌐";
          title = `${flag} ${ms}ms${sentTag}`;
          tooltip = `Check My IP · ${flag} ${snap.proxy_ip.ip} · ${ms}ms${purityTag}`;
        }
      } else if (snap.direct_ip) {
        if (privacy) {
          title = "🔒 直连";
          tooltip = "Check My IP · 隐私模式 · 直连";
        } else {
          title = `${snap.direct_ip.flag || "🌐"} 直连`;
          tooltip = `Check My IP · 直连 ${snap.direct_ip.ip}`;
        }
      }
      void invoke("set_tray_status", {
        title: showTitle ? title : null,
        tooltip,
      }).catch(() => {});
    },
    []
  );

  const togglePin = useCallback(async () => {
    const next = !pinned;
    try {
      const saved = await invoke<boolean>("set_window_pinned", { pinned: next });
      setPinned(saved);
      showToast(
        saved
          ? "已置顶常驻桌面 · 可自由拖动和拉伸大小"
          : "已恢复弹窗模式 · 失焦自动收起"
      );
    } catch (err) {
      showToast(`置顶失败：${err instanceof Error ? err.message : String(err)}`);
    }
  }, [pinned, showToast]);

  const handleResetWindow = useCallback(async () => {
    setShowSettings(false);
    try {
      await invoke("reset_window_position");
      showToast("已重置窗口大小与位置");
    } catch {
      // ignore
    }
  }, [showToast]);

  const updateSentinelSetting = useCallback(
    async (patch: Partial<Pick<SentinelStatus, "enabled" | "notify_enabled" | "strict_ai_mode">>) => {
      try {
        const updated = await invoke<SentinelStatus>("update_sentinel_config", {
          enabled: patch.enabled ?? sentinel?.enabled ?? true,
          notifyEnabled: patch.notify_enabled ?? sentinel?.notify_enabled ?? true,
          strictAiMode: patch.strict_ai_mode ?? sentinel?.strict_ai_mode ?? true,
        });
        setSentinel(updated);
      } catch (err) {
        showToast(`设置失败：${err instanceof Error ? err.message : String(err)}`);
      }
    },
    [sentinel, showToast]
  );

  const checkForUpdate = useCallback(
    async (manual = false) => {
      setShowSettings(false);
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
          setUpdateState({
            phase: "error",
            message: err instanceof Error ? err.message : String(err),
          });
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
          setUpdateState({ phase: "downloading", version, progress: total ? 0 : null, downloaded: 0, total });
        } else if (event.event === "Progress") {
          downloaded += event.data.chunkLength;
          const progress = total ? Math.min(100, (downloaded / total) * 100) : null;
          setUpdateState({ phase: "downloading", version, progress, downloaded, total });
        } else if (event.event === "Finished") {
          setUpdateState({ phase: "installing", version });
        }
      });
      setUpdateState({ phase: "ready", version });
      await relaunch();
    } catch (err) {
      setUpdateState({
        phase: "error",
        message: err instanceof Error ? err.message : String(err),
      });
    }
  }, []);

  const handleCopySummary = useCallback(async () => {
    setShowSettings(false);
    if (!snapshot) return;
    const fmt = (ip: string) => (privacyMode ? maskIpAddress(ip) : ip);
    const lines = ["Check My IP 检测摘要"];
    if (privacyMode) lines.push("（已启用完整隐私脱敏）");
    lines.push(`代理状态: ${snapshot.proxy_detection.label}`);
    if (snapshot.proxy_ip) {
      lines.push(
        `当前出口: ${fmt(snapshot.proxy_ip.ip)} (${formatLocation(snapshot.proxy_ip, privacyMode)}${
          !privacyMode && (snapshot.proxy_ip.org || snapshot.proxy_ip.isp)
            ? ` · ${snapshot.proxy_ip.org || snapshot.proxy_ip.isp}`
            : ""
        })`
      );
    }
    if (!privacyMode && snapshot.direct_ip) {
      lines.push(
        `直连公网: ${snapshot.direct_ip.ip} (${formatLocation(snapshot.direct_ip, false)})`
      );
    }
    if (snapshot.ip_purity) {
      lines.push(
        `IP 纯净度: ${snapshot.ip_purity.purity_score}/100 (${snapshot.ip_purity.level_label}) · ${snapshot.ip_purity.ip_type}`
      );
      lines.push(`场景建议: ${snapshot.ip_purity.usage_verdict}`);
    }
    if (snapshot.node_quality) {
      lines.push(`AI 与开发连通: ${snapshot.node_quality.summary}`);
    }
    lines.push(`Google 定位: ${privacyMode ? (snapshot.google_region.status === "sent_to_cn" ? "疑似送中" : snapshot.google_region.status === "normal" ? "正常" : "异常/未知") : snapshot.google_region.label}`);
    lines.push(`DNS 状态: ${snapshot.dns.leak_label}`);
    if (!privacyMode && snapshot.local_ipv4) {
      lines.push(`局域网 IPv4: ${snapshot.local_ipv4}`);
    }
    if (snapshot.dev_ports.length > 0 && !privacyMode) {
      lines.push(`本地开发服务: ${snapshot.dev_ports.map((p) => p.url).join(", ")}`);
    }
    await handleCopy(lines.join("\n"), privacyMode ? "完整脱敏摘要" : "全部检测摘要");
  }, [snapshot, privacyMode, handleCopy]);

  const handleRenameHistory = useCallback(async (ip: string, label: string) => {
    try {
      const updated = await invoke<NodeHistoryEntry[]>("rename_node_history_item", { ip, label });
      setHistory(updated);
      setEditingIp(null);
      showToast("已更新节点备注");
    } catch {
      setEditingIp(null);
    }
  }, [showToast]);

  const handleRemoveHistory = useCallback(async (ip: string) => {
    try {
      const updated = await invoke<NodeHistoryEntry[]>("remove_node_history_item", { ip });
      setHistory(updated);
    } catch {
      // ignore
    }
  }, []);

  const handleClearHistory = useCallback(async () => {
    try {
      const updated = await invoke<NodeHistoryEntry[]>("clear_node_history");
      setHistory(updated);
      showToast("已清空节点对比榜");
    } catch {
      // ignore
    }
  }, [showToast]);

  useEffect(() => {
    void getVersion()
      .then((v) => setAppVersion(v))
      .catch(() => {});
    void invoke<boolean>("get_window_pinned")
      .then((p) => setPinned(p))
      .catch(() => {});
    void invoke<string | null>("get_custom_proxy")
      .then((p) => {
        const val = p ?? "";
        setCustomProxy(val);
        setCustomProxyDraft(val);
      })
      .catch(() => {});
    void invoke<SentinelStatus>("get_sentinel_status")
      .then((s) => setSentinel(s))
      .catch(() => {});
    void invoke<NodeHistoryEntry[]>("get_node_history")
      .then((items) => setHistory(items))
      .catch(() => {});
    void refreshIp();

    const timer = window.setTimeout(() => {
      void checkForUpdate(false);
    }, 3500);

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
      listen("open-nodes-tab", () => {
        setActiveTab("nodes");
      }),
      listen("check-update", () => {
        void checkForUpdate(true);
      }),
      listen<boolean>("window-pinned-changed", (evt) => {
        setPinned(evt.payload);
      }),
      listen<SentinelStatus>("sentinel-status-updated", (evt) => {
        setSentinel(evt.payload);
      }),
      listen<IpSnapshot>("ip-snapshot-updated", (evt) => {
        setSnapshot(evt.payload);
        lastCheckedRef.current = Date.now();
      }),
      listen<NodeHistoryEntry[]>("node-history-updated", (evt) => {
        setHistory(evt.payload);
      }),
    ]).then((fns) => {
      unlisteners.push(...fns);
    });

    return () => {
      window.clearTimeout(timer);
      if (toastTimerRef.current !== null) window.clearTimeout(toastTimerRef.current);
      unlisteners.forEach((fn) => fn());
    };
  }, [refreshIp, checkForUpdate]);

  useEffect(() => {
    syncTrayStatus(snapshot, showTrayStatus, privacyMode);
  }, [snapshot, showTrayStatus, privacyMode, syncTrayStatus]);

  const currentExitGeo = snapshot?.proxy_ip ?? snapshot?.direct_ip ?? null;
  const currentExitIp = currentExitGeo?.ip ?? null;
  const purity = snapshot?.ip_purity ?? null;
  const proxyStatus = snapshot?.proxy_detection.status ?? "direct";
  const heroTone =
    proxyStatus === "system_proxy_error" ||
    sentinel?.health === "danger" ||
    purity?.level === "risky"
      ? "danger"
      : sentinel?.health === "warn" || purity?.level === "moderate"
      ? "warn"
      : "healthy";

  const heroHeadline =
    proxyStatus === "system_proxy_error"
      ? "代理异常 · 无法连接"
      : heroTone === "danger"
      ? "高危节点 · 建议更换"
      : heroTone === "warn"
      ? "轻度风险 · 注意风控"
      : "网络健康 · 可放心使用";

  const directV6 =
    snapshot?.public_ipv6.direct ??
    (!snapshot?.proxy_detection.exit_differs_from_direct
      ? snapshot?.public_ipv6.proxy ?? null
      : null);
  const proxyV6 =
    snapshot?.public_ipv6.proxy && snapshot.public_ipv6.proxy.ip !== directV6?.ip
      ? snapshot.public_ipv6.proxy
      : null;

  const googleBadgeLabel = privacyMode
    ? snapshot?.google_region.status === "sent_to_cn"
      ? "Google 疑似送中"
      : snapshot?.google_region.status === "mismatch"
      ? "Google 定位漂移"
      : snapshot?.google_region.status === "normal"
      ? "Google 定位正常"
      : "Google 未知"
    : snapshot?.google_region.label ?? "检测中…";

  return (
    <div className="app-shell">
      {/* 可拖拽顶部标题栏（精简为 4 个高频按钮） */}
      <header className="topbar" data-tauri-drag-region>
        <div className="brand" data-tauri-drag-region>
          <div className={`brand-dot-wrap tone-${heroTone}`} data-tauri-drag-region>
            <span className="brand-dot" data-tauri-drag-region />
          </div>
          <div className="brand-text" data-tauri-drag-region>
            <div className="brand-title" data-tauri-drag-region>Check My IP</div>
            <div className="brand-sub" data-tauri-drag-region>
              {loading
                ? "正在检测…"
                : snapshot
                ? `${formatTime(snapshot.checked_at_ms)} · ${pinned ? "已置顶" : "弹窗"}`
                : "等待检测"}
            </div>
          </div>
        </div>

        <div className="topbar-actions">
          <button
            className={`icon-btn ${pinned ? "icon-btn-pinned" : ""}`}
            onClick={() => void togglePin()}
            title={pinned ? "取消置顶（恢复失焦收起）" : "置顶常驻桌面（可拖动/拉伸）"}
            type="button"
          >
            <svg viewBox="0 0 24 24" width="14" height="14" fill={pinned ? "currentColor" : "none"} stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M12 17v5" />
              <path d="M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H8a2 2 0 0 0 0 4 1 1 0 0 1 1 1z" />
            </svg>
          </button>

          <button
            className={`icon-btn ${privacyMode ? "icon-btn-active" : ""}`}
            onClick={() => {
              const next = !privacyMode;
              setPrivacyMode(next);
              showToast(next ? "已开启完整隐私打码（IP 与地点均隐藏）" : "已关闭隐私打码");
            }}
            title={privacyMode ? "关闭隐私打码" : "截图隐私打码（隐藏 IP、地点与运营商）"}
            type="button"
          >
            {privacyMode ? (
              <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94" />
                <path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19" />
                <line x1="1" y1="1" x2="23" y2="23" />
              </svg>
            ) : (
              <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" />
                <circle cx="12" cy="12" r="3" />
              </svg>
            )}
          </button>

          <button
            className="icon-btn"
            onClick={() => void refreshIp()}
            disabled={loading}
            title="立即刷新"
            type="button"
          >
            <svg className={loading ? "spin" : ""} viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round">
              <path d="M21 12a9 9 0 1 1-2.64-6.36" />
              <polyline points="21 3 21 9 15 9" />
            </svg>
          </button>

          <button
            className={`icon-btn ${showSettings ? "icon-btn-active" : ""}`}
            onClick={() => setShowSettings((v) => !v)}
            title="更多与设置"
            type="button"
          >
            <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <circle cx="12" cy="12" r="3" />
              <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
            </svg>
          </button>
        </div>

        {/* 收纳式设置浮层 */}
        {showSettings && (
          <div className="settings-popover" onClick={(e) => e.stopPropagation()}>
            <div className="settings-section-title">哨兵与告警</div>
            <label className="settings-toggle">
              <span>后台自动监测</span>
              <input
                type="checkbox"
                checked={sentinel?.enabled ?? true}
                onChange={(e) => void updateSentinelSetting({ enabled: e.target.checked })}
              />
            </label>
            <label className="settings-toggle">
              <span>异常系统弹窗通知</span>
              <input
                type="checkbox"
                checked={sentinel?.notify_enabled ?? true}
                onChange={(e) => void updateSentinelSetting({ notify_enabled: e.target.checked })}
              />
            </label>
            <label className="settings-toggle">
              <span>AI 严格风控模式</span>
              <input
                type="checkbox"
                checked={sentinel?.strict_ai_mode ?? true}
                onChange={(e) => void updateSentinelSetting({ strict_ai_mode: e.target.checked })}
              />
            </label>
            <label className="settings-toggle">
              <span>托盘图标旁实时状态</span>
              <input
                type="checkbox"
                checked={showTrayStatus}
                onChange={(e) => {
                  const next = e.target.checked;
                  setShowTrayStatus(next);
                  try {
                    localStorage.setItem("cmi_show_tray_status", next ? "1" : "0");
                  } catch {
                    // ignore
                  }
                }}
              />
            </label>
            <div className="settings-divider" />
            <div className="settings-section-title">手动代理（留空自动识别）</div>
            <form
              className="settings-proxy-form"
              onSubmit={(e) => {
                e.preventDefault();
                void applyCustomProxy(customProxyDraft);
              }}
            >
              <input
                className="settings-proxy-input"
                value={customProxyDraft}
                onChange={(e) => setCustomProxyDraft(e.target.value)}
                placeholder="如 7890 / 6864 / socks5://..."
                spellCheck={false}
              />
              <button className="settings-proxy-btn" type="submit">
                应用
              </button>
            </form>
            {customProxy && (
              <button
                className="settings-item"
                onClick={() => void applyCustomProxy("")}
                type="button"
              >
                清除手动代理（恢复自动）
              </button>
            )}
            <div className="settings-divider" />
            <button className="settings-item" onClick={() => void handleCopySummary()} type="button">
              {privacyMode ? "复制脱敏摘要" : "复制完整摘要"}
            </button>
            <button className="settings-item" onClick={() => void handleResetWindow()} type="button">
              重置窗口大小与位置
            </button>
            <button className="settings-item" onClick={() => void checkForUpdate(true)} type="button">
              检查更新
            </button>
            <button className="settings-item" onClick={() => void handleOpenRepo()} type="button">
              打开 GitHub 仓库
            </button>
            <div className="settings-divider" />
            <button className="settings-item is-danger" onClick={() => void exit(0)} type="button">
              退出 Check My IP
            </button>
          </div>
        )}
      </header>

      {/* 4 个清爽主 Tab */}
      <nav className="nav-tabs" onClick={() => setShowSettings(false)}>
        <button
          className={`nav-tab ${activeTab === "overview" ? "is-active" : ""}`}
          onClick={() => setActiveTab("overview")}
          type="button"
        >
          概览
        </button>
        <button
          className={`nav-tab ${activeTab === "nodes" ? "is-active" : ""}`}
          onClick={() => setActiveTab("nodes")}
          type="button"
        >
          节点{history.length > 0 ? ` (${history.length})` : ""}
        </button>
        <button
          className={`nav-tab ${activeTab === "tools" ? "is-active" : ""}`}
          onClick={() => setActiveTab("tools")}
          type="button"
        >
          工具
        </button>
        <button
          className={`nav-tab ${activeTab === "details" ? "is-active" : ""}`}
          onClick={() => setActiveTab("details")}
          type="button"
        >
          详情
        </button>
      </nav>

      {/* 主内容滚动区 */}
      <main className="main-scroll" onClick={() => setShowSettings(false)}>
        {error && <div className="error-box">检测失败：{error}</div>}

        <UpdateBanner
          state={updateState}
          onInstall={() => void installUpdate()}
          onRetry={() => void checkForUpdate(true)}
          onDismiss={() => setUpdateState({ phase: "idle" })}
          onRelaunch={() => void relaunch()}
        />

        {/* ==================== TAB 1: 概览（一屏 3 秒读完） ==================== */}
        {activeTab === "overview" && (
          <div className="stack-col">
            {/* Hero 结论卡 */}
            <section className={`hero-card hero-${heroTone}`}>
              <div className="hero-top">
                <div className="hero-status-group">
                  <span className={`hero-badge tone-${heroTone}`}>{heroHeadline}</span>
                  {snapshot && snapshot.detected_tools.length > 0 && (
                    <span className="hero-tool-tag">
                      {toolIcon(snapshot.detected_tools[0].category)} {snapshot.detected_tools[0].name}
                    </span>
                  )}
                </div>
                {purity && (
                  <div className={`hero-score tone-${heroTone}`}>
                    <span className="hero-score-num">{purity.purity_score}</span>
                    <span className="hero-score-unit">纯净</span>
                  </div>
                )}
              </div>

              {currentExitGeo ? (
                <button
                  className="hero-ip-btn"
                  onClick={() =>
                    privacyMode
                      ? showToast("隐私打码中，关闭小眼睛后可复制真实 IP")
                      : void handleCopy(currentExitGeo.ip, "出口 IP")
                  }
                  type="button"
                >
                  <span className="hero-flag">{displayFlag(currentExitGeo.flag)}</span>
                  <span className="hero-ip">{displayIp(currentExitGeo.ip)}</span>
                  <span className="hero-loc">{formatLocation(currentExitGeo, privacyMode)}</span>
                </button>
              ) : loading ? (
                <div className="skeleton" />
              ) : (
                <div className="empty-text">未能获取当前出口 IP</div>
              )}

              {purity && (
                <>
                  <div className="purity-track">
                    <div
                      className={`purity-fill purity-fill-${purity.level}`}
                      style={{ width: `${purity.purity_score}%` }}
                    />
                  </div>
                  <div className="hero-verdict">{purity.usage_verdict}</div>
                  <div className="tag-row">
                    <span className="info-tag">{purity.ip_type}</span>
                    {purity.is_native !== null && (
                      <span className={`info-tag ${purity.is_native ? "tag-good" : "tag-warn"}`}>
                        {purity.is_native ? "原生 IP" : "广播 IP"}
                      </span>
                    )}
                    {purity.ippure_fraud_score !== null && (
                      <span className={`info-tag ${purity.ippure_fraud_score >= 70 ? "tag-bad" : purity.ippure_fraud_score >= 45 ? "tag-warn" : ""}`}>
                        IPPure {purity.ippure_fraud_score}
                      </span>
                    )}
                    {purity.is_tor && <span className="info-tag tag-bad">Tor</span>}
                    {purity.is_vpn && <span className="info-tag tag-warn">VPN</span>}
                    {purity.is_proxy && <span className="info-tag tag-warn">Proxy</span>}
                  </div>
                </>
              )}
            </section>

            {/* Google 定位 + DNS 泄漏 2 列速览 */}
            {snapshot && (
              <div className="quick-row-2">
                <button
                  className={`quick-pill google-${snapshot.google_region.status}`}
                  onClick={() => setActiveTab("details")}
                  type="button"
                >
                  <span>{privacyMode ? "🔒" : snapshot.google_region.google_flag}</span>
                  <span className="quick-pill-text">{googleBadgeLabel}</span>
                </button>
                <button
                  className={`quick-pill dns-${snapshot.dns.leak_status}`}
                  onClick={() => setActiveTab("details")}
                  type="button"
                >
                  <span className="quick-pill-text">{snapshot.dns.leak_label}</span>
                  {snapshot.dns.exit_dns && (
                    <span className="quick-pill-ms">{snapshot.dns.exit_dns.latency_ms}ms</span>
                  )}
                </button>
              </div>
            )}

            {/* AI & 开发 6 项连通矩阵 */}
            <section className="card">
              <div className="card-head">
                <span className="card-label">
                  AI 与开发连通
                  {snapshot?.node_quality && (
                    <span className="sub-muted">· {snapshot.node_quality.summary}</span>
                  )}
                </span>
                {snapshot?.node_quality && (
                  <span className={`badge-xs grade-${snapshot.node_quality.grade}`}>
                    {snapshot.node_quality.grade_label}
                  </span>
                )}
              </div>
              {snapshot?.node_quality ? (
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
              ) : (
                <div className="skeleton" />
              )}
            </section>

            {/* 局域网与开发端口分享（直击昊哥原始痛点） */}
            <section className="card">
              <div className="card-head">
                <span className="card-label">局域网与本地分享</span>
                {snapshot?.primary_interface && (
                  <span className="pill">{privacyMode ? "网卡已隐藏" : snapshot.primary_interface}</span>
                )}
              </div>
              {snapshot?.local_ipv4 ? (
                <button
                  className="ip-value"
                  onClick={() =>
                    privacyMode
                      ? showToast("隐私打码中，关闭小眼睛后可复制局域网 IP")
                      : void handleCopy(snapshot.local_ipv4!, "局域网 IPv4")
                  }
                  type="button"
                >
                  <span className="ip-mono">{displayIp(snapshot.local_ipv4)}</span>
                  <span className="copy-hint">{privacyMode ? "已脱敏" : "复制"}</span>
                </button>
              ) : loading ? (
                <div className="skeleton" />
              ) : (
                <div className="empty-text">未检测到局域网 IPv4</div>
              )}

              {snapshot && snapshot.dev_ports.length > 0 && (
                <div className="dev-port-list dev-port-spaced">
                  {snapshot.dev_ports.map((dp) => (
                    <button
                      key={dp.port}
                      className={`dev-port-row ${dp.lan_accessible ? "is-lan" : "is-local-only"}`}
                      onClick={() =>
                        privacyMode
                          ? showToast("隐私打码中")
                          : void handleCopy(dp.url, `分享链接 ${dp.url}`)
                      }
                      title={dp.bind_addr}
                      type="button"
                    >
                      <div className="dev-port-main">
                        <span className={`port-badge ${dp.lan_accessible ? "port-lan" : "port-local"}`}>
                          :{dp.port}
                        </span>
                        <span className="dev-port-url">
                          {privacyMode
                            ? `http://***.***:${dp.port}`
                            : dp.url}
                        </span>
                      </div>
                      <span className="dev-port-tag">
                        {dp.lan_accessible ? `${dp.label} · 点复制` : "仅本机·加--host"}
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </section>
          </div>
        )}

        {/* ==================== TAB 2: 节点（自动录榜 + Clash API 批量直检） ==================== */}
        {activeTab === "nodes" && (
          <div className="stack-col">
            <div className="segmented">
              <button
                className={`seg-btn ${nodesSubTab === "history" ? "is-active" : ""}`}
                onClick={() => setNodesSubTab("history")}
                type="button"
              >
                自动录榜 ({history.length})
              </button>
              <button
                className={`seg-btn ${nodesSubTab === "batch" ? "is-active" : ""}`}
                onClick={() => setNodesSubTab("batch")}
                type="button"
              >
                Clash API 体检
              </button>
            </div>

            {nodesSubTab === "history" ? (
              <div className="stack-col">
                <div className="card tip-card">
                  <div className="tip-head">
                    <span className="card-label">通吃所有 VPN（含「我們所嚮往的」）</span>
                    {history.length > 0 && (
                      <button className="btn-link-xs is-danger-link" onClick={() => void handleClearHistory()} type="button">
                        清空
                      </button>
                    )}
                  </div>
                  <div className="status-detail">
                    点击顶栏 <b>置顶</b> 后窗口不会收起；你在代理软件里每次切节点，这里会<b>自动检测并收录排行</b>，无需密钥！
                  </div>
                </div>

                {history.length === 0 ? (
                  <div className="card empty-card">
                    <div>暂无记录</div>
                    <div className="status-detail">切换一次节点或点击右上角刷新即可自动上榜</div>
                  </div>
                ) : (
                  <div className="node-result-list">
                    {history.map((item, idx) => {
                      const isCurrent = currentExitIp === item.ip;
                      const isBest = idx === 0 && (item.purity_score ?? 0) >= 60 && item.google_region_status !== "sent_to_cn";
                      const isRisky = item.level === "risky" || item.google_region_status === "sent_to_cn" || item.dns_leak_status === "leaked";
                      const isEditing = editingIp === item.ip;
                      return (
                        <div
                          key={item.ip}
                          className={`node-row ${isBest ? "is-best" : ""} ${isRisky ? "is-anomaly" : ""}`}
                        >
                          <div className="node-row-top">
                            <div className="node-row-name">
                              <span className="rank-num">#{idx + 1}</span>
                              <span>{displayFlag(item.flag)}</span>
                              {isEditing ? (
                                <input
                                  className="inline-rename-input"
                                  value={editingLabel}
                                  autoFocus
                                  onChange={(e) => setEditingLabel(e.target.value)}
                                  placeholder="输入节点备注名，如 美国A"
                                  onKeyDown={(e) => {
                                    if (e.key === "Enter") void handleRenameHistory(item.ip, editingLabel);
                                    if (e.key === "Escape") setEditingIp(null);
                                  }}
                                  onBlur={() => void handleRenameHistory(item.ip, editingLabel)}
                                />
                              ) : (
                                <button
                                  className="node-label-btn"
                                  onClick={() => {
                                    setEditingIp(item.ip);
                                    setEditingLabel(item.label ?? "");
                                  }}
                                  title="点击添加/修改节点备注名"
                                  type="button"
                                >
                                  {item.label || displayIp(item.ip)}
                                </button>
                              )}
                              {isBest && <span className="mini-badge badge-best">最佳</span>}
                              {isCurrent && <span className="mini-badge badge-cur">当前</span>}
                            </div>
                            <button
                              className="row-del-btn"
                              onClick={() => void handleRemoveHistory(item.ip)}
                              title="移除此记录"
                              type="button"
                            >
                              ×
                            </button>
                          </div>

                          <div className="node-row-meta">
                            {item.purity_score !== null && (
                              <span
                                className={`mini-pill ${
                                  item.level === "pure" || item.level === "good"
                                    ? "pill-ok"
                                    : item.level === "risky"
                                    ? "pill-bad"
                                    : "pill-warn"
                                }`}
                              >
                                纯净 {item.purity_score}
                              </span>
                            )}
                            {item.avg_latency_ms !== null && (
                              <span className="mini-pill">{item.avg_latency_ms} ms</span>
                            )}
                            {item.ip_type && <span className="mini-pill">{item.ip_type}</span>}
                            {item.chatgpt_ok !== null && (
                              <span className={`mini-pill ${item.chatgpt_ok ? "pill-ok" : "pill-bad"}`}>
                                GPT {item.chatgpt_ok ? "✓" : "×"}
                              </span>
                            )}
                            {item.claude_ok !== null && (
                              <span className={`mini-pill ${item.claude_ok ? "pill-ok" : "pill-bad"}`}>
                                Claude {item.claude_ok ? "✓" : "×"}
                              </span>
                            )}
                            {item.google_region_status === "sent_to_cn" && (
                              <span className="mini-pill pill-bad">送中</span>
                            )}
                            {item.dns_leak_status === "leaked" && (
                              <span className="mini-pill pill-bad">DNS泄漏</span>
                            )}
                          </div>

                          <div className="node-row-ip">
                            <span>
                              {item.label ? `${displayIp(item.ip)} · ` : ""}
                              {formatHistoryLoc(item, privacyMode)}
                            </span>
                            <span className="node-asn">
                              {privacyMode ? "运营商已隐藏" : item.asn_org || formatTime(item.last_seen_ms)}
                            </span>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            ) : (
              <BatchCheckPanel
                onSwitched={(nodeName) => {
                  showToast(`已切换至 ${nodeName}，正在刷新…`);
                  setActiveTab("overview");
                  window.setTimeout(() => void refreshIp(), 500);
                }}
                privacyMode={privacyMode}
                maskIp={displayIp}
                showToast={showToast}
              />
            )}
          </div>
        )}

        {/* ==================== TAB 3: 工具（按需深度诊断） ==================== */}
        {activeTab === "tools" && (
          <ToolboxPanel
            customProxy={customProxy}
            snapshot={snapshot}
            privacyMode={privacyMode}
            maskIp={displayIp}
            showToast={showToast}
          />
        )}

        {/* ==================== TAB 4: 详情（完整原始指标与极客排查） ==================== */}
        {activeTab === "details" && (
          <div className="stack-col">
            {/* 代理与出口详情 */}
            <section className="card">
              <div className="card-head">
                <span className="card-label">代理与出口详情</span>
                <span className={`proxy-status-pill status-${proxyStatus}`}>
                  <span className="status-dot" />
                  <span>{snapshot?.proxy_detection.label ?? "检测中…"}</span>
                </span>
              </div>
              <div className="status-detail">{snapshot?.proxy_detection.detail}</div>
              {snapshot?.detected_tools && snapshot.detected_tools.length > 0 && (
                <div className="tool-chips">
                  {snapshot.detected_tools.map((tool) => (
                    <span key={`${tool.name}-${tool.via}`} className={`tool-chip tool-${tool.category}`}>
                      <span>{toolIcon(tool.category)}</span>
                      <span>
                        {tool.name}
                        {tool.core && tool.core !== tool.name ? ` · ${tool.core}` : ""}
                      </span>
                    </span>
                  ))}
                </div>
              )}
              {snapshot?.proxy_ip && (
                <div className="kv-list">
                  <div className="kv-row">
                    <span className="kv-k">出口 IPv4</span>
                    <span className="kv-v mono">{displayIp(snapshot.proxy_ip.ip)}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-k">归属地</span>
                    <span className="kv-v">{formatLocation(snapshot.proxy_ip, privacyMode)}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-k">运营商 / ASN</span>
                    <span className="kv-v">
                      {privacyMode
                        ? "已隐藏"
                        : [snapshot.proxy_ip.org || snapshot.proxy_ip.isp, snapshot.proxy_ip.asn]
                            .filter(Boolean)
                            .join(" · ") || "未知"}
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-k">时区 / 来源</span>
                    <span className="kv-v">
                      {privacyMode ? "时区已隐藏" : snapshot.proxy_ip.timezone || "未知"} · {snapshot.proxy_ip.source}
                    </span>
                  </div>
                </div>
              )}
              {proxyV6 && (
                <div className="kv-row kv-row-top">
                  <span className="kv-k">代理 IPv6</span>
                  <span className="kv-v mono">{displayIp(proxyV6.ip)}</span>
                </div>
              )}
            </section>

            {/* 三源风险打分明细 */}
            {purity && (
              <section className="card">
                <div className="card-head">
                  <span className="card-label">三源风险打分（短板熔断）</span>
                  <span className={`badge-xs purity-${purity.level}`}>{purity.level_label}</span>
                </div>
                <div className="source-scores">
                  {purity.ippure_fraud_score !== null && (
                    <span>IPPure 欺诈分：{purity.ippure_fraud_score}</span>
                  )}
                  {purity.proxycheck_risk !== null && (
                    <span>ProxyCheck 风险：{purity.proxycheck_risk}</span>
                  )}
                  {purity.ipquery_risk_score !== null && (
                    <span>IPQuery 风险：{purity.ipquery_risk_score}</span>
                  )}
                </div>
                <div className="meta-sub">
                  综合风险 {purity.risk_score} · 峰值风险 {purity.peak_risk_score}
                </div>
                {purity.risk_factors.length > 0 && (
                  <ul className="factor-list">
                    {purity.risk_factors.map((f) => (
                      <li key={f}>{f}</li>
                    ))}
                  </ul>
                )}
              </section>
            )}

            {/* 直连公网 IP */}
            <section className="card">
              <div className="card-head">
                <span className="card-label">公网 IP · 直连宽带</span>
                {snapshot?.direct_ip && (
                  <span className="pill">{snapshot.direct_ip.latency_ms} ms</span>
                )}
              </div>
              {snapshot?.direct_ip ? (
                <div className="kv-list">
                  <div className="kv-row">
                    <span className="kv-k">直连 IPv4</span>
                    <span className="kv-v mono">{displayIp(snapshot.direct_ip.ip)}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-k">位置 / 运营商</span>
                    <span className="kv-v">
                      {privacyMode
                        ? "已隐藏"
                        : `${formatLocation(snapshot.direct_ip, false)} · ${snapshot.direct_ip.isp || "未知"}`}
                    </span>
                  </div>
                  {directV6 && (
                    <div className="kv-row">
                      <span className="kv-k">公网 IPv6</span>
                      <span className="kv-v mono">{displayIp(directV6.ip)}</span>
                    </div>
                  )}
                </div>
              ) : (
                <div className="empty-text">{snapshot?.direct_error || "未能获取直连公网 IP"}</div>
              )}
            </section>

            {/* DNS 泄漏与解析器 */}
            <section className="card">
              <div className="card-head">
                <span className="card-label">DNS 出口与本机 DNS</span>
                {snapshot && (
                  <span className={`badge-xs dns-${snapshot.dns.leak_status}`}>
                    {snapshot.dns.leak_label}
                  </span>
                )}
              </div>
              {snapshot?.dns.exit_dns && (
                <div className="kv-list">
                  <div className="kv-row">
                    <span className="kv-k">出口 DNS</span>
                    <span className="kv-v mono">{displayIp(snapshot.dns.exit_dns.ip)}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-k">解析器地区</span>
                    <span className="kv-v">
                      {privacyMode ? "地区已隐藏" : snapshot.dns.exit_dns.geo}
                    </span>
                  </div>
                </div>
              )}
              <div className="meta-sub dns-detail">{snapshot?.dns.leak_detail}</div>
              {snapshot?.dns.local_servers && snapshot.dns.local_servers.length > 0 && (
                <div className="dns-chips">
                  {snapshot.dns.local_servers.map((srv) => (
                    <button
                      key={srv.ip}
                      className="dns-chip"
                      onClick={() =>
                        privacyMode
                          ? showToast("隐私打码中")
                          : void handleCopy(srv.ip, `本地 DNS ${srv.ip}`)
                      }
                      type="button"
                    >
                      <span className="dns-chip-ip">{displayIp(srv.ip)}</span>
                      <span className="dns-chip-label">{privacyMode ? "已隐藏" : srv.label}</span>
                    </button>
                  ))}
                </div>
              )}
            </section>

            {/* 活跃网卡 */}
            {snapshot && snapshot.interfaces.length > 0 && (
              <section className="card">
                <button
                  className="if-toggle"
                  onClick={() => setShowInterfaces((v) => !v)}
                  type="button"
                >
                  <span>
                    {showInterfaces
                      ? "收起全部活跃网卡"
                      : `展开全部活跃网卡 (${snapshot.interfaces.length})`}
                  </span>
                  <span>{showInterfaces ? "▲" : "▼"}</span>
                </button>
                {showInterfaces && (
                  <div className="if-list">
                    {snapshot.interfaces.map((item) => (
                      <button
                        key={`${item.name}-${item.ip}`}
                        className="if-row"
                        onClick={() =>
                          privacyMode
                            ? showToast("隐私打码中")
                            : void handleCopy(item.ip, `${item.name} IP`)
                        }
                        type="button"
                      >
                        <span className="if-name">
                          {privacyMode ? "网卡" : item.name}
                          {item.is_tun && <span className="tun-tag">TUN</span>}
                          {item.is_primary && <span className="primary-tag">主</span>}
                        </span>
                        <span className="if-ip">{displayIp(item.ip)}</span>
                      </button>
                    ))}
                  </div>
                )}
              </section>
            )}

            <button
              className="btn-outline-full"
              onClick={() => void handleCopySummary()}
              disabled={!snapshot}
              type="button"
            >
              {privacyMode ? "复制完整脱敏检测摘要" : "复制全部检测摘要"}
            </button>
          </div>
        )}
      </main>

      <footer className="footer">
        <span className="footer-ver">
          v{appVersion || "—"} ·{" "}
          <span className={`footer-sentinel sentinel-${sentinel?.health ?? "idle"}`}>
            {sentinel?.enabled ? sentinel.health_label : "哨兵已暂停"}
          </span>
        </span>
        <span className="footer-hint">拖拽顶栏移动 · 边缘缩放</span>
      </footer>

      {toast && <div className="toast">{toast}</div>}
    </div>
  );
}
