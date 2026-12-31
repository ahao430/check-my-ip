import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { detectWebRtcLeak } from "../utils/webrtc";
import type {
  DomainRouteResult,
  IpSnapshot,
  NodeHistoryItem,
  StabilityResult,
  UnlockServiceResult,
  WebRtcLeakResult,
} from "../types";

interface ToolboxTabProps {
  customProxy: string;
  snapshot: IpSnapshot | null;
  history: NodeHistoryItem[];
  onClearHistory: () => void;
  onCopy: (text: string, label?: string) => void;
}

const DOMAIN_PRESETS = ["openai.com", "github.com", "google.com", "baidu.com"];

function formatShortTime(ms: number): string {
  const d = new Date(ms);
  return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
}

export function ToolboxTab({
  customProxy,
  snapshot,
  history,
  onClearHistory,
  onCopy,
}: ToolboxTabProps) {
  const [unlocks, setUnlocks] = useState<UnlockServiceResult[] | null>(null);
  const [unlockLoading, setUnlockLoading] = useState<boolean>(false);

  const [stability, setStability] = useState<StabilityResult | null>(null);
  const [stabilityLoading, setStabilityLoading] = useState<boolean>(false);

  const [domainInput, setDomainInput] = useState<string>("api.openai.com");
  const [domainRes, setDomainRes] = useState<DomainRouteResult | null>(null);
  const [domainErr, setDomainErr] = useState<string | null>(null);
  const [domainLoading, setDomainLoading] = useState<boolean>(false);

  const [webrtc, setWebrtc] = useState<WebRtcLeakResult | null>(null);
  const [webrtcLoading, setWebrtcLoading] = useState<boolean>(false);

  const activeProxyArg = customProxy.trim() || null;

  const runUnlockCheck = async () => {
    setUnlockLoading(true);
    try {
      const res = await invoke<UnlockServiceResult[]>("check_media_unlock", {
        customProxy: activeProxyArg,
      });
      setUnlocks(res);
    } catch {
      setUnlocks([]);
    } finally {
      setUnlockLoading(false);
    }
  };

  const runStabilityCheck = async () => {
    setStabilityLoading(true);
    try {
      const res = await invoke<StabilityResult>("measure_node_stability", {
        customProxy: activeProxyArg,
        rounds: 5,
      });
      setStability(res);
    } finally {
      setStabilityLoading(false);
    }
  };

  const runDomainTest = async (raw?: string) => {
    const target = (raw ?? domainInput).trim();
    if (!target) return;
    setDomainInput(target);
    setDomainLoading(true);
    setDomainErr(null);
    try {
      const res = await invoke<DomainRouteResult>("test_domain_routing", {
        domain: target,
        customProxy: activeProxyArg,
      });
      setDomainRes(res);
    } catch (err) {
      setDomainErr(err instanceof Error ? err.message : String(err));
      setDomainRes(null);
    } finally {
      setDomainLoading(false);
    }
  };

  const runWebRtcCheck = async () => {
    setWebrtcLoading(true);
    try {
      const res = await detectWebRtcLeak(
        snapshot?.direct_ip?.ip ?? null,
        snapshot?.proxy_ip?.ip ?? null,
        Boolean(snapshot?.proxy_detection.exit_differs_from_direct)
      );
      setWebrtc(res);
    } finally {
      setWebrtcLoading(false);
    }
  };

  const maxSample = stability
    ? Math.max(200, ...stability.samples.filter((v): v is number => v !== null))
    : 200;

  return (
    <div className="toolbox-stack">
      {/* 1. AI & Streaming Unlock */}
      <section className="card">
        <div className="card-head">
          <span className="card-label">AI / 流媒体解锁</span>
          <button
            className="proxy-cfg-btn is-manual"
            onClick={() => void runUnlockCheck()}
            disabled={unlockLoading}
            type="button"
          >
            {unlockLoading ? "检测中…" : unlocks ? "重新检测" : "开始检测"}
          </button>
        </div>
        {unlocks && unlocks.length > 0 ? (
          <div className="unlock-grid">
            {unlocks.map((item) => (
              <div
                key={item.name}
                className={`unlock-cell unlock-${item.status}`}
                title={item.detail}
              >
                <div className="unlock-name">
                  <span>{item.name}</span>
                  {item.region && <span className="unlock-region">{item.region}</span>}
                </div>
                <div className="unlock-status">{item.label}</div>
              </div>
            ))}
          </div>
        ) : unlockLoading ? (
          <div className="skeleton" />
        ) : (
          <div className="empty-text">
            按需并发检测 ChatGPT、Claude、Gemini、Netflix、Disney+、YouTube、TikTok
          </div>
        )}
      </section>

      {/* 2. Node Stability */}
      <section className="card">
        <div className="card-head">
          <span className="card-label">
            节点稳定性 (5 次连续测速)
            {stability && (
              <span className={`badge-xs stab-${stability.grade}`}>
                {stability.grade_label}
              </span>
            )}
          </span>
          <button
            className="proxy-cfg-btn is-manual"
            onClick={() => void runStabilityCheck()}
            disabled={stabilityLoading}
            type="button"
          >
            {stabilityLoading ? "测速中…" : stability ? "重测" : "测 5 次"}
          </button>
        </div>
        {stability ? (
          <div className="stab-body">
            <div className="stab-bars">
              {stability.samples.map((ms, idx) => (
                <div key={idx} className="stab-bar-wrap">
                  <div
                    className={`stab-bar ${ms === null ? "is-lost" : ""}`}
                    style={{
                      height: ms === null ? "100%" : `${Math.max(18, Math.round((ms / maxSample) * 100))}%`,
                    }}
                    title={ms === null ? "丢包/超时" : `${ms} ms`}
                  />
                  <span className="stab-bar-val">{ms === null ? "×" : ms}</span>
                </div>
              ))}
            </div>
            <div className="stab-stats">
              <span>均 {stability.avg_ms ?? "—"} ms</span>
              <span>最小 {stability.min_ms ?? "—"}</span>
              <span>最大 {stability.max_ms ?? "—"}</span>
              <span>抖动 {stability.jitter_ms ?? "—"} ms</span>
              <span>丢包 {stability.loss_percent}%</span>
            </div>
          </div>
        ) : stabilityLoading ? (
          <div className="skeleton" />
        ) : (
          <div className="empty-text">检测当前出口延迟波动、抖动与丢包率</div>
        )}
      </section>

      {/* 3. Domain Routing Diagnostics */}
      <section className="card">
        <div className="card-head">
          <span className="card-label">域名分流诊断</span>
        </div>
        <div className="proxy-presets" style={{ marginBottom: 6 }}>
          {DOMAIN_PRESETS.map((d) => (
            <button
              key={d}
              className={`preset-chip ${domainInput === d ? "is-active" : ""}`}
              onClick={() => void runDomainTest(d)}
              type="button"
            >
              {d}
            </button>
          ))}
        </div>
        <form
          className="proxy-form"
          onSubmit={(e) => {
            e.preventDefault();
            void runDomainTest();
          }}
        >
          <input
            className="proxy-input"
            value={domainInput}
            onChange={(e) => setDomainInput(e.target.value)}
            placeholder="输入域名，如 api.openai.com"
            spellCheck={false}
          />
          <button className="btn-primary-xs" disabled={domainLoading} type="submit">
            {domainLoading ? "测试中" : "测试"}
          </button>
        </form>
        {domainErr && <div className="meta-sub is-error-text">{domainErr}</div>}
        {domainRes && (
          <div className="domain-result">
            <div className="domain-ips">
              <span>解析: {domainRes.resolved_ips.join(", ") || "无"}</span>
              {domainRes.is_fake_ip && <span className="tun-tag">Fake-IP</span>}
            </div>
            <div className="probe-grid">
              <div className={`probe-cell ${domainRes.direct.ok ? "is-ok" : "is-fail"}`}>
                <span className="probe-name">
                  <span className={`probe-dot ${domainRes.direct.ok ? "dot-ok" : "dot-fail"}`} />
                  直连
                </span>
                <span className="probe-note">
                  {domainRes.direct.ok
                    ? `${domainRes.direct.latency_ms} ms`
                    : "不可达"}
                </span>
              </div>
              <div className={`probe-cell ${domainRes.proxy.ok ? "is-ok" : "is-fail"}`}>
                <span className="probe-name">
                  <span className={`probe-dot ${domainRes.proxy.ok ? "dot-ok" : "dot-fail"}`} />
                  代理
                </span>
                <span className="probe-note">
                  {domainRes.proxy.ok
                    ? `${domainRes.proxy.latency_ms} ms`
                    : "不可达"}
                </span>
              </div>
            </div>
            <div className="meta-sub">{domainRes.route_hint}</div>
          </div>
        )}
      </section>

      {/* 4. WebRTC Leak Detection */}
      <section className="card">
        <div className="card-head">
          <span className="card-label">
            WebRTC 泄漏检测
            {webrtc && (
              <span className={`badge-xs webrtc-${webrtc.status}`}>{webrtc.label}</span>
            )}
          </span>
          <button
            className="proxy-cfg-btn is-manual"
            onClick={() => void runWebRtcCheck()}
            disabled={webrtcLoading}
            type="button"
          >
            {webrtcLoading ? "检测中…" : webrtc ? "重测" : "检测 WebRTC"}
          </button>
        </div>
        {webrtc ? (
          <div className="webrtc-body">
            <div className="meta-sub">{webrtc.detail}</div>
            {webrtc.public_ips.length > 0 && (
              <div className="dns-chips">
                {webrtc.public_ips.map((ip) => (
                  <button
                    key={ip}
                    className="dns-chip"
                    onClick={() => onCopy(ip, "WebRTC 公网 IP")}
                    type="button"
                  >
                    <span className="dns-chip-ip">{ip}</span>
                    <span className="dns-chip-label">公网</span>
                  </button>
                ))}
              </div>
            )}
          </div>
        ) : (
          <div className="empty-text">通过 STUN 检测浏览器是否暴露真实直连 IP</div>
        )}
      </section>

      {/* 5. Node History */}
      <section className="card">
        <div className="card-head">
          <span className="card-label">节点历史对比 ({history.length})</span>
          {history.length > 0 && (
            <button className="btn-link" onClick={onClearHistory} type="button">
              清空
            </button>
          )}
        </div>
        {history.length > 0 ? (
          <div className="history-list">
            {history.map((item) => (
              <button
                key={item.id}
                className="history-row"
                onClick={() => onCopy(item.ip, "历史节点 IP")}
                title="点击复制 IP"
                type="button"
              >
                <div className="history-main">
                  <span>{item.flag}</span>
                  <span className="history-ip">{item.ip}</span>
                  {item.google_status === "sent_to_cn" && (
                    <span className="history-tag is-bad">送中</span>
                  )}
                </div>
                <div className="history-meta">
                  {item.purity_score !== null && <span>净 {item.purity_score}</span>}
                  {item.avg_latency_ms !== null && <span>{item.avg_latency_ms}ms</span>}
                  <span>{formatShortTime(item.checked_at_ms)}</span>
                </div>
              </button>
            ))}
          </div>
        ) : (
          <div className="empty-text">每次切换新出口 IP 后会自动记录（最多保留 10 条）</div>
        )}
      </section>
    </div>
  );
}
