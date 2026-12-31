import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { detectWebRtcLeak } from "../utils/webrtc";
import type {
  DomainRouteResult,
  IpSnapshot,
  StabilityResult,
  UnlockServiceResult,
  WebRtcLeakResult,
} from "../types";

interface ToolboxPanelProps {
  customProxy: string;
  snapshot: IpSnapshot | null;
  privacyMode: boolean;
  maskIp: (ip: string) => string;
  showToast: (msg: string) => void;
}

const DOMAIN_PRESETS = ["api.openai.com", "claude.ai", "github.com", "baidu.com"];

export function ToolboxPanel({
  customProxy,
  snapshot,
  privacyMode,
  maskIp,
  showToast,
}: ToolboxPanelProps) {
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
    } catch (err) {
      showToast(`解锁检测失败：${err instanceof Error ? err.message : String(err)}`);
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
    } catch (err) {
      showToast(`稳定性检测失败：${err instanceof Error ? err.message : String(err)}`);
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
    <div className="stack-col">
      {/* 1. AI & 流媒体解锁检测 */}
      <section className="card">
        <div className="card-head">
          <span className="card-label">AI 与流媒体解锁</span>
          <button
            className="tool-run-btn"
            onClick={() => void runUnlockCheck()}
            disabled={unlockLoading}
            type="button"
          >
            {unlockLoading ? "检测中…" : unlocks ? "重测" : "开始检测"}
          </button>
        </div>
        {unlocks && unlocks.length > 0 ? (
          <div className="unlock-grid">
            {unlocks.map((item) => (
              <div
                key={item.name}
                className={`unlock-cell unlock-${item.status}`}
                title={privacyMode ? item.label : item.detail}
              >
                <div className="unlock-top">
                  <span className="unlock-name">{item.name}</span>
                  {item.region && (
                    <span className="unlock-region">
                      {privacyMode ? "**" : item.region}
                    </span>
                  )}
                </div>
                <div className="unlock-status">
                  <span>{item.label}</span>
                  {item.latency_ms !== null && (
                    <span className="unlock-ms">{item.latency_ms}ms</span>
                  )}
                </div>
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

      {/* 2. 节点稳定性与抖动 */}
      <section className="card">
        <div className="card-head">
          <span className="card-label">节点稳定性（5 次连续采样）</span>
          <button
            className="tool-run-btn"
            onClick={() => void runStabilityCheck()}
            disabled={stabilityLoading}
            type="button"
          >
            {stabilityLoading ? "测速中…" : stability ? "重测" : "开始测速"}
          </button>
        </div>
        {stability ? (
          <div className="stability-body">
            <div className="stability-head">
              <span className={`badge-xs stab-${stability.grade}`}>
                {stability.grade_label}
              </span>
              <span className="sub-muted">
                丢包 {stability.loss_percent}% · 抖动 {stability.jitter_ms ?? "—"} ms
              </span>
            </div>
            <div className="spark-bars" aria-label="连续延迟采样柱状图">
              {stability.samples.map((ms, idx) => {
                const h = ms === null ? 100 : Math.max(16, Math.round((ms / maxSample) * 100));
                return (
                  <div key={idx} className="spark-col" title={ms === null ? "超时" : `${ms} ms`}>
                    <div className="spark-track">
                      <div
                        className={`spark-fill ${ms === null ? "is-drop" : ""}`}
                        style={{ height: `${h}%` }}
                      />
                    </div>
                    <span className="spark-lbl">{ms === null ? "×" : ms}</span>
                  </div>
                );
              })}
            </div>
            <div className="stability-stats">
              <span>最低 {stability.min_ms ?? "—"}ms</span>
              <span>均值 {stability.avg_ms ?? "—"}ms</span>
              <span>最高 {stability.max_ms ?? "—"}ms</span>
            </div>
          </div>
        ) : stabilityLoading ? (
          <div className="skeleton" />
        ) : (
          <div className="empty-text">检测当前节点的丢包率、延迟抖动与断流风险</div>
        )}
      </section>

      {/* 3. 自定义域名分流测试 */}
      <section className="card">
        <div className="card-head">
          <span className="card-label">域名分流测试</span>
        </div>
        <div className="preset-row">
          {DOMAIN_PRESETS.map((host) => (
            <button
              key={host}
              className={`preset-chip ${domainInput === host ? "is-active" : ""}`}
              onClick={() => void runDomainTest(host)}
              disabled={domainLoading}
              type="button"
            >
              {host}
            </button>
          ))}
        </div>
        <form
          className="domain-form"
          onSubmit={(e) => {
            e.preventDefault();
            void runDomainTest();
          }}
        >
          <input
            className="domain-input"
            value={domainInput}
            onChange={(e) => setDomainInput(e.target.value)}
            placeholder="输入域名，如 api.openai.com"
            spellCheck={false}
          />
          <button className="tool-run-btn" disabled={domainLoading} type="submit">
            {domainLoading ? "测试中…" : "测试"}
          </button>
        </form>
        {domainErr && <div className="error-inline">{domainErr}</div>}
        {domainRes && (
          <div className="domain-result">
            <div className="domain-hint">
              {domainRes.route_hint}
              {domainRes.is_fake_ip && <span className="mini-badge badge-cur">Fake-IP</span>}
            </div>
            <div className="domain-grid">
              <div className={`domain-box ${domainRes.direct.ok ? "is-ok" : "is-fail"}`}>
                <span className="domain-box-k">直连</span>
                <span className="domain-box-v">
                  {domainRes.direct.ok
                    ? `${domainRes.direct.latency_ms ?? "—"} ms (${domainRes.direct.status_code ?? ""})`
                    : "不可达"}
                </span>
              </div>
              <div className={`domain-box ${domainRes.proxy.ok ? "is-ok" : "is-fail"}`}>
                <span className="domain-box-k">代理</span>
                <span className="domain-box-v">
                  {domainRes.proxy.ok
                    ? `${domainRes.proxy.latency_ms ?? "—"} ms (${domainRes.proxy.status_code ?? ""})`
                    : "不可达"}
                </span>
              </div>
            </div>
            {domainRes.resolved_ips.length > 0 && (
              <div className="meta-sub">
                解析 IP：
                {privacyMode
                  ? domainRes.resolved_ips.map((ip) => maskIp(ip)).join(", ")
                  : domainRes.resolved_ips.join(", ")}
              </div>
            )}
          </div>
        )}
      </section>

      {/* 4. WebRTC 泄漏检测 */}
      <section className="card">
        <div className="card-head">
          <span className="card-label">WebRTC 泄漏检测</span>
          <button
            className="tool-run-btn"
            onClick={() => void runWebRtcCheck()}
            disabled={webrtcLoading}
            type="button"
          >
            {webrtcLoading ? "探测中…" : webrtc ? "重测" : "开始检测"}
          </button>
        </div>
        {webrtc ? (
          <div className="webrtc-result">
            <div className="stability-head">
              <span className={`badge-xs webrtc-${webrtc.status}`}>{webrtc.label}</span>
            </div>
            <div className="status-detail">
              {privacyMode && webrtc.status === "leaked"
                ? "检测到 WebRTC 暴露了真实直连 IP（隐私模式已隐藏具体地址）"
                : webrtc.detail}
            </div>
            {webrtc.public_ips.length > 0 && (
              <div className="meta-sub mono">
                公网候选：
                {privacyMode
                  ? webrtc.public_ips.map((ip) => maskIp(ip)).join(", ")
                  : webrtc.public_ips.join(", ")}
              </div>
            )}
            {webrtc.local_candidates.length > 0 && (
              <div className="meta-sub mono">
                本地候选：
                {privacyMode
                  ? `已隐藏 (${webrtc.local_candidates.length} 项)`
                  : webrtc.local_candidates.slice(0, 4).join(", ")}
              </div>
            )}
          </div>
        ) : webrtcLoading ? (
          <div className="skeleton" />
        ) : (
          <div className="empty-text">通过 STUN 检测 WebView/浏览器是否暴露真实直连 IP</div>
        )}
      </section>
    </div>
  );
}
