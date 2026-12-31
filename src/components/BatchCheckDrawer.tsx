import { useCallback, useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type {
  BatchCheckReport,
  BatchNodeResult,
  BatchProgressEvent,
  ControllerDiscoveryResult,
} from "../types";

interface BatchCheckDrawerProps {
  onClose: () => void;
  onSwitched: (nodeName: string) => void;
  maskIp: (ip: string) => string;
  showToast: (msg: string) => void;
}

type FilterMode = "all" | "safe" | "anomaly";

export function BatchCheckDrawer({
  onClose,
  onSwitched,
  maskIp,
  showToast,
}: BatchCheckDrawerProps) {
  const [discovery, setDiscovery] = useState<ControllerDiscoveryResult | null>(null);
  const [discovering, setDiscovering] = useState<boolean>(true);
  const [selectedGroup, setSelectedGroup] = useState<string>("");
  const [manualUrl, setManualUrl] = useState<string>("http://127.0.0.1:9090");
  const [manualSecret, setManualSecret] = useState<string>("");
  const [showConfig, setShowConfig] = useState<boolean>(false);

  const [running, setRunning] = useState<boolean>(false);
  const [progress, setProgress] = useState<BatchProgressEvent | null>(null);
  const [report, setReport] = useState<BatchCheckReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<FilterMode>("all");
  const [switchingNode, setSwitchingNode] = useState<string | null>(null);

  const runDiscover = useCallback(async (url?: string, secret?: string) => {
    setDiscovering(true);
    setError(null);
    try {
      const res = await invoke<ControllerDiscoveryResult>("discover_proxy_controller", {
        controllerUrl: url ?? null,
        secret: secret ?? null,
      });
      setDiscovery(res);
      if (res.controller_url) {
        setManualUrl(res.controller_url);
      }
      if (res.recommended_group) {
        setSelectedGroup(res.recommended_group);
      } else if (res.groups.length > 0) {
        setSelectedGroup(res.groups[0].name);
      }
      if (!res.authenticated) {
        setShowConfig(true);
      } else {
        setShowConfig(false);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setShowConfig(true);
    } finally {
      setDiscovering(false);
    }
  }, []);

  useEffect(() => {
    void runDiscover();

    let unlisten: (() => void) | null = null;
    void listen<BatchProgressEvent>("batch-check-progress", (evt) => {
      setProgress(evt.payload);
    }).then((fn) => {
      unlisten = fn;
    });

    return () => {
      if (unlisten) unlisten();
    };
  }, [runDiscover]);

  const handleStartCheck = useCallback(async () => {
    if (!selectedGroup) {
      setError("请先选择一个策略分组");
      return;
    }
    setRunning(true);
    setError(null);
    setProgress({ stage: "delay", message: "正在初始化并发测速引擎…", current: 0, total: 1 });
    try {
      const res = await invoke<BatchCheckReport>("run_batch_node_check", {
        groupName: selectedGroup,
        controllerUrl: discovery?.controller_url ?? (manualUrl.trim() || null),
        secret: manualSecret.trim() || null,
      });
      setReport(res);
      if (res.cancelled) {
        showToast("已取消检测并恢复原节点");
      } else if (res.recommended_node) {
        showToast(`体检完成，推荐节点：${res.recommended_node}`);
      } else {
        showToast("体检完成");
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setRunning(false);
      setProgress(null);
    }
  }, [selectedGroup, discovery, manualUrl, manualSecret, showToast]);

  const handleCancel = useCallback(async () => {
    try {
      await invoke("cancel_batch_node_check");
      showToast("正在停止并恢复原节点…");
    } catch {
      // ignore
    }
  }, [showToast]);

  const handleSwitch = useCallback(
    async (node: BatchNodeResult) => {
      const group = report?.group_name || selectedGroup;
      if (!group) return;
      setSwitchingNode(node.node_name);
      try {
        await invoke("switch_proxy_node", {
          groupName: group,
          nodeName: node.node_name,
          controllerUrl: discovery?.controller_url ?? (manualUrl.trim() || null),
          secret: manualSecret.trim() || null,
        });
        setReport((prev) =>
          prev
            ? {
                ...prev,
                items: prev.items.map((item) => ({
                  ...item,
                  is_current: item.node_name === node.node_name,
                })),
              }
            : prev
        );
        onSwitched(node.node_name);
      } catch (err) {
        showToast(`切换失败：${err instanceof Error ? err.message : String(err)}`);
      } finally {
        setSwitchingNode(null);
      }
    },
    [report, selectedGroup, discovery, manualUrl, manualSecret, onSwitched, showToast]
  );

  const filteredItems = useMemo(() => {
    if (!report) return [];
    if (filter === "safe") {
      return report.items.filter((i) => i.alive && !i.is_anomaly);
    }
    if (filter === "anomaly") {
      return report.items.filter((i) => i.is_anomaly);
    }
    return report.items;
  }, [report, filter]);

  const pct =
    progress && progress.total > 0
      ? Math.min(100, Math.round((progress.current / progress.total) * 100))
      : 0;

  return (
    <div className="drawer-overlay">
      <div className="drawer-header">
        <button className="back-btn" onClick={onClose} type="button" disabled={running}>
          ← 返回
        </button>
        <div className="drawer-title">节点批量体检</div>
        <button
          className="btn-link"
          onClick={() => setShowConfig((v) => !v)}
          type="button"
        >
          {showConfig ? "收起设置" : "接口设置"}
        </button>
      </div>

      <div className="drawer-body">
        <div className="card drawer-status-card">
          <div className="card-head">
            <span className="card-label">代理内核控制接口</span>
            {discovering ? (
              <span className="badge-xs badge-muted">探测中…</span>
            ) : discovery?.authenticated ? (
              <span className="badge-xs dns-safe">已连接</span>
            ) : discovery?.needs_secret ? (
              <span className="badge-xs purity-moderate">需密钥</span>
            ) : (
              <span className="badge-xs dns-leaked">未发现</span>
            )}
          </div>
          <div className="status-detail">
            {discovery ? discovery.message : "正在自动扫描 Clash / Mihomo 本地控制端口…"}
          </div>

          {showConfig && (
            <div className="ctrl-form">
              <input
                className="ctrl-input"
                value={manualUrl}
                onChange={(e) => setManualUrl(e.target.value)}
                placeholder="例如 http://127.0.0.1:9090"
              />
              <input
                className="ctrl-input"
                type="password"
                value={manualSecret}
                onChange={(e) => setManualSecret(e.target.value)}
                placeholder="Secret 密钥（无密码可留空）"
              />
              <button
                className="btn-primary-xs"
                onClick={() => void runDiscover(manualUrl, manualSecret)}
                disabled={discovering}
                type="button"
              >
                {discovering ? "连接中…" : "测试并保存"}
              </button>
            </div>
          )}

          {discovery?.authenticated && discovery.groups.length > 0 && (
            <div className="group-bar">
              <select
                className="group-select"
                value={selectedGroup}
                onChange={(e) => setSelectedGroup(e.target.value)}
                disabled={running}
              >
                {discovery.groups.map((g) => (
                  <option key={g.name} value={g.name}>
                    {g.name} ({g.real_nodes.length} 节点)
                  </option>
                ))}
              </select>
              {running ? (
                <button className="btn-danger-xs" onClick={() => void handleCancel()} type="button">
                  停止
                </button>
              ) : (
                <button
                  className="btn-primary-xs"
                  onClick={() => void handleStartCheck()}
                  type="button"
                >
                  开始体检
                </button>
              )}
            </div>
          )}

          {discovery?.authenticated && (
            <div className="batch-hint">
              两段式去重 + 12h 缓存防限流，检测结束后自动切回原节点
            </div>
          )}
        </div>

        {error && <div className="error-box">{error}</div>}

        {running && progress && (
          <div className="card">
            <div className="progress-head">
              <span className="progress-msg">{progress.message}</span>
              <span className="progress-pct">{pct}%</span>
            </div>
            <div className="progress-track">
              <div className="progress-fill" style={{ width: `${Math.max(6, pct)}%` }} />
            </div>
          </div>
        )}

        {report && (
          <>
            <div className="batch-summary-grid">
              <div className="summary-tile">
                <span className="summary-val">
                  {report.alive_nodes}/{report.total_nodes}
                </span>
                <span className="summary-lbl">连通节点</span>
              </div>
              <div className="summary-tile">
                <span className="summary-val">{report.unique_exit_ips}</span>
                <span className="summary-lbl">独立出口IP</span>
              </div>
              <div className="summary-tile">
                <span className={`summary-val ${report.anomaly_nodes > 0 ? "val-danger" : "val-ok"}`}>
                  {report.anomaly_nodes}
                </span>
                <span className="summary-lbl">异常/脏IP</span>
              </div>
            </div>

            <div className="filter-tabs">
              <button
                className={`filter-tab ${filter === "all" ? "is-active" : ""}`}
                onClick={() => setFilter("all")}
                type="button"
              >
                全部 ({report.items.length})
              </button>
              <button
                className={`filter-tab ${filter === "safe" ? "is-active" : ""}`}
                onClick={() => setFilter("safe")}
                type="button"
              >
                健康可用 ({report.items.filter((i) => i.alive && !i.is_anomaly).length})
              </button>
              <button
                className={`filter-tab ${filter === "anomaly" ? "is-active" : ""}`}
                onClick={() => setFilter("anomaly")}
                type="button"
              >
                异常告警 ({report.anomaly_nodes})
              </button>
            </div>

            <div className="node-result-list">
              {filteredItems.map((item) => {
                const isBest =
                  report.recommended_node === item.node_name && item.alive && !item.is_anomaly;
                return (
                  <div
                    key={item.node_name}
                    className={`node-row ${!item.alive ? "is-dead" : ""} ${
                      item.is_anomaly && item.alive ? "is-anomaly" : ""
                    } ${isBest ? "is-best" : ""}`}
                  >
                    <div className="node-row-top">
                      <div className="node-row-name" title={item.node_name}>
                        <span>{item.flag}</span>
                        <span className="node-name-text">{item.node_name}</span>
                        {isBest && <span className="mini-badge badge-best">推荐</span>}
                        {item.is_current && <span className="mini-badge badge-cur">当前</span>}
                      </div>
                      {item.alive && (
                        <button
                          className="btn-switch"
                          onClick={() => void handleSwitch(item)}
                          disabled={item.is_current || switchingNode === item.node_name}
                          type="button"
                        >
                          {item.is_current
                            ? "使用中"
                            : switchingNode === item.node_name
                            ? "切换中…"
                            : "切换"}
                        </button>
                      )}
                    </div>

                    <div className="node-row-meta">
                      {item.alive ? (
                        <>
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
                          {item.delay_ms !== null && (
                            <span className="mini-pill">{item.delay_ms} ms</span>
                          )}
                          {item.ip_type && <span className="mini-pill">{item.ip_type}</span>}
                          {item.shared_ip_count > 1 && (
                            <span className="mini-pill">同IP×{item.shared_ip_count}</span>
                          )}
                        </>
                      ) : (
                        <span className="mini-pill pill-bad">{item.error || "超时"}</span>
                      )}
                    </div>

                    {item.exit_ip && (
                      <div className="node-row-ip">
                        <span>{maskIp(item.exit_ip)}</span>
                        {item.asn_org && <span className="node-asn">{item.asn_org}</span>}
                      </div>
                    )}

                    {item.is_anomaly && item.anomaly_reason && (
                      <div className="node-row-warn">⚠ {item.anomaly_reason}</div>
                    )}
                  </div>
                );
              })}
            </div>
          </>
        )}
      </div>
    </div>
  );
}
