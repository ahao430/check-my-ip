import type { UpdateState } from "../types";

interface UpdateBannerProps {
  state: UpdateState;
  onInstall: () => void;
  onRetry: () => void;
  onDismiss: () => void;
  onRelaunch: () => void;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function UpdateBanner({
  state,
  onInstall,
  onRetry,
  onDismiss,
  onRelaunch,
}: UpdateBannerProps) {
  if (state.phase === "idle" || state.phase === "checking") {
    return null;
  }

  if (state.phase === "up-to-date") {
    return (
      <div className="update-banner is-ok">
        <div className="update-row">
          <span className="update-text">已是最新版本 v{state.version}</span>
          <button className="btn-link" onClick={onDismiss} type="button">
            知道了
          </button>
        </div>
      </div>
    );
  }

  if (state.phase === "available") {
    const snippet = state.body.trim().split("\n").slice(0, 2).join(" ");
    return (
      <div className="update-banner is-available">
        <div className="update-row">
          <div className="update-info">
            <div className="update-title">发现新版本 v{state.version}</div>
            {snippet && <div className="update-notes">{snippet}</div>}
          </div>
          <div className="update-actions">
            <button className="btn-primary-xs" onClick={onInstall} type="button">
              立即更新
            </button>
            <button className="btn-link" onClick={onDismiss} type="button">
              忽略
            </button>
          </div>
        </div>
      </div>
    );
  }

  if (state.phase === "downloading") {
    const pct = state.progress !== null ? Math.min(100, Math.round(state.progress)) : null;
    const sizeText =
      state.total !== null
        ? `${formatBytes(state.downloaded)} / ${formatBytes(state.total)}`
        : formatBytes(state.downloaded);
    return (
      <div className="update-banner is-downloading">
        <div className="update-row">
          <span className="update-title">正在下载 v{state.version}…</span>
          <span className="update-meta">{pct !== null ? `${pct}%` : sizeText}</span>
        </div>
        <div className="progress-track">
          <div
            className={`progress-fill ${pct === null ? "is-indeterminate" : ""}`}
            style={pct !== null ? { width: `${pct}%` } : undefined}
          />
        </div>
      </div>
    );
  }

  if (state.phase === "installing") {
    return (
      <div className="update-banner is-downloading">
        <div className="update-row">
          <span className="update-title">正在安装 v{state.version}，请稍候…</span>
        </div>
      </div>
    );
  }

  if (state.phase === "ready") {
    return (
      <div className="update-banner is-ok">
        <div className="update-row">
          <span className="update-title">v{state.version} 已安装就绪</span>
          <button className="btn-primary-xs" onClick={onRelaunch} type="button">
            立即重启
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="update-banner is-error">
      <div className="update-row">
        <span className="update-notes is-error-text" title={state.message}>
          检查/更新失败：{state.message}
        </span>
        <div className="update-actions">
          <button className="btn-link" onClick={onRetry} type="button">
            重试
          </button>
          <button className="btn-link" onClick={onDismiss} type="button">
            关闭
          </button>
        </div>
      </div>
    </div>
  );
}
