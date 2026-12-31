import { useEffect, useState } from "react";
import { disable, enable, isEnabled } from "@tauri-apps/plugin-autostart";
import { register, unregisterAll } from "@tauri-apps/plugin-global-shortcut";
import {
  isPermissionGranted,
  requestPermission,
} from "@tauri-apps/plugin-notification";
import type { AppSettings } from "../types";

interface SettingsPanelProps {
  settings: AppSettings;
  onChange: (next: AppSettings) => void;
  onToast: (msg: string) => void;
}

const HOTKEY_OPTIONS: Array<{ value: AppSettings["hotkey"]; label: string }> = [
  { value: "CommandOrControl+Shift+I", label: "⌘⇧I / Ctrl+Shift+I" },
  { value: "Alt+Shift+I", label: "⌥⇧I / Alt+Shift+I" },
  { value: "none", label: "关闭" },
];

const POLL_OPTIONS: Array<{ value: AppSettings["bgPollIntervalSec"]; label: string }> = [
  { value: 0, label: "仅展开时" },
  { value: 60, label: "每 1 分钟 (轻量)" },
  { value: 300, label: "每 5 分钟 (轻量)" },
  { value: 900, label: "每 15 分钟 (轻量)" },
];

export function SettingsPanel({ settings, onChange, onToast }: SettingsPanelProps) {
  const [autostart, setAutostart] = useState<boolean>(false);
  const [busy, setBusy] = useState<boolean>(false);

  useEffect(() => {
    void isEnabled()
      .then((val) => setAutostart(val))
      .catch(() => {});
  }, []);

  const toggleAutostart = async () => {
    if (busy) return;
    setBusy(true);
    try {
      if (autostart) {
        await disable();
        setAutostart(false);
        onToast("已关闭开机自启");
      } else {
        await enable();
        setAutostart(true);
        onToast("已开启开机自启");
      }
    } catch {
      onToast("设置开机自启失败");
    } finally {
      setBusy(false);
    }
  };

  const changeHotkey = async (nextKey: AppSettings["hotkey"]) => {
    try {
      await unregisterAll();
      if (nextKey !== "none") {
        await register(nextKey, () => {
          // Handled in Rust global-shortcut plugin handler.
        });
      }
      onChange({ ...settings, hotkey: nextKey });
      onToast(nextKey === "none" ? "已关闭全局快捷键" : `快捷键已设为 ${nextKey}`);
    } catch {
      onToast("快捷键可能与其他应用冲突");
    }
  };

  const toggleNotify = async () => {
    const nextVal = !settings.notifyOnChange;
    if (nextVal) {
      try {
        let granted = await isPermissionGranted();
        if (!granted) {
          granted = (await requestPermission()) === "granted";
        }
        if (!granted) {
          onToast("未获得系统通知权限");
          return;
        }
      } catch {
        onToast("无法请求通知权限");
        return;
      }
    }
    onChange({ ...settings, notifyOnChange: nextVal });
    onToast(nextVal ? "已开启出口变化通知" : "已关闭出口变化通知");
  };

  return (
    <div className="settings-panel">
      <div className="settings-row">
        <span>开机自启动</span>
        <button
          className={`switch-btn ${autostart ? "is-on" : ""}`}
          onClick={() => void toggleAutostart()}
          disabled={busy}
          type="button"
        >
          {autostart ? "已开启" : "已关闭"}
        </button>
      </div>
      <div className="settings-row">
        <span>菜单栏显示出口状态</span>
        <button
          className={`switch-btn ${settings.showTrayTitle ? "is-on" : ""}`}
          onClick={() =>
            onChange({ ...settings, showTrayTitle: !settings.showTrayTitle })
          }
          type="button"
        >
          {settings.showTrayTitle ? "已开启" : "已关闭"}
        </button>
      </div>
      <div className="settings-row">
        <span>节点切换 / 掉线通知</span>
        <button
          className={`switch-btn ${settings.notifyOnChange ? "is-on" : ""}`}
          onClick={() => void toggleNotify()}
          type="button"
        >
          {settings.notifyOnChange ? "已开启" : "已关闭"}
        </button>
      </div>
      <div className="settings-row">
        <span>后台定时刷新</span>
        <select
          className="settings-select"
          value={settings.bgPollIntervalSec}
          onChange={(e) => {
            const val = Number(e.target.value) as AppSettings["bgPollIntervalSec"];
            onChange({ ...settings, bgPollIntervalSec: val });
            onToast(
              val === 0 ? "已改为仅展开时刷新" : `后台每 ${val / 60} 分钟轻量检测`
            );
          }}
        >
          {POLL_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>
      </div>
      <div className="settings-row">
        <span>全局呼出快捷键</span>
        <select
          className="settings-select"
          value={settings.hotkey}
          onChange={(e) =>
            void changeHotkey(e.target.value as AppSettings["hotkey"])
          }
        >
          {HOTKEY_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>
      </div>
    </div>
  );
}
