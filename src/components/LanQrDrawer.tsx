import { useEffect, useState } from "react";
import QRCode from "qrcode";

interface LanQrDrawerProps {
  localIpv4: string;
  onCopy: (text: string, label?: string) => void;
}

const PORT_PRESETS = ["3000", "5173", "8080", "1420"];

export function LanQrDrawer({ localIpv4, onCopy }: LanQrDrawerProps) {
  const [port, setPort] = useState<string>("5173");
  const [dataUrl, setDataUrl] = useState<string>("");

  const cleanPort = port.replace(/[^\d]/g, "");
  const url = cleanPort ? `http://${localIpv4}:${cleanPort}` : `http://${localIpv4}`;

  useEffect(() => {
    let active = true;
    void QRCode.toDataURL(url, {
      width: 148,
      margin: 1,
      color: { dark: "#0f172a", light: "#ffffff" },
    })
      .then((res) => {
        if (active) setDataUrl(res);
      })
      .catch(() => {
        if (active) setDataUrl("");
      });
    return () => {
      active = false;
    };
  }, [url]);

  return (
    <div className="qr-drawer">
      <div className="qr-controls">
        <div className="proxy-presets">
          {PORT_PRESETS.map((p) => (
            <button
              key={p}
              className={`preset-chip ${port === p ? "is-active" : ""}`}
              onClick={() => setPort(p)}
              type="button"
            >
              :{p}
            </button>
          ))}
        </div>
        <div className="qr-input-row">
          <input
            className="proxy-input"
            value={port}
            onChange={(e) => setPort(e.target.value)}
            placeholder="端口 (留空为无端口)"
            spellCheck={false}
          />
          <button
            className="btn-primary-xs"
            onClick={() => onCopy(url, "调试链接")}
            type="button"
          >
            复制
          </button>
        </div>
        <div className="qr-url" title={url}>
          {url}
        </div>
      </div>
      {dataUrl && (
        <img className="qr-img" src={dataUrl} alt={`扫码访问 ${url}`} width={88} height={88} />
      )}
    </div>
  );
}
