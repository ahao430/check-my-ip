import type { WebRtcLeakResult } from "../types";

const IP_REGEX =
  /\b(?:\d{1,3}\.){3}\d{1,3}\b|(?:[a-f0-9]{1,4}:){2,}[a-f0-9:]{1,4}\b/gi;

function isPrivateIp(ip: string): boolean {
  if (ip.includes(":")) {
    const low = ip.toLowerCase();
    return (
      low.startsWith("fe80:") ||
      low.startsWith("fc") ||
      low.startsWith("fd") ||
      low === "::1"
    );
  }
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return true;
  if (parts[0] === 10 || parts[0] === 127 || parts[0] === 0) return true;
  if (parts[0] === 192 && parts[1] === 168) return true;
  if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
  if (parts[0] === 169 && parts[1] === 254) return true;
  if (parts[0] === 198 && (parts[1] === 18 || parts[1] === 19)) return true;
  return false;
}

export async function detectWebRtcLeak(
  directIp: string | null,
  proxyIp: string | null,
  exitDiffers: boolean
): Promise<WebRtcLeakResult> {
  if (typeof RTCPeerConnection === "undefined") {
    return {
      status: "disabled",
      label: "WebRTC 已禁用",
      detail: "当前 WebView 环境未启用 RTCPeerConnection",
      public_ips: [],
      local_candidates: [],
    };
  }

  const publicSet = new Set<string>();
  const localSet = new Set<string>();

  let pc: RTCPeerConnection | null = null;
  try {
    pc = new RTCPeerConnection({
      iceServers: [
        { urls: "stun:stun.l.google.com:19302" },
        { urls: "stun:stun.cloudflare.com:3478" },
      ],
    });
    pc.createDataChannel("check-my-ip");

    await new Promise<void>((resolve) => {
      const timer = window.setTimeout(() => resolve(), 3200);
      if (!pc) {
        window.clearTimeout(timer);
        resolve();
        return;
      }

      pc.onicecandidate = (event) => {
        if (!event.candidate) {
          window.clearTimeout(timer);
          resolve();
          return;
        }
        const cand = event.candidate.candidate || "";
        const mdnsMatches = cand.match(/[a-f0-9-]+\.local/gi);
        if (mdnsMatches) {
          mdnsMatches.forEach((m) => localSet.add(m));
        }
        const ips = cand.match(IP_REGEX);
        if (ips) {
          for (const ip of ips) {
            if (isPrivateIp(ip)) {
              localSet.add(ip);
            } else {
              publicSet.add(ip);
            }
          }
        }
      };

      void pc
        .createOffer()
        .then((offer) => pc?.setLocalDescription(offer))
        .catch(() => {
          window.clearTimeout(timer);
          resolve();
        });
    });
  } catch {
    return {
      status: "unknown",
      label: "WebRTC 检测异常",
      detail: "未能完成 ICE 候选地址收集",
      public_ips: [],
      local_candidates: [],
    };
  } finally {
    try {
      pc?.close();
    } catch {
      // ignore close errors
    }
  }

  const publicIps = Array.from(publicSet);
  const localCandidates = Array.from(localSet);

  if (publicIps.length === 0) {
    return {
      status: "safe",
      label: "无公网 IP 暴露",
      detail:
        localCandidates.length > 0
          ? "WebRTC 仅暴露本地/mDNS 候选地址"
          : "WebRTC 未暴露任何公网 IP",
      public_ips: publicIps,
      local_candidates: localCandidates,
    };
  }

  if (exitDiffers && directIp && publicIps.includes(directIp) && directIp !== proxyIp) {
    return {
      status: "leaked",
      label: "检测到 WebRTC 泄漏",
      detail: `WebRTC 暴露了真实直连 IP: ${directIp}`,
      public_ips: publicIps,
      local_candidates: localCandidates,
    };
  }

  return {
    status: "safe",
    label: "无 WebRTC 泄漏",
    detail: "暴露的公网地址与当前出口一致",
    public_ips: publicIps,
    local_candidates: localCandidates,
  };
}
