export interface NetworkInterfaceInfo {
  name: string;
  ip: string;
  family: "IPv4" | "IPv6" | string;
  is_primary: boolean;
  is_tun: boolean;
}

export interface GeoIpInfo {
  ip: string;
  country: string | null;
  country_code: string | null;
  flag: string;
  region: string | null;
  city: string | null;
  isp: string | null;
  org: string | null;
  asn: string | null;
  timezone: string | null;
  source: string;
  latency_ms: number;
}

export interface SystemProxyInfo {
  enabled: boolean;
  http_proxy: string | null;
  https_proxy: string | null;
  socks_proxy: string | null;
  pac_url: string | null;
  effective_url: string | null;
  source: string | null;
}

export interface ProxyDetectionResult {
  status: "direct" | "system_proxy" | "tun_or_vpn" | "system_proxy_error" | string;
  label: string;
  detail: string;
  system_proxy: SystemProxyInfo;
  tun_interfaces: string[];
  exit_differs_from_direct: boolean;
}

export interface IpSnapshot {
  checked_at_ms: number;
  local_ipv4: string | null;
  local_ipv6: string | null;
  primary_interface: string | null;
  interfaces: NetworkInterfaceInfo[];
  direct_ip: GeoIpInfo | null;
  proxy_ip: GeoIpInfo | null;
  direct_error: string | null;
  proxy_error: string | null;
  proxy_detection: ProxyDetectionResult;
}

export type UpdateState =
  | { phase: "idle" }
  | { phase: "checking" }
  | { phase: "up-to-date"; version: string }
  | { phase: "available"; version: string; body: string }
  | { phase: "downloading"; version: string; progress: number | null; downloaded: number; total: number | null }
  | { phase: "installing"; version: string }
  | { phase: "ready"; version: string }
  | { phase: "error"; message: string };
