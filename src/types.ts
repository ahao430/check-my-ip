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

export interface DetectedProxyTool {
  name: string;
  category: "proxy" | "vpn" | "debugger" | string;
  processes: string[];
  core: string | null;
  via: "process" | "port" | string;
}

export interface PublicIpv6Info {
  supported: boolean;
  direct: GeoIpInfo | null;
  proxy: GeoIpInfo | null;
  note: string;
}

export interface GoogleRegionInfo {
  status: "normal" | "sent_to_cn" | "mismatch" | "unknown" | string;
  label: string;
  detail: string;
  google_country: string | null;
  google_flag: string;
  youtube_gl: string | null;
  google_home_country: string | null;
  youtube_premium_blocked: boolean;
  latency_ms: number | null;
}

export interface IpPurityInfo {
  ip: string;
  purity_score: number;
  risk_score: number;
  level: "pure" | "good" | "moderate" | "risky" | string;
  level_label: string;
  ip_type: string;
  is_native: boolean | null;
  is_residential: boolean | null;
  is_datacenter: boolean;
  is_proxy: boolean;
  is_vpn: boolean;
  is_tor: boolean;
  is_mobile: boolean;
  ippure_fraud_score: number | null;
  proxycheck_risk: number | null;
  ipquery_risk_score: number | null;
  sources: string[];
}

export interface ProbeTargetResult {
  name: string;
  ok: boolean;
  status_code: number | null;
  latency_ms: number | null;
  note: string;
}

export interface NodeQualityInfo {
  grade: "excellent" | "good" | "fair" | "poor" | string;
  grade_label: string;
  avg_latency_ms: number | null;
  reachable_count: number;
  total_count: number;
  summary: string;
  probes: ProbeTargetResult[];
}

export interface LocalDnsServer {
  ip: string;
  label: string;
  interface: string | null;
}

export interface ExitDnsInfo {
  ip: string;
  geo: string;
  edns_ip: string | null;
  edns_geo: string | null;
  latency_ms: number;
}

export interface DnsInfo {
  local_servers: LocalDnsServer[];
  exit_dns: ExitDnsInfo | null;
  exit_error: string | null;
  leak_status: "direct" | "safe" | "leaked" | "unknown" | string;
  leak_label: string;
  leak_detail: string;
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
  detected_tools: DetectedProxyTool[];
  public_ipv6: PublicIpv6Info;
  google_region: GoogleRegionInfo;
  ip_purity: IpPurityInfo | null;
  node_quality: NodeQualityInfo | null;
  dns: DnsInfo;
}

export interface IpProgressPayload {
  request_id: number;
  stage: "local" | "ips" | "complete" | string;
  snapshot: IpSnapshot;
}

export interface UnlockServiceResult {
  name: string;
  status: "unlocked" | "originals_only" | "blocked" | "unknown" | string;
  label: string;
  region: string | null;
  latency_ms: number | null;
  detail: string;
}

export interface StabilityResult {
  sent: number;
  received: number;
  loss_percent: number;
  min_ms: number | null;
  avg_ms: number | null;
  max_ms: number | null;
  jitter_ms: number | null;
  samples: Array<number | null>;
  grade: "stable" | "fair" | "unstable" | string;
  grade_label: string;
}

export interface DomainProbeResult {
  ok: boolean;
  status_code: number | null;
  latency_ms: number | null;
  error: string | null;
}

export interface DomainRouteResult {
  host: string;
  resolved_ips: string[];
  is_fake_ip: boolean;
  direct: DomainProbeResult;
  proxy: DomainProbeResult;
  route_hint: string;
}

export interface WebRtcLeakResult {
  status: "safe" | "leaked" | "disabled" | "unknown";
  label: string;
  detail: string;
  public_ips: string[];
  local_candidates: string[];
}

export interface NodeHistoryItem {
  id: string;
  ip: string;
  flag: string;
  location: string;
  country_code: string | null;
  purity_score: number | null;
  google_status: string;
  avg_latency_ms: number | null;
  checked_at_ms: number;
}

export interface LightStatusSnapshot {
  checked_at_ms: number;
  status: "proxy" | "direct" | "proxy_error" | string;
  ip: string | null;
  flag: string;
  country: string | null;
  latency_ms: number | null;
  detail: string;
}

export interface AppSettings {
  showTrayTitle: boolean;
  notifyOnChange: boolean;
  hotkey: "CommandOrControl+Shift+I" | "Alt+Shift+I" | "none";
  bgPollIntervalSec: 0 | 60 | 300 | 900;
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
