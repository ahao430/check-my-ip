# Check My IP (Enhanced Fork)

基于 [`ahao430/check-my-ip`](https://github.com/ahao430/check-my-ip) 二次开发的跨平台系统托盘 / 菜单栏网络诊断与节点体检工具（**Tauri v2 + React + TypeScript + Rust**）。

保留轻量系统托盘体验的同时，重构为清爽的 **4-Tab 极简工作台**（`概览` / `节点` / `工具` / `详情`），补充 **后台网络哨兵、短板熔断纯净度评分、自动录榜与 Clash API 批量体检、AI/流媒体解锁检测、节点稳定性抖动测试、域名分流检测、WebRTC 泄漏检测、手动代理配置、托盘实时状态显示、自由拖动/缩放/桌面置顶与完整隐私打码**。

## 核心功能

### 1. 概览（一屏 3 秒读完）
- **Hero 健康结论卡**：直接给出当前出口状态（健康 / 轻度风险 / 高危 / 代理异常）、纯净度分值、出口 IP、归属地与场景建议。
- **三源短板熔断纯净度评分**：聚合 `IPPure`（0.55）、`ProxyCheck`（0.30）、`IPQuery`（0.15），任一数据源风险峰值 ≥ 70 即触发高风险熔断，避免机房高 Bot 流量 IP 被均值稀释。
- **Google 定位 & DNS 泄漏速览**：交叉校验出口国家、`YouTube` 地区码（`INNERTUBE_CONTEXT_GL`）与 `Google` 首页域，自动识别 **疑似送中** / 定位漂移与 DNS 泄漏。
- **AI 与开发连通矩阵**：并发探测 `Google`、`GitHub`、`ChatGPT`、`Claude`、`YouTube`、`Cloudflare` 可达性与延迟。
- **局域网与本地开发端口分享**：自动发现本机监听的开发服务端口（排除代理端口），绑定回环地址时提示需 `--host`，一键复制分享链接。

### 2. 节点（自动录榜 + 批量体检）
- **自动录榜**：通吃所有 VPN / 代理客户端（含闭源或带鉴权的客户端，如【我們所嚮往的】），切换节点后自动检测、按综合评分排序、支持行内备注重命名与持久化对比。
- **Clash / Mihomo API 批量体检**：3 级自动发现控制器，两阶段去重 + 12h 缓存批量测延迟与出口纯净度，体检结束自动还原原节点。

### 3. 工具（按需深度诊断）
- **AI 与流媒体解锁检测**：并发检测 `ChatGPT`、`Claude`、`Gemini`、`Netflix`（区分仅自制剧 / 完整解锁）、`Disney+`、`YouTube Premium`、`TikTok` 解锁状态及地区码。
- **节点稳定性测试**：连续 5 次采样，计算丢包率、延迟抖动（jitter）、最低/均值/最高延迟及柱状分布图。
- **自定义域名分流测试**：对比指定域名的直连 vs 代理可达性与延迟，自动识别 TUN Fake-IP（`198.18.0.0/15`）。
- **WebRTC 泄漏检测**：基于原生 `RTCPeerConnection` + STUN 探测是否暴露真实直连公网 IP。

### 4. 详情 & 系统级体验
- **完整 GeoIP 回退链**：代理出口依次支持 `ipwho.is` → `ippure` → `ipquery` → `ipinfo.io`（`curl` UA 规避 406）→ `ip.sb` → `cloudflare trace` 兜底。
- **后台网络哨兵**：轻量轮询监测出口变化，针对高危 IP、代理异常、DNS 泄漏、送中及 AI 403 触发系统原生通知与托盘状态角标。
- **托盘实时状态**：macOS 菜单栏图标旁实时显示 `🇺🇸 210ms` / `⚠CN`（支持开关，隐私模式下仅显示 `🔒 210ms`）；Windows / Linux 同步更新抗锯齿圆点角标与悬浮提示。
- **手动代理配置**：支持在设置中直接填写端口（如 `7890` / `6864`）或完整代理 URL（`socks5://...`），留空则自动识别系统代理。
- **窗口交互与完整隐私打码**：支持自由拖动、边缘缩放、**桌面置顶常驻（置顶后失焦不自动收起）** 及一键重置位置；隐私打码同步遮罩 IP、地理位置、国旗、ISP/ASN、时区、DNS 地域、网卡名、本地 URL、工具箱探测结果与复制摘要。

## 本地开发与构建

### 环境要求
- Node.js 22+ & pnpm 9+
- Rust stable
- Linux 额外依赖：`libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev patchelf`

### 常用命令
```bash
# 安装依赖
pnpm install

# 启动开发模式
pnpm tauri dev

# 前端类型检查与构建
pnpm build

# 运行 Rust 单元测试
cargo test --lib --manifest-path src-tauri/Cargo.toml

# 构建 Release 可执行文件
cargo build --release --bin check-my-ip --features tauri/custom-protocol --manifest-path src-tauri/Cargo.toml
```

> 说明：本仓库 Fork 自 [`ahao430/check-my-ip`](https://github.com/ahao430/check-my-ip)，基础架构、GeoIP 回退链思路及工具箱部分探测方案参考并借鉴了上游 `v0.2.3 ~ v0.3.0`。如需启用自身仓库的自动更新签名，请替换 `src-tauri/tauri.conf.json` 中的 `identifier`、`plugins.updater.pubkey`、`endpoints` 并配置自有私钥 Secret。

## License

MIT
