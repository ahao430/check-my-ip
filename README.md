# Check My IP

基于 **Tauri v2 + React + TypeScript + Rust** 构建的跨平台系统托盘 / 菜单栏 IP 检测小工具。点击托盘图标即可弹出轻量面板，一键查看局域网 IP、直连公网 IP、代理 / 全球出口 IP、代理状态检测及国家城市归属地，并内置固定签名自动更新功能。

## 功能特性

- **系统托盘轻量面板**：常驻 macOS 菜单栏 / Windows & Linux 托盘（macOS 自动隐藏 Dock 图标并适配深浅色模板图标），左键点击切换弹窗，失焦自动收起，右键支持快捷刷新、检查更新与退出。
- **双通道公网 IP 与归属地定位**：
  - 直连通道（绕过系统代理）优先通过 `ipip.net`，失败自动回退至 `ipwho.is` / `ip.sb` / `ipinfo.io`。
  - 代理 / 全球出口通道优先走检测到的系统代理，通过 `ipwho.is`（中文地区）/ `ip.sb` / `ipinfo.io` 获取国家国旗、省/州、城市、运营商/ASN 与时区。
- **智能代理与 VPN / 代理工具检测**：
  - 自动检测系统代理（macOS `scutil --proxy`、Windows 注册表、Linux `gsettings` 及环境变量 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`）。
  - 自动识别运行中的代理 / VPN / 抓包工具（Clash Verge、Mihomo、ClashX、Surge、Stash、Shadowrocket、v2rayN/U/A、Xray、sing-box、NekoBox/NekoRay、Hiddify、Karing、Tailscale、WireGuard、Cloudflare WARP、Charles、Proxyman、mitmproxy、Whistle 等），并支持根据代理端口推断。
  - 自动识别带有效 IPv4 地址的虚拟网卡（`utun`/`tun`/`wg`/`tailscale`/`clash`/`mihomo` 等）。
  - 对比国内外出口 IP 是否一致，区分「直连网络」「系统代理已开启」「代理 / 分流生效 (TUN/VPN)」「系统代理连接异常」。
- **公网 IPv6 与局域网 IPv6 检测**：
  - 并发探测直连与代理/全球公网 IPv6（`api-ipv6.ip.sb` / `api6.ipify.org` / `v6.ident.me`），并在局域网卡片中突出展示本地 IPv6。
- **IP 纯净度与风险画像**：
  - 并发聚合 `IPPure`、`ProxyCheck`、`IPQuery` 多源评分，综合计算纯净度与风险分，标注住宅 / 商业 / 机房 / 移动网络、原生 / 广播 IP 及 VPN / Proxy / Tor 风险标记。
- **代理节点质量测速与 Google 送中检测**：
  - 并发探测 `Google`、`Cloudflare`、`YouTube`、`ChatGPT` 可达性与延迟，给出节点质量评级（极佳 / 良好 / 一般 / 较差）。
  - 通过 `YouTube` 地区码（`INNERTUBE_CONTEXT_GL`）与 `Google` 首页区域域交叉校验出口国家，自动识别 **疑似已送中（海外节点被定位为 CN）** 与 **Google 定位漂移**。
- **DNS 出口与泄漏检测**：
  - 读取本机 DNS 配置并标注常见服务商（Clash Fake-IP、Tailscale MagicDNS、Cloudflare、Google、阿里 DNS、腾讯 DNSPod、内网 DNS 等）。
  - 探测出口 DNS 解析器（`edns.ip-api.com`），当代理出口在海外而 DNS 由国内运营商解析时提示「疑似 DNS 泄漏」。
- **局域网与活跃网卡列表**：展示主局域网 IPv4 / IPv6 及网卡名称，支持展开查看全部活跃网卡（IPv4 / IPv6 / TUN 标记）。
- **一键复制**：点击任意 IP 或顶部复制按钮即可复制对应内容或完整检测摘要。
- **内置原位自动更新**：集成 `tauri-plugin-updater` 与固定 Ed25519 签名，无需卸载重装，面板内直接展示更新进度并重启生效。
- **分阶段渐进渲染 & 开发者工具箱（v0.3.0）**：
  - 局域网 / 代理状态 / 工具列表毫秒级先出，公网与出口 IP 随后就绪，纯净度、质量、Google 送中、DNS 与 IPv6 异步补全。
  - **开机自启 / 全局快捷键**（默认 `⌘⇧I` / `Ctrl+Shift+I`）、**macOS 菜单栏实时出口状态**、**节点切换 / 代理掉线系统通知**、**可配置后台轻量定时刷新**（仅展开时 / 1 分钟 / 5 分钟 / 15 分钟，后台仅探测出口 IP 与 204 延迟，不消耗纯净度/风控 API 额度）。
  - **AI / 流媒体解锁检测**：按需检测 `ChatGPT`、`Claude`、`Gemini`、`Netflix`、`Disney+`、`YouTube Premium`、`TikTok`。
  - **节点稳定性测速**：连续 5 次探测并绘制延迟柱图，统计最小 / 平均 / 最大延迟、抖动（Jitter）与丢包率。
  - **域名分流诊断 & WebRTC 泄漏检测**：排查任意域名是否命中 `Fake-IP`、直连 vs 代理可达性与延迟，检测浏览器 WebRTC 是否暴露真实直连 IP。
  - **节点历史对比、局域网调试二维码 & 一键复制终端代理环境变量**。

## 下载与安装

前往 [GitHub Releases 最新版本](https://github.com/ahao430/check-my-ip/releases/latest) 下载对应平台安装包：

| 平台 | 架构 | 安装包 |
| --- | --- | --- |
| macOS | Apple Silicon (M 系列) | `*_aarch64.dmg` |
| macOS | Intel | `*_x64.dmg` |
| Windows | x64 | `*_x64-setup.exe` |
| Linux | x64 | `*.AppImage` / `*.deb` |

> **macOS 首次打开提示**：由于开源构建未进行 Apple Developer 公证，首次打开若提示“已损坏”或“无法验证开发者”，可执行：
>
> ```bash
> xattr -cr "/Applications/Check My IP.app"
> ```

## 固定签名与无缝升级机制

为了让 GitHub Actions 打包的新版本都能被已安装的客户端正常校验并**原位升级（无需重装）**，项目维护以下固定配置：

1. **固定应用标识**：`src-tauri/tauri.conf.json` 中的 `identifier` 固定为 `com.ahao430.checkmyip`。
2. **固定更新公钥**：`plugins.updater.pubkey` 已写入项目专属 Ed25519 公钥。
3. **固定更新私钥**：私钥仅保存于本地 `~/.tauri/check-my-ip-updater.key`（不入库、已加入 `.gitignore`），并配置为 GitHub Actions Secret：
   - `TAURI_SIGNING_PRIVATE_KEY`：私钥内容（必填）
   - `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`：私钥密码（若生成时未设密码可留空）
4. **统一更新源**：`https://github.com/ahao430/check-my-ip/releases/latest/download/latest.json`。

## 自动升级版本号与多端打包

项目提供统一的语义化版本升级脚本，会同步修改：

- `package.json`
- `src-tauri/tauri.conf.json`
- `src-tauri/Cargo.toml`（仅 `[package]` 下的 `version`）
- `src-tauri/Cargo.lock`（若存在）

### 方式一：推送到 `main` 自动递增补丁版本并打包

向 `main` 分支推送代码改动后，GitHub Actions（`.github/workflows/release.yml`）会自动：

1. 递增 `patch` 版本号，提交 `chore(release): vX.Y.Z [skip ci]` 并打上标签 `vX.Y.Z`。
2. 并行编译 **macOS (arm64 / x64)**、**Windows (x64 NSIS)**、**Linux (x64 AppImage / deb)**。
3. 使用固定签名私钥生成更新包 `.sig` 与统一 `latest.json`。
4. 四端全部成功后自动取消草稿并发布正式 Release。

### 方式二：GitHub Actions 手动触发

在仓库 **Actions → Release → Run workflow** 中可选择 `patch` / `minor` / `major` / `none` 触发多端发布。

### 方式三：本地脚本发版

```bash
pnpm bump:patch      # 仅本地升级 patch 版本
pnpm bump:minor      # 仅本地升级 minor 版本
pnpm bump:major      # 仅本地升级 major 版本
pnpm release patch   # 自动升级版本 + commit + tag + push 触发多端构建
```

## 本地开发与构建

### 环境要求

- Node.js 22+ & pnpm 9+
- Rust stable
- Linux 额外依赖：`libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev libxdo-dev patchelf`

### 常用命令

```bash
# 安装依赖
pnpm install

# 启动开发模式（托盘应用）
pnpm tauri dev

# 前端类型检查与构建
pnpm build

# 运行 Rust 单元测试
cargo test --manifest-path src-tauri/Cargo.toml

# 使用固定签名私钥进行本地打包
TAURI_SIGNING_PRIVATE_KEY="$(cat ~/.tauri/check-my-ip-updater.key)" \
TAURI_SIGNING_PRIVATE_KEY_PASSWORD="" \
pnpm tauri build --bundles app,dmg
```

## License

MIT
