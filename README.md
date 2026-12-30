# 行舟 Connect

**中文** | [English](README_EN.md)

[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-0E6F5E.svg)](LICENSE)
[![Build & Verify](https://github.com/xar2003/xingzhou-connect/actions/workflows/build.yml/badge.svg)](https://github.com/xar2003/xingzhou-connect/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/xar2003/xingzhou-connect?color=0E6F5E)](https://github.com/xar2003/xingzhou-connect/releases/latest)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64%20%7C%20Linux%20amd64%2Farm64-1F2937.svg)](#从源码构建)

**面向重度 AI 开发者、工程师与自托管用户的开源 Windows 智能分流客户端与 Linux 网关。**
内置 **AnyTLS (`TD-TLS-1 · BBR` 会话池)**、**WireGuard**、**AmneziaWG** 与可选 **SSH 纯 TCP** 四套独立协议内核；让你 1 分钟把自己的干净 Linux 服务器变成独享、可控、不误伤本地局域网与调试网口的高速加密出口。

![行舟 Connect 首页](docs/images/home.png)

[快速下载 (Releases)](https://github.com/xar2003/xingzhou-connect/releases/latest) · [Windows 快速开始](START.md) · [服务器部署](docs/SERVER.md) · [构建与验收](docs/TESTING.md) · [组件与许可](docs/DEPENDENCIES.md)

---

## 为什么做行舟 Connect？

很多高频使用云端开发工具、AI 服务与远程研发环境的 Windows 用户，长期被三件事困扰：

1. **共享公用出口不稳定且易触发风控**：多人共用的共享出口频繁跳 IP、反复弹窗验证，甚至连累重要工作与开发账号被风控封禁。
2. **传统客户端分流粗糙、极易误伤本地设备**：开启全局后国内工具卡顿、公司内网打不开，本地以太网调试口（PLC / OPC UA / 树莓派 / NAS / 局域网设备）随之掉线；而手动维护几百行 YAML 规则学习成本又过高。
3. **自建服务器门槛偏高且缺乏排障视野**：传统方案需要手敲大量 Linux 命令、自行管理证书与私钥；一旦网速变慢，很难分清是本地网卡、客户端会话池还是远端网络拥塞。

**行舟 Connect 的答案是「纯净端云一体」：**

| 对比维度 | 常见共享客户端 / 传统方案 | 行舟 Connect（完全开源 · 自建纯净出口） |
| --- | --- | --- |
| **出口纯净度与主机兼容** | 多人混用出口，IP 不可控 | **100% 独享可控**：内置静态二进制 `xz-server`（`amd64` / `arm64`），兼容常规干净 Linux VPS、静态住宅 ISP 主机、以及家庭/海外 ARM64 树莓派与 Linux 盒子 |
| **实际使用成本** | 单人按月持续付费，出口依然共享 | 1 台普通纯净 Linux 主机（约 ￥30–￥40/月）即可跑出数百 Mbps 级吞吐；**2–4 位亲友或同事自建合用，人均成本反而低于常见共享订阅**，且出口完全独立干净 |
| **部署与密钥安全** | 手敲 Linux 命令、明文配置满天飞 | **新手 4 步零门槛向导**：填 IP、端口与一次性初始密码，经 Windows **一次性命名管道在内存转专属 Ed25519 密钥**、防锁死关闭 SSH 密码登录、自动放行防火墙与开启 BBR/4MiB、物理直连校验 443 并直入 **Windows DPAPI**，全程零明文落盘 |
| **多设备与熟人合租** | 全员共用一把钥匙，泄露只能全员重配 | **独立 32B PSK 成员签发、`:443` 托管专属订阅与零中断一键吊销**：最多支持 16 个活跃副机/亲友独立凭据，复用 `:443` 端口零新端口零域名分发，吊销同时切断隧道与订阅，仅统计连接数与总流量，**零域名/IP 隐私日志** |
| **Windows 分流体验** | 全局一刀切，或手写复杂 YAML 规则 | **无需写 YAML · 双出口协同**：住宅 IP + 常规高速双 AnyTLS 隧道并行、四色直点出口胶囊、黄金预设、浏览器三向弹窗选出口 + 连接中**零 UAC 规则热重载** |
| **多网卡与调试口保护** | 接管后常致本地调试口/mDNS 异常 | 首页直观展示主上网口与次级/调试网卡**原生直通**状态，私有网段自动直通，长时运行零句柄泄漏 |
| **故障定位与软件更新** | 卡顿全靠猜；更新需手动重下覆盖 | 端侧会话池 + 云端内核 **BBR 分层遥测** + 本地脱敏诊断报告；**ECDSA P-256 离线验签**双源智能更新与失败自动回滚 |

> **纯粹工具声明**：行舟 Connect 是完全开源的本地网络客户端与自托管部署工具，**不提供、不内置、也不售卖任何服务器节点、订阅或网络流量**。用户仅在自己合法拥有和管理的服务器及网络环境中使用。

---

## 核心特性（当前版本 `0.9.5`）

- **双出口协同分流（住宅 IP + 常规高速）、防风控异常弹窗确认门、10s 自愈复位与多服务器/多节点 1 键直切（`0.9.5` 新增）**：
  - **双出口并行分流（住宅纯净 + 高速常规）**：AnyTLS 主节点可绑定另一台 AnyTLS 节点作为副出口，同时保持两条独立的预热会话池与加密 TLS 853 DNS。首页并排呈现**主/副双出口实时 BBR 遥测卡片**、三出口规则统计条与一键 **「检测双出口」**；分流规则页自动升级为**四色直点出口胶囊**（`住宅纯净` / `高速常规` / `直连` / `拦截`，应用规则含 `按网站`），并提供 **「大流量媒体/下载 → 副出口」** 与 **「AI / Google → 副出口」** 一键黄金预设，支持连接中零 UAC 热更新；浏览器扩展同步支持双出口 **3 向选择**（`走主出口` / `走副出口` / `直连`，权限保持零新增）。
  - **严格防风控底线（绝不静默切换出口 IP）**：双出口模式下自动禁用静默自动容灾切换。主出口连续异常并超过 10 秒 DoT / 会话池清池自愈窗口后，仅弹出**「主出口异常检测 · 请确认是否切换」**对话框展示主出口状态与副出口实时探测结果，默认保持主出口等待恢复，仅在用户主动点击 **「手动切换至副出口」** 时才安全断开并切换，彻底杜绝跨区/机房 IP 静默跳变触发账号风控。
  - **DoT 与 TLS 会话池 10 秒自愈修复**：修复长连接或网络微抖动后 DoT 853 / 空闲会话池偶发假死问题，异常持续超 10 秒自动清池重建并快速恢复。
  - **多服务器与多节点 1 键直切**：服务器部署页新增 **「已保存服务器（点击即切）」** 快捷栏（`ServerTargetStore`，仅经 DPAPI 加密保存非敏感坐标与本地文件路径，绝不存密码或私钥内容）与 **「＋ 部署新服务器」**；节点设置页新增顶部 **「全部节点（点击直切）」**、**「节点角色标签」**（含 `住宅纯净` / `高速常规` / `清空` 快捷填入）与副出口绑定卡片，无需反复退回首页。
- **纯新手 4 步零门槛自建向导、零落盘密码转密钥、自动防火墙/BBR 与 443 物理直连校验（`0.9.0+`）**：
  - **4 步引导式进度条与双认证模式**：顶部清晰呈现 `① 填服务器信息 → ② 初始化安全密钥 → ③ 部署 AnyTLS → ④ 校验端口并连接`。默认进入「新手推荐：初始密码转密钥（用后即毁）」模式，仅需填入云商公网 IPv4、SSH 端口（支持自定义端口）、SSH 用户与一次性初始密码（强制使用 WPF `PasswordBox`），折叠 SNI / 遥测网卡等高级选项，并自动识别同主机已托管的 Ed25519 密钥一键复用；老用户可随时一键切换「进阶：已有 SSH 私钥」。
  - **零落盘一次性内存管道转 Ed25519 密钥与防锁死加固**：发密码前强制弹出 **TOFU 主机指纹核验窗**确认 `SHA256:...` 指纹；随后仅通过当前用户 SID 受限的 Windows 一次性命名管道（`XINGZHOU_ASKPASS_PIPE` + `SSH_ASKPASS`）在内存中向 OpenSSH 交付单次密码，用完立即 `ZeroMemory` 销毁，**绝不落盘、绝不写日志**。本机自动生成专用 Ed25519 密钥对写入受 ACL 保护的 `%LOCALAPPDATA%\XingzhouConnect\ssh`（旧缓存清理器永久排除），并强制通过**纯密钥免密登录验证闸门**后才写入 `/etc/ssh/sshd_config.d/00-xingzhou-pubkey.conf` 关闭 SSH 密码登录，重载 `sshd` 后执行**二次纯密钥复核**，异常自动回滚，绝不锁死服务器。
  - **自动系统防火墙放行与 BBR/4MiB 内核调优（`xz-server 0.9.0`）**：部署 AnyTLS 时自动检测已启用的 `ufw` / `firewalld` 并放行所选 TCP 端口（绝不触碰 SSH 22、绝不强开已关闭的防火墙），同时写入 `/etc/sysctl.d/99-xingzhou-tls.conf` 开启 `fq + bbr` 与 `4 MiB` 套接字缓冲（卸载时自动清理）。
  - **本机物理网卡直连 `:443` 端口与证书指纹实测 + 一键 8443 回退**：通过 `IP_UNICAST_IF` 强制经本机真实物理网卡（自动排除 Wintun/WireGuard/Tailscale/ZeroTier/VPN 虚拟网卡）执行部署前快速探活与部署后真实 TLS 握手 + 叶子证书 SHA-256 指纹比对；通过后直接展示延迟并一键 **「立即前往连接 →」**；若遇单端口阻断或超时，一键 **「改用 8443 端口重部署」** 自动完成卸载、切换 `8443`、重装与复测。
  - **自动沿用已有分流规则**：若本机已有配置好分流规则的节点，部署时默认勾选「部署后自动沿用当前节点分流规则」，换机或扩建免手动导出导入。
- **成员专属托管订阅（`:443` 复用 · `xingzhou://sub?...`）、一行分享码与旧缓存自动清理（`0.8.0+`）**：
  - **复用 `:443` 的成员专属托管订阅（`xingzhou://sub?...`）**：`0.8.0+` AnyTLS 服务端直接在同一 `:443` 端口承载基于 `XZS1` 认证的只读订阅分发（**零新增端口、零新增域名**），客户端强制锚定证书 SHA-256 指纹验证，以非中继最小权限响应。成员刷新订阅时**严格保留本地分流规则**（应用 / 网站 / 默认出口 / 浏览器询问 / 网卡）；服务端一键吊销成员时**同步切断隧道与订阅访问**，也支持随时单独轮换订阅令牌。
  - **离线一行分享码（`xingzhou://tls?...`）**：支持在交付弹窗或节点设置页一键复制紧凑分享码（兼容 `0.7.0+` 服务端），好友粘贴即可快速导入并经 DPAPI 加密保存。
  - **旧版引擎与暂存缓存自动清理**：启动后后台静默清理旧版本哈希 `engines/*.exe` 与过期更新暂存/备份（不影响正在进行的更新），并在「协议组件」页提供「旧版缓存与垃圾清理」卡片实时查看占用与一键手动清理。
- **内置离线 `geosite-cn` 国内域名集与直连 DNS 扩容（`0.7.2`）**：
  - **离线内嵌 `geosite-cn`（`engine/data/geosite-cn.srs`）**：约 60 KB 紧凑二进制规则树，覆盖 **50,000+ 国内域名**及火山引擎、阿里云、腾讯云、华为云、飞书等常用云/静态 CDN，构建期校验 SHA-256，**运行时零联网拉取**；匹配域名自动走本地直连 DNS 解析，海外 AI/开发及未知域名仍严格锁定在加密隧道 DNS 内，零 DNS 泄露。
  - **国内直连预设扩容至 40 项**：涵盖常见国内网站与核心云/静态资源 CDN，不覆盖已有自定义规则。
- **直连智能分流 DNS、一键国内预设与防误报优化（`0.7.1`）**：
  - **直连智能分流 DNS（`direct-dns`）**：自动读取物理主上网口的真实本地 DNS 直出解析直连网站、`.cn` 及主流国内站/CDN，彻底告别直连跨海解析和海外 CDN 错位；所有代理域名、核心 AI/开发域及未知域名依然 100% 强制隧道内 `1.1.1.1:853`，零 DNS 泄露。
  - **分流规则一键「国内直连预设」**：在「分流规则」顶部一键补充 B 站、抖音、淘宝、京东、小红书、知乎及核心静态/视频 CDN 为直连规则（不覆盖已有规则），解决浏览器「按网站 (`web`)」模式下主站直连但视频/图片 CDN 绕代理的问题。
  - **防误报优化**：单次瞬时探活超时不再误弹「连接异常」气泡（持续 ≥16s 才告警），Windows 关机/重启瞬间静默退出不再误报「意外断连」。
- **多设备 / 熟人合租独立凭据签发与零中断一键吊销（`0.7.0+`）**：在「服务器部署」页管理运行中的 `0.7.0+` AnyTLS 服务端时，可为自己的多台设备或信得过的亲友一键签发最多 **16 个独立 32B PSK 成员凭据**（标准 `tls-nodes.json` 与 `xingzhou://tls?...` 分享码兼容 `0.5.0+` / `0.7.0+` 客户端；`0.8.0+` 服务端同步启用 `xingzhou://sub?...` 托管订阅）。签发、轮换与吊销均通过本地控制套接字**零中断热加载**，不影响主机所有者或其他活跃成员。交付弹窗**仅展示一次**（服务端不留明文副本），支持复制专属订阅链接、复制一行分享码（均享 **60 秒 SHA-256 校验自动清空剪贴板**，绝不误清用户新复制内容）、导出文件或直接加密导入本机 DPAPI；成员列表仅呈现**活跃连接数与累计上下行字节数**，**绝不记录任何访问域名或目标 IP**。已有 `0.5.0` / `0.6.0` / `0.7.0` / `0.7.1` / `0.7.2` AnyTLS 服务端点击「更新服务」即可原地升级至 `0.8.0`（保留原证书与主密钥，现有客户端零重配）。
- **ECDSA P-256 离线签名双源智能更新（`0.6.0+`）**：左下角版本号旁内置「检查更新」入口。后台**每天静默检查一次**（绝不自动下载、不弹打扰窗、不中断已建立隧道），发现经程序内嵌 ECDSA P-256 公钥验签通过的新版时仅在侧栏点亮绿色 `发现新版 x.y.z` 徽标。支持**连接感知智能路由**：已连接行舟时优先走 **GitHub Releases**、失败自动回退国内/自定义镜像；未连接行舟时优先走**国内镜像**（默认 `https://dl.xiao.uno/xingzhou/`）、失败自动回退 GitHub Releases。支持自由替换为任意社区 HTTPS 镜像或一键**「恢复默认」**——所有源均强制验签 + ZIP SHA-256 + `SHA256SUMS` + 新版 `--verify-packages` 自检，确认升级后原子替换、保留全部 DPAPI 节点与分流规则，异常自动回滚。
- **AnyTLS (`TD-TLS-1 · BBR`) 图形化一键部署与托管生命周期**：打开「服务器部署」，填写服务器 IPv4、SSH 账号、免密私钥与 `known_hosts`，点「检查服务器」自动识别 ARM64 / x86-64 与内核 BBR 状态，点「部署并导入」即全自动上传 `xz-server`、签发独立 ECDSA 证书与 PSK、配置受限 `xingzhou-tls.service` 并内存直拉加密入库；同页支持测试出口、原地升级（保留原证书与主密钥，客户端免重配）、重启、回滚与隔离卸载（绝不触碰 SSH 22 或既有 WireGuard 网关）。
- **零 YAML 极简分流与热更新**：三标签清晰管理（「应用分流」「网站分流」「运行中应用」），原生提取 Windows `.exe` 图标与友好名称，支持扫描「包含本机已安装应用」（`F5`）、实时搜索（`Ctrl+F`）、快速添加（`Ctrl+N`）、多步撤销（`Ctrl+Z`）、纯通用版规则包导出/导入（`xingzhou-rules/v1`，绝不含节点地址与密钥）以及连接中**零 UAC 热重载**。
- **跨协议主备容灾与端云分层遥测**：支持将不同协议节点（AnyTLS / WireGuard / AmneziaWG / SSH TCP）绑定为主备通道，30s/5s 五态探活、无 TUN 预检、切后回执核验与有界应急重试；通过独立只读命名管道 `XINGZHOU_TELEM_PIPE` 在首页原位展示端侧会话池与云端内核 BBR 指标（`RTT`、`minRTT`、`cwnd`、重传率、`fq_dropped`），并提供本地脱敏诊断报告预览。

![双出口协同分流首页与实时 BBR 遥测](docs/images/dual-exit-home.png)

![双出口四色胶囊规则与黄金预设](docs/images/dual-exit-rules.png)

![纯新手 4 步零门槛自建向导示例](docs/images/server-beginner.png)

![443 物理直连校验通过与成员凭据管理示例](docs/images/server-tls-ready.png)

![多设备成员凭据签发与零中断吊销示例](docs/images/server-tls-members.png)

![签名双源智能更新示例](docs/images/update.png)

![AnyTLS 一键部署示例](docs/images/server-tls.png)

![私网 WireGuard 部署与维护示例](docs/images/server-lan.png)

![连接协议与节点配置](docs/images/node.png)

---

## 快速上手

1. 前往 [GitHub Releases](https://github.com/xar2003/xingzhou-connect/releases/latest)（或通过已安装客户端内一键检查更新）下载最新 `Xingzhou-Connect-x.y.z.zip` 并解压，运行 `Xingzhou.Connect.exe`。
2. **纯新手 4 步自建自己的主机**：打开左侧「服务器部署」，填入云商公网 IPv4、SSH 端口与一次性初始密码（或切至已有私钥），点击「① 初始化密钥并检查服务器」→ 核对主机指纹 →「部署并导入」，自动完成转密钥防爆破、防火墙/BBR 优化、DPAPI 入库与 443 物理直连校验，点「立即前往连接 →」即可使用。
3. **已有节点配置**：直接粘贴成员专属订阅（`xingzhou://sub?...`）或离线分享码（`xingzhou://tls?...`），或将 `tls-nodes.json` / WireGuard / AmneziaWG `.conf` 拖入窗口即可加密入库，首次导入自动附带常用分流预设。
4. 详细操作、浏览器扩展安装与接管验收说明请参阅 [Windows 快速开始](START.md)、[服务器部署](docs/SERVER.md) 与 [接管验收工具](docs/TAKEOVER.md)。

---

## 从源码构建与 CI 透明核验

本仓库配置了透明可复现的 [GitHub Actions 构建工作流](.github/workflows/build.yml)（每次提交自动在 `windows-latest` 上运行源码审计、全部离线单测与打包校验）。

在 Windows x64 本地安装 PowerShell 7、Go 1.27+、.NET 10 SDK 和 Node.js 22+ 后，执行：

```powershell
pwsh -NoProfile -File ./scripts/Review-Source.ps1
pwsh -NoProfile -File ./scripts/Build.ps1
```

离线缓存就绪后可加 `-Offline`。构建产物输出至 `artifacts/`：主程序位于 `artifacts/desktop/Xingzhou.Connect.exe`，四个独立协议组件位于 `artifacts/packages/`，双架构 Linux 服务端位于 `artifacts/server/`，完整发行包位于 `artifacts/Xingzhou-Connect-0.9.5.zip`（附 `.sha256` 与 `SHA256SUMS`）。

维护者离线签发更新清单（首次通过 `-GenerateKey` 在 `%LOCALAPPDATA%\XingzhouReleaseKeys\` 生成 Windows DPAPI 密封私钥，绝不落盘明文、绝不进仓库）：

```powershell
pwsh -NoProfile -File ./scripts/Sign-Release.ps1 -Archive ./artifacts/Xingzhou-Connect-0.9.5.zip -MinClientVersion 0.6.0 -Notes "发布说明条目"
```

---

## 项目目录

| 路径 | 职责 |
| --- | --- |
| `src/Xingzhou.Desktop/` | WPF 桌面端、纯新手 4 步部署向导与 443 物理直连校验页（`ServerPage.cs`）、一次性命名管道 `SSH_ASKPASS` 入口（`App.xaml.cs`）、多成员独立凭据与订阅/分享码交付导入弹窗（`MemberDialogs.cs`）、签名双源智能更新弹窗（`UpdateDialog.cs`）、三标签热更新规则页、原生应用图标与已安装应用扫描、旧版缓存清理卡片、实时吞吐曲线、局域网直通状态条与脱敏诊断预览 |
| `src/Xingzhou.Core/` | 双出口并行模型与防风控异常门控（`PrimaryExitAlertGate`）、多服务器坐标加密存储（`ServerTargetStore`）、零落盘一次性内存管道密码转密钥与防锁死加固（`SshBootstrap.cs`）、物理网卡直连 `:443` TLS 指纹探测（`PortReachabilityProbe.cs`）、零信任签名更新器（`Updater.cs`）、托管订阅与分享码（`Subscription.cs`）、旧缓存清理器（`StorageCleaner.cs`）、配置与通用规则包（`xingzhou-rules/v1`）解析校验、DPAPI 加密存储、四组件校验、SSH 部署与自动规则继承编排、Broker 热重载与跨协议容灾编排、遥测与脱敏报告 |
| `engine/` | 四协议 Go 内核（`wg` / `awg` / `tcp` / `tls`）、精确上/下行流量计数、五态探活与 `XINGZHOU_TELEM_PIPE` 只读遥测 IPC |
| `engine/internal/tdtls/` | TD-TLS-1 AnyTLS 线协议、uTLS 预热会话池、服务端中继、ECDSA 凭据生成与零子进程 BBR/fq 遥测 |
| `engine/cmd/xz-server/` | Linux 双架构（`amd64`/`arm64`）单程序托管服务端，覆盖 AnyTLS 与 WG/AWG 全生命周期 |
| `browser/` | Chromium Manifest V3 浏览器扩展源码（仅传递当前标签域名与关联 ID，绝不扫描浏览历史） |
| `tests/` | 1,100+ 项 .NET 核心/多成员管理/更新器/容灾/句柄回归测试、Go 四引擎与服务端测试、Node 浏览器测试与 UI 自动化烟雾测试 |
| `scripts/` | 离线构建、确定性打包、DPAPI 离线 ECDSA P-256 签名（`Sign-Release.ps1`）、源码安全审查与第三方声明生成 |
| `.github/workflows/` | GitHub Actions 自动化审计、测试与可复现构建工作流 |

---

## 开源许可、隐私与代码签名

- **开源协议**：本项目以 **[GNU General Public License v3.0 (GPL-3.0)](LICENSE)** 全面开源，第三方组件声明与 Wintun 许可见 [组件与许可](docs/DEPENDENCIES.md)。
- **隐私政策与代码签名状态**：详见 [隐私政策与代码签名说明](docs/PRIVACY.md)。本程序不会向任何其他网络系统传输任何信息，除非由用户明确请求。Windows Authenticode 开源代码签名**正在准备获取中**；当前发行包通过公开 GitHub Actions 可复现构建、`SHA256SUMS` 与客户端内嵌 ECDSA P-256 离线签名更新校验保证完整性。
- **安全与隐私边界**：反馈问题时请优先使用软件首页「脱敏诊断报告」并核对无敏感信息后再提交；请勿将个人 `.conf`、`tls-nodes.json`、私钥或完整抓包提交至 Issue/PR。
- **支持项目**：行舟 Connect 坚持完全免费、开源、无广告、无遥测上报。如果这个工具帮你省下了大量折腾时间、保住了重要账号或调试环境，欢迎点一颗 **Star**、提交 Issue/PR，或将它分享给身边同样需要纯净自建工具的朋友！
