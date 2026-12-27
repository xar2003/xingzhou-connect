# 行舟 Connect

面向个人自建服务器的 Windows 网络客户端与 Linux 网关。支持 **AnyTLS (TD-TLS-1 · BBR 会话池)**、**WireGuard**、**AmneziaWG**、可选的 **SSH 纯 TCP** 四种协议内核，具备 **ECDSA P-256 离线签名双源智能更新（连接感知自动路由 + 原子自替换与失败回滚）**、**AnyTLS 客户端图形化一键 SSH 部署与全程零明文落盘安全交付**、连接中零 UAC 分流规则热更新、运行中应用即时分流、首页实时吞吐曲线、跨协议主备容灾、端云分层遥测与本地脱敏诊断预览。

![行舟 Connect 首页](docs/images/home.png)

[Windows 快速开始](START.md) · [服务器部署](docs/SERVER.md) · [构建与验收](docs/TESTING.md) · [组件与许可](docs/DEPENDENCIES.md)

## 快速体验

当前版本为 **0.6.0**（新增 **ECDSA P-256 离线签名双源智能更新系统**：每日自动检查一次、绝不自动下载或强制重启、连接感知双源智能路由、支持默认国内镜像与自定义社区 HTTPS 镜像及一键「恢复默认」、原子自替换与自动回滚，并附带 DPAPI 密封的离线发布签名脚本 `scripts/Sign-Release.ps1`）。

- **签名双源智能更新（0.6.0 核心能力）**：左下角版本号旁新增「检查更新」入口。后台**每天自动检查一次**（离线静默忽略，绝不自动下载、不打断已建立的隧道、不弹打扰窗口），发现经内嵌 ECDSA P-256 公钥验真通过的新版时变为绿色徽标「发现新版 x.y.z」。**连接感知智能路由**：已连接行舟时优先走 **GitHub Releases**、失败自动回退国内/自定义镜像；未连接行舟时优先走**国内镜像**（默认 `https://dl.xiao.uno/xingzhou/`）、失败自动回退 GitHub Releases。支持在更新设置中自由修改为任意社区 HTTPS 镜像（或留空仅用 GitHub）并支持一键**「恢复默认」**——所有更新源均强制执行 ECDSA P-256 签名 + ZIP SHA-256 + `SHA256SUMS` + 新版 `--verify-packages` 脱机自检，无需信任镜像站本身；用户确认后安全断连、原子自替换并保留全部 DPAPI 节点与分流规则，替换失败自动回滚。
- **零门槛一键部署 AnyTLS 服务器（0.5.0+ 核心能力）**：打开「服务器部署」（默认选中 **AnyTLS (TD-TLS-1 · BBR)**），只需填写服务器 IPv4、SSH 账号、免密私钥与 `known_hosts`（默认 TCP 443、伪装域名 `node-01.xingzhou.internal`、遥测网卡自动识别），点「检查服务器」自动识别 ARM64 / x86-64 与内核 BBR 状态，点「部署并导入」即全自动上传内置 `xz-server 0.6.0`、生成独立 ECDSA 证书与 PSK、配置受限 `xingzhou-tls.service`，并通过加密 SSH 通道在内存中直接拉回凭据、附带常用分流预设并写入本机 Windows DPAPI 保险库，随即销毁服务端待交付副本——**全程零明文落盘**，并支持同页一键测试出口、更新服务（保留原证书与 PSK，客户端零重配）、重启、回滚与安全卸载。
- **已有 AnyTLS (`1.8.0` / `0.5.x` / `0.6.x`) 节点配置**：在首页或「服务器部署」点击「导入 tls-nodes.json」（或直接拖入窗口），一键加密保存全部节点（证书 SHA-256 钉扎与 PSK 仅存 Windows DPAPI 加密库），首次导入自动附带常用直连与浏览器按网站预设，已有规则时自动沿用。
- **跨设备迁移或备份分流规则**：在「分流规则」页使用纯通用版「导出规则 / 导入规则」（`xingzhou-rules/v1`，仅含默认出口、浏览器询问开关与应用/网站规则，绝不含节点地址、端口或密钥），支持合并或完整替换，并可一键「同步到全部节点」。
- **已有 WireGuard / AmneziaWG 配置**：把 `.conf` 拖进窗口，确认服务器、端口和网卡，点「离线检查」后保存（支持双栈 `.conf` 兼容导入、私网 DNS 提示与分流规则继承），也可在「服务器部署」一键安装、原地升级（兼容 `0.1.0-preview.3` / `0.3.0` / `0.4.0` / `0.4.1` / `0.5.0` / `0.5.1`）、回滚与卸载。

![签名双源智能更新示例](docs/images/update.png)

![AnyTLS 一键部署示例](docs/images/server-tls.png)

![私网 WireGuard 部署与维护示例](docs/images/server-lan.png)

可用独立的[接管验收工具](docs/TAKEOVER.md)检查临时网卡、应用和网站规则、托盘连续性及退出恢复。该工具与日常客户端分开发行。

| 功能 | 0.6.0 行为 |
| --- | --- |
| 签名双源智能更新 | 后台每 24 小时静默检查一次（绝不自动下载或强制重启），侧边栏展示绿色「发现新版 x.y.z」提示；支持**连接感知智能路由**（已连接行舟优先 GitHub Releases → 回退国内/自定义镜像；未连接优先国内镜像 `https://dl.xiao.uno/xingzhou/` → 回退 GitHub），支持自由编辑任意社区 HTTPS 镜像与一键「恢复默认」。强制通过内嵌 ECDSA P-256 公钥验签 `latest.json` + `latest.json.sig`、校验 ZIP SHA-256 与全量 `SHA256SUMS` 并执行新版 `--verify-packages` 脱机自检；确认后原子替换并自动回滚（只读目录打开已验签目录手动替换），保留全部节点与分流规则。维护者使用 `scripts/Sign-Release.ps1`（DPAPI 密封私钥）离线签名发布。 |
| AnyTLS 图形化一键部署 | 「服务器部署」默认引导至 **AnyTLS (TD-TLS-1 · BBR)**，一键完成 SSH 架构/BBR 检测、`xz-server 0.6.0` 托管安装、内存级 `tls-nodes.json` 安全拉回与 DPAPI 加密入库（全程零明文落盘，确认回执后立即删除服务端副本）；同页支持测试出口、取回中断交付、原地升级（保留证书/PSK，客户端免重配）、重启、回滚与隔离卸载（绝不触碰 SSH 22 或 WG/AWG）。 |
| 分流规则体验 | 三标签极简界面（「应用分流」「网站分流」「运行中应用」）、原生 Windows 应用图标与友好显示名、可选「包含本机已安装应用」扫描（`F5`）、行内彩色出口下拉框、网站行内「含子域名」切换、实时搜索（`Ctrl+F`）、快速添加（`Ctrl+N`）、多步撤销（`Ctrl+Z`）、常用预设、纯通用版「导出规则 / 导入规则」（`xingzhou-rules/v1`）与「同步到全部节点」。 |
| 零 UAC 热更新与长时稳定 | 已连接状态下可随时编辑分流规则，点击「保存并热应用」通过已提权 Broker 原位热重载内核并同步更新备用通道锁定策略，不中断连接、不弹二次 UAC；新策略校验失败自动回滚保活。延续 Win32 令牌句柄泄漏修复，保障长时连接稳定。 |
| 实时吞吐与网卡直通 | 首页「实时速率」60 次采样曲线与「网卡与局域网直通」状态条，直观看见主上网口、次级/调试网卡原生直通与隧道 DNS 模式。 |
| 四协议内核 | 独立编译与 SHA-256 清单核验的 `xz-tls`（AnyTLS · TD-TLS-1）、`xz-wg`、`xz-awg`、`xz-tcp` 四套组件，按需解压。 |
| 跨协议容灾 | 可为节点绑定不同协议的备用节点；30s/5s 五态探活、无 TUN 预检、切后回执核验、全会话锁定主节点分流策略、有界应急重试（60s→120s→300s）、切换与回退双失败明确上报 `FAULT`（0 存活通道）。 |
| 分层遥测与脱敏诊断 | 独立只读命名管道 `XINGZHOU_TELEM_PIPE`，首页原位展示端侧会话池、云侧 BBR 指标与三态服务端核对（`已匹配` / `版本不匹配` / `未核实`）；本地生成并预览脱敏诊断报告，绝不自动上传。 |
| 服务端 | 单程序 `xz-server` `0.6.0` 同时提供完整的 AnyTLS 托管生命周期（`status-tls` / `plan-tls` / `install-tls` / `claim-tls` / `ack-tls` / `restart-tls` / `upgrade-tls` / `rollback-tls` / `uninstall-tls` / `verify-tls`，独立 `xingzhou-tls.service`，含 BBR 遥测与主动探测伪装）与 WG/AWG 用户态网关（兼容 `0.1.0-preview.3` / `0.3.0` / `0.4.0` / `0.4.1` / `0.5.0` / `0.5.1` 升级与回滚）。 |

![连接协议与节点配置](docs/images/node.png)

## 从源码构建

在 Windows x64 安装 PowerShell 7、Go 1.27、.NET 10 SDK 和 Node.js 22 或更高版本。首次构建需要拉取锁定的依赖，离线缓存就绪后可加 `-Offline`。

```powershell
pwsh -NoProfile -File ./scripts/Review-Source.ps1
pwsh -NoProfile -File ./scripts/Build.ps1 -Offline
```

输出位于 `artifacts/`：主程序在 `artifacts/desktop/Xingzhou.Connect.exe`，四个独立协议组件 ZIP 在 `artifacts/packages/`，两个架构的 Linux 服务端在 `artifacts/server/`，离线界面预览在 `artifacts/preview/`，发行包在 `artifacts/Xingzhou-Connect-0.6.0.zip`（附 `.sha256` 与 `SHA256SUMS`）。构建时自动运行全部离线测试（Go 四引擎与服务端测试、Node 浏览器测试、`Xingzhou.Tests`、`ServiceUi --controls`、`--verify-packages`、`--render`），无需启用 Windows VPN 或连接真实服务器。

维护者离线签发更新清单（首次使用 `-GenerateKey` 在 `%LOCALAPPDATA%\XingzhouReleaseKeys\` 生成 DPAPI 密封的 ECDSA P-256 私钥，私钥绝不落盘明文且不打印）：

```powershell
pwsh -NoProfile -File ./scripts/Sign-Release.ps1 -Archive ./artifacts/Xingzhou-Connect-0.6.0.zip -MinClientVersion 0.6.0 -Notes "发布说明条目"
```

输出 `artifacts/update/latest.json` 与 `artifacts/update/latest.json.sig`，与 `Xingzhou-Connect-0.6.0.zip` 一并上传至 GitHub Releases 与国内静态 HTTPS 镜像目录（如默认镜像或社区 Caddy/Nginx 静态目录）即可。

## 项目目录

| 路径 | 职责 |
| --- | --- |
| `src/Xingzhou.Desktop/` | WPF 窗口、签名双源智能更新对话框（`UpdateDialog.cs`）与每日静默检查、AnyTLS / WG / AWG 一键 SSH 部署与生命周期管理页、三标签热更新规则页、原生应用图标/已安装应用扫描、首页实时吞吐曲线与局域网直通条、四协议编辑器、`tls-nodes.json` 与 `xingzhou-rules/v1` 导入/导出、端云遥测与脱敏诊断预览 |
| `src/Xingzhou.Core/` | 签名双源更新器（`Updater.cs`：ECDSA P-256 验签、连接感知双源路由、安全解压与 `SHA256SUMS` 校验、原子自替换与失败回滚）、配置解析、规则预设、通用版规则包（`xingzhou-rules/v1`）导出与严格导入、规则校验、DPAPI 加密存储、四组件校验、AnyTLS / WG / AWG 统一 SSH 部署与零明文入库编排、Broker 热重载与容灾会话编排、解耦遥测客户端与脱敏诊断报告 |
| `engine/` | 四种协议的 Go 内核（`wg` / `awg` / `tcp` / `tls`）、连接统计（含精确上/下行计数）、五态探活与 `XINGZHOU_TELEM_PIPE` 只读遥测 IPC |
| `engine/internal/tdtls/` | TD-TLS-1 AnyTLS 线协议、uTLS 预热会话池、服务端中继、ECDSA 凭据生成与零子进程 BBR/fq 遥测 |
| `engine/cmd/xz-server/` | Linux 单节点 AnyTLS 托管服务（`status-tls` / `plan-tls` / `install-tls` / `claim-tls` / `ack-tls` / `restart-tls` / `upgrade-tls` / `rollback-tls` / `uninstall-tls` / `verify-tls`）与 WG/AWG 托管网关（含 `0.1.0-preview.3` / `0.3.0` / `0.4.0` / `0.4.1` / `0.5.0` / `0.5.1` 升级兼容） |
| `engine/internal/gateway/` | 用户态 IPv4 TCP、UDP 转发、双向写超时回收与公网访问边界 |
| `browser/` | 浏览器扩展源码及小舟图标 |
| `tests/` | Windows 核心/签名双源更新与原子回滚/AnyTLS 部署流程/规则预设/通用版规则包/Win32 句柄回归/热重载/容灾/遥测/脱敏/浏览器集成与局域网验证 |
| `scripts/` | 离线构建、打包、DPAPI 离线 ECDSA P-256 发布签名（`Sign-Release.ps1`）、源码安全检查与第三方声明生成 |

## 版本边界与实机验证说明

节点使用单个 IPv4 对端；纯 TCP 不承载节点 UDP，AnyTLS / WireGuard / AmneziaWG 均支持 TCP 与 UDP 转发。历史 `0.1.0-preview.2` / `0.1.0-preview.3` 的独立实机验收记录完整保留在 [测试记录](docs/TESTING.md)。`0.5.0` 的 AnyTLS 客户端一键 SSH 部署/升级/回滚/卸载实机验证、实机连接热更新、长时运行句柄稳定性、吞吐曲线实测、跨协议自动切备/回切与真实 Chrome/Edge 扩展端到端联调需在独立实机环境逐项复核，离线测试不替代实机验收。

处理问题时请使用首页「脱敏诊断报告」预览确认无敏感信息后再提供。不要把 `.conf`、`tls-nodes.json`、个人导出的规则文件、登录凭据、加密配置、设备清单、完整日志或个人发布包提交到源码仓库。

项目自身许可待维护者确定。第三方许可和发布注意事项见 [组件与许可](docs/DEPENDENCIES.md)。
