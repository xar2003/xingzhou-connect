# 行舟 Connect

面向个人自建服务器的 Windows 网络客户端与 Linux 网关。支持 **AnyTLS (TD-TLS-1 · BBR 会话池)**、**WireGuard**、**AmneziaWG**、可选的 **SSH 纯 TCP** 四种协议内核，具备按应用和网站分流、跨协议主备容灾、端云分层遥测与本地脱敏诊断预览。

![行舟 Connect 首页](docs/images/home.png)

[Windows 快速开始](START.md) · [服务器部署](docs/SERVER.md) · [构建与验收](docs/TESTING.md) · [组件与许可](docs/DEPENDENCIES.md)

## 快速体验

当前版本为 **0.3.0**。

- **已有 AnyTLS (`1.8.0` / `0.3.0`) 节点配置**：点击「导入 tls-nodes.json」或直接拖入窗口，一键加密保存全部节点（证书 SHA-256 钉扎与 PSK 仅存 Windows DPAPI 加密库）。
- **已有 WireGuard / AmneziaWG 配置**：把 `.conf` 拖进窗口，确认服务器、端口和网卡，点「离线检查」后保存（支持双栈 `.conf` 兼容导入与私网 DNS 提示）。
- **一键部署 Linux 网关**：打开「服务器部署」，内置 `xz-server` `0.3.0`（ARM64 与 x86-64）同时支持 WireGuard / AmneziaWG 托管网关（含从 `0.1.0-preview.3` 原地升级、回滚与重启）以及独立隔离的 `AnyTLS (TD-TLS-1)` 服务（`gen-tls-config` / `install-tls` / `verify-tls` / `rollback-tls`）。

![服务器部署示例](docs/images/server-lan.png)

可用独立的[接管验收工具](docs/TAKEOVER.md)检查临时网卡、应用和网站规则、托盘连续性及退出恢复。该工具与日常客户端分开发行。

| 功能 | 0.3.0 行为 |
| --- | --- |
| 四协议内核 | 独立编译与 SHA-256 清单核验的 `xz-tls`（AnyTLS · TD-TLS-1）、`xz-wg`、`xz-awg`、`xz-tcp` 四套组件，按需解压。 |
| 跨协议容灾 | 可为节点绑定不同协议的备用节点；30s/5s 五态探活、无 TUN 预检、切后回执核验、全会话锁定主节点分流策略、有界应急重试（60s→120s→300s）、切换与回退双失败明确上报 `FAULT`（0 存活通道）。 |
| 分层遥测 | 独立只读命名管道 `XINGZHOU_TELEM_PIPE`，首页原位展示端侧会话池、云侧 BBR 指标与三态服务端核对（`已匹配` / `版本不匹配` / `未核实`）；与转发和容灾严格解耦。 |
| 脱敏诊断 | 本地生成并预览脱敏报告（零 IP / 域名 / SNI / 密钥 / PSK / 路径 / 用户名），支持手动复制或保存，绝不自动上传；白名单结构化健康日志轮转。 |
| 分流与浏览器 | 应用支持节点、直连、阻止、按网站；动态网站规则须获当前内核代次 `APPLIED` 回执才落盘，冲突或满额明确拒绝。 |
| 服务端 | 单程序 `xz-server` 支持 WG/AWG 用户态网关（兼容 `0.1.0-preview.3` `LimitNOFILE=4096` 升级与回滚）及独立 `xingzhou-tls.service`（TD-TLS-1 + BBR 遥测 + 主动探测伪装）。 |

![连接协议与节点配置](docs/images/node.png)

## 从源码构建

在 Windows x64 安装 PowerShell 7、Go 1.27、.NET 10 SDK 和 Node.js 22 或更高版本。首次构建需要拉取锁定的依赖，离线缓存就绪后可加 `-Offline`。

```powershell
pwsh -NoProfile -File ./scripts/Review-Source.ps1
pwsh -NoProfile -File ./scripts/Build.ps1 -Offline
```

输出位于 `artifacts/`：主程序在 `artifacts/desktop/Xingzhou.Connect.exe`，四个独立协议组件 ZIP 在 `artifacts/packages/`，两个架构的 Linux 服务端在 `artifacts/server/`，离线界面预览在 `artifacts/preview/`，发行包在 `artifacts/Xingzhou-Connect-0.3.0.zip`（附 `.sha256` 与 `SHA256SUMS`）。构建时自动运行全部离线测试（Go 四引擎与服务端测试、Node 浏览器测试、`Xingzhou.Tests`、`ServiceUi --controls`、`--verify-packages`、`--render`），无需启用 Windows VPN 或连接真实服务器。

## 项目目录

| 路径 | 职责 |
| --- | --- |
| `src/Xingzhou.Desktop/` | WPF 窗口、四协议编辑器、`tls-nodes.json` 导入、端云遥测条、本地脱敏诊断预览、托盘告警与服务器管理 |
| `src/Xingzhou.Core/` | 配置解析、规则校验、DPAPI 加密存储、四组件校验、Broker 会话编排、容灾监督器、解耦遥测客户端与脱敏诊断报告 |
| `engine/` | 四种协议的 Go 内核（`wg` / `awg` / `tcp` / `tls`）、连接统计、五态探活与 `XINGZHOU_TELEM_PIPE` 只读遥测 IPC |
| `engine/internal/tdtls/` | TD-TLS-1 AnyTLS 线协议、uTLS 预热会话池、服务端中继、ECDSA 凭据生成与零子进程 BBR/fq 遥测 |
| `engine/cmd/xz-server/` | Linux 单节点 WG/AWG 托管网关（含 `0.1.0-preview.3` 升级兼容）与 AnyTLS 托管服务（`gen-tls-config` / `install-tls` / `verify-tls` / `rollback-tls`） |
| `engine/internal/gateway/` | 用户态 IPv4 TCP、UDP 转发、双向写超时回收与公网访问边界 |
| `browser/` | 浏览器扩展源码及小舟图标 |
| `tests/` | Windows 核心/容灾/遥测/脱敏/浏览器集成与局域网验证 |
| `scripts/` | 离线构建、打包、源码安全检查与第三方声明生成 |

## 版本边界与实机验证说明

节点使用单个 IPv4 对端；纯 TCP 不承载节点 UDP，AnyTLS / WireGuard / AmneziaWG 均支持 TCP 与 UDP 转发。历史 `0.1.0-preview.2` / `0.1.0-preview.3` 的独立实机验收记录完整保留在 [测试记录](docs/TESTING.md)。`0.3.0` 新增的 AnyTLS 东京公网联调、跨协议自动切备/回切实机验证、真实 Chrome/Edge 扩展端到端联调与 x86-64 Linux 实机升级回滚需在独立实机环境逐项复核，离线测试不替代实机验收。

处理问题时请使用首页「脱敏诊断报告」预览确认无敏感信息后再提供。不要把 `.conf`、`tls-nodes.json`、登录凭据、加密配置、设备清单、完整日志或个人发布包提交到源码仓库。

项目自身许可待维护者确定。第三方许可和发布注意事项见 [组件与许可](docs/DEPENDENCIES.md)。
