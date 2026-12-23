# 行舟 Connect

面向个人自建服务器的 Windows 网络客户端与 Linux 网关。支持 WireGuard、AmneziaWG、可选的 SSH 纯 TCP 连接，以及按应用和网站分流。

![行舟 Connect 首页](docs/images/home.png)

[Windows 快速开始](START.md) · [服务器部署](docs/SERVER.md) · [构建与验收](docs/TESTING.md) · [组件与许可](docs/DEPENDENCIES.md)

## 快速体验

当前为 **0.1.0-preview.3**。已有客户端配置时，把 `.conf` 拖进窗口，确认服务器、端口和网卡，点「离线检查」后保存。默认仅准备所选内核。没有服务器配置时，在「服务器部署」填写主机与 SSH 信息。点「检查服务器」核对主机，再点「部署并导入」。

新版内置 Linux ARM64 与 x86-64 程序，支持一键安装、开机启动、重启、更新、回滚和卸载。私网部署可独立验证收发与出口，首次交付中断后可取回配对。

![服务器部署示例](docs/images/server-lan.png)

可用独立的[接管验收工具](docs/TAKEOVER.md)检查临时网卡、应用和网站规则、托盘连续性及退出恢复。该工具与日常客户端分开发行。

| 功能 | 当前行为 |
| --- | --- |
| 节点 | 多节点独立存储，每个节点选择一种协议，手动切换。 |
| 协议组件 | 支持离线自动准备、手选同版组件、识别原厂安装路径、导入配置或手填。 |
| 分流 | 应用可选节点、直连、阻止、按网站。网站支持精确域名和包含子域名。 |
| 浏览器 | 可选本机通信接口和 Chromium 扩展，按浏览器分别控制首次访问询问。 |
| 服务端 | 单对端、IPv4 的用户态网关，基于 systemd 管理，核对程序、进程、运行权限、自启与监听归属。 |
| 诊断 | 分开检查配置、隧道内收发、DNS 和公网 TLS。检测失败时保留已有连接。 |

![连接协议与节点配置](docs/images/node.png)

## 从源码构建

在 Windows x64 安装 PowerShell 7、Go 1.27、.NET 10 SDK 和 Node.js 22 或更高版本。首次构建需要拉取锁定的依赖，实际工具链版本见 [验收记录](docs/TESTING.md)。

```powershell
pwsh -NoProfile -File ./scripts/Review-Source.ps1
pwsh -NoProfile -File ./scripts/Build.ps1
```

依赖已缓存时可加 `-Offline`。输出位于 `artifacts/`。主程序在发布目录内，独立组件 ZIP 在 `artifacts/packages/`，Linux 服务端在 `artifacts/server/`，离线界面预览在 `artifacts/preview/`。构建时自动运行离线测试，无需启用 Windows VPN 或连接真实服务器。真实主机验收单独执行。

## 项目目录

| 路径 | 职责 |
| --- | --- |
| `src/Xingzhou.Desktop/` | WPF 窗口、托盘、导入向导、浏览器接口与服务器管理 |
| `src/Xingzhou.Core/` | 配置解析、规则校验、Windows 加密存储、组件校验与连接会话 |
| `engine/` | 三种协议的 Go 内核，使用内置类型化配置，进程间只传结构化数据 |
| `engine/cmd/xz-server/` | Linux 单节点安装、升级、回滚、卸载与运行入口 |
| `engine/internal/gateway/` | 用户态 IPv4 TCP、UDP 转发与访问边界 |
| `browser/` | 浏览器扩展源码及小舟图标 |
| `tests/` | Windows 集成、浏览器模拟与局域网验证 |
| `scripts/` | 构建、打包、源码检查与第三方声明生成 |

## 预览版边界

节点使用单个 IPv4 对端，纯 TCP 不承载节点 UDP。三种模式按节点分别启用。本版本没有自动协议回切。独立 Windows 测试机已通过 WireGuard 和 AmneziaWG 的离线接管、系统解析与正常退出恢复。ARM64 Linux 已实测正式安装、系统重启自启、故障恢复、版本切换和卸载。x86-64 实机、公网服务器联调和通用版实际浏览器扩展仍需另测，详见[测试记录](docs/TESTING.md)。

处理问题时请提供版本、协议、失败阶段和已脱敏的错误信息。不要把 .conf、登录凭据、加密配置、设备清单、完整日志或个人发布包提交到源码仓库。

项目自身许可待维护者确定。第三方许可和发布注意事项见 [组件与许可](docs/DEPENDENCIES.md)。
