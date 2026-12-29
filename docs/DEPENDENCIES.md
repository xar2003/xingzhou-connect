# 组件来源和安全边界

行舟 Connect 是一个独立构建的集成项目。请核对本地源码中的 `engine/go.mod` 和 `engine/go.sum`。构建过程调用 `go mod verify`，发行目录内的 `THIRD-PARTY-NOTICES.txt` 从各程序真实链接的模块中生成，附有声明、版本和摘要。

| 组件 | 用途与来源 |
| --- | --- |
| WPF 与 .NET 10 | [Windows 桌面运行时](https://dotnet.microsoft.com/en-us/download/dotnet/10.0) 由系统提供。随包提供的 EXE 仅面向 Windows x64。 |
| sing-box 与 sing-tun | [sing-box](https://github.com/SagerNet/sing-box) 提供网络栈、DNS、路由与协议组件。构建固定使用 v1.14.10。仓库保留 [GPL 第 3 版](https://www.gnu.org/licenses/gpl-3.0.html) 的副本供依赖许可核对。 |
| `geosite-cn` 离线域名集 | 内置 `engine/data/geosite-cn.srs`（约 60 KB 紧凑二进制规则树，覆盖 50,000+ 国内域名及火山引擎、阿里云、腾讯云、华为云、飞书等 CDN）。来源为 [SagerNet/sing-geosite](https://github.com/SagerNet/sing-geosite) / [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community)（MIT 与 GPL-3.0），构建期校验 SHA-256，运行时零联网下载。 |
| WireGuard、AmneziaWG 与 AnyTLS | [WireGuard](https://www.wireguard.com/) 的客户端实现来自 sing-box 的 WireGuard 端点与对应 Go 库；AmneziaWG 及用户态网关使用 [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go)；AnyTLS (`TD-TLS-1`) 传输使用内置 `engine/internal/tdtls` 与 uTLS 会话池。 |
| Wintun | Windows 驱动由 sing-tun 嵌入。对照 [Wintun 官网 0.14.1](https://www.wintun.net/) 压缩包和其中的 amd64 DLL 核验。对应的预编译文件许可随发行目录提供。 |
| 浏览器 | 使用 Chromium 的 [Native Messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging) 和 Manifest V3 会话规则。没有外部网页脚本或远程托管代码。 |

## 文件与权限

- 桌面端不自动连接，不修改其他 VPN 客户端。只有用户请求连接时才会启动独立的管理员进程。管理员进程重新读取当前节点，核对进程身份、节点摘要和组件哈希。标准输入传递节点数据，命令行不放私钥。
- 节点文件采用 Windows [DPAPI](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.protecteddata) 的 CurrentUser 范围。它不能隔离同一账号下的恶意程序。原始配置和 SSH 私钥仍由使用者保护。
- 普通状态下不会扫描浏览记录。新网页询问仅在用户登记本机接口、加载扩展、连接节点、设置浏览器按网站分流且启用询问后工作。网站选择会写入本机加密规则。
- 出口验证使用节点 DNS 解析并检查 `www.microsoft.com` 的 HTTPS 证书。首选目标未通过时再试 `www.apple.com`。实验命令会分别验证两站。未发送账号、Cookie、网页内容或 HTTP 请求。
- 用户态服务器配置包含服务器私钥和预共享密钥。管理文件由 root 持有，服务以动态用户从 systemd 领取运行所需凭据。配对交付前存在仅 root 可读的临时客户端副本，Windows 回读确认后移除。不要把密钥、配置、缓存和抓包内容带入源码仓库。
- 部署页通过 Windows 系统 OpenSSH 使用指定的本机 SSH 私钥和已核实的主机公钥记录。校验本机内置程序与上传程序的 SHA-256 后执行管理命令。安装、维护会以 root 权限操作行舟专属路径。请仅使用自己信任的发行包和目标主机。
- `0.8.0+` 成员专属订阅（`xingzhou://sub?...`）复用既有 `:443` 端口并以 `XZS1` 认证与钉扎证书 SHA-256 指纹校验，非中继最小权限仅返回当前成员配置，吊销同时切断隧道与订阅；刷新订阅严格保留本地分流规则，不上传本地规则或诊断信息。
- 客户端启动后会自动清理旧版本哈希 `engines/*.exe` 与过期更新暂存/备份缓存，并在「协议组件」页提供手动扫描与清理入口。
- 公网 IPv6、受限窄网段导入、服务器常驻自动升级和代码签名发行不在本版范围内。Windows Authenticode 开源代码签名**正在准备获取中**。跨协议容灾与回切遵循有界预检、锁定会话策略和明确故障报告原则；未核实（`Unverified`）的服务端版本绝不触发卸载或重装。

## 开源许可与重新分发

行舟 Connect 本项目采用 **[GNU General Public License v3.0 (GPL-3.0)](../LICENSE)** 开源发布，与所集成的 `sing-box` 许可保持一致。重新分发源码或二进制发行包时，请遵循 GPL-3.0 条款，并完整保留发行包内的 `THIRD-PARTY-NOTICES.txt` 以及随附的 `Wintun` 预编译文件许可。`third_party/` 目录中的第三方许可文本仅适用于对应组件。
