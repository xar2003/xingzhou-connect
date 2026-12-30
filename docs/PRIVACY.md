# Privacy Policy & Code Signing Policy

**English** | [中文说明](#隐私政策与代码签名说明中文)

## Privacy Policy

**This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.**

Specifically:

- **Zero analytics, tracking, or telemetry uploads**: Xingzhou Connect does not collect, log, sell, or transmit usage analytics, browsing history, DNS queries, connection destinations, device identifiers, or crash dumps to the author or any third party.
- **User-controlled connections only**: Network tunnels are established solely to the user's own self-hosted servers explicitly configured by the user. All connection credentials, private keys, certificates, and pre-shared keys are stored locally using Windows DPAPI (`CurrentUser` scope) and are never uploaded.
- **Zero-disk-persistence SSH bootstrap, saved server targets & physical-uplink port checks (`0.9.0+` / `0.9.5`)**: In the guided server deployment wizard, an optional one-time initial SSH password is accepted only in a WPF `PasswordBox`, transmitted strictly in RAM over an ACL-protected one-shot Windows Named Pipe (`XINGZHOU_ASKPASS_PIPE`) to local OpenSSH only after explicit user TOFU host-fingerprint confirmation, and immediately zeroed in memory (`CryptographicOperations.ZeroMemory`) — never written to disk, logs, or external services. Generated Ed25519 keys and non-secret saved server management coordinates (`ssh/targets.vault`, DPAPI `CurrentUser` encrypted, containing strictly local file paths and coordinates — zero passwords, zero private key contents, zero PSKs) are stored locally under `%LOCALAPPDATA%\XingzhouConnect\ssh` with current-user-restricted ACLs. Pre-/post-deploy port reachability probes connect exclusively to the user's own specified server IPv4 and port over the local physical network adapter.
- **Local-only diagnostics**: Client/server BBR telemetry (`XINGZHOU_TELEM_PIPE`, including dual-exit primary & secondary summaries) and diagnostic reports are generated strictly locally for on-screen review and manual export; they are never transmitted automatically.
- **Browser extension scope**: The optional Chromium Manifest V3 extension only sends the active tab's domain, a temporary correlation ID, and (in dual-exit mode) the user's selected exit choice (`proxy` / `secondary` / `direct`) to the local desktop application over Windows Native Messaging when the user explicitly enables browser per-site rules and connects a session. It never reads or transmits browsing history, cookies, or page contents, and retains minimal permissions (`nativeMessaging`, `declarativeNetRequestWithHostAccess`).
- **Optional update checks**: When enabled (and controllable via the checkbox in the Software Update dialog), the client checks at most once every 24 hours for signed `latest.json` and `latest.json.sig` release manifests from GitHub Releases and/or the user-configured HTTPS mirror (`https://dl.xiao.uno/xingzhou/` by default). Update requests use a generic User-Agent (`Xingzhou-Connect-Updater`), send no cookies, no account or device identifiers, and never download or install updates without explicit user confirmation.

## Code Signing & Integrity Verification Status

Windows Authenticode code signing is **planned (not yet active)**; we plan to obtain open-source code signing (for example via SignPath Foundation) once the project reaches the required public community visibility. Until then, Windows SmartScreen may display an unrecognized-app warning on first run, which is expected for unsigned open-source binaries.

In the meantime, release integrity is transparently verifiable through:

- **Maintainer / Release Approval**:
  - Committer, Reviewer, and Release Approver: [@xar2003](https://github.com/xar2003) (project owner, GitHub account protected with MFA).
- **Reproducible CI Verification**:
  - Every commit and release tag is built transparently from this public repository using [GitHub Actions](https://github.com/xar2003/xingzhou-connect/actions/workflows/build.yml) (`windows-latest`), running source-security audits and automated unit/UI tests alongside published `SHA256SUMS`.
- **Cryptographic Update Verification**:
  - Release update manifests (`latest.json`) are signed offline using ECDSA P-256 (`latest.json.sig`) and verified against the pinned public key embedded in the client prior to download and atomic installation.

---

## 隐私政策与代码签名状态（中文）

**本程序不会向任何其他网络系统传输任何信息，除非由用户或安装、操作本程序的人员明确请求。**

- **零统计、零追踪、零后台上报**：行舟 Connect 不收集也不上传任何使用统计、浏览记录、DNS 查询、连接目标、设备指纹或崩溃转储。
- **凭据仅存本机加密库、零落盘密码转密钥与多服务器快捷记录（`0.9.0+` / `0.9.5`）**：所有节点地址、私钥、证书与预共享密钥均仅保存在本机 Windows DPAPI（`CurrentUser`）加密存储中；遥测（含双出口主/副遥测）与脱敏诊断报告均仅在本地生成预览，绝不自动上传。新手部署向导中输入的一次性初始 SSH 密码仅在用户显式确认服务器 TOFU 主机指纹后，通过当前用户 ACL 保护的一次性内存命名管道（`XINGZHOU_ASKPASS_PIPE`）单次传给本机 OpenSSH，用完立即 `ZeroMemory` 销毁，绝不落盘、绝不写日志；生成的专属 Ed25519 密钥与多服务器快捷切换记录（`ssh/targets.vault`，DPAPI 加密，仅保存非敏感坐标与本机文件路径，零密码零私钥正文）仅存本机受保护的 `%LOCALAPPDATA%\XingzhouConnect\ssh` 目录；部署前后端口连通性校验仅探测用户本人填写的服务器 IPv4 与端口。
- **可选的更新检查**：勾选每日更新检查后，客户端每 24 小时最多向 GitHub Releases 或用户配置的 HTTPS 镜像请求一次公开签名清单（不带 Cookie、不带设备或账号标识），绝不自动下载或静默安装；用户可随时关闭或更换镜像源。
- **代码签名状态**：Windows Authenticode 开源代码签名**正在准备获取中**（待项目达到开源签名基金会的社区知名度要求后将接入自动签名）。在此之前，首次运行若出现 Windows SmartScreen 提示属未签名开源程序正常现象；所有构建均通过公开 GitHub Actions 流水线透明核验，并提供 `SHA256SUMS` 与客户端内嵌 ECDSA P-256 离线签名更新校验。
