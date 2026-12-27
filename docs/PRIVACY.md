# Privacy Policy & Code Signing Policy

**English** | [中文说明](#隐私政策与代码签名说明中文)

## Privacy Policy

**This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.**

Specifically:

- **Zero analytics, tracking, or telemetry uploads**: Xingzhou Connect does not collect, log, sell, or transmit usage analytics, browsing history, DNS queries, connection destinations, device identifiers, or crash dumps to the author or any third party.
- **User-controlled connections only**: Network tunnels are established solely to the user's own self-hosted servers explicitly configured by the user. All connection credentials, private keys, certificates, and pre-shared keys are stored locally using Windows DPAPI (`CurrentUser` scope) and are never uploaded.
- **Local-only diagnostics**: Client/server BBR telemetry (`XINGZHOU_TELEM_PIPE`) and diagnostic reports are generated strictly locally for on-screen review and manual export; they are never transmitted automatically.
- **Browser extension scope**: The optional Chromium Manifest V3 extension only sends the active tab's domain and a temporary correlation ID to the local desktop application over Windows Native Messaging when the user explicitly enables browser per-site rules and connects a session. It never reads or transmits browsing history, cookies, or page contents.
- **Optional update checks**: When enabled (and controllable via the checkbox in the Software Update dialog), the client checks at most once every 24 hours for signed `latest.json` and `latest.json.sig` release manifests from GitHub Releases and/or the user-configured HTTPS mirror (`https://dl.xiao.uno/xingzhou/` by default). Update requests use a generic User-Agent (`Xingzhou-Connect-Updater`), send no cookies, no account or device identifiers, and never download or install updates without explicit user confirmation.

## Code Signing Policy

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

- **Maintainer / Committers / Reviewers / Approvers**:
  - Committer, Reviewer, and Release Approver: [@xar2003](https://github.com/xar2003) (project owner, GitHub account protected with MFA).
- **Build & Signing Pipeline**:
  - All official binaries and release archives are built transparently from this public repository using [GitHub Actions](https://github.com/xar2003/xingzhou-connect/actions/workflows/build.yml) (`windows-latest`), verified by automated source-security audits and offline unit/UI tests before release signing.
- **Signed Artifacts**:
  - `Xingzhou.Connect.exe` and the official Windows x64 protocol engine executables packaged inside `Xingzhou-Connect-x.y.z.zip`.
- **Update Verification**:
  - In addition to Authenticode code signing, update manifests (`latest.json`) are independently signed offline using ECDSA P-256 (`latest.json.sig`) and verified against the pinned public key embedded in the client prior to download and atomic installation.

---

## 隐私政策与代码签名说明（中文）

**本程序不会向任何其他网络系统传输任何信息，除非由用户或安装、操作本程序的人员明确请求。**

- **零统计、零追踪、零后台上报**：行舟 Connect 不收集也不上传任何使用统计、浏览记录、DNS 查询、连接目标、设备指纹或崩溃转储。
- **凭据仅存本机加密库**：所有节点地址、私钥、证书与预共享密钥均仅保存在本机 Windows DPAPI（`CurrentUser`）加密存储中；遥测与脱敏诊断报告均仅在本地生成预览，绝不自动上传。
- **可选的更新检查**：勾选每日更新检查后，客户端每 24 小时最多向 GitHub Releases 或用户配置的 HTTPS 镜像请求一次公开签名清单（不带 Cookie、不带设备或账号标识），绝不自动下载或静默安装；用户可随时关闭或更换镜像源。
- **代码签名声明**：本项目申请并采用由 [SignPath.io](https://signpath.io/) 提供免费代码签名、[SignPath Foundation](https://signpath.org/) 签发证书的开源代码签名机制；所有正式构建均由公开 GitHub Actions 流水线构建并由项目维护者 `@xar2003` 审核批准。
