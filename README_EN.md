# Xingzhou Connect (行舟 Connect)

[中文](README.md) | **English**

[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-0E6F5E.svg)](LICENSE)
[![Build & Verify](https://github.com/xar2003/xingzhou-connect/actions/workflows/build.yml/badge.svg)](https://github.com/xar2003/xingzhou-connect/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/xar2003/xingzhou-connect?color=0E6F5E)](https://github.com/xar2003/xingzhou-connect/releases/latest)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64%20%7C%20Linux%20amd64%2Farm64-1F2937.svg)](#build-from-source)

**An open-source, zero-trust Windows split-tunneling client and self-hosted Linux gateway built for developers, AI power users, and engineers.**
Includes four modular protocol engines — **AnyTLS (`TD-TLS-1 · REALITY · BBR` session pool)**, **WireGuard**, **AmneziaWG**, and optional **SSH TCP** — turning your own clean Linux server into a fast, dedicated encrypted exit in ~1 minute without disrupting local LAN or industrial debugging interfaces.

![Xingzhou Connect Home](docs/images/home.png)

[Download Latest Release](https://github.com/xar2003/xingzhou-connect/releases/latest) · [Domestic Mirror (CN)](https://dl.xiao.uno/xingzhou/) · [Quick Start (CN)](START.md) · [Server Deployment (CN)](docs/SERVER.md) · [Testing & Verification (CN)](docs/TESTING.md) · [Dependencies & Licensing (CN)](docs/DEPENDENCIES.md)

---

## Why Xingzhou Connect?

Developers and engineers working heavily with cloud dev tools, AI platforms, and remote infrastructure on Windows frequently run into three painful problems:

1. **Shared exits trigger risk controls & account lockouts**: Crowded shared IPs constantly rotate and trigger CAPTCHA loops, rate limits, or even account suspensions on critical work accounts.
2. **Clumsy Windows split-tunneling breaks local networks**: Global routing slows down local services and breaks secondary Ethernet debugging interfaces (PLCs, OPC UA, Raspberry Pi, NAS, local LAN devices), while hand-editing hundreds of lines of YAML rules is fragile and tedious.
3. **Self-hosting feels hard to deploy and blind to debug**: Traditional setups require manual Linux hardening, certificate management, and plaintext config handling — and when throughput drops, you cannot tell whether the bottleneck is the local NIC, client session pool, or upstream network congestion.

**Xingzhou Connect solves all three in one cohesive, open-source stack:**

| Area | Typical Shared / Legacy Tools | Xingzhou Connect (100% Open Source · Self-Hosted) |
| --- | --- | --- |
| **Dedicated Exit & Host Compatibility** | Shared public IPs, unpredictable reputation | **100% dedicated & self-controlled**: single static `xz-server` binary (`amd64` & `arm64`) runs on clean Linux VPS hosts, static residential ISP servers, or home ARM64 SBCs (e.g., Raspberry Pi) |
| **Cost Efficiency** | Per-person recurring fees on crowded exits | A single clean Linux host paired with AnyTLS (`TD-TLS-1 · BBR`) delivers hundreds of Mbps; **2–4 trusted friends or teammates sharing one self-hosted server often costs less per person than shared subscriptions** while keeping the exit strictly clean |
| **Deployment & Key Hygiene** | Manual SSH commands and plaintext config files | **Beginner 4-Step Wizard + REALITY Camouflage**: camouflages `:443` as a real public TLS 1.3 + H2 site (`www.apple.com` by default — zero domain/cert purchase, active probes transparently relay to the real CA-signed site), mints an Ed25519 key in RAM over an ACL-protected Named Pipe, locks SSH password auth safely, auto-opens `ufw`/`firewalld` + BBR/4MiB, verifies `:443` over the physical uplink, and stores credentials directly in **Windows DPAPI** |
| **Multi-Device & Trusted-Circle Sharing** | Everyone shares one key; rotation breaks all clients | **Per-member 32B PSK, `:443` hosted subscriptions & zero-downtime revoke**: up to 16 active isolated credentials with zero extra ports or domains; revocation kills both tunnel and subscription, showing only session counts & aggregate bytes with **zero domain/IP logging** |
| **Zero-YAML Split Tunneling** | Global mode or fragile hand-edited YAML rules | **No YAML · Dual-Exit Split**: parallel residential + datacenter AnyTLS tunnels, 4-way colored action pills, golden presets, browser 3-way site prompt, and **zero-UAC hot policy reload** |
| **Local LAN & Debugging NIC Protection** | Frequently disrupts secondary NICs / mDNS | Native passthrough for private subnets and secondary Ethernet/debugging adapters shown directly on the home screen; verified zero Win32 handle leaks during long sessions |
| **Observability & Signed Updates** | Guesswork debugging; manual re-downloads | Decoupled client-pool + server-kernel **BBR telemetry** and local redacted diagnostic reports; **ECDSA P-256 offline-signed** dual-source smart updater with atomic rollback |

> **Pure Software Statement**: Xingzhou Connect is strictly open-source client software and self-hosted gateway tooling. It **does not bundle, operate, or sell any servers, subscriptions, or proxy traffic**. Users connect exclusively to Linux servers they legitimately own and administer.

---

## Key Capabilities (`v0.9.8`)

- **1-Minute Beginner Carpool Onboarding, 1-Click WeChat Invite Card, Full-Message Token Auto-Sense, Clean-IP P2P Protection & Domestic Beginner Download Page (`0.9.8`)**:
  - **1-Click WeChat Carpool Invite Card & Home Quick Entry (`邀请拼车`)**: dedicated quick entry on Home and **Server Deployment** issues an isolated 32B PSK member credential and copies a formatted WeChat invite card (bundling the domestic HTTPS beginner download link + invite token, protected by 60-second SHA-256-guarded clipboard auto-clear).
  - **Taobao-Style Full-Message Token Auto-Extraction & First-Launch Clipboard Auto-Sense (`一键导入并立即连接`)**: automatically extracts `xingzhou://sub?...` or `xingzhou://tls?...` tokens embedded anywhere inside a full chat message without manual link trimming; on a fresh launch, Home automatically senses a valid token on the clipboard and offers a 1-click **Import & Connect Immediately (`一键导入并立即连接`)** banner.
  - **Built-In Clean-IP Carpool Protection (`ApplyCarpoolStarter`)**: invite onboarding automatically configures **40 domestic websites & cloud CDNs** plus **13 common P2P/BT downloaders** (`Thunder`, `qBittorrent`, `uTorrent`, `BitComet`, `Motrix`, `aria2c`, etc.) to **forced direct (`direct`)**, preventing accidental BitTorrent/P2P traffic from polluting shared clean server IPs.
  - **Zero-Dependency Domestic HTTPS Beginner Download Page (`https://dl.xiao.uno/xingzhou/` · `docs/mirror/index.html`)**: single self-contained static HTML5 page reading same-origin `latest.json` for 1-click Windows x64 ZIP download, copyable SHA-256 verification box, honest Windows SmartScreen 2-click guidance, and a 30-second 3-step visual onboarding walkthrough.
- **XTLS REALITY Anti-Blocking Camouflage, Coalesced First-Packet Fragment Padding, Honest `PORT_BLOCKED` Diagnostics & 1-Click In-Place Migration (`0.9.7+`)**:
  - **Default XTLS REALITY Camouflage (Zero Domain / Zero Self-Signed Cert)**: new AnyTLS deployments and nodes default to **XTLS REALITY** targeting `www.apple.com` (with 1-click chips for `learn.microsoft.com` / `www.icloud.com`), eliminating fake `.internal` SNIs and self-signed certificate fingerprints. Unauthenticated active probes are rate-limited and transparently relayed to the real destination, receiving its genuine public CA-signed certificate; 100% backward-compatible with legacy certificate-pinned AnyTLS nodes.
  - **Symmetric Coalesced First-Packet Fragment + Padding Obfuscation**: both client and server split inner TLS ClientHello/ServerHello across the first 8 packets per stream into randomized fragments coalesced with `FramePad` inside a single outer TLS 1.3 record write — defeating TLS-in-TLS length fingerprinting with zero bulk-transfer overhead from packet 8 onward.
  - **Physical-Uplink Verification & Honest `PORT_BLOCKED` ("端口疑似阻断") Diagnostics**: when an in-tunnel DoT probe times out, the engine performs a 2.5s direct physical-uplink TCP check against `server:port`; if the outer port is blackholed along the route, it reports **`PORT_BLOCKED`** instead of a misleading `"DNS 待核实"` (`DNS_FAILED`), while dual-exit sessions continue enforcing the strict anti-ban confirmation gate (never silent IP auto-switching).
  - **1-Click In-Place Server REALITY Migration (`enable-reality-tls`)**: **Server Deployment** detects legacy Pin-TLS servers and offers a 1-click **Upgrade to REALITY Anti-Blocking (`升级为 REALITY 防阻断`)** workflow that upgrades `xz-server` to `0.9.8` if needed, generates X25519 REALITY keys + ShortID, updates the local DPAPI profile in-place while preserving owner PSK, members, and all split-routing rules, and verifies the real public CA decoy handshake over the physical NIC.
- **Seamless Live Hot-Selection (Primary/Secondary Exits & Node Editing) + Zero-Disconnect Second-Server Deployment (`0.9.6+`)**:
  - **Live Home Hot-Select Dropdowns (Scroll-Wheel Protected)**: switch the **Primary Exit** or **Secondary Exit (2nd Server)** directly from the Home card even while connected — Xingzhou validates, persists to Windows DPAPI, and performs a clean automatic disconnect → reconnect; when no second AnyTLS node exists yet, a 1-click **＋ Deploy 2nd Server** button opens the guided wizard without dropping your active tunnel.
  - **Live Connected Node Editing & Smart Impact Classification (`NodeSwitchPolicy`)**: **Node Settings** is no longer locked read-only while connected — freely browse, edit, create, or import standby nodes without interrupting the active tunnel; metadata-only updates (`Name` / `ExitRoleLabel`) hot-apply with zero drop; tunnel or dual-exit binding edits save and seamlessly reconnect automatically, with 1-click **Set as Secondary & Reconnect** and **Switch Primary & Reconnect** actions.
  - **Deploy & Manage Server #2 While Connected to Server #1**: **Server Deployment** checks whether the target host is carrying the active tunnel — bootstrapping, inspecting, deploying, verifying physical-uplink `:443` reachability (`IP_UNICAST_IF`), and managing members on a **second server** run completely live with zero interruption and finish with 1-click **Set as Secondary & Reconnect** / **Switch Primary & Reconnect** actions; disruptive ops (`upgrade` / `restart` / `uninstall`) on the *currently connected* server cleanly auto-disconnect after confirmation.
- **Dual-Exit Split Routing (Residential + Datacenter), Anti-Ban Anomaly Confirmation Gate, 10s Self-Heal & 1-Click Multi-Server / Multi-Node Switchers (`0.9.5+`)**:
  - **Parallel Dual-Exit AnyTLS Split Routing**: bind a secondary AnyTLS node to any primary AnyTLS node to keep two pre-warmed session pools and independent encrypted TLS 853 DNS tunnels active simultaneously. The home dashboard displays **side-by-side live BBR telemetry cards**, a 3-exit rule count strip, and a 1-click **Check Dual Exits (`检测双出口`)** probe; the Rules page upgrades to **4-way colored action pills** (`Primary` / `Secondary` / `Direct` / `Deny`, plus `Per-Site` for apps) with 1-click **High-Bandwidth Media/Downloads → Secondary** and **AI / Google → Secondary** golden presets and zero-UAC hot policy reload; the Chromium extension adds an additive **3-way choice** (`Primary` / `Secondary` / `Direct`) with zero additional permissions.
  - **Anti-Ban Dual-IP Confirmation Gate (NEVER Silent Auto-Switch)**: dual-exit sessions automatically disable silent automatic failover. When the primary exit stays persistently unhealthy past the 10-second self-heal window, `PrimaryExitAlertGate` opens a calm confirmation dialog displaying both primary failure state and real-time secondary status — defaulting to **Stay on Primary** and switching ONLY when the user explicitly clicks **Manually Switch to Secondary**, preventing unexpected datacenter/region IP jumps from triggering account risk controls.
  - **10s DoT / TLS Session Pool Self-Heal Fix**: clears stalled DoT 853 and idle TLS pool state automatically after persistent transient failures so tunnels recover promptly without manual reconnects.
  - **1-Click Multi-Server & Multi-Node Switchers**: **Server Deployment** adds a **Saved Servers (1-Click Switch)** pill bar (`ServerTargetStore`, DPAPI-encrypted `ssh/targets.vault` storing strictly non-secret coordinates and local file paths — zero passwords or private key contents) plus **＋ Deploy New Server**; **Node Settings** adds a top **All Nodes (1-Click Switch)** bar, **Exit Role Tag** quick-fill chips (`住宅纯净`, `高速常规`, `清空`), and the Dual-Exit binding card.
- **Beginner 4-Step Guided Deployment Wizard, Zero-Disk Password-to-Ed25519 Bootstrap, Auto Firewall/BBR & Physical-Uplink `:443` Verification (`0.9.0+`)**:
  - **4-Step Visual Progress Stepper & Dual Auth Modes**: guides beginners cleanly through `① Server Info → ② Init Security Key → ③ Deploy AnyTLS → ④ Verify Port & Connect`. Defaults to **Beginner Password-to-Key (Burn After Use)** using a WPF `PasswordBox` (never `TextBox`), collapses advanced SNI/WAN-NIC fields until needed, auto-detects previously managed Ed25519 keys for 1-click reuse, and lets advanced users switch to **Existing SSH Private Key** anytime.
  - **Zero-Disk-Persistence Named Pipe Bootstrap & Anti-Lockout SSH Hardening**: prompts an explicit **TOFU host fingerprint confirmation dialog** (`SHA256:...`) before sending any secret; passes the one-time password strictly in RAM via an ACL-protected Windows Named Pipe (`XINGZHOU_ASKPASS_PIPE` + `SSH_ASKPASS`) and immediately zeros memory (`CryptographicOperations.ZeroMemory`). Generates a dedicated Ed25519 keypair under `%LOCALAPPDATA%\XingzhouConnect\ssh` (strictly excluded from `StorageCleaner`), enforces a **mandatory pure-key login verification gate** before locking SSH password auth (`/etc/ssh/sshd_config.d/00-xingzhou-pubkey.conf`), and performs a **second pure-key re-verification** after `sshd` reload with automatic rollback on failure.
  - **Automatic Host Firewall & BBR/4MiB Tuning (`xz-server 0.9.0`)**: best-effort opens the chosen AnyTLS TCP port on an active `ufw` or `firewalld` (never modifying SSH `:22` or enabling an inactive firewall) and writes `/etc/sysctl.d/99-xingzhou-tls.conf` (`fq + bbr` + `4 MiB` buffers, automatically removed on `uninstall-tls`).
  - **Physical-Uplink `:443` TLS Verification + 1-Click `8443` Fallback**: binds `IP_UNICAST_IF` directly to the real physical Ethernet/Wi-Fi adapter (excluding Wintun/WireGuard/Tailscale/ZeroTier/VPN tunnels) to run pre-deploy quick reachability checks and post-deploy TLS handshake + leaf certificate SHA-256 verification. Passes unlock a 1-click **Go Connect →** CTA; timeouts offer a 1-click **Redeploy on 8443** workflow.
  - **Automatic Rule Inheritance**: when an existing local node already has custom app/site routing rules, deployment automatically inherits them (opt-out checkbox checked by default) without manual export/import.
- **Hosted `:443` Per-Member Subscriptions, Offline Share Codes & Automatic Cache Cleanup (`0.8.0+`)**:
  - **Hosted per-member subscriptions (`xingzhou://sub?...`)**: `0.8.0+` AnyTLS servers serve read-only `XZS1`-authenticated subscription payloads over the **same `:443` port** (zero extra ports, zero domains). Clients verify the pinned certificate SHA-256 fingerprint under non-relay minimal privilege. Refreshing a subscription **strictly preserves local split-routing rules** (`Apps`, `Sites`, `Default`, `AskBrowser`, `InterfaceId`); revoking a member **terminates both tunnel sessions and subscription access**, and tokens can be rotated anytime without downtime.
  - **One-line offline share code (`xingzhou://tls?...`)**: copy a compact share code from the handover dialog or node editor (compatible with `0.7.0+` servers) so trusted friends can paste and store it directly in Windows DPAPI.
  - **Old-version engine & staging cache cleanup**: quietly cleans obsolete hashed `engines/*.exe` and stale updater staging/backup directories on startup (never touching an active update), plus a manual **Old Cache & Junk Cleanup** card on the **Protocol Components (协议组件)** page.
- **Embedded Offline `geosite-cn` & Expanded Domestic Direct Preset (`0.7.2`)**:
  - **Offline Embedded `geosite-cn` (`engine/data/geosite-cn.srs`)**: ~60 KB succinct binary trie covering **50,000+ China domains** plus Volcengine, Aliyun, Tencent Cloud, Huawei Cloud, and Feishu CDNs. SHA-256 verified at build time with **zero runtime network fetches**. Matched domains resolve locally via `direct-dns`, while AI, overseas, and unknown domains stay strictly inside encrypted tunnel DNS with zero leaks.
  - **Expanded 40-Item Domestic Direct Preset**: one-click coverage for common domestic sites and cloud/static CDNs without overwriting custom rules.
- **Direct Split DNS, 1-Click Domestic Preset & False-Alert Suppression (`0.7.1`)**:
  - **Direct Split DNS (`direct-dns`)**: automatically uses the physical uplink adapter's real local DNS for direct sites, `.cn`, and major domestic sites/CDNs — eliminating cross-border resolution latency and overseas CDN mismatches. All proxied, AI/developer, and unknown domains stay 100% forced through in-tunnel `1.1.1.1:853` with zero DNS leaks.
  - **1-Click Domestic Direct Preset (`国内直连预设`)**: adds Bilibili, Douyin, Taobao, JD, Xiaohongshu, Zhihu, and core static/video CDNs as direct rules (without overwriting existing rules), solving browser `web`-mode mismatches where main pages go direct while media CDNs detour through the proxy.
  - **Noise & Shutdown Alert Suppression**: single transient probe timeouts no longer trigger false degraded tray balloons (alerts now require ≥16s persistence), and Windows shutdown/reboot exits silently without false unexpected-drop alerts.
- **Multi-Device / Trusted-Circle Independent Credential Issuance & Zero-Downtime One-Click Revocation (`0.7.0+`)**:
  - Manage up to **16 active independent 32B PSK member credentials** right from **Server Deployment (服务器部署)** on any `0.7.0+` AnyTLS server (`tls-nodes.json` and `xingzhou://tls?...` compatible with `0.7.0+` servers; `0.8.0+` servers additionally enable `xingzhou://sub?...` hosted subscriptions).
  - Issuance, token rotation, and revocation hot-reload over the server's local control socket with **zero downtime** — active connections for the server owner and other members are completely unaffected.
  - **One-time secure handover dialog**: servers never retain plaintext handover copies. Copy the hosted subscription link or one-line share code (both with **60-second SHA-256-guarded auto-clear clipboard**), export as `tls-nodes.json`, or import straight into local Windows DPAPI without writing plaintext to disk.
  - **Zero-privacy-logging stats**: the member panel displays only active session counts and cumulative Tx/Rx bytes — never visited domains or destination IPs. Existing `0.5.0` / `0.6.0` / `0.7.0` / `0.7.1` / `0.7.2` AnyTLS servers upgrade in place to `0.8.0` with certificates and owner keys preserved.
- **Zero-Trust ECDSA P-256 Signed Dual-Source Smart Updater (`0.6.0+`)**:
  - Silently checks once every **24 hours** (never auto-downloads, never interrupts active tunnels, never forces a restart), surfacing a subtle emerald `发现新版 x.y.z` badge in the sidebar until the user explicitly clicks **Download & Update**.
  - **Connection-aware smart source routing**: prefers **GitHub Releases** when connected (falling back to the mirror) and prefers the **domestic/custom HTTPS mirror** (`https://dl.xiao.uno/xingzhou/` by default) when disconnected (falling back to GitHub Releases). Users can switch to any community HTTPS mirror or click **Restore Default** at any time.
  - Every manifest (`latest.json` + `latest.json.sig`) is verified against the embedded **ECDSA P-256** public key (`"xingzhou-update/v1\n"` domain separation) before JSON parsing, followed by streaming ZIP SHA-256, full `SHA256SUMS`, and staged `--verify-packages` self-checks. Applies atomically with automatic rollback on failure while preserving all DPAPI profiles and routing rules.
- **1-Click GUI Server Lifecycle (`xz-server 0.9.0`)**:
  - Automated SSH architecture (`amd64` / `arm64`) & kernel BBR inspection, best-effort `ufw`/`firewalld` port opening and `fq + bbr` / 4 MiB sysctl tuning, hardened `xingzhou-tls.service` setup, zero-plaintext DPAPI handover with automatic rule inheritance, in-place upgrade (preserving certificates and owner PSKs so clients need zero reconfiguration), restart, rollback, and isolated uninstall (never modifies SSH `:22` or unrelated WireGuard gateways).
- **Modern Windows Split-Tunneling**:
  - Three clean tabs (Apps / Websites / Running Apps), native Windows `.exe` icon extraction, optional installed-app scanning (`F5`), instant search (`Ctrl+F`), quick add (`Ctrl+N`), multi-step undo (`Ctrl+Z`), clean portable rule export/import (`xingzhou-rules/v1` with zero server/key fields), Chromium Manifest V3 per-site interactive ask prompt, and zero-UAC hot policy reload.
- **Cross-Protocol Primary/Backup Failover & Client/Cloud Telemetry**:
  - Pair any primary protocol with a different backup protocol (e.g., AnyTLS + WireGuard/AWG/SSH TCP) with 5-state health probing, TUN-free pre-flight checks, and session-locked policy consistency.
  - Read-only `XINGZHOU_TELEM_PIPE` displays live client TLS session pool metrics alongside server Linux kernel BBR metrics (`RTT`, `minRTT`, `cwnd`, retransmit rate, `fq_dropped`) directly on the dashboard, plus local redacted diagnostic report export.

![Dual-Exit Live Dashboard & BBR Telemetry](docs/images/dual-exit-home.png)

![Dual-Exit 4-Way Colored Rule Pills & Golden Presets](docs/images/dual-exit-rules.png)

![Beginner 4-Step Guided Deployment Wizard](docs/images/server-beginner.png)

![Physical-Uplink 443 TLS Verification & Member Management](docs/images/server-tls-ready.png)

![Multi-Member Credential Issuance & Zero-Downtime Revocation](docs/images/server-tls-members.png)

![Signed Dual-Source Smart Updater](docs/images/update.png)

![AnyTLS 1-Click Server Deployment](docs/images/server-tls.png)

![Private WireGuard Deployment & Maintenance](docs/images/server-lan.png)

![Protocol & Node Configuration](docs/images/node.png)

---

## Quick Start

1. Download `Xingzhou-Connect-x.y.z.zip` from [GitHub Releases](https://github.com/xar2003/xingzhou-connect/releases/latest) or the domestic HTTPS download page ([dl.xiao.uno/xingzhou](https://dl.xiao.uno/xingzhou/)), right-click **Extract All**, and run `Xingzhou.Connect.exe`.
2. **Beginner 4-Step Server Deploy**: Open **Server Deployment (服务器部署)**, enter your Linux host's public IPv4, SSH port, user, and one-time initial password (or switch to your existing SSH key), click **① Init Key & Inspect Server** → verify host fingerprint → **Deploy & Import**, wait for the automatic `:443` physical-uplink TLS verification pass, and click **Go Connect →** (use **邀请拼车** anytime to generate a 1-click WeChat invite card for additional devices or trusted friends).
3. **30-Second Invite Onboarding / Existing Configs**: Copy the entire invite message from chat and launch Xingzhou Connect — Home automatically senses the clipboard token for 1-click **Import & Connect Immediately (`一键导入并立即连接`)** with built-in 40-site domestic + 13-app P2P forced-direct protection (`ApplyCarpoolStarter`); or drag and drop `tls-nodes.json` / WireGuard / AmneziaWG `.conf` onto the window to encrypt it into Windows DPAPI.

---

## Build from Source

Transparent, reproducible builds run automatically via [GitHub Actions](.github/workflows/build.yml) on `windows-latest` for every push and pull request.

On Windows x64 with PowerShell 7, Go 1.27+, .NET 10 SDK, and Node.js 22+:

```powershell
pwsh -NoProfile -File ./scripts/Review-Source.ps1
pwsh -NoProfile -File ./scripts/Build.ps1
```

Pass `-Offline` once Go and .NET caches are populated. Artifacts are written to `artifacts/` (`Xingzhou.Connect.exe`, 4 standalone protocol component ZIPs, `amd64`/`arm64` Linux `xz-server` binaries, UI render previews, and the deterministic `Xingzhou-Connect-0.9.8.zip` release package with `SHA256SUMS`).

Maintainers sign release manifests offline using Windows CurrentUser DPAPI-sealed ECDSA P-256 keys (stored outside the repository):

```powershell
pwsh -NoProfile -File ./scripts/Sign-Release.ps1 -Archive ./artifacts/Xingzhou-Connect-0.9.8.zip -MinClientVersion 0.6.0 -Notes "Release highlights"
```

---

## Repository Layout

| Path | Responsibility |
| --- | --- |
| `src/Xingzhou.Desktop/` | WPF desktop UI, 4-step beginner deploy wizard & physical-uplink `:443` verification UI (`ServerPage.cs`), early Named Pipe `SSH_ASKPASS` handler (`App.xaml.cs`), per-member credential/subscription dialogs (`MemberDialogs.cs`), signed dual-source updater UI (`UpdateDialog.cs`), 3-tab hot-reload rules page, native app icons, cache cleanup card, live throughput charts, LAN passthrough strip, and redacted diagnostics |
| `src/Xingzhou.Core/` | Dual-exit model & anti-ban `PrimaryExitAlertGate`, DPAPI saved server coordinate store (`ServerTargetStore`), zero-disk-persistence Named Pipe password-to-Ed25519 bootstrap & anti-lockout SSH hardening (`SshBootstrap.cs`), physical-uplink `:443` TLS reachability probe (`PortReachabilityProbe.cs`), zero-trust updater (`Updater.cs`), hosted subscription & full-message token extraction (`Subscription.cs`), clean-IP P2P direct protection preset (`RulePresets.ApplyCarpoolStarter`), old-cache cleaner (`StorageCleaner.cs`), config & `xingzhou-rules/v1` parsers, Windows DPAPI storage, engine verification, SSH deployment with rule inheritance, Broker hot-reload & failover supervisor, telemetry client |
| `docs/mirror/` | Zero-dependency static Chinese beginner download page (`index.html`, reading same-origin `latest.json` with SHA-256 copy & 3-step onboarding walkthrough) |
| `engine/` | Four standalone Go engines (`wg` / `awg` / `tcp` / `tls`), inbound/outbound byte accounting, health probing, and `XINGZHOU_TELEM_PIPE` |
| `engine/internal/tdtls/` | TD-TLS-1 AnyTLS wire protocol, XTLS REALITY handshake & rate-limited decoy fallback, coalesced first-8-packet fragment padding, uTLS pre-warmed session pool, server relay, and zero-subprocess Linux BBR/fq telemetry |
| `engine/cmd/xz-server/` | Single static Linux binary (`amd64`/`arm64`) managing AnyTLS and WireGuard/AmneziaWG lifecycles |
| `browser/` | Chromium Manifest V3 extension (strictly sends only tab domain + correlation ID; never reads browsing history) |
| `tests/` | 1,560+ .NET core/REALITY/multi-member/updater/failover/handle-leak assertions, Go 4-engine & server tests, Node browser tests, and WPF UI control smoke tests |
| `scripts/` | Build, deterministic packaging, DPAPI offline release signing (`Sign-Release.ps1`), source security review, and third-party notice generation |
| `.github/workflows/` | Automated GitHub Actions audit, test, and reproducible build workflow |

---

## License, Privacy & Code Signing

- **License**: Released under the **[GNU General Public License v3.0 (GPL-3.0)](LICENSE)**. Third-party module notices and Wintun license details are documented in [DEPENDENCIES.md](docs/DEPENDENCIES.md).
- **Privacy Policy**: See [Privacy Policy & Code Signing Policy](docs/PRIVACY.md). This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.
- **Code Signing Status**: Windows Authenticode open-source code signing is **planned (currently preparing to obtain)** once public community visibility criteria are met. Meanwhile, every release is built transparently via GitHub Actions with `SHA256SUMS` and verified by embedded offline ECDSA P-256 update signatures.
- **Security & Privacy Reporting**: When filing issues, please use the built-in redacted diagnostic report and verify no personal credentials are included. Never commit `.conf`, `tls-nodes.json`, SSH private keys, or personal logs.
- **Support the Project**: Xingzhou Connect is 100% open-source, free, and ad-free. If it saves you time or protects your development workflow, consider starring the repository, sharing feedback, or contributing PRs!
