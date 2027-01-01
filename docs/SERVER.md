# 行舟 Connect 服务端（`xz-server` 0.9.8）

内置的 `xz-server` `0.9.8`（提供 Linux ARM64 与 x86-64 两个静态二进制）同时支持两类相互隔离的托管服务，**两者均已支持从 Windows「服务器部署」页通过 SSH 图形化一键安装、多台服务器 1 键直切维护、核验、重启、原地升级、回滚与卸载**：

1. **AnyTLS · TD-TLS-1 传输服务（`xingzhou-tls.service`，0.9.7+ 默认启用 XTLS REALITY 防阻断伪装）**：独立监听 TCP（默认 `443`，允许 `1–65535` 除 `22` 以外端口），默认采用 **XTLS REALITY 防阻断握手（默认伪装 `www.apple.com`，免域名免自签证书，主动探测限速透明回落真实公网大站）+ 首 8 包内层握手随机分片合并填充 + TLS 1.3 EKM-HMAC-SHA256 双向认证 + 零子进程内核 BBR/fq 遥测**（同时 100% 向下兼容传统 ECDSA 证书钉扎模式，并提供 `enable-reality-tls` 一键原地升级）；通过 Windows 图形化一键部署时，凭据经加密 SSH 通道仅在内存中拉回并直接加密写入本机 DPAPI 保险库，确认回执后立即删除服务端 `tls-nodes.json`（**全程零明文落盘**）。**`0.9.8` 新增首页「邀请拼车」快捷入口与一键微信邀请卡片（附国内 HTTPS 新手下载页 `https://dl.xiao.uno/xingzhou/`，受邀端支持整段聊天消息自动提取口令、首次启动剪贴板感应「一键导入并立即连接」与 `ApplyCarpoolStarter` 40 项国内站 + 13 款 P2P/BT 下载工具强制直连保护，守护共享纯净出口 IP）**；**`0.9.5+` 支持多服务器 1 键直切（`已保存服务器（点击即切）`，DPAPI 加密存为 `ssh/targets.vault`，零密码零私钥正文）、连接中不断连部署第二台服务器与双出口协同分流**；**`0.9.0+` 支持新手 4 步零门槛向导（一次性内存管道密码转 Ed25519 密钥 + 防锁死关闭 SSH 密码登录）、部署时自动放行已启用的 `ufw`/`firewalld` 对应 TCP 端口与自动开启 `fq + bbr` / 4 MiB 内核调优（卸载自动清理）、本机物理网卡直连 `:443` 端口校验与一键 `8443` 回退，以及部署后自动沿用已有分流规则**；`0.7.0+` 支持最多 16 个活跃独立 32B PSK 成员凭据签发与零中断一键吊销；`0.8.0+` / `0.9.8` 支持复用 `:443` 端口的 `XZS1` 认证托管专属订阅（`xingzhou://sub?...`）。
2. **WireGuard / AmneziaWG 用户态网关（`xingzhou-connect.service`）**：一台主机对应一个 UDP 端口（`1024–65535`）与一个配对客户端，支持公网与私网直连两种模式，并**兼容从 `0.1.0-preview.3`（`LimitNOFILE=4096`）、`0.3.0`、`0.4.0`、`0.4.1`、`0.5.0`、`0.5.1`、`0.6.0`、`0.7.0`、`0.7.1`、`0.7.2`、`0.8.0`、`0.9.0`、`0.9.7` 平滑原地升级与回滚**。

两套服务使用独立的配置目录、二进制目录与 systemd 单元，互不干扰，且绝不改动主机的 SSH 端口（22）或强制启用未开启的防火墙。

---

## 一、AnyTLS (TD-TLS-1 · BBR)：Windows 图形化一键部署与维护（推荐）

### 准备工作

1. 准备自己有权管理的 64 位 Linux 主机（x86-64 或 ARM64），使用 systemd 247 或更高版本，具备可达的 IPv4、未占用的 TCP 端口（默认 `443`，禁止使用 `22`）、可写系统目录及允许执行临时程序的 `/var/tmp`。
2. **方式 A（新手推荐 · 一次性密码转密钥）**：仅需云商面板提供的公网 IPv4、SSH 端口（如 `22` 或自定义端口）、SSH 用户（通常 `root`）与一次性初始密码。行舟在发送密码前会先弹出 **TOFU 主机指纹核验窗**，确认后经当前用户 ACL 保护的 Windows 一次性命名管道（`XINGZHOU_ASKPASS_PIPE`）在内存中单次认证并生成专属 Ed25519 密钥写入 `%LOCALAPPDATA%\XingzhouConnect\ssh`，强制验通纯密钥免密登录后可选自动关闭 SSH 密码登录（重载 `sshd` 后二次复核，防锁死），原始密码立即清零销毁、绝不落盘。
3. **方式 B（进阶 · 已有 SSH 私钥）**：准备已登记的免密专用 SSH 私钥和 `known_hosts`（自定义端口记录格式为 `[地址]:端口`），远端登录用户需为 `root` 或具备非交互 `sudo -n` 权限。桌面端调用 Windows 自带 OpenSSH，启用[严格主机密钥检查](https://man.openbsd.org/ssh_config.5#StrictHostKeyChecking)，禁用代理转发与自动登记。

### 图形化 4 步一键部署流程

1. 以普通权限打开 `Xingzhou.Connect.exe` → **服务器部署**（顶部显示 `① 填服务器信息 → ② 初始化安全密钥 → ③ 部署 AnyTLS → ④ 校验端口并连接`，默认 **AnyTLS (TD-TLS-1 · BBR)** 与 TCP `443`）。
2. 在「管理连接」中填入 **服务器 IPv4**、**SSH 端口**、**SSH 用户** 与 **一次性初始密码**（或切至「进阶：已有 SSH 私钥」选择私钥与 `known_hosts`）。高级选项（伪装域名 SNI 与遥测网卡）默认折叠即可，无需修改；若本机已有节点规则，默认勾选「部署后自动沿用当前节点分流规则」。
3. 点 **① 初始化密钥并检查服务器**（进阶模式为 **检查服务器**）：完成 TOFU 指纹确认与密码转专属 Ed25519 密钥后，自动上传校验程序核对主机名、架构（ARM64 / x86-64）、端口占用与内核 BBR 状态，并在后台通过本机物理网卡执行部署前端口预探测。
4. 点 **部署并导入**：
   - 自动上传内置 `xz-server 0.9.8`、对运行中的 `ufw`/`firewalld` 自动放行所选 TCP 端口（绝不改动 SSH 22）、写入 `/etc/sysctl.d/99-xingzhou-tls.conf` 开启 `fq + bbr` 与 `4 MiB` 套接字缓冲、生成 X25519 REALITY 密钥对、ShortID 与 64 位十六进制 PSK（默认伪装 `www.apple.com`）、创建受限 `xingzhou-tls.service`（`DynamicUser=yes`、`LoadCredential` 传递密钥与 PSK、端口 < 1024 时仅授予 `CAP_NET_BIND_SERVICE`）并设为开机自启；若启动未就绪则自动完整回滚清理。
   - 随后经加密 SSH 标准输出在内存中直接拉回 `tls-nodes.json`，核对 `Host / Port / SNI / CertSHA256`，自动沿用原节点规则（或附带常用分流预设），直接加密写入本机 Windows DPAPI 保险库，清零内存并发送 `ack-tls` 回执立即销毁服务端待交付副本（**本机与服务端均不残留明文导出文件**），同时将服务器坐标保存至「已保存服务器（点击即切）」方便后续一键维护多台主机。
5. **自动物理直连校验与一键连接**：部署完成后立即经本机真实物理网卡（绕开代理与虚拟网卡）执行 TCP/TLS 握手与证书 SHA-256 指纹校验；通过后点 **立即前往连接 →** 即可回到首页连接；若遇超时/阻断，可一键 **改用 8443 端口重部署** 自动切换端口并复测。

### AnyTLS 维护与恢复（图形界面）

| 操作 | 实际影响 |
| --- | --- |
| 刷新 | 查询 `xingzhou-tls.service` 版本、TCP 端口、SNI、证书指纹、遥测网卡、内核 BBR、自启与交付状态，不重启服务。 |
| 取回节点 | 处理首次安装后交付中断的情况：继续在内存中安全拉回 `tls-nodes.json` 并加密入库，收到匹配 `ack-tls` 回执后删除服务端待交付副本；已完成交付的凭据无法重新导出。 |
| 校验端口连通性 / 复测 | 强制经本机物理网卡直连目标 TCP 端口并校验 TLS 握手延迟与服务端证书 SHA-256 指纹；不通过时提供一键「改用 8443 端口重部署」。 |
| 锁死 SSH 仅密钥登录 | 先验证当前 SSH 私钥免密登录可用，再写入 `/etc/ssh/sshd_config.d/00-xingzhou-pubkey.conf` 关闭密码登录，并在重载 `sshd` 后二次复核纯密钥登录（失败自动回滚，防锁死）。 |
| 测试出口 | 使用本机已加密保存的 AnyTLS 节点做真实 TLS 出口探活，不接管系统路由。 |
| 重启服务 | 仅重启 `xingzhou-tls.service`，当前连接短暂中断，不重启 Linux。 |
| 升级为 REALITY 防阻断 | 针对传统自签证书钉扎 AnyTLS 服务端：自动升级至 `0.9.8`（如需），执行 `enable-reality-tls` 生成 X25519 REALITY 密钥对与 ShortID、消除 `.internal` 自签证书特征，并在内存中同步更新本机 DPAPI 节点（完整保留主 PSK、已签发成员与本地全部分流规则）。 |
| 更新服务 | 原子切换至客户端内置 `0.9.8`（或更高版本）程序，保留上一版供回滚；**现有凭据与主 PSK 完整保留，客户端无需任何重新配置**。 |
| 成员与副机凭据（0.7.0+ / 0.8.0+ 订阅 / 0.9.8 微信邀请卡片） | 在摘要卡下方的「成员与副机凭据（熟人合租）」卡片（或首页 **「邀请拼车」** 快捷入口）查看主凭据与最多 16 个活跃独立 32B PSK 成员（仅显示活跃连接数与累计上下行字节数，零域名/IP 日志），支持 **+ 签发新凭据**（一次性交付弹窗支持**一键复制微信邀请消息卡片**、`:443` 专属订阅链接、一行分享码与 60s 剪贴板 SHA-256 自动清空；受邀好友复制整段消息即可在首次打开客户端时触发「一键导入并立即连接」并自动应用 40 项国内站 + 13 款 P2P/BT 下载工具强制直连保护）、**轮换订阅 / 生成订阅**（`0.8.0+` 零中断更新订阅令牌）、**一键吊销**（1 秒内断开目标连接并废止订阅，不影响其他成员）与 **清理记录**。 |
| 回滚 / 恢复上次版本 | 切回上一份已验证的 `xz-server` 程序并重启 `xingzhou-tls.service`，原有证书与主 PSK 保持不变（若存在已签发成员记录，需先吊销并清理后再回滚至不支持多成员的旧版服务端）。 |
| 卸载 | 需要二次确认。仅停止并移除 `xingzhou-tls.service`、`/etc/sysctl.d/99-xingzhou-tls.conf`、证书/PSK、成员凭据、托管版本与自启链接，**绝不改动 SSH (22) 或 WireGuard / AmneziaWG 网关**；Windows 本机节点保留。 |

> 若此前已在服务器手动部署或从其他设备迁移，可点击「服务器部署」顶部 **导入已有 tls-nodes.json** 直接导入，或点 **复制手动命令** 获取对应命令行。

---

## 二、AnyTLS 完整命令行参考（`xz-server` 0.9.8）

如需在 Linux 主机手动操作，可上传发行包中的 `server/xz-server-linux-amd64`（x86_64）或 `server/xz-server-linux-arm64`（aarch64）至受保护目录，改名为 `xz-server` 并核对 `SHA256SUMS`。下方地址均为 RFC 5737 示例地址，请替换为自己的服务器 IPv4。

### 1. 预检、安装与安全交付（默认启用 REALITY 伪装）

```sh
chmod 700 xz-server
./xz-server version
sudo ./xz-server status-tls
sudo ./xz-server plan-tls --host 192.0.2.45 --port 443 --sni www.apple.com
sudo ./xz-server install-tls --host 192.0.2.45 --port 443 --sni www.apple.com
```

如需指定遥测网卡，可在 `plan-tls` / `install-tls` 后追加 `--wan-dev enp1s0`（留空则自动检测默认路由网卡）。

通过一次性交付口令取回客户端配置并发送回执删除服务端副本：

```sh
STAMP='替换成 status-tls 或 install-tls 返回的 32 位部署状态标记'
(umask 077 && set -C && sudo ./xz-server claim-tls --expect "$STAMP" > ./tls-nodes.json)
```

在 Windows 核对实收文件 SHA-256 并通过「导入 tls-nodes.json」加密保存后，发回回执移除服务端待交付副本：

```sh
RECEIPT='替换成 Windows 实收 tls-nodes.json 的 64 位小写 SHA-256'
sudo ./xz-server ack-tls --expect "$STAMP" --receipt "$RECEIPT"
sudo ./xz-server status-tls
```

### 2. AnyTLS 全部子命令一览

| 子命令 | 用途 |
| --- | --- |
| `sudo ./xz-server status-tls` | 输出托管 AnyTLS 服务的完整 JSON 状态（版本、PID、TCP 端口、SNI、证书指纹、遥测网卡、BBR 状态、可回滚版本与待交付标记 `Stamp`）。 |
| `sudo ./xz-server plan-tls --host 192.0.2.45 --port 443 --sni www.apple.com [--wan-dev enp1s0]` | 预检主机环境、TCP 端口占用、默认路由网卡与 BBR 状态，不写入磁盘、不安装服务。 |
| `sudo ./xz-server install-tls --host 192.0.2.45 --port 443 --sni www.apple.com [--wan-dev enp1s0]` | 默认启用 REALITY 防阻断伪装（加 `--reality=false` 可选传统自签证书模式），生成密钥对、PSK 与待交付 `tls-nodes.json`，原子部署并启用 `xingzhou-tls.service`；失败自动完整回滚。 |
| `sudo ./xz-server enable-reality-tls --expect "$STAMP" --sni www.apple.com` | 将运行中的传统证书钉扎 AnyTLS 服务端原地切换为 REALITY 防阻断伪装（保留服务 ID、端口、主 PSK 与已签发成员，生成待取回的新 `tls-nodes.json`；失败自动回滚）。 |
| `sudo ./xz-server claim-tls --expect "$STAMP"` | 校验部署状态标记后向标准输出交付待取回的 `tls-nodes.json`（仅在未确认前可用）。 |
| `sudo ./xz-server ack-tls --expect "$STAMP" --receipt "$RECEIPT"` | 校验 64 位小写 SHA-256 回执后立即删除服务端待交付 `tls-nodes.json` 副本。 |
| `sudo ./xz-server restart-tls --expect "$STAMP"` | 安全重启 `xingzhou-tls.service` 并复核监听端口与进程状态。 |
| `sudo ./xz-server upgrade-tls --expect "$STAMP"` | 在新版 `xz-server` 目录执行，原子升级二进制并保留上一版供回滚；保留原有证书与主 PSK，客户端免重配。 |
| `sudo ./xz-server rollback-tls --expect "$STAMP"` | 原子切回上一份已验证的 AnyTLS 二进制并重启服务（保留证书与主 PSK；若存在已签发成员需先清理再回滚至旧版）。 |
| `sudo ./xz-server list-tls-members --expect "$STAMP"` | 列出主机主凭据及所有独立成员的状态与匿名连接/流量统计（不含任何访问域名或目标 IP）。 |
| `sudo ./xz-server issue-tls-member --expect "$STAMP" --label-b64 "$LABEL_B64"` | 签发新的独立 32B PSK 成员凭据并通过本地控制套接字零中断热加载生效，仅经安全管道一次性返回客户端 JSON、分享码及 `0.8.0+` 托管专属订阅链接。 |
| `sudo ./xz-server rotate-tls-member-sub --expect "$STAMP" --member "$MEMBER_ID"` | 零中断轮换（或为 `0.7.x` 升级来的活跃成员首次生成）复用 `:443` 端口的 `XZS1` 专属订阅令牌。 |
| `sudo ./xz-server revoke-tls-member --expect "$STAMP" --member "$MEMBER_ID"` | 零中断吊销指定成员并立即切断其活跃连接、废止其订阅链接、永久抹除密钥（主机所有者与其他成员不受影响）。 |
| `sudo ./xz-server prune-tls-member --expect "$STAMP" --member "$MEMBER_ID"` | 清理已吊销成员的历史记录（活跃成员须先吊销）。 |
| `sudo ./xz-server uninstall-tls --expect "$STAMP"` | 停止并彻底清理 `xingzhou-tls.service`、配置、凭据与托管二进制，绝不触碰 SSH 22 或 `xingzhou-connect.service`。 |
| `sudo ./xz-server verify-tls` | 只读核验 `xingzhou-tls.service` 归属、运行进程、端口监听与文件完整性。 |
| `./xz-server gen-tls-config --out-cert ./cert.pem --out-key ./key.pem --out-psk ./psk.hex --out-client-json ./tls-nodes.json --server 192.0.2.45 --port 443 --sni node-01.xingzhou.internal` | 仅在本地目录生成证书、PSK 与 `tls-nodes.json`，不改动 systemd。 |
| `./xz-server serve-tls --listen :443 --cert ./cert.pem --key ./key.pem --psk-file ./psk.hex --wan-dev enp1s0` | 使用自建凭据在前台运行 TD-TLS-1 服务端。 |
| `sudo journalctl -b -u xingzhou-tls.service -n 40 --no-pager` | 查看 `xingzhou-tls.service` 最近运行日志。 |

AnyTLS 托管路径独立于 WG/AWG：配置位于 `/etc/xingzhou-tls/`，二进制位于 `/usr/local/lib/xingzhou-tls/`，单元为 `/etc/systemd/system/xingzhou-tls.service`。服务端默认启用公网目标白名单过滤（拒绝私网、回环、元数据与保留地址），并对未通过认证的连接返回静态 HTTPS 伪装页。

---

## 三、WireGuard / AmneziaWG：用 Windows 一键部署与升级

1. 在 `Xingzhou.Connect.exe` → **服务器部署** 中，将协议切换为 **WireGuard** 或 **AmneziaWG**（端口自动切换为默认 UDP `51820`）。
2. 填写服务器 IPv4、SSH 用户与端口、免密私钥、已核验 `known_hosts` 及 UDP 端口（`1024–65535`）。
3. 点 **检查服务器**，核对返回的主机名、架构、端口和来源。若是首次部署可点 **部署并导入**；若检测到已有的 `0.1.0-preview.3`、`0.3.0`、`0.4.0`、`0.4.1`、`0.5.0`、`0.5.1`、`0.6.0`、`0.7.0`、`0.7.1`、`0.7.2` 或 `0.8.0` 部署，将显示当前版本与维护操作（更新服务 / 回滚 / 重启服务 / 卸载）。
4. 私网部署可点 **测试通道**；公网节点可在连接页点 **测试出口**。

### 从 `0.1.0-preview.3` / `0.3.0` / `0.4.0` / `0.4.1` / `0.5.0` / `0.5.1` / `0.6.0` / `0.7.0` / `0.7.1` / `0.7.2` / `0.8.0` 原地升级与回滚

`0.5.0` 明确识别 `0.1.0-preview.3` 遗留的 systemd 模板（`LimitNOFILE=4096`）与当前模板（`LimitNOFILE=16384`），同时继续拒绝任何未知或被手工篡改的模板：

- 升级事务将二进制、systemd 单元与 `managed.json` 登记记录绑定为一个原子切换，完整保留旧版二进制与旧版单元哈希（`PreviousUnitHash`）。
- 升级中断或启动失败会自动中止待提交状态并恢复旧版；升级完成后可随时通过「回滚」安全切回上一版（若回滚至 `0.1.0-preview.3` 则自动恢复 `LimitNOFILE=4096` 单元），也可再次升级或卸载。

### 两种网络环境（WG / AWG）

| 环境 | 行为 |
| --- | --- |
| 私网直连 | 目标须为 RFC 1918 私网 IPv4。按 Windows 选路匹配同网段物理网卡地址并绑定该来源做 SSH 管理。服务仅监听所填局域网地址且仅接受该来源 IPv4。 |
| 公网主机 | 使用提供给客户端的公网 IPv4。网关监听主机 IPv4 UDP 端口。云防火墙与主机防火墙由主机所有者管理。 |

### WireGuard / AmneziaWG 手动命令行管理

```sh
chmod 700 xz-server
./xz-server version
sudo ./xz-server plan --mode wg --host 192.0.2.45 --port 51820
sudo ./xz-server install --mode wg --host 192.0.2.45 --port 51820
sudo ./xz-server status
```

私网模式需同时指定 `--host 192.168.42.20 --lan-source 192.168.42.21`。协议参数可选 `--mode awg`。

```sh
STAMP='替换成刚读到的部署状态标记'
(umask 077 && set -C && sudo ./xz-server claim --expect "$STAMP" > ./client.conf)
RECEIPT='替换成 Windows 实收文件的 64 位小写 SHA-256'
sudo ./xz-server ack --expect "$STAMP" --receipt "$RECEIPT"
sudo ./xz-server status
```

| 目的 | 命令 |
| --- | --- |
| 核对安装 | `sudo ./xz-server status` |
| 重启服务 | `sudo ./xz-server restart --expect "$STAMP"` |
| 升级（兼容 0.1.0-preview.3 / 0.3.0 / 0.4.0 / 0.4.1 / 0.5.0 / 0.5.1 / 0.6.0 / 0.7.0 / 0.7.1 / 0.7.2 / 0.8.0） | 在新版目录核对摘要后执行 `sudo ./xz-server upgrade --expect "$STAMP"` |
| 回到上版 | `sudo ./xz-server rollback --expect "$STAMP"` |
| 永久卸载 | `sudo ./xz-server uninstall --expect "$STAMP"` |
| 查看最近日志 | `sudo journalctl -b -u xingzhou-connect.service -n 40 --no-pager` |

纯 TCP 节点使用已有 SSH 服务和支持 TCP 转发的独立非 root 账户，无需安装行舟网关。行舟网关的目标过滤规则不适用于独立 SSH 服务。
