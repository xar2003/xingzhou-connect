# 行舟 Connect 服务端（`xz-server` 0.4.1）

内置的 `xz-server` `0.4.1`（提供 Linux ARM64 与 x86-64 两个静态二进制）同时支持两类相互隔离的托管服务：

1. **WireGuard / AmneziaWG 用户态网关（`xingzhou-connect.service`）**：一台主机对应一个 UDP 端口与一个配对客户端，支持从 Windows「服务器部署」页一键安装、重启、升级、回滚和卸载，并**兼容从 `0.1.0-preview.3`（`LimitNOFILE=4096`）平滑原地升级与回滚**。
2. **AnyTLS · TD-TLS-1 传输服务（`xingzhou-tls.service`）**：独立监听 TCP（默认 443，禁止占用 22），采用 TLS 1.3 + EKM-HMAC-SHA256 双向认证 + 主动探测伪装 + 零子进程内核 BBR/fq 遥测，并自动生成可供 Windows 客户端一键导入的 `tls-nodes.json`。

两套服务使用独立的配置目录、二进制目录与 systemd 单元，互不干扰，且绝不改动主机的 SSH 配置或防火墙。

---

## 一、WireGuard / AmneziaWG：用 Windows 一键部署与升级

1. 准备自己有权管理的 64 位 Linux 主机，使用 systemd 247 或更高版本。需要可达的 IPv4、未占用的 UDP 端口（1024–65535）、可写系统目录及允许执行临时程序的 `/var/tmp`。桌面端依赖 Windows 自带 OpenSSH，远端登录用户需为 root 或已有非交互 `sudo -n` 权限。
2. 准备已登记的免密专用 SSH 私钥和 `known_hosts`（自定义端口记录格式为 `[地址]:端口`）。行舟启用[严格主机密钥检查](https://man.openbsd.org/ssh_config.5#StrictHostKeyChecking)，禁用代理转发、自动登记与密码提示。
3. 以普通权限打开 `Xingzhou.Connect.exe` → **服务器部署**，填写服务器 IPv4、SSH 用户与端口、私钥、主机记录、协议（WireGuard 或 AmneziaWG）及 UDP 端口。
4. 点 **检查服务器**，核对返回的主机名、架构、端口和来源。若是首次部署可点 **部署并导入**；若检测到已有的 `0.1.0-preview.3`、`0.3.0`、`0.4.0` 或 `0.4.1` 部署，将显示当前版本与维护操作（更新服务 / 回滚 / 重启服务 / 卸载）。
5. 私网部署可点 **测试通道**；公网节点可在连接页点 **测试出口**。

### 从 `0.1.0-preview.3` / `0.3.0` / `0.4.0` 原地升级与回滚

`0.4.1` 明确识别 `0.1.0-preview.3` 遗留的 systemd 模板（`LimitNOFILE=4096`）与当前模板（`LimitNOFILE=16384`），同时继续拒绝任何未知或被手工篡改的模板：

- 升级事务将二进制、systemd 单元与 `managed.json` 登记记录绑定为一个原子切换，完整保留旧版二进制与旧版单元哈希（`PreviousUnitHash`）。
- 升级中断或启动失败会自动中止待提交状态并恢复旧版；升级完成后可随时通过「回滚」安全切回 `0.1.0-preview.3`（恢复对应 `LimitNOFILE=4096` 单元），也可再次升级或卸载。

### 两种网络环境

| 环境 | 行为 |
| --- | --- |
| 私网直连 | 目标须为 RFC 1918 私网 IPv4。按 Windows 选路匹配同网段物理网卡地址并绑定该来源做 SSH 管理。服务仅监听所填局域网地址且仅接受该来源 IPv4。 |
| 公网主机 | 使用提供给客户端的公网 IPv4。网关监听主机 IPv4 UDP 端口。云防火墙与主机防火墙由主机所有者管理。 |

### 维护与恢复

| 操作 | 实际影响 |
| --- | --- |
| 刷新 | 查询服务、版本、自启状态、进程和配对交付情况，不重启。 |
| 取回节点 | 处理首次安装后交付中断的情况。收到匹配回执后移除服务器待交付副本；已完成交付的私钥无法重新导出。 |
| 重启服务 | 仅重启行舟服务，连接短暂中断，不重启 Linux。 |
| 更新服务 | 切换到客户端内置 `0.4.1` 程序并保留上一版供回滚（含旧版模板信息）。 |
| 回滚 | 切换到上一份已验证程序与对应 systemd 单元，原有配对不变。 |
| 卸载 | 需要确认。停止服务并删除配对、托管程序、单元、自启链接和记录；Windows 本机节点保留。 |

---

## 二、AnyTLS (TD-TLS-1 · BBR) 服务端部署与维护

`xz-server` `0.4.1` 内置完整的 TD-TLS-1 服务端与 systemd 生命周期命令，与 `xingzhou-connect.service`（WG/AWG）和 SSH 22 端口完全隔离。

上传发行包中的 `server/xz-server-linux-amd64`（x86_64）或 `server/xz-server-linux-arm64`（aarch64）至受保护目录，改名为 `xz-server` 并核对 `SHA256SUMS`。下方地址均为 RFC 5737 示例地址，请替换为自己的服务器 IPv4。

### 1. 一键安装托管服务（推荐）

```sh
chmod 700 xz-server
./xz-server version
sudo ./xz-server install-tls --host 192.0.2.45 --port 443 --sni node-01.xingzhou.internal --wan-dev enp1s0
```

- 自动生成 ECDSA P-256 自签证书、64 位十六进制 PSK 与 `xingzhou-contract/v1` 格式的客户端配置 `/etc/xingzhou-tls/tls-nodes.json`（权限 `0600`）。
- 写入并启用独立受限单元 `/etc/systemd/system/xingzhou-tls.service`（`DynamicUser=yes`、`LoadCredential` 传递私钥与 PSK、仅在端口 < 1024 时授予 `CAP_NET_BIND_SERVICE`、禁止监听 22 端口）。
- 若首次启动未就绪，自动完整回滚清理全部目录与单元。
- 完成后通过已核验的 SCP/SFTP 取回 `/etc/xingzhou-tls/tls-nodes.json`，在 Windows 客户端首页点「导入 tls-nodes.json」即可一键加密接入。

### 2. 仅生成凭据与客户端配置（不改动 systemd）

```sh
./xz-server gen-tls-config \
  --out-cert ./cert.pem \
  --out-key ./key.pem \
  --out-psk ./psk.hex \
  --out-client-json ./tls-nodes.json \
  --server 192.0.2.45 \
  --port 443 \
  --sni node-01.xingzhou.internal
```

### 3. 核验状态、回滚与运行日志

| 目的 | 命令 |
| --- | --- |
| 核验 AnyTLS 服务状态 | `sudo ./xz-server verify-tls` |
| 回滚至上一版（单版本时安全卸载 `xingzhou-tls`） | `sudo ./xz-server rollback-tls` |
| 手动前台运行（配合自建凭据） | `./xz-server serve-tls --listen :443 --cert ./cert.pem --key ./key.pem --psk-file ./psk.hex --wan-dev enp1s0` |
| 查看最近运行日志 | `sudo journalctl -b -u xingzhou-tls.service -n 40 --no-pager` |

AnyTLS 托管路径独立于 WG/AWG：配置位于 `/etc/xingzhou-tls/`，二进制位于 `/usr/local/lib/xingzhou-tls/`，单元为 `/etc/systemd/system/xingzhou-tls.service`。服务端默认启用公网目标白名单过滤（拒绝私网、回环、元数据与保留地址），并对未通过认证的连接返回静态 HTTPS 伪装页。

---

## 三、WireGuard / AmneziaWG 手动命令行管理

```sh
chmod 700 xz-server
./xz-server version
sudo ./xz-server plan --mode wg --host 192.0.2.45 --port 51820
sudo ./xz-server install --mode wg --host 192.0.2.45 --port 51820
sudo ./xz-server status
```

私网模式需同时指定 `--host 192.168.42.20 --lan-source 192.168.42.21`。协议参数可选 `--mode awg`。

### 手动取回一次性配置

```sh
STAMP='替换成刚读到的部署状态标记'
(umask 077 && set -C && sudo ./xz-server claim --expect "$STAMP" > ./client.conf)
```

在 Windows 核对实收文件 SHA-256 并导入加密保存后，发回回执以移除服务端待交付副本：

```sh
RECEIPT='替换成 Windows 实收文件的 64 位小写 SHA-256'
sudo ./xz-server ack --expect "$STAMP" --receipt "$RECEIPT"
sudo ./xz-server status
```

### 常用维护命令（WG / AWG）

| 目的 | 命令 |
| --- | --- |
| 核对安装 | `sudo ./xz-server status` |
| 重启服务 | `sudo ./xz-server restart --expect "$STAMP"` |
| 升级（兼容 0.1.0-preview.3） | 在新版目录核对摘要后执行 `sudo ./xz-server upgrade --expect "$STAMP"` |
| 回到上版 | `sudo ./xz-server rollback --expect "$STAMP"` |
| 永久卸载 | `sudo ./xz-server uninstall --expect "$STAMP"` |
| 查看最近日志 | `sudo journalctl -b -u xingzhou-connect.service -n 40 --no-pager` |

纯 TCP 节点使用已有 SSH 服务和支持 TCP 转发的独立非 root 账户，无需安装行舟网关。行舟网关的目标过滤规则不适用于独立 SSH 服务。
