# 行舟 Connect 服务端

一台独立 Linux 主机对应一个服务、一种 UDP 协议和一台已配对客户端。Windows 端已内置 Linux ARM64 与 x86-64 两个程序。日常部署从「服务器部署」页完成，不需要先装 WireGuard 客户端、拷贝命令或登录网页管理面板。已有可用配置时可直接导入。使用纯 TCP 的用户见文末。

## 用 Windows 部署

1. 准备自己有权管理的 64 位 Linux 主机，使用 systemd 247 或更高版本。需要一个可达的 IPv4、一个未占用的 UDP 端口（1024–65535）、可写的系统安装目录及允许执行临时程序的 `/var/tmp`。桌面端依赖 Windows 自带的 OpenSSH 客户端。远端登录用户需为 root 或已有非交互 `sudo -n` 管理权限的账户。请勿为了安装而关闭主机验证、放宽 SSH 登录策略或给普通账户添加任意免密 sudo 权限。
2. 准备已登记的 SSH 私钥和 `known_hosts`。从可信服务器控制台核对主机公钥指纹，先完成首次信任登记，再使用行舟。自定义 SSH 端口的记录采用 `[地址]:端口`。行舟使用[严格主机密钥检查](https://man.openbsd.org/ssh_config.5#StrictHostKeyChecking)，禁用代理转发、自动登记和密码提示。当前只接受本机文件和无需交互的专用私钥。SSH 私钥由本机 OpenSSH 使用，不会复制到服务端。
3. 在普通权限下打开 `Xingzhou.Connect.exe` → **服务器部署**。填服务器 IPv4、SSH 用户与端口，选择私钥与主机记录，选择 WireGuard 或 AmneziaWG 及 UDP 端口。SSH 端口与 UDP 端口分别填写。
4. 点 **检查服务器**，核对返回的主机名、架构、端口和来源。这一步会上传、核对并运行临时助手，正常退出时移除，不安装服务。看到已有服务时会显示当前版本和维护按钮。修改任一输入后需重新检查。
5. 确认目标无误后，点 **部署并导入**。程序安装服务并设置开机启动，验证就绪、运行权限、版本、主进程与监听端口，再通过 SSH 将配对配置交给本机内核做离线校验。Windows 加密保存并回读成功后才确认交付。此时不会接管系统网络。
6. 私网部署可点 **测试通道**。公网节点可在连接页点 **测试出口**。只在需要系统分流时点「连接」。已启用另一条隧道时，常规连接与出口测试仍受冲突保护。

### 两种网络环境

| 环境 | 行为 |
| --- | --- |
| 私网直连 | 目标须为 RFC 1918 私网 IPv4。按 Windows 到目标的选路寻找唯一的同网段物理网卡地址，绑定该来源做 SSH 管理。服务仅监听所填的局域网地址且仅接受这个来源 IPv4。两端的地址应保持稳定。换网段或来源后请先重新核对，不自动扩大准入。 |
| 公网主机 | 使用提供给客户端的公网 IPv4。网关监听主机 IPv4 UDP 端口。云防火墙、主机防火墙和 NAT 映射由主机所有者管理。使用地址映射时须确保外部和内部 UDP 端口一致，且同一目标地址可以用于 SSH。 |

局域网的「测试通道」使用本机已经配对的节点和服务器记录的直连网卡。它通过加密通道完成 TCP、UDP 各四次往返，再对微软和苹果两个公共站点分别做 DNS 和 TLS 检查，不创建 TUN，不替换默认路由、系统 DNS 或现有 VPN。显示 1/2 表示仅一站成功。普通「连接」依赖有网关的上网网卡，调试口上的通道测试不代表整机已通过该口上网。

## 维护与恢复

再次进入「服务器部署」，用同一个地址、协议、端口和 SSH 身份检查。部署操作与手动命令使用相同的状态核对。选择操作前，请确认无其他人正使用该节点。

| 操作 | 实际影响 |
| --- | --- |
| 刷新 | 查询服务、版本、自启状态、进程和配对交付情况，不重启。 |
| 取回节点 | 处理刚装好就断开或本机保存失败的情况。先查询，仍显示待取回时再操作，避免重复安装。服务器保留原始待交付文件，收到匹配的回执后将其移除。已完成交付的私钥无法从服务器重新导出。 |
| 重启服务 | 仅重启行舟服务，连接短暂中断。重新检查运行权限、端口和进程，不重启 Linux。 |
| 更新服务 | 切换到客户端内置程序，确认框显示当前与目标版本。按程序哈希区分版本，需自行核对更新方向。保留上一份可用程序，新的更新会淘汰更早的备份。 |
| 回滚 | 切换到上一份已验证程序。原有服务器配置和配对不变。成功后可再回到另一版。首次安装无上一版。 |
| 卸载 | 需要确认。停止服务并删除配对、受管程序、单元、自启链接和记录。会保留 Windows 节点及系统日志。卸载无法通过「回滚」撤销，重新安装会生成新的配对。 |

- 首次启动失败会尝试清除本轮安装，并复核服务和目录已移除。更新或回滚的新程序未通过启动检查会自动恢复原版并重新验证。如果出现「待回滚」，请先核对主机和剩余文件，再选择「恢复上次版本」。
- 超时或连接断开时，先刷新状态。手动改写的文件、额外文件、覆盖配置、陌生服务或过期确认信息会导致拒绝操作。旧版没有受管记录的部署不自动接管。请保留现场，核实后单独安排迁移。
- Windows 节点使用当前账户的 DPAPI 存在 `%LOCALAPPDATA%\XingzhouConnect\profiles`。加密的 `.vault` 文件不能单独用作跨机器恢复包。需要可迁移备份时，使用下文的手动交付方式，并在确认交付前另存安全的加密备份。
- 管理命令通过 SSH 发送。系统不开放远程 Web 面板。临时助手在 `/var/tmp/xz-setup.*` 内运行，上传前后比对 SHA-256。没有预设开放额外端口，安装程序不修改防火墙、SSH、默认路由、内核转发或 NAT。

## 手动安装和状态检查

使用 `uname -m` 确认架构。将运行包的 `server/xz-server-linux-arm64`（aarch64）或 `server/xz-server-linux-amd64`（x86_64）上传到受保护的空目录，改名为 `xz-server`，用可信渠道提供的摘要核对 `sha256sum xz-server`。下面的地址仅作文档示例，请换成自己的主机。两条安装命令都用相同参数。已通过桌面安装时跳过安装命令。

```sh
chmod 700 xz-server
./xz-server version
sudo ./xz-server plan --mode wg --host 192.0.2.45 --port 51820
```

预检返回 `planned` 且其参数无误后，再执行安装。

```sh
sudo ./xz-server install --mode wg --host 192.0.2.45 --port 51820
sudo ./xz-server status
sudo systemctl is-active xingzhou-connect.service
sudo systemctl is-enabled xingzhou-connect.service
sudo ss -lun 'sport = :51820'
```

私网模式需要在 `plan` 和 `install` 中同时指定 `--host 192.168.42.20 --lan-source 192.168.42.21`，分别表示服务器和客户端的同网段 IPv4。协议参数可选 `--mode awg`。桌面自动交付使用默认客户端地址 `10.99.0.2` 和 DNS `1.1.1.1`。使用 `--client` 或 `--dns` 自定义参数时，请手动交付并导入配置。

### 取回一次性配置

推荐从 Windows 重新检查并点「取回节点」。若选择手动交付，请在仅本人可访问的目录执行。`STAMP` 填写本次 `status` 输出中的 `Stamp`，需同时确认 `State=ready`、`CanClaim=true`。不要把配置输出到控制台、聊天、提交记录或日志中。

```sh
STAMP='替换成刚读到的部署状态标记'
(umask 077 && set -C && sudo ./xz-server claim --expect "$STAMP" > ./client.conf)
```

命令成功后，通过已核实的 SFTP 或 SCP 将这份配置取回，核对两端文件 SHA-256。先在本机导入、确认能回读，另做加密备份。用 **Windows 实收文件** 的 64 位小写十六进制 SHA-256 作为 `RECEIPT`。示例在 PowerShell 中只输出摘要。

```powershell
(Get-FileHash -LiteralPath .\client.conf -Algorithm SHA256).Hash.ToLowerInvariant()
```

在 Linux 端确认该摘要与刚导出的文件一致后发送回执。

```sh
RECEIPT='替换成实收文件的摘要'
sudo ./xz-server ack --expect "$STAMP" --receipt "$RECEIPT"
sudo ./xz-server status
```

`CanClaim=false` 表示受管交付文件已移除。手动产生的 `client.conf` 仍需由所有者在两端核对路径并清理。再次收到待交付状态时先核对原节点，不要创建第二套配对。安装后保留一个受信任的安装包用于后续管理。

### 版本维护

`status` 不需要参数。每次更改前重新查询状态并核对 ID、主机与版本。以下命令互相独立，每次只选所需的一项，不要整段执行。将 `$STAMP` 设为最新状态标记。

| 目的 | 命令 |
| --- | --- |
| 核对安装 | `sudo ./xz-server status` |
| 重启服务 | `sudo ./xz-server restart --expect "$STAMP"` |
| 升级 | 在新版本安装包所在目录核对该程序和摘要，再执行 `sudo ./xz-server upgrade --expect "$STAMP"` |
| 回到上版 | `sudo ./xz-server rollback --expect "$STAMP"` |
| 永久卸载 | 确认可以销毁服务器配对后执行 `sudo ./xz-server uninstall --expect "$STAMP"` |
| 查看最近日志 | `sudo journalctl -b -u xingzhou-connect.service -n 40 --no-pager` |

管理器维护 `/etc/xingzhou-connect/` 的配置与记录、`/usr/local/lib/xingzhou-connect/` 下的版本和入口、`/etc/systemd/system/xingzhou-connect.service` 及 `multi-user.target.wants` 中的自启链接。启动采用 [systemd 就绪通知](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html) 和[动态用户及服务凭据](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)。不要手工覆盖已托管的二进制、单元或记录。

服务器在用户态转发公网 IPv4 TCP 和 UDP，拒绝私网、回环、云元数据、保留及宿主机地址。仅受限私网部署支持内置的隧道测试目标。服务没有 ICMP 转发、多用户管理和内网访问功能。服务就绪与外部 UDP 可达需分别验证。

纯 TCP 节点使用已有 SSH 服务和支持 TCP 转发的独立非 root 账户，无需安装网关。请单独限制 SSH 转发目标。行舟网关的目标过滤规则不适用于独立 SSH 服务。
