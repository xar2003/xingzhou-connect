# 行舟 Connect 验收记录

## 0.1.0-preview.2 · 独立 Windows 电脑接管通过

2026 年 12 月 23 日，独立测试机运行[Windows 接管验收包](TAKEOVER.md)，依次完成 WireGuard 和 AmneziaWG 两轮测试。Windows 实际启用了临时虚拟网卡、自动路由和 DNS。测试对端在同机回环，外部服务器未参与此轮。

| 检查 | WireGuard | AmneziaWG |
| --- | --- | --- |
| 每轮检查 | 26/26 | 26/26 |
| 管理员会话、测试网卡与本地加密对端 | 通过 | 通过 |
| 两个目标的 IPv4 选路与网卡 DNS | 通过 | 通过 |
| 标准 UDP 53 与 Windows 系统解析 | 均返回预期测试地址 | 均返回预期测试地址 |
| TCP 和 UDP 挑战应答 | 各 10/10 | 各 10/10 |
| 托盘前后持续收发 | 复用同一 TCP 连接完成 8 次 | 复用同一 TCP 连接完成 8 次 |
| 应用阻止、网站策略、会话内新增网站及复测 | 通过 | 通过 |
| 正常断开、网卡移除、临时配置清理 | 通过 | 通过 |
| 地址、网关、DNS、IPv4 单播路由和抽样选路 | 与本轮接管前相同 | 与本轮接管前相同 |

一行摘要与 JSON 事件回放一致。文本明细和 JSON 共 54 条对应记录，含开始和结束标记，全部通过。两轮间先清理再重新建卡。托盘测试覆盖单个协议内的连接连续性，未测试跨协议会话迁移。实际使用测试程序发起 HTTP 请求，未操作真实浏览器。

本轮的独立 DNS 检查通过。下方的树莓派试验同时保留了已有 VPN，第二张网卡的标准 DNS 流量命中了现有拦截规则。两次试验分别保留各自的结论。

## 0.1.0-preview.2 · Windows 隔离接管

2026 年 12 月 23 日，Windows x64 与 Raspberry Pi 5 通过同一条有线链路实测。测试构建复用了界面、UAC、进程通信、混合网络栈、规则和两种协议，专门替换了入站范围和试验对端。测试未接管其他应用的默认路由。完整接管的可携带工具单列在[验收工具说明](TAKEOVER.md)。

| 检查 | WireGuard | AmneziaWG |
| --- | --- | --- |
| 普通界面、管理员进程与真实临时网卡 | 通过 | 通过 |
| 普通 Windows 套接字的随机数往返 | TCP 10/10，UDP 10/10 | TCP 10/10，UDP 10/10 |
| 窗口关闭到托盘，再恢复 | 前 8 次 TCP 往返复用同一套接字 | 前 8 次 TCP 往返复用同一套接字 |
| 应用阻止、网页允许和阻止、运行期网站更新、复测允许项 | 通过 | 通过 |
| 节点 DNS 及 TLS、同一网卡的独立 DNS 对照 | 通过 | 通过 |
| 标准 UDP 53 | 原有隧道的 Windows 过滤规则丢弃 | 同一规则丢弃 |
| 退出及清理 | 临时设备已移除，地址、网关、DNS 和 IPv4 路由与基线相同 | 同左 |

两种协议的原始总评保留为 PARTIAL。只读查询命中同一条现有的 sing-tun IPv4 DNS 阻止规则。受测网卡关闭自动路由和严格路由，未设置系统 DNS。未停用原隧道或调整其防护。此结果不能用于推断公网协议或端口的可用性。

普通窗口首次连接管理员进程时，管道客户端报告拒绝访问，服务端收发均为零。[微软的 PipeOptions 文档](https://learn.microsoft.com/en-us/dotnet/api/system.io.pipes.pipeoptions?view=net-10.0)说明了 Windows 对提权级别的检查。保留服务端当前用户 ACL，增加首实例约束。提权客户端在读取节点前校验管道归属、发起用户、进程、程序路径和会话。修正后两种协议均完成实机测试。Windows 常规回归通过 73 项断言，包含管道正确身份和错误进程号。常规客户端与测试工具分开构建。

系统可能短暂保留无地址接口行。仅在设备不存在、没有地址或 DNS 或网关且接口未启用的情况下接受这条历史记录。路由表与选路单独核对。

### 可携带的接管验收包

将最终 ZIP 解压到路径含中文和空格的空目录后，复核了清单内的 483 个文件及清单本身。启动跟踪显示使用了包里的 .NET 10.0.16。两个协议的回环加密收发、测试域名解析与 HTTP 应答均通过无网卡自检。在使用其他隧道的电脑上，预检界面显示“暂不接管”，禁用了启动按钮。

本轮还修正了一行摘要将最后一个协议的“仅自检”显示为“未完成”的问题。结束标记单独归入整轮，打包时检查两个协议的明细、摘要和 JSON 是否一致。新增 7 项报告断言后，Windows 回归共通过 80 项。初次实机验收的原始明细保持不变。

独立电脑的实测报告另行核对，见本页首节。仅运行 `--selfcheck` 时不会创建网卡。执行方法和结果判读见[接管验收](TAKEOVER.md)。

## 0.1.0-preview.1 · 无网卡测试

2026-12-23 的本地预览构建。测试使用临时身份和独立目录，示例地址只用于说明。未调用正式安装入口，未切换 Windows 主机的 VPN。个人服务器、设备标识和真实配置不随源码提供。

## 已实测

| 范围 | 结果 |
| --- | --- |
| Windows x64 与 Linux ARM64 的 WireGuard | 通过。单独的有线链路，隧道内 TCP 4/4、UDP 4/4。经节点 DNS 解析后，两站 TLS 均通过。 |
| 同一链路的 AmneziaWG | 通过。同一端口顺序测试，独立身份。TCP 4/4、UDP 4/4，两站 TLS 均通过。 |
| Linux ARM64 的纯 TCP | 本机回环 SSH 测试通过。临时公钥认证后 3 次往返，换错主机公钥时拒绝连接。未验证真实外部 SSH 转发。 |
| Linux 运行条件 | Raspberry Pi 5、Ubuntu 24.04、systemd 255。两种协议均通过 plan，真实 serve 以临时动态用户运行，未启用开机启动。测试结束核实端口、临时单元、临时密钥和目录均已移除。 |
| Go | 三种内核的回环用例、规则顺序、输入校验、隧道诊断、错误公钥、故障分类、用户态网关、私网隔离、文件冲突和暂存回滚测试通过。amd64 和 arm64 两个 Linux 程序均已构建。 |
| Windows 组件 | 71 项断言通过，覆盖组件按需准备、同版 ZIP 与 EXE、损坏拒绝与修复、配置导入、规则、网卡选择、双管道、DPAPI 和篡改。 |
| 浏览器 | 5 组 JavaScript 模拟测试通过，覆盖扩展身份、规则、域名最小传递、单次授权、断开、拒绝和清理。双管道用例使用真实的本机管道和模拟的浏览器身份。 |
| 发布包 | 从发布的 EXE 离线验证三个嵌入组件并渲染 10 张界面预览。打包后解读全部文件，逐个核对 SHA-256。 |

首轮对照中，两种协议的隧道内往返均通过，单独检测固定地址的 TLS 失败。同一目标从网关本机访问也超时，另外两站可达。更新后改用节点内 DNS 和两个独立的 TLS 目标，复测结果如表。这个实验不能确定原固定地址超时的上游原因。

## 本机构建

本次使用 Go 1.27.5、.NET 10 SDK、PowerShell 7.7 和 Node.js 24。Windows x64 构建入口为 `scripts/Build.ps1`，可在已经准备好模块缓存的环境使用 `-Offline`。系统需要允许当前用户创建和访问仅当前用户可用的测试命名管道。程序编译不能替代测试进程成功退出。

```powershell
pwsh -NoProfile -File ./scripts/Build.ps1 -Offline
node --test ./tests/browser.test.mjs
dotnet ./tests/bin/Release/net10.0-windows/Xingzhou.Tests.dll ./artifacts/packages
```

不直接运行外部来源的安装脚本。测试代码和运行用户均不需要 Windows 管理员权限。

## 复现实验室测试

以下实验只用于自己授权的、空闲的独立局域网。两个端点需使用不同的私有 IPv4，同一条有线子网，服务端另有可用出口。每次只运行一种协议，使用空闲的非特权 UDP 端口。工作目录为本次独占，临时文件不能提交到仓库。

1. 在 Linux 主机建立仅当前用户可访问的临时目录，放入校验过的 `xz-server`。普通用户运行下面的命令，按现场替换两个私网地址和端口。客户端局域网源地址是第一个参数，服务器自己的接口地址是第二个地址。
2. `trial` 仅生成测试身份，目录已存在时停下。通过 systemd 的临时单元启动同一个 `serve` 程序，并用 `LoadCredential` 传递临时服务配置。程序在允许执行的非个人目录内，目录及程序由 root 持有，动态用户只有读取和执行权限。

```sh
umask 077
./xz-server trial 192.168.42.2 --mode wg --host 192.168.42.1 --port 42070
bin=$(sudo mktemp -d /opt/xingzhou-test.XXXXXXXX)
sudo install -o root -g root -m 755 ./xz-server "$bin/xz-server"
sudo chmod 755 "$bin"
unit="xingzhou-trial-$(basename "$bin")"
sudo systemd-run --unit="$unit" --collect --service-type=notify \
  --property=DynamicUser=yes --property=RuntimeMaxSec=200s \
  --property=NoNewPrivileges=yes --property=PrivateDevices=yes \
  --property=PrivateTmp=yes --property=ProtectSystem=strict \
  --property=ProtectHome=yes --property=CapabilityBoundingSet= \
  --property="LoadCredential=profile:$PWD/trial-wg/service.json" \
  "$bin/xz-server" serve
sudo systemctl is-active "$unit.service"
sudo ss -lun 'sport = :42070'
```

3. 在 Windows 上使用已核验主机公钥的 SSH 连接，直接把临时客户端文件经管道送进测试进程。下例假设远端临时目录名为 `lab` 且位于用户主目录。在 PowerShell 7.4+ 运行。若使用不同目录，请先改正远端文件路径。不要单独运行输出配置的左半段命令。

```powershell
ssh.exe -T -o StrictHostKeyChecking=yes user@192.168.42.1 'cat lab/trial-wg/client.conf' | dotnet ./tests/bin/Release/net10.0-windows/Xingzhou.Tests.dll --lan ./artifacts wg 192.168.42.1 42070 192.168.42.2
```

4. 内核的 `trial` 命令没有 TUN 入口，要求私有源地址和对端。服务端只在配对加密连接内部应答保留文档地址上的固定长度挑战，不对主机开放诊断 TCP 端口。先检查两种传输各 4 次往返，然后经实际节点解析 DNS 并分别验证两站 TLS。返回码 0 表明往返及至少一站 TLS 成功，8 表明通道有应答但公网检测未通过。完整双站验收还要求两行 PROBE 都显示 VERIFIED。
5. 测完停止这一临时单元，确认已关闭并核对端口。只清理本轮新建的 `trial-wg` 目录里的 `client.conf`、`service.json`，以及本次 `mktemp` 生成的程序和空目录。改用 `awg` 时同步替换协议和测试目录，不能复用身份。
6. 正式服务的 `install` 命令会持久写入并开机启用，和上面的临时实验分开验收。

## 仍需独立验收

- 在独立 Windows 环境验证常规客户端与实际公网节点的端到端通信、IPv6 行为、异常退出和断电后的网络恢复。
- 用实际 Chrome 与 Edge 登记新接口，分别验证同一网站的弹窗和首次选择。浏览器模拟不等于实机扩展验收。
- 在空白 Linux 主机上验证正式安装、重启后启动与卸载。Linux x86-64 暂为构建与静态检查结果。
- 公网跨运营商表现、长时间稳定性、拥塞吞吐与原有会话跨协议保持仍未测定。
