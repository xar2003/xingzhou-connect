# 0.1.0-preview.1 验收记录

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

- 在一台可切换的 Windows 测试机上，验证 UAC、TUN、应用识别、DNS、断开恢复、托盘保持，以及异常关闭后的路由。现有客户端和新程序请勿同时接管。
- 用实际 Chrome 与 Edge 登记新接口，分别验证同一网站的弹窗和首次选择。浏览器模拟不等于实机扩展验收。
- 在空白 Linux 主机上验证正式安装、重启后启动与卸载。Linux x86-64 暂为构建与静态检查结果。
- 公网跨运营商表现、长时间稳定性、拥塞吞吐与原有会话跨协议保持仍未测定。
