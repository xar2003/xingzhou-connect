# Linux 服务器部署

面向自己管理的独立 Linux 主机，每个服务实例只接受一台已配对的客户端。默认使用 WireGuard。已有合适的 WireGuard 或 AmneziaWG 服务时，可以直接导入其客户端配置。

## 1. 确认目标

需要 systemd 247 或更高版本、一个可达的 IPv4 和一个未占用的 UDP 端口。桌面端「服务器部署」可填写 IPv4 和端口，默认先生成只读预检命令。主机在 NAT 后方时，公网映射要指向同一个 UDP 端口。

在主机运行 `uname -m`。x86_64 选择 `server/xz-server-linux-amd64`，aarch64 选择 `server/xz-server-linux-arm64`。树莓派需要 64 位 Linux。先用可信渠道核对发行包和服务器的 SSH 主机公钥。

## 2. 上传和预检

在服务器新建仅自己可访问的空目录，用 SCP 或 SFTP 上传对应程序，命名为 `xz-server`。核对 `sha256sum xz-server` 与包内清单相符。在该目录执行以下命令。示例使用保留文档地址，实际操作请替换为自己的服务器地址。

```sh
chmod 700 xz-server
./xz-server version
sudo ./xz-server plan --mode wg --host 192.0.2.45 --port 51820
```

`plan` 只检查系统目录、systemd、端口占用和重名冲突，不创建服务或密钥。已有同名目录、服务、配置或导出文件时会停止。不会自动覆盖或卸载既有部署。

## 3. 安装与取回配置

确认预检通过并允许该主机提供隧道服务后，运行一次安装命令。需要 AmneziaWG 时在预检与安装中都使用 `--mode awg`。可选参数 `--client` 指定单台客户端的私有 IPv4，默认 `10.99.0.2`。可用 `--dns` 自行指定可信的公网 DNS，默认 `1.1.1.1`。

```sh
sudo ./xz-server install --mode wg --host 192.0.2.45 --port 51820
sudo systemctl is-active xingzhou-connect.service
sudo systemctl is-enabled xingzhou-connect.service
sudo ss -lun 'sport = :51820'
```

安装会创建服务配置 `/etc/xingzhou-connect/service.json`、程序 `/usr/local/lib/xingzhou-connect/xz-server` 和单元 `/etc/systemd/system/xingzhou-connect.service`，启动并设置开机运行。系统服务通过 [systemd 凭据](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html) 加载密钥，以动态用户运行。启动失败时会尝试撤销本次写入。无法确认服务停止时保留现场供核对。

原目录内生成 `xingzhou-wg.conf` 或 `xingzhou-awg.conf`，权限 0600，初始属主为 root。客户端私钥只在导出文件里，丢失后无法从服务配置恢复。若用普通 SSH 账户取回，请先在自己的专属目录确认文件名，再把这一个文件的属主改为当前用户。以下以 WireGuard 为例。

```sh
sudo chown -- "$(id -u):$(id -g)" ./xingzhou-wg.conf
chmod 600 ./xingzhou-wg.conf
```

通过已核实主机身份的 SCP 或 SFTP 取回，用行舟导入。不要粘贴文件内容或上传到代码仓库。完成导入并确认另有加密备份后，由所有者按需移除服务器端这份导出文件。

## 4. 网络与排查

- 安装程序不改 SSH、云防火墙、主机防火墙、默认路由、系统转发或 NAT。自行在云平台和主机现有防火墙中按需允许选定的 UDP 端口，保留管理入口。
- 常规服务使用用户态网络栈转发公网 IPv4 TCP 和 UDP。拒绝私网、回环、云元数据、保留地址及本机地址。没有公网管理界面。它不提供宿主机内网访问、ICMP 转发或多用户账户管理。
- 需要诊断时使用 `sudo systemctl status xingzhou-connect.service --no-pager` 和 `sudo journalctl -u xingzhou-connect.service -n 40 --no-pager`。主机启动成功不能证明外部 UDP 可达，仍要使用自己的客户端测试出口。
- 停止本服务并取消开机运行可用 `sudo systemctl disable --now xingzhou-connect.service`。该操作保留文件。重新启用使用 `sudo systemctl enable --now xingzhou-connect.service`。更换节点前先备份并确认文件归属。
- 纯 TCP 模式使用已有的 SSH 服务和支持 TCP 转发的独立非 root 账号，不需要运行上述安装命令。请自行限制 SSH 账号的转发目标。行舟 UDP 服务端的私网过滤不适用于独立 SSH 服务。

局域网验证只需临时服务。开发者可参考源码仓库 `docs/TESTING.md` 中的隔离实测步骤。
