namespace Xingzhou.Desktop;

public partial class Shell
{
#if !XZ_LAB
    string managementIdentity = "", managementHosts = DeployTarget.DefaultHosts, managementUser = "root", managementSshPort = "22";
    DeploymentPlan? previewDeployment;
#endif
    void ServerPage()
    {
#if XZ_LAB
        Say("验收工具不提供远程部署。");
#else
        var host = Input(Selected?.Host ?? "", 15);
        var user = Input(managementUser, 32);
        var sshPort = Input(managementSshPort, 5);
        int initialPort = Selected?.Protocol switch
        {
            Protocol.Tcp => 51820,
            Protocol.AnyTls => Selected.Port,
            _ => Selected?.Port ?? 51820
        };
        var port = Input(initialPort.ToString(CultureInfo.InvariantCulture), 5);
        var protocol = Dropdown(["WireGuard", "AmneziaWG", "纯 TCP · SSH", "AnyTLS (TD-TLS-1 · BBR)"], (int)(Selected?.Protocol ?? Protocol.WireGuard));
        var identity = Input(managementIdentity, 1024);
        var known = Input(preview ? "" : managementHosts, 1024);
        identity.ToolTip = "私钥文件仅由本机 OpenSSH 读取。";
        known.ToolTip = "请使用已核对过主机指纹的 known_hosts 文件。";
        var details = Stack();
        var manager = new Deployment(storage, parts, arch => Deployment.Embedded(typeof(App).Assembly, arch));
        DeploymentPlan? checkedPlan = preview ? previewDeployment : null;
        DeployTarget ReadTarget() => new(host.Text.Trim(), Validation.Number(sshPort.Text, 1, 65535, "SSH 端口"),
            user.Text.Trim(), identity.Text.Trim(), known.Text.Trim(), protocol.SelectedIndex == 0 ? "wg" : "awg", Validation.Number(port.Text, 1024, 65535, "UDP 端口"));
        void Remember()
        {
            managementIdentity = identity.Text.Trim(); managementHosts = known.Text.Trim();
            managementUser = user.Text.Trim(); managementSshPort = sshPort.Text.Trim();
        }
        Button FilePicker(TextBox box, string caption) => Btn("选择", () => Try(() =>
        {
            var file = Choose(caption, "全部文件 (*.*)|*.*", Path.GetDirectoryName(DeployTarget.DefaultHosts));
            if (file != null) box.Text = file;
        }));
        var auth = Pair(Field("SSH 私钥文件", Apart(identity, Row(Gap(8), FilePicker(identity, "选择用于登录的 SSH 私钥")))),
            Field("主机公钥记录  ·  known_hosts", Apart(known, Row(Gap(8), FilePicker(known, "选择已核验的主机记录")))));
        var ssh = Pair(Field("服务器 IPv4", host), Pair(Field("SSH 用户", user), Field("SSH 端口", sshPort), 1.25), 1.05);
        var login = PanelCard(Stack(Apart(Label("管理连接", 16, Ink, true), Badge("SSH  ·  公钥验证")), Gap(0, 12), ssh, Gap(0, 12), auth), 20);
        var portTitle = Label("UDP 端口", 13, Muted, true);
        AutomationProperties.SetName(port, "UDP 端口");
        var portField = Stack(portTitle, Gap(0, 6), port);
        var udp = Pair(Field("协议", protocol), portField, 1.65);
        var hint = Label("", 13, Muted);
        var service = PanelCard(Stack(udp, Gap(0, 12), hint), 20);
        Body.Children.Add(login);
        Body.Children.Add(service);
        Body.Children.Add(details);
        var progress = new Progress<string>(m => { if (page == 5 && busy) Say(m); });
        async Task Inspect()
        {
            if (preview || session != null) return;
            checkedPlan = null;
            Refresh();
            Remember();
            var target = ReadTarget();
            checkedPlan = await Task.Run(() => manager.Inspect(target, progress));
            Refresh();
        }
        string bundle = typeof(App).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0] ?? "0.4.1";
        async Task Apply(string operation, string text)
        {
            if (preview || session != null || checkedPlan == null) return;
            var before = checkedPlan;
            if (before.Target != ReadTarget()) throw new InputError("输入发生变化，请重新检查。");
            string warning = operation switch
            {
                "uninstall" => "将停止并删除这台服务器的行舟服务、配对密钥、所有托管版本和自启链接。本机节点会保留，无法继续使用原密钥连接。",
                "rollback" => $"将恢复版本 {(before.Remote.Recoverable ? before.Remote.Version : before.Remote.Previous)} 并重启行舟服务，保留现有配对。",
                "upgrade" => $"当前 {before.Remote.Version}  →  客户端内置 {bundle}  ({before.ImageHash[..12]})\n\n将保留当前程序供回滚，替换更早的备份并重启服务。请确认版本方向。",
                "restart" => "将重启行舟服务，使用该节点的连接会暂时中断。",
                _ => ""
            };
            if (warning != "" && MessageBox.Show(this, $"{before.Name}   ·   {before.Target.Host}:{before.Target.Port}\n\n{warning}", text,
                MessageBoxButton.YesNo, operation == "uninstall" ? MessageBoxImage.Warning : MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes) return;
            checkedPlan = null;
            ServerState state;
            try { state = await Task.Run(() => manager.Apply(before, operation, progress)); }
            catch { Refresh(); throw; }
            if (state.State == "absent")
            {
                Refresh();
                Say("已移除服务、开机启动及服务器配对文件。原本机节点仍保留。");
                return;
            }
            checkedPlan = before with { Remote = state };
            if (operation is "install" or "collect")
            {
                var id = Guid.ParseExact(state.ID, "N");
                nodes[id] = storage.Load(id);
                current = id;
                FootName.Text = nodes[id].Name;
            }
            Refresh();
            Say(operation is "install" or "collect" ? "已加密保存节点，服务器导出已移除。尚未连接。" : "服务状态与运行版本已核对，原有配对保持不变。");
        }
        async Task TestLan()
        {
            if (preview || session != null || checkedPlan == null) return;
            var plan = checkedPlan;
            if (plan.Target != ReadTarget()) throw new InputError("请重新检查服务器。");
            Say("正在通过局域网节点测试 TCP、UDP 和出口…");
            string[] lines = await Task.Run(() => manager.TestLan(plan));
            int count = lines.Skip(2).Take(2).Count(line => line.EndsWith(" VERIFIED", StringComparison.Ordinal));
            var outcome = count > 0 ? $"DNS 与 TLS 通过 {count}/2" : lines[4] == "EGRESS DNS_FAILED" ? "未取得公网 DNS 应答" : "公网 TLS 未通过";
            Say($"TCP 4/4    UDP 4/4    {outcome}", count == 0);
        }
        void Refresh()
        {
            bool tcp = protocol.SelectedIndex == 2;
            bool tls = protocol.SelectedIndex == 3;
            portTitle.Text = tls ? "TCP 端口" : "UDP 端口";
            login.Visibility = tcp || tls ? Visibility.Collapsed : Visibility.Visible;
            port.IsEnabled = !tcp && !tls;
            details.Children.Clear();
            Buttons.Children.Clear();
            void Action(string description, string op, bool primary = false)
            {
                var button = ActionButton(description, () => During(() => Apply(op, description)), primary);
                if (op == "uninstall") button.Foreground = BrushOf("#AA3B2C");
                AddActions(Buttons, button);
            }
            if (tcp)
            {
                hint.Text = "纯 TCP 使用现有 SSH 服务，不安装行舟网关。通过可信控制台核对主机公钥。";
                details.Children.Add(PanelCard(Stack(Label("SSH 转发", 16, Ink, true), Gap(0, 7),
                    Label("请使用允许 TCP 转发的独立非 root 账户。此方式无法承载 UDP。", 14, Muted),
                    Gap(0, 12), Label("cat /etc/ssh/ssh_host_ed25519_key.pub", 14, Green))));
                AddActions(Buttons, Btn("设置 TCP 节点", () => NewNode(Protocol.Tcp), true));
                Say("不会改动主机上的 SSH 设置。");
                return;
            }
            if (tls)
            {
                string sampleHost = Validation.IsV4(host.Text.Trim()) ? host.Text.Trim() : "192.0.2.45";
                hint.Text = "内置 xz-server 0.4.1 同时支持 WireGuard/AWG 网关及独立 AnyTLS (TD-TLS-1) 服务，与 SSH 22 端口完全隔离。";
                details.Children.Add(PanelCard(Stack(
                    Apart(Label("AnyTLS (TD-TLS-1 · BBR) 服务端部署", 16, Ink, true), Badge("xz-server 0.4.1")),
                    Gap(0, 8),
                    Label("上传发行包内 server/xz-server-linux-amd64（或 arm64）至 Linux 主机后，按需执行以下命令；完成后将生成的 /etc/xingzhou-tls/tls-nodes.json 取回并在行舟中一键导入。", 13, Muted),
                    Gap(0, 12),
                    Label($"1) 安装并启动 systemd 托管服务（独立 xingzhou-tls.service）：", 13, Ink, true),
                    Label($"sudo ./xz-server install-tls --host {sampleHost} --port 443 --sni node-01.xingzhou.internal", 13, Green),
                    Gap(0, 8),
                    Label("2) 仅生成证书 / PSK / tls-nodes.json（不改 systemd）：", 13, Ink, true),
                    Label($"./xz-server gen-tls-config --out-cert cert.pem --out-key key.pem --out-psk psk.hex --out-client-json tls-nodes.json --server {sampleHost} --port 443", 13, Green),
                    Gap(0, 8),
                    Label("3) 核验运行状态或安全回滚/移除：", 13, Ink, true),
                    Label("sudo ./xz-server verify-tls    |    sudo ./xz-server rollback-tls", 13, Green)), 20));
                AddActions(Buttons, Btn("导入 tls-nodes.json", PickTlsNodes), Btn("添加 AnyTLS 节点", () => NewNode(Protocol.AnyTls), true));
                Say("如已有 1.8.0 服务端导出的 tls-nodes.json，可直接点击「导入 tls-nodes.json」一键接入。");
                return;
            }
            hint.Text = DeployTarget.PrivateV4(host.Text.Trim())
                ? "私网模式  ·  仅监听所填地址，仅接受本机直连网卡的 IPv4。内置 xz-server 0.4.1 同时兼容 0.1.0-preview.3、0.3.0 与 0.4.0 升级与回滚。"
                : "自动选择 ARM64 或 x86-64（xz-server 0.4.1 支持 WireGuard/AWG 网关与独立 AnyTLS 服务，兼容 0.1.0-preview.3 / 0.3.0 / 0.4.0 升级）。请按需放行所选 UDP 端口。";
            if (session != null) { Say("请在此客户端的连接结束后管理服务器。"); return; }
            if (checkedPlan is not { } plan)
            {
                details.Children.Add(PanelCard(Stack(Label("首次部署或维护", 16, Ink, true), Gap(0, 5),
                    Label("检查主机后可一键安装并导入节点。已有 0.1.0-preview.3、0.3.0、0.4.0 或 0.4.1 部署会显示版本、更新与回滚操作。", 14, Muted)), 18, "#F0F8F6"));
                AddActions(Buttons, ActionButton("检查服务器", () => During(Inspect), true));
                Say("检查会临时上传校验程序，不安装服务。");
                return;
            }

            var r = plan.Remote;
            string label = plan.CanInstall ? "可以安装" : r.Recoverable ? "待回滚" : r.Running ? "运行中" : "待检查";
            var title = Label($"{plan.Name}   /   {plan.Architecture}", 16, Ink, true);
            title.MaxWidth = 450; title.TextTrimming = TextTrimming.CharacterEllipsis; title.TextWrapping = TextWrapping.NoWrap; title.HorizontalAlignment = HorizontalAlignment.Left;
            var summary = Stack(Apart(title, Badge(label, r.Running || plan.CanInstall ? Green : Warning)), Gap(0, 8));
            summary.Children.Add(Label(plan.CanInstall ?
                $"将安装 {r.Version} 并设为开机启动。配置交付后仅保留本机加密副本。" :
                $"版本 {r.Version}    ·    自启{(r.Enabled ? "已开启" : "未开启")}    ·    {(r.Active ? "PID " + r.PID : "未运行或检查未通过")}", 14, Muted));
            if (r.Source != "") summary.Children.Add(Label("允许的来源    " + r.Source, 13, Muted));
            if (!plan.CanInstall && r.Previous != "") summary.Children.Add(Label("可回滚版本    " + r.Previous, 13, Muted));
            if (plan.CanUpgrade) summary.Children.Add(Label("可切换至内置版本    " + bundle, 13, Muted));
            if (r.Source != "" && r.Running && !r.CanClaim && Guid.TryParseExact(r.ID, "N", out var testId) && nodes.ContainsKey(testId))
            {
                var test = ActionButton("测试通道", () => During(TestLan));
                test.ToolTip = "只通过当前直连网卡收发测试数据并检查两个公网目标的 DNS 和 TLS。不切换网络。";
                details.Children.Add(PanelCard(Apart(summary, test), 18, "#F0F8F6"));
            }
            else details.Children.Add(PanelCard(summary, 18, "#F0F8F6"));
            AddActions(Buttons, ActionButton("刷新", () => During(Inspect)));
            if (plan.CanInstall) Action("部署并导入", "install", true);
            else if (r.Recoverable) Action("恢复上次版本", "rollback", true);
            else
            {
                Action("卸载", "uninstall");
                if (r.Enabled) Action("重启服务", "restart");
                if (plan.CanRollback) Action("回滚", "rollback");
                if (r.CanClaim && r.Running) Action("取回节点", "collect", true);
                else if (plan.CanUpgrade) Action("更新服务", "upgrade", true);
                else if (Guid.TryParseExact(r.ID, "N", out var local) && nodes.ContainsKey(local))
                    AddActions(Buttons, Btn("查看节点", () => { current = local; Go(0); }, true));
            }
            Say(plan.CanInstall ? "不会改动防火墙、SSH 或默认路由。" : r.CanClaim ? "节点待取回，请先完成交付。" : "已核对服务端记录。");
        }
        void Invalidate() { checkedPlan = null; Refresh(); }
        foreach (var box in new[] { host, port, user, sshPort, identity, known }) box.TextChanged += (_, _) => Invalidate();
        protocol.SelectionChanged += (_, _) => Invalidate();
        AddActions(Tools, Btn("复制预检命令", () => Try(() =>
        {
            if (protocol.SelectedIndex == 2) { Clipboard.SetText("cat /etc/ssh/ssh_host_ed25519_key.pub"); Say("已复制主机公钥查看命令。"); return; }
            if (protocol.SelectedIndex == 3)
            {
                string sampleHost = Validation.IsV4(host.Text.Trim()) ? host.Text.Trim() : "192.0.2.45";
                Clipboard.SetText($"sudo ./xz-server install-tls --host {sampleHost} --port 443 --sni node-01.xingzhou.internal");
                Say("已复制 AnyTLS 服务端安装命令。");
                return;
            }
            var t = ReadTarget();
            if (!Validation.IsV4(t.Host)) throw new InputError("请输入服务器 IPv4。");
            var nic = t.Source();
            Clipboard.SetText($"sudo ./xz-server plan --mode {t.Mode} --host {t.Host} --port {t.Port}" + (nic == null ? "" : " --lan-source " + nic.Source));
            Say("请在已上传并核对 xz-server 的 Linux 目录运行。");
        })));
        Refresh();
#endif
    }
}
