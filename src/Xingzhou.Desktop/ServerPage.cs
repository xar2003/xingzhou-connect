namespace Xingzhou.Desktop;

public partial class Shell
{
#if !XZ_LAB
    string managementIdentity = "",
           managementHosts = DeployTarget.DefaultHosts,
           managementUser = "root",
           managementSshPort = "22",
           managementTlsSni = DeployTarget.DefaultTlsSni,
           managementTlsWanDev = "";
    DeploymentPlan? previewDeployment;
#endif
    void ServerPage()
    {
#if XZ_LAB
        Say("验收工具不提供远程部署。");
#else
        var initialPlan = preview ? previewDeployment : null;
        int initialProtocol = initialPlan != null
            ? initialPlan.Target.Mode switch { "awg" => 1, "tls" => 3, _ => 0 }
            : (Selected != null ? (int)Selected.Protocol : (int)Protocol.AnyTls);
        string initialHost = initialPlan != null ? initialPlan.Target.Host : (Selected?.Host ?? "");
        int initialPort = initialPlan != null
            ? initialPlan.Target.Port
            : Selected?.Protocol switch
            {
                Protocol.Tcp => 51820,
                Protocol.AnyTls => Selected.Port,
                Protocol.WireGuard or Protocol.AmneziaWG => Selected.Port,
                _ => 443
            };
        string initialSni = initialPlan is { Target.Mode: "tls" }
            ? initialPlan.Target.EffectiveSni
            : Selected?.Protocol == Protocol.AnyTls && !string.IsNullOrWhiteSpace(Selected.TlsSni)
                ? Selected.TlsSni
                : (string.IsNullOrWhiteSpace(managementTlsSni) ? DeployTarget.DefaultTlsSni : managementTlsSni);
        string initialWanDev = initialPlan is { Target.Mode: "tls" } ? initialPlan.Target.WanDev : managementTlsWanDev;

        var host = Input(initialHost, 15);
        var user = Input(managementUser, 32);
        var sshPort = Input(managementSshPort, 5);
        var port = Input(initialPort.ToString(CultureInfo.InvariantCulture), 5);
        var protocol = Dropdown(["WireGuard", "AmneziaWG", "纯 TCP · SSH", "AnyTLS (TD-TLS-1 · BBR)"], initialProtocol);
        var identity = Input(managementIdentity, 1024);
        var known = Input(preview ? "" : managementHosts, 1024);
        var sni = Input(initialSni, 253);
        var (wanBox, wanDev, _) = PlaceholderInput("自动识别（默认）", 32, 38);
        wanDev.FontSize = 14;
        wanDev.Text = initialWanDev;
        AutomationProperties.SetName(wanDev, "遥测网卡");

        identity.ToolTip = "私钥文件仅由本机 OpenSSH 读取。";
        known.ToolTip = "请使用已核对过主机指纹的 known_hosts 文件。";
        sni.ToolTip = "TLS 握手伪装域名，默认即可，无需手动购买域名";
        wanDev.ToolTip = "留空将自动读取服务器默认路由网卡，用于精确上报内核 fq 队列遥测";

        var details = Stack();
        var manager = new Deployment(storage, parts, arch => Deployment.Embedded(typeof(App).Assembly, arch));
        DeploymentPlan? checkedPlan = initialPlan;
        string bundle = typeof(App).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0] ?? "0.6.0";

        DeployTarget ReadTarget()
        {
            int parsedSshPort = Validation.Number(sshPort.Text, 1, 65535, "SSH 端口");
            if (protocol.SelectedIndex == 3)
            {
                int parsedTlsPort = Validation.Number(port.Text, 1, 65535, "TCP 端口");
                if (parsedTlsPort == 22) throw new InputError("TCP 端口不能使用 22（保留给 SSH）。");
                return new DeployTarget(
                    host.Text.Trim(), parsedSshPort, user.Text.Trim(), identity.Text.Trim(), known.Text.Trim(),
                    "tls", parsedTlsPort, sni.Text.Trim(), wanDev.Text.Trim());
            }
            return new DeployTarget(
                host.Text.Trim(), parsedSshPort, user.Text.Trim(), identity.Text.Trim(), known.Text.Trim(),
                protocol.SelectedIndex == 0 ? "wg" : "awg", Validation.Number(port.Text, 1024, 65535, "UDP 端口"));
        }

        void Remember()
        {
            managementIdentity = identity.Text.Trim();
            managementHosts = known.Text.Trim();
            managementUser = user.Text.Trim();
            managementSshPort = sshPort.Text.Trim();
            if (protocol.SelectedIndex == 3)
            {
                string trimmedSni = sni.Text.Trim();
                managementTlsSni = trimmedSni == "" ? DeployTarget.DefaultTlsSni : trimmedSni;
                managementTlsWanDev = wanDev.Text.Trim();
            }
        }

        Button FilePicker(TextBox box, string caption) => Btn("选择", () => Try(() =>
        {
            var file = Choose(caption, "全部文件 (*.*)|*.*", Path.GetDirectoryName(DeployTarget.DefaultHosts));
            if (file != null) box.Text = file;
        }));

        var auth = Pair(
            Field("SSH 私钥文件", Apart(identity, Row(Gap(8), FilePicker(identity, "选择用于登录的 SSH 私钥")))),
            Field("主机公钥记录  ·  known_hosts", Apart(known, Row(Gap(8), FilePicker(known, "选择已核验的主机记录")))));
        var ssh = Pair(Field("服务器 IPv4", host), Pair(Field("SSH 用户", user), Field("SSH 端口", sshPort), 1.25), 1.05);
        var loginTip = Label("只需填写服务器 IPv4、SSH 账号（通常为 root）、免密私钥与 known_hosts，其余安装、证书与加密入库均由行舟自动完成。", 12, Muted);
        var login = PanelCard(Stack(Apart(Label("管理连接", 15.5, Ink, true), Badge("SSH  ·  公钥验证")), Gap(0, 2), loginTip, Gap(0, 7), ssh, Gap(0, 7), auth), 16);
        login.Padding = new Thickness(16, 11, 16, 12);
        login.Margin = new Thickness(0, 0, 0, 10);

        var portTitle = Label(initialProtocol == 3 ? "TCP 端口" : "UDP 端口", 13, Muted, true);
        AutomationProperties.SetName(port, initialProtocol == 3 ? "TCP 端口" : "UDP 端口");
        var portField = Stack(portTitle, Gap(0, 6), port);
        var protoRow = Pair(Field("协议", protocol), portField, 1.65);
        var wanField = Stack(Label("遥测网卡（可选）", 13, Muted, true), Gap(0, 6), wanBox);
        var tlsExtraRow = Pair(Field("伪装域名 (SNI)", sni), wanField, 1.65);
        tlsExtraRow.Margin = new Thickness(0, 7, 0, 0);
        var hint = Label("", 12, Muted);
        var service = PanelCard(Stack(protoRow, tlsExtraRow, Gap(0, 6), hint), 16);
        service.Padding = new Thickness(16, 11, 16, 11);
        service.Margin = new Thickness(0, 0, 0, 10);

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

        async Task Apply(string operation, string text)
        {
            if (preview || session != null || checkedPlan == null) return;
            var before = checkedPlan;
            if (before.Target != ReadTarget()) throw new InputError("输入发生变化，请重新检查。");
            bool isTls = before.Target.Mode == "tls";
            string warning = operation switch
            {
                "uninstall" => isTls
                    ? "仅停止并删除这台服务器的 AnyTLS 服务（xingzhou-tls.service）、证书/PSK 与托管版本，绝不改动 SSH (22) 或 WireGuard / AmneziaWG 网关。本机节点会保留，无法继续使用原凭据连接。"
                    : "将停止并删除这台服务器的行舟服务、配对密钥、所有托管版本和自启链接。本机节点会保留，无法继续使用原密钥连接。",
                "rollback" => isTls
                    ? $"将恢复 AnyTLS 服务版本 {(before.Remote.Recoverable ? before.Remote.Version : before.Remote.Previous)} 并重启 xingzhou-tls.service，原有证书与 PSK 保持不变。"
                    : $"将恢复版本 {(before.Remote.Recoverable ? before.Remote.Version : before.Remote.Previous)} 并重启行舟服务，保留现有配对。",
                "upgrade" => isTls
                    ? $"当前 {before.Remote.Version}  →  客户端内置 {bundle}  ({before.ImageHash[..12]})\n\n将保留当前程序供回滚，替换更早的备份并重启 AnyTLS 服务。现有证书与 PSK 完整保留，客户端无需重新配置。请确认版本方向。"
                    : $"当前 {before.Remote.Version}  →  客户端内置 {bundle}  ({before.ImageHash[..12]})\n\n将保留当前程序供回滚，替换更早的备份并重启服务。请确认版本方向。",
                "restart" => isTls
                    ? "将重启 AnyTLS 服务（xingzhou-tls.service），使用该节点的连接会暂时中断。"
                    : "将重启行舟服务，使用该节点的连接会暂时中断。",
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
                Say(isTls
                    ? "已移除 AnyTLS 服务（xingzhou-tls.service）、开机启动及服务端凭据，未改动 SSH 或其他服务。原本机节点仍保留。"
                    : "已移除服务、开机启动及服务器配对文件。原本机节点仍保留。");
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
            Say(operation is "install" or "collect"
                ? (isTls
                    ? "AnyTLS 服务端已部署，凭据已直接加密入库（全程未落盘明文），服务端副本已移除，并已附带常用分流预设。点「查看节点」即可连接。"
                    : "已加密保存节点，服务器导出已移除。尚未连接。")
                : (isTls
                    ? "AnyTLS 服务状态与运行版本已核对，现有证书与 PSK 保持不变。"
                    : "服务状态与运行版本已核对，原有配对保持不变。"));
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

        void CopyManualCommand() => Try(() =>
        {
            if (protocol.SelectedIndex == 2)
            {
                Clipboard.SetText("cat /etc/ssh/ssh_host_ed25519_key.pub");
                Say("已复制主机公钥查看命令。");
                return;
            }
            if (protocol.SelectedIndex == 3)
            {
                string sampleHost = Validation.IsV4(host.Text.Trim()) ? host.Text.Trim() : "192.0.2.45";
                string samplePort = int.TryParse(port.Text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int parsedPort)
                    && parsedPort is >= 1 and <= 65535 && parsedPort != 22
                    ? parsedPort.ToString(CultureInfo.InvariantCulture)
                    : "443";
                string sampleSni = string.IsNullOrWhiteSpace(sni.Text) ? DeployTarget.DefaultTlsSni : sni.Text.Trim();
                string sampleWan = wanDev.Text.Trim();
                string cmd = $"sudo ./xz-server install-tls --host {sampleHost} --port {samplePort} --sni {sampleSni}"
                    + (sampleWan == "" ? "" : $" --wan-dev {sampleWan}");
                Clipboard.SetText(cmd);
                Say("已复制 AnyTLS 手动部署命令，请在已上传并核对 xz-server 的 Linux 目录运行。");
                return;
            }
            var t = ReadTarget();
            if (!Validation.IsV4(t.Host)) throw new InputError("请输入服务器 IPv4。");
            var nic = t.Source();
            Clipboard.SetText($"sudo ./xz-server plan --mode {t.Mode} --host {t.Host} --port {t.Port}" + (nic == null ? "" : " --lan-source " + nic.Source));
            Say("请在已上传并核对 xz-server 的 Linux 目录运行。");
        });

        void Refresh()
        {
            bool tcp = protocol.SelectedIndex == 2;
            bool tls = protocol.SelectedIndex == 3;
            portTitle.Text = tls ? "TCP 端口" : "UDP 端口";
            AutomationProperties.SetName(port, tls ? "TCP 端口" : "UDP 端口");
            login.Visibility = tcp ? Visibility.Collapsed : Visibility.Visible;
            tlsExtraRow.Visibility = tls ? Visibility.Visible : Visibility.Collapsed;
            port.IsEnabled = !tcp;

            Tools.Children.Clear();
            if (tls) AddActions(Tools, Btn("导入已有 tls-nodes.json", PickTlsNodes));
            AddActions(Tools, Btn("复制手动命令", CopyManualCommand));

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

            hint.Text = tls
                ? $"内置 xz-server {bundle}（ARM64 / x86-64）独立部署 xingzhou-tls.service，绝不改动 SSH (22) 或 WG 网关；请放行所选 TCP 端口。"
                : DeployTarget.PrivateV4(host.Text.Trim())
                    ? $"私网模式  ·  仅监听所填地址，仅接受本机直连网卡的 IPv4。内置 xz-server {bundle} 兼容 0.1.0-preview.3、0.3.0、0.4.0、0.4.1、0.5.0 与 0.5.1 升级与回滚。"
                    : $"自动选择 ARM64 或 x86-64（xz-server {bundle} 兼容 0.1.0-preview.3 / 0.3.0 / 0.4.0 / 0.4.1 / 0.5.0 / 0.5.1 升级）。请按需放行所选 UDP 端口。";

            if (session != null) { Say("请在此客户端的连接结束后管理服务器。"); return; }

            if (checkedPlan is not { } plan)
            {
                if (tls)
                {
                    details.Children.Add(PanelCard(Stack(
                        Apart(Label("AnyTLS 一键部署与维护", 16, Ink, true), Badge("全程零明文落盘")),
                        Gap(0, 6),
                        Label($"自动识别 ARM64 / x86-64，上传内置 xz-server {bundle}、生成独立 ECDSA 证书与 PSK、配置受限 systemd 服务，并通过加密 SSH 通道直接将凭据写入本机 DPAPI 保险库（服务器待交付副本随即销毁）。", 13.5, Muted)),
                        16, "#F0F8F6"));
                    AddActions(Buttons, ActionButton("检查服务器", () => During(Inspect), true));
                    Say("检查会临时上传校验程序，不安装服务；若已有 AnyTLS 部署将显示更新、回滚与维护操作。");
                }
                else
                {
                    details.Children.Add(PanelCard(Stack(Label("首次部署或维护", 16, Ink, true), Gap(0, 5),
                        Label($"检查主机后可一键安装并导入节点。已有 0.1.0-preview.3、0.3.0、0.4.0、0.4.1、0.5.0、0.5.1 或 {bundle} 部署会显示版本、更新与回滚操作。", 14, Muted)), 18, "#F0F8F6"));
                    AddActions(Buttons, ActionButton("检查服务器", () => During(Inspect), true));
                    Say("检查会临时上传校验程序，不安装服务。");
                }
                return;
            }

            var r = plan.Remote;
            bool isTls = plan.Target.Mode == "tls";
            string label = plan.CanInstall ? "可以安装" : r.Recoverable ? "待回滚" : r.Running ? "运行中" : "待检查";
            var title = Label($"{plan.Name}   /   {plan.Architecture}", 16, Ink, true);
            title.MaxWidth = 420;
            title.TextTrimming = TextTrimming.CharacterEllipsis;
            title.TextWrapping = TextWrapping.NoWrap;
            title.HorizontalAlignment = HorizontalAlignment.Left;

            var statusBadge = Badge(label, r.Running || plan.CanInstall ? Green : Warning, r.Running || plan.CanInstall ? "#E2F4EE" : "#FFF2DA");
            UIElement headerRight = isTls
                ? Row(r.BbrEnabled ? Badge("内核 BBR 已开启", Green, "#E2F4EE") : Badge("建议开启 BBR", Warning, "#FFF2DA"), Gap(8), statusBadge)
                : statusBadge;
            var header = Apart(title, headerRight);

            var info = Stack();
            if (isTls)
            {
                string sniShown = string.IsNullOrWhiteSpace(r.SNI) ? plan.Target.EffectiveSni : r.SNI;
                string wanShown = string.IsNullOrWhiteSpace(r.WanDev)
                    ? (string.IsNullOrWhiteSpace(plan.Target.WanDev) ? "自动识别" : plan.Target.WanDev)
                    : r.WanDev;
                if (plan.CanInstall)
                {
                    info.Children.Add(Label($"将安装 AnyTLS 服务端 {r.Version}（TCP :{r.Port} · SNI {sniShown} · 网卡 {wanShown}）并开机自启。凭据加密入库后立即清除服务端副本。", 13.5, Muted));
                }
                else
                {
                    info.Children.Add(Label($"AnyTLS · 版本 {r.Version} · TCP :{r.Port} · 自启{(r.Enabled ? "已开启" : "未开启")} · {(r.Active ? "PID " + r.PID : "未运行或检查未通过")}", 13.5, Muted));
                    string fp = string.IsNullOrWhiteSpace(r.CertSHA256)
                        ? "—"
                        : r.CertSHA256[..Math.Min(12, r.CertSHA256.Length)] + "…";
                    info.Children.Add(Label($"SNI {sniShown} · 证书指纹 {fp} · 网卡 {wanShown}", 13, Muted));
                }
                if (!r.BbrEnabled)
                    info.Children.Add(Label("提示：远端当前未使用 BBR 拥塞控制，如带宽未跑满可在服务器启用 net.ipv4.tcp_congestion_control=bbr。", 12.5, Muted));
            }
            else
            {
                info.Children.Add(Label(plan.CanInstall
                    ? $"将安装 {r.Version} 并设为开机启动。配置交付后仅保留本机加密副本。"
                    : $"版本 {r.Version}    ·    自启{(r.Enabled ? "已开启" : "未开启")}    ·    {(r.Active ? "PID " + r.PID : "未运行或检查未通过")}", 14, Muted));
                if (r.Source != "") info.Children.Add(Label("允许的来源    " + r.Source, 13, Muted));
            }

            if (!plan.CanInstall && r.Previous != "") info.Children.Add(Label("可回滚版本    " + r.Previous, 13, Muted));
            if (plan.CanUpgrade) info.Children.Add(Label("可切换至内置版本    " + bundle, 13, Muted));

            Node? localNode = null;
            bool hasLocal = Guid.TryParseExact(r.ID, "N", out var localId) && nodes.TryGetValue(localId, out localNode);
            Button? quickBtn = null;
            if (!isTls && r.Source != "" && r.Running && !r.CanClaim && hasLocal)
            {
                quickBtn = ActionButton("测试通道", () => During(TestLan));
                quickBtn.ToolTip = "只通过当前直连网卡收发测试数据并检查两个公网目标的 DNS 和 TLS。不切换网络。";
            }
            else if (isTls && r.Running && !r.CanClaim && hasLocal && localNode != null)
            {
                var targetNode = localNode;
                quickBtn = ActionButton("测试出口", () => CheckEgress(targetNode));
                quickBtn.ToolTip = "直接通过已加密保存的 AnyTLS 节点验证真实 TLS 出口，不接管本机网络。";
            }

            UIElement cardBody;
            if (quickBtn != null)
            {
                quickBtn.Margin = new Thickness(14, 0, 0, 0);
                quickBtn.VerticalAlignment = VerticalAlignment.Center;
                cardBody = Stack(header, Gap(0, 4), Apart(info, quickBtn));
            }
            else
            {
                cardBody = Stack(header, Gap(0, 4), info);
            }
            var summaryCard = PanelCard(cardBody, 14, "#F0F8F6");
            summaryCard.Padding = new Thickness(16, 11, 16, 11);
            summaryCard.Margin = new Thickness(0);
            details.Children.Add(summaryCard);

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
                else if (hasLocal)
                    AddActions(Buttons, Btn("查看节点", () => { current = localId; Go(0); }, true));
            }

            Say(plan.CanInstall
                ? (isTls
                    ? "已核对主机与端口，不会改动防火墙、SSH (22) 或已有 WireGuard 网关。"
                    : "不会改动防火墙、SSH 或默认路由。")
                : r.CanClaim
                    ? "节点待取回，请先完成交付。"
                    : "已核对服务端记录。");
        }

        bool syncing = false;
        void Invalidate()
        {
            if (syncing) return;
            checkedPlan = null;
            Refresh();
        }

        foreach (var box in new[] { host, port, user, sshPort, identity, known, sni, wanDev })
            box.TextChanged += (_, _) => Invalidate();
        protocol.SelectionChanged += (_, _) =>
        {
            syncing = true;
            try
            {
                string currentPort = port.Text.Trim();
                if (protocol.SelectedIndex == 3 && currentPort is "" or "51820")
                    port.Text = "443";
                else if (protocol.SelectedIndex is 0 or 1 && currentPort is "" or "443")
                    port.Text = "51820";
            }
            finally { syncing = false; }
            Invalidate();
        };

        Refresh();
#endif
    }
}
