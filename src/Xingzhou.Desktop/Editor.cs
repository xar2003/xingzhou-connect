namespace Xingzhou.Desktop;

public partial class Shell
{
    void Editor(Node template, string? importNotice = null)
    {
        Body.Children.Clear(); Tools.Children.Clear(); Buttons.Children.Clear(); Scroll.ScrollToTop();
        if (!CanEdit()) { Body.Children.Add(PanelCard(Label("连接期间不能重写节点。"))); return; }
        bool adding = current == Guid.Empty;
        TitleBlock.Text = adding ? "添加节点" : "节点设置";
        AddActions(Tools, Btn("导入 .conf", PickFile), Btn("协议组件", () => Go(4)));
        var name = Input(template.Name, 40);
        var host = Input(template.Host, 15);
        var port = Input(template.Port.ToString(), 5);
        var cards = new List<Button>();
        var section = Stack();
        var info = Label("", 13, Muted);
        Protocol mode = template.Protocol;
        var address = Input(template.Address, 15);
        var dns = Input(template.DNS, 15);
        var mtu = Input(template.MTU.ToString(), 4);
        var keep = Input(template.Keepalive.ToString(), 5);
        var secret = Password(template.PrivateKey);
        var pub = Input(template.PublicKey, 44);
        var shared = Password(template.PresharedKey);
        var extra = Input(string.Join(Environment.NewLine, template.Parameters.Select(kv => kv.Key + " = " + kv.Value)), 6000);
        extra.AcceptsReturn = true; extra.Height = 112; extra.VerticalContentAlignment = VerticalAlignment.Top;
        extra.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
        string ssh = template.SSHKey;
        var user = Input(template.User, 32); var fingerprint = Input(template.HostKey, 512);
        var keyLabel = Label(ssh == "" ? "尚未导入" : "已加密保存", 13, Muted);
        var sshWarning = Label("", 13, Warning);
        sshWarning.Visibility = Visibility.Collapsed;
        void RefreshSshWarning(string keyText, bool notify)
        {
            string? warn = string.IsNullOrEmpty(keyText) ? null : Import.CheckSshKeyWarning(keyText);
            sshWarning.Text = warn ?? "";
            sshWarning.Visibility = string.IsNullOrEmpty(warn) ? Visibility.Collapsed : Visibility.Visible;
            if (notify && !string.IsNullOrEmpty(warn)) Say(warn, true);
        }
        RefreshSshWarning(ssh, false);
        void ApplySshKey(string raw)
        {
            string value = raw.TrimStart('\uFEFF', ' ', '\t', '\r', '\n');
            if (!value.StartsWith("-----BEGIN " + "OPENSSH PRIVATE KEY-----", StringComparison.Ordinal))
                throw new InputError("需要 OpenSSH 私钥。");
            ssh = value;
            keyLabel.Text = "已导入，尚未保存";
            RefreshSshWarning(ssh, true);
        }
        var allow = new CheckBox { Content = "我了解此模式不能转发 UDP，仍使用纯 TCP", IsChecked = template.TcpConfirmed, VerticalContentAlignment = VerticalAlignment.Center };
        var interfaces = preview ? Array.Empty<Adapter>() : Adapter.List();
        var uplink = Dropdown(new[] { "自动选择唯一上网网卡" }.Concat(interfaces.Select(x => x.ToString())),
            Array.FindIndex(interfaces, x => x.Selection(interfaces) == template.InterfaceId || x.Id + "|" + x.Source == template.InterfaceId) + 1);
        if (template.InterfaceId != "" && uplink.SelectedIndex == 0) uplink.SelectedIndex = -1;
        var uplinkWarning = Label("检测到多个上网网卡，建议明确指定主网卡。", 13, Warning);
        void UpdateUplinkWarning() =>
            uplinkWarning.Visibility = interfaces.Length > 1 && uplink.SelectedIndex == 0 ? Visibility.Visible : Visibility.Collapsed;
        uplink.SelectionChanged += (_, _) => UpdateUplinkWarning();
        UpdateUplinkWarning();

        Guid? preferredBackupId = template.BackupNodeId;
        Guid? selectedBackupId = template.BackupNodeId;
        List<Guid?> backupIds = [null];
        var backupBox = Dropdown(["不启用备用"], 0);
        var autoFailover = new CheckBox { Content = "主通道异常时自动切换备用", IsChecked = template.AutoFailover, VerticalContentAlignment = VerticalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
        bool updatingBackup = false;
        void RefreshBackupChoices()
        {
            updatingBackup = true;
            try
            {
                var candidates = nodes
                    .Where(kv => kv.Key != current && kv.Value.Protocol != mode)
                    .OrderBy(kv => kv.Value.Name, StringComparer.OrdinalIgnoreCase)
                    .ToArray();
                backupIds = [null, .. candidates.Select(kv => (Guid?)kv.Key)];
                backupBox.ItemsSource = new[] { "不启用备用" }
                    .Concat(candidates.Select(kv => $"{kv.Value.Name}   ·   {TitleOf(kv.Value.Protocol)}"))
                    .ToArray();
                int idx = preferredBackupId is { } bid ? backupIds.IndexOf(bid) : 0;
                if (idx < 0) idx = 0;
                backupBox.SelectedIndex = idx;
                selectedBackupId = idx > 0 ? backupIds[idx] : null;
                autoFailover.IsEnabled = selectedBackupId != null;
                if (selectedBackupId == null) autoFailover.IsChecked = false;
            }
            finally { updatingBackup = false; }
        }
        backupBox.SelectionChanged += (_, _) =>
        {
            if (updatingBackup) return;
            int idx = backupBox.SelectedIndex;
            selectedBackupId = idx > 0 && idx < backupIds.Count ? backupIds[idx] : null;
            preferredBackupId = selectedBackupId;
            autoFailover.IsEnabled = selectedBackupId != null;
            if (selectedBackupId == null) autoFailover.IsChecked = false;
        };

        void Switch(Protocol selected)
        {
            if (mode != selected)
            {
                if (selected == Protocol.Tcp && port.Text == "51820") port.Text = "22";
                if (mode == Protocol.Tcp && port.Text == "22") port.Text = "51820";
            }
            mode = selected;
            for (int i = 0; i < cards.Count; i++)
            {
                bool on = (int)mode == i;
                var b = cards[i];
                b.Background = BrushOf(on ? "#E8F7F2" : "#FFFFFF");
                b.BorderBrush = BrushOf(on ? Green : Light);
            }
            section.Children.Clear();
            bool tcp = mode == Protocol.Tcp;
            info.Text = mode switch { Protocol.WireGuard => "适合日常连接。需要 WireGuard 对端。", Protocol.AmneziaWG => "使用服务器提供的 AmneziaWG 参数。", _ => "仅在 UDP 不可用时使用，游戏、通话等可能受影响。" };
            info.Foreground = BrushOf(tcp ? Warning : Muted);
            if (tcp)
            {
                var selectKey = Btn("选择私钥", () => Try(() =>
                {
                    var p = Choose("导入专用 OpenSSH 私钥", "私钥文件|*.*");
                    if (p == null) return;
                    ApplySshKey(Import.ReadText(p));
                }));
                var pasteKey = Btn("粘贴私钥", () => Try(() =>
                {
                    if (!Clipboard.ContainsText()) throw new InputError("剪贴板中没有文本。");
                    ApplySshKey(Clipboard.GetText());
                }));
                section.Children.Add(Pair(Field("SSH 用户", user), Field("专用登录密钥", Apart(keyLabel, Row(pasteKey, Gap(8), selectKey)))));
                section.Children.Add(sshWarning);
                section.Children.Add(Gap(0, 15));
                section.Children.Add(Field("服务器主机公钥   ·   ssh-ed25519", fingerprint));
                section.Children.Add(Gap(0, 15));
                section.Children.Add(allow);
            }
            else
            {
                section.Children.Add(Pair(Field("隧道内 IPv4", address), Field("首选 DNS", dns)));
                section.Children.Add(Gap(0, 15));
                section.Children.Add(Pair(Field("客户端私钥", secret), Field("服务器公钥", pub)));
                section.Children.Add(Gap(0, 15));
                if (mode == Protocol.AmneziaWG)
                {
                    section.Children.Add(Field("协议参数   ·   每行一项，如 H1 = 数值", extra));
                    section.Children.Add(Gap(0, 14));
                }
                var opt = Stack(Field("预共享密钥（可选）", shared), Gap(0, 12), Pair(Field("MTU", mtu), Field("保活间隔（秒）", keep)));
                opt.Margin = new Thickness(0, 14, 0, 0);
                if (template.SecondaryDNS != "")
                {
                    opt.Children.Add(Gap(0, 10));
                    opt.Children.Add(Label("配置中另有 " + template.SecondaryDNS + "。本版仅使用首选 DNS，需更换时请填入首选项。", 13, Muted));
                }
                section.Children.Add(new Expander { Header = "高级参数", Content = opt, IsExpanded = false });
            }
            section.Children.Add(Gap(0, 16));
            section.Children.Add(Field("上网网卡", uplink));
            section.Children.Add(uplinkWarning);
            RefreshBackupChoices();
        }
        for (int k = 0; k < 3; k++)
        {
            var type = (Protocol)k;
            var button = Btn("", () => Switch(type));
            button.Content = Row(Label(TitleOf(type), 14, Ink, true), Gap(8),
                k == 0 ? Badge("推荐") : k == 1 ? Badge("UDP", Muted, "#F1F5F7") : Badge("不推荐", Warning, "#FFF2DA"));
            AutomationProperties.SetName(button, TitleOf(type));
            button.MinHeight = 54; button.Padding = new Thickness(6);
            cards.Add(button);
        }
        Body.Children.Add(PanelCard(Stack(Label("连接协议", 15, Ink, true), Gap(0, 12), Pair(cards[0], Pair(cards[1], cards[2], 1, 12), 0.49, 12), Gap(0, 9), info), 20));
        var mainFields = Stack(Pair(Field("节点名称", name), Pair(Field("服务器 IPv4", host), Field("端口", port), 1.9), 0.65),
            Divider(), section);
        if (!string.IsNullOrWhiteSpace(importNotice))
        {
            var noticeLabel = Label("导入提示：" + importNotice, 13, Warning);
            noticeLabel.Margin = new Thickness(0, 0, 0, 12);
            mainFields.Children.Insert(0, noticeLabel);
        }
        Body.Children.Add(PanelCard(mainFields, 20));
        Body.Children.Add(PanelCard(Stack(
            Apart(Label("容灾备用", 15, Ink, true), Label("可选 · 需选择不同协议的已保存节点", 13, Muted)),
            Gap(0, 12),
            Pair(Field("备用容灾节点", backupBox), Stack(Gap(0, 29), autoFailover), 1.25, 22)), 20));
        Switch(mode);
        Node Collect()
        {
            if (uplink.SelectedIndex < 0) throw new InputError("之前的网卡不可用，请选择上网网卡。");
            bool tcp = mode == Protocol.Tcp;
            var options = new Dictionary<string, string>();
            if (mode == Protocol.AmneziaWG)
            {
                foreach (var line in extra.Text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    var kv = line.Split('=', 2, StringSplitOptions.TrimEntries);
                    if (kv.Length != 2 || kv[0] == "" || kv[1] == "" || !options.TryAdd(kv[0].ToLowerInvariant(), kv[1]))
                        throw new InputError("请检查 AmneziaWG 参数，每行填写一个不重复的键值对。");
                }
            }
            int number = Validation.Number(port.Text.Trim(), 1, 65535, "端口");
            Guid? backupId = selectedBackupId;
            Node? backupNode = backupId is { } bid && nodes.TryGetValue(bid, out var found) ? found : null;
            if (backupId != null && (backupId == current || backupNode == null))
                throw new InputError("所选备用节点不可用，请重新选择。");
            var n = template with
            {
                Name = name.Text.Trim(),
                Protocol = mode,
                Host = host.Text.Trim(),
                Port = number,
                Parameters = options,
                InterfaceId = uplink.SelectedIndex == 0 ? "" : interfaces[uplink.SelectedIndex - 1].Selection(interfaces),
                Address = tcp ? "" : address.Text.Trim(),
                DNS = tcp ? "" : dns.Text.Trim(),
                SecondaryDNS = tcp ? "" : template.SecondaryDNS,
                MTU = tcp ? 1380 : Validation.Number(mtu.Text, 1280, 1420, "MTU"),
                Keepalive = tcp ? 0 : Validation.Number(keep.Text, 0, 65535, "保活间隔"),
                PrivateKey = tcp ? "" : secret.Password.Trim(),
                PublicKey = tcp ? "" : pub.Text.Trim(),
                PresharedKey = tcp ? "" : shared.Password.Trim(),
                User = tcp ? user.Text.Trim() : "",
                HostKey = tcp ? Import.HostPublicKey(fingerprint.Text, host.Text.Trim(), number) : "",
                SSHKey = tcp ? ssh : "",
                TcpConfirmed = tcp && allow.IsChecked == true,
                BackupNodeId = backupNode != null ? backupId : null,
                AutoFailover = backupNode != null && autoFailover.IsChecked == true
            };
            Validation.Check(n);
            Validation.CheckBackup(n, backupNode);
            if (nodes.Any(k => k.Key != current && string.Equals(k.Value.Name, n.Name, StringComparison.OrdinalIgnoreCase)))
                throw new InputError("同名节点已经存在，请换个名称。");
            return n;
        }
        async Task ValidateAndSave(bool save)
        {
            var n = Collect();
            var id = adding ? Guid.NewGuid() : current;
            var invalidatedBackups = save && !adding
                ? nodes.Where(kv => kv.Key != id && kv.Value.BackupNodeId == id && kv.Value.Protocol == n.Protocol)
                    .Select(kv => (kv.Key, Node: kv.Value with { BackupNodeId = null, AutoFailover = false }))
                    .ToArray()
                : [];
            Say("正在校验配置与所选内核…");
            await Task.Run(async () =>
            {
                parts.Prepare(n.Mode);
                await engine.Check(n);
                if (save)
                {
                    storage.Save(id, n);
                    foreach (var dep in invalidatedBackups)
                        storage.Save(dep.Key, dep.Node);
                }
            });
            if (save)
            {
                nodes[id] = n;
                foreach (var dep in invalidatedBackups)
                    nodes[dep.Key] = dep.Node;
                current = id;
                Go(0);
            }
            Say(save
                ? invalidatedBackups.Length > 0
                    ? $"已加密保存，尚未连接；已清除 {invalidatedBackups.Length} 个同协议节点的备用引用。"
                    : "已加密保存，尚未连接。"
                : "内核已接受配置，尚未测试实际网络。");
        }
        async Task DeleteCurrentNode()
        {
            if (adding || preview || !CanEdit() || !nodes.TryGetValue(current, out var existing)) return;
            if (MessageBox.Show(this,
                $"确定要删除节点「{existing.Name}」吗？\n\n将移除本机加密配置，且无法撤销。",
                "删除节点 · 行舟 Connect",
                MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes)
                return;
            Guid removedId = current;
            string removedName = existing.Name;
            var dependents = nodes
                .Where(kv => kv.Key != removedId && kv.Value.BackupNodeId == removedId)
                .Select(kv => (kv.Key, Node: kv.Value with { BackupNodeId = null, AutoFailover = false }))
                .ToArray();
            Say("正在删除节点…");
            await Task.Run(() =>
            {
                foreach (var dep in dependents)
                    storage.Save(dep.Key, dep.Node);
                storage.Delete(removedId);
            });
            foreach (var dep in dependents)
                nodes[dep.Key] = dep.Node;
            nodes.Remove(removedId);
            current = nodes.Keys.FirstOrDefault();
            Go(0);
            Say(dependents.Length > 0
                ? $"已删除节点「{removedName}」，并已清除 {dependents.Length} 个节点的备用引用。"
                : $"已删除节点「{removedName}」。");
        }
        if (!adding)
        {
            var deleteBtn = ActionButton("删除节点", () => During(DeleteCurrentNode));
            deleteBtn.Foreground = BrushOf("#AA3B2C");
            deleteBtn.IsEnabled = session == null && !preview;
            AddActions(Buttons, deleteBtn);
        }
        AddActions(Buttons, Btn("取消", () => { if (adding) current = nodes.Keys.FirstOrDefault(); Go(0); }),
            ActionButton("离线检查", () => During(() => ValidateAndSave(false))),
            ActionButton("保存节点", () => During(() => ValidateAndSave(true)), true));
        Say("保存时自动准备内核，本机副本按 Windows 账户加密，导入源文件保持原样。");
    }
    void ComponentPage()
    {
        int token = pageToken;
        AddActions(Tools, Btn("打开导入目录", () => Try(() => OpenFolder(storage.Folder("inbox")))));
        var table = Stack(Label("按需安装", 17, Ink, true), Gap(0, 5),
            Label("选择协议后自动解压本版本的内核，也可以从本地文件安装。", 13, Muted), Gap(0, 20));
        var pendingChecks = new List<(string Mode, Border Badge, TextBlock Text, Button Auto)>();
        foreach (var p in Enum.GetValues<Protocol>())
        {
            string mode = ModeOf(p);
            var entry = parts.Describe(mode);
            if (p != Protocol.WireGuard) table.Children.Add(Divider());
            var badgeText = Label(preview ? "未安装" : "检查中…", 12, Muted, true);
            var badge = new Border
            {
                Background = BrushOf("#F1F4F5"),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(9, 3, 9, 3),
                Child = badgeText,
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalAlignment = HorizontalAlignment.Left
            };
            var line = Row(Label(TitleOf(p), 15, Ink, true), Gap(9), badge);
            var main = Stack(line, Gap(0, 4), Label($"{entry.Archive}   ·   解压后 {entry.Size / 1048576.0:F1} MiB", 13, Muted));
            main.ToolTip = entry.Hash;
            async Task Prepare(string? path)
            {
                if (!CanEdit()) return;
                Say("正在校验组件…");
                await Task.Run(() => parts.Prepare(mode, path));
                Go(4); Say(TitleOf(p) + " 已准备好。");
            }
            var auto = ActionButton("自动准备", () => During(() => Prepare(null)), true);
            var local = ActionButton("本地文件", () => During(async () =>
            {
                string? file = Choose("选择组件、程序或配置", "组件、程序与配置|*.zip;*.exe;*.msi;*.conf|所有文件|*.*", storage.Folder("inbox"));
                if (file != null) await ImportLocal(file, mode);
            }));
            table.Children.Add(Apart(main, Row(local, Gap(9), auto)));
            if (!preview) pendingChecks.Add((mode, badge, badgeText, auto));
        }
        Body.Children.Add(PanelCard(table));
        var installed = Stack(Label("已有其他客户端", 16, Ink, true), Gap(0, 8), Label("原厂程序用于识别协议。导入其导出的 .conf 后，仍由行舟连接。", 13, Muted));
        if (!preview) foreach (var (hint, path) in Components.Detect())
        {
            installed.Children.Add(Gap(0, 12));
            installed.Children.Add(Apart(Label(path, 13, Muted), Btn("使用 " + TitleOf(hint), () => NewNode(hint))));
        }
        installed.Children.Add(Gap(0, 15));
        var import = Btn("从 .conf 导入", PickFile);
        import.HorizontalAlignment = HorizontalAlignment.Left; installed.Children.Add(import);
        Body.Children.Add(PanelCard(installed));
        Say("支持拖入同版行舟 ZIP、内核 EXE 和客户端 .conf。原厂安装包仅用于识别协议。");
        if (!preview && pendingChecks.Count > 0)
            _ = RefreshComponentBadgesAsync(token, pendingChecks);
    }
    async Task RefreshComponentBadgesAsync(int token, List<(string Mode, Border Badge, TextBlock Text, Button Auto)> items)
    {
        (bool Present, bool Broken)[] states;
        try
        {
            states = await Task.Run(() =>
            {
                var results = new (bool Present, bool Broken)[items.Count];
                for (int i = 0; i < items.Count; i++)
                {
                    try { results[i] = (parts.Installed(items[i].Mode), false); }
                    catch { results[i] = (false, true); }
                }
                return results;
            });
        }
        catch { return; }
        if (windowClosed || token != pageToken || page != 4) return;
        for (int i = 0; i < items.Count; i++)
        {
            var (present, broken) = states[i];
            var (_, badge, text, auto) = items[i];
            text.Text = present ? "已校验" : broken ? "校验失败" : "未安装";
            text.Foreground = BrushOf(present ? Green : broken ? Warning : Muted);
            badge.Background = BrushOf(present ? "#E2F4EE" : broken ? "#FFF3D9" : "#F1F4F5");
            auto.Content = present ? "核验" : broken ? "修复" : "自动准备";
            if (present) auto.ClearValue(FrameworkElement.StyleProperty);
            else auto.SetResourceReference(FrameworkElement.StyleProperty, "Primary");
        }
    }
}
