namespace Xingzhou.Desktop;

public partial class Shell
{
    static (string Fg, string Bg) RoleTagPalette(string role)
    {
        if (role.Contains("住宅", StringComparison.Ordinal) || role.Contains("纯净", StringComparison.Ordinal))
            return (Green, "#E2F4EE");
        return ("#1E5AA8", "#EAF2FD");
    }

    Border BuildNodeSwitcherCard(Guid activeId, bool adding, bool readOnlyMode, Action<Guid> onSelectNode)
    {
        var addBtn = SmallBtn("＋ 新建节点", () => NewNode(Protocol.AnyTls), primary: adding && !readOnlyMode);
        addBtn.MinHeight = 27;
        addBtn.Padding = new Thickness(10, 2, 10, 2);
        addBtn.FontSize = 12;
        addBtn.IsEnabled = !readOnlyMode;
        AutomationProperties.SetName(addBtn, "新建节点");

        var pills = new WrapPanel { Margin = new Thickness(0, 7, 0, 0) };
        foreach (var kv in nodes)
        {
            var id = kv.Key;
            var n = kv.Value;
            bool isSelected = !adding && id == activeId;

            var nameBlock = Label(n.Name, 12.6, isSelected ? Green : Ink, true);
            nameBlock.MaxWidth = 165;
            nameBlock.TextTrimming = TextTrimming.CharacterEllipsis;
            nameBlock.TextWrapping = TextWrapping.NoWrap;

            var items = new List<UIElement> { nameBlock };
            if (!string.IsNullOrWhiteSpace(n.ExitRoleLabel))
            {
                var (rfg, rbg) = RoleTagPalette(n.ExitRoleLabel);
                items.Add(Gap(5));
                items.Add(MiniBadge(n.ExitRoleLabel.Trim(), rfg, rbg));
            }
            items.Add(Gap(5));
            items.Add(MiniBadge(ShortProtoTag(n.Protocol), Muted, "#EDF2F4"));
            if (n.Protocol == Protocol.AnyTls && n.SecondaryNodeId is Guid sid && sid != id &&
                nodes.TryGetValue(sid, out var sec) && sec.Protocol == Protocol.AnyTls)
            {
                items.Add(Gap(4));
                items.Add(MiniBadge("双出口", "#1E5AA8", "#EAF2FD"));
            }

            var b = new Button
            {
                Content = Row([.. items]),
                MinHeight = 30,
                Padding = new Thickness(10, 3, 10, 3),
                Margin = new Thickness(0, 0, 8, 6),
                Background = BrushOf(isSelected ? "#E8F6F2" : "#F7FAFB"),
                BorderBrush = BrushOf(isSelected ? "#0E6F5E" : "#D8E3E6"),
                BorderThickness = new Thickness(isSelected ? 1.5 : 1),
                ToolTip = $"{n.Name} · {TitleOf(n.Protocol)} · {n.Host}:{n.Port}"
            };
            AutomationProperties.SetName(b, "切换节点 " + n.Name);
            b.Click += (_, _) => onSelectNode(id);
            pills.Children.Add(b);
        }

        string countText = readOnlyMode ? $"{nodes.Count} 个节点 · 连接中只读浏览" : $"{nodes.Count} 个节点";
        var card = PanelCard(
            Stack(
                Apart(Row(Label("全部节点（点击直切）", 14, Ink, true), Gap(8), MiniBadge(countText, Green, "#E2F4EE")), addBtn),
                pills),
            14, "#FFFFFF", 13);
        card.Padding = new Thickness(16, 10, 16, 7);
        card.Margin = new Thickness(0, 0, 0, 10);
        return card;
    }

    void Editor(Node template, string? importNotice = null, Guid? viewedId = null)
    {
        Body.Children.Clear(); Tools.Children.Clear(); Buttons.Children.Clear(); Scroll.ScrollToTop();
        if (session != null)
        {
            Guid inspectId = viewedId is Guid vid && nodes.ContainsKey(vid) ? vid : current;
            Node shown = nodes.GetValueOrDefault(inspectId) ?? template;
            TitleBlock.Text = "节点设置";
            if (nodes.Count > 0)
            {
                Body.Children.Add(BuildNodeSwitcherCard(inspectId, adding: false, readOnlyMode: true, id =>
                {
                    if (nodes.TryGetValue(id, out var nextView))
                        Editor(nextView, viewedId: id);
                }));
            }
            string roleText = string.IsNullOrWhiteSpace(shown.ExitRoleLabel) ? "未设置" : shown.ExitRoleLabel.Trim();
            var secNode = ResolveSecondary(inspectId, shown);
            string dualText = secNode != null
                ? $"已绑定副出口「{secNode.Name}（{Node.SecondaryExitLabelOf(secNode)}）」"
                : "未启用（单出口）";
            var viewCard = PanelCard(Stack(
                Apart(Label(shown.Name, 16, Ink, true), Badge(inspectId == current ? "当前连接节点" : "只读浏览", inspectId == current ? Green : Muted, inspectId == current ? "#E2F4EE" : "#EFF4F6")),
                Gap(0, 8),
                Label($"协议：{TitleOf(shown.Protocol)}    ·    地址：{shown.Host}:{shown.Port}    ·    角色标签：{roleText}", 13.5, Ink),
                Gap(0, 4),
                Label($"双出口协同：{dualText}", 13, Muted),
                Gap(0, 10),
                Label("当前连接运行中，节点参数为只读视图（分流规则可在「分流规则」页直接热更新）；断开后可编辑或切换主节点。", 12.5, Warning)), 18);
            Body.Children.Add(viewCard);
            Say("连接期间仅支持查看各节点配置；断开后可直接编辑或保存。");
            return;
        }
        bool adding = current == Guid.Empty;
        TitleBlock.Text = adding ? "添加节点" : "节点设置";
        AddActions(Tools, Btn("导入 tls-nodes.json", PickTlsNodes), Btn("导入 .conf", PickFile), Btn("协议组件", () => Go(4)));
        var name = Input(template.Name, 40);
        var host = Input(template.Host, 15);
        var port = Input(template.Port.ToString(CultureInfo.InvariantCulture), 5);
        var (roleBox, roleInput, _) = PlaceholderInput("如：住宅纯净 / 高速常规（可选，最多 16 字）", 16, 36);
        roleInput.Text = template.ExitRoleLabel;
        AutomationProperties.SetName(roleInput, "节点角色标签");
        Button RoleChip(string text, string value)
        {
            var b = SmallBtn(text, () =>
            {
                roleInput.Text = value;
                roleInput.CaretIndex = roleInput.Text.Length;
                roleInput.Focus();
            });
            b.MinHeight = 32;
            b.Padding = new Thickness(10, 3, 10, 3);
            b.FontSize = 12;
            if (value == "住宅纯净")
            {
                b.Background = BrushOf("#E8F6F2");
                b.BorderBrush = BrushOf("#B8DFD3");
                b.Foreground = BrushOf(Green);
            }
            else if (value == "高速常规")
            {
                b.Background = BrushOf("#EEF3FD");
                b.BorderBrush = BrushOf("#C8DAF7");
                b.Foreground = BrushOf("#1E5AA8");
            }
            AutomationProperties.SetName(b, "角色快捷填入 " + text);
            return b;
        }
        var roleChips = Row(RoleChip("住宅纯净", "住宅纯净"), Gap(6), RoleChip("高速常规", "高速常规"), Gap(6), RoleChip("清空", ""));
        var roleField = Stack(
            Label("节点角色标签", 13, Muted, true),
            Gap(0, 6),
            Apart(roleBox, Row(Gap(10), roleChips)));
        var cards = new List<(Protocol Type, Button Button)>();
        var section = Stack();
        var info = Label("", 13, Muted);
        Protocol mode = template.Protocol;

        // WireGuard / AmneziaWG controls
        var address = Input(template.Address, 15);
        var dns = Input(template.DNS, 15);
        var mtu = Input(template.MTU.ToString(CultureInfo.InvariantCulture), 4);
        var keep = Input(template.Keepalive.ToString(CultureInfo.InvariantCulture), 5);
        var secret = Password(template.PrivateKey);
        var pub = Input(template.PublicKey, 44);
        var shared = Password(template.PresharedKey);
        var extra = Input(string.Join(Environment.NewLine, template.Parameters.Select(kv => kv.Key + " = " + kv.Value)), 6000);
        extra.AcceptsReturn = true; extra.Height = 112; extra.VerticalContentAlignment = VerticalAlignment.Top;
        extra.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
        var privateDnsWarning = Label("", 13, Warning);
        privateDnsWarning.Visibility = Visibility.Collapsed;
        void RefreshPrivateDnsWarning()
        {
            string? warn = mode is Protocol.WireGuard or Protocol.AmneziaWG && Validation.IsPrivateV4(dns.Text.Trim())
                ? Validation.PrivateDnsGatewayWarning(new Node { Protocol = mode, DNS = dns.Text.Trim() })
                : null;
            privateDnsWarning.Text = warn ?? "";
            privateDnsWarning.Visibility = string.IsNullOrEmpty(warn) ? Visibility.Collapsed : Visibility.Visible;
        }
        dns.TextChanged += (_, _) => RefreshPrivateDnsWarning();

        // AnyTLS (TD-TLS-1 · BBR) controls — PSK uses PasswordBox and is never logged.
        var tlsSni = Input(template.TlsSni, 253);
        var tlsCertSha256 = Input(template.TlsCertSha256, 64);
        var tlsPsk = new PasswordBox { Password = template.TlsPskHex, MaxLength = 64 };
        var tlsMinIdle = Input(template.TlsMinIdle.ToString(CultureInfo.InvariantCulture), 2);
        var tlsMaxIdle = Input(template.TlsMaxIdle.ToString(CultureInfo.InvariantCulture), 2);
        var tlsIdleTimeout = Input(template.TlsIdleTimeoutSec.ToString(CultureInfo.InvariantCulture), 3);
        var tlsPadMin = Input(template.TlsPaddingMin.ToString(CultureInfo.InvariantCulture), 4);
        var tlsPadMax = Input(template.TlsPaddingMax.ToString(CultureInfo.InvariantCulture), 4);
        var tlsMinServerRev = Input(string.IsNullOrWhiteSpace(template.TlsMinServerRev) ? XingzhouContract.DefaultMinServerRev : template.TlsMinServerRev, 32);
        string subUri = template.SubscriptionUri;
        string subMemberId = template.SubscriptionMemberId;
        string subSyncedUtc = template.SubscriptionSyncedUtc;
        var editorClipboard = new GuardedClipboardCopier(Dispatcher);

        // SSH TCP controls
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

        // Uplink selection
        var interfaces = preview ? Array.Empty<Adapter>() : Adapter.List();
        var uplink = Dropdown(new[] { "自动选择唯一上网网卡" }.Concat(interfaces.Select(x => x.ToString())),
            Array.FindIndex(interfaces, x => x.Selection(interfaces) == template.InterfaceId || x.Id + "|" + x.Source == template.InterfaceId) + 1);
        if (template.InterfaceId != "" && uplink.SelectedIndex == 0) uplink.SelectedIndex = -1;
        var uplinkWarning = Label("检测到多个上网网卡，建议明确指定主网卡。", 13, Warning);
        void UpdateUplinkWarning() =>
            uplinkWarning.Visibility = interfaces.Length > 1 && uplink.SelectedIndex == 0 ? Visibility.Visible : Visibility.Collapsed;
        uplink.SelectionChanged += (_, _) => UpdateUplinkWarning();
        UpdateUplinkWarning();

        // Dual-exit binding (AnyTLS primary + AnyTLS secondary, 0.9.5)
        Guid? preferredSecondaryId = template.SecondaryNodeId;
        Guid? selectedSecondaryId = template.SecondaryNodeId;
        List<Guid?> secondaryIds = [null];
        var secondaryBox = Dropdown(["不启用（单出口）"], 0);
        AutomationProperties.SetName(secondaryBox, "副出口节点");
        var dualExitAntiBanBadge = Badge("双出口模式下自动禁用静默切换（主出口异常仅弹窗确认）", "#8F5700", "#FFF4DE");
        dualExitAntiBanBadge.Margin = new Thickness(0, 8, 0, 0);
        dualExitAntiBanBadge.Visibility = Visibility.Collapsed;
        var dualExitEmptyHint = Label("当前仅保存了 1 个 AnyTLS 节点；添加或部署第 2 个 AnyTLS 节点后即可在此绑定为副出口。", 12, Muted);
        dualExitEmptyHint.Margin = new Thickness(0, 6, 0, 0);
        dualExitEmptyHint.Visibility = Visibility.Collapsed;
        var dualExitCard = PanelCard(Stack(
            Apart(
                Row(Label("双出口协同分流（住宅 IP + 普通 IP）", 15, Ink, true), Gap(8), MiniBadge("AnyTLS 并行双隧道", "#1E5AA8", "#EAF2FD")),
                Label("可选 · 需另一个 AnyTLS 节点", 12.5, Muted)),
            Gap(0, 10),
            Field("副出口节点", secondaryBox),
            dualExitEmptyHint,
            dualExitAntiBanBadge,
            Gap(0, 8),
            Label("同时保持主/副两条 AnyTLS 隧道与独立加密 DNS；支持把 AI/Google 留在纯净住宅出口、大流量视频/下载分流到高速普通出口。主出口持续异常时仅弹窗询问，绝不擅自切换 IP。", 12.5, Muted)), 16);
        dualExitCard.Margin = new Thickness(0, 0, 0, 12);

        bool updatingSecondary = false;
        void RefreshSecondaryChoices()
        {
            updatingSecondary = true;
            try
            {
                bool isTls = mode == Protocol.AnyTls;
                dualExitCard.Visibility = isTls ? Visibility.Visible : Visibility.Collapsed;
                if (!isTls)
                {
                    selectedSecondaryId = null;
                    dualExitAntiBanBadge.Visibility = Visibility.Collapsed;
                    return;
                }
                var candidates = nodes
                    .Where(kv => kv.Key != current && kv.Value.Protocol == Protocol.AnyTls)
                    .OrderBy(kv => kv.Value.Name, StringComparer.OrdinalIgnoreCase)
                    .ToArray();
                secondaryIds = [null, .. candidates.Select(kv => (Guid?)kv.Key)];
                secondaryBox.ItemsSource = new[] { "不启用（单出口）" }
                    .Concat(candidates.Select(kv =>
                        string.IsNullOrWhiteSpace(kv.Value.ExitRoleLabel)
                            ? $"{kv.Value.Name}  ·  {kv.Value.Host}:{kv.Value.Port}"
                            : $"{kv.Value.Name}（{kv.Value.ExitRoleLabel.Trim()}）  ·  {kv.Value.Host}:{kv.Value.Port}"))
                    .ToArray();
                int idx = preferredSecondaryId is { } sid ? secondaryIds.IndexOf(sid) : 0;
                if (idx < 0) idx = 0;
                secondaryBox.SelectedIndex = idx;
                selectedSecondaryId = idx > 0 ? secondaryIds[idx] : null;
                dualExitEmptyHint.Visibility = candidates.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
                dualExitAntiBanBadge.Visibility = selectedSecondaryId != null ? Visibility.Visible : Visibility.Collapsed;
            }
            finally { updatingSecondary = false; }
        }
        secondaryBox.SelectionChanged += (_, _) =>
        {
            if (updatingSecondary) return;
            int idx = secondaryBox.SelectedIndex;
            selectedSecondaryId = idx > 0 && idx < secondaryIds.Count ? secondaryIds[idx] : null;
            preferredSecondaryId = selectedSecondaryId;
            dualExitAntiBanBadge.Visibility = selectedSecondaryId != null ? Visibility.Visible : Visibility.Collapsed;
        };

        // Failover backup selection + R10 policy lock notice
        Guid? preferredBackupId = template.BackupNodeId;
        Guid? selectedBackupId = template.BackupNodeId;
        List<Guid?> backupIds = [null];
        var backupBox = Dropdown(["不启用备用"], 0);
        var autoFailover = new CheckBox
        {
            Content = "主通道异常时自动切换备用（关闭则仅手动切换）",
            IsChecked = template.AutoFailover,
            VerticalContentAlignment = VerticalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center
        };
        var backupPolicyNote = Label("策略锁定：切换通道时严格沿用当前主节点的默认出口、应用、网站与阻止规则。", 12, Muted);
        var backupPolicyDiff = Label("", 12, Warning);
        backupPolicyDiff.Visibility = Visibility.Collapsed;
        void RefreshBackupPolicyWarning()
        {
            if (selectedBackupId is { } bid && nodes.TryGetValue(bid, out var bnode) && !template.PolicyEquals(bnode))
            {
                backupPolicyDiff.Text = $"提示：备用节点「{bnode.Name}」单独保存的分流规则与当前节点不同；连接后切换将忽略备用节点规则，统一沿用主节点锁定策略。";
                backupPolicyDiff.Visibility = Visibility.Visible;
            }
            else
            {
                backupPolicyDiff.Text = "";
                backupPolicyDiff.Visibility = Visibility.Collapsed;
            }
        }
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
                RefreshBackupPolicyWarning();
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
            RefreshBackupPolicyWarning();
        };

        void Switch(Protocol selected)
        {
            if (mode != selected)
            {
                if (selected == Protocol.Tcp && port.Text is "51820" or "443") port.Text = "22";
                else if (selected == Protocol.AnyTls && port.Text is "51820" or "22") port.Text = "443";
                else if (selected is Protocol.WireGuard or Protocol.AmneziaWG && port.Text is "22" or "443") port.Text = "51820";
            }
            mode = selected;
            foreach (var (type, b) in cards)
            {
                bool on = mode == type;
                b.Background = BrushOf(on ? "#E8F7F2" : "#FFFFFF");
                b.BorderBrush = BrushOf(on ? Green : Light);
            }
            section.Children.Clear();
            bool tcp = mode == Protocol.Tcp;
            bool tls = mode == Protocol.AnyTls;
            info.Text = mode switch
            {
                Protocol.AnyTls => "AnyTLS (TD-TLS-1 · BBR 会话池)：支持 TCP + UDP 转发、双出口协同分流与隧道 TLS 853 DNS，可导入 1.8.0 / 0.9.5 服务端 tls-nodes.json、专属订阅或一行分享码。",
                Protocol.WireGuard => "适合日常连接。需要 WireGuard 对端，隧道内走 TCP 53 解析。",
                Protocol.AmneziaWG => "使用服务器提供的 AmneziaWG 混淆参数，支持 i1–i5 CPS 参数。",
                _ => "仅在 UDP 不可用时使用，游戏、通话等 UDP 流量将被阻断。"
            };
            info.Foreground = BrushOf(tcp ? Warning : Muted);
            if (tls)
            {
                var shareHost = new StackPanel();
                void RenderShareAndSubStrip()
                {
                    shareHost.Children.Clear();
                    Button copyShareBtn = null!;
                    copyShareBtn = SmallBtn("复制一行分享码", () => Try(() =>
                    {
                        var candidate = new Node
                        {
                            Name = string.IsNullOrWhiteSpace(name.Text) ? "AnyTLS 节点" : name.Text.Trim(),
                            Protocol = Protocol.AnyTls,
                            Host = host.Text.Trim(),
                            Port = Validation.Number(port.Text.Trim(), 1, 65535, "端口"),
                            DNS = "1.1.1.1",
                            TlsSni = tlsSni.Text.Trim().ToLowerInvariant(),
                            TlsCertSha256 = tlsCertSha256.Text.Trim().ToUpperInvariant(),
                            TlsPskHex = tlsPsk.Password.Trim(),
                            TlsMinIdle = Validation.Number(tlsMinIdle.Text.Trim(), 0, 16, "最小空闲会话"),
                            TlsMaxIdle = Validation.Number(tlsMaxIdle.Text.Trim(), 1, 32, "最大空闲会话"),
                            TlsIdleTimeoutSec = Validation.Number(tlsIdleTimeout.Text.Trim(), 15, 600, "会话空闲超时"),
                            TlsPaddingMin = Validation.Number(tlsPadMin.Text.Trim(), 0, 1024, "最小填充字节"),
                            TlsPaddingMax = Validation.Number(tlsPadMax.Text.Trim(), 0, 1024, "最大填充字节"),
                            TlsMinServerRev = string.IsNullOrWhiteSpace(tlsMinServerRev.Text) ? XingzhouContract.DefaultMinServerRev : tlsMinServerRev.Text.Trim()
                        };
                        Validation.Check(candidate);
                        string share = Subscription.BuildShareUri(candidate);
                        editorClipboard.Copy(
                            share,
                            copyShareBtn,
                            "复制一行分享码",
                            "已复制离线一行分享码（兼容 0.7.0+ 客户端）。60 秒后仅在剪贴板未被覆盖时自动清空。",
                            () => !windowClosed && page == 1,
                            (msg, err) => Say(msg, err),
                            countdownPrefix: "已复制");
                    }));
                    copyShareBtn.MinHeight = 29;
                    copyShareBtn.Padding = new Thickness(11, 3, 11, 3);
                    copyShareBtn.FontSize = 12;

                    if (!string.IsNullOrWhiteSpace(subUri))
                    {
                        var unbindBtn = SmallBtn("解除订阅绑定", () =>
                        {
                            subUri = "";
                            subMemberId = "";
                            subSyncedUtc = "";
                            RenderShareAndSubStrip();
                            Say("已解除订阅绑定，点击「保存节点」后生效（节点本身与本地分流规则完整保留）。");
                        }, danger: true);
                        unbindBtn.MinHeight = 29;
                        unbindBtn.Padding = new Thickness(10, 3, 10, 3);
                        unbindBtn.FontSize = 12;

                        string syncMeta = string.IsNullOrWhiteSpace(subSyncedUtc)
                            ? ""
                            : $"  ·  上次同步 {MemberDialogs.FormatMemberTime(subSyncedUtc)}";
                        var maskedText = new TextBlock
                        {
                            Text = Subscription.MaskUri(subUri) + syncMeta,
                            FontFamily = new FontFamily("Consolas, Cascadia Mono, Courier New"),
                            FontSize = 11.5,
                            Foreground = BrushOf("#4B636E"),
                            TextTrimming = TextTrimming.CharacterEllipsis,
                            TextWrapping = TextWrapping.NoWrap,
                            Margin = new Thickness(0, 4, 0, 0)
                        };
                        var strip = new Border
                        {
                            Background = BrushOf("#F3FAF8"),
                            BorderBrush = BrushOf("#C6E4DA"),
                            BorderThickness = new Thickness(1),
                            CornerRadius = new CornerRadius(10),
                            Padding = new Thickness(12, 9, 12, 9),
                            Margin = new Thickness(0, 12, 0, 0),
                            Child = Apart(
                                Stack(
                                    Row(MiniBadge("已绑定成员专属订阅", Green, "#E2F4EE"), Gap(8), Label("凭据受 DPAPI 保护", 12, Muted)),
                                    maskedText),
                                Row(copyShareBtn, Gap(8), unbindBtn))
                        };
                        shareHost.Children.Add(strip);
                    }
                    else
                    {
                        var strip = new Border
                        {
                            Background = BrushOf("#F7FAFB"),
                            BorderBrush = BrushOf("#DCE6E8"),
                            BorderThickness = new Thickness(1),
                            CornerRadius = new CornerRadius(10),
                            Padding = new Thickness(12, 8, 12, 8),
                            Margin = new Thickness(0, 12, 0, 0),
                            Child = Apart(
                                Label("可复制离线一行分享码（兼容 0.7.0+ 客户端；含连接凭据，请仅发给信任设备）。", 12, Muted),
                                copyShareBtn)
                        };
                        shareHost.Children.Add(strip);
                    }
                }
                RenderShareAndSubStrip();

                section.Children.Add(Pair(Field("SNI 域名", tlsSni), Field("预共享密钥（64 位十六进制）", tlsPsk)));
                section.Children.Add(Gap(0, 14));
                section.Children.Add(Field("证书 SHA-256 钉扎（64 位大写十六进制）", tlsCertSha256));
                section.Children.Add(shareHost);
                section.Children.Add(Gap(0, 12));
                var tlsOpt = Stack(
                    Pair(Field("最小空闲会话 (0–16)", tlsMinIdle), Field("最大空闲会话 (1–32)", tlsMaxIdle)),
                    Gap(0, 12),
                    Pair(Field("会话空闲超时（秒，15–600）", tlsIdleTimeout), Field("最低服务端版本", tlsMinServerRev)),
                    Gap(0, 12),
                    Pair(Field("最小填充字节 (0–1024)", tlsPadMin), Field("最大填充字节 (0–1024)", tlsPadMax)),
                    Gap(0, 8),
                    Label("AnyTLS 自动使用隧道内加密 TLS 853 DNS，支持 TCP 与 UDP 转发，密钥仅经 Windows DPAPI 加密保存且绝不写入日志。", 12, Muted));
                tlsOpt.Margin = new Thickness(0, 12, 0, 0);
                section.Children.Add(new Expander { Header = "会话池与填充参数（默认推荐值）", Content = tlsOpt, IsExpanded = false });
            }
            else if (tcp)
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
                section.Children.Add(privateDnsWarning);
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
            RefreshPrivateDnsWarning();
            RefreshSecondaryChoices();
            RefreshBackupChoices();
        }

        Protocol[] cardOrder = [Protocol.AnyTls, Protocol.WireGuard, Protocol.AmneziaWG, Protocol.Tcp];
        foreach (var type in cardOrder)
        {
            var chosen = type;
            var badge = chosen switch
            {
                Protocol.AnyTls => Badge("BBR 会话池"),
                Protocol.WireGuard => Badge("推荐"),
                Protocol.AmneziaWG => Badge("UDP", Muted, "#F1F5F7"),
                _ => Badge("不推荐", Warning, "#FFF2DA")
            };
            var button = Btn("", () => Switch(chosen));
            button.Content = Row(Label(TitleOf(chosen), 14, Ink, true), Gap(8), badge);
            AutomationProperties.SetName(button, TitleOf(chosen));
            button.MinHeight = 50; button.Padding = new Thickness(10, 6, 10, 6);
            cards.Add((chosen, button));
        }
        var protoGrid = Stack(
            Pair(cards[0].Button, cards[1].Button, 1, 12),
            Gap(0, 10),
            Pair(cards[2].Button, cards[3].Button, 1, 12));
        if (nodes.Count > 0)
        {
            Body.Children.Add(BuildNodeSwitcherCard(current, adding, readOnlyMode: false, id =>
            {
                if (!adding && id == current) return;
                if (!nodes.TryGetValue(id, out var target)) return;
                current = id;
                lastDropSnapshot = null;
                FootName.Text = target.Name;
                Editor(target);
                Say($"已切换至节点「{target.Name}」，可直接编辑。");
            }));
        }
        Body.Children.Add(PanelCard(Stack(Label("连接协议", 15, Ink, true), Gap(0, 12), protoGrid, Gap(0, 10), info), 18));
        var mainFields = Stack(
            Pair(Field("节点名称", name), Pair(Field("服务器 IPv4", host), Field("端口", port), 1.9), 0.65),
            Gap(0, 12),
            roleField,
            Divider(),
            section);
        if (!string.IsNullOrWhiteSpace(importNotice))
        {
            var noticeLabel = Label("导入提示：" + importNotice, 13, Warning);
            noticeLabel.Margin = new Thickness(0, 0, 0, 12);
            mainFields.Children.Insert(0, noticeLabel);
        }
        Body.Children.Add(PanelCard(mainFields, 18));
        Body.Children.Add(dualExitCard);
        Body.Children.Add(PanelCard(Stack(
            Apart(Label("容灾备用", 15, Ink, true), Label("可选 · 需选择不同协议的已保存节点", 13, Muted)),
            Gap(0, 12),
            Pair(Field("备用容灾节点", backupBox), Stack(Gap(0, 29), autoFailover), 1.05, 20),
            Gap(0, 8),
            backupPolicyNote,
            backupPolicyDiff), 18));
        Switch(mode);

        Node Collect()
        {
            if (uplink.SelectedIndex < 0) throw new InputError("之前的网卡不可用，请选择上网网卡。");
            bool tcp = mode == Protocol.Tcp;
            bool tls = mode == Protocol.AnyTls;
            bool udp = mode is Protocol.WireGuard or Protocol.AmneziaWG;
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
            Guid? secondaryId = tls ? selectedSecondaryId : null;
            Node? secondaryNode = secondaryId is { } sid && nodes.TryGetValue(sid, out var sfound) ? sfound : null;
            if (secondaryId != null && (secondaryId == current || secondaryNode == null))
                throw new InputError("所选副出口节点不可用，请重新选择。");
            var n = template with
            {
                Name = name.Text.Trim(),
                Protocol = mode,
                Host = host.Text.Trim(),
                Port = number,
                ExitRoleLabel = roleInput.Text.Trim(),
                Parameters = options,
                InterfaceId = uplink.SelectedIndex == 0 ? "" : interfaces[uplink.SelectedIndex - 1].Selection(interfaces),
                Address = udp ? address.Text.Trim() : "",
                DNS = udp ? dns.Text.Trim() : (tls ? "1.1.1.1" : ""),
                SecondaryDNS = udp ? template.SecondaryDNS : "",
                MTU = udp ? Validation.Number(mtu.Text, 1280, 1420, "MTU") : 1380,
                Keepalive = udp ? Validation.Number(keep.Text, 0, 65535, "保活间隔") : 0,
                PrivateKey = udp ? secret.Password.Trim() : "",
                PublicKey = udp ? pub.Text.Trim() : "",
                PresharedKey = udp ? shared.Password.Trim() : "",
                User = tcp ? user.Text.Trim() : "",
                HostKey = tcp ? Import.HostPublicKey(fingerprint.Text, host.Text.Trim(), number) : "",
                SSHKey = tcp ? ssh : "",
                TcpConfirmed = tcp && allow.IsChecked == true,
                TlsSni = tls ? tlsSni.Text.Trim().ToLowerInvariant() : "",
                TlsCertSha256 = tls ? tlsCertSha256.Text.Trim().ToUpperInvariant() : "",
                TlsPskHex = tls ? tlsPsk.Password.Trim() : "",
                TlsMinIdle = tls ? Validation.Number(tlsMinIdle.Text.Trim(), 0, 16, "最小空闲会话") : 3,
                TlsMaxIdle = tls ? Validation.Number(tlsMaxIdle.Text.Trim(), 1, 32, "最大空闲会话") : 8,
                TlsIdleTimeoutSec = tls ? Validation.Number(tlsIdleTimeout.Text.Trim(), 15, 600, "会话空闲超时") : 90,
                TlsPaddingMin = tls ? Validation.Number(tlsPadMin.Text.Trim(), 0, 1024, "最小填充字节") : 16,
                TlsPaddingMax = tls ? Validation.Number(tlsPadMax.Text.Trim(), 0, 1024, "最大填充字节") : 256,
                TlsMinServerRev = tls
                    ? (string.IsNullOrWhiteSpace(tlsMinServerRev.Text) ? XingzhouContract.DefaultMinServerRev : tlsMinServerRev.Text.Trim())
                    : XingzhouContract.DefaultMinServerRev,
                SubscriptionUri = tls ? subUri : "",
                SubscriptionMemberId = tls ? subMemberId : "",
                SubscriptionSyncedUtc = tls ? subSyncedUtc : "",
                SecondaryNodeId = secondaryNode != null ? secondaryId : null,
                BackupNodeId = backupNode != null ? backupId : null,
                AutoFailover = backupNode != null && autoFailover.IsChecked == true
            };
            Validation.Check(n);
            Validation.CheckBackup(n, backupNode);
            if (secondaryNode != null)
                Validation.CheckSecondary(adding ? Guid.Empty : current, n, secondaryId!.Value, secondaryNode);
            if (nodes.Any(k => k.Key != current && string.Equals(k.Value.Name, n.Name, StringComparison.OrdinalIgnoreCase)))
                throw new InputError("同名节点已经存在，请换个名称。");
            return n;
        }
        async Task ValidateAndSave(bool save)
        {
            var n = Collect();
            var id = adding ? Guid.NewGuid() : current;
            Node? secondaryNode = n.Protocol == Protocol.AnyTls && n.SecondaryNodeId is Guid sid && sid != id && nodes.TryGetValue(sid, out var s) && s.Protocol == Protocol.AnyTls ? s : null;
            var invalidatedDeps = save && !adding
                ? nodes.Where(kv => kv.Key != id &&
                    ((kv.Value.BackupNodeId == id && kv.Value.Protocol == n.Protocol) ||
                     (kv.Value.SecondaryNodeId == id && n.Protocol != Protocol.AnyTls)))
                    .Select(kv =>
                    {
                        var patched = kv.Value;
                        if (patched.BackupNodeId == id && patched.Protocol == n.Protocol)
                            patched = patched with { BackupNodeId = null, AutoFailover = false };
                        if (patched.SecondaryNodeId == id && n.Protocol != Protocol.AnyTls)
                            patched = patched with { SecondaryNodeId = null };
                        return (kv.Key, Node: patched);
                    })
                    .ToArray()
                : [];
            Say("正在校验配置与所选内核…");
            await Task.Run(async () =>
            {
                parts.Prepare(n.Mode);
                await engine.Check(n, secondaryNode);
                if (save)
                {
                    storage.Save(id, n);
                    foreach (var dep in invalidatedDeps)
                        storage.Save(dep.Key, dep.Node);
                }
            });
            if (save)
            {
                nodes[id] = n;
                foreach (var dep in invalidatedDeps)
                    nodes[dep.Key] = dep.Node;
                current = id;
                Go(0);
            }
            Say(save
                ? invalidatedDeps.Length > 0
                    ? $"已加密保存，尚未连接；已自动清理 {invalidatedDeps.Length} 个节点的失效引用。"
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
                .Where(kv => kv.Key != removedId && (kv.Value.BackupNodeId == removedId || kv.Value.SecondaryNodeId == removedId))
                .Select(kv =>
                {
                    var patched = kv.Value;
                    if (patched.BackupNodeId == removedId)
                        patched = patched with { BackupNodeId = null, AutoFailover = false };
                    if (patched.SecondaryNodeId == removedId)
                        patched = patched with { SecondaryNodeId = null };
                    return (kv.Key, Node: patched);
                })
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
        var table = Stack(Label("按需安装", 16, Ink, true), Gap(0, 2),
            Label("选择协议后自动解压本版本的内核，也可以从本地文件安装。", 12.5, Muted), Gap(0, 9));
        var pendingChecks = new List<(string Mode, Border Badge, TextBlock Text, Button Auto)>();
#if XZ_LAB
        Protocol[] protocols = [Protocol.WireGuard, Protocol.AmneziaWG];
#else
        Protocol[] protocols = [Protocol.AnyTls, Protocol.WireGuard, Protocol.AmneziaWG, Protocol.Tcp];
#endif
        bool first = true;
        foreach (var p in protocols)
        {
            string mode = ModeOf(p);
            var entry = parts.Describe(mode);
            if (!first) table.Children.Add(new Border { Height = 1, Background = BrushOf("#E5EDEE"), Margin = new Thickness(0, 7, 0, 7) });
            first = false;
            var badgeText = Label(preview ? "未安装" : "检查中…", 12, Muted, true);
            var badge = new Border
            {
                Background = BrushOf("#F1F4F5"),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(9, 2, 9, 2),
                Child = badgeText,
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalAlignment = HorizontalAlignment.Left
            };
            var line = Row(Label(TitleOf(p), 14.5, Ink, true), Gap(9), badge);
            var main = Stack(line, Gap(0, 1), Label($"{entry.Archive}   ·   解压后 {entry.Size / 1048576.0:F1} MiB", 12.2, Muted));
            main.ToolTip = entry.Hash;
            async Task Prepare(string? path)
            {
                if (!CanEdit()) return;
                Say("正在校验组件…");
                await Task.Run(() => parts.Prepare(mode, path));
                Go(4); Say(TitleOf(p) + " 已准备好。");
            }
            var auto = ActionButton("自动准备", () => During(() => Prepare(null)), true);
            auto.MinHeight = 31; auto.Padding = new Thickness(12, 3, 12, 3); auto.FontSize = 12.8;
            var local = ActionButton("本地文件", () => During(async () =>
            {
                string? file = Choose("选择组件、程序或配置", "组件、程序与配置|*.zip;*.exe;*.msi;*.conf;*.json|所有文件|*.*", storage.Folder("inbox"));
                if (file != null) await ImportLocal(file, mode);
            }));
            local.MinHeight = 31; local.Padding = new Thickness(12, 3, 12, 3); local.FontSize = 12.8;
            table.Children.Add(Apart(main, Row(local, Gap(8), auto)));
            if (!preview) pendingChecks.Add((mode, badge, badgeText, auto));
        }
        var mainCard = PanelCard(table, 14);
        mainCard.Margin = new Thickness(0, 0, 0, 10);
        Body.Children.Add(mainCard);

        var installed = Stack(Label("已有其他客户端或配置", 15, Ink, true), Gap(0, 4), Label("原厂程序用于识别协议。导入 .conf 或 tls-nodes.json 后，仍由行舟连接。", 12.2, Muted));
        if (!preview) foreach (var (hint, path) in Components.Detect())
        {
            installed.Children.Add(Gap(0, 8));
            installed.Children.Add(Apart(Label(path, 12.5, Muted), SmallBtn("使用 " + TitleOf(hint), () => NewNode(hint))));
        }
        installed.Children.Add(Gap(0, 8));
        var actions = Row(SmallBtn("导入 tls-nodes.json", PickTlsNodes), Gap(9), SmallBtn("从 .conf 导入", PickFile));
        actions.HorizontalAlignment = HorizontalAlignment.Left;
        installed.Children.Add(actions);
        var installedCard = PanelCard(installed, 13);
        installedCard.Margin = new Thickness(0, 0, 0, 10);
        Body.Children.Add(installedCard);

        // Old-version engine & staging cache cleanup card (0.8.0+)
        var cleanupStatsText = Label(
            preview
                ? "当前无可清理的旧版缓存（启动时会自动清理旧版本内核与过期更新暂存）。"
                : "正在扫描旧版内核与更新暂存缓存…",
            12.5, Muted);
        bool cleaning = false;
        Button cleanBtn = null!;
        async Task RefreshCleanupScanAsync()
        {
            if (preview) return;
            try
            {
                var scan = await Task.Run(() => StorageCleaner.Scan(storage, parts, AppContext.BaseDirectory, TimeSpan.Zero));
                if (windowClosed || token != pageToken || page != 4) return;
                if (scan.Items.Length == 0 && scan.TotalBytes == 0)
                {
                    cleanupStatsText.Text = "当前干净，没有可清理的旧版内核、过期暂存或残留备份（启动时会自动维护）。";
                    cleanBtn.IsEnabled = false;
                }
                else
                {
                    double mib = scan.TotalBytes / 1048576.0;
                    cleanupStatsText.Text = FormattableString.Invariant(
                        $"检测到 {scan.Items.Length} 项可清理旧缓存，合计 {mib:F1} MiB（含旧版内核、更新暂存与旧版备份）。");
                    cleanBtn.IsEnabled = !cleaning;
                }
            }
            catch
            {
                if (windowClosed || token != pageToken || page != 4) return;
                cleanupStatsText.Text = "暂无法扫描缓存目录，可稍后重新进入本页重试。";
                cleanBtn.IsEnabled = false;
            }
        }
        async Task RunManualCleanupAsync()
        {
            if (preview || cleaning || busy) return;
            cleaning = true;
            cleanBtn.IsEnabled = false;
            cleanBtn.Content = "清理中…";
            try
            {
                var res = await Task.Run(() => StorageCleaner.Clean(storage, parts, AppContext.BaseDirectory, TimeSpan.Zero));
                if (windowClosed || token != pageToken || page != 4) return;
                double freedMib = res.FreedBytes / 1048576.0;
                string skippedPart = res.SkippedLocked > 0 ? $"，跳过 {res.SkippedLocked} 项占用中文件" : "";
                Say(FormattableString.Invariant(
                    $"已清理 {res.DeletedFiles} 个文件 / {res.DeletedDirectories} 个目录，释放 {freedMib:F1} MiB{skippedPart}。"));
            }
            catch (Exception ex)
            {
                if (windowClosed || token != pageToken || page != 4) return;
                Say("清理失败：" + Message(ex), true);
            }
            finally
            {
                cleaning = false;
                if (!windowClosed && token == pageToken && page == 4)
                    cleanBtn.Content = "清理旧缓存";
            }
            await RefreshCleanupScanAsync();
        }
        cleanBtn = SmallBtn("清理旧缓存", () => { _ = RunManualCleanupAsync(); });
        cleanBtn.IsEnabled = !preview && false;
        cleanBtn.MinHeight = 31;
        cleanBtn.Padding = new Thickness(12, 3, 12, 3);
        var cleanupCard = PanelCard(
            Apart(
                Stack(
                    Row(Label("旧版缓存与垃圾清理", 14.5, Ink, true), Gap(8), MiniBadge("自动维护", Green, "#E2F4EE")),
                    Gap(0, 2),
                    cleanupStatsText),
                cleanBtn),
            13, "#F9FCFC", 13);
        cleanupCard.BorderBrush = BrushOf("#DCEAEA");
        cleanupCard.Margin = new Thickness(0, 0, 0, 4);
        Body.Children.Add(cleanupCard);

        Say("支持拖入同版行舟 ZIP、内核 EXE、tls-nodes.json 和客户端 .conf。启动时会自动清理旧版缓存。");
        if (!preview && pendingChecks.Count > 0)
            _ = RefreshComponentBadgesAsync(token, pendingChecks);
        if (!preview)
            _ = RefreshCleanupScanAsync();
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
