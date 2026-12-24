namespace Xingzhou.Desktop;

using Forms = System.Windows.Forms;
using Drawing = System.Drawing;

public partial class Shell : Window
{
    readonly Storage storage;
    readonly Components parts;
    readonly Engine engine;
    readonly HealthJournal journal;
    readonly bool preview;
    readonly Dictionary<Guid, Node> nodes = new();
    readonly List<Button> nav = new();
    readonly BrowserBridge? bridge;
    Forms.NotifyIcon? tray;
    Drawing.Icon? trayIcon;
    Forms.ToolStripMenuItem? trayDisconnectItem;
    Session? session;
    SessionSnapshot? currentSnapshot;
    Guid current;
    Node? Selected => nodes.GetValueOrDefault(current);
    string status = "未连接";
    bool sessionConnected, busy, closing, exit, sessionEnding, windowClosed, liveActionBusy, hasDiagnostics;
    long warningFaultSince = long.MinValue, lastWarning = long.MinValue;
    int page, pageToken;
    int damaged;
    Border? homeStatusBadge, homeLaneBadge, homeLatencyBadge;
    TextBlock? homeStatusText, homeLaneText, homeLatencyText, homeDetailText;
    Button? homeProbeBtn, homeSwitchBtn;
    static readonly string[] Titles = ["连接", "节点设置", "分流规则", "浏览器", "协议组件", "服务器部署"];
    static readonly string[] Icons = ["\uE774", "\uE839", "\uE8AB", "\uE774", "\uE74C", "\uE968"];
    public Shell(Storage storage, Components parts, bool preview = false)
    {
        InitializeComponent();
        this.storage = storage; this.parts = parts; this.preview = preview;
        engine = new Engine(parts);
        journal = new HealthJournal(storage);
        for (int i = 0; i < Titles.Length; i++)
        {
            int index = i;
            if (i == 0 || i == 4)
                Nav.Children.Add(Stack(new Border { Height = i == 0 ? 0 : 21 }, Label(i == 0 ? "  工作区" : "  配置", 12, Muted), Gap(0, 9)));
            var b = Btn(Titles[i], () => Go(index));
            b.MinHeight = 44; b.Margin = new Thickness(0, 0, 0, 5); b.HorizontalContentAlignment = HorizontalAlignment.Left;
            AutomationProperties.SetName(b, Titles[i]);
            Nav.Children.Add(b); nav.Add(b);
        }
        if (!preview)
        {
            foreach (var id in storage.NodeIds())
                try { nodes.Add(id, storage.Load(id)); } catch { damaged++; }
            current = nodes.Keys.FirstOrDefault();
            bridge = new BrowserBridge(Dispatcher, () => session != null && sessionConnected ? Selected : null, AskSite,
                () => { if (page == 3 && !busy) Go(3); });
#if !XZ_LAB
            bridge.Start();
#endif
            AllowDrop = true;
            PreviewDragOver += (_, e) =>
            {
                if (!e.Data.GetDataPresent(DataFormats.FileDrop, false)) return;
                e.Effects = CanDrop() && (e.AllowedEffects & DragDropEffects.Copy) != 0 ? DragDropEffects.Copy : DragDropEffects.None;
                e.Handled = true;
            };
            PreviewDrop += async (_, e) =>
            {
                if (!e.Data.GetDataPresent(DataFormats.FileDrop, false)) return;
                e.Handled = true;
                e.Effects = DragDropEffects.None;
                if (!CanDrop() || (e.AllowedEffects & DragDropEffects.Copy) == 0) return;
                if (e.Data.GetData(DataFormats.FileDrop, false) is not string[] { Length: 1 } files)
                { Say("请一次拖入一个配置或组件。", true); return; }
                e.Effects = DragDropEffects.Copy;
                await During(() => ImportLocal(files[0]));
            };
            if (Application.Current is { } app) app.SessionEnding += OnSessionEnding;
            Loaded += (_, _) => CreateTray();
            Closing += OnClosing;
            Closed += (_, _) =>
            {
                windowClosed = true;
                if (Application.Current is { } currentApp) currentApp.SessionEnding -= OnSessionEnding;
                ClosePendingAsk();
                DisposeTray();
                bridge?.Dispose();
            };
        }
        Go(0);
    }
    static string ClampTrayText(string text) => text.Length <= 63 ? text : text[..62] + "…";
    static string LaneLabel(string? lane) => lane switch
    {
        "backup" or "备用通道" => "备用通道",
        "primary" or "主通道" => "主通道",
        null or "" => "",
        _ => lane
    };
    static bool IsBackupLane(string? lane) =>
        string.Equals(lane, "backup", StringComparison.OrdinalIgnoreCase) || lane == "备用通道";
    void CreateTray()
    {
        if (windowClosed || tray != null) return;
        using var icon = Application.GetResourceStream(new Uri("pack://application:,,,/sail.ico")).Stream;
        trayIcon = new Drawing.Icon(icon, 32, 32);
        var menu = new Forms.ContextMenuStrip();
        menu.Items.Add("打开行舟", null, (_, _) => ShowWindow());
        trayDisconnectItem = new Forms.ToolStripMenuItem("断开当前连接", null, (_, _) => { if (session != null && !closing) session.Stop(); })
        {
            Enabled = session != null && !closing
        };
        menu.Items.Add(trayDisconnectItem);
        menu.Items.Add("断开并退出", null, (_, _) => { exit = true; Close(); });
        tray = new Forms.NotifyIcon { Text = "行舟 Connect · 未连接", Icon = trayIcon, ContextMenuStrip = menu, Visible = true };
        tray.DoubleClick += (_, _) => ShowWindow();
        UpdateTray();
    }
    void UpdateTray()
    {
        if (tray == null) return;
        string tip;
        if (session == null)
        {
            tip = "行舟 Connect · 未连接";
        }
        else
        {
            string lane = LaneLabel(currentSnapshot?.Lane);
            string nodeName = Selected?.Name ?? "";
            string stateText = lane != "" ? $"{status} · {lane}" : status;
            tip = nodeName != "" ? $"行舟 Connect · {stateText} ({nodeName})" : $"行舟 Connect · {stateText}";
        }
        tray.Text = ClampTrayText(tip);
        if (trayDisconnectItem != null)
            trayDisconnectItem.Enabled = session != null && !closing;
    }
    void DisposeTray()
    {
        if (tray != null)
        {
            tray.Visible = false;
            tray.ContextMenuStrip?.Dispose();
            tray.Dispose();
            tray = null;
        }
        trayDisconnectItem = null;
        trayIcon?.Dispose();
        trayIcon = null;
    }
    void ShowWindow() { Show(); WindowState = WindowState.Normal; Activate(); }
    void OnSessionEnding(object? sender, SessionEndingCancelEventArgs e)
    {
        sessionEnding = true;
        exit = true;
        ClosePendingAsk();
        session?.Stop();
        DisposeTray();
    }
    void OnClosing(object? sender, CancelEventArgs e)
    {
        if (sessionEnding)
        {
            session?.Stop();
            return;
        }
        if (busy)
        {
            exit = false;
            e.Cancel = true;
            return;
        }
        if (closing)
        {
            e.Cancel = true;
            return;
        }
        if (session != null)
        {
            e.Cancel = true;
            if (!exit) { Hide(); return; }
            closing = true;
            UpdateTray();
            UpdateHomeLive();
            session.Stop();
        }
    }
    void Say(string text, bool error = false)
    {
        Feedback.Text = text;
        Feedback.Foreground = BrushOf(error ? Warning : Muted);
        Feedback.VerticalAlignment = VerticalAlignment.Center;
    }
    void Try(Action action) { try { action(); } catch (Exception ex) { Say(Message(ex), true); } }
    async Task During(Func<Task> work)
    {
        if (busy) return;
        busy = true; Surface.IsEnabled = false;
        try { await work(); }
        catch (Exception ex) { Say(Message(ex), true); }
        finally { busy = false; Surface.IsEnabled = true; }
    }
    void ClearHomeRefs()
    {
        homeStatusBadge = homeLaneBadge = homeLatencyBadge = null;
        homeStatusText = homeLaneText = homeLatencyText = homeDetailText = null;
        homeProbeBtn = homeSwitchBtn = null;
    }
    void Go(int target)
    {
        pageToken++;
        ClearHomeRefs();
        if (target != 1 && current == Guid.Empty) current = nodes.Keys.FirstOrDefault();
        page = target;
        for (int i = 0; i < nav.Count; i++)
        {
            bool on = i == target;
            string col = on ? Green : "#445F68";
            var b = nav[i];
            b.Content = Row(Symbol(Icons[i], 17, col), Gap(13), Label(Titles[i], 14, col, on));
            b.Background = BrushOf(on ? "#E2F3EE" : "#FFFFFF");
            b.BorderBrush = b.Background;
        }
        Feedback.Text = ""; Body.Children.Clear(); Tools.Children.Clear(); Buttons.Children.Clear();
        TitleBlock.Text = Titles[target]; Scroll.ScrollToTop();
        FootName.Text = Selected?.Name ?? "本机配置";
        try
        {
            switch (target)
            {
                case 0: Home(); break;
                case 1: Editor(Selected ?? new Node()); break;
                case 2: RulesPage(); break;
                case 3: BrowserPage(); break;
                case 4: ComponentPage(); break;
                case 5: ServerPage(); break;
            }
        }
        catch (Exception e) { Say(Message(e), true); }
    }
    bool CanEdit()
    {
        if (session == null) return true;
        Say("请先结束本次连接，再编辑节点或应用规则。", true); return false;
    }
    bool CanDrop() => !busy && session == null && page is 0 or 1 or 4;
    void OpenConfig(string path)
    {
        var (parsed, notice) = Import.ParseWithNotice(Import.ReadText(path), Path.GetFileNameWithoutExtension(path));
        current = Guid.Empty;
        Go(1); Editor(parsed, notice);
        string msg = "已识别 " + TitleOf(parsed.Protocol) + "，保存前不会连接。";
        if (!string.IsNullOrWhiteSpace(notice))
            Say(msg + " " + notice, true);
        else
            Say(msg);
    }
    async Task ImportLocal(string path, string? expectedMode = null)
    {
        if (!CanEdit()) return;
        if (Path.GetExtension(path).Equals(".conf", StringComparison.OrdinalIgnoreCase)) { OpenConfig(path); return; }
        if (Components.VendorHint(path) is Protocol hint)
        {
            NewNode(hint);
            Say("已按原厂程序名称选择协议，未执行文件。请导入客户端配置或手动填写。");
            return;
        }
        Say("正在核验组件…");
        var installed = await Task.Run(() =>
        {
            string mode = expectedMode ?? parts.IdentifyPackage(path);
            parts.Prepare(mode, path);
            return mode;
        });
        Go(4);
        Say(TitleOf(Enum.GetValues<Protocol>().Single(p => ModeOf(p) == installed)) + " 已准备好。");
    }
    void NewNode(Protocol protocol = Protocol.WireGuard)
    {
        if (!CanEdit()) return;
        current = Guid.Empty;
        Go(1);
        if (protocol != Protocol.WireGuard) Editor(new Node { Protocol = protocol, Port = protocol == Protocol.Tcp ? 22 : 51820 });
    }
    void PickFile()
    {
        if (!CanEdit()) return;
        Try(() =>
        {
            var path = Choose("导入客户端配置", "客户端配置 (*.conf)|*.conf");
            if (path == null) return;
            OpenConfig(path);
        });
    }
    static (Border Badge, TextBlock Text) Pill(string text, string color = Green, string background = "#FFFFFF")
    {
        var label = Label(text, 12, color, true);
        var border = new Border
        {
            Background = BrushOf(background),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(9, 3, 9, 3),
            Child = label,
            VerticalAlignment = VerticalAlignment.Center,
            HorizontalAlignment = HorizontalAlignment.Left
        };
        return (border, label);
    }
    void Home()
    {
        var node = Selected;
        AddActions(Tools, Btn("导入配置", PickFile), Btn("＋  添加节点", () => NewNode(), true));
        var hero = new Grid { ClipToBounds = true, MinHeight = 174 };
        var art = new Viewbox { Width = 316, Height = 178, HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Bottom, Stretch = Stretch.Uniform };
        var scene = new Canvas { Width = 316, Height = 178 };
        void PathShape(string data, string color, double opacity = 1)
        {
            scene.Children.Add(new System.Windows.Shapes.Path { Data = Geometry.Parse(data), Fill = BrushOf(color), Opacity = opacity });
        }
        PathShape("M 0 145 Q 70 110 125 140 T 316 130 L 316 178 L 0 178 Z", "#B1E2D9", 0.75);
        PathShape("M 9 168 Q 78 134 160 157 Q 225 177 316 127 L 316 178 L 9 178 Z", "#68BEAD", 0.54);
        PathShape("M 176 15 L 170 115 Q 139 105 92 118 Z", "#087B6E");
        PathShape("M 187 35 Q 207 50 238 110 Q 210 107 181 116 Z", "#6ABFAE");
        PathShape("M 92 130 Q 136 116 169 124 Q 203 132 252 114 Q 227 154 177 153 Q 122 154 92 130 Z", "#143F4B");
        PathShape("M 50 63 Q 62 57 70 65 Q 74 56 86 55 Q 78 59 70 70 Z", "#5D9B94");
        PathShape("M 221 37 Q 230 30 239 38 Q 245 31 254 32 Q 244 36 239 43 Z", "#86B8B1");
        art.Child = scene; hero.Children.Add(art);
        (homeStatusBadge, homeStatusText) = Pill(node == null ? "首次设置" : status, session != null ? Green : Muted, "#FFFFFF");
        (homeLaneBadge, homeLaneText) = Pill("", Green, "#DFF4F0");
        homeLaneBadge.Margin = new Thickness(8, 0, 0, 0);
        homeLaneBadge.Visibility = Visibility.Collapsed;
        (homeLatencyBadge, homeLatencyText) = Pill("", Muted, "#FFFFFF");
        homeLatencyBadge.Margin = new Thickness(8, 0, 0, 0);
        homeLatencyBadge.Visibility = Visibility.Collapsed;
        var pills = Row(homeStatusBadge, homeLaneBadge, homeLatencyBadge);
        var headline = Label(node?.Name ?? "添加第一个节点", 27, Ink, true);
        headline.MaxWidth = 382; headline.HorizontalAlignment = HorizontalAlignment.Left;
        headline.TextWrapping = TextWrapping.NoWrap; headline.TextTrimming = TextTrimming.CharacterEllipsis;
        homeDetailText = Label(node == null ? "导入已有配置，或为自己的服务器创建节点。" : $"{TitleOf(node.Protocol)}    {node.Host}  ·  {node.Port}", 14, Muted);
        var heading = Stack(pills, Gap(0, 12), headline, Gap(0, 3), homeDetailText);
        heading.Margin = new Thickness(26, 24, 230, 23); heading.VerticalAlignment = VerticalAlignment.Center;
        hero.Children.Add(heading);
        var panel = PanelCard(hero, 0, "#E6F5F1", 16); panel.BorderBrush = BrushOf("#CEE9DF");
        Body.Children.Add(panel);
        if (damaged > 0)
        {
            var note = Stack(
                Label($"{damaged} 个节点配置无法解密（原文件已保留）", 15, Warning, true),
                Gap(0, 4),
                Label("本机配置通过 Windows DPAPI 绑定当前账户与凭据，更换账户、重装系统或迁移文件后无法直接解密。", 13, Muted));
            var openProfiles = Btn("打开配置目录", () => Try(() => OpenFolder(storage.ProfilesFolder)));
            var warnCard = PanelCard(Apart(note, openProfiles), 18, "#FFF8EC");
            warnCard.BorderBrush = BrushOf("#F0D6A8");
            Body.Children.Add(warnCard);
        }
        if (node == null)
        {
            var rows = Stack(Label("选择接入方式", 17, Ink, true), Gap(0, 16));
            void Option(string code, string title, string subtitle, string action, Action select)
            {
                var icon = PanelCard(Symbol(code, 19), 12, "#F0F8F6", 10);
                icon.Margin = new Thickness(0); icon.BorderThickness = new Thickness(0);
                rows.Children.Add(Apart(Row(icon, Gap(14), Stack(Label(title, 15, Ink, true), Label(subtitle, 13, Muted))), Btn(action, select)));
            }
            Option("\uE8E5", "已有客户端配置", "从 .conf 识别 WireGuard 或 AmneziaWG。", "选择文件", PickFile);
            rows.Children.Add(Divider());
            Option("\uE8F1", "手动填写", "输入服务器地址、端口和密钥。", "手动配置", () => NewNode());
            rows.Children.Add(Divider());
            Option("\uE968", "从服务器开始", "通过 SSH 安装服务并加密保存配对节点。", "一键部署", () => Go(5));
            Body.Children.Add(PanelCard(rows, 24));
        }
        else
        {
            var ids = nodes.Keys.ToArray();
            var list = Dropdown(ids.Select(i => nodes[i].Name + "   ·   " + TitleOf(nodes[i].Protocol)), Array.IndexOf(ids, current)); list.IsEnabled = session == null;
            list.SelectionChanged += (_, _) => { if (list.SelectedIndex >= 0 && session == null) { current = ids[list.SelectedIndex]; Go(0); } };
            var summary = Stack(Apart(Label("当前节点", 16, Ink, true), Btn("编辑", () => Go(1))), Gap(0, 12), list,
                Divider(), Pair(Stack(Label("默认出口", 13, Muted), Label(node.Default == "proxy" ? "节点" : "直连", 17, Ink, true)),
                    Stack(Label("分流规则", 13, Muted), Label($"{node.Apps.Length} 个应用   ·   {node.Sites.Length} 个网站", 16, Ink, true))));
            if (node.BackupNodeId is { } bid && nodes.TryGetValue(bid, out var backupNode))
            {
                summary.Children.Add(Gap(0, 10));
                summary.Children.Add(Label($"备用容灾：{backupNode.Name} · {TitleOf(backupNode.Protocol)}" + (node.AutoFailover ? "（异常自动切换）" : "（手动切换）"), 13, Muted));
            }
            if (session != null)
            {
                homeProbeBtn = ActionButton("立即复查", RunManualProbe);
                homeSwitchBtn = ActionButton("切换备用", RunSwitchLane);
                homeSwitchBtn.Margin = new Thickness(9, 0, 0, 0);
                homeSwitchBtn.Visibility = Visibility.Collapsed;
                var exportBtn = Btn("导出诊断摘要", ExportDiagnostics);
                exportBtn.Margin = new Thickness(9, 0, 0, 0);
                summary.Children.Add(Divider());
                summary.Children.Add(Apart(Label("通道诊断与切换", 13, Muted), Row(homeProbeBtn, homeSwitchBtn, exportBtn)));
            }
            Body.Children.Add(PanelCard(summary));
            if (session == null)
            {
                if (!preview && hasDiagnostics)
                    AddActions(Buttons, Btn("导出诊断摘要", ExportDiagnostics));
                AddActions(Buttons, ActionButton("测试出口", () => CheckEgress(node)), ActionButton("连接", () => Connect(node), true));
                Body.Children.Add(Label("测试出口只建立测试通道。连接后将接管本机流量。", 13, Muted));
            }
            else AddActions(Buttons, Btn("断开", () => session?.Stop(), true));
        }
        UpdateHomeLive();
        string text = damaged > 0 ? $"{damaged} 个节点无法解密，原文件已保留。" : session != null ?
            status + "   ·   关闭窗口后继续在托盘运行。" : node != null ? "尚未接管本机网络。" : "可直接拖入 .conf 或同版组件。保存时自动准备内核。";
        Say(text, damaged > 0);
    }
    void UpdateHomeLive()
    {
        if (page != 0 || homeStatusBadge == null || homeStatusText == null) return;
        var snap = currentSnapshot;
        bool active = session != null;
        bool alerting = active && TrayAlertGate.IsAlerting(snap);
        string badgeColor = !active ? Muted : alerting ? Warning : Green;
        string badgeBg = !active ? "#FFFFFF" : alerting ? "#FFF2DA" : "#FFFFFF";
        homeStatusText.Text = Selected == null ? "首次设置" : status;
        homeStatusText.Foreground = BrushOf(badgeColor);
        homeStatusBadge.Background = BrushOf(badgeBg);

        if (homeLaneBadge != null && homeLaneText != null)
        {
            string lane = active ? LaneLabel(snap?.Lane) : "";
            if (lane != "")
            {
                bool backup = IsBackupLane(snap?.Lane);
                homeLaneText.Text = lane;
                homeLaneText.Foreground = BrushOf(backup ? Warning : Green);
                homeLaneBadge.Background = BrushOf(backup ? "#FFF2DA" : "#DFF4F0");
                homeLaneBadge.Visibility = Visibility.Visible;
            }
            else homeLaneBadge.Visibility = Visibility.Collapsed;
        }
        if (homeLatencyBadge != null && homeLatencyText != null)
        {
            if (active && snap != null && snap.LatencyMs >= 0)
            {
                homeLatencyText.Text = $"{snap.LatencyMs} ms";
                homeLatencyBadge.Visibility = Visibility.Visible;
            }
            else homeLatencyBadge.Visibility = Visibility.Collapsed;
        }
        if (homeDetailText != null && Selected is { } node)
        {
            string baseLine = $"{TitleOf(node.Protocol)}    {node.Host}  ·  {node.Port}";
            homeDetailText.Text = active && snap != null && !string.IsNullOrWhiteSpace(snap.Detail)
                ? $"{baseLine}    ·    {snap.Detail}"
                : baseLine;
        }
        if (homeProbeBtn != null)
            homeProbeBtn.IsEnabled = active && !liveActionBusy && !closing;
        if (homeSwitchBtn != null)
        {
            bool canSwitch = active && snap?.CanSwitchLane == true;
            homeSwitchBtn.Visibility = canSwitch ? Visibility.Visible : Visibility.Collapsed;
            homeSwitchBtn.IsEnabled = canSwitch && !liveActionBusy && !closing;
            homeSwitchBtn.Content = IsBackupLane(snap?.Lane) ? "切回主通道" : "切换备用";
        }
    }
    void ApplySnapshot(Session active, SessionSnapshot snap)
    {
        if (windowClosed || session != active) return;
        currentSnapshot = snap;
        status = string.IsNullOrWhiteSpace(snap.DisplayText) ? "已连接" : snap.DisplayText;
        sessionConnected = snap.Connected;
        hasDiagnostics = true;
        if (!snap.Connected) ClosePendingAsk();
        if (!preview && tray != null && TrayAlertGate.ShouldShow(snap, Environment.TickCount64, ref warningFaultSince, ref lastWarning))
        {
            string tip = snap.UnexpectedDrop
                ? (string.IsNullOrWhiteSpace(snap.Detail) ? "连接意外中断，请检查网络或切换通道。" : snap.Detail)
                : (string.IsNullOrWhiteSpace(snap.Detail) ? $"{status}，请检查网络出口或切换备用通道。" : $"{status}：{snap.Detail}");
            tray.ShowBalloonTip(5000, "行舟 Connect · 连接异常", tip, Forms.ToolTipIcon.Warning);
        }
        UpdateTray();
        if (page == 0) UpdateHomeLive();
        _ = bridge?.Sync();
    }
    async Task RunManualProbe()
    {
        var active = session;
        if (active == null || liveActionBusy || closing) return;
        liveActionBusy = true;
        UpdateHomeLive();
        Say("正在立即复查当前通道…");
        try
        {
            await active.RequestProbe();
            Say("已发起通道复查。");
        }
        catch (Exception ex) { Say(Message(ex), true); }
        finally
        {
            liveActionBusy = false;
            UpdateHomeLive();
        }
    }
    async Task RunSwitchLane()
    {
        var active = session;
        var snap = currentSnapshot;
        if (active == null || snap == null || !snap.CanSwitchLane || liveActionBusy || closing) return;
        string target = IsBackupLane(snap.Lane) ? "primary" : "backup";
        liveActionBusy = true;
        UpdateHomeLive();
        Say(target == "backup" ? "正在切换到备用通道…" : "正在切回主通道…");
        try
        {
            await active.SwitchLane(target);
            Say(target == "backup" ? "已请求切换到备用通道。" : "已请求切回主通道。");
        }
        catch (Exception ex) { Say(Message(ex), true); }
        finally
        {
            liveActionBusy = false;
            UpdateHomeLive();
        }
    }
    void ExportDiagnostics() => Try(() =>
    {
        string saved = journal.ExportSummary();
        Say("诊断摘要已导出：" + saved);
    });
    async Task CheckEgress(Node n) => await During(async () =>
    {
        Say("正在通过所选节点验证 TLS 出口…");
        var result = await Task.Run(async () =>
        {
            parts.Prepare(n.Mode);
            var probe = await engine.CheckDetailed(n, true, CancellationToken.None);
            try { journal.Record("probe", "primary", n.Mode, probe.State, probe.LatencyMs, probe.Verified ? "egress_ok" : "egress_fail"); } catch { }
            return probe;
        });
        hasDiagnostics = true;
        Say(result.Summary, !result.Verified);
    });
    async Task Connect(Node n)
    {
        if (session != null || current == Guid.Empty) return;
        var conflict = Engine.ActiveConflict();
        if (!string.IsNullOrEmpty(conflict)) { Say(conflict, true); return; }
        Node? backup = n.BackupNodeId is { } bid && bid != current && nodes.TryGetValue(bid, out var b) ? b : null;
        if (backup != null)
        {
            try { Validation.CheckBackup(n, backup); }
            catch (Exception ex) { Say(Message(ex), true); return; }
        }
        var active = new Session();
        session = active;
        sessionConnected = false;
        currentSnapshot = null;
        status = "等待授权";
        warningFaultSince = long.MinValue;
        lastWarning = long.MinValue;
        liveActionBusy = false;
        hasDiagnostics = true;
        UpdateTray();
        Go(0);
        string message = "连接已结束。"; bool error = false;
        bool receivedSnapshot = false;
        try
        {
            await Task.Run(() =>
            {
                parts.Prepare(n.Mode);
                if (backup != null && backup.Mode != n.Mode)
                    parts.Prepare(backup.Mode);
            });
            await active.Connect(current, n, backup, snap =>
            {
                receivedSnapshot = true;
                if (windowClosed) return;
                if (Dispatcher.CheckAccess()) ApplySnapshot(active, snap);
                else Dispatcher.BeginInvoke(() => ApplySnapshot(active, snap));
            }, CancellationToken.None);
        }
        catch (OperationCanceledException) { message = "连接已取消。"; }
        catch (Exception e) {
#if XZ_LAB
            LabGuard.ClientFailure=LabGuard.Stage+" "+LabGuard.Cause(e);
#endif
            message = Message(e); error = true;
            if (!receivedSnapshot)
                try { journal.Record("connect", "primary", n.Mode, "START_FAILED"); } catch { }
        }
        finally
        {
            ClosePendingAsk();
            try { await active.DisposeAsync(); } catch (Exception e) { message = Message(e); error = true; }
            session = null;
            sessionConnected = false;
            currentSnapshot = null;
            status = "未连接";
            warningFaultSince = long.MinValue;
            lastWarning = long.MinValue;
            liveActionBusy = false;
            UpdateTray();
            _ = bridge?.Sync();
            if (closing || sessionEnding)
            {
                closing = false;
                if (!windowClosed) Close();
            }
            else if (!windowClosed)
            {
                Go(0);
                Say(message, error);
            }
        }
    }
}
