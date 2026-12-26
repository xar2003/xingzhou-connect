namespace Xingzhou.Desktop;

public partial class Shell
{
    static readonly string[] RuleExitLabels = ["节点", "直连", "阻止", "按网站"];
    static readonly string[] RuleSiteExitLabels = ["节点", "直连", "阻止"];
    static readonly string[] RuleExitValues = ["proxy", "direct", "deny", "web"];
    static readonly string[] RunningExitLabels = ["默认(未设)", "节点", "直连", "阻止", "按网站"];
    static readonly string[] RunningExitValues = ["", "proxy", "direct", "deny", "web"];

    sealed record RuleDraftState(string DefaultVia, bool AskBrowser, Rule[] Apps, Rule[] Sites);
    sealed record RunningAppItem(string ExeName, int ProcessCount);

    static readonly HashSet<string> IgnoredRunningProcs = new(StringComparer.OrdinalIgnoreCase)
    {
        "Idle.exe", "System.exe", "Registry.exe", "smss.exe", "csrss.exe", "wininit.exe",
        "winlogon.exe", "services.exe", "lsass.exe", "fontdrvhost.exe", "dwm.exe",
        "Memory Compression.exe", "Secure System.exe", "svchost.exe", "conhost.exe",
        "RuntimeBroker.exe", "sihost.exe", "ctfmon.exe", "taskhostw.exe", "dllhost.exe",
        "SearchIndexer.exe", "StartMenuExperienceHost.exe", "ShellExperienceHost.exe",
        "TextInputHost.exe", "WmiPrvSE.exe", "spoolsv.exe", "Xingzhou.Connect.exe"
    };

    static string RouteExplain(string via) => via switch
    {
        "proxy" => "按进程名匹配 · 走代理节点",
        "direct" => "按进程名匹配 · 本地直连",
        "deny" => "按进程名匹配 · 阻断连接",
        "web" => "按进程名匹配 · 交给网站规则分流",
        _ => "按进程名匹配"
    };

    static List<RunningAppItem> ScanCurrentSessionRunningApps()
    {
        var counts = new Dictionary<string, (string Canonical, int Count)>(StringComparer.OrdinalIgnoreCase);
        using var self = Process.GetCurrentProcess();
        int currentSession = self.SessionId;
        string selfExe = self.ProcessName + ".exe";
        var procs = Process.GetProcesses();
        foreach (var proc in procs)
        {
            using (proc)
            {
                try
                {
                    if (proc.SessionId != currentSession) continue;
                    string rawName = proc.ProcessName;
                    if (string.IsNullOrWhiteSpace(rawName)) continue;
                    string exe = rawName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? rawName : rawName + ".exe";
                    if (exe.Equals(selfExe, StringComparison.OrdinalIgnoreCase) || IgnoredRunningProcs.Contains(exe))
                        continue;
                    if (exe.Length is < 5 or > 164 || exe.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
                        continue;
                    if (counts.TryGetValue(exe, out var entry))
                        counts[exe] = (entry.Canonical, entry.Count + 1);
                    else
                        counts[exe] = (exe, 1);
                }
                catch (Exception ex) when (ex is InvalidOperationException or Win32Exception) { }
            }
        }
        return counts.Values
            .OrderBy(v => v.Canonical, StringComparer.OrdinalIgnoreCase)
            .Select(v => new RunningAppItem(v.Canonical, v.Count))
            .ToList();
    }

    static List<RunningAppItem> PreviewRunningApps() =>
    [
        new("chrome.exe", 8),
        new("Code.exe", 5),
        new("DingTalk.exe", 3),
        new("msedge.exe", 11),
        new("QQ.exe", 4),
        new("WeChat.exe", 2),
        new("WeMeetApp.exe", 2),
        new("WindowsTerminal.exe", 1)
    ];

    void RulesPage()
    {
        int token = pageToken;
        var initialNode = Selected;
        if (initialNode == null)
        {
            Body.Children.Add(PanelCard(Apart(Label("规则跟随节点保存，也可在保存后一键同步到全部节点。"), Btn("添加节点", () => NewNode(), true))));
            return;
        }

        Guid nodeId = current;
        Node savedBaseline = initialNode;
        string defaultVia = initialNode.Default == "direct" ? "direct" : "proxy";
        bool askBrowser = initialNode.AskBrowser;
        var apps = initialNode.Apps.ToList();
        var sites = initialNode.Sites.ToList();
        var undoStack = new Stack<RuleDraftState>();
        List<RunningAppItem> runningApps = preview ? PreviewRunningApps() : [];
        bool runningLoaded = preview;
        bool runningScanning = false;
        int activeTab = Math.Clamp(ruleTab, 0, 2);
        bool suppressEvents = false;

        Node BuildDraft() => savedBaseline with
        {
            Default = defaultVia,
            AskBrowser = askBrowser,
            Apps = [.. apps],
            Sites = [.. sites]
        };

        bool IsDirty() => !BuildDraft().PolicyEquals(savedBaseline);

        void PushUndo()
        {
            undoStack.Push(new RuleDraftState(defaultVia, askBrowser, [.. apps], [.. sites]));
            if (undoStack.Count > 32)
            {
                var keep = undoStack.Take(32).Reverse().ToArray();
                undoStack.Clear();
                foreach (var s in keep) undoStack.Push(s);
            }
        }

        // ---- Top Header Tools: Preset / Personal Rules Import / Sync All Nodes ----
        Button presetBtn = Btn("载入常用预设", () => { });
        Button importPersonalBtn = Btn("导入个人版 rules.json", () => { });
        Button syncAllBtn = Btn("同步到全部节点", () => { });
        presetBtn.ToolTip = "补充常见国内直连应用（微信、QQ、腾讯会议、钉钉等）与浏览器按网站预设，不覆盖已有规则";
        importPersonalBtn.ToolTip = "只读导入个人版 rules.json，自动映射出口并跳过目录通配与停用项，绝不修改源文件";
        syncAllBtn.IsEnabled = nodes.Count > 1 && !busy;
        syncAllBtn.ToolTip = nodes.Count > 1
            ? $"将当前草稿的分流规则同步到全部 {nodes.Count} 个节点"
            : "保存 2 个及以上节点后，可将规则一键同步到全部节点";
        AddActions(Tools, presetBtn, importPersonalBtn, syncAllBtn);

        // ---- Policy Defaults Strip ----
        var fallback = Dropdown(["节点", "直连"], defaultVia == "direct" ? 1 : 0);
        fallback.Width = 104;
        fallback.Height = 34;
        fallback.FontSize = 13.5;
        ApplyExitStyle(fallback, defaultVia);
        AutomationProperties.SetName(fallback, "未匹配时的默认出口");

        var ask = new CheckBox
        {
            Content = "新网站先询问",
            IsChecked = askBrowser,
            VerticalContentAlignment = VerticalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(18, 0, 0, 0),
            ToolTip = "浏览器设为「按网站」并连接扩展时，首次访问新域名会弹窗选择出口"
        };

        var countsPillText = Label("", 12, Muted, true);
        var countsPill = new Border
        {
            Background = BrushOf("#F0F5F6"),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(10, 4, 10, 4),
            Child = countsPillText,
            VerticalAlignment = VerticalAlignment.Center
        };
        var liveBadgeText = Label("已连接 · 支持热应用", 12, Green, true);
        var liveBadge = new Border
        {
            Background = BrushOf("#E2F4EE"),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(10, 4, 10, 4),
            Child = liveBadgeText,
            Margin = new Thickness(8, 0, 0, 0),
            VerticalAlignment = VerticalAlignment.Center
        };

        var defaultLeft = Row(
            Label("默认出口", 13.5, Muted, true),
            Gap(10),
            fallback,
            ask);
        var defaultRight = Row(countsPill, liveBadge);
        var policyCard = PanelCard(Apart(defaultLeft, defaultRight), 15, "#FFFFFF", 14);
        policyCard.Margin = new Thickness(0, 0, 0, 12);
        Body.Children.Add(policyCard);

        // ---- Segmented 3-Tab Bar (NO 4th Rule Preview tab!) ----
        Button MakeSegTab(string title, int index)
        {
            var b = new Button
            {
                Content = title,
                MinHeight = 32,
                Padding = new Thickness(14, 5, 14, 5),
                FontSize = 13.5,
                BorderThickness = new Thickness(1),
                Margin = new Thickness(index == 0 ? 0 : 4, 0, 0, 0)
            };
            AutomationProperties.SetName(b, title);
            return b;
        }
        var tabApps = MakeSegTab("应用分流", 0);
        var tabSites = MakeSegTab("网站分流", 1);
        var tabRunning = MakeSegTab("运行中应用", 2);
        var segTray = new Border
        {
            Background = BrushOf("#ECF2F4"),
            CornerRadius = new CornerRadius(9),
            Padding = new Thickness(4),
            HorizontalAlignment = HorizontalAlignment.Left,
            VerticalAlignment = VerticalAlignment.Center,
            Child = Row(tabApps, tabSites, tabRunning)
        };

        var refreshRunningBtn = SmallBtn("刷新 (F5)", () => { });
        refreshRunningBtn.ToolTip = "重新扫描当前 Windows 会话中正在运行的应用程序 (F5)";
        var tabCountHint = Label("", 12.5, Muted);
        tabCountHint.Margin = new Thickness(0, 0, 10, 0);
        var tabHeaderRight = Row(tabCountHint, refreshRunningBtn);
        var tabHeader = Apart(segTray, tabHeaderRight);

        // ---- Search & Exit Filter Row ----
        var (searchWrap, searchBox, searchPrompt) = PlaceholderInput("搜索应用或域名 (Ctrl+F)", 128, 35);
        AutomationProperties.SetName(searchBox, "搜索规则");
        var filterBox = Dropdown(["全部出口", "节点", "直连", "阻止", "按网站"], 0);
        filterBox.Width = 128;
        filterBox.Height = 35;
        filterBox.FontSize = 13;
        AutomationProperties.SetName(filterBox, "按出口筛选");
        var searchGrid = new Grid { Margin = new Thickness(0, 12, 0, 0) };
        searchGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        searchGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
        searchGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        Grid.SetColumn(searchBox.Parent as UIElement ?? searchWrap, 0);
        Grid.SetColumn(filterBox, 2);
        searchGrid.Children.Add(searchWrap);
        searchGrid.Children.Add(filterBox);

        // ---- Quick Add Strip (Apps & Sites tabs) ----
        var (addWrap, addInput, addPrompt) = PlaceholderInput("输入程序名，如 browser.exe (Ctrl+N)", 255, 34);
        AutomationProperties.SetName(addInput, "快速添加规则");
        var addExit = Dropdown(RuleExitLabels, 0);
        addExit.Width = 104;
        addExit.Height = 34;
        addExit.FontSize = 13;
        ApplyExitStyle(addExit, "proxy");
        var addSuffix = new CheckBox
        {
            Content = "含子域名",
            IsChecked = true,
            FontSize = 13,
            VerticalContentAlignment = VerticalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(2, 0, 2, 0)
        };
        var pickExeBtn = SmallBtn("选程序…", () => Try(() =>
        {
            string? p = Choose("选择应用程序", "应用程序 (*.exe)|*.exe");
            if (p != null)
            {
                addInput.Text = Path.GetFileName(p);
                addInput.Focus();
                addInput.CaretIndex = addInput.Text.Length;
            }
        }));
        var addSubmitBtn = SmallBtn("＋ 添加", () => { }, primary: true);
        addSubmitBtn.Padding = new Thickness(14, 5, 14, 5);
        addSubmitBtn.Height = 34;

        var quickAddGrid = new Grid();
        quickAddGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        quickAddGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
        quickAddGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        quickAddGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
        quickAddGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        quickAddGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
        quickAddGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        Grid.SetColumn(addWrap, 0);
        Grid.SetColumn(addExit, 2);
        var extraSlot = Row(pickExeBtn, addSuffix);
        Grid.SetColumn(extraSlot, 4);
        Grid.SetColumn(addSubmitBtn, 6);
        quickAddGrid.Children.Add(addWrap);
        quickAddGrid.Children.Add(addExit);
        quickAddGrid.Children.Add(extraSlot);
        quickAddGrid.Children.Add(addSubmitBtn);

        var quickAddBar = new Border
        {
            Background = BrushOf("#F5FAFA"),
            BorderBrush = BrushOf("#DCEAEA"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(10, 8, 10, 8),
            Margin = new Thickness(0, 12, 0, 0),
            Child = quickAddGrid
        };

        var rowsHost = new StackPanel { Margin = new Thickness(0, 8, 0, 0) };
        var workspace = PanelCard(Stack(tabHeader, searchGrid, quickAddBar, rowsHost), 18, "#FFFFFF", 14);
        Body.Children.Add(workspace);

        // ---- Footer Controls: Dirty Badge + Undo + Save / Hot-Apply ----
        var dirtyBadgeText = Label("有未保存更改", 12, Warning, true);
        var dirtyBadge = new Border
        {
            Background = BrushOf("#FFF2DA"),
            BorderBrush = BrushOf("#F1D7A8"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(10, 4, 10, 4),
            Child = dirtyBadgeText,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 4, 0),
            Visibility = Visibility.Collapsed
        };
        var undoBtn = Btn("撤销", () => { });
        undoBtn.ToolTip = "撤销上一步草稿修改 (Ctrl+Z)";
        var saveBtn = ActionButton("保存规则", () => Task.CompletedTask, primary: true);
        Buttons.Children.Add(dirtyBadge);
        AddActions(Buttons, undoBtn, saveBtn);

        void UpdateChrome()
        {
            bool dirty = IsDirty();
            bool liveSession = session != null;
            bool connectedNow = (session != null && sessionConnected) || (preview && previewConnected);
            bool midConnect = liveSession && !sessionConnected;

            countsPillText.Text = $"{apps.Count} 个应用  ·  {sites.Count} 个网站";
            liveBadge.Visibility = connectedNow || midConnect ? Visibility.Visible : Visibility.Collapsed;
            if (connectedNow)
            {
                liveBadgeText.Text = "已连接 · 支持热应用";
                liveBadgeText.Foreground = BrushOf(Green);
                liveBadge.Background = BrushOf("#E2F4EE");
            }
            else if (midConnect)
            {
                liveBadgeText.Text = "连接处理中 · 暂不可保存";
                liveBadgeText.Foreground = BrushOf(Warning);
                liveBadge.Background = BrushOf("#FFF2DA");
            }

            dirtyBadge.Visibility = dirty ? Visibility.Visible : Visibility.Collapsed;
            undoBtn.IsEnabled = undoStack.Count > 0 && !busy;
            syncAllBtn.IsEnabled = nodes.Count > 1 && !busy && !midConnect;

            if (connectedNow)
            {
                saveBtn.Content = "保存并热应用";
                saveBtn.IsEnabled = !busy;
                saveBtn.ToolTip = "保存到本机节点并立即热重载运行中的内核（无需断开或再次授权）";
            }
            else if (midConnect)
            {
                saveBtn.Content = "等待连接就绪…";
                saveBtn.IsEnabled = false;
                saveBtn.ToolTip = "当前会话正在连接或异常中，待连接就绪或断开后即可保存";
            }
            else
            {
                saveBtn.Content = "保存规则";
                saveBtn.IsEnabled = !busy;
                saveBtn.ToolTip = "校验并加密保存到当前节点";
            }

            tabApps.Content = $"应用分流  {apps.Count}";
            tabSites.Content = $"网站分流  {sites.Count}";
            tabRunning.Content = runningLoaded ? $"运行中应用  {runningApps.Count}" : "运行中应用";

            void StyleSeg(Button b, bool on)
            {
                b.Background = BrushOf(on ? "#FFFFFF" : "Transparent");
                b.BorderBrush = BrushOf(on ? "#D3E2E4" : "Transparent");
                b.Foreground = BrushOf(on ? Green : "#4B6670");
                b.FontWeight = on ? FontWeights.SemiBold : FontWeights.Normal;
            }
            StyleSeg(tabApps, activeTab == 0);
            StyleSeg(tabSites, activeTab == 1);
            StyleSeg(tabRunning, activeTab == 2);

            quickAddBar.Visibility = activeTab == 2 ? Visibility.Collapsed : Visibility.Visible;
            refreshRunningBtn.Visibility = activeTab == 2 ? Visibility.Visible : Visibility.Collapsed;
            refreshRunningBtn.IsEnabled = !runningScanning;
            refreshRunningBtn.Content = runningScanning ? "扫描中…" : "刷新 (F5)";

            if (activeTab == 0)
            {
                addPrompt.Text = "输入程序名，如 browser.exe (Ctrl+N)";
                searchPrompt.Text = "搜索应用规则 (Ctrl+F)";
                pickExeBtn.Visibility = Visibility.Visible;
                addSuffix.Visibility = Visibility.Collapsed;
            }
            else if (activeTab == 1)
            {
                addPrompt.Text = "输入网站域名，如 example.org (Ctrl+N)";
                searchPrompt.Text = "搜索网站域名 (Ctrl+F)";
                pickExeBtn.Visibility = Visibility.Collapsed;
                addSuffix.Visibility = Visibility.Visible;
            }
            else
            {
                searchPrompt.Text = "搜索当前运行中的应用 (Ctrl+F)";
            }
        }

        void SyncFilterAndAddChoices()
        {
            suppressEvents = true;
            try
            {
                string[] filters = activeTab switch
                {
                    0 => ["全部出口", "节点", "直连", "阻止", "按网站"],
                    1 => ["全部出口", "节点", "直连", "阻止"],
                    _ => ["全部出口", "已配置", "未配置", "节点", "直连", "阻止", "按网站"]
                };
                filterBox.ItemsSource = filters;
                filterBox.SelectedIndex = 0;

                if (activeTab == 0)
                {
                    addExit.ItemsSource = RuleExitLabels;
                    addExit.SelectedIndex = 0;
                    ApplyExitStyle(addExit, "proxy");
                }
                else if (activeTab == 1)
                {
                    addExit.ItemsSource = RuleSiteExitLabels;
                    addExit.SelectedIndex = 0;
                    ApplyExitStyle(addExit, "proxy");
                }
            }
            finally { suppressEvents = false; }
        }

        void RenderRows(bool preserveScroll = false)
        {
            double savedOffset = preserveScroll ? Scroll.VerticalOffset : 0;
            rowsHost.Children.Clear();
            UpdateChrome();

            string query = searchBox.Text.Trim();
            string filter = filterBox.SelectedItem as string ?? "全部出口";

            if (activeTab == 0)
            {
                var matched = apps
                    .Where(r =>
                        (query.Length == 0 || r.Match.Contains(query, StringComparison.OrdinalIgnoreCase)) &&
                        (filter == "全部出口" || ExitLabel(r.Via) == filter))
                    .ToList();
                tabCountHint.Text = query.Length > 0 || filter != "全部出口"
                    ? $"显示 {matched.Count} / {apps.Count} 条"
                    : $"共 {apps.Count} 条应用规则";

                if (matched.Count == 0)
                {
                    var empty = Label(apps.Count == 0
                        ? "当前暂无应用规则，所有应用均走默认出口。可点右上角「载入常用预设」或切换到「运行中应用」一键配置。"
                        : "没有符合搜索或筛选条件的应用规则。", 13, Muted);
                    empty.Margin = new Thickness(4, 18, 4, 10);
                    rowsHost.Children.Add(empty);
                }
                else
                {
                    for (int i = 0; i < matched.Count; i++)
                    {
                        var item = matched[i];
                        var combo = Dropdown(RuleExitLabels, Math.Max(0, Array.IndexOf(RuleExitValues, item.Via)));
                        combo.Width = 104;
                        combo.Height = 31;
                        combo.FontSize = 13;
                        ApplyExitStyle(combo, item.Via);
                        AutomationProperties.SetName(combo, item.Match + " 的出口");

                        var subtitle = Label(RouteExplain(item.Via), 12, Muted);
                        combo.SelectionChanged += (_, _) =>
                        {
                            if (suppressEvents || combo.SelectedIndex < 0) return;
                            string nextVia = RuleExitValues[combo.SelectedIndex];
                            int idx = apps.FindIndex(r => r.Match.Equals(item.Match, StringComparison.OrdinalIgnoreCase));
                            if (idx < 0 || apps[idx].Via == nextVia) return;
                            PushUndo();
                            apps[idx] = apps[idx] with { Via = nextVia };
                            ApplyExitStyle(combo, nextVia);
                            subtitle.Text = RouteExplain(nextVia);
                            UpdateChrome();
                            if (filter != "全部出口" && ExitLabel(nextVia) != filter)
                                RenderRows(preserveScroll: true);
                        };

                        var remove = SmallBtn("移除", () =>
                        {
                            int idx = apps.FindIndex(r => r.Match.Equals(item.Match, StringComparison.OrdinalIgnoreCase));
                            if (idx < 0) return;
                            PushUndo();
                            apps.RemoveAt(idx);
                            RenderRows(preserveScroll: true);
                            Say($"已移除 {item.Match}（保存后生效）。");
                        }, danger: true);

                        var left = Row(RuleIconBadge(item.Match, isSite: false, i),
                            Stack(Label(item.Match, 14, Ink, true), subtitle));
                        var right = Row(combo, Gap(8), remove);
                        var rowBorder = new Border
                        {
                            BorderBrush = BrushOf("#E8EFF1"),
                            BorderThickness = new Thickness(0, 0, 0, 1),
                            Padding = new Thickness(2, 9, 2, 9),
                            Child = Apart(left, right)
                        };
                        rowsHost.Children.Add(rowBorder);
                    }
                }
            }
            else if (activeTab == 1)
            {
                var matched = sites
                    .Where(r =>
                        (query.Length == 0 || r.Match.Contains(query, StringComparison.OrdinalIgnoreCase)) &&
                        (filter == "全部出口" || ExitLabel(r.Via) == filter))
                    .ToList();
                tabCountHint.Text = query.Length > 0 || filter != "全部出口"
                    ? $"显示 {matched.Count} / {sites.Count} 条"
                    : $"共 {sites.Count} 条网站规则";

                if (matched.Count == 0)
                {
                    var empty = Label(sites.Count == 0
                        ? "当前暂无网站规则。仅对设为「按网站」的应用生效，可点「载入常用预设」或直接在上方添加域名。"
                        : "没有符合搜索或筛选条件的网站规则。", 13, Muted);
                    empty.Margin = new Thickness(4, 18, 4, 10);
                    rowsHost.Children.Add(empty);
                }
                else
                {
                    for (int i = 0; i < matched.Count; i++)
                    {
                        var item = matched[i];
                        var combo = Dropdown(RuleSiteExitLabels, Math.Max(0, Array.IndexOf(RuleExitValues, item.Via)));
                        combo.Width = 104;
                        combo.Height = 31;
                        combo.FontSize = 13;
                        ApplyExitStyle(combo, item.Via);
                        AutomationProperties.SetName(combo, item.Match + " 的出口");

                        var subToggle = new CheckBox
                        {
                            Content = "含子域名",
                            IsChecked = item.Suffix,
                            FontSize = 12,
                            Foreground = BrushOf(Muted),
                            VerticalContentAlignment = VerticalAlignment.Center,
                            Margin = new Thickness(0, 2, 0, 0),
                            Cursor = Cursors.Hand
                        };
                        subToggle.Click += (_, _) =>
                        {
                            int idx = sites.FindIndex(r => r.Match.Equals(item.Match, StringComparison.OrdinalIgnoreCase));
                            if (idx < 0) return;
                            bool nextSub = subToggle.IsChecked == true;
                            if (sites[idx].Suffix == nextSub) return;
                            PushUndo();
                            sites[idx] = sites[idx] with { Suffix = nextSub };
                            UpdateChrome();
                        };

                        combo.SelectionChanged += (_, _) =>
                        {
                            if (suppressEvents || combo.SelectedIndex < 0) return;
                            string nextVia = RuleExitValues[combo.SelectedIndex];
                            int idx = sites.FindIndex(r => r.Match.Equals(item.Match, StringComparison.OrdinalIgnoreCase));
                            if (idx < 0 || sites[idx].Via == nextVia) return;
                            PushUndo();
                            sites[idx] = sites[idx] with { Via = nextVia };
                            ApplyExitStyle(combo, nextVia);
                            UpdateChrome();
                            if (filter != "全部出口" && ExitLabel(nextVia) != filter)
                                RenderRows(preserveScroll: true);
                        };

                        var remove = SmallBtn("移除", () =>
                        {
                            int idx = sites.FindIndex(r => r.Match.Equals(item.Match, StringComparison.OrdinalIgnoreCase));
                            if (idx < 0) return;
                            PushUndo();
                            sites.RemoveAt(idx);
                            RenderRows(preserveScroll: true);
                            Say($"已移除 {item.Match}（保存后生效）。");
                        }, danger: true);

                        var left = Row(RuleIconBadge(item.Match, isSite: true, i),
                            Stack(Label(item.Match, 14, Ink, true), subToggle));
                        var right = Row(combo, Gap(8), remove);
                        var rowBorder = new Border
                        {
                            BorderBrush = BrushOf("#E8EFF1"),
                            BorderThickness = new Thickness(0, 0, 0, 1),
                            Padding = new Thickness(2, 9, 2, 9),
                            Child = Apart(left, right)
                        };
                        rowsHost.Children.Add(rowBorder);
                    }
                }
            }
            else
            {
                // Tab 2: Running Apps live scanner with instant inline exit selector
                if (runningScanning && !runningLoaded)
                {
                    var loading = Label("正在扫描当前 Windows 会话运行中的应用程序…", 13, Muted);
                    loading.Margin = new Thickness(4, 18, 4, 10);
                    rowsHost.Children.Add(loading);
                    tabCountHint.Text = "扫描中…";
                }
                else
                {
                    var appMap = new Dictionary<string, Rule>(StringComparer.OrdinalIgnoreCase);
                    foreach (var r in apps) appMap[r.Match] = r;

                    int configuredTotal = runningApps.Count(p => appMap.ContainsKey(p.ExeName));
                    var matched = runningApps.Where(p =>
                    {
                        if (query.Length > 0 && !p.ExeName.Contains(query, StringComparison.OrdinalIgnoreCase))
                            return false;
                        bool hasRule = appMap.TryGetValue(p.ExeName, out var rule);
                        return filter switch
                        {
                            "全部出口" => true,
                            "已配置" => hasRule,
                            "未配置" => !hasRule,
                            _ => hasRule && ExitLabel(rule!.Via) == filter
                        };
                    }).ToList();

                    tabCountHint.Text = $"运行中 {runningApps.Count}  ·  已设规则 {configuredTotal}";

                    if (matched.Count == 0)
                    {
                        var empty = Label(runningApps.Count == 0
                            ? "未扫描到当前会话的其他用户应用程序，可点击「刷新 (F5)」重试。"
                            : "没有符合搜索或筛选条件的运行中应用。", 13, Muted);
                        empty.Margin = new Thickness(4, 18, 4, 10);
                        rowsHost.Children.Add(empty);
                    }
                    else
                    {
                        for (int i = 0; i < matched.Count; i++)
                        {
                            var proc = matched[i];
                            appMap.TryGetValue(proc.ExeName, out var rule);
                            int selIdx = rule == null ? 0 : Math.Max(0, Array.IndexOf(RunningExitValues, rule.Via));
                            var combo = Dropdown(RunningExitLabels, selIdx);
                            combo.Width = 124;
                            combo.Height = 31;
                            combo.FontSize = 13;
                            ApplyExitStyle(combo, rule?.Via);
                            AutomationProperties.SetName(combo, proc.ExeName + " 的出口");

                            var statusText = new TextBlock { FontSize = 12, VerticalAlignment = VerticalAlignment.Center };
                            void UpdateProcSubtitle(Rule? currentRule)
                            {
                                statusText.Inlines.Clear();
                                if (currentRule != null)
                                {
                                    var (_, fg, _) = ExitPalette(currentRule.Via);
                                    statusText.Inlines.Add(new Run($"已设：{ExitLabel(currentRule.Via)}")
                                    {
                                        Foreground = BrushOf(fg),
                                        FontWeight = FontWeights.SemiBold
                                    });
                                }
                                else
                                {
                                    statusText.Inlines.Add(new Run($"未配置 · 走默认（{ExitLabel(defaultVia)}）")
                                    {
                                        Foreground = BrushOf(Muted)
                                    });
                                }
                                if (proc.ProcessCount > 1)
                                {
                                    statusText.Inlines.Add(new Run($"  ·  {proc.ProcessCount} 个进程")
                                    {
                                        Foreground = BrushOf("#7C929B")
                                    });
                                }
                            }
                            UpdateProcSubtitle(rule);

                            combo.SelectionChanged += (_, _) =>
                            {
                                if (suppressEvents || combo.SelectedIndex < 0) return;
                                string chosenVia = RunningExitValues[combo.SelectedIndex];
                                int existingIdx = apps.FindIndex(r => r.Match.Equals(proc.ExeName, StringComparison.OrdinalIgnoreCase));
                                if (chosenVia == "")
                                {
                                    if (existingIdx < 0) return;
                                    PushUndo();
                                    apps.RemoveAt(existingIdx);
                                    ApplyExitStyle(combo, null);
                                    UpdateProcSubtitle(null);
                                    UpdateChrome();
                                    Say($"已将 {proc.ExeName} 恢复为默认出口（保存后生效）。");
                                }
                                else
                                {
                                    if (existingIdx < 0 && apps.Count >= 256)
                                    {
                                        suppressEvents = true;
                                        combo.SelectedIndex = 0;
                                        ApplyExitStyle(combo, null);
                                        suppressEvents = false;
                                        Say("应用规则已达 256 条上限，请先移除部分规则。", true);
                                        return;
                                    }
                                    var nextRule = new Rule(proc.ExeName, chosenVia, false);
                                    if (existingIdx >= 0 && apps[existingIdx] == nextRule) return;
                                    PushUndo();
                                    if (existingIdx < 0) apps.Insert(0, nextRule);
                                    else apps[existingIdx] = nextRule;
                                    ApplyExitStyle(combo, chosenVia);
                                    UpdateProcSubtitle(nextRule);
                                    UpdateChrome();
                                    Say($"已将 {proc.ExeName} 设为「{ExitLabel(chosenVia)}」（保存后生效）。");
                                }
                                if (filter != "全部出口")
                                    RenderRows(preserveScroll: true);
                            };

                            var left = Row(RuleIconBadge(proc.ExeName, isSite: false, i),
                                Stack(Label(proc.ExeName, 14, Ink, true), statusText));
                            var rowBorder = new Border
                            {
                                BorderBrush = BrushOf("#E8EFF1"),
                                BorderThickness = new Thickness(0, 0, 0, 1),
                                Padding = new Thickness(2, 9, 2, 9),
                                Child = Apart(left, combo)
                            };
                            rowsHost.Children.Add(rowBorder);
                        }
                    }
                }
            }

            if (preserveScroll)
                Scroll.ScrollToVerticalOffset(savedOffset);
        }

        async Task RefreshRunningAppsAsync(bool notify = false)
        {
            if (preview)
            {
                runningApps = PreviewRunningApps();
                runningLoaded = true;
                RenderRows();
                return;
            }
            if (runningScanning) return;
            runningScanning = true;
            UpdateChrome();
            try
            {
                var scanned = await Task.Run(ScanCurrentSessionRunningApps);
                if (windowClosed || token != pageToken || page != 2) return;
                runningApps = scanned;
                runningLoaded = true;
                runningScanning = false;
                RenderRows(preserveScroll: true);
                if (notify) Say($"已刷新运行中应用，发现 {runningApps.Count} 个用户进程。");
            }
            catch
            {
                runningScanning = false;
                if (!windowClosed && token == pageToken && page == 2)
                {
                    UpdateChrome();
                    Say("扫描运行中应用时部分进程无权读取，可稍后重试或手动添加。", true);
                }
            }
        }

        void SwitchTab(int nextTab)
        {
            activeTab = nextTab;
            ruleTab = nextTab;
            suppressEvents = true;
            searchBox.Clear();
            suppressEvents = false;
            SyncFilterAndAddChoices();
            RenderRows();
            if (activeTab == 2 && !runningLoaded && !preview)
                _ = RefreshRunningAppsAsync(notify: false);
        }

        void SubmitQuickAdd() => Try(() =>
        {
            if (activeTab == 2) return;
            bool isApp = activeTab == 0;
            string raw = addInput.Text.Trim();
            if (raw.Length == 0)
            {
                Say(isApp ? "请输入程序名，例如 browser.exe。" : "请输入域名，例如 example.org。", true);
                addInput.Focus();
                return;
            }
            string match = isApp ? Validation.AppName(raw) : Validation.Domain(raw);
            string chosenVia = RuleExitValues[Math.Max(0, addExit.SelectedIndex)];
            var list = isApp ? apps : sites;
            int cap = isApp ? 256 : 512;
            int existing = list.FindIndex(r => r.Match.Equals(match, StringComparison.OrdinalIgnoreCase));
            if (existing < 0 && list.Count >= cap)
                throw new InputError(isApp ? "应用规则最多支持 256 条。" : "网站规则最多支持 512 条。");
            var nextRule = new Rule(match, chosenVia, !isApp && addSuffix.IsChecked == true);
            PushUndo();
            if (existing < 0) list.Insert(0, nextRule);
            else list[existing] = nextRule;
            addInput.Clear();
            RenderRows();
            addInput.Focus();
            Say(existing < 0
                ? $"已添加 {match} → {ExitLabel(chosenVia)}（保存后生效）。"
                : $"已更新 {match} → {ExitLabel(chosenVia)}（保存后生效）。");
        });

        void ApplyUndo()
        {
            if (undoStack.Count == 0 || busy) return;
            var prev = undoStack.Pop();
            defaultVia = prev.DefaultVia;
            askBrowser = prev.AskBrowser;
            apps.Clear();
            apps.AddRange(prev.Apps);
            sites.Clear();
            sites.AddRange(prev.Sites);
            suppressEvents = true;
            fallback.SelectedIndex = defaultVia == "direct" ? 1 : 0;
            ApplyExitStyle(fallback, defaultVia);
            ask.IsChecked = askBrowser;
            suppressEvents = false;
            RenderRows(preserveScroll: true);
            Say("已撤销上一步规则草稿更改。");
        }

        // ---- Wire Interactive Events ----
        tabApps.Click += (_, _) => SwitchTab(0);
        tabSites.Click += (_, _) => SwitchTab(1);
        tabRunning.Click += (_, _) => SwitchTab(2);
        refreshRunningBtn.Click += (_, _) => _ = RefreshRunningAppsAsync(notify: true);

        fallback.SelectionChanged += (_, _) =>
        {
            if (suppressEvents || fallback.SelectedIndex < 0) return;
            string nextDefault = fallback.SelectedIndex == 1 ? "direct" : "proxy";
            if (nextDefault == defaultVia) return;
            PushUndo();
            defaultVia = nextDefault;
            ApplyExitStyle(fallback, defaultVia);
            RenderRows(preserveScroll: true);
        };
        ask.Click += (_, _) =>
        {
            if (suppressEvents) return;
            bool nextAsk = ask.IsChecked == true;
            if (nextAsk == askBrowser) return;
            PushUndo();
            askBrowser = nextAsk;
            UpdateChrome();
        };

        searchBox.TextChanged += (_, _) => { if (!suppressEvents) RenderRows(); };
        filterBox.SelectionChanged += (_, _) => { if (!suppressEvents) RenderRows(); };
        addExit.SelectionChanged += (_, _) =>
        {
            if (!suppressEvents && addExit.SelectedIndex >= 0)
                ApplyExitStyle(addExit, RuleExitValues[addExit.SelectedIndex]);
        };
        addInput.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Enter) { SubmitQuickAdd(); e.Handled = true; }
        };
        addSubmitBtn.Click += (_, _) => SubmitQuickAdd();
        undoBtn.Click += (_, _) => ApplyUndo();

        presetBtn.Click += (_, _) => Try(() =>
        {
            var (updated, addedApps, addedSites) = RulePresets.ApplyStarter(BuildDraft());
            if (addedApps == 0 && addedSites == 0)
            {
                Say("常用预设均已在当前规则中，无需重复添加。");
                return;
            }
            PushUndo();
            apps.Clear(); apps.AddRange(updated.Apps);
            sites.Clear(); sites.AddRange(updated.Sites);
            RenderRows();
            Say($"已补充 {addedApps} 个应用、{addedSites} 个网站预设（点击保存生效）。");
        });

        importPersonalBtn.Click += (_, _) => Try(() =>
        {
            string? path = Choose("导入个人版分流规则 (rules.json)", "个人版规则 (rules.json)|*.json|所有 JSON (*.json)|*.json");
            if (path == null) return;
            var res = Import.PersonalRulesFile(path);
            bool replace = true;
            if (apps.Count > 0 || sites.Count > 0)
            {
                var choice = MessageBox.Show(this,
                    $"检测到个人版规则：{res.ImportedApps} 个应用、{res.ImportedSites} 个网站。\n当前节点已有 {apps.Count} 个应用、{sites.Count} 个网站。\n\n" +
                    "选择「是」：合并导入（保留当前规则，补充新规则）\n" +
                    "选择「否」：完整替换（按 rules.json 覆盖默认出口、应用、网站与询问设置）\n" +
                    "选择「取消」：放弃导入",
                    "导入个人版 rules.json · 行舟 Connect",
                    MessageBoxButton.YesNoCancel, MessageBoxImage.Question, MessageBoxResult.Yes);
                if (choice == MessageBoxResult.Cancel) return;
                replace = choice == MessageBoxResult.No;
            }
            var updated = Import.ApplyPersonalRules(BuildDraft(), res, replace);
            PushUndo();
            defaultVia = updated.Default;
            askBrowser = updated.AskBrowser;
            apps.Clear(); apps.AddRange(updated.Apps);
            sites.Clear(); sites.AddRange(updated.Sites);
            suppressEvents = true;
            fallback.SelectedIndex = defaultVia == "direct" ? 1 : 0;
            ApplyExitStyle(fallback, defaultVia);
            ask.IsChecked = askBrowser;
            suppressEvents = false;
            RenderRows();
            int skippedTotal = res.SkippedWildcardPaths + res.SkippedDisabled;
            string skipNote = skippedTotal > 0 ? $"（跳过 {skippedTotal} 条目录通配/停用项）" : "";
            Say($"已导入 {res.ImportedApps} 个应用、{res.ImportedSites} 个网站{skipNote}，原文件未改动，点击保存生效。");
        });

        syncAllBtn.Click += async (_, _) => await During(async () =>
        {
            if (nodes.Count <= 1) return;
            var draft = BuildDraft();
            Validation.Rules(draft);
            var activeSession = session;
            bool connectedNow = activeSession != null && sessionConnected;
            if (activeSession != null && !sessionConnected)
            {
                Say("连接尚未就绪，请稍候或断开后再同步全部节点。", true);
                return;
            }
            string confirm = $"将当前分流规则（默认：{ExitLabel(draft.Default)}，{draft.Apps.Length} 个应用，{draft.Sites.Length} 个网站）同步到全部 {nodes.Count} 个已保存节点？" +
                             (connectedNow ? "\n\n当前会话也会同步热生效，不会断开连接。" : "");
            if (MessageBox.Show(this, confirm, "同步到全部节点 · 行舟 Connect",
                MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.Yes) != MessageBoxResult.Yes)
                return;

            var updatedAll = new List<(Guid Id, Node Node)>(nodes.Count);
            foreach (var kv in nodes)
            {
                var patched = kv.Value.WithPolicyFrom(draft);
                Validation.Check(patched);
                updatedAll.Add((kv.Key, patched));
            }

            if (connectedNow && activeSession != null)
            {
                Say("正在热应用规则并同步到全部节点…");
                await activeSession.ReloadPolicyAsync(draft);
            }
            else
            {
                Say("正在校验并同步规则到全部节点…");
            }

            await Task.Run(() =>
            {
                foreach (var (id, patched) in updatedAll)
                    storage.Save(id, patched);
            });

            foreach (var (id, patched) in updatedAll)
                nodes[id] = patched;
            savedBaseline = nodes[nodeId];
            undoStack.Clear();
            UpdateChrome();
            _ = bridge?.Sync();
            Say(connectedNow
                ? $"已将分流规则同步到全部 {nodes.Count} 个节点并热生效（未断开连接）。"
                : $"已将分流规则同步到全部 {nodes.Count} 个节点。");
        });

        saveBtn.Click += async (_, _) => await During(async () =>
        {
            var next = BuildDraft();
            Validation.Check(next);
            var activeSession = session;
            bool connectedNow = activeSession != null && sessionConnected;
            if (activeSession != null && !sessionConnected)
            {
                Say("连接建立中或异常，请待连接就绪或断开后再保存。", true);
                return;
            }
            if (connectedNow && activeSession != null)
            {
                Say("正在热应用新规则（不中断连接，无需再次授权）…");
                try
                {
                    await activeSession.ReloadPolicyAsync(next);
                }
                catch (InputError ex)
                {
                    Say("规则热应用未生效：" + ex.Message, true);
                    UpdateChrome();
                    return;
                }
                await Task.Run(() => storage.Save(nodeId, next));
                nodes[nodeId] = next;
                savedBaseline = next;
                undoStack.Clear();
                UpdateChrome();
                _ = bridge?.Sync();
                Say("规则已保存并热生效（未断开连接）。");
            }
            else
            {
                Say("正在校验并保存分流规则…");
                await Task.Run(async () =>
                {
                    parts.Prepare(next.Mode);
                    await engine.Check(next);
                    storage.Save(nodeId, next);
                });
                nodes[nodeId] = next;
                savedBaseline = next;
                undoStack.Clear();
                UpdateChrome();
                _ = bridge?.Sync();
                Say("分流规则已保存。");
            }
        });

        // ---- Register Keyboard Shortcut & Live State Hooks ----
        ruleFocusSearch = () => { searchBox.Focus(); searchBox.SelectAll(); };
        ruleFocusAdd = () =>
        {
            if (activeTab == 2) SwitchTab(0);
            addInput.Focus();
            addInput.SelectAll();
        };
        ruleUndoAction = ApplyUndo;
        ruleRefreshRunning = () =>
        {
            if (activeTab == 2) _ = RefreshRunningAppsAsync(notify: true);
        };
        ruleSyncLiveState = UpdateChrome;

        // Initial render
        SyncFilterAndAddChoices();
        RenderRows();
        if (activeTab == 2 && !runningLoaded && !preview)
            _ = RefreshRunningAppsAsync(notify: false);

        bool connectedInit = (session != null && sessionConnected) || (preview && previewConnected);
        Say(connectedInit
            ? "连接中可直接编辑规则，点击「保存并热应用」立即生效（无需断开或再次授权）。"
            : "快捷键：Ctrl+F 搜索 · Ctrl+N 快速添加 · Ctrl+Z 撤销 · F5 刷新运行中应用。");
    }
}
