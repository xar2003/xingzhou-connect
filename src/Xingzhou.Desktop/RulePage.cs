namespace Xingzhou.Desktop;

public partial class Shell
{
    static readonly string[] RuleExitLabels = ["节点", "直连", "阻止", "按网站"];
    static readonly string[] RuleSiteExitLabels = ["节点", "直连", "阻止"];
    static readonly string[] RuleExitValues = ["proxy", "direct", "deny", "web"];
    static readonly string[] RunningExitLabels = ["默认(未设)", "节点", "直连", "阻止", "按网站"];
    static readonly string[] RunningExitValues = ["", "proxy", "direct", "deny", "web"];

    sealed record RuleDraftState(string DefaultVia, bool AskBrowser, Rule[] Apps, Rule[] Sites);

    static string FormatAppSubtitle(string exeName, string explain, bool showFriendly) =>
        showFriendly ? $"{exeName}  ·  {explain}" : explain;

    static void ApplyAppIconImage(Border badge, ImageSource img)
    {
        var image = new Image
        {
            Source = img,
            Width = 26,
            Height = 26,
            Stretch = Stretch.Uniform,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center
        };
        RenderOptions.SetBitmapScalingMode(image, BitmapScalingMode.HighQuality);
        badge.Background = BrushOf("#F7FAFA");
        badge.BorderBrush = BrushOf("#E3ECEE");
        badge.BorderThickness = new Thickness(1);
        badge.Child = image;
    }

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
        Node? secondaryNode = ResolveSecondary(nodeId, initialNode);
        bool hasSecondary = secondaryNode != null;
        string priRoleLabel = hasSecondary ? initialNode.PrimaryExitLabel : "节点";
        string secRoleLabel = hasSecondary ? Node.SecondaryExitLabelOf(secondaryNode) : "副出口(回退主)";
        string denyLabel = hasSecondary ? "拦截" : "阻止";
        string defaultVia = initialNode.Default == "direct" ? "direct" : "proxy";
        bool askBrowser = initialNode.AskBrowser;
        var apps = initialNode.Apps.ToList();
        var sites = initialNode.Sites.ToList();
        var undoStack = new Stack<RuleDraftState>();
        List<DiscoveredApp> runningApps = preview ? AppCatalog.PreviewRunningApps() : (cachedRunningApps ?? []);
        List<DiscoveredApp> installedApps = preview ? AppCatalog.PreviewInstalledApps() : (cachedInstalledApps ?? []);
        bool runningLoaded = preview || cachedRunningApps != null;
        bool installedLoaded = preview || cachedInstalledApps != null;
        int activeTab = Math.Clamp(ruleTab, 0, 2);
        int renderGen = 0;
        CancellationTokenSource? rowIconCts = null;
        bool suppressEvents = false;
        string[] currentFilterValues = ["", "proxy", "direct", "deny", "web"];
        string[] currentAddExitValues = RuleExitValues;

        bool ShowSecondaryMode() =>
            hasSecondary ||
            apps.Any(r => r.Via == "secondary") ||
            sites.Any(r => r.Via == "secondary");

        string DisplayViaLabel(string? via) => via switch
        {
            "proxy" => priRoleLabel,
            "secondary" => secRoleLabel,
            "direct" => "直连",
            "deny" => denyLabel,
            "web" => "按网站",
            _ => "默认"
        };

        string ExplainAppRoute(string via) => via switch
        {
            "proxy" => $"按进程名匹配 · 走{priRoleLabel}",
            "secondary" => $"按进程名匹配 · 走{secRoleLabel}",
            "direct" => "按进程名匹配 · 本地直连",
            "deny" => "按进程名匹配 · 阻断连接",
            "web" => "按进程名匹配 · 交给网站规则分流",
            _ => "按进程名匹配"
        };

        StackPanel BuildActionPills(string initialVia, (string Via, string Label)[] options, string targetMatch, Action<string> onSelect)
        {
            string selectedVia = initialVia;
            var buttons = new List<(string Via, Button Button)>(options.Length);
            var bar = Row();

            void PaintAll()
            {
                foreach (var (v, btn) in buttons)
                {
                    bool active = v == selectedVia;
                    var (bg, fg, border) = active ? ExitActivePalette(v) : ExitPalette(v);
                    btn.Background = BrushOf(bg);
                    btn.Foreground = BrushOf(fg);
                    btn.BorderBrush = BrushOf(border);
                    btn.FontWeight = active ? FontWeights.SemiBold : FontWeights.Normal;
                }
            }

            for (int idx = 0; idx < options.Length; idx++)
            {
                var (viaVal, caption) = options[idx];
                var b = new Button
                {
                    Content = caption,
                    MinHeight = 27,
                    Padding = new Thickness(9, 2, 9, 2),
                    FontSize = 12,
                    BorderThickness = new Thickness(1),
                    Margin = new Thickness(idx == 0 ? 0 : 4, 0, 0, 0)
                };
                AutomationProperties.SetName(b, $"{targetMatch} 设为 {caption}");
                b.Click += (_, _) =>
                {
                    if (selectedVia == viaVal) return;
                    selectedVia = viaVal;
                    PaintAll();
                    onSelect(viaVal);
                };
                buttons.Add((viaVal, b));
                bar.Children.Add(b);
            }
            PaintAll();
            return bar;
        }

        Node BuildDraft() => savedBaseline with
        {
            Default = defaultVia,
            AskBrowser = askBrowser,
            Apps = [.. apps],
            Sites = [.. sites]
        };

        bool IsDirty() => !BuildDraft().PolicyEquals(savedBaseline);

        List<DiscoveredApp> CurrentTab2Apps() =>
            includeInstalledApps
                ? AppCatalog.MergeRunningAndInstalled(runningApps, installedApps)
                : runningApps;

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

        // ---- Top Header Tools: Preset / Domestic Direct / P2P Direct / Import Rules / Export Rules / Sync All Nodes ----
        Button presetBtn = Btn("载入常用预设", () => { });
        Button domesticPresetBtn = Btn("国内直连预设", () => { });
        Button p2pDirectBtn = Btn("防 BT 走节点", () => { });
        Button importRulesBtn = Btn("导入规则", () => { });
        Button exportRulesBtn = Btn("导出规则", () => { });
        Button syncAllBtn = Btn("同步到全部节点", () => { });
        presetBtn.ToolTip = "补充常见国内直连应用（微信、QQ、腾讯会议、钉钉等）与浏览器按网站预设，不覆盖已有规则";
        domesticPresetBtn.ToolTip = "一键添加 40 项常见国内网站及云/静态资源 CDN（含火山引擎、阿里云、腾讯云、华为云、飞书、B 站、淘宝、京东、抖音、小红书、知乎等，不覆盖已有自定义规则），并自动走本地直连 DNS 解析。";
        p2pDirectBtn.ToolTip = "一键将迅雷、qBittorrent、uTorrent、BitComet、Motrix、aria2c 等常见 P2P/BT 下载器强制设为「直连」，防止拼车或日常下载污染纯净出口 IP（不覆盖已有规则）";
        importRulesBtn.ToolTip = "导入行舟分流规则包 (.json)，仅包含默认出口、应用与网站分流规则，不含任何服务器地址或密钥";
        exportRulesBtn.ToolTip = "仅导出当前草稿的默认出口、应用与网站分流规则（xingzhou-rules/v1），绝不包含服务器地址或密钥";
        syncAllBtn.IsEnabled = nodes.Count > 1 && !busy;
        syncAllBtn.ToolTip = nodes.Count > 1
            ? $"将当前草稿的分流规则同步到全部 {nodes.Count} 个节点"
            : "保存 2 个及以上节点后，可将规则一键同步到全部节点";
        AutomationProperties.SetName(presetBtn, "载入常用预设");
        AutomationProperties.SetName(domesticPresetBtn, "国内直连预设");
        AutomationProperties.SetName(p2pDirectBtn, "防 BT 走节点");
        AutomationProperties.SetName(importRulesBtn, "导入规则");
        AutomationProperties.SetName(exportRulesBtn, "导出规则");
        AutomationProperties.SetName(syncAllBtn, "同步到全部节点");
        var headerToolBtns = new[] { presetBtn, domesticPresetBtn, p2pDirectBtn, importRulesBtn, exportRulesBtn, syncAllBtn };
        foreach (var toolBtn in headerToolBtns)
        {
            toolBtn.FontSize = 13;
            toolBtn.MinHeight = 35;
            toolBtn.Padding = new Thickness(10, 5, 10, 5);
        }
        AddActions(Tools, headerToolBtns);
        foreach (var toolBtn in headerToolBtns)
            toolBtn.Margin = new Thickness(5, 0, 0, 0);

        // ---- Policy Defaults Strip ----
        var fallback = Dropdown([priRoleLabel, "直连"], defaultVia == "direct" ? 1 : 0);
        fallback.Width = hasSecondary ? 116 : 104;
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
        var defaultRightItems = new List<UIElement>();
        if (hasSecondary)
        {
            defaultRightItems.Add(Badge($"双出口：{priRoleLabel} + {secRoleLabel}", "#1E5AA8", "#E7F0FD"));
            defaultRightItems.Add(Gap(8));
        }
        defaultRightItems.Add(countsPill);
        defaultRightItems.Add(liveBadge);
        var defaultRight = Row([.. defaultRightItems]);
        var policyCard = PanelCard(Apart(defaultLeft, defaultRight), 15, "#FFFFFF", 14);
        policyCard.Margin = new Thickness(0, 0, 0, 12);
        Body.Children.Add(policyCard);

        // ---- Segmented 3-Tab Bar (Strictly 3 Tabs — NO 4th Rule Preview tab!) ----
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

        var includeInstalledCheck = new CheckBox
        {
            Content = "包含本机已安装应用",
            IsChecked = includeInstalledApps,
            FontSize = 12.5,
            Foreground = BrushOf(Ink),
            VerticalContentAlignment = VerticalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 10, 0),
            Cursor = Cursors.Hand,
            ToolTip = "同时只读扫描本机注册表已安装的桌面应用，无需启动软件即可预览图标并设置分流规则"
        };
        AutomationProperties.SetName(includeInstalledCheck, "包含本机已安装应用");

        var refreshRunningBtn = SmallBtn("刷新 (F5)", () => { });
        refreshRunningBtn.ToolTip = "重新扫描当前会话运行中应用（勾选已安装时一并刷新注册表应用） (F5)";
        AutomationProperties.SetName(refreshRunningBtn, "刷新应用列表");

        var tabCountHint = Label("", 12.5, Muted);
        tabCountHint.Margin = new Thickness(0, 0, 4, 0);
        var tabHeaderRight = Row(tabCountHint, includeInstalledCheck, refreshRunningBtn);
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

        // ---- Tab 2 Status Summary Strip ----
        var runningCountText = Label("", 12.5, Muted);
        var runningTipText = Label("切换右侧下拉框即可设为分流规则", 12, "#7C929B");
        var runningInfoStrip = Apart(runningCountText, runningTipText);
        runningInfoStrip.Margin = new Thickness(2, 10, 2, 0);

        // ---- Dual-Exit Golden Presets Bar (Site Rules when Secondary Bound) ----
        var dualMediaPresetBtn = SmallBtn("大流量媒体/下载 → 副出口", () => { });
        dualMediaPresetBtn.MinHeight = 29;
        dualMediaPresetBtn.Padding = new Thickness(10, 3, 10, 3);
        dualMediaPresetBtn.FontSize = 12;
        dualMediaPresetBtn.Background = BrushOf("#EEF3FD");
        dualMediaPresetBtn.BorderBrush = BrushOf("#C4D7F5");
        dualMediaPresetBtn.Foreground = BrushOf("#1E5AA8");
        dualMediaPresetBtn.ToolTip = "一键将 YouTube / GitHub / Docker / Steam / Netflix 等大流量媒体与下载域名分流至副出口，保护住宅主出口纯净与流量";
        AutomationProperties.SetName(dualMediaPresetBtn, "大流量媒体/下载 → 副出口");

        var dualAiPresetBtn = SmallBtn("AI / Google → 副出口", () => { });
        dualAiPresetBtn.MinHeight = 29;
        dualAiPresetBtn.Padding = new Thickness(10, 3, 10, 3);
        dualAiPresetBtn.FontSize = 12;
        dualAiPresetBtn.Background = BrushOf("#E8F6F2");
        dualAiPresetBtn.BorderBrush = BrushOf("#B8DFD3");
        dualAiPresetBtn.Foreground = BrushOf(Green);
        dualAiPresetBtn.ToolTip = "适合主出口为常规高速、副出口为纯净住宅的场景：一键将 OpenAI / Claude / Google / Gemini / X / PayPal 等域名分流至副出口";
        AutomationProperties.SetName(dualAiPresetBtn, "AI / Google → 副出口");

        var dualPresetBar = new Border
        {
            Background = BrushOf("#F4F7FC"),
            BorderBrush = BrushOf("#D2E0F5"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(11, 7, 11, 7),
            Margin = new Thickness(0, 10, 0, 0),
            Visibility = Visibility.Collapsed,
            Child = Apart(
                Row(
                    MiniBadge("双出口黄金预设", "#1E5AA8", "#E3EEFC"),
                    Gap(8),
                    Label($"主：{priRoleLabel}  ·  副：{secRoleLabel}", 12, Muted)),
                Row(dualMediaPresetBtn, Gap(8), dualAiPresetBtn))
        };

        // ---- Quick Add Strip (Apps & Sites tabs) ----
        var (addWrap, addInput, addPrompt) = PlaceholderInput("输入程序名，如 browser.exe (Ctrl+N)", 255, 34);
        AutomationProperties.SetName(addInput, "快速添加规则");
        var addExit = Dropdown(RuleExitLabels, 0);
        addExit.Width = hasSecondary ? 118 : 104;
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
                string fileName = Path.GetFileName(p);
                if (AppCatalog.TryDescribeLocalExe(p) is { } desc)
                {
                    fileName = desc.ExeName;
                    if (desc.SafeFullPath != null)
                    {
                        knownExePaths[desc.ExeName] = desc.SafeFullPath;
                        knownExeNames[desc.ExeName] = desc.DisplayName;
                    }
                }
                addInput.Text = fileName;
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
        var workspace = PanelCard(Stack(tabHeader, searchGrid, runningInfoStrip, dualPresetBar, quickAddBar, rowsHost), 18, "#FFFFFF", 14);
        workspace.Unloaded += (_, _) => rowIconCts?.Cancel();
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

        async Task LoadIconIntoBadgeAsync(Border badge, string fullPath, int myGen, CancellationToken ct)
        {
            try
            {
                var img = await AppCatalog.TryLoadIconAsync(fullPath, ct);
                if (img == null || windowClosed || token != pageToken || page != 2 || myGen != renderGen)
                    return;
                ApplyAppIconImage(badge, img);
            }
            catch { }
        }

        void AttachAppIcon(Border badge, string? fullPath, int myGen, CancellationToken ct)
        {
            if (preview || string.IsNullOrWhiteSpace(fullPath)) return;
            if (AppCatalog.TryGetCachedIcon(fullPath, out var cached))
            {
                if (cached != null) ApplyAppIconImage(badge, cached);
                return;
            }
            _ = LoadIconIntoBadgeAsync(badge, fullPath, myGen, ct);
        }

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
            tabRunning.Content = runningLoaded ? $"运行中应用  {CurrentTab2Apps().Count}" : "运行中应用";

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

            dualPresetBar.Visibility = hasSecondary && activeTab == 1 ? Visibility.Visible : Visibility.Collapsed;
            quickAddBar.Visibility = activeTab == 2 ? Visibility.Collapsed : Visibility.Visible;
            runningInfoStrip.Visibility = activeTab == 2 ? Visibility.Visible : Visibility.Collapsed;
            tabCountHint.Visibility = activeTab == 2 ? Visibility.Collapsed : Visibility.Visible;
            includeInstalledCheck.Visibility = activeTab == 2 ? Visibility.Visible : Visibility.Collapsed;
            refreshRunningBtn.Visibility = activeTab == 2 ? Visibility.Visible : Visibility.Collapsed;

            bool scanningNow = runningScanActive || (includeInstalledApps && installedScanActive);
            refreshRunningBtn.IsEnabled = !scanningNow;
            refreshRunningBtn.Content = scanningNow ? "扫描中…" : "刷新 (F5)";

            if (activeTab == 0)
            {
                addPrompt.Text = "输入程序名，如 browser.exe (Ctrl+N)";
                searchPrompt.Text = "搜索应用名称或程序名 (Ctrl+F)";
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
                searchPrompt.Text = includeInstalledApps
                    ? "搜索运行中或已安装应用名称 / 程序名 (Ctrl+F)"
                    : "搜索当前运行中的应用名称 / 程序名 (Ctrl+F)";
            }
        }

        void SyncFilterAndAddChoices()
        {
            suppressEvents = true;
            try
            {
                bool secMode = ShowSecondaryMode();
                string[] filterLabels;
                if (activeTab == 0)
                {
                    filterLabels = secMode
                        ? ["全部出口", priRoleLabel, secRoleLabel, "按网站", "直连", denyLabel]
                        : ["全部出口", "节点", "直连", "阻止", "按网站"];
                    currentFilterValues = secMode
                        ? ["", "proxy", "secondary", "web", "direct", "deny"]
                        : ["", "proxy", "direct", "deny", "web"];
                }
                else if (activeTab == 1)
                {
                    filterLabels = secMode
                        ? ["全部出口", priRoleLabel, secRoleLabel, "直连", denyLabel]
                        : ["全部出口", "节点", "直连", "阻止"];
                    currentFilterValues = secMode
                        ? ["", "proxy", "secondary", "direct", "deny"]
                        : ["", "proxy", "direct", "deny"];
                }
                else
                {
                    filterLabels = secMode
                        ? ["全部出口", "已配置", "未配置", priRoleLabel, secRoleLabel, "按网站", "直连", denyLabel]
                        : ["全部出口", "已配置", "未配置", "节点", "直连", "阻止", "按网站"];
                    currentFilterValues = secMode
                        ? ["", "configured", "unconfigured", "proxy", "secondary", "web", "direct", "deny"]
                        : ["", "configured", "unconfigured", "proxy", "direct", "deny", "web"];
                }
                filterBox.ItemsSource = filterLabels;
                filterBox.SelectedIndex = 0;

                if (activeTab == 0)
                {
                    currentAddExitValues = secMode ? ["proxy", "secondary", "web", "direct", "deny"] : RuleExitValues;
                    addExit.ItemsSource = secMode ? [priRoleLabel, secRoleLabel, "按网站", "直连", denyLabel] : RuleExitLabels;
                    addExit.SelectedIndex = 0;
                    ApplyExitStyle(addExit, "proxy");
                }
                else if (activeTab == 1)
                {
                    currentAddExitValues = secMode ? ["proxy", "secondary", "direct", "deny"] : ["proxy", "direct", "deny"];
                    addExit.ItemsSource = secMode ? [priRoleLabel, secRoleLabel, "直连", denyLabel] : RuleSiteExitLabels;
                    addExit.SelectedIndex = 0;
                    ApplyExitStyle(addExit, "proxy");
                }
            }
            finally { suppressEvents = false; }
        }

        void CancelRowIcons()
        {
            var prev = rowIconCts;
            rowIconCts = null;
            if (prev == null) return;
            try { prev.Cancel(); } catch { }
            try { prev.Dispose(); } catch { }
        }

        void RenderRows(bool preserveScroll = false)
        {
            double savedOffset = preserveScroll ? Scroll.VerticalOffset : 0;
            int myGen = ++renderGen;
            CancelRowIcons();
            rowIconCts = new CancellationTokenSource();
            CancellationToken iconCt = rowIconCts.Token;

            rowsHost.Children.Clear();
            UpdateChrome();

            string query = searchBox.Text.Trim();
            int filterIdx = Math.Clamp(filterBox.SelectedIndex, 0, currentFilterValues.Length - 1);
            string filterVal = currentFilterValues[filterIdx];
            bool secMode = ShowSecondaryMode();

            if (activeTab == 0)
            {
                var metaIndex = AppCatalog.BuildMetadataIndex(runningApps, installedApps, knownExePaths, knownExeNames);
                var matched = apps
                    .Where(r =>
                    {
                        if (filterVal.Length > 0 && !string.Equals(r.Via, filterVal, StringComparison.Ordinal))
                            return false;
                        if (query.Length == 0)
                            return true;
                        if (r.Match.Contains(query, StringComparison.OrdinalIgnoreCase))
                            return true;
                        return metaIndex.TryGetValue(r.Match, out var m) &&
                               m.DisplayName.Contains(query, StringComparison.OrdinalIgnoreCase);
                    })
                    .ToList();
                tabCountHint.Text = query.Length > 0 || filterVal.Length > 0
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
                    var appPillOpts = new (string Via, string Label)[]
                    {
                        ("proxy", priRoleLabel),
                        ("secondary", secRoleLabel),
                        ("web", "按网站"),
                        ("direct", "直连"),
                        ("deny", denyLabel)
                    };
                    for (int i = 0; i < matched.Count; i++)
                    {
                        var item = matched[i];
                        bool hasMeta = metaIndex.TryGetValue(item.Match, out var meta);
                        string bare = Path.GetFileNameWithoutExtension(item.Match);
                        bool showFriendly = hasMeta &&
                            !string.IsNullOrWhiteSpace(meta.DisplayName) &&
                            !string.Equals(meta.DisplayName, bare, StringComparison.OrdinalIgnoreCase) &&
                            !string.Equals(meta.DisplayName, item.Match, StringComparison.OrdinalIgnoreCase);
                        string primaryTitle = showFriendly ? meta.DisplayName : item.Match;

                        var subtitle = Label(FormatAppSubtitle(item.Match, ExplainAppRoute(item.Via), showFriendly), 12, Muted);

                        void ApplyAppVia(string nextVia)
                        {
                            int idx = apps.FindIndex(r => r.Match.Equals(item.Match, StringComparison.OrdinalIgnoreCase));
                            if (idx < 0 || apps[idx].Via == nextVia) return;
                            PushUndo();
                            apps[idx] = apps[idx] with { Via = nextVia };
                            subtitle.Text = FormatAppSubtitle(item.Match, ExplainAppRoute(nextVia), showFriendly);
                            UpdateChrome();
                            if (filterVal.Length > 0 && nextVia != filterVal)
                                RenderRows(preserveScroll: true);
                        }

                        UIElement exitControl;
                        if (hasSecondary)
                        {
                            exitControl = BuildActionPills(item.Via, appPillOpts, item.Match, ApplyAppVia);
                        }
                        else
                        {
                            bool hasRowSec = item.Via == "secondary";
                            string[] rowLabels = hasRowSec ? ["节点", secRoleLabel, "直连", "阻止", "按网站"] : RuleExitLabels;
                            string[] rowValues = hasRowSec ? ["proxy", "secondary", "direct", "deny", "web"] : RuleExitValues;
                            var combo = Dropdown(rowLabels, Math.Max(0, Array.IndexOf(rowValues, item.Via)));
                            combo.Width = hasRowSec ? 124 : 104;
                            combo.Height = 31;
                            combo.FontSize = 13;
                            ApplyExitStyle(combo, item.Via);
                            AutomationProperties.SetName(combo, item.Match + " 的出口");
                            combo.SelectionChanged += (_, _) =>
                            {
                                if (suppressEvents || combo.SelectedIndex < 0) return;
                                string nextVia = rowValues[combo.SelectedIndex];
                                ApplyExitStyle(combo, nextVia);
                                ApplyAppVia(nextVia);
                            };
                            exitControl = combo;
                        }

                        var remove = SmallBtn("移除", () =>
                        {
                            int idx = apps.FindIndex(r => r.Match.Equals(item.Match, StringComparison.OrdinalIgnoreCase));
                            if (idx < 0) return;
                            PushUndo();
                            apps.RemoveAt(idx);
                            RenderRows(preserveScroll: true);
                            Say($"已移除 {item.Match}（保存后生效）。");
                        }, danger: true);

                        var iconBadge = RuleIconBadge(primaryTitle, isSite: false, i);
                        AttachAppIcon(iconBadge, hasMeta ? meta.FullPath : null, myGen, iconCt);

                        var left = Row(iconBadge, Stack(Label(primaryTitle, 14, Ink, true), subtitle));
                        var right = Row(exitControl, Gap(8), remove);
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
                        (filterVal.Length == 0 || string.Equals(r.Via, filterVal, StringComparison.Ordinal)))
                    .ToList();
                tabCountHint.Text = query.Length > 0 || filterVal.Length > 0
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
                    var sitePillOpts = new (string Via, string Label)[]
                    {
                        ("proxy", priRoleLabel),
                        ("secondary", secRoleLabel),
                        ("direct", "直连"),
                        ("deny", denyLabel)
                    };
                    for (int i = 0; i < matched.Count; i++)
                    {
                        var item = matched[i];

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

                        void ApplySiteVia(string nextVia)
                        {
                            int idx = sites.FindIndex(r => r.Match.Equals(item.Match, StringComparison.OrdinalIgnoreCase));
                            if (idx < 0 || sites[idx].Via == nextVia) return;
                            PushUndo();
                            sites[idx] = sites[idx] with { Via = nextVia };
                            UpdateChrome();
                            if (filterVal.Length > 0 && nextVia != filterVal)
                                RenderRows(preserveScroll: true);
                        }

                        UIElement exitControl;
                        if (hasSecondary)
                        {
                            exitControl = BuildActionPills(item.Via, sitePillOpts, item.Match, ApplySiteVia);
                        }
                        else
                        {
                            bool hasRowSec = item.Via == "secondary";
                            string[] rowLabels = hasRowSec ? ["节点", secRoleLabel, "直连", "阻止"] : RuleSiteExitLabels;
                            string[] rowValues = hasRowSec ? ["proxy", "secondary", "direct", "deny"] : ["proxy", "direct", "deny"];
                            var combo = Dropdown(rowLabels, Math.Max(0, Array.IndexOf(rowValues, item.Via)));
                            combo.Width = hasRowSec ? 124 : 104;
                            combo.Height = 31;
                            combo.FontSize = 13;
                            ApplyExitStyle(combo, item.Via);
                            AutomationProperties.SetName(combo, item.Match + " 的出口");
                            combo.SelectionChanged += (_, _) =>
                            {
                                if (suppressEvents || combo.SelectedIndex < 0) return;
                                string nextVia = rowValues[combo.SelectedIndex];
                                ApplyExitStyle(combo, nextVia);
                                ApplySiteVia(nextVia);
                            };
                            exitControl = combo;
                        }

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
                        var right = Row(exitControl, Gap(8), remove);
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
                // Tab 2: Running Apps (+ optional Installed Apps) with native icons & instant exit selector
                if (runningScanActive && !runningLoaded)
                {
                    var loading = Label("正在扫描当前 Windows 会话运行中的应用程序…", 13, Muted);
                    loading.Margin = new Thickness(4, 18, 4, 10);
                    rowsHost.Children.Add(loading);
                    runningCountText.Text = "扫描中…";
                }
                else
                {
                    var visibleSource = CurrentTab2Apps();
                    var appMap = new Dictionary<string, Rule>(StringComparer.OrdinalIgnoreCase);
                    foreach (var r in apps) appMap[r.Match] = r;

                    int runningCount = visibleSource.Count(static a => a.Running);
                    int installedOnlyCount = visibleSource.Count - runningCount;
                    int configuredTotal = visibleSource.Count(p => appMap.ContainsKey(p.ExeName));

                    var matched = visibleSource.Where(p =>
                    {
                        if (query.Length > 0 &&
                            !p.DisplayName.Contains(query, StringComparison.OrdinalIgnoreCase) &&
                            !p.ExeName.Contains(query, StringComparison.OrdinalIgnoreCase))
                            return false;
                        bool hasRule = appMap.TryGetValue(p.ExeName, out var rule);
                        return filterVal switch
                        {
                            "" => true,
                            "configured" => hasRule,
                            "unconfigured" => !hasRule,
                            _ => hasRule && string.Equals(rule!.Via, filterVal, StringComparison.Ordinal)
                        };
                    }).ToList();

                    if (includeInstalledApps)
                    {
                        runningCountText.Text = installedScanActive && !installedLoaded
                            ? $"运行中 {runningCount}  ·  正在扫描本机已安装应用…  ·  已设规则 {configuredTotal}"
                            : $"运行中 {runningCount}  ·  已安装 {installedOnlyCount}  ·  已设规则 {configuredTotal}";
                    }
                    else
                    {
                        runningCountText.Text = $"运行中 {runningCount}  ·  已设规则 {configuredTotal}";
                    }

                    if (matched.Count == 0)
                    {
                        var empty = Label(visibleSource.Count == 0
                            ? "未扫描到当前会话的用户应用程序，可勾选「包含本机已安装应用」或点击「刷新 (F5)」重试。"
                            : "没有符合搜索或筛选条件的应用。", 13, Muted);
                        empty.Margin = new Thickness(4, 18, 4, 10);
                        rowsHost.Children.Add(empty);
                    }
                    else
                    {
                        string[] tab2Labels = secMode
                            ? ["默认(未设)", priRoleLabel, secRoleLabel, "按网站", "直连", denyLabel]
                            : RunningExitLabels;
                        string[] tab2Values = secMode
                            ? ["", "proxy", "secondary", "web", "direct", "deny"]
                            : RunningExitValues;
                        for (int i = 0; i < matched.Count; i++)
                        {
                            var proc = matched[i];
                            appMap.TryGetValue(proc.ExeName, out var rule);
                            int selIdx = rule == null ? 0 : Math.Max(0, Array.IndexOf(tab2Values, rule.Via));
                            var combo = Dropdown(tab2Labels, selIdx);
                            combo.Width = secMode ? 132 : 124;
                            combo.Height = 31;
                            combo.FontSize = 13;
                            ApplyExitStyle(combo, rule?.Via);
                            AutomationProperties.SetName(combo, proc.ExeName + " 的出口");

                            var statusText = new TextBlock { FontSize = 12, VerticalAlignment = VerticalAlignment.Center };
                            void UpdateProcSubtitle(Rule? currentRule)
                            {
                                statusText.Inlines.Clear();
                                statusText.Inlines.Add(new Run(proc.ExeName)
                                {
                                    Foreground = BrushOf("#6A818B")
                                });
                                statusText.Inlines.Add(new Run("  ·  ")
                                {
                                    Foreground = BrushOf("#9AB0B8")
                                });
                                if (currentRule != null)
                                {
                                    var (_, fg, _) = ExitPalette(currentRule.Via);
                                    statusText.Inlines.Add(new Run($"已设：{DisplayViaLabel(currentRule.Via)}")
                                    {
                                        Foreground = BrushOf(fg),
                                        FontWeight = FontWeights.SemiBold
                                    });
                                }
                                else
                                {
                                    statusText.Inlines.Add(new Run($"未配置 · 走默认（{DisplayViaLabel(defaultVia)}）")
                                    {
                                        Foreground = BrushOf(Muted)
                                    });
                                }
                                if (proc.Running && proc.ProcessCount > 1)
                                {
                                    statusText.Inlines.Add(new Run($"  ·  {proc.ProcessCount} 个进程")
                                    {
                                        Foreground = BrushOf("#7C929B")
                                    });
                                }
                                else if (!proc.Running)
                                {
                                    statusText.Inlines.Add(new Run("  ·  已安装（未运行）")
                                    {
                                        Foreground = BrushOf("#7C929B")
                                    });
                                }
                            }
                            UpdateProcSubtitle(rule);

                            combo.SelectionChanged += (_, _) =>
                            {
                                if (suppressEvents || combo.SelectedIndex < 0) return;
                                string chosenVia = tab2Values[combo.SelectedIndex];
                                int existingIdx = apps.FindIndex(r => r.Match.Equals(proc.ExeName, StringComparison.OrdinalIgnoreCase));
                                if (chosenVia == "")
                                {
                                    if (existingIdx < 0) return;
                                    PushUndo();
                                    apps.RemoveAt(existingIdx);
                                    ApplyExitStyle(combo, null);
                                    UpdateProcSubtitle(null);
                                    UpdateChrome();
                                    Say($"已将 {proc.DisplayName} ({proc.ExeName}) 恢复为默认出口（保存后生效）。");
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
                                    Say($"已将 {proc.DisplayName} ({proc.ExeName}) 设为「{DisplayViaLabel(chosenVia)}」（保存后生效）。");
                                }
                                if (filterVal.Length > 0)
                                    RenderRows(preserveScroll: true);
                            };

                            var iconBadge = RuleIconBadge(proc.DisplayName, isSite: false, i);
                            AttachAppIcon(iconBadge, proc.FullPath, myGen, iconCt);

                            UIElement titleLine;
                            if (includeInstalledApps)
                            {
                                var statePill = proc.Running
                                    ? MiniBadge("运行中", Green, "#E2F4EE")
                                    : MiniBadge("已安装", Muted, "#EFF4F6");
                                statePill.Margin = new Thickness(8, 0, 0, 0);
                                titleLine = Row(Label(proc.DisplayName, 14, Ink, true), statePill);
                            }
                            else
                            {
                                titleLine = Label(proc.DisplayName, 14, Ink, true);
                            }

                            var left = Row(iconBadge, Stack(titleLine, statusText));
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

        async Task EnsureAppMetadataLoadedAsync()
        {
            if (preview) return;
            if (cachedRunningApps == null && !runningScanActive)
            {
                runningScanActive = true;
                ruleSyncLiveState?.Invoke();
                try
                {
                    cachedRunningApps = await Task.Run(AppCatalog.ScanRunning);
                }
                catch
                {
                    // Silent metadata warmup: keep monogram fallbacks without disrupting user workflow.
                }
                finally
                {
                    runningScanActive = false;
                    ruleRefreshMetadata?.Invoke();
                }
            }
            if (cachedInstalledApps == null && !installedScanActive)
            {
                installedScanActive = true;
                ruleSyncLiveState?.Invoke();
                try
                {
                    cachedInstalledApps = await Task.Run(AppCatalog.ScanInstalled);
                }
                catch
                {
                    // Silent metadata warmup: keep monogram fallbacks without disrupting user workflow.
                }
                finally
                {
                    installedScanActive = false;
                    ruleRefreshMetadata?.Invoke();
                }
            }
        }

        async Task EnsureInstalledAppsLoadedAsync()
        {
            if (preview)
            {
                installedApps = AppCatalog.PreviewInstalledApps();
                installedLoaded = true;
                RenderRows(preserveScroll: true);
                return;
            }
            if (cachedInstalledApps != null)
            {
                installedApps = cachedInstalledApps;
                installedLoaded = true;
                RenderRows(preserveScroll: true);
                return;
            }
            if (installedScanActive)
            {
                RenderRows(preserveScroll: true);
                return;
            }
            installedScanActive = true;
            RenderRows(preserveScroll: true);
            try
            {
                cachedInstalledApps = await Task.Run(AppCatalog.ScanInstalled);
            }
            catch
            {
                if (!windowClosed && token == pageToken && page == 2)
                    Say("读取本机已安装应用列表时发生异常，可稍后重试。", true);
            }
            finally
            {
                installedScanActive = false;
                ruleRefreshMetadata?.Invoke();
            }
        }

        async Task RefreshRunningAppsAsync(bool notify = false)
        {
            if (preview)
            {
                runningApps = AppCatalog.PreviewRunningApps();
                installedApps = AppCatalog.PreviewInstalledApps();
                runningLoaded = true;
                installedLoaded = true;
                RenderRows();
                return;
            }
            if (runningScanActive || (includeInstalledApps && installedScanActive)) return;
            bool refreshInstalled = includeInstalledApps;
            runningScanActive = true;
            if (refreshInstalled) installedScanActive = true;
            ruleSyncLiveState?.Invoke();
            try
            {
                AppCatalog.ClearIconCache();
                cachedRunningApps = await Task.Run(AppCatalog.ScanRunning);
                runningScanActive = false;
                ruleRefreshMetadata?.Invoke();

                if (refreshInstalled)
                {
                    cachedInstalledApps = await Task.Run(AppCatalog.ScanInstalled);
                    installedScanActive = false;
                    ruleRefreshMetadata?.Invoke();
                }

                if (notify && !windowClosed && token == pageToken && page == 2)
                {
                    int runCount = cachedRunningApps?.Count ?? 0;
                    int instCount = cachedInstalledApps?.Count ?? 0;
                    Say(refreshInstalled
                        ? $"已刷新应用列表：运行中 {runCount} 个，已安装 {instCount} 个。"
                        : $"已刷新运行中应用，发现 {runCount} 个用户进程。");
                }
            }
            catch
            {
                runningScanActive = false;
                installedScanActive = false;
                ruleRefreshMetadata?.Invoke();
                if (!windowClosed && token == pageToken && page == 2)
                    Say("扫描运行中应用时部分进程无权读取，可稍后重试或手动添加。", true);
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
                _ = EnsureAppMetadataLoadedAsync();
            else if (activeTab == 2 && includeInstalledApps && !installedLoaded && !preview)
                _ = EnsureInstalledAppsLoadedAsync();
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
            int addIdx = Math.Clamp(addExit.SelectedIndex, 0, currentAddExitValues.Length - 1);
            string chosenVia = currentAddExitValues[addIdx];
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
                ? $"已添加 {match} → {DisplayViaLabel(chosenVia)}（保存后生效）。"
                : $"已更新 {match} → {DisplayViaLabel(chosenVia)}（保存后生效）。");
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
        includeInstalledCheck.Click += (_, _) =>
        {
            includeInstalledApps = includeInstalledCheck.IsChecked == true;
            if (includeInstalledApps && !installedLoaded)
                _ = EnsureInstalledAppsLoadedAsync();
            else
                RenderRows();
        };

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
            if (!suppressEvents && addExit.SelectedIndex >= 0 && addExit.SelectedIndex < currentAddExitValues.Length)
                ApplyExitStyle(addExit, currentAddExitValues[addExit.SelectedIndex]);
        };
        addInput.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Enter) { SubmitQuickAdd(); e.Handled = true; }
        };
        addSubmitBtn.Click += (_, _) => SubmitQuickAdd();
        undoBtn.Click += (_, _) => ApplyUndo();

        dualMediaPresetBtn.Click += (_, _) => Try(() =>
        {
            var (updated, addedSites) = RulePresets.ApplyDualExitHighBandwidthToSecondary(BuildDraft());
            if (addedSites == 0)
            {
                Say($"大流量媒体/下载域名均已指向副出口「{secRoleLabel}」，无需重复设置。");
                return;
            }
            PushUndo();
            sites.Clear(); sites.AddRange(updated.Sites);
            RenderRows();
            Say($"已将 {addedSites} 条大流量媒体/下载域名分流至副出口「{secRoleLabel}」（点击保存生效）。");
        });

        dualAiPresetBtn.Click += (_, _) => Try(() =>
        {
            var (updated, addedSites) = RulePresets.ApplyDualExitAiCleanToSecondary(BuildDraft());
            if (addedSites == 0)
            {
                Say($"AI / Google 域名均已指向副出口「{secRoleLabel}」，无需重复设置。");
                return;
            }
            PushUndo();
            sites.Clear(); sites.AddRange(updated.Sites);
            RenderRows();
            Say($"已将 {addedSites} 条 AI / Google 域名分流至副出口「{secRoleLabel}」（点击保存生效）。");
        });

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

        domesticPresetBtn.Click += (_, _) => Try(() =>
        {
            var (updated, addedSites) = RulePresets.ApplyDomesticDirect(BuildDraft());
            if (addedSites == 0)
            {
                Say("国内常用站点与 CDN 预设均已在当前规则中，无需重复添加。");
                return;
            }
            PushUndo();
            sites.Clear(); sites.AddRange(updated.Sites);
            RenderRows();
            Say($"已补充 {addedSites} 条国内直连与 CDN 规则（本地 DNS 直连解析，点击保存生效）。");
        });

        p2pDirectBtn.Click += (_, _) => Try(() =>
        {
            var (updated, added) = RulePresets.ApplyP2pDirectProtection(BuildDraft(), overwriteExisting: false);
            if (added == 0)
            {
                Say("常见 BT/P2P 下载器直连保护规则已全部存在。");
                return;
            }
            PushUndo();
            apps.Clear(); apps.AddRange(updated.Apps);
            RenderRows();
            Say($"已添加 {added} 款常见 BT/P2P 下载器为强制直连（保护纯净出口 IP），点击保存后生效。");
        });

        importRulesBtn.Click += (_, _) => Try(() =>
        {
            string? path = Choose("导入行舟分流规则", "行舟分流规则 (*.json)|*.json");
            if (path == null) return;
            var bundle = Import.ReadRulesFile(path);
            bool replace = true;
            if (apps.Count > 0 || sites.Count > 0)
            {
                var choice = MessageBox.Show(this,
                    $"检测到行舟分流规则：{bundle.Apps.Length} 个应用、{bundle.Sites.Length} 个网站（默认出口：{ExitLabel(bundle.Default)}）。\n" +
                    $"当前节点已有 {apps.Count} 个应用、{sites.Count} 个网站。\n\n" +
                    "选择「是」：合并导入（保留当前规则，补充新规则）\n" +
                    "选择「否」：完整替换（按导入文件覆盖默认出口、应用、网站与询问设置）\n" +
                    "选择「取消」：放弃导入",
                    "导入分流规则 · 行舟 Connect",
                    MessageBoxButton.YesNoCancel, MessageBoxImage.Question, MessageBoxResult.Yes);
                if (choice == MessageBoxResult.Cancel) return;
                replace = choice == MessageBoxResult.No;
            }
            var updated = Import.ApplyRulesBundle(BuildDraft(), bundle, replace);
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
            Say(replace
                ? $"已替换导入 {bundle.Apps.Length} 个应用、{bundle.Sites.Length} 个网站规则（点击保存生效）。"
                : $"已合并导入分流规则，当前共 {apps.Count} 个应用、{sites.Count} 个网站（点击保存生效）。");
        });

        exportRulesBtn.Click += (_, _) => Try(() =>
        {
            var draft = BuildDraft();
            Validation.Rules(draft);
            string stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
            string? dest = SaveFile("导出行舟分流规则", "行舟分流规则 (*.json)|*.json", $"xingzhou-rules-{stamp}.json");
            if (dest == null) return;
            Import.ExportRulesFile(dest, draft);
            Say($"已导出分流规则（仅含默认出口、应用与网站分流，不含任何服务器地址或密钥）：{dest}");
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
                var secForCheck = ResolveSecondary(nodeId, next);
                await Task.Run(async () =>
                {
                    parts.Prepare(next.Mode);
                    await engine.Check(next, secForCheck);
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
        ruleCancelIcons = CancelRowIcons;
        ruleRefreshMetadata = () =>
        {
            if (windowClosed || token != pageToken || page != 2) return;
            if (cachedRunningApps != null)
            {
                runningApps = cachedRunningApps;
                runningLoaded = true;
            }
            if (cachedInstalledApps != null)
            {
                installedApps = cachedInstalledApps;
                installedLoaded = true;
            }
            RenderRows(preserveScroll: true);
        };

        // Initial render + one-time silent background metadata warmup
        SyncFilterAndAddChoices();
        RenderRows();
        if (!preview && (!runningLoaded || !installedLoaded))
            _ = EnsureAppMetadataLoadedAsync();

        bool connectedInit = (session != null && sessionConnected) || (preview && previewConnected);
        Say(connectedInit
            ? "连接中可直接编辑规则，点击「保存并热应用」立即生效（无需断开或再次授权）。"
            : "快捷键：Ctrl+F 搜索 · Ctrl+N 快速添加 · Ctrl+Z 撤销 · F5 刷新运行中应用。");
    }
}
