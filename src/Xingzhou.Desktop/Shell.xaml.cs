namespace Xingzhou.Desktop;

using Forms = System.Windows.Forms;
using Drawing = System.Drawing;

public partial class Shell : Window
{
    readonly Storage storage;
    readonly Components parts;
    readonly Engine engine;
    readonly HealthJournal journal;
    readonly Updater updater;
    readonly ThroughputSeries throughput = new();
    readonly bool preview;
    readonly Dictionary<Guid, Node> nodes = new();
    readonly List<Button> nav = new();
    readonly BrowserBridge? bridge;
    readonly DispatcherTimer? degradedAlertTimer;
    readonly PrimaryExitAlertGate primaryExitAlertGate = new();
#if !XZ_LAB
    readonly DispatcherTimer? autoUpdateTimer;
    readonly CancellationTokenSource? autoUpdateCts;
    int autoUpdateCheckRunning;
#endif
    UpdateCheckResult? latestUpdateCheck;
    Forms.NotifyIcon? tray;
    Drawing.Icon? trayIcon;
    Forms.ToolStripMenuItem? trayDisconnectItem;
    Session? session;
    SessionSnapshot? currentSnapshot;
    SessionSnapshot? lastDropSnapshot;
    TelemetryView? currentTelemetry;
    sealed record PendingReconnect(Guid TargetNodeId, string Message, int ReturnPage = 0);
    Guid activePrimaryId;
    Node? activePrimaryNode;
    Guid? activeSecondaryId;
    Node? activeSecondaryNode;
    PendingReconnect? pendingReconnect;
    bool serverPageOpenNewWizard;
    bool dismissedClipboardInvite;
    InvitePreview? previewClipboardInvite;
    bool pendingCarpoolIssue;
    bool primaryAlertDialogOpen;
    bool previewConnected;
    string? previewDirectDns;
    SessionSnapshot? previewSnapshot;
    TelemetryView? previewTelemetry;
    Guid current;
    Node? Selected => nodes.GetValueOrDefault(current);
    Node? ResolveSecondary(Guid primaryId, Node? n) =>
        n != null && n.Protocol == Protocol.AnyTls && n.SecondaryNodeId is Guid sid && sid != primaryId &&
        nodes.TryGetValue(sid, out var s) && s.Protocol == Protocol.AnyTls
            ? s : null;
    string status = "未连接";
    bool sessionConnected, busy, closing, exit, sessionEnding, windowClosed, liveActionBusy, subRefreshing;
    TrayAlertState trayAlertState = TrayAlertState.Initial;
    int page, pageToken, ruleTab;
    int damaged;
    Border? homeStatusBadge, homeLaneBadge, homeLatencyBadge, homeFaultBanner;
    TextBlock? homeStatusText, homeLaneText, homeLatencyText, homeDetailText, homeFaultTitle, homeFaultDetail;
    Button? homeProbeBtn, homeSwitchBtn;
    Border? homeTelemCard, homeCompatBadge;
    TextBlock? homeCompatText, homeTelemStateText, homeTelemUnavailableText, homeClientPoolText, homeCloudBbrText, homeTelemMetaText;
    StackPanel? homeTelemMetricsPanel;
    FrameworkElement? homeCloudRow;
    Border? homeDualPriStateBadge, homeDualSecStateBadge;
    TextBlock? homeDualPriStateText, homeDualPriPoolText, homeDualPriBbrText, homeDualSecStateText, homeDualSecPoolText, homeDualSecBbrText;
    ThroughputSparkline? homeSparkline;
    TextBlock? homeDownRateText, homeUpRateText, homePeakRateText, homeRateHintText;
    TextBlock? homeNicLineText, homeLanLineText, homeDnsLineText;
    Action? ruleFocusSearch, ruleFocusAdd, ruleUndoAction, ruleRefreshRunning, ruleSyncLiveState, ruleRefreshMetadata, ruleCancelIcons;
    List<DiscoveredApp>? cachedRunningApps;
    List<DiscoveredApp>? cachedInstalledApps;
    bool includeInstalledApps;
    bool runningScanActive;
    bool installedScanActive;
    readonly Dictionary<string, string> knownExePaths = new(StringComparer.OrdinalIgnoreCase);
    readonly Dictionary<string, string> knownExeNames = new(StringComparer.OrdinalIgnoreCase);
    static readonly string[] Titles = ["连接", "节点设置", "分流规则", "浏览器", "协议组件", "服务器部署"];
    static readonly string[] Icons = ["\uE774", "\uE839", "\uE8AB", "\uE774", "\uE74C", "\uE968"];
    public Shell(Storage storage, Components parts, bool preview = false, string? postUpdateNotice = null)
    {
        InitializeComponent();
        this.storage = storage; this.parts = parts; this.preview = preview;
        engine = new Engine(parts);
        journal = new HealthJournal(storage);
        updater = new Updater(storage);
        Version.Text = XingzhouContract.ClientVersion;
        UpdateChip.Click += (_, _) => OpenUpdateDialog();
        RefreshUpdateChip();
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
            bridge = new BrowserBridge(
                Dispatcher,
                () => session != null && sessionConnected ? Selected : null,
                () => session != null && sessionConnected ? activeSecondaryNode : null,
                AskSite,
                () => { if (page == 3 && !busy) Go(3); });
#if !XZ_LAB
            bridge.Start();
            autoUpdateCts = new CancellationTokenSource();
            var startupUpdateToken = autoUpdateCts.Token;
            _ = Task.Run(async () =>
            {
                try
                {
                    await Task.Delay(3000, startupUpdateToken);
                    await TriggerAutoUpdateCheckIfDueAsync(startupUpdateToken);
                }
                catch { }
            });
            autoUpdateTimer = new DispatcherTimer(DispatcherPriority.Background, Dispatcher)
            {
                Interval = TimeSpan.FromHours(1)
            };
            autoUpdateTimer.Tick += (_, _) => _ = TriggerAutoUpdateCheckIfDueAsync(autoUpdateCts.Token);
            autoUpdateTimer.Start();
#endif
            // R7: Periodic check while degraded so a single degraded snapshot lasting >= 16s
            // without further updates still fires the tray alert on time.
            degradedAlertTimer = new DispatcherTimer(DispatcherPriority.Background, Dispatcher)
            {
                Interval = TimeSpan.FromSeconds(2)
            };
            degradedAlertTimer.Tick += (_, _) => OnDegradedAlertTick();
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
            PreviewKeyDown += OnShellPreviewKeyDown;
            Loaded += (_, _) =>
            {
                CreateTray();
                _ = Task.Run(() =>
                {
                    try { StorageCleaner.Clean(storage, parts, AppContext.BaseDirectory); }
                    catch { }
                });
            };
            Closing += OnClosing;
            Closed += (_, _) =>
            {
                windowClosed = true;
                degradedAlertTimer?.Stop();
#if !XZ_LAB
                autoUpdateTimer?.Stop();
                try { autoUpdateCts?.Cancel(); } catch { }
                autoUpdateCts?.Dispose();
#endif
                if (Application.Current is { } currentApp) currentApp.SessionEnding -= OnSessionEnding;
                ClosePendingAsk();
                DisposeTray();
                bridge?.Dispose();
                updater.Dispose();
            };
        }
        Go(0);
        if (!string.IsNullOrWhiteSpace(postUpdateNotice))
            Say(postUpdateNotice);
    }
    bool IsTunnelConnected => (session != null && sessionConnected) || (preview && previewConnected);
    internal void ApplyUpdateCheckResult(UpdateCheckResult result)
    {
        latestUpdateCheck = result;
        RefreshUpdateChip();
    }
    void RefreshUpdateChip()
    {
        if (latestUpdateCheck is { UpdateAvailable: true, Manifest: { } m })
        {
            UpdateChip.Content = "发现新版 " + m.Version;
            UpdateChip.Background = BrushOf("#E2F4EE");
            UpdateChip.Foreground = BrushOf("#0E6F5E");
            UpdateChip.BorderBrush = BrushOf("#B8E1D3");
            UpdateChip.FontWeight = FontWeights.SemiBold;
            UpdateChip.ToolTip = $"发现已验签的新版本 {m.Version}（来源：{latestUpdateCheck.SourceLabel}），点击查看详情与更新";
        }
        else
        {
            UpdateChip.Content = "检查更新";
            UpdateChip.Background = BrushOf("#F2F6F7");
            UpdateChip.Foreground = BrushOf("#4A656E");
            UpdateChip.BorderBrush = BrushOf("#D8E3E6");
            UpdateChip.FontWeight = FontWeights.Normal;
            UpdateChip.ToolTip = "检查软件更新与更新源设置（每天自动检查一次，绝不自动下载）";
        }
    }
#if !XZ_LAB
    async Task TriggerAutoUpdateCheckIfDueAsync(CancellationToken ct)
    {
        if (windowClosed || preview || ct.IsCancellationRequested) return;
        if (Interlocked.CompareExchange(ref autoUpdateCheckRunning, 1, 0) != 0) return;
        try
        {
            var settings = await Task.Run(() => updater.LoadSettings(), ct);
            if (!Updater.ShouldAutoCheck(settings, DateTimeOffset.UtcNow)) return;
            bool isConnected = session != null && sessionConnected;
            var result = await updater.CheckForUpdateAsync(settingsOverride: settings, recordLastChecked: true, isConnected: isConnected, ct: ct);
            if (windowClosed || ct.IsCancellationRequested) return;
            await Dispatcher.InvokeAsync(() =>
            {
                if (windowClosed) return;
                ApplyUpdateCheckResult(result);
            }, DispatcherPriority.Background);
        }
        catch
        {
            // Background auto-check fails silently when offline or unreachable.
        }
        finally
        {
            Interlocked.Exchange(ref autoUpdateCheckRunning, 0);
        }
    }
#endif
    internal async Task<bool> StopSessionAndWaitAsync(string reason, TimeSpan? timeout = null)
    {
        if (session == null) return true;
        pendingReconnect = null;
        Say(reason);
        session.Stop();
        var limit = timeout ?? TimeSpan.FromSeconds(10);
        var sw = Stopwatch.StartNew();
        while (session != null && sw.Elapsed < limit)
            await Task.Delay(100);
        return session == null;
    }
    void RequestSeamlessReconnect(Guid targetId, string message, int returnPage = 0)
    {
        if (preview || windowClosed || closing || sessionEnding) return;
        if (!nodes.TryGetValue(targetId, out var target)) return;
        if (session == null)
        {
            current = targetId;
            lastDropSnapshot = null;
            Go(returnPage);
            Say(message);
            return;
        }
        pendingReconnect = new PendingReconnect(targetId, message, returnPage);
        Say(message);
        session.Stop();
    }
    void AttachWheelSafeComboBox(ComboBox box)
    {
        box.PreviewMouseWheel += (s, e) =>
        {
            if (s is ComboBox cb && !cb.IsDropDownOpen)
            {
                e.Handled = true;
                var forwarded = new System.Windows.Input.MouseWheelEventArgs(e.MouseDevice, e.Timestamp, e.Delta)
                {
                    RoutedEvent = UIElement.MouseWheelEvent,
                    Source = s
                };
                Scroll.RaiseEvent(forwarded);
            }
        };
    }
    void OpenNewServerWizard()
    {
        serverPageOpenNewWizard = true;
        Go(5);
    }
    InvitePreview? TryDetectClipboardInvite()
    {
        if (preview) return previewClipboardInvite;
        try
        {
            if (!Clipboard.ContainsText()) return null;
            string text = Clipboard.GetText();
            return Subscription.TryPeekInvite(text, out var p) ? p : null;
        }
        catch
        {
            return null;
        }
    }
    void JumpToCarpoolInvite()
    {
#if !XZ_LAB
        try
        {
            var tlsTargets = new ServerTargetStore(storage).LoadAll()
                .Where(t => t.Mode == "tls")
                .ToArray();
            var matched = tlsTargets.FirstOrDefault(t =>
                    Selected != null &&
                    string.Equals(t.Host, Selected.Host, StringComparison.OrdinalIgnoreCase) &&
                    !string.IsNullOrWhiteSpace(t.IdentityPath))
                ?? tlsTargets.FirstOrDefault(t =>
                    Selected != null &&
                    string.Equals(t.Host, Selected.Host, StringComparison.OrdinalIgnoreCase))
                ?? tlsTargets.FirstOrDefault(t => !string.IsNullOrWhiteSpace(t.IdentityPath))
                ?? tlsTargets.FirstOrDefault();
            if (matched != null)
            {
                managementUser = matched.User;
                managementSshPort = matched.SshPort.ToString(CultureInfo.InvariantCulture);
                managementIdentity = matched.IdentityPath;
                managementHosts = matched.KnownHostsPath;
                managementTlsSni = Validation.IsPublicRealitySni(matched.Sni) ? matched.Sni : DeployTarget.DefaultTlsSni;
                managementTlsWanDev = matched.WanDev;
            }
        }
        catch { }
#endif
        serverPageOpenNewWizard = false;
        pendingCarpoolIssue = true;
        Go(5);
    }
    async Task BindSecondaryAndApplyAsync(Guid primaryId, Guid? secondaryId, bool applyRoleDefaultIfBlank = false, int returnPage = 0)
    {
        if (preview || windowClosed || !nodes.TryGetValue(primaryId, out var primary)) return;
        if (primary.Protocol != Protocol.AnyTls)
            throw new InputError("仅 AnyTLS 主节点支持双出口协同分流。");

        Node? secNode = null;
        bool saveSecRole = false;
        if (secondaryId is Guid sid)
        {
            if (sid == primaryId || !nodes.TryGetValue(sid, out var found) || found.Protocol != Protocol.AnyTls)
                throw new InputError("所选副出口节点不可用，请重新选择 AnyTLS 节点。");
            secNode = applyRoleDefaultIfBlank ? NodeSwitchPolicy.ApplySecondaryRoleDefault(found) : found;
            saveSecRole = !string.Equals(secNode.ExitRoleLabel, found.ExitRoleLabel, StringComparison.Ordinal);
        }

        if (primary.SecondaryNodeId == secondaryId && !saveSecRole)
        {
            Say(secNode != null ? $"副出口已绑定「{secNode.Name}」。" : "当前已为单出口模式。");
            return;
        }

        var updatedPrimary = primary with { SecondaryNodeId = secondaryId };
        Validation.Check(updatedPrimary);
        if (secNode != null)
            Validation.CheckSecondary(primaryId, updatedPrimary, secondaryId!.Value, secNode);

        Say(secNode != null ? $"正在校验双出口组合（副出口「{secNode.Name}」）…" : "正在校验单出口配置…");
        await Task.Run(async () =>
        {
            parts.Prepare("tls");
            await engine.Check(updatedPrimary, secNode);
            storage.Save(primaryId, updatedPrimary);
            if (saveSecRole && secNode != null && secondaryId is Guid sid2)
                storage.Save(sid2, secNode);
        });
        if (windowClosed) return;

        nodes[primaryId] = updatedPrimary;
        if (saveSecRole && secNode != null && secondaryId is Guid sid3)
            nodes[sid3] = secNode;

        if (session != null && activePrimaryId == primaryId)
        {
            string msg = secNode != null
                ? $"已热选副出口「{secNode.Name}」，正在平滑断开并重连启用双出口…"
                : "已切回单出口模式，正在平滑断开并重连…";
            RequestSeamlessReconnect(primaryId, msg, returnPage);
        }
        else
        {
            Go(returnPage);
            Say(secNode != null
                ? $"已绑定副出口「{secNode.Name}」，点击「连接」即启用双出口协同分流。"
                : "已切回单出口模式。");
        }
    }
    internal async Task<bool> ApplyVerifiedUpdateAsync(StagedUpdate staged)
    {
        if (!staged.TargetWritable)
        {
            Try(() => OpenFolder(staged.PackageDir));
            return false;
        }
        if (session != null && !await StopSessionAndWaitAsync("正在断开当前连接以应用更新…", TimeSpan.FromSeconds(8)))
        {
            Say("当前连接仍在断开中，请稍候手动断开后再重试更新。", true);
            return false;
        }
        string targetDir = AppContext.BaseDirectory.TrimEnd('\\', '/');
        var psi = new ProcessStartInfo
        {
            FileName = staged.StagedExePath,
            UseShellExecute = false
        };
        psi.ArgumentList.Add("--apply-update");
        psi.ArgumentList.Add(Environment.ProcessId.ToString(CultureInfo.InvariantCulture));
        psi.ArgumentList.Add(staged.PackageDir);
        psi.ArgumentList.Add(targetDir);
        using var helper = Process.Start(psi)
            ?? throw new InputError("无法启动更新程序，请手动从已验签目录更新。");
        exit = true;
        foreach (Window owned in OwnedWindows.Cast<Window>().ToArray())
            owned.Close();
        Close();
        return true;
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
    static bool IsFaultDrop(SessionSnapshot? snap) =>
        snap != null && (snap.UnexpectedDrop || (!snap.Connected && snap.State == "FAULT"));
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
        degradedAlertTimer?.Stop();
#if !XZ_LAB
        autoUpdateTimer?.Stop();
        try { autoUpdateCts?.Cancel(); } catch { }
#endif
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
        homeStatusBadge = homeLaneBadge = homeLatencyBadge = homeFaultBanner = null;
        homeStatusText = homeLaneText = homeLatencyText = homeDetailText = homeFaultTitle = homeFaultDetail = null;
        homeProbeBtn = homeSwitchBtn = null;
        homeTelemCard = homeCompatBadge = null;
        homeCompatText = homeTelemStateText = homeTelemUnavailableText = homeClientPoolText = homeCloudBbrText = homeTelemMetaText = null;
        homeTelemMetricsPanel = null;
        homeCloudRow = null;
        homeDualPriStateBadge = homeDualSecStateBadge = null;
        homeDualPriStateText = homeDualPriPoolText = homeDualPriBbrText = null;
        homeDualSecStateText = homeDualSecPoolText = homeDualSecBbrText = null;
        homeSparkline = null;
        homeDownRateText = homeUpRateText = homePeakRateText = homeRateHintText = null;
        homeNicLineText = homeLanLineText = homeDnsLineText = null;
    }
    void ClearRuleRefs()
    {
        ruleCancelIcons?.Invoke();
        ruleFocusSearch = ruleFocusAdd = ruleUndoAction = ruleRefreshRunning = ruleSyncLiveState = ruleRefreshMetadata = ruleCancelIcons = null;
    }
    void OnShellPreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (busy || page != 2) return;
        if (e.Key == Key.F5)
        {
            ruleRefreshRunning?.Invoke();
            e.Handled = true;
            return;
        }
        if (Keyboard.Modifiers != ModifierKeys.Control) return;
        if (e.Key == Key.F)
        {
            ruleFocusSearch?.Invoke();
            e.Handled = true;
        }
        else if (e.Key == Key.N)
        {
            ruleFocusAdd?.Invoke();
            e.Handled = true;
        }
        else if (e.Key == Key.Z && Keyboard.FocusedElement is not TextBoxBase and not PasswordBox)
        {
            ruleUndoAction?.Invoke();
            e.Handled = true;
        }
    }
    void Go(int target)
    {
        pageToken++;
        ClearHomeRefs();
        ClearRuleRefs();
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
        Say("请先结束本次连接，再替换本机协议内核组件（节点配置与分流规则均可在连接中直接编辑）。", true); return false;
    }
    bool CanDrop() => !busy && (page is 0 or 1 || (page == 4 && session == null));
    void OpenConfig(string path)
    {
        var (parsed, notice) = Import.ParseWithNotice(Import.ReadText(path), Path.GetFileNameWithoutExtension(path));
        Node? policyDonor = Selected is { } existing && (existing.Apps.Length > 0 || existing.Sites.Length > 0) ? existing : null;
        string policyNote;
        if (policyDonor != null)
        {
            parsed = parsed.WithPolicyFrom(policyDonor);
            policyNote = "已沿用当前节点的分流规则，";
        }
        else
        {
            (parsed, _, _) = RulePresets.ApplyStarter(parsed);
            policyNote = "已附带常用直连与浏览器分流预设（可在「分流规则」调整），";
        }
        if (session == null)
            current = Guid.Empty;
        Go(1); Editor(parsed, notice, editNodeId: null, isNew: true);
        string msg = "已识别 " + TitleOf(parsed.Protocol) + "，" + policyNote + (session != null ? "保存为新节点不会中断当前连接。" : "保存前不会连接。");
        if (!string.IsNullOrWhiteSpace(notice))
            Say(msg + " " + notice, true);
        else
            Say(msg);
    }
    static string UniqueNodeName(string desired, HashSet<string> used)
    {
        string baseName = string.IsNullOrWhiteSpace(desired) ? "AnyTLS 节点" : desired.Trim();
        if (baseName.Length > 40) baseName = baseName[..40].TrimEnd();
        if (used.Add(baseName)) return baseName;
        for (int i = 2; i < 1000; i++)
        {
            string suffix = $" ({i})";
            int maxBase = Math.Max(1, 40 - suffix.Length);
            string candidate = (baseName.Length > maxBase ? baseName[..maxBase].TrimEnd() : baseName) + suffix;
            if (used.Add(candidate)) return candidate;
        }
        return "AnyTLS-" + Guid.NewGuid().ToString("N")[..8];
    }
    async Task ImportTlsNodesAsync(string path)
    {
        Say("正在解析并校验 tls-nodes.json…");
        var imported = Import.TlsNodesFile(path);
        Node? policyDonor = Selected is { } existing && (existing.Apps.Length > 0 || existing.Sites.Length > 0) ? existing : null;
        var usedNames = new HashSet<string>(nodes.Values.Select(n => n.Name), StringComparer.OrdinalIgnoreCase);
        var prepared = new (Guid Id, Node Node)[imported.Nodes.Length];
        for (int i = 0; i < imported.Nodes.Length; i++)
        {
            var raw = imported.Nodes[i];
            var unique = raw with { Name = UniqueNodeName(raw.Name, usedNames) };
            if (policyDonor != null)
                unique = unique.WithPolicyFrom(policyDonor);
            else
                (unique, _, _) = RulePresets.ApplyStarter(unique);
            Validation.Check(unique);
            prepared[i] = (Guid.NewGuid(), unique);
        }
        await Task.Run(async () =>
        {
            parts.Prepare("tls");
            foreach (var (_, n) in prepared)
                await engine.Check(n);
            foreach (var (id, n) in prepared)
                storage.Save(id, n);
        });
        foreach (var (id, n) in prepared)
            nodes[id] = n;
        var active = prepared[imported.ActiveIndex];
        string policyNote = policyDonor != null
            ? "（已沿用当前节点的分流规则）"
            : "（已附带常用直连与浏览器分流预设，可在「分流规则」调整）";
        if (session != null)
        {
            if (page == 1) Editor(active.Node, editNodeId: active.Id);
            else Go(page == 0 ? 0 : page);
            Say(prepared.Length == 1
                ? $"已导入并加密保存 AnyTLS 节点「{active.Node.Name}」{policyNote}（当前连接未中断；可在首页副出口热选或节点设置一键切换）。"
                : $"已导入并加密保存 {prepared.Length} 个 AnyTLS 节点{policyNote}（当前连接未中断；可在首页或节点设置一键切换）。");
            return;
        }
        current = active.Id;
        lastDropSnapshot = null;
        Go(0);
        Say(prepared.Length == 1
            ? $"已导入并加密保存 AnyTLS 节点「{active.Node.Name}」{policyNote}，尚未连接。"
            : $"已导入并加密保存 {prepared.Length} 个 AnyTLS 节点，当前选中「{active.Node.Name}」{policyNote}，尚未连接。");
    }
    async Task ImportLocal(string path, string? expectedMode = null)
    {
        string ext = Path.GetExtension(path);
        if (ext.Equals(".conf", StringComparison.OrdinalIgnoreCase)) { OpenConfig(path); return; }
        if (ext.Equals(".json", StringComparison.OrdinalIgnoreCase)) { await ImportTlsNodesAsync(path); return; }
        if (Components.VendorHint(path) is Protocol hint)
        {
            NewNode(hint);
            Say("已按原厂程序名称选择协议，未执行文件。请导入客户端配置或手动填写。");
            return;
        }
        if (!CanEdit()) return;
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
        if (session == null)
            current = Guid.Empty;
        Go(1);
        int defaultPort = protocol switch
        {
            Protocol.Tcp => 22,
            Protocol.AnyTls => 443,
            _ => 51820
        };
        Editor(new Node { Protocol = protocol, Port = defaultPort }, editNodeId: null, isNew: true);
    }
    void PickFile()
    {
        Try(() =>
        {
            var path = Choose("导入客户端配置", "客户端配置 (*.conf)|*.conf");
            if (path == null) return;
            OpenConfig(path);
        });
    }
    void PickShareOrSub()
    {
        var choice = MemberDialogs.OpenCarpoolImportDialog(this, canAutoConnect: session == null);
        if (choice == null) return;
        _ = ImportAndOptionallyConnectAsync(choice.Uri, wantConnect: choice.AutoConnect);
    }
    async Task ImportAndOptionallyConnectAsync(string rawUriOrChat, bool wantConnect)
    {
        bool imported = false;
        await During(async () =>
        {
            imported = await ImportShareOrSubUriAsync(rawUriOrChat, autoConnect: false);
        });
        if (imported && wantConnect && session == null && !windowClosed && !closing && Selected is { } targetNode)
        {
            await Connect(targetNode);
        }
    }
    async Task<bool> ImportShareOrSubUriAsync(string rawUriOrChat, bool autoConnect = false)
    {
        string uri = Subscription.ExtractSupportedUri(rawUriOrChat);
        if (Subscription.IsShareUri(uri))
        {
            Say("正在解析离线一行分享码…");
            var parsed = Subscription.ParseShareUri(uri);
            Node? policyDonor = Selected is { } existing && (existing.Apps.Length > 0 || existing.Sites.Length > 0) ? existing : null;
            var usedNames = new HashSet<string>(nodes.Values.Select(n => n.Name), StringComparer.OrdinalIgnoreCase);
            var candidate = parsed with { Name = UniqueNodeName(parsed.Name, usedNames) };
            string policyNote;
            if (policyDonor != null)
            {
                candidate = candidate.WithPolicyFrom(policyDonor);
                policyNote = "（已沿用当前节点的分流规则）";
            }
            else
            {
                (candidate, _, _) = RulePresets.ApplyCarpoolStarter(candidate);
                policyNote = "（已自动配齐国内直连与防 BT 走节点保护）";
            }
            Validation.Check(candidate);
            var id = Guid.NewGuid();
            await Task.Run(async () =>
            {
                parts.Prepare("tls");
                await engine.Check(candidate);
                storage.Save(id, candidate);
            });
            nodes[id] = candidate;
            if (session != null)
            {
                if (page == 1) Editor(candidate, editNodeId: id);
                else Go(0);
                Say($"已从一行分享码导入节点「{candidate.Name}」{policyNote}（当前连接未中断；可在首页副出口热选或节点设置一键切换）。");
                return false;
            }
            current = id;
            lastDropSnapshot = null;
            Go(0);
            Say($"已从一行分享码导入并加密保存节点「{candidate.Name}」{policyNote}，尚未连接。");
            if (autoConnect && !busy) _ = Connect(candidate);
            return true;
        }
        if (Subscription.IsSubUri(uri))
        {
            Say("正在通过 443 专属订阅同步节点配置（校验 REALITY 公钥 / 证书指纹）…");
            var synced = await Task.Run(() => Subscription.FetchAsync(parts, uri));
            var existingMatch = nodes.FirstOrDefault(kv =>
                kv.Value.Protocol == Protocol.AnyTls &&
                !string.IsNullOrWhiteSpace(synced.MemberId) &&
                string.Equals(kv.Value.SubscriptionMemberId, synced.MemberId, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(kv.Value.Host, synced.Node.Host, StringComparison.OrdinalIgnoreCase));

            if (existingMatch.Key != Guid.Empty)
            {
                var merged = Subscription.MergePreservingLocalRules(existingMatch.Value, synced.Node);
                Validation.Check(merged);
                await Task.Run(async () =>
                {
                    parts.Prepare("tls");
                    await engine.Check(merged);
                    storage.Save(existingMatch.Key, merged);
                });
                var impact = NodeSwitchPolicy.ClassifyEditImpact(existingMatch.Key, existingMatch.Value, merged, activePrimaryId, activeSecondaryId);
                nodes[existingMatch.Key] = merged;
                if (session != null)
                {
                    if (impact == NodeEditImpact.ReconnectRequired)
                        RequestSeamlessReconnect(activePrimaryId, $"已同步订阅「{merged.Name}」最新凭据，正在平滑重连以生效…");
                    else
                    {
                        if (existingMatch.Key == activePrimaryId) activePrimaryNode = merged;
                        else if (existingMatch.Key == activeSecondaryId) activeSecondaryNode = merged;
                        Go(0);
                        Say($"已同步最新节点配置「{merged.Name}」（本地分流规则已保留，当前连接未中断）。");
                    }
                    return false;
                }
                current = existingMatch.Key;
                lastDropSnapshot = null;
                Go(0);
                Say($"已同步最新节点配置「{merged.Name}」（本地分流规则已保留）。");
                if (autoConnect && !busy) _ = Connect(merged);
                return true;
            }

            Node? policyDonor = Selected is { } existing && (existing.Apps.Length > 0 || existing.Sites.Length > 0) ? existing : null;
            var usedNames = new HashSet<string>(nodes.Values.Select(n => n.Name), StringComparer.OrdinalIgnoreCase);
            var fresh = synced.Node with { Name = UniqueNodeName(synced.Node.Name, usedNames) };
            string policyNote;
            if (policyDonor != null)
            {
                fresh = fresh.WithPolicyFrom(policyDonor);
                policyNote = "（已沿用当前节点的分流规则）";
            }
            else
            {
                (fresh, _, _) = RulePresets.ApplyCarpoolStarter(fresh);
                policyNote = "（已自动配齐国内直连与防 BT 走节点保护）";
            }
            Validation.Check(fresh);
            var newId = Guid.NewGuid();
            await Task.Run(async () =>
            {
                parts.Prepare("tls");
                await engine.Check(fresh);
                storage.Save(newId, fresh);
            });
            nodes[newId] = fresh;
            if (session != null)
            {
                if (page == 1) Editor(fresh, editNodeId: newId);
                else Go(0);
                Say($"已从专属订阅导入节点「{fresh.Name}」{policyNote}（当前连接未中断；可在首页副出口热选或节点设置一键切换）。");
                return false;
            }
            current = newId;
            lastDropSnapshot = null;
            Go(0);
            Say($"已从专属订阅导入并加密保存节点「{fresh.Name}」{policyNote}，尚未连接。");
            if (autoConnect && !busy) _ = Connect(fresh);
            return true;
        }
        throw new InputError("未能识别的链接格式，请使用 xingzhou://sub?... 或 xingzhou://tls?...。");
    }
    async Task RefreshSubscriptionAsync(Guid nodeId, Node existing, Button? refreshBtn)
    {
        if (preview || subRefreshing || !existing.HasSubscription) return;
        subRefreshing = true;
        if (refreshBtn != null)
        {
            refreshBtn.IsEnabled = false;
            refreshBtn.Content = "同步中…";
        }
        Say("正在从 443 专属订阅同步最新配置（校验 REALITY 公钥 / 证书指纹）…");
        try
        {
            var synced = await Task.Run(() => Subscription.FetchAsync(parts, existing.SubscriptionUri));
            var merged = Subscription.MergePreservingLocalRules(existing, synced.Node);
            Validation.Check(merged);
            await Task.Run(() => storage.Save(nodeId, merged));
            if (windowClosed) return;
            var impact = NodeSwitchPolicy.ClassifyEditImpact(nodeId, existing, merged, activePrimaryId, activeSecondaryId);
            nodes[nodeId] = merged;

            if (session != null && impact == NodeEditImpact.ReconnectRequired)
            {
                RequestSeamlessReconnect(activePrimaryId, "已同步最新订阅端点/密钥，正在平滑断开并重连以生效…");
                return;
            }
            if (session != null)
            {
                if (nodeId == activePrimaryId) activePrimaryNode = merged;
                else if (nodeId == activeSecondaryId) activeSecondaryNode = merged;
            }

            if (!IsTunnelConnected && page == 0 && current == nodeId)
                Go(0);
            else if (refreshBtn != null)
                refreshBtn.ToolTip = $"来源：{Subscription.MaskUri(merged.SubscriptionUri)}\n上次同步：{MemberDialogs.FormatMemberTime(merged.SubscriptionSyncedUtc)}";

            Say("已同步最新节点配置（本地分流规则已保留）。");
        }
        catch (Exception ex)
        {
            if (!windowClosed)
                Say("刷新订阅失败：" + Message(ex), true);
        }
        finally
        {
            subRefreshing = false;
            if (!windowClosed && refreshBtn != null)
            {
                refreshBtn.IsEnabled = true;
                refreshBtn.Content = "刷新订阅";
            }
        }
    }
    void PickTlsNodes()
    {
        _ = During(async () =>
        {
            var path = Choose("导入 AnyTLS 节点配置 (tls-nodes.json)", "TLS 节点配置 (*.json)|*.json");
            if (path == null) return;
            await ImportTlsNodesAsync(path);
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
        bool isLive = session != null || (preview && previewConnected);
        bool showCarpoolOwnerInvite = false;
        if (node != null)
        {
            if (preview)
            {
                showCarpoolOwnerInvite = node.Protocol == Protocol.AnyTls && string.IsNullOrEmpty(node.SubscriptionMemberId);
            }
            else
            {
#if !XZ_LAB
                try { showCarpoolOwnerInvite = new ServerTargetStore(storage).LoadAll().Any(t => t.Mode == "tls"); }
                catch { }
#endif
            }
        }
        if (showCarpoolOwnerInvite)
        {
            var carpoolInviteBtn = Btn("邀请拼车", JumpToCarpoolInvite);
            AutomationProperties.SetName(carpoolInviteBtn, "邀请拼车");
            carpoolInviteBtn.Foreground = BrushOf("#0E6F5E");
            carpoolInviteBtn.Background = BrushOf("#E8F6F2");
            carpoolInviteBtn.BorderBrush = BrushOf("#B8DFD3");
            carpoolInviteBtn.FontWeight = FontWeights.SemiBold;
            carpoolInviteBtn.ToolTip = "一键签发微信拼车邀请卡（独立 32B PSK 凭据，随时可零中断吊销）";
            AddActions(Tools, carpoolInviteBtn, Btn("导入订阅", PickShareOrSub), Btn("导入 tls-nodes.json", PickTlsNodes), Btn("导入 .conf", PickFile), Btn("＋  添加节点", () => NewNode(), true));
        }
        else
        {
            AddActions(Tools, Btn("导入订阅", PickShareOrSub), Btn("导入 tls-nodes.json", PickTlsNodes), Btn("导入 .conf", PickFile), Btn("＋  添加节点", () => NewNode(), true));
        }
        var hero = new Grid { ClipToBounds = true, MinHeight = 120 };
        var art = new Viewbox { Width = 284, Height = 148, HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Bottom, Stretch = Stretch.Uniform };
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
        (homeStatusBadge, homeStatusText) = Pill(node == null ? "首次设置" : status, isLive ? Green : Muted, "#FFFFFF");
        (homeLaneBadge, homeLaneText) = Pill("", Green, "#DFF4F0");
        homeLaneBadge.Margin = new Thickness(8, 0, 0, 0);
        homeLaneBadge.Visibility = Visibility.Collapsed;
        (homeLatencyBadge, homeLatencyText) = Pill("", Muted, "#FFFFFF");
        homeLatencyBadge.Margin = new Thickness(8, 0, 0, 0);
        homeLatencyBadge.Visibility = Visibility.Collapsed;
        var pills = Row(homeStatusBadge, homeLaneBadge, homeLatencyBadge);
        var headline = Label(node?.Name ?? "添加第一个节点", 26, Ink, true);
        headline.MaxWidth = 420; headline.HorizontalAlignment = HorizontalAlignment.Left;
        headline.TextWrapping = TextWrapping.NoWrap; headline.TextTrimming = TextTrimming.CharacterEllipsis;
        string protoDesc = node == null
            ? "粘贴好友微信拼车口令 30 秒上车，或 4 步零命令自建专属云服务器。"
            : node.Protocol == Protocol.AnyTls
                ? (node.IsReality
                    ? $"{TitleOf(node.Protocol)}  ·  REALITY  ·  BBR 会话池    {node.Host}  ·  {node.Port}"
                    : $"{TitleOf(node.Protocol)}  ·  BBR 会话池    {node.Host}  ·  {node.Port}")
                : $"{TitleOf(node.Protocol)}    {node.Host}  ·  {node.Port}";
        homeDetailText = Label(protoDesc, 14, Muted);
        var heading = Stack(pills, Gap(0, 8), headline, Gap(0, 2), homeDetailText);
        heading.Margin = new Thickness(24, 12, 230, 12); heading.VerticalAlignment = VerticalAlignment.Center;
        hero.Children.Add(heading);
        var panel = PanelCard(hero, 0, "#E6F5F1", 16); panel.BorderBrush = BrushOf("#CEE9DF"); panel.Margin = new Thickness(0, 0, 0, 10);
        Body.Children.Add(panel);

        // R1: Explicit FAULT / unexpected drop banner (visible during FAULT or right after an unexpected drop).
        homeFaultTitle = Label("连接异常中断（FAULT · 0 存活通道）", 15, "#AA3B2C", true);
        homeFaultDetail = Label("未能保持有效代理内核，当前状态为未连接（Connected = false）。请预览脱敏诊断或检查网络后重试。", 13, Muted);
        homeFaultBanner = PanelCard(Apart(Stack(homeFaultTitle, Gap(0, 4), homeFaultDetail), Btn("查看脱敏诊断", ShowDiagnosticPreview)), 16, "#FFF2EE");
        homeFaultBanner.BorderBrush = BrushOf("#F0B8AB");
        homeFaultBanner.Visibility = !isLive && lastDropSnapshot != null ? Visibility.Visible : Visibility.Collapsed;
        Body.Children.Add(homeFaultBanner);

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
            if (!dismissedClipboardInvite && TryDetectClipboardInvite() is { } clipInvite)
            {
                var ignoreClipBtn = SmallBtn("忽略", () =>
                {
                    dismissedClipboardInvite = true;
                    Go(0);
                });
                AutomationProperties.SetName(ignoreClipBtn, "忽略");

                var quickConnectBtn = Btn("一键导入并立即连接", () =>
                {
                    _ = ImportAndOptionallyConnectAsync(clipInvite.ExtractedUri, wantConnect: true);
                }, primary: true);
                quickConnectBtn.MinHeight = 36;
                quickConnectBtn.Padding = new Thickness(14, 5, 14, 5);
                quickConnectBtn.FontSize = 13.2;
                quickConnectBtn.FontWeight = FontWeights.SemiBold;
                quickConnectBtn.Background = BrushOf("#0E6F5E");
                quickConnectBtn.BorderBrush = BrushOf("#0E6F5E");
                quickConnectBtn.Foreground = Brushes.White;
                AutomationProperties.SetName(quickConnectBtn, "一键导入并立即连接");

                var clipLeft = Stack(
                    Row(
                        Badge("剪贴板已识别拼车口令", "#0E6F5E", "#D5EFE6"),
                        Gap(9),
                        Label($"好友拼车邀请 · 「{clipInvite.DisplayLabel}」", 15, Ink, true)),
                    Gap(0, 4),
                    Label($"网关 {clipInvite.Host}:{clipInvite.Port}  ·  自动启用国内网站直连与迅雷/BT 直连保护，无需手动配置", 12.4, "#2B564E"));

                var clipRight = Row(ignoreClipBtn, Gap(8), quickConnectBtn);
                clipRight.VerticalAlignment = VerticalAlignment.Center;

                var clipBanner = PanelCard(Apart(clipLeft, clipRight), 13, "#EAF8F3", 14);
                clipBanner.Padding = new Thickness(16, 11, 16, 11);
                clipBanner.BorderBrush = BrushOf("#8FD4BE");
                clipBanner.Margin = new Thickness(0, 0, 0, 10);
                Body.Children.Add(clipBanner);
            }

            var pasteCarpoolBtn = Btn("粘贴口令上车", PickShareOrSub, primary: true);
            pasteCarpoolBtn.MinHeight = 38;
            pasteCarpoolBtn.FontSize = 13.5;
            pasteCarpoolBtn.FontWeight = FontWeights.SemiBold;
            pasteCarpoolBtn.HorizontalAlignment = HorizontalAlignment.Stretch;
            pasteCarpoolBtn.Background = BrushOf("#0E6F5E");
            pasteCarpoolBtn.BorderBrush = BrushOf("#0E6F5E");
            pasteCarpoolBtn.Foreground = Brushes.White;
            AutomationProperties.SetName(pasteCarpoolBtn, "粘贴口令上车");

            var carpoolDock = new DockPanel();
            DockPanel.SetDock(pasteCarpoolBtn, Dock.Bottom);
            carpoolDock.Children.Add(pasteCarpoolBtn);
            var carpoolTitle = Label("粘贴好友拼车口令 / 订阅", 17.5, Ink, true);
            carpoolTitle.Margin = new Thickness(0, 9, 0, 0);
            var carpoolDesc = Label("直接粘贴整条微信拼车邀请消息（自动提取口令），开箱配齐国内直连与防 BT 保护。", 12.8, Muted);
            carpoolDesc.Margin = new Thickness(0, 5, 0, 12);
            carpoolDock.Children.Add(Stack(
                Apart(Badge("小白首选 · 拼车上车", "#0E6F5E", "#E2F4EE"), Label("拼车 / 副机 30 秒上车", 12, "#0E6F5E", true)),
                carpoolTitle,
                carpoolDesc));

            var carpoolCard = new Border
            {
                Background = BrushOf("#F4FBF8"),
                BorderBrush = BrushOf("#9FD8C4"),
                BorderThickness = new Thickness(1.5),
                CornerRadius = new CornerRadius(14),
                Padding = new Thickness(18, 14, 18, 14),
                Child = carpoolDock
            };

            var deployServerBtn = Btn("一键部署开服", () => Go(5));
            deployServerBtn.MinHeight = 38;
            deployServerBtn.FontSize = 13.5;
            deployServerBtn.FontWeight = FontWeights.SemiBold;
            deployServerBtn.HorizontalAlignment = HorizontalAlignment.Stretch;
            deployServerBtn.Background = BrushOf("#EEF4FC");
            deployServerBtn.BorderBrush = BrushOf("#BDD2F0");
            deployServerBtn.Foreground = BrushOf("#1E5AA8");
            AutomationProperties.SetName(deployServerBtn, "一键部署开服");

            var selfHostDock = new DockPanel();
            DockPanel.SetDock(deployServerBtn, Dock.Bottom);
            selfHostDock.Children.Add(deployServerBtn);
            var selfHostTitle = Label("部署自己的云服务器", 17.5, Ink, true);
            selfHostTitle.Margin = new Thickness(0, 9, 0, 0);
            var selfHostDesc = Label("4 步新手引导，初始密码自动转安全密钥并启用 REALITY 防阻断，支持一键签发拼车口令。", 12.8, Muted);
            selfHostDesc.Margin = new Thickness(0, 5, 0, 12);
            selfHostDock.Children.Add(Stack(
                Apart(Badge("独立服务器 · 零命令", "#1E5AA8", "#E7F0FD"), Label("自建车主 · 1 分钟开服", 12, "#1E5AA8", true)),
                selfHostTitle,
                selfHostDesc));

            var selfHostCard = new Border
            {
                Background = BrushOf("#FFFFFF"),
                BorderBrush = BrushOf("#D4E1EC"),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(14),
                Padding = new Thickness(18, 14, 18, 14),
                Child = selfHostDock
            };

            var twinRow = Pair(carpoolCard, selfHostCard, 1.0, 12);
            twinRow.Margin = new Thickness(0, 0, 0, 10);
            Body.Children.Add(twinRow);

            var advTlsBtn = SmallBtn("导入 tls-nodes.json", PickTlsNodes);
            var advConfBtn = SmallBtn("导入 .conf 配置", PickFile);
            var advManualBtn = SmallBtn("手动填写参数", () => NewNode(Protocol.AnyTls));
            AutomationProperties.SetName(advConfBtn, "导入 .conf 配置");
            AutomationProperties.SetName(advManualBtn, "手动填写参数");

            var advancedCard = PanelCard(
                Apart(
                    Stack(
                        Label("其他导入与高级配置", 13.8, Ink, true),
                        Label("兼容离线 tls-nodes.json、WireGuard / AmneziaWG 配置与手动参数填写", 12, Muted)),
                    Row(advTlsBtn, Gap(8), advConfBtn, Gap(8), advManualBtn)),
                13, "#FFFFFF", 13);
            advancedCard.Padding = new Thickness(16, 10, 16, 10);
            advancedCard.Margin = new Thickness(0);
            Body.Children.Add(advancedCard);
        }
        else
        {
            // Live 60-sample Throughput Sparkline Card (实时速率)
            homeDownRateText = Label("↓ 0.00 Mbps", 20, "#0B7A6D", true);
            homeDownRateText.FontFamily = new FontFamily("Segoe UI, Microsoft YaHei UI");
            Typography.SetNumeralAlignment(homeDownRateText, FontNumeralAlignment.Tabular);
            homeUpRateText = Label("↑ 0.00 Mbps", 14.5, "#3B6EB5", true);
            homeUpRateText.FontFamily = new FontFamily("Segoe UI, Microsoft YaHei UI");
            Typography.SetNumeralAlignment(homeUpRateText, FontNumeralAlignment.Tabular);
            homePeakRateText = Label("近 60 次采样  ·  Mbps", 12, Muted);
            homeRateHintText = Label("连接后实时显示隧道吞吐曲线", 12, Muted);
            homeSparkline = new ThroughputSparkline(throughput) { Height = 56 };

            var rateNumbers = Stack(homeDownRateText, Gap(0, 1), homeUpRateText, Gap(0, 2), homeRateHintText);
            rateNumbers.VerticalAlignment = VerticalAlignment.Center;
            var rateGrid = new Grid { Margin = new Thickness(0, 6, 0, 0) };
            rateGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(225) });
            rateGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) });
            rateGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            Grid.SetColumn(rateNumbers, 0);
            Grid.SetColumn(homeSparkline, 2);
            rateGrid.Children.Add(rateNumbers);
            rateGrid.Children.Add(homeSparkline);

            var rateCard = PanelCard(Stack(Apart(Label("实时速率", 15, Ink, true), homePeakRateText), rateGrid), 13, "#FFFFFF", 14);
            rateCard.Padding = new Thickness(16, 11, 16, 11);
            rateCard.Margin = new Thickness(0, 0, 0, 10);
            Body.Children.Add(rateCard);

            Node? secondary = ResolveSecondary(current, node);
            if (secondary != null)
            {
                string priRole = node.PrimaryExitLabel;
                string secRole = Node.SecondaryExitLabelOf(secondary);
                (homeDualPriStateBadge, homeDualPriStateText) = Pill(isLive ? "探测中" : "主出口就绪", isLive ? Green : Muted, isLive ? "#E2F4EE" : "#EFF4F6");
                (homeDualSecStateBadge, homeDualSecStateText) = Pill(isLive ? "探测中" : "副出口就绪", isLive ? "#1E5AA8" : Muted, isLive ? "#E7F0FD" : "#EFF4F6");

                var priName = Label(node.Name, 14.5, Ink, true);
                priName.TextWrapping = TextWrapping.NoWrap;
                priName.TextTrimming = TextTrimming.CharacterEllipsis;
                var priEp = Label($"{node.Host}:{node.Port}", 11.8, Muted);
                priEp.TextWrapping = TextWrapping.NoWrap;
                homeDualPriPoolText = Label($"空闲会话池 {node.TlsMinIdle}–{node.TlsMaxIdle}  ·  隧道 TLS 853 DNS", 12.2, Ink);
                homeDualPriPoolText.TextWrapping = TextWrapping.NoWrap;
                homeDualPriPoolText.TextTrimming = TextTrimming.CharacterEllipsis;
                homeDualPriBbrText = Label("核心默认与 AI/开发域名优先通道", 11.8, Muted);
                homeDualPriBbrText.TextWrapping = TextWrapping.NoWrap;
                homeDualPriBbrText.TextTrimming = TextTrimming.CharacterEllipsis;

                var priCard = PanelCard(Stack(
                    Apart(Row(MiniBadge(priRole, Green, "#E2F4EE"), Gap(6), Label("主出口", 12, Muted, true)), homeDualPriStateBadge),
                    Gap(0, 5),
                    Apart(priName, priEp),
                    Gap(0, 4),
                    homeDualPriPoolText,
                    Gap(0, 1),
                    homeDualPriBbrText), 12, "#FAFDFC", 13);
                priCard.Padding = new Thickness(14, 9, 14, 9);
                priCard.BorderBrush = BrushOf("#B8DFD3");
                priCard.Margin = new Thickness(0);

                var secName = Label(secondary.Name, 14.5, Ink, true);
                secName.TextWrapping = TextWrapping.NoWrap;
                secName.TextTrimming = TextTrimming.CharacterEllipsis;
                var secEp = Label($"{secondary.Host}:{secondary.Port}", 11.8, Muted);
                secEp.TextWrapping = TextWrapping.NoWrap;
                homeDualSecPoolText = Label($"空闲会话池 {secondary.TlsMinIdle}–{secondary.TlsMaxIdle}  ·  独立 TLS 853 DNS", 12.2, Ink);
                homeDualSecPoolText.TextWrapping = TextWrapping.NoWrap;
                homeDualSecPoolText.TextTrimming = TextTrimming.CharacterEllipsis;
                homeDualSecBbrText = Label("大流量视频 / 下载并行分流通道", 11.8, Muted);
                homeDualSecBbrText.TextWrapping = TextWrapping.NoWrap;
                homeDualSecBbrText.TextTrimming = TextTrimming.CharacterEllipsis;

                var secCard = PanelCard(Stack(
                    Apart(Row(MiniBadge(secRole, "#1E5AA8", "#E7F0FD"), Gap(6), Label("副出口", 12, Muted, true)), homeDualSecStateBadge),
                    Gap(0, 5),
                    Apart(secName, secEp),
                    Gap(0, 4),
                    homeDualSecPoolText,
                    Gap(0, 1),
                    homeDualSecBbrText), 12, "#F7FAFE", 13);
                secCard.Padding = new Thickness(14, 9, 14, 9);
                secCard.BorderBrush = BrushOf("#C5D7F2");
                secCard.Margin = new Thickness(0);

                var dualGrid = Pair(priCard, secCard, 1, 12);
                dualGrid.Margin = new Thickness(0, 0, 0, 8);
                Body.Children.Add(dualGrid);

                int priRuleCount = node.Apps.Count(a => a.Via == "proxy") + node.Sites.Count(s => s.Via == "proxy");
                int secRuleCount = node.Apps.Count(a => a.Via == "secondary") + node.Sites.Count(s => s.Via == "secondary");
                int dirRuleCount = node.Apps.Count(a => a.Via == "direct") + node.Sites.Count(s => s.Via == "direct");

                var stripRightItems = new List<UIElement>();
                if (isLive)
                {
                    (homeCompatBadge, homeCompatText) = Pill("服务端核对：未核实", Muted, "#EFF4F6");
                    homeCompatBadge.Padding = new Thickness(8, 2, 8, 2);
                    homeCompatText.FontSize = 11.2;
                    stripRightItems.Add(homeCompatBadge);
                    stripRightItems.Add(Gap(6));
                }
                stripRightItems.Add(MiniBadge("异常仅弹窗确认 · 绝不静默切 IP", "#8F5700", "#FFF4DE"));

                var ruleStrip = new Border
                {
                    Background = BrushOf("#F4F8FA"),
                    BorderBrush = BrushOf("#DCE6E8"),
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(10),
                    Padding = new Thickness(12, 6, 12, 6),
                    Margin = new Thickness(0, 0, 0, 10),
                    Child = Apart(
                        Row(
                            MiniBadge($"{priRole} {priRuleCount}", Green, "#E2F4EE"),
                            Gap(7),
                            MiniBadge($"{secRole} {secRuleCount}", "#1E5AA8", "#E7F0FD"),
                            Gap(8),
                            Label($"·  国内与本地网口直连（直连 {dirRuleCount} + geosite-cn）", 12, Muted)),
                        Row([.. stripRightItems]))
                };
                Body.Children.Add(ruleStrip);
            }
            else if (isLive)
            {
                (homeCompatBadge, homeCompatText) = Pill("服务端核对：未核实", Muted, "#EFF4F6");
                homeCompatBadge.Margin = new Thickness(10, 0, 0, 0);
                homeTelemStateText = Label("遥测等待采样", 12, Muted);
                homeTelemUnavailableText = Label("遥测暂不可用（不影响代理通道）", 13, Muted);
                homeClientPoolText = Label("", 13, Ink, true);
                homeCloudBbrText = Label("", 13, Ink, true);
                homeTelemMetaText = Label("", 12, Muted);
                var clientRow = Stack(Label("端侧池", 12, Muted, true), Gap(0, 1), homeClientPoolText);
                var cloudRow = Stack(Label("云侧 BBR", 12, Muted, true), Gap(0, 1), homeCloudBbrText);
                homeCloudRow = cloudRow;
                homeTelemMetricsPanel = Stack(Pair(clientRow, cloudRow, 1, 20), Gap(0, 4), homeTelemMetaText);
                homeTelemMetricsPanel.Visibility = Visibility.Collapsed;
                var telemHeader = Apart(Row(Label("端云分层遥测", 15, Ink, true), homeCompatBadge), homeTelemStateText);
                var telemFoot = Label("出口探活仅校验代理通道可达性；遥测完全解耦，不可用时不中断转发或容灾。", 11.5, Muted);
                homeTelemCard = PanelCard(Stack(telemHeader, Gap(0, 6), homeTelemUnavailableText, homeTelemMetricsPanel, Gap(0, 3), telemFoot), 13, "#FAFDFC");
                homeTelemCard.Padding = new Thickness(16, 11, 16, 10);
                homeTelemCard.BorderBrush = BrushOf("#D4E8E3");
                homeTelemCard.Margin = new Thickness(0, 0, 0, 10);
                Body.Children.Add(homeTelemCard);
            }

            // Compact Network & Passthrough Status Strip (网卡与局域网直通)
            homeNicLineText = Label("", 12.5, Ink);
            homeNicLineText.TextWrapping = TextWrapping.NoWrap;
            homeNicLineText.TextTrimming = TextTrimming.CharacterEllipsis;
            homeDnsLineText = Label("", 12.5, Muted);
            homeDnsLineText.TextWrapping = TextWrapping.NoWrap;
            homeDnsLineText.TextTrimming = TextTrimming.CharacterEllipsis;
            homeDnsLineText.Margin = new Thickness(12, 0, 0, 0);
            homeLanLineText = Label("", 12.5, Muted);
            var nicRefresh = SmallBtn("刷新网卡", () => RefreshHomeNetworkStrip(node));
            nicRefresh.MinHeight = 25;
            nicRefresh.Padding = new Thickness(9, 2, 9, 2);
            nicRefresh.FontSize = 11.5;
            var nicHeader = Apart(Row(Label("网卡与局域网直通", 14, Ink, true), Gap(8), Badge("原生直通", Green, "#E4F4EE")), nicRefresh);
            var nicBody = Stack(
                nicHeader,
                Gap(0, 5),
                Apart(homeNicLineText, homeDnsLineText),
                Gap(0, 2),
                homeLanLineText);
            var nicCard = PanelCard(nicBody, 12, "#F9FCFC", 14);
            nicCard.Padding = new Thickness(16, 10, 16, 10);
            nicCard.BorderBrush = BrushOf("#DCEAEA");
            nicCard.Margin = new Thickness(0, 0, 0, 10);
            Body.Children.Add(nicCard);
            RefreshHomeNetworkStrip(node);

            var ids = nodes.Keys.ToArray();
            var list = Dropdown(ids.Select(i =>
                string.IsNullOrWhiteSpace(nodes[i].ExitRoleLabel)
                    ? nodes[i].Name + "   ·   " + TitleOf(nodes[i].Protocol)
                    : $"{nodes[i].Name}（{nodes[i].ExitRoleLabel.Trim()}）   ·   {TitleOf(nodes[i].Protocol)}"),
                Array.IndexOf(ids, current));
            list.IsEnabled = ids.Length > 1;
            list.ToolTip = isLive ? "点击下拉可直接热切主节点（将自动平滑断开并重连）" : "选择要连接的主节点";
            AutomationProperties.SetName(list, "首页主节点选择");
            AttachWheelSafeComboBox(list);
            list.SelectionChanged += (_, _) =>
            {
                if (preview || list.SelectedIndex < 0 || list.SelectedIndex >= ids.Length) return;
                var chosenId = ids[list.SelectedIndex];
                if (chosenId == current) return;
                if (session != null)
                {
                    if (nodes.TryGetValue(chosenId, out var chosen))
                        RequestSeamlessReconnect(chosenId, $"正在平滑断开并切换至主节点「{chosen.Name}」…", returnPage: 0);
                }
                else
                {
                    current = chosenId;
                    lastDropSnapshot = null;
                    Go(0);
                }
            };
            UIElement nodeHeaderLeft;
            UIElement nodeHeaderRight;
            if (node.HasSubscription)
            {
                var subBadge = MiniBadge("来自专属订阅", Green, "#E2F4EE");
                subBadge.ToolTip = $"上次同步：{MemberDialogs.FormatMemberTime(node.SubscriptionSyncedUtc)}\n来源：{Subscription.MaskUri(node.SubscriptionUri)}";
                nodeHeaderLeft = Row(Label("当前节点", 16, Ink, true), Gap(8), subBadge);
                Button refreshSubBtn = null!;
                refreshSubBtn = Btn("刷新订阅", () => { _ = RefreshSubscriptionAsync(current, node, refreshSubBtn); });
                refreshSubBtn.IsEnabled = !subRefreshing;
                refreshSubBtn.ToolTip = $"同步最新节点配置并保留本地分流规则\n来源：{Subscription.MaskUri(node.SubscriptionUri)}";
                nodeHeaderRight = Row(refreshSubBtn, Gap(8), Btn("编辑", () => Go(1)));
            }
            else
            {
                nodeHeaderLeft = Row(Label("当前节点", 16, Ink, true),
                    Gap(8),
                    isLive ? MiniBadge("支持热选并自动重连", Green, "#E2F4EE") : Gap(0));
                nodeHeaderRight = Btn("编辑", () => Go(1));
            }
            UIElement selectorBlock = list;
            if (node.Protocol == Protocol.AnyTls)
            {
                var secCandidates = nodes
                    .Where(kv => kv.Key != current && kv.Value.Protocol == Protocol.AnyTls)
                    .OrderBy(kv => kv.Value.Name, StringComparer.OrdinalIgnoreCase)
                    .ToArray();
                var secIds = new List<Guid?> { null };
                secIds.AddRange(secCandidates.Select(kv => (Guid?)kv.Key));
                var secItems = secCandidates.Length == 0
                    ? new[] { "不启用（尚无第 2 台 AnyTLS 节点）" }
                    : new[] { "不启用（单出口）" }.Concat(secCandidates.Select(kv =>
                        string.IsNullOrWhiteSpace(kv.Value.ExitRoleLabel)
                            ? $"{kv.Value.Name}  ·  {kv.Value.Host}:{kv.Value.Port}"
                            : $"{kv.Value.Name}（{kv.Value.ExitRoleLabel.Trim()}）  ·  {kv.Value.Host}:{kv.Value.Port}")).ToArray();
                int secIdx = node.SecondaryNodeId is Guid boundSid ? secIds.IndexOf(boundSid) : 0;
                if (secIdx < 0) secIdx = 0;
                var secDrop = Dropdown(secItems, secIdx);
                secDrop.IsEnabled = secCandidates.Length > 0;
                secDrop.ToolTip = isLive
                    ? "支持连接中热选副出口（第二台服务器），选定后将自动平滑断开并重连启用双出口"
                    : "选择第二台 AnyTLS 服务器作为双出口副通道";
                AutomationProperties.SetName(secDrop, "首页副出口热选");
                AttachWheelSafeComboBox(secDrop);
                Guid capturedPrimaryId = current;
                bool secSwitching = false;
                secDrop.SelectionChanged += (_, _) =>
                {
                    if (preview || secSwitching || secDrop.SelectedIndex < 0 || secDrop.SelectedIndex >= secIds.Count) return;
                    var chosenSec = secIds[secDrop.SelectedIndex];
                    if (nodes.TryGetValue(capturedPrimaryId, out var curPri) && curPri.SecondaryNodeId == chosenSec) return;
                    secSwitching = true;
                    _ = During(async () =>
                    {
                        try { await BindSecondaryAndApplyAsync(capturedPrimaryId, chosenSec, applyRoleDefaultIfBlank: false, returnPage: 0); }
                        catch
                        {
                            if (!windowClosed && page == 0) Go(0);
                            throw;
                        }
                        finally { secSwitching = false; }
                    });
                };

                UIElement secControl = secDrop;
                if (secCandidates.Length == 0)
                {
                    var deploySecondBtn = SmallBtn("＋ 部署第二台", OpenNewServerWizard);
                    deploySecondBtn.MinHeight = 36;
                    deploySecondBtn.Padding = new Thickness(11, 4, 11, 4);
                    deploySecondBtn.FontSize = 12.2;
                    deploySecondBtn.ToolTip = isLive
                        ? "无需断开当前连接，直接进入新手向导部署第二台服务器，部署完成后可一键绑定为副出口"
                        : "进入服务器部署向导部署第二台 AnyTLS 服务器";
                    AutomationProperties.SetName(deploySecondBtn, "部署第二台服务器");
                    var rowGrid = new Grid();
                    rowGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                    rowGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
                    rowGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                    Grid.SetColumn(secDrop, 0);
                    Grid.SetColumn(deploySecondBtn, 2);
                    rowGrid.Children.Add(secDrop);
                    rowGrid.Children.Add(deploySecondBtn);
                    secControl = rowGrid;
                }

                selectorBlock = Pair(
                    Stack(Label("主出口节点", 12.2, Muted, true), Gap(0, 4), list),
                    Stack(Label("副出口 · 第二台服务器（热选）", 12.2, Muted, true), Gap(0, 4), secControl),
                    1, 14);
            }
            var summary = Stack(Apart(nodeHeaderLeft, nodeHeaderRight), Gap(0, 10), selectorBlock,
                Divider(), Pair(Stack(Label("默认出口", 13, Muted), Label(node.Default == "proxy" ? "节点" : "直连", 16, Ink, true)),
                    Stack(Label("分流规则", 13, Muted), Label($"{node.Apps.Length} 个应用   ·   {node.Sites.Length} 个网站", 15, Ink, true))));
            if (node.Protocol == Protocol.AnyTls)
            {
                summary.Children.Add(Gap(0, 8));
                string tlsSecurityTag = node.IsReality
                    ? $"AnyTLS · REALITY 防阻断伪装（SNI {node.TlsSni} · 首包分片填充）"
                    : "AnyTLS · TD-TLS-1（证书钉扎 · 首包分片填充）";
                summary.Children.Add(Label($"{tlsSecurityTag}：支持 TCP + UDP 转发与隧道 TLS 853 DNS  ·  空闲会话池 {node.TlsMinIdle}–{node.TlsMaxIdle}（超时 {node.TlsIdleTimeoutSec}s）", 13, Muted));
            }
            if (Validation.PrivateDnsGatewayWarning(node) is { } dnsHint)
            {
                summary.Children.Add(Gap(0, 8));
                summary.Children.Add(Label("DNS 提示：" + dnsHint, 13, Warning));
            }
            if (node.BackupNodeId is { } bid && nodes.TryGetValue(bid, out var backupNode))
            {
                summary.Children.Add(Gap(0, 8));
                string failoverText = node.AutoFailover
                    ? "自动容灾：开启（异常自动切备，有界回切）"
                    : "仅手动切换（自动容灾已关闭，绝不静默切回）";
                summary.Children.Add(Label($"备用容灾：{backupNode.Name} · {TitleOf(backupNode.Protocol)}  ·  {failoverText}", 13, Muted));
                summary.Children.Add(Gap(0, 3));
                summary.Children.Add(Label("策略锁定：切换通道时严格沿用当前主节点的默认出口、应用规则与网站规则。", 12, Muted));
                if (!node.PolicyEquals(backupNode))
                {
                    summary.Children.Add(Gap(0, 3));
                    summary.Children.Add(Label("注意：备用节点已保存的独立分流规则与主节点不一致，会话切换后将保持主节点锁定策略。", 12, Warning));
                }
            }
            Body.Children.Add(PanelCard(summary, 18));
            if (!isLive)
            {
                AddActions(Buttons, Btn("脱敏诊断报告", ShowDiagnosticPreview));
                AddActions(Buttons, ActionButton(secondary != null ? "检测双出口" : "测试出口", () => CheckEgress(node)), ActionButton("连接", () => Connect(node), true));
                Body.Children.Add(Label(secondary != null ? "检测双出口将依次测试主/副两个 AnyTLS 通道，不接管本机网络。" : "测试出口只建立测试通道。连接后将接管本机流量。", 13, Muted));
            }
            else
            {
                homeProbeBtn = ActionButton(secondary != null ? "检测双出口" : "立即复查", RunManualProbe);
                homeSwitchBtn = ActionButton("切换备用", RunSwitchLane);
                homeSwitchBtn.Visibility = Visibility.Collapsed;
                AddActions(Buttons, Btn("脱敏诊断报告", ShowDiagnosticPreview), homeProbeBtn, homeSwitchBtn, Btn("断开", () => session?.Stop(), true));
            }
        }
        UpdateHomeLive();
        string text = damaged > 0 ? $"{damaged} 个节点无法解密，原文件已保留。" : isLive ?
            status + "   ·   关闭窗口后继续在托盘运行；支持热改规则、热选主/副出口及不断连部署第二台服务器。" : node != null ? "尚未接管本机网络。" : "可直接拖入 tls-nodes.json、.conf 或同版组件。保存时自动准备内核。";
        Say(text, damaged > 0);
    }
    void RefreshHomeNetworkStrip(Node node)
    {
        if (homeNicLineText == null || homeLanLineText == null || homeDnsLineText == null) return;
        string FormatDnsLine(string directDns)
        {
            if (node.Protocol is Protocol.AnyTls or Protocol.Tcp)
                return string.IsNullOrWhiteSpace(directDns)
                    ? "隧道 DNS：隧道内 TLS 853 (1.1.1.1)"
                    : $"隧道 DNS：隧道内 TLS 853 (1.1.1.1) · 国内直连分流 ({directDns})";
            if (string.IsNullOrWhiteSpace(directDns))
                return string.IsNullOrWhiteSpace(node.DNS)
                    ? "隧道 DNS：隧道内 TCP 53"
                    : $"隧道 DNS：隧道内 TCP 53 ({node.DNS})";
            string wgDns = string.IsNullOrWhiteSpace(node.DNS) ? "隧道内 TCP 53" : node.DNS;
            return $"隧道 DNS：{wgDns} · 国内直连分流 ({directDns})";
        }
        string FormatDnsTooltip(string dnsText, string directDns)
        {
            if (string.IsNullOrWhiteSpace(directDns))
                return dnsText + Environment.NewLine + "未检测到可用物理直连 DNS，所有域名均严格经加密隧道 DNS 解析，零 DNS 泄露。";
            return dnsText + Environment.NewLine + $"内置离线 geosite-cn 国内域名及常用云/静态资源 CDN 通过本地 {directDns} 直连解析；海外 AI/开发及未知域名仍严格保留在加密隧道 DNS 内，零 DNS 泄露。";
        }

        if (preview)
        {
            string dnsText = FormatDnsLine(previewDirectDns ?? "");
            homeDnsLineText.Text = dnsText;
            homeDnsLineText.ToolTip = FormatDnsTooltip(dnsText, previewDirectDns ?? "");
            homeNicLineText.Text = "主上网口：以太网 (192.0.2.10)";
            homeLanLineText.Text = "局域网 / 调试口直通：以太网 3 (192.168.50.0/24) · 原生直通  ·  私有网段 (10/8, 172.16/12, 192.168/16) 原生直通";
            return;
        }
        string fallbackDns = FormatDnsLine("");
        homeDnsLineText.Text = fallbackDns;
        homeDnsLineText.ToolTip = FormatDnsTooltip(fallbackDns, "");
        try
        {
            var uplinks = Adapter.List();
            Adapter? selectedNic = null;
            if (!string.IsNullOrEmpty(node.InterfaceId))
                selectedNic = uplinks.FirstOrDefault(a => a.Id == node.InterfaceId || a.Id + "|" + a.Source == node.InterfaceId);
            else if (uplinks.Length == 1)
                selectedNic = uplinks[0];

            string directDns = selectedNic?.DirectDns ?? "";
            string dnsText = FormatDnsLine(directDns);
            homeDnsLineText.Text = dnsText;
            homeDnsLineText.ToolTip = FormatDnsTooltip(dnsText, directDns);

            homeNicLineText.Text = selectedNic != null
                ? $"主上网口：{selectedNic.Name} ({selectedNic.Source})"
                : uplinks.Length > 1
                    ? $"主上网口：检测到 {uplinks.Length} 个上网网卡（请在节点设置中明确指定）"
                    : "主上网口：未检测到可用 IPv4 默认网关网卡";

            var lanSegs = Adapter.ListLanSegments(selectedNic?.Id);
            if (lanSegs.Length > 0)
            {
                var shown = lanSegs.Take(2).Select(s => $"{s.AdapterName} ({s.SubnetCidr}) · 原生直通");
                string extra = lanSegs.Length > 2 ? $"  等 {lanSegs.Length} 个网段" : "";
                homeLanLineText.Text = "局域网 / 调试口直通：" + string.Join("  ·  ", shown) + extra;
                homeLanLineText.ToolTip = string.Join(Environment.NewLine, lanSegs.Select(s => $"{s.AdapterName}  {s.IpAddress}  ({s.SubnetCidr})"));
            }
            else
            {
                homeLanLineText.Text = "局域网 / 调试口直通：私有网段 (10/8, 172.16/12, 192.168/16) 原生直通";
                homeLanLineText.ToolTip = null;
            }
        }
        catch
        {
            homeNicLineText.Text = "主上网口：正在读取网卡信息";
            homeLanLineText.Text = "局域网 / 调试口直通：私有网段 (10/8, 172.16/12, 192.168/16) 原生直通";
        }
    }
    void UpdateHomeLive()
    {
        if (page != 0 || homeStatusBadge == null || homeStatusText == null) return;
        bool active = session != null || (preview && previewConnected);
        var snap = session != null ? currentSnapshot : (preview ? previewSnapshot : null);
        var telem = session != null ? currentTelemetry : (preview ? previewTelemetry : null);
        bool faultDrop = IsFaultDrop(snap);
        bool alerting = active && TrayAlertGate.IsAlerting(snap);

        string badgeColor = !active ? Muted : faultDrop ? "#AA3B2C" : alerting ? Warning : Green;
        string badgeBg = !active ? "#FFFFFF" : faultDrop ? "#FFE8E3" : alerting ? "#FFF2DA" : "#FFFFFF";
        homeStatusText.Text = Selected == null ? "首次设置" : faultDrop ? "意外断连（0 存活通道）" : status;
        homeStatusText.Foreground = BrushOf(badgeColor);
        homeStatusBadge.Background = BrushOf(badgeBg);

        if (homeFaultBanner != null && homeFaultTitle != null && homeFaultDetail != null)
        {
            if (faultDrop)
            {
                homeFaultTitle.Text = "连接异常中断（FAULT · 0 存活通道）";
                homeFaultDetail.Text = string.IsNullOrWhiteSpace(snap?.Detail)
                    ? "通道切换或恢复未能验证通过，当前已确认 0 个存活代理内核（Connected = false）。"
                    : snap.Detail;
                homeFaultBanner.Visibility = Visibility.Visible;
            }
            else if (!active && lastDropSnapshot != null)
            {
                homeFaultTitle.Text = "上次会话意外中断（FAULT · 0 存活通道）";
                homeFaultDetail.Text = "上次连接已结束且确认无残留接管（Connected = false）。可点击右侧预览本地脱敏诊断报告。";
                homeFaultBanner.Visibility = Visibility.Visible;
            }
            else
            {
                homeFaultBanner.Visibility = Visibility.Collapsed;
            }
        }

        if (homeLaneBadge != null && homeLaneText != null)
        {
            string lane = active && !faultDrop ? LaneLabel(snap?.Lane) : "";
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
            if (active && !faultDrop && snap != null && snap.LatencyMs >= 0)
            {
                homeLatencyText.Text = $"{snap.LatencyMs} ms";
                homeLatencyBadge.Visibility = Visibility.Visible;
            }
            else homeLatencyBadge.Visibility = Visibility.Collapsed;
        }
        if (homeDetailText != null && Selected is { } node)
        {
            string baseLine = node.Protocol == Protocol.AnyTls
                ? (node.IsReality
                    ? $"{TitleOf(node.Protocol)}  ·  REALITY  ·  BBR 会话池    {node.Host}  ·  {node.Port}"
                    : $"{TitleOf(node.Protocol)}  ·  BBR 会话池    {node.Host}  ·  {node.Port}")
                : $"{TitleOf(node.Protocol)}    {node.Host}  ·  {node.Port}";
            homeDetailText.Text = active && snap != null && !string.IsNullOrWhiteSpace(snap.Detail)
                ? $"{baseLine}    ·    {snap.Detail}"
                : baseLine;
        }
        if (homeProbeBtn != null)
            homeProbeBtn.IsEnabled = active && !faultDrop && !liveActionBusy && !closing;
        if (homeSwitchBtn != null)
        {
            bool canSwitch = active && !faultDrop && snap?.CanSwitchLane == true;
            homeSwitchBtn.Visibility = canSwitch ? Visibility.Visible : Visibility.Collapsed;
            homeSwitchBtn.IsEnabled = canSwitch && !liveActionBusy && !closing;
            homeSwitchBtn.Content = IsBackupLane(snap?.Lane) ? "切回主通道" : "切换备用";
        }

        // In-place live throughput sparkline update (zero flicker).
        if (homeDownRateText != null && homeUpRateText != null && homePeakRateText != null && homeRateHintText != null)
        {
            if (active && !faultDrop)
            {
                homeDownRateText.Text = $"↓ {FormatMbps(throughput.CurrentDownMbps)} Mbps";
                homeUpRateText.Text = $"↑ {FormatMbps(throughput.CurrentUpMbps)} Mbps";
                homePeakRateText.Text = throughput.Count > 0
                    ? $"近 60 次采样峰值   ↓ {FormatMbps(throughput.PeakDownMbps)}   ·   ↑ {FormatMbps(throughput.PeakUpMbps)} Mbps"
                    : "近 60 次采样窗口  ·  等待流量计数";
                homeRateHintText.Text = throughput.Count > 0
                    ? $"隧道实时吞吐（{throughput.Count}/{ThroughputSeries.Capacity} 采样）"
                    : "已连接，等待下一帧流量采样…";
            }
            else
            {
                homeDownRateText.Text = "↓ 0.00 Mbps";
                homeUpRateText.Text = "↑ 0.00 Mbps";
                homePeakRateText.Text = "近 60 次采样  ·  Mbps";
                homeRateHintText.Text = "连接后实时显示隧道吞吐曲线";
            }
            homeSparkline?.Refresh();
        }

        // In-place Dual-Exit Telemetry Cards update (0.9.6, zero flicker).
        if (homeDualPriStateBadge != null && homeDualPriStateText != null &&
            homeDualPriPoolText != null && homeDualPriBbrText != null &&
            homeDualSecStateBadge != null && homeDualSecStateText != null &&
            homeDualSecPoolText != null && homeDualSecBbrText != null &&
            Selected is { } dualPriNode && ResolveSecondary(current, dualPriNode) is { } dualSecNode)
        {
            var effectiveTelem = telem ?? snap?.Telemetry;
            var tsnap = effectiveTelem?.Available == true ? effectiveTelem.Snapshot : null;

            if (homeCompatBadge != null && homeCompatText != null && homeTelemCard == null)
            {
                var compat = effectiveTelem?.CompatState ?? snap?.ServerCompat ?? ServerCompatState.Unverified;
                homeCompatText.Text = "服务端核对：" + XingzhouContract.CompatLabel(compat);
                homeCompatText.Foreground = BrushOf(compat switch { ServerCompatState.Matched => Green, ServerCompatState.Mismatch => Warning, _ => Muted });
                homeCompatBadge.Background = BrushOf(compat switch { ServerCompatState.Matched => "#E2F4EE", ServerCompatState.Mismatch => "#FFF2DA", _ => "#EFF4F6" });
            }

            if (active && !faultDrop)
            {
                string priState = snap?.State ?? "STARTING";
                bool priOk = priState == "VERIFIED";
                string priLat = snap != null && snap.LatencyMs >= 0 ? $" · {snap.LatencyMs} ms" : "";
                homeDualPriStateText.Text = priOk ? $"VERIFIED{priLat}" : priState;
                homeDualPriStateText.Foreground = BrushOf(priOk ? Green : Warning);
                homeDualPriStateBadge.Background = BrushOf(priOk ? "#E2F4EE" : "#FFF2DA");

                if (tsnap?.Tls is { Configured: true } ptls)
                {
                    homeDualPriPoolText.Text = FormattableString.Invariant(
                        $"池：活跃 {ptls.ActiveStreams} · 空闲 {ptls.IdleSessions} · 命中 {ptls.PoolHits} · RTT {ptls.LastRttMs:F1} ms");
                    homeDualPriBbrText.Text = ptls.ServerTelemOk
                        ? FormattableString.Invariant($"云侧 BBR：{(string.IsNullOrWhiteSpace(ptls.SrvCc) ? "bbr" : ptls.SrvCc)} · RTT {ptls.SrvRttMs:F1} ms · 重传 {ptls.SrvRetransPct:F1}%")
                        : "云侧 BBR：等待回传（不影响数据转发）";
                }
                else
                {
                    homeDualPriPoolText.Text = "会话池：等待遥测采样（不影响代理转发）";
                    homeDualPriBbrText.Text = $"空闲池 {dualPriNode.TlsMinIdle}–{dualPriNode.TlsMaxIdle} · 隧道 TLS 853 DNS";
                }

                string secHealth = tsnap?.SecondaryHealth is { Length: > 0 } sh
                    ? sh
                    : (tsnap?.SecondaryTls?.Ready == true ? "VERIFIED" : "探测中");
                bool secOk = secHealth == "VERIFIED";
                string secLat = tsnap?.SecondaryLatencyMs is >= 0
                    ? $" · {tsnap.SecondaryLatencyMs.Value} ms"
                    : (tsnap?.SecondaryTls is { LastRttMs: > 0 } stRtt ? FormattableString.Invariant($" · {stRtt.LastRttMs:F0} ms") : "");
                homeDualSecStateText.Text = secOk ? $"VERIFIED{secLat}" : secHealth;
                homeDualSecStateText.Foreground = BrushOf(secOk ? "#1E5AA8" : secHealth == "探测中" ? Muted : Warning);
                homeDualSecStateBadge.Background = BrushOf(secOk ? "#E7F0FD" : secHealth == "探测中" ? "#EFF4F6" : "#FFF2DA");

                if (tsnap?.SecondaryTls is { Configured: true } stls)
                {
                    homeDualSecPoolText.Text = FormattableString.Invariant(
                        $"池：活跃 {stls.ActiveStreams} · 空闲 {stls.IdleSessions} · 命中 {stls.PoolHits} · RTT {stls.LastRttMs:F1} ms");
                    homeDualSecBbrText.Text = stls.ServerTelemOk
                        ? FormattableString.Invariant($"云侧 BBR：{(string.IsNullOrWhiteSpace(stls.SrvCc) ? "bbr" : stls.SrvCc)} · RTT {stls.SrvRttMs:F1} ms · 重传 {stls.SrvRetransPct:F1}%")
                        : "云侧 BBR：等待回传（不影响数据转发）";
                }
                else
                {
                    homeDualSecPoolText.Text = "副出口会话池：等待遥测采样（不影响分流转发）";
                    homeDualSecBbrText.Text = $"空闲池 {dualSecNode.TlsMinIdle}–{dualSecNode.TlsMaxIdle} · 独立 TLS 853 DNS";
                }
            }
            else
            {
                homeDualPriStateText.Text = "待连接";
                homeDualPriStateText.Foreground = BrushOf(Muted);
                homeDualPriStateBadge.Background = BrushOf("#EFF4F6");
                homeDualPriPoolText.Text = $"空闲会话池 {dualPriNode.TlsMinIdle}–{dualPriNode.TlsMaxIdle}  ·  隧道 TLS 853 DNS";
                homeDualPriBbrText.Text = "核心默认与 AI/开发域名优先通道";

                homeDualSecStateText.Text = "已就绪";
                homeDualSecStateText.Foreground = BrushOf("#1E5AA8");
                homeDualSecStateBadge.Background = BrushOf("#E7F0FD");
                homeDualSecPoolText.Text = $"空闲会话池 {dualSecNode.TlsMinIdle}–{dualSecNode.TlsMaxIdle}  ·  独立 TLS 853 DNS";
                homeDualSecBbrText.Text = "大流量视频 / 下载并行分流通道";
            }
        }

        // In-place layered telemetry strip update (zero visual tree rebuild / zero flicker).
        if (homeTelemCard != null && homeCompatBadge != null && homeCompatText != null &&
            homeTelemStateText != null && homeTelemUnavailableText != null && homeTelemMetricsPanel != null &&
            homeClientPoolText != null && homeCloudBbrText != null && homeTelemMetaText != null && homeCloudRow != null)
        {
            var effectiveTelem = telem ?? snap?.Telemetry;
            var compat = effectiveTelem?.CompatState ?? snap?.ServerCompat ?? ServerCompatState.Unverified;
            string compatColor = compat switch
            {
                ServerCompatState.Matched => Green,
                ServerCompatState.Mismatch => Warning,
                _ => Muted
            };
            string compatBg = compat switch
            {
                ServerCompatState.Matched => "#E2F4EE",
                ServerCompatState.Mismatch => "#FFF2DA",
                _ => "#EFF4F6"
            };
            homeCompatText.Text = "服务端核对：" + XingzhouContract.CompatLabel(compat);
            homeCompatText.Foreground = BrushOf(compatColor);
            homeCompatBadge.Background = BrushOf(compatBg);
            homeCompatBadge.ToolTip = compat switch
            {
                ServerCompatState.Matched => "服务端版本满足最低要求。",
                ServerCompatState.Mismatch => "服务端版本低于最低要求，请按需升级，不会自动覆盖现有部署。",
                _ => "未核实（Unverified）：尚未收到服务端版本信息，绝不触发卸载或重装。"
            };

            if (effectiveTelem is { Available: true, Snapshot: { } tsnap })
            {
                homeTelemStateText.Text = string.IsNullOrWhiteSpace(effectiveTelem.LastSuccessAt)
                    ? $"遥测在线 · 运行 {tsnap.UptimeS}s"
                    : $"已采样 {effectiveTelem.LastSuccessAt} · 运行 {tsnap.UptimeS}s";
                homeTelemStateText.Foreground = BrushOf(Green);
                homeTelemUnavailableText.Visibility = Visibility.Collapsed;
                homeTelemMetricsPanel.Visibility = Visibility.Visible;

                if (tsnap.Tls is { Configured: true } tls)
                {
                    homeClientPoolText.Text = FormattableString.Invariant(
                        $"活跃流 {tls.ActiveStreams}  ·  空闲 {tls.IdleSessions}  ·  命中 {tls.PoolHits}  ·  RTT {tls.LastRttMs:F1} ms");
                    homeCloudRow.Visibility = Visibility.Visible;
                    if (tls.ServerTelemOk)
                    {
                        string cc = string.IsNullOrWhiteSpace(tls.SrvCc) ? "—" : tls.SrvCc;
                        homeCloudBbrText.Text = FormattableString.Invariant(
                            $"{cc}  ·  RTT {tls.SrvRttMs:F1}/{tls.SrvMinRttMs:F1} ms  ·  cwnd {tls.SrvCwnd}  ·  重传 {tls.SrvRetransPct:F1}%");
                    }
                    else
                    {
                        homeCloudBbrText.Text = "等待云侧 BBR 遥测回传（不影响数据转发）";
                    }
                    string rev = string.IsNullOrWhiteSpace(tls.ServerRev) ? "未上报" : tls.ServerRev;
                    homeTelemMetaText.Text = $"服务端版本 {rev}   ·   活跃连接 {tsnap.ActiveConns}   ·   上行 {FormatBytesShort(tsnap.TotalUpBytes)}   ·   下行 {FormatBytesShort(tsnap.TotalDownBytes)}";
                }
                else
                {
                    homeClientPoolText.Text = $"活跃连接 {tsnap.ActiveConns}  ·  已关闭 {tsnap.ClosedConns}  ·  上行 {FormatBytesShort(tsnap.TotalUpBytes)}  ·  下行 {FormatBytesShort(tsnap.TotalDownBytes)}";
                    homeCloudRow.Visibility = Visibility.Collapsed;
                    homeTelemMetaText.Text = "当前协议无云侧 BBR 遥测；端侧计数与代理转发完全解耦。";
                }
            }
            else
            {
                homeTelemStateText.Text = "遥测暂不可用";
                homeTelemStateText.Foreground = BrushOf(Muted);
                homeTelemUnavailableText.Text = "遥测暂不可用（不影响代理通道）";
                homeTelemUnavailableText.Visibility = Visibility.Visible;
                homeTelemMetricsPanel.Visibility = Visibility.Collapsed;
            }
        }
    }
    void CheckAndShowTrayAlert(SessionSnapshot snap)
    {
        if (preview || tray == null || closing || sessionEnding || windowClosed) return;
        if (!TrayAlertGate.ShouldShow(snap, Environment.TickCount64, ref trayAlertState)) return;
        string tip = IsFaultDrop(snap)
            ? (string.IsNullOrWhiteSpace(snap.Detail) ? "连接意外中断（FAULT · 0 存活通道），请检查网络或重新连接。" : snap.Detail)
            : (string.IsNullOrWhiteSpace(snap.Detail) ? $"{status}，请检查网络出口或切换备用通道。" : $"{status}：{snap.Detail}");
        tray.ShowBalloonTip(5000, IsFaultDrop(snap) ? "行舟 Connect · 意外断连" : "行舟 Connect · 连接异常", tip, Forms.ToolTipIcon.Warning);
    }
    void ObservePrimaryExitAlert(Session active, SessionSnapshot snap)
    {
        if (preview || closing || sessionEnding || windowClosed || session != active) return;
        if (activeSecondaryId is not Guid secId || activeSecondaryNode is not { } secNode || activePrimaryNode is not { } priNode)
            return;
        if (!primaryExitAlertGate.Observe(snap.State, Environment.TickCount64, hasSecondaryExit: true))
            return;
        if (primaryAlertDialogOpen) return;
        Dispatcher.BeginInvoke(() => ShowPrimaryExitAnomalyDialog(active, priNode, secId, secNode, snap.State));
    }
    void ShowPrimaryExitAnomalyDialog(Session active, Node priNode, Guid secId, Node secNode, string primaryState)
    {
        if (primaryAlertDialogOpen || windowClosed || closing || sessionEnding || session != active) return;
        primaryAlertDialogOpen = true;
        bool switchRequested = false;
        try
        {
            var tsnap = currentTelemetry?.Snapshot ?? currentSnapshot?.Telemetry?.Snapshot;
            string secHealth = !string.IsNullOrWhiteSpace(tsnap?.SecondaryHealth)
                ? tsnap.SecondaryHealth!
                : (tsnap?.SecondaryTls?.Ready == true ? "VERIFIED" : "待探活");
            string secLat = tsnap?.SecondaryLatencyMs is >= 0
                ? $"{tsnap.SecondaryLatencyMs.Value} ms"
                : (tsnap?.SecondaryTls is { LastRttMs: > 0 } st ? FormattableString.Invariant($"{st.LastRttMs:F0} ms") : "—");
            string secStateText = secHealth == "VERIFIED"
                ? $"正常可用（VERIFIED · {secLat}）"
                : $"{secHealth}（{secLat}）";

            var dlg = new Window
            {
                Title = "主出口异常检测 · 请确认是否切换",
                Width = 540,
                MinWidth = 480,
                SizeToContent = SizeToContent.Height,
                ResizeMode = ResizeMode.NoResize,
                WindowStartupLocation = IsVisible ? WindowStartupLocation.CenterOwner : WindowStartupLocation.CenterScreen,
                Background = BrushOf("#F5F8F9"),
                FontFamily = FontFamily,
                Icon = Icon,
                ShowInTaskbar = !IsVisible
            };
            if (IsVisible) dlg.Owner = this;

            var header = Apart(
                Label("主出口连续探活异常", 16.5, "#AA3B2C", true),
                Badge("绝不自动切换出口 IP", "#8F5700", "#FFF4DE"));

            string priFaultText = primaryState == "PORT_BLOCKED"
                ? $"端口疑似阻断（PORT_BLOCKED，物理直连 {priNode.Host}:{priNode.Port} 超时）"
                : primaryState;
            var priText = Label(
                $"主出口「{priNode.Name}（{priNode.PrimaryExitLabel}）」连续探活异常（{priFaultText}），内核已尝试自动清池自愈但仍未恢复。",
                13.2, Ink);
            priText.Margin = new Thickness(0, 8, 0, 0);

            var secBox = new Border
            {
                Background = BrushOf("#F3F7FD"),
                BorderBrush = BrushOf("#C5D7F2"),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(9),
                Padding = new Thickness(12, 8, 12, 8),
                Margin = new Thickness(0, 10, 0, 10),
                Child = Label($"副出口「{secNode.Name}（{Node.SecondaryExitLabelOf(secNode)}）」实时状态：{secStateText}", 12.8, "#1E5AA8", true)
            };

            var guaranteeBox = new Border
            {
                Background = BrushOf("#FFF8EC"),
                BorderBrush = BrushOf("#F0D6A8"),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(9),
                Padding = new Thickness(12, 8, 12, 8),
                Child = Label("为防止跨区/机房 IP 跳变触发平台风控，行舟绝不会擅自自动切换出口 IP。您可以保持等待恢复，或手动确认切换。", 12.4, "#8F5700")
            };

            var card = PanelCard(Stack(header, priText, secBox, guaranteeBox), 16, "#FFFFFF", 13);
            card.Margin = new Thickness(0, 0, 0, 14);

            var switchBtn = Btn("手动切换至副出口", () =>
            {
                switchRequested = true;
                dlg.DialogResult = true;
                dlg.Close();
            });
            switchBtn.Foreground = BrushOf("#1E5AA8");
            switchBtn.BorderBrush = BrushOf("#B4CCF2");

            var keepBtn = Btn("保持主出口等待恢复", () => dlg.Close(), primary: true);
            keepBtn.IsDefault = true;
            keepBtn.IsCancel = true;

            var foot = Row();
            foot.HorizontalAlignment = HorizontalAlignment.Right;
            AddActions(foot, switchBtn, keepBtn);

            dlg.Content = new Border
            {
                Padding = new Thickness(18),
                Child = Stack(card, foot)
            };
            dlg.ShowDialog();
        }
        finally
        {
            primaryAlertDialogOpen = false;
        }

        if (switchRequested && session == active && !closing && !sessionEnding && !windowClosed && nodes.ContainsKey(secId))
        {
            RequestSeamlessReconnect(secId, $"已确认手动切换：正在安全断开当前双出口会话并连接至「{secNode.Name}」…", returnPage: 0);
        }
    }
    void OnDegradedAlertTick()
    {
        if (closing || sessionEnding || windowClosed || preview || session == null || currentSnapshot == null)
        {
            degradedAlertTimer?.Stop();
            return;
        }
        bool dualUnhealthy = activeSecondaryId != null &&
            currentSnapshot.State is not ("VERIFIED" or "DISCONNECTED" or "STARTED" or "STARTING" or "RECHECKING");
        if (!TrayAlertGate.IsAlerting(currentSnapshot) && !dualUnhealthy)
        {
            degradedAlertTimer?.Stop();
            return;
        }
        CheckAndShowTrayAlert(currentSnapshot);
        if (dualUnhealthy)
            ObservePrimaryExitAlert(session, currentSnapshot);
    }
    void ApplySnapshot(Session active, SessionSnapshot snap)
    {
        if (windowClosed || session != active) return;
        currentSnapshot = snap;
        if (snap.Telemetry != null && (currentTelemetry == null || snap.Telemetry.Available))
            currentTelemetry = snap.Telemetry;
        bool dropped = IsFaultDrop(snap);
        if (dropped)
        {
            lastDropSnapshot = snap;
            status = "意外断连（0 存活通道）";
            sessionConnected = false;
        }
        else
        {
            status = string.IsNullOrWhiteSpace(snap.DisplayText) ? "已连接" : snap.DisplayText;
            sessionConnected = snap.Connected;
        }
        if (!sessionConnected) ClosePendingAsk();
        CheckAndShowTrayAlert(snap);
        ObservePrimaryExitAlert(active, snap);
        if (degradedAlertTimer != null)
        {
            bool dualUnhealthy = activeSecondaryId != null &&
                snap.State is not ("VERIFIED" or "DISCONNECTED" or "STARTED" or "STARTING" or "RECHECKING");
            if (TrayAlertGate.IsAlerting(snap) || dualUnhealthy) degradedAlertTimer.Start();
            else degradedAlertTimer.Stop();
        }
        UpdateTray();
        if (page == 0) UpdateHomeLive();
        if (page == 2) ruleSyncLiveState?.Invoke();
        _ = bridge?.Sync();
    }
    void ApplyTelemetry(Session active, TelemetryView view)
    {
        if (windowClosed || session != active) return;
        currentTelemetry = view;
        if (view is { Available: true, Snapshot: { } tsnap })
            throughput.RecordSnapshot(tsnap);
        if (page == 0) UpdateHomeLive();
    }
    async Task RunManualProbe()
    {
        var active = session;
        if (active == null || liveActionBusy || closing) return;
        bool isDual = activeSecondaryNode != null;
        liveActionBusy = true;
        UpdateHomeLive();
        Say(isDual ? "正在立即检测主/副双出口连通性…" : "正在立即复查当前通道…");
        try
        {
            await active.RequestProbe();
            Say(isDual ? "已发起主/副双出口实时检测。" : "已发起通道复查。");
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
            Say(target == "backup" ? "已请求切换到备用通道（沿用主节点锁定策略）。" : "已请求切回主通道。");
        }
        catch (Exception ex) { Say(Message(ex), true); }
        finally
        {
            liveActionBusy = false;
            UpdateHomeLive();
        }
    }
    string BuildVerifiedDiagnosticReport()
    {
        Node? primary = Selected;
        Node? backup = primary?.BackupNodeId is { } bid && nodes.TryGetValue(bid, out var b) ? b : null;
        Node? secondary = ResolveSecondary(current, primary);
        var snap = session != null ? currentSnapshot : (preview ? previewSnapshot : lastDropSnapshot);
        var telem = session != null ? currentTelemetry : (preview ? previewTelemetry : null);
        string report = DiagnosticReport.BuildRedactedReport(primary, backup, snap, telem, journal, secondary);
        DiagnosticReport.AssertRedacted(report, primary, backup, secondary: secondary);
        return report;
    }
    static UIElement BuildDiagnosticPreviewPanel(string report, Action? onCopy, Action? onSave, Action? onExportJournal, Action? onClose)
    {
        var notice = PanelCard(Stack(
            Row(Badge("仅本地预览 · 绝不自动上传"), Gap(10), Label("已通过零敏感信息自检", 13, Green, true)),
            Gap(0, 8),
            Label("已脱敏移除全部 IPv4、域名、SNI、私钥、PSK、证书指纹、可执行文件名与本地路径，仅保留版本、三态核对、规则计数、分层遥测与白名单日志。", 13, Muted)),
            16, "#F0F8F6", 12);
        notice.BorderBrush = BrushOf("#CEE9DF");
        var box = new TextBox
        {
            Text = report,
            IsReadOnly = true,
            AcceptsReturn = true,
            TextWrapping = TextWrapping.Wrap,
            VerticalContentAlignment = VerticalAlignment.Top,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            FontFamily = new FontFamily("Consolas, Microsoft YaHei UI"),
            FontSize = 12.5,
            Padding = new Thickness(12, 10, 12, 10),
            Background = BrushOf("#F7FAFB"),
            Height = onClose == null ? 365 : 370
        };
        if (onClose == null)
        {
            return Stack(notice, PanelCard(box, 12));
        }
        var actions = Row();
        actions.HorizontalAlignment = HorizontalAlignment.Right;
        if (onExportJournal != null) AddActions(actions, Btn("导出健康日志", onExportJournal));
        if (onSave != null) AddActions(actions, Btn("保存到本地…", onSave));
        if (onCopy != null) AddActions(actions, Btn("复制报告", onCopy, true));
        AddActions(actions, Btn("关闭", onClose));
        return Stack(notice, PanelCard(box, 12), actions);
    }
    void ShowDiagnosticPreview() => Try(() =>
    {
        string report = BuildVerifiedDiagnosticReport();
        var dlg = new Window
        {
            Title = "脱敏诊断报告预览 · 行舟 Connect",
            Owner = this,
            Width = 760,
            Height = 610,
            MinWidth = 640,
            MinHeight = 520,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Background = BrushOf("#F5F8F9"),
            FontFamily = FontFamily,
            Icon = Icon
        };
        var content = BuildDiagnosticPreviewPanel(
            report,
            onCopy: () => Try(() => { Clipboard.SetText(report); Say("已复制脱敏诊断报告到剪贴板。"); }),
            onSave: () => Try(() =>
            {
                string stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
                string? dest = SaveFile("保存脱敏诊断报告", "Markdown 报告 (*.md)|*.md|文本文件 (*.txt)|*.txt", $"xingzhou-diagnostic-{stamp}.md", storage.LogsFolder);
                if (dest == null) return;
                File.WriteAllText(dest, report, new UTF8Encoding(false));
                Say("脱敏诊断报告已保存：" + dest);
            }),
            onExportJournal: () => Try(() =>
            {
                string saved = journal.ExportSummary();
                Say("白名单健康摘要已导出：" + saved);
            }),
            onClose: () => dlg.Close());
        var root = new ScrollViewer { Content = content, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Padding = new Thickness(20) };
        dlg.Content = root;
        dlg.ShowDialog();
    });
    async Task CheckEgress(Node n) => await During(async () =>
    {
        Node? secondary = ResolveSecondary(current, n);
        if (secondary == null)
        {
            Say("正在通过所选节点验证 TLS 出口…");
            var result = await Task.Run(async () =>
            {
                parts.Prepare(n.Mode);
                var probe = await engine.CheckDetailed(n, true, CancellationToken.None);
                try { journal.Record("probe", "primary", n.Mode, probe.State, probe.LatencyMs, probe.Verified ? "egress_ok" : "egress_fail"); } catch { }
                return probe;
            });
            string summary = Engine.SummarizeProbe(result.State, result.LatencyMs, n);
            Say(summary, !result.Verified);
            return;
        }

        Say($"正在依次检测双出口：主出口「{n.PrimaryExitLabel}」与副出口「{Node.SecondaryExitLabelOf(secondary)}」…");
        var (priProbe, secProbe) = await Task.Run(async () =>
        {
            parts.Prepare(n.Mode);
            var p = await engine.CheckDetailed(n, true, CancellationToken.None);
            try { journal.Record("probe", "primary", n.Mode, p.State, p.LatencyMs, p.Verified ? "egress_ok" : "egress_fail"); } catch { }
            var s = await engine.CheckDetailed(secondary, true, CancellationToken.None);
            try { journal.Record("probe", "secondary", secondary.Mode, s.State, s.LatencyMs, s.Verified ? "egress_ok" : "egress_fail"); } catch { }
            return (p, s);
        });
        static string Brief(ProbeResult r) => r.Verified
            ? (r.LatencyMs >= 0 ? $"通过 ({r.LatencyMs} ms)" : "通过")
            : r.State == "PORT_BLOCKED"
                ? "端口疑似阻断 (PORT_BLOCKED)"
                : r.State;
        Say($"主出口「{n.PrimaryExitLabel}」：{Brief(priProbe)}    ·    副出口「{Node.SecondaryExitLabelOf(secondary)}」：{Brief(secProbe)}",
            !priProbe.Verified || !secProbe.Verified);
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
        Node? secondary = ResolveSecondary(current, n);
        Guid? secondaryId = secondary != null ? n.SecondaryNodeId : null;
        if (secondary != null && secondaryId is Guid sid)
        {
            try { Validation.CheckSecondary(current, n, sid, secondary); }
            catch (Exception ex) { Say(Message(ex), true); return; }
        }
        var active = new Session();
        session = active;
        sessionConnected = false;
        currentSnapshot = null;
        lastDropSnapshot = null;
        currentTelemetry = null;
        activePrimaryId = current;
        activePrimaryNode = n;
        activeSecondaryId = secondaryId;
        activeSecondaryNode = secondary;
        pendingReconnect = null;
        primaryExitAlertGate.Reset();
        throughput.Reset();
        status = "等待授权";
        trayAlertState = TrayAlertState.Initial;
        liveActionBusy = false;
        UpdateTray();
        Go(0);
        string message = "连接已结束。"; bool error = false;
        bool receivedSnapshot = false;
        Action<TelemetryView> telemetryHandler = view =>
        {
            if (windowClosed) return;
            if (Dispatcher.CheckAccess()) ApplyTelemetry(active, view);
            else Dispatcher.BeginInvoke(() => ApplyTelemetry(active, view));
        };
        active.TelemetryUpdated += telemetryHandler;
        try
        {
            await Task.Run(() =>
            {
                parts.Prepare(n.Mode);
                if (backup != null && backup.Mode != n.Mode)
                    parts.Prepare(backup.Mode);
            });
            await active.Connect(
                current,
                n,
                backup != null ? n.BackupNodeId : null,
                backup,
                secondaryId,
                secondary,
                snap =>
                {
                    receivedSnapshot = true;
                    if (windowClosed) return;
                    if (Dispatcher.CheckAccess()) ApplySnapshot(active, snap);
                    else Dispatcher.BeginInvoke(() => ApplySnapshot(active, snap));
                },
                onTelemetry: null,
                CancellationToken.None);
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
            active.TelemetryUpdated -= telemetryHandler;
            degradedAlertTimer?.Stop();
            ClosePendingAsk();
            try { await active.DisposeAsync(); } catch (Exception e) { message = Message(e); error = true; }
            var reconnectReq = pendingReconnect;
            pendingReconnect = null;
            session = null;
            sessionConnected = false;
            currentSnapshot = null;
            currentTelemetry = null;
            activePrimaryId = Guid.Empty;
            activePrimaryNode = null;
            activeSecondaryId = null;
            activeSecondaryNode = null;
            primaryExitAlertGate.Reset();
            throughput.Reset();
            status = "未连接";
            trayAlertState = TrayAlertState.Initial;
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
                if (reconnectReq is { } req && nodes.TryGetValue(req.TargetNodeId, out var switchNode))
                {
                    current = req.TargetNodeId;
                    lastDropSnapshot = null;
                    Go(req.ReturnPage);
                    Say(req.Message);
                    _ = Dispatcher.BeginInvoke(() => _ = Connect(switchNode));
                }
                else
                {
                    Go(0);
                    Say(lastDropSnapshot != null ? "连接异常中断（FAULT · 0 存活通道），请查看脱敏诊断。" : message, error || lastDropSnapshot != null);
                }
            }
        }
    }
}
