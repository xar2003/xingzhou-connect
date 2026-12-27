namespace Xingzhou.Desktop;

public partial class Shell
{
    static string FormatUpdateError(Exception ex) => ex switch
    {
        InputError => ex.Message,
        OperationCanceledException => "操作已取消或超时。",
        System.Net.Http.HttpRequestException => "无法连接到更新源，请检查网络或镜像地址后重试。",
        _ => Message(ex)
    };

    static string FormatLastChecked(DateTimeOffset? lastCheckedUtc, bool autoCheck)
    {
        string cadence = autoCheck ? "每天自动检查一次" : "自动检查已关闭";
        if (lastCheckedUtc is not { } utc)
            return $"尚未检查  ·  {cadence}";
        var local = utc.ToLocalTime();
        var today = DateTimeOffset.Now.Date;
        string when = local.Date == today
            ? $"今天 {local:HH:mm}"
            : local.Date == today.AddDays(-1)
                ? $"昨天 {local:HH:mm}"
                : local.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
        return $"上次检查：{when}  ·  {cadence}";
    }

    static string FormatUpdateProgress(UpdateProgress p)
    {
        if (p.Stage is "downloading" or "download" && p.TotalBytes > 0)
        {
            double pct = Math.Clamp(p.BytesReceived * 100.0 / p.TotalBytes, 0, 100);
            string baseMsg = string.IsNullOrWhiteSpace(p.Message) ? "正在下载更新包…" : p.Message;
            return $"{baseMsg}  {FormatBytesShort(p.BytesReceived)} / {FormatBytesShort(p.TotalBytes)}（{pct:F0}%）";
        }
        if (!string.IsNullOrWhiteSpace(p.Message))
            return p.Message;
        return p.Stage switch
        {
            "downloading" or "download" => $"正在下载… {FormatBytesShort(p.BytesReceived)}",
            "extracting" or "extract" => "正在解压安装包并执行路径安全检查…",
            "verifying" or "verify_sums" => "正在逐项核验安装包内 SHA256SUMS…",
            "selfcheck" or "self_check" => "正在对新版主程序执行脱机自检…",
            "staged" => "更新包校验通过，已就绪。",
            _ => "正在准备更新…"
        };
    }

    static string DescribeRoutingPriority(bool isConnected, string mirrorUrl)
    {
        if (string.IsNullOrWhiteSpace(mirrorUrl))
            return isConnected
                ? "当前已连接行舟 · 仅使用 GitHub Releases（已清空国内镜像）"
                : "当前未连接行舟 · 仅使用 GitHub Releases（可点「恢复默认」启用国内加速源）";
        return isConnected
            ? "当前已连接行舟：优先 GitHub Releases，失败自动回退国内源"
            : "当前未连接行舟：优先国内源，失败自动回退 GitHub Releases";
    }

    void OpenUpdateDialog()
    {
        if (busy) return;
        UpdateSettings initialSettings;
        try { initialSettings = updater.LoadSettings(); }
        catch { initialSettings = new UpdateSettings(); }

        var dlg = new Window
        {
            Title = "软件更新 · 行舟 Connect",
            Owner = this,
            Width = 660,
            MinWidth = 620,
            SizeToContent = SizeToContent.Height,
            MaxHeight = 680,
            ResizeMode = ResizeMode.CanMinimize,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Background = BrushOf("#F5F8F9"),
            FontFamily = FontFamily,
            Icon = Icon
        };

        var panel = BuildUpdatePanel(
            initialSettings,
            latestUpdateCheck,
            isConnectedProvider: () => IsTunnelConnected,
            readOnlyPreview: preview,
            hostDialog: dlg);
        dlg.Content = new ScrollViewer
        {
            Content = panel,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            Padding = new Thickness(20)
        };
        dlg.ShowDialog();
    }

    internal UIElement BuildUpdatePanel(
        UpdateSettings initialSettings,
        UpdateCheckResult? initialCheck,
        Func<bool>? isConnectedProvider = null,
        bool readOnlyPreview = false,
        Window? hostDialog = null)
    {
        Func<bool> getConnected = isConnectedProvider ?? (() => IsTunnelConnected);
        UpdateSettings settings = initialSettings;
        UpdateCheckResult? check = initialCheck;
        StagedUpdate? staged = null;
        bool checking = false;
        bool downloading = false;
        bool applying = false;
        CancellationTokenSource? downloadCts = null;

        // ---- 1. Status Hero Card ----
        var versionTitle = Label("", 18, Ink, true);
        var (statusBadge, statusBadgeText) = Pill("未检查", Muted, "#EFF4F6");
        statusBadge.Margin = new Thickness(10, 0, 0, 0);
        var trustBadge = Badge("ECDSA-P256 离线签名验真", "#0E6F5E", "#E2F4EE");
        var (sourceBadge, sourceBadgeText) = Pill("国内镜像", "#0E6F5E", "#E2F4EE");
        sourceBadge.Margin = new Thickness(8, 0, 0, 0);

        var heroHeader = Apart(Row(versionTitle, statusBadge), Row(trustBadge, sourceBadge));
        var lastCheckedText = Label("", 12.5, Muted);
        var notesPanel = Stack();
        notesPanel.Margin = new Thickness(0, 7, 0, 0);
        var metaText = Label("", 12, Muted);
        metaText.Margin = new Thickness(0, 5, 0, 0);

        var warningText = Label("", 12.5, Warning);
        var warningBanner = new Border
        {
            Background = BrushOf("#FFF8EC"),
            BorderBrush = BrushOf("#F0D6A8"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(11, 7, 11, 7),
            Margin = new Thickness(0, 8, 0, 0),
            Child = warningText,
            Visibility = Visibility.Collapsed
        };

        var feedbackText = Label("", 12.5, Muted);
        feedbackText.Margin = new Thickness(0, 6, 0, 0);
        feedbackText.Visibility = Visibility.Collapsed;

        var heroCard = PanelCard(
            Stack(heroHeader, Gap(0, 6), lastCheckedText, notesPanel, metaText, warningBanner, feedbackText),
            15, "#FFFFFF", 14);
        heroCard.Margin = new Thickness(0, 0, 0, 12);

        // ---- 2. Download & Verify Progress Strip ----
        var progressStageText = Label("正在准备下载…", 12.5, Ink, true);
        var progressBar = new ProgressBar
        {
            Minimum = 0,
            Maximum = 100,
            Value = 0,
            Height = 8,
            Foreground = BrushOf("#0E6F5E"),
            Background = BrushOf("#E3ECEE"),
            BorderBrush = BrushOf("#D2E2E5"),
            BorderThickness = new Thickness(1),
            Margin = new Thickness(0, 6, 0, 0)
        };
        var progressNoteText = Label("", 12, Muted);
        progressNoteText.Margin = new Thickness(0, 5, 0, 0);
        progressNoteText.Visibility = Visibility.Collapsed;

        var progressCard = PanelCard(
            Stack(progressStageText, progressBar, progressNoteText),
            14, "#FAFDFC", 12);
        progressCard.BorderBrush = BrushOf("#CEE9DF");
        progressCard.Margin = new Thickness(0, 0, 0, 12);
        progressCard.Visibility = Visibility.Collapsed;

        // ---- 3. Update Source & Smart Routing Settings Card ----
        var (routingPill, routingPillText) = Pill("", "#0E6F5E", "#E6F5F1");
        routingPill.Padding = new Thickness(10, 4, 10, 4);
        routingPillText.FontSize = 12;

        var autoCheckBox = new CheckBox
        {
            Content = "每天自动检查一次更新（仅提示有新版，绝不自动下载或强制重启）",
            IsChecked = settings.AutoCheck,
            VerticalContentAlignment = VerticalAlignment.Center,
            FontSize = 13,
            Foreground = BrushOf(Ink)
        };
        AutomationProperties.SetName(autoCheckBox, "每天自动检查一次更新");

        var (mirrorContainer, mirrorInput, _) = PlaceholderInput(
            $"留空则仅使用 GitHub Releases（默认：{Updater.DefaultMirrorBaseUrl}）",
            max: 512,
            height: 36);
        mirrorInput.Text = settings.MirrorUrl;
        AutomationProperties.SetName(mirrorInput, "国内或社区镜像地址");

        var saveMirrorBtn = Btn("保存源设置", () => { });
        saveMirrorBtn.MinHeight = 36;
        saveMirrorBtn.Padding = new Thickness(12, 5, 12, 5);
        saveMirrorBtn.Margin = new Thickness(8, 0, 0, 0);
        AutomationProperties.SetName(saveMirrorBtn, "保存源设置");

        var restoreDefaultBtn = Btn("恢复默认", () => { });
        restoreDefaultBtn.MinHeight = 36;
        restoreDefaultBtn.Padding = new Thickness(11, 5, 11, 5);
        restoreDefaultBtn.Margin = new Thickness(7, 0, 0, 0);
        restoreDefaultBtn.ToolTip = $"恢复默认国内加速镜像：{Updater.DefaultMirrorBaseUrl}";
        AutomationProperties.SetName(restoreDefaultBtn, "恢复默认");

        var mirrorActions = Row(saveMirrorBtn, restoreDefaultBtn);
        var mirrorRow = Apart(mirrorContainer, mirrorActions);
        var mirrorNote = Label(
            "所有更新源（GitHub Releases、默认国内源或任意社区 HTTPS 镜像）均强制通过程序内嵌 ECDSA P-256 公钥验签并核验 SHA-256，无需信任镜像服务器即可安全使用。",
            11.8, Muted);

        var settingsCard = PanelCard(
            Stack(
                Apart(Label("更新源与智能路由", 14.5, Ink, true), routingPill),
                Gap(0, 8),
                autoCheckBox,
                Gap(0, 10),
                Label("国内 / 社区加速镜像地址（HTTPS，可编辑或留空仅用 GitHub）", 12.5, Muted, true),
                Gap(0, 5),
                mirrorRow,
                Gap(0, 7),
                mirrorNote),
            15, "#FFFFFF", 14);
        settingsCard.Margin = new Thickness(0, 0, 0, 14);

        // ---- 4. Action Footer ----
        var checkNowBtn = Btn("立即检查", () => { });
        checkNowBtn.HorizontalAlignment = HorizontalAlignment.Left;
        AutomationProperties.SetName(checkNowBtn, "立即检查");
        var cancelDownloadBtn = Btn("取消下载", () => { });
        cancelDownloadBtn.Visibility = Visibility.Collapsed;
        AutomationProperties.SetName(cancelDownloadBtn, "取消下载");
        var closeBtn = Btn("稍后再说", () => hostDialog?.Close());
        AutomationProperties.SetName(closeBtn, "稍后再说");
        var primaryBtn = Btn("下载并更新", () => { }, primary: true);
        AutomationProperties.SetName(primaryBtn, "下载并更新");

        var rightActions = Row();
        AddActions(rightActions, cancelDownloadBtn, closeBtn, primaryBtn);
        var footer = Apart(checkNowBtn, rightActions);

        void SetFeedback(string text, bool isError = false)
        {
            feedbackText.Text = text;
            feedbackText.Foreground = BrushOf(isError ? Warning : Green);
            feedbackText.Visibility = string.IsNullOrWhiteSpace(text) ? Visibility.Collapsed : Visibility.Visible;
        }

        void RefreshView()
        {
            bool connected = getConnected();
            string currentVer = check?.CurrentVersion ?? XingzhouContract.ClientVersion;
            bool hasUpdate = check is { UpdateAvailable: true, Manifest: not null };
            bool isBusyOp = checking || downloading || applying;

            if (hasUpdate && check!.Manifest is { } m)
            {
                versionTitle.Text = $"{currentVer}  →  {m.Version}";
                statusBadgeText.Text = "发现新版 " + m.Version;
                statusBadgeText.Foreground = BrushOf("#0E6F5E");
                statusBadge.Background = BrushOf("#E2F4EE");
            }
            else if (check != null)
            {
                versionTitle.Text = $"当前版本 {currentVer}";
                statusBadgeText.Text = "已是最新";
                statusBadgeText.Foreground = BrushOf("#0E6F5E");
                statusBadge.Background = BrushOf("#E2F4EE");
            }
            else
            {
                versionTitle.Text = $"当前版本 {currentVer}";
                statusBadgeText.Text = "未检查";
                statusBadgeText.Foreground = BrushOf(Muted);
                statusBadge.Background = BrushOf("#EFF4F6");
            }

            string sourceText = check != null && !string.IsNullOrWhiteSpace(check.SourceLabel)
                ? check.SourceLabel
                : (!connected && !string.IsNullOrWhiteSpace(settings.MirrorUrl) ? "国内镜像" : "GitHub Releases");
            sourceBadgeText.Text = sourceText;
            bool isMirror = sourceText.Contains("镜像", StringComparison.Ordinal);
            sourceBadgeText.Foreground = BrushOf(isMirror ? "#0E6F5E" : "#2F598B");
            sourceBadge.Background = BrushOf(isMirror ? "#E2F4EE" : "#EEF3FA");

            routingPillText.Text = DescribeRoutingPriority(connected, settings.MirrorUrl);
            routingPillText.Foreground = BrushOf(connected ? "#2F598B" : "#0E6F5E");
            routingPill.Background = BrushOf(connected ? "#EEF3FA" : "#E6F5F1");

            DateTimeOffset? lastStamp = check?.CheckedAtUtc ?? settings.LastCheckedUtc;
            lastCheckedText.Text = FormatLastChecked(lastStamp, settings.AutoCheck);

            notesPanel.Children.Clear();
            if (hasUpdate && check!.Manifest is { } manifest)
            {
                string[] lines = manifest.Notes is { Length: > 0 } ? manifest.Notes : ["包含稳定性、性能与安全性改进。"];
                foreach (string line in lines)
                {
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    var item = Label("•  " + line.Trim(), 13, Ink);
                    item.Margin = new Thickness(0, 1, 0, 2);
                    notesPanel.Children.Add(item);
                }
                notesPanel.Visibility = Visibility.Visible;

                string shaPrefix = manifest.AssetSha256.Length > 16
                    ? manifest.AssetSha256[..16] + "…"
                    : manifest.AssetSha256;
                string sizeText = FormatBytesShort(manifest.AssetSize);
                string pubPart = string.IsNullOrWhiteSpace(manifest.PublishedUtc) ? "" : $"  ·  发布 {manifest.PublishedUtc}";
                metaText.Text = $"安装包大小 {sizeText}  ·  SHA-256 前 16 位 {shaPrefix}{pubPart}";
                metaText.Visibility = Visibility.Visible;
            }
            else
            {
                notesPanel.Visibility = Visibility.Collapsed;
                metaText.Visibility = Visibility.Collapsed;
            }

            string? warn = check?.Warning;
            if (hasUpdate && check is { Eligible: false, Manifest: { } inelig })
            {
                string minNote = $"当前版本 ({currentVer}) 低于该版本要求的最低升级版本 ({inelig.MinClientVersion})，请先手动升级至兼容版本。";
                warn = string.IsNullOrWhiteSpace(warn) ? minNote : warn + Environment.NewLine + minNote;
            }
            if (!string.IsNullOrWhiteSpace(warn))
            {
                warningText.Text = warn;
                warningBanner.Visibility = Visibility.Visible;
            }
            else
            {
                warningBanner.Visibility = Visibility.Collapsed;
            }

            bool hasMatchingStaged = staged != null && hasUpdate &&
                string.Equals(staged.Manifest.Version, check!.Manifest!.Version, StringComparison.Ordinal);

            progressCard.Visibility = downloading || applying || hasMatchingStaged
                ? Visibility.Visible
                : Visibility.Collapsed;

            autoCheckBox.IsEnabled = !isBusyOp;
            mirrorInput.IsEnabled = !isBusyOp;
            saveMirrorBtn.IsEnabled = !isBusyOp;
            restoreDefaultBtn.IsEnabled = !isBusyOp;
            checkNowBtn.IsEnabled = !isBusyOp;
            checkNowBtn.Content = checking ? "正在检查…" : "立即检查";
            cancelDownloadBtn.Visibility = downloading ? Visibility.Visible : Visibility.Collapsed;
            cancelDownloadBtn.IsEnabled = downloading;
            closeBtn.IsEnabled = !applying && !downloading;

            if (hasMatchingStaged && staged != null)
            {
                if (!staged.TargetWritable)
                {
                    primaryBtn.Content = "打开已验签新版目录";
                    primaryBtn.IsEnabled = !isBusyOp;
                }
                else
                {
                    primaryBtn.Content = applying ? "正在重启更新…" : "立即安装并重启";
                    primaryBtn.IsEnabled = !isBusyOp;
                }
            }
            else
            {
                primaryBtn.Content = downloading ? "下载校验中…" : "下载并更新";
                primaryBtn.IsEnabled = !isBusyOp && hasUpdate && check!.Eligible;
            }
        }

        if (!readOnlyPreview)
        {
            void SaveAutoCheck()
            {
                try
                {
                    var next = settings with { AutoCheck = autoCheckBox.IsChecked == true };
                    updater.SaveSettings(next);
                    settings = next;
                    SetFeedback(settings.AutoCheck ? "已开启每天自动检查一次更新（仅提示，不自动下载）。" : "已关闭自动检查更新，可随时手动点击「立即检查」。");
                    RefreshView();
                }
                catch (Exception ex)
                {
                    SetFeedback(FormatUpdateError(ex), isError: true);
                }
            }
            autoCheckBox.Checked += (_, _) => SaveAutoCheck();
            autoCheckBox.Unchecked += (_, _) => SaveAutoCheck();

            saveMirrorBtn.Click += (_, _) =>
            {
                try
                {
                    string normalized = Updater.NormalizeMirrorUrl(mirrorInput.Text);
                    var next = settings with { MirrorUrl = normalized };
                    updater.SaveSettings(next);
                    settings = next;
                    mirrorInput.Text = normalized;
                    SetFeedback(normalized == ""
                        ? "已清空镜像地址，当前将仅使用 GitHub Releases。"
                        : "更新源设置已保存；所有更新包均强制经内嵌 ECDSA P-256 公钥验签。");
                    RefreshView();
                }
                catch (Exception ex)
                {
                    SetFeedback(FormatUpdateError(ex), isError: true);
                }
            };

            restoreDefaultBtn.Click += (_, _) =>
            {
                try
                {
                    var next = Updater.RestoreDefaultMirror(settings);
                    updater.SaveSettings(next);
                    settings = next;
                    mirrorInput.Text = next.MirrorUrl;
                    SetFeedback($"已恢复默认国内加速源：{next.MirrorUrl}");
                    RefreshView();
                }
                catch (Exception ex)
                {
                    SetFeedback(FormatUpdateError(ex), isError: true);
                }
            };

            checkNowBtn.Click += async (_, _) =>
            {
                if (checking || downloading || applying) return;
                checking = true;
                bool connected = getConnected();
                SetFeedback(connected
                    ? "已连接行舟，正在优先检查 GitHub Releases 并验证 ECDSA-P256 签名…"
                    : "未连接行舟，正在优先检查国内源并验证 ECDSA-P256 签名…");
                RefreshView();
                try
                {
                    var result = await updater.CheckForUpdateAsync(
                        settingsOverride: settings,
                        recordLastChecked: true,
                        isConnected: connected);
                    settings = updater.LoadSettings();
                    check = result;
                    if (staged != null && (result.Manifest == null || !string.Equals(staged.Manifest.Version, result.Manifest.Version, StringComparison.Ordinal)))
                        staged = null;
                    ApplyUpdateCheckResult(result);
                    SetFeedback(result.UpdateAvailable && result.Manifest != null
                        ? $"已通过 ECDSA-P256 签名验真，发现新版本 {result.Manifest.Version}（来源：{result.SourceLabel}）。"
                        : $"当前已是最新版本 {result.CurrentVersion}（来源：{result.SourceLabel}）。");
                }
                catch (Exception ex)
                {
                    SetFeedback(FormatUpdateError(ex), isError: true);
                }
                finally
                {
                    checking = false;
                    RefreshView();
                }
            };

            cancelDownloadBtn.Click += (_, _) =>
            {
                try { downloadCts?.Cancel(); } catch { }
            };

            async Task ConfirmAndApplyAsync(StagedUpdate verified)
            {
                if (!verified.TargetWritable)
                {
                    Try(() => OpenFolder(verified.PackageDir));
                    return;
                }
                string prompt = session != null
                    ? $"新版本 {verified.Manifest.Version} 已通过 ECDSA-P256 签名、SHA-256、SHA256SUMS 与内核组件自检。\n\n继续更新将先安全断开当前连接，替换程序后自动重启至新版，原有节点与分流规则完整保留。\n\n是否立即更新并重启？"
                    : $"新版本 {verified.Manifest.Version} 已通过 ECDSA-P256 签名、SHA-256、SHA256SUMS 与内核组件自检。\n\n继续更新将关闭当前窗口，替换程序后自动重启至新版，原有节点与分流规则完整保留。\n\n是否立即更新并重启？";
                var choice = MessageBox.Show(
                    hostDialog ?? this,
                    prompt,
                    "确认更新 · 行舟 Connect",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Question,
                    MessageBoxResult.Yes);
                if (choice != MessageBoxResult.Yes)
                {
                    SetFeedback($"新版 {verified.Manifest.Version} 已下载并验签完成，可随时点击「立即安装并重启」。");
                    return;
                }
                applying = true;
                progressStageText.Text = session != null ? "正在安全断开连接并准备重启更新…" : "正在启动新版更新安装程序…";
                progressBar.IsIndeterminate = true;
                progressNoteText.Visibility = Visibility.Collapsed;
                RefreshView();
                try
                {
                    bool launched = await ApplyVerifiedUpdateAsync(verified);
                    if (!launched)
                    {
                        applying = false;
                        progressBar.IsIndeterminate = false;
                        progressBar.Value = 100;
                        RefreshView();
                    }
                }
                catch (Exception ex)
                {
                    applying = false;
                    progressBar.IsIndeterminate = false;
                    SetFeedback(FormatUpdateError(ex), isError: true);
                    RefreshView();
                }
            }

            primaryBtn.Click += async (_, _) =>
            {
                if (checking || downloading || applying) return;
                if (check is not { UpdateAvailable: true, Eligible: true, Manifest: not null }) return;

                if (staged != null && string.Equals(staged.Manifest.Version, check.Manifest.Version, StringComparison.Ordinal))
                {
                    await ConfirmAndApplyAsync(staged);
                    return;
                }

                downloading = true;
                progressBar.IsIndeterminate = false;
                progressBar.Value = 0;
                progressStageText.Text = "正在连接更新源…";
                progressNoteText.Visibility = Visibility.Collapsed;
                SetFeedback("");
                downloadCts = new CancellationTokenSource();
                RefreshView();

                var progress = new Progress<UpdateProgress>(p =>
                {
                    progressStageText.Text = FormatUpdateProgress(p);
                    if (p.TotalBytes > 0 && p.BytesReceived >= 0)
                    {
                        progressBar.IsIndeterminate = false;
                        progressBar.Value = Math.Clamp(p.BytesReceived * 100.0 / p.TotalBytes, 0, 100);
                    }
                    else
                    {
                        progressBar.IsIndeterminate = true;
                    }
                });

                try
                {
                    string targetDir = AppContext.BaseDirectory.TrimEnd('\\', '/');
                    var result = await updater.DownloadAndStageUpdateAsync(
                        check,
                        targetDir,
                        progress,
                        isConnected: getConnected(),
                        ct: downloadCts.Token);
                    staged = result;
                    progressBar.IsIndeterminate = false;
                    progressBar.Value = 100;
                    if (!result.TargetWritable)
                    {
                        progressStageText.Text = $"新版 {result.Manifest.Version} 已全部验签与自检通过";
                        progressNoteText.Text = "当前安装目录为只读权限，无法自动原地替换。点击「打开已验签新版目录」可手动覆盖安装。";
                        progressNoteText.Visibility = Visibility.Visible;
                        SetFeedback("当前目录无写入权限，已将验签通过的新版准备在用户目录中。");
                    }
                    else
                    {
                        progressStageText.Text = $"新版 {result.Manifest.Version} 已通过全部验签与内核自检";
                        progressNoteText.Text = "等待您确认后才会断开当前连接并自动替换重启。";
                        progressNoteText.Visibility = Visibility.Visible;
                    }
                }
                catch (OperationCanceledException)
                {
                    SetFeedback("已取消下载。");
                }
                catch (Exception ex)
                {
                    SetFeedback(FormatUpdateError(ex), isError: true);
                }
                finally
                {
                    downloadCts.Dispose();
                    downloadCts = null;
                    downloading = false;
                    RefreshView();
                }

                if (staged is { TargetWritable: true } readyUpdate)
                    await ConfirmAndApplyAsync(readyUpdate);
            };

            if (hostDialog != null)
            {
                hostDialog.Closing += (_, e) =>
                {
                    if (applying) { e.Cancel = true; return; }
                    if (downloading)
                    {
                        try { downloadCts?.Cancel(); } catch { }
                    }
                };
            }
        }

        RefreshView();
        return Stack(heroCard, progressCard, settingsCard, footer);
    }
}
