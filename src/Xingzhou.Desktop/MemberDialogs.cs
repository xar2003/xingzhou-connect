namespace Xingzhou.Desktop;

internal sealed class GuardedClipboardCopier(Dispatcher dispatcher)
{
    DispatcherTimer? timer;
    byte[]? expectedHash;
    Button? activeButton;
    TextBlock? activeLabel;
    string activeIdleLabel = "";
    int secondsLeft;

    void ResetActiveVisual(bool isAlive)
    {
        timer?.Stop();
        timer = null;
        if (isAlive)
        {
            if (activeLabel != null) activeLabel.Text = activeIdleLabel;
            else if (activeButton != null) activeButton.Content = activeIdleLabel;
        }
        activeButton = null;
        activeLabel = null;
        activeIdleLabel = "";
    }

    public void Copy(
        string payload,
        Button button,
        string idleLabel,
        string copiedTip,
        Func<bool> isUiAlive,
        Action<string, bool> showTip,
        TextBlock? labelElement = null,
        string? countdownPrefix = null)
    {
        try
        {
            if (activeButton != null && activeButton != button && isUiAlive())
            {
                if (activeLabel != null) activeLabel.Text = activeIdleLabel;
                else activeButton.Content = activeIdleLabel;
            }

            timer?.Stop();
            expectedHash = SHA256.HashData(Encoding.UTF8.GetBytes(payload));
            activeButton = button;
            activeLabel = labelElement;
            activeIdleLabel = idleLabel;
            Clipboard.SetText(payload);

            string prefix = string.IsNullOrWhiteSpace(countdownPrefix) ? "已复制" : countdownPrefix;
            secondsLeft = 60;
            if (isUiAlive())
            {
                string caption = $"{prefix}（{secondsLeft}s）";
                if (labelElement != null) labelElement.Text = caption;
                else button.Content = caption;
            }
            showTip(copiedTip, false);

            timer = new DispatcherTimer(DispatcherPriority.Background, dispatcher)
            {
                Interval = TimeSpan.FromSeconds(1)
            };
            timer.Tick += (_, _) =>
            {
                secondsLeft--;
                if (secondsLeft > 0)
                {
                    if (isUiAlive() && activeButton == button)
                    {
                        string caption = $"{prefix}（{secondsLeft}s）";
                        if (activeLabel != null) activeLabel.Text = caption;
                        else button.Content = caption;
                    }
                    return;
                }

                byte[]? hashToClear = expectedHash;
                expectedHash = null;
                bool alive = isUiAlive();
                ResetActiveVisual(alive);

                if (hashToClear == null) return;
                try
                {
                    if (!Clipboard.ContainsText()) return;
                    string currentText = Clipboard.GetText();
                    byte[] currentHash = SHA256.HashData(Encoding.UTF8.GetBytes(currentText));
                    if (CryptographicOperations.FixedTimeEquals(currentHash, hashToClear))
                    {
                        Clipboard.Clear();
                        if (alive) showTip("已满 60 秒，剪贴板中的临时凭据已自动清空。", false);
                    }
                    else if (alive)
                    {
                        showTip("检测到剪贴板内容已变化，已保留您当前的剪贴板内容。", false);
                    }
                }
                catch
                {
                    // Ignore clipboard lock/COM contention during background clear.
                }
            };
            timer.Start();
        }
        catch (Exception ex)
        {
            showTip("复制失败：" + Message(ex), true);
        }
    }
}

internal static class MemberDialogs
{
    const string Emerald = "#0E6F5E";
    const string EmeraldBg = "#E2F4EE";
    const string EmeraldBorder = "#B8E1D3";
    const string Amber = "#AA6B00";
    const string AmberBg = "#FFF2DA";
    const string AmberBorder = "#F0D6A8";
    const string Danger = "#AA3B2C";
    const string DangerBg = "#FCECE9";
    const string DangerBorder = "#EBC4BC";
    const string NeutralBg = "#EFF4F6";
    const string NeutralInk = "#4B636E";

    public static string FormatMemberBytes(long rx, long tx) =>
        $"↑ {FormatBytesShort(Math.Max(0, tx))} / ↓ {FormatBytesShort(Math.Max(0, rx))}";

    public static string FormatMemberTime(string utc)
    {
        if (string.IsNullOrWhiteSpace(utc)) return "—";
        if (!DateTimeOffset.TryParse(
                utc,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out var dt))
            return "—";
        return dt.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
    }

    public static string SanitizeMemberFileSegment(string id)
    {
        if (string.IsNullOrWhiteSpace(id)) return "member";
        var sb = new StringBuilder(id.Length);
        foreach (char ch in id)
        {
            if (char.IsAsciiLetterOrDigit(ch) || ch is '_' or '-')
                sb.Append(char.ToLowerInvariant(ch));
        }
        return sb.Length > 0 ? sb.ToString() : "member";
    }

    public static Border MemberIdBadge(string id)
    {
        var text = new TextBlock
        {
            Text = string.IsNullOrWhiteSpace(id) ? "—" : id,
            FontFamily = new FontFamily("Consolas, Cascadia Mono, Courier New"),
            FontSize = 11,
            Foreground = BrushOf(NeutralInk),
            VerticalAlignment = VerticalAlignment.Center,
            TextWrapping = TextWrapping.NoWrap
        };
        return new Border
        {
            Background = BrushOf(NeutralBg),
            BorderBrush = BrushOf("#D8E3E6"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(5),
            Padding = new Thickness(6, 1, 6, 1),
            Child = text,
            VerticalAlignment = VerticalAlignment.Center
        };
    }

    public static Button DangerSmallBtn(string title, Action click)
    {
        var b = Btn(title, click);
        b.MinHeight = 29;
        b.Padding = new Thickness(11, 3, 11, 3);
        b.FontSize = 12.5;
        b.FontWeight = FontWeights.SemiBold;
        b.Background = BrushOf(DangerBg);
        b.Foreground = BrushOf(Danger);
        b.BorderBrush = BrushOf(DangerBorder);
        return b;
    }

    static Button StyledEmeraldButton(string title, Action click, double minHeight = 40, double fontSize = 13.5)
    {
        var b = Btn(title, click, primary: true);
        b.MinHeight = minHeight;
        b.Padding = new Thickness(16, 5, 16, 5);
        b.FontSize = fontSize;
        b.FontWeight = FontWeights.SemiBold;
        b.Background = BrushOf(Emerald);
        b.BorderBrush = BrushOf(Emerald);
        b.Foreground = Brushes.White;
        return b;
    }

    static (Button Button, TextBlock Caption) BuildSubPrimaryButton(Action click, double minHeight = 40, bool isReality = false)
    {
        var caption = Label("复制专属订阅链接", 13.5, "#FFFFFF", true);
        caption.TextWrapping = TextWrapping.NoWrap;
        var pill = MiniBadge(isReality ? "复用 443 · REALITY 防阻断" : "复用 443 · 证书锚定", Emerald, EmeraldBg);
        var b = StyledEmeraldButton("", click, minHeight, 13.5);
        b.Content = Row(caption, Gap(9), pill);
        b.HorizontalAlignment = HorizontalAlignment.Stretch;
        AutomationProperties.SetName(b, "复制专属订阅链接");
        return (b, caption);
    }

    static Button ChipButton(string text, Action click)
    {
        var b = new Button
        {
            Content = text,
            MinHeight = 27,
            Padding = new Thickness(10, 2, 10, 2),
            FontSize = 12,
            Background = BrushOf("#F2F7F6"),
            Foreground = BrushOf(Emerald),
            BorderBrush = BrushOf("#CBE3DC"),
            BorderThickness = new Thickness(1),
            Margin = new Thickness(0, 0, 8, 0),
            Cursor = Cursors.Hand
        };
        b.Click += (_, _) => click();
        return b;
    }

    public static string? OpenIssueMemberDialog(Window owner, int activeCount, int maxMembers)
    {
        string? acceptedLabel = null;
        var dlg = new Window
        {
            Title = "签发新成员凭据 · 行舟 Connect",
            Owner = owner,
            Width = 520,
            MinWidth = 480,
            SizeToContent = SizeToContent.Height,
            ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Background = BrushOf("#F5F8F9"),
            FontFamily = owner.FontFamily,
            Icon = owner.Icon
        };

        var header = Apart(
            Row(Label("签发新成员凭据", 17, Ink, true), Gap(8), Badge("独立 32B PSK", Emerald, EmeraldBg)),
            Badge($"活跃 {activeCount} / {maxMembers}", activeCount < maxMembers ? Emerald : Amber, activeCount < maxMembers ? EmeraldBg : AmberBg));

        var desc = Label(
            "为副机或信得过的亲友签发独立 PSK 凭据（兼容 0.7.0+ 一行分享码与标准 tls-nodes.json；0.8.0+ 服务端同步签发复用 :443 的专属订阅链接），随时可零中断单独吊销。",
            13, Muted);

        var (labelBox, labelInput, _) = PlaceholderInput("例如：同学-笔记本 / 家里台式机", max: 40, height: 38);
        labelInput.FontSize = 13.5;
        AutomationProperties.SetName(labelInput, "成员备注名称");

        var errorText = Label("", 12.5, Danger);
        errorText.Margin = new Thickness(0, 6, 0, 0);
        errorText.Visibility = Visibility.Collapsed;

        void PickChip(string text)
        {
            labelInput.Text = text;
            labelInput.CaretIndex = text.Length;
            labelInput.Focus();
            errorText.Visibility = Visibility.Collapsed;
        }

        var chips = Row(
            Label("快捷填入：", 12, Muted),
            Gap(4),
            ChipButton("家里副机", () => PickChip("家里副机")),
            ChipButton("笔记本", () => PickChip("笔记本")),
            ChipButton("好友设备", () => PickChip("好友设备")));
        chips.Margin = new Thickness(0, 8, 0, 0);

        labelInput.TextChanged += (_, _) =>
        {
            if (errorText.Visibility == Visibility.Visible)
                errorText.Visibility = Visibility.Collapsed;
        };

        var card = PanelCard(
            Stack(
                header,
                Gap(0, 8),
                desc,
                Gap(0, 14),
                Label("成员 / 设备备注（1–40 字符）", 12.5, Muted, true),
                Gap(0, 6),
                labelBox,
                chips,
                errorText),
            18, "#FFFFFF", 14);
        card.Margin = new Thickness(0, 0, 0, 14);

        void Submit()
        {
            try
            {
                acceptedLabel = Deployment.NormalizeMemberLabel(labelInput.Text);
                dlg.DialogResult = true;
                dlg.Close();
            }
            catch (Exception ex)
            {
                errorText.Text = ex is InputError ? ex.Message : "请输入有效的成员或设备备注。";
                errorText.Visibility = Visibility.Visible;
                labelInput.Focus();
            }
        }

        var cancelBtn = Btn("取消", () => dlg.Close());
        cancelBtn.IsCancel = true;
        var issueBtn = StyledEmeraldButton("立即签发", Submit, minHeight: 36, fontSize: 13.5);
        issueBtn.IsDefault = true;

        var footerRight = Row();
        AddActions(footerRight, cancelBtn, issueBtn);
        var footer = Apart(Label("仅创建独立凭据，不会中断现有在线连接。", 12, Muted), footerRight);

        dlg.Content = new Border
        {
            Padding = new Thickness(20),
            Child = Stack(card, footer)
        };
        dlg.Loaded += (_, _) => labelInput.Focus();
        return dlg.ShowDialog() == true ? acceptedLabel : null;
    }

    public static UIElement BuildMemberIssuedPanel(
        IssuedTlsMemberResult issued,
        string serverHost,
        int serverPort,
        Action onExport,
        Action onCopy,
        Action onImportLocal,
        Action? onClose = null,
        TextBlock? statusTip = null,
        Button? copyButton = null,
        Button? importButton = null,
        Action? onCopySub = null,
        Action? onCopyShare = null,
        Button? copySubButton = null,
        Button? copyShareButton = null)
    {
        bool hasSub = !string.IsNullOrWhiteSpace(issued.SubUri);
        bool hasShare = !string.IsNullOrWhiteSpace(issued.ShareUri);
        bool isReality = issued.ShareUri.Contains("pbk=", StringComparison.Ordinal) ||
                         issued.ClientJson.Contains("\"reality_public_key\"", StringComparison.Ordinal);

        var onceBadge = Badge("已签发 · 仅展示一次", Emerald, EmeraldBg);
        var reloadBadge = issued.HotReloaded
            ? Badge("热加载生效 · 在线连接未中断", Emerald, EmeraldBg)
            : Badge("已重启生效", Amber, AmberBg);

        var labelText = Label(issued.Member.Label, 18.5, Ink, true);
        labelText.MaxWidth = 360;
        labelText.TextTrimming = TextTrimming.CharacterEllipsis;
        labelText.TextWrapping = TextWrapping.NoWrap;

        var titleRow = Row(labelText, Gap(10), MemberIdBadge(issued.Member.Id));
        titleRow.Margin = new Thickness(0, 8, 0, 0);

        string createdText = FormatMemberTime(issued.Member.CreatedUtc);
        string compatText = isReality
            ? "0.9.7+ REALITY 专属订阅 · 分享码 · tls-nodes.json"
            : hasSub
                ? "0.8.0+ 专属订阅 · 0.7.0+ 分享码 · tls-nodes.json"
                : "标准 tls-nodes.json（兼容 0.7.0+ 分享码）";
        var metaText = Label(
            $"目标网关 {serverHost}:{serverPort}  ·  {compatText}  ·  签发于 {createdText}",
            12, Muted);
        metaText.Margin = new Thickness(0, 4, 0, 0);

        var heroCard = PanelCard(
            Stack(Apart(onceBadge, reloadBadge), titleRow, metaText),
            13, "#FAFDFC", 13);
        heroCard.BorderBrush = BrushOf(EmeraldBorder);
        heroCard.Margin = new Thickness(0, 0, 0, 9);

        var noticeTitle = Label("一次性安全交付说明", 13, Amber, true);
        var noticeBody = Label(
            "服务端不保留明文交付副本；关闭本窗口后无法再次查看该密钥（如遗失，可轮换订阅或吊销后 3 秒重新签发）。",
            12.3, "#6F4E12");
        noticeBody.Margin = new Thickness(0, 2, 0, 0);
        var noticeSub = Label(
            "此凭据与主密钥及其他成员完全隔离；一键吊销将同时切断隧道与订阅访问。",
            11.8, Muted);
        noticeSub.Margin = new Thickness(0, 2, 0, 0);

        var noticeCard = PanelCard(Stack(noticeTitle, noticeBody, noticeSub), 11, "#FFF8EC", 11);
        noticeCard.BorderBrush = BrushOf(AmberBorder);
        noticeCard.Margin = new Thickness(0, 0, 0, 9);

        var actionsList = new List<UIElement>
        {
            Apart(
                Label("选择交付方式", 13.5, Ink, true),
                Label("复制操作 60 秒后按 SHA-256 自动清空剪贴板", 11.5, Muted))
        };

        if (hasSub)
        {
            var subBtn = copySubButton ?? BuildSubPrimaryButton(onCopySub ?? (() => { }), minHeight: 39, isReality: isReality).Button;
            subBtn.HorizontalAlignment = HorizontalAlignment.Stretch;
            subBtn.Margin = new Thickness(0, 9, 0, 0);
            AutomationProperties.SetName(subBtn, "复制专属订阅链接");
            actionsList.Add(subBtn);
        }

        var exportBtn = hasSub
            ? Btn("导出 tls-nodes.json", onExport)
            : StyledEmeraldButton("导出 tls-nodes.json", onExport, minHeight: 39, fontSize: 13);
        exportBtn.MinHeight = hasSub ? 36 : 39;
        exportBtn.FontSize = 12.8;
        exportBtn.HorizontalAlignment = HorizontalAlignment.Stretch;
        AutomationProperties.SetName(exportBtn, "导出 tls-nodes.json");

        if (hasShare)
        {
            var shareBtn = copyShareButton ?? Btn("复制一行分享码", onCopyShare ?? (() => { }));
            shareBtn.MinHeight = hasSub ? 36 : 39;
            shareBtn.FontSize = 12.8;
            shareBtn.HorizontalAlignment = HorizontalAlignment.Stretch;
            AutomationProperties.SetName(shareBtn, "复制一行分享码");
            var row2 = Pair(shareBtn, exportBtn, 1.0, 10);
            row2.Margin = new Thickness(0, 8, 0, 0);
            actionsList.Add(row2);
        }
        else
        {
            exportBtn.Margin = new Thickness(0, 8, 0, 0);
            actionsList.Add(exportBtn);
        }

        var copyBtn = copyButton ?? Btn("复制 JSON 配置", onCopy);
        copyBtn.MinHeight = 35;
        copyBtn.FontSize = 12.8;
        copyBtn.HorizontalAlignment = HorizontalAlignment.Stretch;
        AutomationProperties.SetName(copyBtn, "复制 JSON 配置");

        var importBtn = importButton ?? Btn("直接加密导入本机", onImportLocal);
        importBtn.MinHeight = 35;
        importBtn.FontSize = 12.8;
        importBtn.HorizontalAlignment = HorizontalAlignment.Stretch;
        AutomationProperties.SetName(importBtn, "直接加密导入本机");

        var row3 = Pair(copyBtn, importBtn, 1.0, 10);
        row3.Margin = new Thickness(0, 8, 0, 0);
        actionsList.Add(row3);

        var tipText = statusTip ?? Label("", 12, Emerald);
        tipText.Margin = new Thickness(0, 7, 0, 0);
        tipText.Visibility = string.IsNullOrWhiteSpace(tipText.Text) ? Visibility.Collapsed : Visibility.Visible;
        actionsList.Add(tipText);

        var actionsCard = PanelCard(Stack([.. actionsList]), 14, "#FFFFFF", 13);
        actionsCard.Margin = new Thickness(0, 0, 0, onClose != null ? 10 : 0);

        var parts = new List<UIElement> { heroCard, noticeCard, actionsCard };
        if (onClose != null)
        {
            var closeBtn = Btn("我已妥善交付，关闭窗口", onClose);
            closeBtn.MinHeight = 34;
            closeBtn.FontSize = 13;
            string footNote = issued.HotReloaded
                ? "已通过本地控制套接字零中断热加载生效。"
                : "服务端已安全重启并载入新凭据。";
            parts.Add(Apart(Label(footNote, 11.8, Muted), closeBtn));
        }

        return Stack([.. parts]);
    }

    public static void OpenMemberIssuedDialog(
        Window owner,
        IssuedTlsMemberResult issued,
        string serverHost,
        int serverPort,
        Action<string> onImportToLocal) =>
        OpenMemberHandoverDialogCore(
            owner,
            issued,
            serverHost,
            serverPort,
            json =>
            {
                onImportToLocal(json);
                return Task.FromResult<string?>("已发起本机 DPAPI 加密导入（全程未落盘明文）。");
            });

    public static void OpenMemberHandoverDialog(
        Window owner,
        IssuedTlsMemberResult issued,
        string serverHost,
        int serverPort,
        Action<string> onImportToLocal) =>
        OpenMemberIssuedDialog(owner, issued, serverHost, serverPort, onImportToLocal);

    internal static void OpenMemberHandoverDialogAsync(
        Window owner,
        IssuedTlsMemberResult issued,
        string serverHost,
        int serverPort,
        Func<string, Task<string?>> onImportToLocalAsync) =>
        OpenMemberHandoverDialogCore(owner, issued, serverHost, serverPort, onImportToLocalAsync);

    static void OpenMemberHandoverDialogCore(
        Window owner,
        IssuedTlsMemberResult issued,
        string serverHost,
        int serverPort,
        Func<string, Task<string?>> onImportToLocalAsync)
    {
        var dlg = new Window
        {
            Title = $"一次性交付凭据 · {issued.Member.Label}",
            Owner = owner,
            Width = 620,
            MinWidth = 560,
            SizeToContent = SizeToContent.Height,
            MaxHeight = 680,
            ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Background = BrushOf("#F5F8F9"),
            FontFamily = owner.FontFamily,
            Icon = owner.Icon
        };

        var tipText = Label("", 12, Emerald);
        tipText.Visibility = Visibility.Collapsed;
        bool dialogOpen = true;
        bool importing = false;
        var copier = new GuardedClipboardCopier(owner.Dispatcher ?? Dispatcher.CurrentDispatcher);

        void ShowTip(string text, bool isError = false)
        {
            if (!dialogOpen) return;
            tipText.Text = text;
            tipText.Foreground = BrushOf(isError ? Danger : Emerald);
            tipText.Visibility = string.IsNullOrWhiteSpace(text) ? Visibility.Collapsed : Visibility.Visible;
        }

        Button? copySubBtn = null;
        TextBlock? copySubCaption = null;
        Button copyShareBtn = null!;
        Button copyJsonBtn = null!;
        Button importBtn = null!;

        void HandleExport()
        {
            try
            {
                string defaultName = $"xingzhou-{SanitizeMemberFileSegment(issued.Member.Id)}.tls-nodes.json";
                var path = SaveFile("导出成员凭据（tls-nodes.json）", "TLS 节点配置 (*.json)|*.json", defaultName);
                if (path == null) return;
                File.WriteAllText(path, issued.ClientJson, new UTF8Encoding(false));
                ShowTip("已导出 tls-nodes.json。请通过可信渠道发给好友导入，导入完成后建议删除本地副本。");
            }
            catch (Exception ex)
            {
                ShowTip("导出失败：" + Message(ex), isError: true);
            }
        }

        void HandleCopySub()
        {
            if (copySubBtn == null || string.IsNullOrWhiteSpace(issued.SubUri)) return;
            copier.Copy(
                issued.SubUri,
                copySubBtn,
                "复制专属订阅链接",
                "已复制专属订阅链接（复用 443 · 证书锚定）。60 秒后仅在剪贴板未被覆盖时自动清空。",
                () => dialogOpen,
                ShowTip,
                labelElement: copySubCaption,
                countdownPrefix: "已复制订阅");
        }

        void HandleCopyShare()
        {
            if (string.IsNullOrWhiteSpace(issued.ShareUri)) return;
            copier.Copy(
                issued.ShareUri,
                copyShareBtn,
                "复制一行分享码",
                "已复制离线一行分享码（兼容 0.7.0+ 客户端）。60 秒后仅在剪贴板未被覆盖时自动清空。",
                () => dialogOpen,
                ShowTip,
                countdownPrefix: "已复制分享码");
        }

        void HandleCopyJson() => copier.Copy(
            issued.ClientJson,
            copyJsonBtn,
            "复制 JSON 配置",
            "已复制 JSON 配置至剪贴板。60 秒后仅在剪贴板未被覆盖时自动清空。",
            () => dialogOpen,
            ShowTip,
            countdownPrefix: "已复制 JSON");

        async void HandleImportLocal()
        {
            if (importing) return;
            importing = true;
            importBtn.IsEnabled = false;
            importBtn.Content = "正在加密导入…";
            try
            {
                string? resultMsg = await onImportToLocalAsync(issued.ClientJson);
                if (dialogOpen)
                {
                    importBtn.Content = "已加密导入本机";
                    ShowTip(string.IsNullOrWhiteSpace(resultMsg)
                        ? "已直接加密保存至本机 Windows DPAPI 保险库（全程未落盘明文）。"
                        : resultMsg);
                }
            }
            catch (Exception ex)
            {
                if (dialogOpen)
                {
                    importBtn.IsEnabled = true;
                    importBtn.Content = "直接加密导入本机";
                    ShowTip("本机导入失败：" + Message(ex), isError: true);
                }
            }
            finally
            {
                importing = false;
            }
        }

        bool isReality = issued.ShareUri.Contains("pbk=", StringComparison.Ordinal) ||
                         issued.ClientJson.Contains("\"reality_public_key\"", StringComparison.Ordinal);
        if (!string.IsNullOrWhiteSpace(issued.SubUri))
            (copySubBtn, copySubCaption) = BuildSubPrimaryButton(HandleCopySub, minHeight: 39, isReality: isReality);
        copyShareBtn = Btn("复制一行分享码", HandleCopyShare);
        copyJsonBtn = Btn("复制 JSON 配置", HandleCopyJson);
        importBtn = Btn("直接加密导入本机", HandleImportLocal);

        var content = BuildMemberIssuedPanel(
            issued,
            serverHost,
            serverPort,
            HandleExport,
            HandleCopyJson,
            HandleImportLocal,
            onClose: () => dlg.Close(),
            statusTip: tipText,
            copyButton: copyJsonBtn,
            importButton: importBtn,
            onCopySub: HandleCopySub,
            onCopyShare: HandleCopyShare,
            copySubButton: copySubBtn,
            copyShareButton: copyShareBtn);

        dlg.Closed += (_, _) => { dialogOpen = false; };
        dlg.Content = new Border { Padding = new Thickness(20), Child = content };
        dlg.ShowDialog();
    }

    public static void OpenRotatedSubDialog(
        Window owner,
        RotatedTlsMemberSubResult rotated,
        string serverHost,
        int serverPort)
    {
        var dlg = new Window
        {
            Title = $"已轮换专属订阅 · {rotated.Member.Label}",
            Owner = owner,
            Width = 560,
            MinWidth = 520,
            SizeToContent = SizeToContent.Height,
            ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Background = BrushOf("#F5F8F9"),
            FontFamily = owner.FontFamily,
            Icon = owner.Icon
        };

        bool dialogOpen = true;
        var copier = new GuardedClipboardCopier(owner.Dispatcher ?? Dispatcher.CurrentDispatcher);
        var tipText = Label("", 12, Emerald);
        tipText.Margin = new Thickness(0, 8, 0, 0);
        tipText.Visibility = Visibility.Collapsed;

        void ShowTip(string text, bool isError = false)
        {
            if (!dialogOpen) return;
            tipText.Text = text;
            tipText.Foreground = BrushOf(isError ? Danger : Emerald);
            tipText.Visibility = string.IsNullOrWhiteSpace(text) ? Visibility.Collapsed : Visibility.Visible;
        }

        var labelText = Label(rotated.Member.Label, 17.5, Ink, true);
        labelText.MaxWidth = 340;
        labelText.TextTrimming = TextTrimming.CharacterEllipsis;
        labelText.TextWrapping = TextWrapping.NoWrap;

        bool isRealitySub = rotated.SubUri.Contains("pbk=", StringComparison.Ordinal);
        var heroCard = PanelCard(
            Stack(
                Apart(
                    Badge("专属订阅已更新 · 仅展示一次", Emerald, EmeraldBg),
                    rotated.HotReloaded
                        ? Badge("热加载生效 · 隧道未中断", Emerald, EmeraldBg)
                        : Badge("已重启生效", Amber, AmberBg)),
                Gap(0, 8),
                Row(labelText, Gap(9), MemberIdBadge(rotated.Member.Id)),
                Gap(0, 4),
                Label($"目标网关 {serverHost}:{serverPort}  ·  复用 443 · {(isRealitySub ? "REALITY 公钥验真" : "证书 SHA-256 锚定")}", 12, Muted)),
            14, "#FAFDFC", 13);
        heroCard.BorderBrush = BrushOf(EmeraldBorder);
        heroCard.Margin = new Thickness(0, 0, 0, 10);

        var maskedBox = new Border
        {
            Background = BrushOf("#F3F7F8"),
            BorderBrush = BrushOf("#DCE6E8"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(10, 7, 10, 7),
            Margin = new Thickness(0, 8, 0, 0),
            Child = new TextBlock
            {
                Text = Subscription.MaskUri(rotated.SubUri),
                FontFamily = new FontFamily("Consolas, Cascadia Mono, Courier New"),
                FontSize = 11.8,
                Foreground = BrushOf(NeutralInk),
                TextWrapping = TextWrapping.Wrap
            }
        };

        var noticeCard = PanelCard(
            Stack(
                Label("请将新订阅链接发给成员", 13, Amber, true),
                Gap(0, 3),
                Label("旧订阅令牌已立即失效；服务端不保存明文交付副本，关闭后无法再次查看。成员当前已建立的隧道不受影响，刷新订阅时将自动保留其本地分流规则。", 12.2, "#6F4E12"),
                maskedBox),
            12, "#FFF8EC", 11);
        noticeCard.BorderBrush = BrushOf(AmberBorder);
        noticeCard.Margin = new Thickness(0, 0, 0, 10);

        Button copySubBtn = null!;
        TextBlock copySubCaption = null!;
        void HandleCopy() => copier.Copy(
            rotated.SubUri,
            copySubBtn,
            "复制专属订阅链接",
            "已复制新专属订阅链接。60 秒后仅在剪贴板未被覆盖时自动清空。",
            () => dialogOpen,
            ShowTip,
            labelElement: copySubCaption,
            countdownPrefix: "已复制订阅");

        (copySubBtn, copySubCaption) = BuildSubPrimaryButton(HandleCopy, minHeight: 40, isReality: isRealitySub);

        var actionCard = PanelCard(Stack(copySubBtn, tipText), 14, "#FFFFFF", 13);
        actionCard.Margin = new Thickness(0, 0, 0, 12);

        var closeBtn = Btn("我已妥善交付，关闭窗口", () => dlg.Close());
        closeBtn.MinHeight = 34;
        var footer = Apart(Label("复制后 60 秒按 SHA-256 自动清空剪贴板。", 11.8, Muted), closeBtn);

        dlg.Closed += (_, _) => { dialogOpen = false; };
        dlg.Content = new Border
        {
            Padding = new Thickness(20),
            Child = Stack(heroCard, noticeCard, actionCard, footer)
        };
        dlg.ShowDialog();
    }

    public static string? OpenShareImportDialog(Window owner)
    {
        string? acceptedUri = null;
        var dlg = new Window
        {
            Title = "导入分享码或专属订阅 · 行舟 Connect",
            Owner = owner,
            Width = 560,
            MinWidth = 520,
            SizeToContent = SizeToContent.Height,
            ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Background = BrushOf("#F5F8F9"),
            FontFamily = owner.FontFamily,
            Icon = owner.Icon
        };

        var header = Apart(
            Label("导入分享码 / 专属订阅", 17, Ink, true),
            Badge("DPAPI 加密入库", Emerald, EmeraldBg));

        var desc = Label(
            "粘贴好友发来的成员专属订阅链接（xingzhou://sub?...）或离线一行分享码（xingzhou://tls?...）。凭据仅写入本机 Windows DPAPI 保险库，绝不写入日志。",
            12.8, Muted);

        var input = new TextBox
        {
            Height = 86,
            FontFamily = new FontFamily("Consolas, Cascadia Mono, Courier New"),
            FontSize = 12.2,
            TextWrapping = TextWrapping.Wrap,
            AcceptsReturn = false,
            VerticalContentAlignment = VerticalAlignment.Top,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            Background = Brushes.White,
            Padding = new Thickness(10, 8, 10, 8),
            MaxLength = 4096
        };
        AutomationProperties.SetName(input, "分享码或专属订阅链接");

        var prompt = new TextBlock
        {
            Text = "粘贴 xingzhou://sub?... 或 xingzhou://tls?...",
            FontSize = 12.5,
            Foreground = BrushOf("#8398A1"),
            IsHitTestVisible = false,
            VerticalAlignment = VerticalAlignment.Top,
            Margin = new Thickness(12, 10, 12, 0),
            TextWrapping = TextWrapping.NoWrap,
            TextTrimming = TextTrimming.CharacterEllipsis
        };

        var inputHost = new Grid();
        inputHost.Children.Add(input);
        inputHost.Children.Add(prompt);

        var (detectBadge, detectText) = (
            new Border
            {
                Background = BrushOf(NeutralBg),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(8, 2, 8, 2),
                VerticalAlignment = VerticalAlignment.Center
            },
            Label("支持 0.8.0+ 专属订阅与 0.7.0+ 一行分享码", 11.8, NeutralInk, true));
        detectBadge.Child = detectText;

        var detectDetail = Label("", 11.8, Muted);
        detectDetail.Margin = new Thickness(8, 0, 0, 0);
        detectDetail.VerticalAlignment = VerticalAlignment.Center;

        var detectRow = Row(detectBadge, detectDetail);
        detectRow.Margin = new Thickness(0, 8, 0, 0);

        var errorText = Label("", 12.2, Danger);
        errorText.Margin = new Thickness(0, 6, 0, 0);
        errorText.Visibility = Visibility.Collapsed;

        var pasteBtn = SmallBtn("从剪贴板粘贴", () =>
        {
            try
            {
                if (!Clipboard.ContainsText())
                {
                    errorText.Text = "剪贴板中没有可用文本。";
                    errorText.Visibility = Visibility.Visible;
                    return;
                }
                string clip = Clipboard.GetText().Trim();
                input.Text = clip;
                input.CaretIndex = clip.Length;
                input.Focus();
            }
            catch (Exception ex)
            {
                errorText.Text = "读取剪贴板失败：" + Message(ex);
                errorText.Visibility = Visibility.Visible;
            }
        });
        pasteBtn.MinHeight = 27;
        pasteBtn.Padding = new Thickness(10, 2, 10, 2);
        pasteBtn.FontSize = 12;

        var submitBtn = StyledEmeraldButton("导入节点", () => { }, minHeight: 36, fontSize: 13.5);
        submitBtn.IsDefault = true;

        void UpdateDetection()
        {
            string trimmed = input.Text.Trim();
            prompt.Visibility = string.IsNullOrEmpty(input.Text) ? Visibility.Visible : Visibility.Collapsed;
            errorText.Visibility = Visibility.Collapsed;

            if (string.IsNullOrEmpty(trimmed))
            {
                detectBadge.Background = BrushOf(NeutralBg);
                detectText.Text = "支持 0.8.0+ 专属订阅与 0.7.0+ 一行分享码";
                detectText.Foreground = BrushOf(NeutralInk);
                detectDetail.Text = "";
                submitBtn.Content = "导入节点";
            }
            else if (Subscription.IsSubUri(trimmed))
            {
                bool reality = trimmed.Contains("pbk=", StringComparison.Ordinal);
                detectBadge.Background = BrushOf(EmeraldBg);
                detectText.Text = reality ? "已识别：REALITY 专属订阅" : "已识别：专属订阅链接";
                detectText.Foreground = BrushOf(Emerald);
                detectDetail.Text = reality ? "复用 443 · REALITY 公钥验真 · 联网同步" : "复用 443 · 证书锚定 · 联网同步";
                submitBtn.Content = "同步并导入";
            }
            else if (Subscription.IsShareUri(trimmed))
            {
                bool reality = trimmed.Contains("pbk=", StringComparison.Ordinal);
                detectBadge.Background = BrushOf("#E8F4F5");
                detectText.Text = reality ? "已识别：REALITY 一行分享码" : "已识别：离线一行分享码";
                detectText.Foreground = BrushOf("#23688A");
                detectDetail.Text = reality ? "REALITY 防阻断 · 离线解析 · 立即入库" : "离线解析 · 立即入库";
                submitBtn.Content = "立即导入";
            }
            else
            {
                detectBadge.Background = BrushOf(AmberBg);
                detectText.Text = "格式暂未识别";
                detectText.Foreground = BrushOf(Amber);
                detectDetail.Text = "需以 xingzhou://sub? 或 xingzhou://tls? 开头";
                submitBtn.Content = "导入节点";
            }
        }

        input.TextChanged += (_, _) => UpdateDetection();

        void Submit()
        {
            string trimmed = input.Text.Trim();
            if (!Subscription.IsSupportedUri(trimmed))
            {
                errorText.Text = "请粘贴有效的 xingzhou://sub?... 专属订阅链接或 xingzhou://tls?... 一行分享码。";
                errorText.Visibility = Visibility.Visible;
                input.Focus();
                return;
            }
            acceptedUri = trimmed;
            dlg.DialogResult = true;
            dlg.Close();
        }
        submitBtn.Click += (_, _) => Submit();

        var cancelBtn = Btn("取消", () => dlg.Close());
        cancelBtn.IsCancel = true;

        var card = PanelCard(
            Stack(
                header,
                Gap(0, 7),
                desc,
                Gap(0, 12),
                Apart(Label("链接或分享码内容", 12.5, Muted, true), pasteBtn),
                Gap(0, 6),
                inputHost,
                detectRow,
                errorText),
            18, "#FFFFFF", 14);
        card.Margin = new Thickness(0, 0, 0, 14);

        var footerRight = Row();
        AddActions(footerRight, cancelBtn, submitBtn);
        var footer = Apart(Label("刷新订阅时严格保留本地分流规则。", 11.8, Muted), footerRight);

        dlg.Content = new Border
        {
            Padding = new Thickness(20),
            Child = Stack(card, footer)
        };
        dlg.Loaded += (_, _) =>
        {
            UpdateDetection();
            input.Focus();
        };
        return dlg.ShowDialog() == true ? acceptedUri : null;
    }

    public static bool ConfirmRevokeMember(Window owner, TlsMemberRecord member, string serverName)
    {
        var dlg = new Window
        {
            Title = "确认吊销成员凭据 · 行舟 Connect",
            Owner = owner,
            Width = 500,
            MinWidth = 460,
            SizeToContent = SizeToContent.Height,
            ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Background = BrushOf("#F5F8F9"),
            FontFamily = owner.FontFamily,
            Icon = owner.Icon
        };

        var header = Apart(
            Row(Label("零中断一键吊销", 16.5, Danger, true), Gap(8), MemberIdBadge(member.Id)),
            Badge(serverName, NeutralInk, NeutralBg));

        string subNotice = member.HasSubscription ? "其专属订阅链接也将立即失效。" : "";
        var message = Label(
            $"确认立即吊销「{member.Label}」（{member.Id}）？\n\n该成员的所有活跃连接将在 1 秒内中断且无法重连，密钥将被永久清除。{subNotice}\n主机所有者与其他活跃成员的连接完全不受影响。",
            13.5, Ink);
        message.Margin = new Thickness(0, 10, 0, 0);

        var statsText = Label(
            $"当前在线 {member.ActiveSessions} · 累计 {FormatMemberBytes(member.RxBytes, member.TxBytes)} · 签发于 {FormatMemberTime(member.CreatedUtc)}",
            12, Muted);
        statsText.Margin = new Thickness(0, 10, 0, 0);

        var card = PanelCard(Stack(header, message, statsText), 18, "#FFF8F6", 14);
        card.BorderBrush = BrushOf(DangerBorder);
        card.Margin = new Thickness(0, 0, 0, 14);

        var cancelBtn = Btn("取消", () => dlg.Close());
        cancelBtn.IsCancel = true;

        var confirmBtn = Btn("确认立即吊销", () =>
        {
            dlg.DialogResult = true;
            dlg.Close();
        });
        confirmBtn.MinHeight = 36;
        confirmBtn.Padding = new Thickness(16, 5, 16, 5);
        confirmBtn.FontWeight = FontWeights.SemiBold;
        confirmBtn.Background = BrushOf(Danger);
        confirmBtn.BorderBrush = BrushOf(Danger);
        confirmBtn.Foreground = Brushes.White;

        var actions = Row();
        AddActions(actions, cancelBtn, confirmBtn);
        var footer = Apart(Label("此操作不可撤销。", 12, Muted), actions);

        dlg.Content = new Border { Padding = new Thickness(20), Child = Stack(card, footer) };
        return dlg.ShowDialog() == true;
    }
}
