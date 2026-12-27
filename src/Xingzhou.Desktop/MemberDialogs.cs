namespace Xingzhou.Desktop;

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
        b.Padding = new Thickness(16, 6, 16, 6);
        b.FontSize = fontSize;
        b.FontWeight = FontWeights.SemiBold;
        b.Background = BrushOf(Emerald);
        b.BorderBrush = BrushOf(Emerald);
        b.Foreground = Brushes.White;
        return b;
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
            "为副机或信得过的亲友签发独立 PSK 凭据（标准 tls-nodes.json，兼容 0.5.0/0.6.0/0.7.0 客户端），不与其他成员共用密钥，随时可一键零中断单独吊销。",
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
        Button? importButton = null)
    {
        var onceBadge = Badge("已签发 · 仅展示一次", Emerald, EmeraldBg);
        var reloadBadge = issued.HotReloaded
            ? Badge("热加载生效 · 在线连接未中断", Emerald, EmeraldBg)
            : Badge("已重启生效", Amber, AmberBg);

        var labelText = Label(issued.Member.Label, 19, Ink, true);
        labelText.MaxWidth = 360;
        labelText.TextTrimming = TextTrimming.CharacterEllipsis;
        labelText.TextWrapping = TextWrapping.NoWrap;

        var titleRow = Row(labelText, Gap(10), MemberIdBadge(issued.Member.Id));
        titleRow.Margin = new Thickness(0, 10, 0, 0);

        string createdText = FormatMemberTime(issued.Member.CreatedUtc);
        var metaText = Label(
            $"目标网关 {serverHost}:{serverPort}  ·  标准 tls-nodes.json（兼容 0.5.0 / 0.6.0 / 0.7.0 客户端）  ·  签发于 {createdText}",
            12.5, Muted);
        metaText.Margin = new Thickness(0, 6, 0, 0);

        var heroCard = PanelCard(
            Stack(Apart(onceBadge, reloadBadge), titleRow, metaText),
            16, "#FAFDFC", 14);
        heroCard.BorderBrush = BrushOf(EmeraldBorder);
        heroCard.Margin = new Thickness(0, 0, 0, 12);

        var noticeTitle = Label("一次性安全交付说明", 13.5, Amber, true);
        var noticeBody = Label(
            "服务端不保留明文交付副本；关闭本窗口后无法再次查看该密钥（如遗失，吊销后 3 秒重新签发即可）。",
            13, "#6F4E12");
        noticeBody.Margin = new Thickness(0, 4, 0, 0);
        var noticeSub = Label(
            "此凭据与主密钥及其他所有成员完全隔离，随时可在服务器部署页一键零中断单独吊销。",
            12, Muted);
        noticeSub.Margin = new Thickness(0, 4, 0, 0);

        var noticeCard = PanelCard(Stack(noticeTitle, noticeBody, noticeSub), 14, "#FFF8EC", 12);
        noticeCard.BorderBrush = BrushOf(AmberBorder);
        noticeCard.Margin = new Thickness(0, 0, 0, 12);

        var exportBtn = StyledEmeraldButton("导出给好友（保存 tls-nodes.json）", onExport, minHeight: 42, fontSize: 13.5);
        exportBtn.HorizontalAlignment = HorizontalAlignment.Stretch;
        AutomationProperties.SetName(exportBtn, "导出给好友（保存 tls-nodes.json）");

        var copyBtn = copyButton ?? Btn("复制导入配置（60 秒自动清空）", onCopy);
        copyBtn.MinHeight = 39;
        copyBtn.FontSize = 13;
        copyBtn.HorizontalAlignment = HorizontalAlignment.Stretch;
        AutomationProperties.SetName(copyBtn, "复制导入配置（60 秒自动清空）");

        var importBtn = importButton ?? Btn("直接加密导入本机", onImportLocal);
        importBtn.MinHeight = 39;
        importBtn.FontSize = 13;
        importBtn.HorizontalAlignment = HorizontalAlignment.Stretch;
        AutomationProperties.SetName(importBtn, "直接加密导入本机");

        var secondaryRow = Pair(copyBtn, importBtn, 1.15, 12);
        secondaryRow.Margin = new Thickness(0, 10, 0, 0);

        var tipText = statusTip ?? Label("", 12.5, Emerald);
        tipText.Margin = new Thickness(0, 10, 0, 0);
        tipText.Visibility = string.IsNullOrWhiteSpace(tipText.Text) ? Visibility.Collapsed : Visibility.Visible;

        var actionsCard = PanelCard(
            Stack(
                Label("选择交付方式", 14, Ink, true),
                Gap(0, 4),
                Label("建议优先导出后经可信渠道发给好友，或直接加密写入本机 Windows DPAPI 保险库。", 12, Muted),
                Gap(0, 12),
                exportBtn,
                secondaryRow,
                tipText),
            16, "#FFFFFF", 14);
        actionsCard.Margin = new Thickness(0, 0, 0, onClose != null ? 14 : 0);

        var parts = new List<UIElement> { heroCard, noticeCard, actionsCard };
        if (onClose != null)
        {
            var closeBtn = Btn("我已妥善交付，关闭窗口", onClose);
            closeBtn.MinHeight = 36;
            string footNote = issued.HotReloaded
                ? "已通过本地控制套接字零中断热加载生效。"
                : "服务端已安全重启并载入新凭据。";
            parts.Add(Apart(Label(footNote, 12, Muted), closeBtn));
        }

        return Stack([.. parts]);
    }

    public static void OpenMemberHandoverDialog(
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
            Width = 650,
            MinWidth = 610,
            SizeToContent = SizeToContent.Height,
            MaxHeight = 680,
            ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Background = BrushOf("#F5F8F9"),
            FontFamily = owner.FontFamily,
            Icon = owner.Icon
        };

        var tipText = Label("", 12.5, Emerald);
        tipText.Visibility = Visibility.Collapsed;
        bool dialogOpen = true;
        bool importing = false;

        DispatcherTimer? clipboardTimer = null;
        byte[]? activeClipboardHash = null;
        int secondsLeft = 0;

        void ShowTip(string text, bool isError = false)
        {
            if (!dialogOpen) return;
            tipText.Text = text;
            tipText.Foreground = BrushOf(isError ? Danger : Emerald);
            tipText.Visibility = string.IsNullOrWhiteSpace(text) ? Visibility.Collapsed : Visibility.Visible;
        }

        Button copyBtn = null!;
        Button importBtn = null!;

        void StopAndResetCopyLabel()
        {
            clipboardTimer?.Stop();
            clipboardTimer = null;
            if (dialogOpen)
                copyBtn.Content = "复制导入配置（60 秒自动清空）";
        }

        void HandleExport()
        {
            try
            {
                string defaultName = $"xingzhou-{SanitizeMemberFileSegment(issued.Member.Id)}.tls-nodes.json";
                var path = SaveFile("导出成员凭据（tls-nodes.json）", "TLS 节点配置 (*.json)|*.json", defaultName);
                if (path == null) return;
                File.WriteAllText(path, issued.ClientJson, new UTF8Encoding(false));
                ShowTip("已导出。请通过可信渠道发送给好友导入，导入完成后建议删除本地副本；若凭据泄露可随时一键吊销。");
            }
            catch (Exception ex)
            {
                ShowTip("导出失败：" + Message(ex), isError: true);
            }
        }

        void HandleCopy()
        {
            try
            {
                string payload = issued.ClientJson;
                activeClipboardHash = SHA256.HashData(Encoding.UTF8.GetBytes(payload));
                Clipboard.SetText(payload);

                clipboardTimer?.Stop();
                secondsLeft = 60;
                copyBtn.Content = $"已复制（{secondsLeft}s 后自动清空）";
                ShowTip("已复制导入配置至剪贴板。60 秒后仅在剪贴板未被其他内容覆盖时自动清空。");

                var timerDispatcher = owner.Dispatcher ?? Dispatcher.CurrentDispatcher;
                clipboardTimer = new DispatcherTimer(DispatcherPriority.Background, timerDispatcher)
                {
                    Interval = TimeSpan.FromSeconds(1)
                };
                clipboardTimer.Tick += (_, _) =>
                {
                    secondsLeft--;
                    if (secondsLeft > 0)
                    {
                        if (dialogOpen)
                            copyBtn.Content = $"已复制（{secondsLeft}s 后自动清空）";
                        return;
                    }

                    byte[]? expectedHash = activeClipboardHash;
                    activeClipboardHash = null;
                    StopAndResetCopyLabel();

                    if (expectedHash == null) return;
                    try
                    {
                        if (!Clipboard.ContainsText()) return;
                        string currentText = Clipboard.GetText();
                        byte[] currentHash = SHA256.HashData(Encoding.UTF8.GetBytes(currentText));
                        if (CryptographicOperations.FixedTimeEquals(currentHash, expectedHash))
                        {
                            Clipboard.Clear();
                            ShowTip("已满 60 秒，剪贴板中的临时配置已自动清空。");
                        }
                        else
                        {
                            ShowTip("检测到剪贴板内容已变化，已保留您当前的剪贴板内容。");
                        }
                    }
                    catch
                    {
                        // Ignore clipboard lock/COM contention during background clear.
                    }
                };
                clipboardTimer.Start();
            }
            catch (Exception ex)
            {
                ShowTip("复制失败：" + Message(ex), isError: true);
            }
        }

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

        copyBtn = Btn("复制导入配置（60 秒自动清空）", HandleCopy);
        importBtn = Btn("直接加密导入本机", HandleImportLocal);

        var content = BuildMemberIssuedPanel(
            issued,
            serverHost,
            serverPort,
            HandleExport,
            HandleCopy,
            HandleImportLocal,
            onClose: () => dlg.Close(),
            statusTip: tipText,
            copyButton: copyBtn,
            importButton: importBtn);

        dlg.Closed += (_, _) => { dialogOpen = false; };
        dlg.Content = new Border { Padding = new Thickness(20), Child = content };
        dlg.ShowDialog();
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

        var message = Label(
            $"确认立即吊销「{member.Label}」（{member.Id}）？\n\n该成员的所有活跃连接将在 1 秒内中断且无法重连，密钥将被永久清除。\n主机所有者与其他活跃成员的连接完全不受影响。",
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
