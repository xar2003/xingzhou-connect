namespace Xingzhou.Desktop;

public partial class Shell
{
    void BrowserPage()
    {
        bool registered = !preview && BrowserBridge.Registered();
        string[] active = bridge?.Active ?? [];
        Body.Children.Add(PanelCard(Stack(Apart(Label("浏览器页面控制", 17, Ink, true), Badge(registered ? "已登记" : "未登记", registered ? Green : Muted)),
              Gap(0, 10), Label("可选功能。普通网页首次访问时，按域名询问出口。", 14, Muted), Gap(0, 16),
              Row(Btn("打开扩展目录", () => Try(() => OpenFolder(BrowserBridge.Extension))), Gap(10),
                  Btn(registered ? "取消登记" : "登记本机接口", () => Try(() =>
                  {
                      if (registered) bridge?.Unregister(); else BrowserBridge.Register(); Go(3);
                  }), !registered)))));
        var list = Stack(Apart(Label("连接状态", 16, Ink, true), Label($"{active.Length} 个浏览器在线", 13, Muted)));
        foreach (var proc in new[] { "chrome.exe", "msedge.exe" }.Concat(active).Distinct())
        {
            string name = proc switch { "chrome.exe" => "Google Chrome", "msedge.exe" => "Microsoft Edge", _ => proc };
            bool online = active.Contains(proc);
            var route = Selected?.Apps.FirstOrDefault(a => a.Match.Equals(proc, StringComparison.OrdinalIgnoreCase))?.Via;
            list.Children.Add(Divider());
            list.Children.Add(Apart(Stack(Label(name, 14, Ink, true), Label(route == "web" ? "按网站" : "当前未设为按网站", 13, Muted)), Badge(online ? "已连接" : "未连接", online ? Green : Muted, online ? "#DFF4F0" : "#F0F4F6")));
        }
        Body.Children.Add(PanelCard(list));
        Body.Children.Add(Label("在 chrome://extensions 或 edge://extensions 加载上方目录。浏览器应用选择「按网站」并连接节点后生效。", 13, Muted));
        AddActions(Buttons, Btn("管理分流规则", () => Go(2)));
        Say("只发送域名和请求编号到本机，不传输网址路径和页面内容。");
    }
    Window? pendingAsk;
    void ClosePendingAsk()
    {
        if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(ClosePendingAsk); return; }
        if (pendingAsk is { } dialog)
        {
            pendingAsk = null;
            try { dialog.Close(); } catch { }
        }
    }
    async Task<bool> AskSite(BrowserPeer peer, string host, string? requestedVia = null)
    {
        var node = Selected; var active = session; var id = current;
        if (node == null || active == null || !sessionConnected || !peer.Enabled(node) || !BrowserBridge.ValidAsk(host, new string('a', 24))) return false;
        if (node.Sites.Any(r => host == r.Match || r.Suffix && host.EndsWith("." + r.Match, StringComparison.Ordinal))) return true;
        var secondary = activeSecondaryNode ?? ResolveSecondary(id, node);
        string via = "";
        if (!string.IsNullOrEmpty(requestedVia))
        {
            if (requestedVia == "secondary" && secondary == null) return false;
            if (requestedVia is not ("once" or "direct" or "proxy" or "secondary")) return false;
            via = requestedVia;
        }
        else
        {
            var dialog = new Window
            {
                Title = "新网站 · 行舟 Connect",
                Width = secondary != null ? 580 : 508,
                SizeToContent = SizeToContent.Height,
                WindowStartupLocation = IsVisible ? WindowStartupLocation.CenterOwner : WindowStartupLocation.CenterScreen,
                ResizeMode = ResizeMode.NoResize,
                FontFamily = FontFamily,
                Icon = Icon,
                ShowInTaskbar = !IsVisible
            };
            if (IsVisible) dialog.Owner = this;
            void Pick(string value) { via = value; dialog.DialogResult = true; }
            var actionList = new List<UIElement>
            {
                Btn("取消", () => dialog.Close()), Gap(9),
                Btn("仅本次", () => Pick("once")), Gap(9),
                Btn("直连", () => Pick("direct")), Gap(9)
            };
            if (secondary != null)
            {
                var secBtn = Btn($"走{Node.SecondaryExitLabelOf(secondary)}", () => Pick("secondary"));
                secBtn.Background = BrushOf("#EEF3FD");
                secBtn.BorderBrush = BrushOf("#B8CEF5");
                secBtn.Foreground = BrushOf("#1E5AA8");
                secBtn.FontWeight = FontWeights.SemiBold;
                actionList.Add(secBtn);
                actionList.Add(Gap(9));
            }
            actionList.Add(Btn(secondary != null ? $"走{node.PrimaryExitLabel}" : "走节点", () => Pick("proxy"), true));
            var actions = Row([.. actionList]);
            actions.HorizontalAlignment = HorizontalAlignment.Right;
            var panel = Stack(Label(peer.Image + "  ·  选择出口", 13, Muted), Gap(0, 9), Label(host, 20, Ink, true), Gap(0, 10),
                Label(secondary != null
                    ? $"选择直连、{node.PrimaryExitLabel}或{Node.SecondaryExitLabelOf(secondary)}会保存此域名。仅本次使用默认出口。"
                    : "选择直连或节点会保存此域名。仅本次使用默认出口。", 13, Muted), Gap(0, 22), actions);
            panel.Margin = new Thickness(24); dialog.Content = panel;
            pendingAsk = dialog;
            bool? accepted;
            try { accepted = dialog.ShowDialog(); }
            finally { if (ReferenceEquals(pendingAsk, dialog)) pendingAsk = null; }
            if (accepted != true || session != active || !sessionConnected || Selected != node) return false;
        }
        if (via == "once") return true;
        var next = node with { Sites = [.. node.Sites, new Rule(host, via)] };
        try
        {
            Validation.Check(next);
            // R8: Require live kernel APPLIED receipt BEFORE saving to profile storage.
            // Any REJECTED (conflict/full/no_engine/timeout) throws InputError and NEVER saves silently.
            await active.ApplySite(host, via);
            if (active != session || !sessionConnected || current != id) return false;
            storage.Save(id, next); nodes[id] = next;
            await bridge!.Sync();
            return true;
        }
        catch (InputError e)
        {
            Say("网站规则已被内核拒绝，未保存到节点：" + e.Message, true);
            return false;
        }
        catch (Exception e)
        {
            Say("网站选择未能确认，未保存到节点：" + Message(e), true);
            return false;
        }
    }
}
