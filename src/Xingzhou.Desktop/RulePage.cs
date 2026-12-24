namespace Xingzhou.Desktop;

public partial class Shell
{
    static readonly string[] labels = ["节点", "直连", "阻止", "按网站"];
    static readonly string[] via = ["proxy", "direct", "deny", "web"];
    void RulesPage()
    {
        var node = Selected;
        if (node == null)
        {
            Body.Children.Add(PanelCard(Apart(Label("规则跟随节点独立保存。"), Btn("添加节点", () => NewNode(), true))));
            return;
        }
        bool locked = session != null;
        var apps = node.Apps.ToList(); var sites = node.Sites.ToList();
        var fallback = Dropdown(labels.Take(2), node.Default == "direct" ? 1 : 0);
        var ask = new CheckBox { Content = "新网站先询问", IsChecked = node.AskBrowser, VerticalContentAlignment = VerticalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
        var header = Pair(Field("未匹配时的默认出口", fallback), Stack(Gap(0, 29), ask), 1.2, 26);
        header.IsEnabled = !locked;
        var kind = Dropdown(["应用程序", "网站域名"], 0);
        var entry = Input("", 255);
        entry.ToolTip = "例如 browser.exe 或 example.org";
        var route = Dropdown(labels, 0);
        var suffix = new CheckBox { Content = "包含子域名", VerticalContentAlignment = VerticalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
        var pick = Btn("选程序", () => Try(() =>
        {
            string? p = Choose("选择程序", "应用程序|*.exe");
            if (p != null) entry.Text = Path.GetFileName(p);
        }));
        var pickRunning = Btn("运行中", () => Try(() =>
        {
            var procs = Process.GetProcesses();
            var names = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
            using var self = Process.GetCurrentProcess();
            int currentSession = self.SessionId;
            foreach (var process in procs) using (process)
            {
                try { if (process.SessionId == currentSession) names.Add(process.ProcessName + ".exe"); }
                catch (Exception ex) when (ex is InvalidOperationException or Win32Exception) { }
            }
            var filter = Input(); var installed = new ListBox { ItemsSource = names, Height = 312, FontSize = 14, Padding = new Thickness(7) };
            var dlg = new Window { Title = "运行中的应用", Owner = this, Width = 430, Height = 504, WindowStartupLocation = WindowStartupLocation.CenterOwner, Icon = Icon, FontFamily = FontFamily };
            filter.TextChanged += (_, _) => installed.ItemsSource = names.Where(s => s.Contains(filter.Text, StringComparison.OrdinalIgnoreCase)).ToList();
            void Pick() { if (installed.SelectedItem is string chosen) { entry.Text = chosen; dlg.DialogResult = true; } }
            installed.MouseDoubleClick += (_, _) => Pick();
            var content = Stack(filter, Gap(0, 12), installed, Gap(0, 12), Btn("选择", Pick, true));
            content.Margin = new Thickness(21); dlg.Content = content; dlg.ShowDialog();
        }));
        var visible = Stack();
        bool app = true;
        void Render()
        {
            visible.Children.Clear();
            visible.Children.Add(Apart(Label(app ? "应用程序" : "网站域名", 16, Ink, true), Label($"{apps.Count} 个应用   ·   {sites.Count} 个网站", 13, Muted)));
            var source = app ? apps : sites;
            if (source.Count == 0)
            {
                visible.Children.Add(Gap(0, 18)); visible.Children.Add(Label(app ? "暂时没有应用规则，所有应用使用默认出口。" : "只有设为「按网站」的应用使用网站规则。", 13, Muted));
            }
            foreach (var item in source)
            {
                visible.Children.Add(Divider());
                var text = Label(item.Match + (item.Suffix ? "   ·   含子域名" : ""), 14, Ink, true);
                var badge = Badge(labels[Array.IndexOf(via, item.Via)]);
                var actions = Row(badge);
                if (!locked)
                {
                    AddActions(actions, Btn("编辑", () => { entry.Text = item.Match; route.SelectedIndex = Array.IndexOf(via, item.Via); suffix.IsChecked = item.Suffix; entry.Focus(); }),
                        Btn("移除", () => { source.Remove(item); Render(); Say("已从草稿移除，保存后生效。"); }));
                }
                visible.Children.Add(Apart(text, actions));
            }
        }
        void Change()
        {
            app = kind.SelectedIndex == 0;
            suffix.Visibility = app ? Visibility.Collapsed : Visibility.Visible;
            pick.Visibility = pickRunning.Visibility = app ? Visibility.Visible : Visibility.Collapsed;
            entry.Text = ""; route.ItemsSource = app ? labels : labels.Take(3).ToArray(); route.SelectedIndex = 0;
            Render();
        }
        kind.SelectionChanged += (_, _) => Change();
        var add = Btn("添加或更新", () => Try(() =>
        {
            string match = app ? Validation.AppName(entry.Text.Trim()) : Validation.Domain(entry.Text);
            var source = app ? apps : sites;
            var rule = new Rule(match, via[route.SelectedIndex], !app && suffix.IsChecked == true);
            int existing = source.FindIndex(r => r.Match.Equals(match, StringComparison.OrdinalIgnoreCase));
            if (existing < 0) source.Insert(0, rule); else source[existing] = rule;
            Render(); entry.Clear(); Say("已更新草稿，点击保存后生效。");
        }), true);
        var addPane = Stack(Pair(kind, Pair(entry, route, 2.5, 10), 0.3, 10), Gap(0, 10), Apart(Row(suffix, pick, Gap(9), pickRunning), add));
        Change();
        Body.Children.Add(PanelCard(header, 19));
        if (!locked) Body.Children.Add(PanelCard(addPane, 19));
        else Body.Children.Add(PanelCard(kind, 15));
        Body.Children.Add(PanelCard(visible, 19));
        if (!locked)
        {
            AddActions(Buttons, Btn("撤销", () => Go(2)), ActionButton("保存规则", () => During(async () =>
            {
                var next = node with { Apps = apps.ToArray(), Sites = sites.ToArray(), Default = via[fallback.SelectedIndex], AskBrowser = ask.IsChecked == true };
                Validation.Check(next);
                await Task.Run(async () => { parts.Prepare(next.Mode); await engine.Check(next); storage.Save(current, next); });
                nodes[current] = next; Go(2); Say("分流规则已保存。");
            }), true));
        }
        Say(locked ? "连接中可查看规则。结束本次连接后可编辑。" : "应用按文件名匹配。域名规则仅用于「按网站」的应用。");
    }
}
