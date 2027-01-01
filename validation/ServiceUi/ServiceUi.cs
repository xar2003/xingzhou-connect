using System.Diagnostics;
using System.IO;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Threading;
using Xingzhou;
using Xingzhou.Desktop;

// Drives the actual WPF click handlers on the dispatcher. No keyboard or
// pointer injection, no TUN request, no test hook in the production shell.
internal static class ServiceUi
{
    static IEnumerable<FrameworkElement> Tree(DependencyObject root)
    {
        if (root is FrameworkElement current) yield return current;
        foreach (var child in LogicalTreeHelper.GetChildren(root).OfType<DependencyObject>())
            foreach (var element in Tree(child)) yield return element;
    }
    static void Expect(bool valid, string stage)
    {
        if (!valid) throw new InvalidDataException(stage);
        Console.WriteLine("PASS " + stage);
    }
    [STAThread]
    public static int Main(string[] args)
    {
        if (args is not ["--controls"] && (args.Length != 11 || args[0] != "--install-on-lan")) return 2;
        using var mutex = new Mutex(true, args[0] == "--controls" ? @"Local\Xingzhou.Connect.UiSmokeTest" : @"Local\Xingzhou.Connect.App", out bool owner);
        if (!owner) return 3;
        var app = new App();
        app.InitializeComponent();
        app.ShutdownMode = ShutdownMode.OnExplicitShutdown;
        app.Dispatcher.InvokeAsync(async () =>
        {
            int code = 1;
            try { await Run(args); code = 0; }
            catch (Exception e)
            {
                Console.WriteLine("FAILED " + e.GetType().Name + " " + e.TargetSite?.Name);
                if (e is InputError or InvalidDataException) Console.WriteLine(e.Message);
            }
            finally { app.Shutdown(code); }
        });
        return app.Run();
    }

    static async Task Run(string[] args)
    {
        bool dry = args[0] == "--controls";
        DeployTarget? t = null;
        string arch = "", name = "";
        Guid scope = Guid.NewGuid();
        if (!dry)
        {
            var a = args;
            if (!Guid.TryParseExact(a[10], "N", out scope) || !DeployTarget.PrivateV4(a[2]) || !DeployTarget.PrivateV4(a[7])) throw new InvalidDataException("arguments");
            t = new DeployTarget(a[2], 22, a[4], a[5], a[6], a[1], int.Parse(a[3]));
            t.Check();
            var nic = t.Source();
            Expect(nic?.Source == a[7] && NetworkInterface.GetAllNetworkInterfaces().Single(n => n.Id == nic.Id)
                .GetIPProperties().GatewayAddresses.All(g => g.Address.AddressFamily != AddressFamily.InterNetwork), "direct non-default interface");
            (name, arch) = await new ServerLink(t).Identify(default);
            Expect(name == a[8] && arch == "arm64", "known SSH target");
            var bytes = Deployment.ReadImage(Deployment.Embedded(typeof(App).Assembly, arch), arch);
            Expect(Convert.ToHexString(SHA256.HashData(bytes)) == a[9].ToUpperInvariant(), "embedded server digest");
        }
        string basePath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "XingzhouServiceLab-" + scope.ToString("N"));
        Expect(!Directory.Exists(basePath), "empty isolated profile root");
        var store = new Storage(basePath);
        var parts = Components.BuiltIn(store, typeof(App).Assembly);
        var window = new Shell(store, parts, dry);
        var surface = (FrameworkElement)window.FindName("Surface");
        var message = (TextBlock)window.FindName("Feedback");
        var panel = (FrameworkElement)window.FindName("Body");
        IEnumerable<Button> Buttons() => Tree(surface).OfType<Button>();
        bool Match(Button button, string title) => button.Content as string == title || AutomationProperties.GetName(button) == title;
        bool Has(string title) => Buttons().Any(b => Match(b, title));
        async Task Press(string title)
        {
            var button = Buttons().Single(b => Match(b, title));
            if (!button.IsEnabled) throw new InvalidDataException("button disabled");
            button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            var timer = Stopwatch.StartNew();
            while (!surface.IsEnabled)
            {
                if (timer.Elapsed > TimeSpan.FromMinutes(16)) throw new TimeoutException();
                await Task.Delay(75);
            }
            await Dispatcher.Yield(DispatcherPriority.Background);
            Console.WriteLine("CLICK " + title);
        }
        void Fill(string label, string text)
        {
            var field = Tree(panel).Single(e => AutomationProperties.GetName(e) == label);
            Tree(field).OfType<TextBox>().Single().Text = text;
        }
        try
        {
            Expect(Has("粘贴口令上车") && Has("一键部署开服"), "0.9.8 beginner dual-card carpool home visible");
            await Press("服务器部署");
            Expect(Has("① 初始化密钥并检查服务器") && !Has("部署并导入") && !Has("卸载"), "beginner mode default, no write before inspection");
            var pwdField = Tree(panel).Single(e => AutomationProperties.GetName(e) == "云商一次性初始密码");
            Expect(pwdField is PasswordBox, "initial password uses WPF PasswordBox, never TextBox");
            Expect(Tree(panel).OfType<TextBlock>().Any(tb => tb.Text == "填服务器信息") &&
                   Tree(panel).OfType<TextBlock>().Any(tb => tb.Text == "初始化安全密钥") &&
                   Tree(panel).OfType<TextBlock>().Any(tb => tb.Text == "部署 AnyTLS") &&
                   Tree(panel).OfType<TextBlock>().Any(tb => tb.Text == "校验端口并连接"), "4-step beginner stepper visible");

            await Press("进阶：已有 SSH 私钥");
            Expect(Has("检查服务器") && !Has("部署并导入") && !Has("卸载"), "no write before inspection");
            var protocol = Tree(panel).OfType<ComboBox>().Single();
            protocol.SelectedIndex = 2;
            Expect(!Has("检查服务器") && Has("设置 TCP 节点"), "TCP has no installer");
            protocol.SelectedIndex = t?.Mode == "awg" ? 1 : 0;
            Fill("服务器 IPv4", t?.Host ?? "192.168.42.20");
            Fill("SSH 用户", t?.User ?? "example");
            Fill("SSH 端口", "22");
            Fill("UDP 端口", t?.Port.ToString() ?? "51820");
            Fill("SSH 私钥文件", t?.Identity ?? "");
            Fill("主机公钥记录  ·  known_hosts", t?.KnownHosts ?? "");
            Expect(Has("检查服务器") && !Has("部署并导入"), "field wiring and target reset");
            if (dry)
            {
                protocol.SelectedIndex = 3;
                Expect(Has("检查服务器") && !Has("部署并导入") && !Has("卸载"), "AnyTLS no write before inspection");
                var tcpPortBox = Tree(Tree(panel).Single(e => AutomationProperties.GetName(e) == "TCP 端口")).OfType<TextBox>().Single();
                Expect(tcpPortBox.Text == "443", "AnyTLS auto port switch to 443");
                await Press("展开高级选项");
                Fill("TCP 端口", "8443");
                Fill("伪装域名 (SNI)", "edge.example.org");
                Fill("遥测网卡", "enp1s0");
                Expect(Has("检查服务器") && !Has("部署并导入") && !Has("卸载"), "AnyTLS field wiring and target reset");
                Fill("TCP 端口", "443");
                await Press("新手推荐：初始密码转密钥（用后即毁）");
                Expect(Has("① 初始化密钥并检查服务器") && !Has("部署并导入"), "switch back to beginner mode cleanly");
                await Press("进阶：已有 SSH 私钥");
                protocol.SelectedIndex = 0;
                var udpPortBox = Tree(Tree(panel).Single(e => AutomationProperties.GetName(e) == "UDP 端口")).OfType<TextBox>().Single();
                Expect(udpPortBox.Text == "51820", "WG auto port switch back to 51820");
                Expect(!Has("部署新服务器"), "empty profile shows zero saved-server switcher clutter");

                await Press("节点设置");
                var roleBox = Tree(panel).Single(e => AutomationProperties.GetName(e) == "节点角色标签") as TextBox;
                Expect(roleBox != null, "node role label input visible");
                await Press("角色快捷填入 住宅纯净");
                Expect(roleBox!.Text == "住宅纯净", "role quick-fill residential chip works");
                await Press("角色快捷填入 高速常规");
                Expect(roleBox.Text == "高速常规", "role quick-fill datacenter chip works");
                await Press("角色快捷填入 清空");
                Expect(roleBox.Text == "", "role quick-fill clear chip works");
                await Press("AnyTLS · TD-TLS-1");
                var secBox = Tree(panel).Single(e => AutomationProperties.GetName(e) == "副出口节点") as ComboBox;
                Expect(secBox != null && secBox.Visibility == Visibility.Visible, "dual-exit secondary dropdown visible for AnyTLS");
                var realityPubBox = Tree(panel).Single(e => AutomationProperties.GetName(e) == "REALITY 公钥（43 位 Base64Url）") as TextBox;
                Expect(realityPubBox != null, "REALITY public key input wired for new AnyTLS node");
                await Press("SNI 快捷填入 learn.microsoft.com");
                var sniBox = Tree(panel).Single(e => AutomationProperties.GetName(e) == "SNI 域名（伪装目标）") as TextBox;
                Expect(sniBox != null && sniBox.Text == "learn.microsoft.com", "REALITY SNI preset chip works");
                await Press("传统证书钉扎（兼容旧版）");
                await Press("REALITY 防阻断伪装（推荐）");
                return;
            }
            await Press("检查服务器");
            Expect(Has("部署并导入") && Tree(panel).OfType<TextBlock>().Any(b => b.Text == name + "   /   " + arch), "target ready for installation");
            Fill("UDP 端口", "");
            Expect(!Has("部署并导入") && Has("检查服务器"), "edit invalidates prior inspection");
            Fill("UDP 端口", t!.Port.ToString());
            await Press("检查服务器");
            Expect(Has("部署并导入") && Tree(panel).OfType<TextBlock>().Any(b => b.Text == name + "   /   " + arch), "rechecked target");
            await Press("部署并导入");
            Expect(Has("卸载") && Has("测试通道") && Has("重启服务") && Has("查看节点") && !Has("取回节点") && !Has("回滚"), "one click ready and paired");
            var id = store.NodeIds().Single();
            var node = store.Load(id);
            Expect(node.Host == t.Host && node.Port == t.Port && node.Mode == t.Mode, "stored node matches");
            Console.WriteLine("Local vault SHA256=" + Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(store.FileOf(id)))));
            await Press("刷新");
            Expect(Has("测试通道") && !Has("部署并导入"), "recognized after refresh");
            await Press("测试通道");
            Expect(message.Text == "TCP 4/4    UDP 4/4    DNS 与 TLS 通过 2/2", "TCP 4/4 UDP 4/4 TLS 2/2");
            await Press("查看节点");
            Expect(Has("连接") && !Has("断开"), "back to home, no TUN");
        }
        finally { window.Close(); }
    }
}
