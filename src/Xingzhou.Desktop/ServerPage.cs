namespace Xingzhou.Desktop;

public partial class Shell
{
    void ServerPage()
    {
        var currentNode = Selected;
        var server = Input(currentNode?.Host ?? "", 15);
        var port = Input(currentNode?.Protocol == Protocol.Tcp ? "51820" : (currentNode?.Port ?? 51820).ToString(), 5);
        var type = Dropdown(["WireGuard", "AmneziaWG", "纯 TCP · SSH"], (int)(currentNode?.Protocol ?? Protocol.WireGuard));
        var command = new TextBox
        {
            IsReadOnly = true,
            TextWrapping = TextWrapping.Wrap,
            Height = 78,
            FontSize = 14,
            FontFamily = new FontFamily("Consolas"),
            Background = BrushOf("#122E38"),
            Foreground = BrushOf("#DAF8F2"),
            Padding = new Thickness(14, 8, 14, 8)
        };
        var hint = Label("", 14, Muted);
        var step = Label("", 13, Muted);
        var copy = Btn("复制命令", () => Try(() => { Clipboard.SetText(command.Text); Say("已复制命令，未连接或修改服务器。"); }));
        var dry = new CheckBox { Content = "仅预检，不安装", IsChecked = true, VerticalAlignment = VerticalAlignment.Center };
        void Refresh()
        {
            bool tcp = type.SelectedIndex == 2;
            bool plan = dry.IsChecked == true;
            port.IsEnabled = !tcp;
            server.IsEnabled = !tcp;
            step.Text = tcp ? "在可信控制台读取现有 SSH 主机公钥，无需另装行舟服务端。" :
                "上传 server 目录中对应架构的程序，命名为 xz-server，执行 chmod 700 xz-server。";
            dry.IsEnabled = !tcp;
            copy.IsEnabled = false;
            hint.Text = tcp ? "使用现有 SSH 服务和单独的非 root 账户。确认允许 TCP 转发，并在可信控制台核对主机公钥。" :
                plan ? "仅检查端口和部署条件，不写文件。" : "安装独立服务并生成 .conf。请自行放行选定的 UDP 端口。";
            if (tcp) { command.Text = "cat /etc/ssh/ssh_host_ed25519_key.pub"; copy.IsEnabled = true; return; }
            if (!Validation.IsV4(server.Text.Trim()) || server.Text.Trim() is "1.1.1.1" or "10.99.0.2" || !int.TryParse(port.Text, NumberStyles.None, CultureInfo.InvariantCulture, out int p) || p is < 1024 or > 65535)
            {
                command.Text = "请填写与默认 DNS、隧道地址不同的服务器 IPv4 和 1024–65535 的 UDP 端口"; return;
            }
            string mode = type.SelectedIndex == 0 ? "wg" : "awg";
            command.Text = $"sudo ./xz-server {(plan ? "plan" : "install")} --mode {mode} --host {server.Text.Trim()} --port {p}";
            copy.IsEnabled = true;
        }
        server.TextChanged += (_, _) => Refresh(); port.TextChanged += (_, _) => Refresh(); type.SelectionChanged += (_, _) => Refresh();
        dry.Checked += (_, _) => Refresh(); dry.Unchecked += (_, _) => Refresh(); Refresh();
        Body.Children.Add(PanelCard(Stack(Label("1   选择服务端", 16, Ink, true), Gap(0, 13),
            Pair(Field("协议", type), Pair(Field("公网 IPv4", server), Field("UDP 端口", port), 1.65), 0.71))));
        Body.Children.Add(PanelCard(Stack(Apart(Label("2   在 Linux 服务器执行", 16, Ink, true), dry), Gap(0, 11),
            step, Gap(0, 15), command, Gap(0, 14),
            Apart(hint, copy))));
        Body.Children.Add(PanelCard(Apart(Stack(Label("3   导入客户端配置", 16, Ink, true), Gap(0, 7),
            Label("通过可信渠道取回 .conf。纯 TCP 在节点设置中导入 SSH 身份。", 13, Muted)), Btn("添加节点", () => { if (type.SelectedIndex == 2) NewNode(Protocol.Tcp); else PickFile(); }, true))));
        Say("只生成命令。行舟不会自动登录主机或替你开放云防火墙。");
    }
}
