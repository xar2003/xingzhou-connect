namespace Xingzhou.Desktop;

internal static class Widgets
{
    public const string Ink = "#152E38", Green = "#066D60", Muted = "#567079", Light = "#DCE6E8", Warning = "#A15308";
    static readonly System.Collections.Concurrent.ConcurrentDictionary<string, Brush> BrushCache = new(StringComparer.OrdinalIgnoreCase);
    public static Brush BrushOf(string color) => BrushCache.GetOrAdd(color, static key =>
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(key));
        brush.Freeze();
        return brush;
    });
    public static TextBlock Label(string text, double size = 14, string color = Ink, bool bold = false) => new()
    {
        Text = text,
        FontSize = size,
        Foreground = BrushOf(color),
        FontWeight = bold ? FontWeights.SemiBold : FontWeights.Normal,
        TextWrapping = TextWrapping.Wrap,
        LineHeight = Math.Ceiling(size * 1.55)
    };
    public static TextBlock Symbol(string code, int size = 16, string color = Green) => new()
    {
        Text = code,
        FontFamily = new FontFamily("Segoe Fluent Icons, Segoe MDL2 Assets"),
        FontSize = size,
        Foreground = BrushOf(color)
    };
    public static StackPanel Stack(params UIElement[] children)
    {
        var panel = new StackPanel();
        foreach (var item in children) panel.Children.Add(item);
        return panel;
    }
    public static StackPanel Row(params UIElement[] children)
    {
        var panel = Stack(children); panel.Orientation = Orientation.Horizontal; panel.VerticalAlignment = VerticalAlignment.Center;
        return panel;
    }
    public static Border Gap(int w = 0, int h = 0) => new() { Width = w, Height = h };
    public static Grid Pair(UIElement left, UIElement right, double ratio = 1, int gap = 16)
    {
        var g = new Grid();
        g.ColumnDefinitions.Add(new() { Width = new GridLength(ratio, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new() { Width = new GridLength(gap) });
        g.ColumnDefinitions.Add(new() { Width = new GridLength(1, GridUnitType.Star) });
        Grid.SetColumn(right, 2);
        g.Children.Add(left); g.Children.Add(right);
        return g;
    }
    public static DockPanel Apart(UIElement left, UIElement right)
    {
        if (left is FrameworkElement { Parent: Panel owner }) owner.Children.Remove(left);
        var p = new DockPanel();
        DockPanel.SetDock(right, Dock.Right);
        p.Children.Add(right); p.Children.Add(left);
        return p;
    }
    public static Border PanelCard(UIElement content, int pad = 22, string bg = "#FFFFFF", int corner = 14) => new()
    {
        Background = BrushOf(bg),
        CornerRadius = new CornerRadius(corner),
        Padding = new Thickness(pad),
        BorderBrush = BrushOf(Light),
        BorderThickness = new Thickness(1),
        Child = content,
        Margin = new Thickness(0, 0, 0, 16)
    };
    public static Border Badge(string text, string color = Green, string background = "#E2F4EE") => new()
    {
        Background = BrushOf(background),
        CornerRadius = new CornerRadius(6),
        Padding = new Thickness(9, 3, 9, 3),
        Child = Label(text, 12, color, true),
        VerticalAlignment = VerticalAlignment.Center,
        HorizontalAlignment = HorizontalAlignment.Left
    };
    public static Border Divider() => new() { Height = 1, Background = BrushOf("#E5EDEE"), Margin = new Thickness(0, 15, 0, 15) };
    public static Button Btn(string title, Action click, bool primary = false)
    {
        var b = new Button { Content = title, VerticalAlignment = VerticalAlignment.Center, HorizontalContentAlignment = HorizontalAlignment.Center };
        if (primary) b.SetResourceReference(FrameworkElement.StyleProperty, "Primary");
        b.Click += (_, _) => click();
        return b;
    }
    public static Button ActionButton(string title, Func<Task> click, bool primary = false)
    {
        var b = Btn(title, () => { }, primary);
        b.Click += async (_, _) => await click();
        return b;
    }
    public static void AddActions(StackPanel stack, params Button[] items)
    {
        foreach (var button in items) { button.Margin = new Thickness(9, 0, 0, 0); stack.Children.Add(button); }
    }
    public static StackPanel Field(string title, FrameworkElement element)
    {
        if (element.Parent is Panel owner) owner.Children.Remove(element);
        AutomationProperties.SetName(element, title);
        return Stack(Label(title, 13, Muted, true), Gap(0, 6), element);
    }
    public static TextBox Input(string text = "", int max = 64) => new() { Text = text, MaxLength = max, Background = Brushes.White };
    public static PasswordBox Password(string text = "") => new() { Password = text, MaxLength = 100 };
    public static ComboBox Dropdown(IEnumerable<string> names, int selected)
    {
        var c = new ComboBox { ItemsSource = names.ToArray(), SelectedIndex = selected };
        return c;
    }
    public static string? Choose(string title, string filter, string? initial = null)
    {
        OpenFileDialog pick = new() { Title = title, Filter = filter, CheckFileExists = true, Multiselect = false, AddToRecent = false };
        if (initial != null && Directory.Exists(initial)) pick.InitialDirectory = initial;
        return pick.ShowDialog() == true ? pick.FileName : null;
    }
    public static string? SaveFile(string title, string filter, string fileName, string? initial = null)
    {
        SaveFileDialog save = new() { Title = title, Filter = filter, FileName = fileName, AddExtension = true, OverwritePrompt = true, AddToRecent = false };
        if (initial != null && Directory.Exists(initial)) save.InitialDirectory = initial;
        return save.ShowDialog() == true ? save.FileName : null;
    }
    public static string TitleOf(Protocol protocol) => protocol switch
    {
        Protocol.WireGuard => "WireGuard",
        Protocol.AmneziaWG => "AmneziaWG",
        Protocol.Tcp => "TCP · SSH",
        Protocol.AnyTls => "AnyTLS · TD-TLS-1",
        _ => "未知协议"
    };
    public static string ModeOf(Protocol protocol) => protocol switch
    {
        Protocol.WireGuard => "wg",
        Protocol.AmneziaWG => "awg",
        Protocol.Tcp => "tcp",
        Protocol.AnyTls => "tls",
        _ => throw new InputError("未知协议。")
    };
    public static string FormatBytesShort(long bytes)
    {
        if (bytes < 0) return "0 B";
        string[] units = ["B", "KiB", "MiB", "GiB", "TiB"];
        double value = bytes;
        int idx = 0;
        while (value >= 1024.0 && idx < units.Length - 1)
        {
            value /= 1024.0;
            idx++;
        }
        return idx == 0
            ? FormattableString.Invariant($"{bytes} B")
            : FormattableString.Invariant($"{value:F1} {units[idx]}");
    }
    public static void OpenFolder(string path)
    {
        if (!Directory.Exists(path)) throw new InputError("目录不存在。");
        Process.Start(new ProcessStartInfo(path) { UseShellExecute = true });
    }
    public static string Message(Exception e) => e switch
    {
        InputError => e.Message,
        OperationCanceledException => "操作超时或已取消。",
        UnauthorizedAccessException => "当前账户没有访问权限，请检查文件位置。",
        FileNotFoundException => "找不到所需文件，请检查组件或配置。",
        System.Security.Cryptography.CryptographicException => "无法在当前 Windows 账户下解密此节点。",
        Win32Exception { NativeErrorCode: 1223 } => "已取消管理员授权。",
        IOException => "文件或通信接口忙，请稍后再试。",
        _ => "操作未完成，请检查配置和组件。"
    };
}
