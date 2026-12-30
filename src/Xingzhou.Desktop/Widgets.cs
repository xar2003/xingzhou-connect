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
    public static Border MiniBadge(string text, string color = Green, string background = "#E2F4EE") => new()
    {
        Background = BrushOf(background),
        CornerRadius = new CornerRadius(4),
        Padding = new Thickness(6, 1, 6, 1),
        Child = Label(text, 11, color, true),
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
    public static Button SmallBtn(string title, Action click, bool danger = false, bool primary = false)
    {
        var b = Btn(title, click, primary);
        b.MinHeight = 31;
        b.Padding = new Thickness(11, 4, 11, 4);
        b.FontSize = 12.5;
        if (danger && !primary)
        {
            b.Foreground = BrushOf("#9A3436");
            b.BorderBrush = BrushOf("#EED6D6");
            b.Background = BrushOf("#FFFDFD");
        }
        return b;
    }
    public static (Grid Container, TextBox Input, TextBlock Prompt) PlaceholderInput(string placeholder, int max = 128, double height = 36)
    {
        var box = new TextBox
        {
            MaxLength = max,
            Height = height,
            FontSize = 13.5,
            Background = Brushes.White,
            Padding = new Thickness(10, 4, 10, 4)
        };
        var prompt = new TextBlock
        {
            Text = placeholder,
            FontSize = 13,
            Foreground = BrushOf("#8398A1"),
            IsHitTestVisible = false,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(12, 0, 12, 0),
            TextTrimming = TextTrimming.CharacterEllipsis,
            TextWrapping = TextWrapping.NoWrap
        };
        box.TextChanged += (_, _) =>
            prompt.Visibility = string.IsNullOrEmpty(box.Text) ? Visibility.Visible : Visibility.Collapsed;
        var grid = new Grid();
        grid.Children.Add(box);
        grid.Children.Add(prompt);
        return (grid, box, prompt);
    }
    public static (Grid Container, PasswordBox Input, TextBlock Prompt) PlaceholderPassword(string placeholder, int max = 256, double height = 38)
    {
        var box = new PasswordBox
        {
            MaxLength = max,
            Height = height,
            FontSize = 14,
            Background = Brushes.White,
            Padding = new Thickness(10, 5, 10, 5)
        };
        var prompt = new TextBlock
        {
            Text = placeholder,
            FontSize = 13,
            Foreground = BrushOf("#8398A1"),
            IsHitTestVisible = false,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(12, 0, 12, 0),
            TextTrimming = TextTrimming.CharacterEllipsis,
            TextWrapping = TextWrapping.NoWrap
        };
        box.PasswordChanged += (_, _) =>
        {
            using var sec = box.SecurePassword;
            prompt.Visibility = sec.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
        };
        var grid = new Grid();
        grid.Children.Add(box);
        grid.Children.Add(prompt);
        return (grid, box, prompt);
    }
    public static byte[] ReadPasswordUtf8(PasswordBox box)
    {
        using var sec = box.SecurePassword;
        if (sec.Length == 0) return [];
        IntPtr ptr = IntPtr.Zero;
        char[] chars = new char[sec.Length];
        try
        {
            ptr = System.Runtime.InteropServices.Marshal.SecureStringToGlobalAllocUnicode(sec);
            System.Runtime.InteropServices.Marshal.Copy(ptr, chars, 0, chars.Length);
            return new UTF8Encoding(encoderShouldEmitUTF8Identifier: false).GetBytes(chars);
        }
        finally
        {
            Array.Clear(chars);
            if (ptr != IntPtr.Zero)
                System.Runtime.InteropServices.Marshal.ZeroFreeGlobalAllocUnicode(ptr);
        }
    }
    static readonly string[] MonogramInk = ["#2F598B", "#0E6F5E", "#675197", "#23688A", "#9B4D29", "#3B526B", "#1A7B69", "#724E8E"];
    static readonly string[] MonogramBg = ["#EDF2FA", "#EAF5F1", "#F2EFF9", "#EAF3F8", "#FAF1EC", "#EEF2F6", "#E8F6F2", "#F3EFF8"];
    public static Border RuleIconBadge(string match, bool isSite, int index)
    {
        int slot = Math.Abs(index) % MonogramInk.Length;
        TextBlock glyph;
        if (isSite)
        {
            glyph = new TextBlock
            {
                Text = "\uE774",
                FontFamily = new FontFamily("Segoe Fluent Icons, Segoe MDL2 Assets"),
                FontSize = 15,
                Foreground = BrushOf("#28697E"),
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            };
        }
        else
        {
            string head = string.IsNullOrWhiteSpace(match) ? "?" : StringInfo.GetNextTextElement(match.Trim()).ToUpperInvariant();
            glyph = new TextBlock
            {
                Text = head,
                FontSize = 14.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = BrushOf(MonogramInk[slot]),
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            };
        }
        return new Border
        {
            Width = 34,
            Height = 34,
            CornerRadius = new CornerRadius(9),
            Background = BrushOf(isSite ? "#EAF4F5" : MonogramBg[slot]),
            Child = glyph,
            Margin = new Thickness(0, 0, 12, 0),
            VerticalAlignment = VerticalAlignment.Center
        };
    }
    public static (string Bg, string Fg, string Border) ExitPalette(string? via) => via switch
    {
        "proxy" => ("#E8F6F2", "#0E6F5E", "#B8DFD3"),
        "secondary" => ("#EEF3FD", "#1E5AA8", "#C8DAF7"),
        "direct" => ("#EEF7F2", "#116455", "#CBE5D9"),
        "deny" => ("#FCEFEF", "#9A3436", "#F0D1D1"),
        "web" => ("#F4F1FA", "#675197", "#DFD7F0"),
        _ => ("#F4F7F8", "#4D6671", "#D8E3E6")
    };
    public static (string Bg, string Fg, string Border) ExitActivePalette(string? via) => via switch
    {
        "proxy" => ("#0E6F5E", "#FFFFFF", "#0E6F5E"),
        "secondary" => ("#255BB2", "#FFFFFF", "#255BB2"),
        "direct" => ("#1E7A56", "#FFFFFF", "#1E7A56"),
        "deny" => ("#AA3B2C", "#FFFFFF", "#AA3B2C"),
        "web" => ("#675197", "#FFFFFF", "#675197"),
        _ => ("#4D6671", "#FFFFFF", "#4D6671")
    };
    public static void ApplyExitStyle(ComboBox box, string? via)
    {
        var (bg, fg, border) = ExitPalette(via);
        box.Background = BrushOf(bg);
        box.Foreground = BrushOf(fg);
        box.BorderBrush = BrushOf(border);
        box.FontWeight = string.IsNullOrEmpty(via) ? FontWeights.Normal : FontWeights.SemiBold;
    }
    public static string ExitLabel(string? via) => via switch
    {
        "proxy" => "节点",
        "secondary" => "副出口",
        "direct" => "直连",
        "deny" => "阻止",
        "web" => "按网站",
        _ => "默认"
    };
    public static string ShortProtoTag(Protocol protocol) => protocol switch
    {
        Protocol.AnyTls => "AnyTLS",
        Protocol.WireGuard => "WG",
        Protocol.AmneziaWG => "AWG",
        Protocol.Tcp => "TCP",
        _ => "未知"
    };
    public static string FormatMbps(double mbps)
    {
        if (mbps < 0 || double.IsNaN(mbps) || double.IsInfinity(mbps)) mbps = 0;
        return mbps >= 100
            ? FormattableString.Invariant($"{mbps:F1}")
            : mbps >= 10
                ? FormattableString.Invariant($"{mbps:F1}")
                : FormattableString.Invariant($"{mbps:F2}");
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

internal sealed class ThroughputSeries
{
    public const int Capacity = 60;
    readonly double[] downRing = new double[Capacity];
    readonly double[] upRing = new double[Capacity];
    int count, writeIndex;
    long? lastStampMs;
    long lastDownBytes, lastUpBytes;

    public int Count => count;
    public double CurrentDownMbps { get; private set; }
    public double CurrentUpMbps { get; private set; }
    public double PeakDownMbps { get; private set; }
    public double PeakUpMbps { get; private set; }

    public void Reset()
    {
        Array.Clear(downRing);
        Array.Clear(upRing);
        count = 0;
        writeIndex = 0;
        lastStampMs = null;
        lastDownBytes = 0;
        lastUpBytes = 0;
        CurrentDownMbps = 0;
        CurrentUpMbps = 0;
        PeakDownMbps = 0;
        PeakUpMbps = 0;
    }

    public void PushSample(double downMbps, double upMbps)
    {
        double d = double.IsFinite(downMbps) && downMbps > 0 ? downMbps : 0;
        double u = double.IsFinite(upMbps) && upMbps > 0 ? upMbps : 0;
        downRing[writeIndex] = d;
        upRing[writeIndex] = u;
        writeIndex = (writeIndex + 1) % Capacity;
        if (count < Capacity) count++;
        CurrentDownMbps = d;
        CurrentUpMbps = u;
        double peakD = 0, peakU = 0;
        for (int i = 0; i < count; i++)
        {
            if (downRing[i] > peakD) peakD = downRing[i];
            if (upRing[i] > peakU) peakU = upRing[i];
        }
        PeakDownMbps = peakD;
        PeakUpMbps = peakU;
    }

    public void RecordSnapshot(TelemetrySnapshot snap)
    {
        long stamp = snap.TsMs > 0 ? snap.TsMs : Environment.TickCount64;
        long downBytes = Math.Max(0, snap.TotalDownBytes);
        long upBytes = Math.Max(0, snap.TotalUpBytes);
        if (lastStampMs is null)
        {
            lastStampMs = stamp;
            lastDownBytes = downBytes;
            lastUpBytes = upBytes;
            return;
        }
        long dtMs = stamp - lastStampMs.Value;
        if (dtMs <= 0)
            return;
        if (downBytes < lastDownBytes || upBytes < lastUpBytes || dtMs > 30_000)
        {
            lastStampMs = stamp;
            lastDownBytes = downBytes;
            lastUpBytes = upBytes;
            return;
        }
        if (dtMs < 200)
            return;
        double dtSec = dtMs / 1000.0;
        double downMbps = (downBytes - lastDownBytes) * 8.0 / (dtSec * 1_000_000.0);
        double upMbps = (upBytes - lastUpBytes) * 8.0 / (dtSec * 1_000_000.0);
        lastStampMs = stamp;
        lastDownBytes = downBytes;
        lastUpBytes = upBytes;
        PushSample(downMbps, upMbps);
    }

    public int CopyOrdered(Span<double> downDest, Span<double> upDest)
    {
        int n = Math.Min(count, Math.Min(downDest.Length, upDest.Length));
        int start = count < Capacity ? 0 : writeIndex;
        for (int i = 0; i < n; i++)
        {
            int idx = (start + i) % Capacity;
            downDest[i] = downRing[idx];
            upDest[i] = upRing[idx];
        }
        return n;
    }
}

internal sealed class ThroughputSparkline : Border
{
    readonly ThroughputSeries series;
    readonly Canvas canvas;
    readonly System.Windows.Shapes.Line baseline, midline;
    readonly System.Windows.Shapes.Polygon downArea;
    readonly System.Windows.Shapes.Polyline downLine, upLine;
    readonly System.Windows.Shapes.Ellipse downDot, upDot;

    public ThroughputSparkline(ThroughputSeries series)
    {
        this.series = series;
        Height = 58;
        Background = BrushOf("#F7FBFA");
        BorderBrush = BrushOf("#E0ECEA");
        BorderThickness = new Thickness(1);
        CornerRadius = new CornerRadius(8);
        Padding = new Thickness(6, 5, 6, 5);
        ClipToBounds = true;

        var areaBrush = new LinearGradientBrush(
            Color.FromArgb(60, 11, 122, 109),
            Color.FromArgb(6, 11, 122, 109),
            90);
        areaBrush.Freeze();

        baseline = new System.Windows.Shapes.Line { Stroke = BrushOf("#DCE7EA"), StrokeThickness = 1 };
        midline = new System.Windows.Shapes.Line
        {
            Stroke = BrushOf("#E8F0F2"),
            StrokeThickness = 1,
            StrokeDashArray = new DoubleCollection([3, 3])
        };
        downArea = new System.Windows.Shapes.Polygon { Fill = areaBrush, Visibility = Visibility.Collapsed };
        downLine = new System.Windows.Shapes.Polyline
        {
            Stroke = BrushOf("#0B7A6D"),
            StrokeThickness = 2.0,
            StrokeLineJoin = PenLineJoin.Round,
            StrokeStartLineCap = PenLineCap.Round,
            StrokeEndLineCap = PenLineCap.Round,
            Visibility = Visibility.Collapsed
        };
        upLine = new System.Windows.Shapes.Polyline
        {
            Stroke = BrushOf("#3B6EB5"),
            StrokeThickness = 1.6,
            StrokeLineJoin = PenLineJoin.Round,
            StrokeStartLineCap = PenLineCap.Round,
            StrokeEndLineCap = PenLineCap.Round,
            Visibility = Visibility.Collapsed
        };
        downDot = new System.Windows.Shapes.Ellipse { Width = 5.5, Height = 5.5, Fill = BrushOf("#0B7A6D"), Visibility = Visibility.Collapsed };
        upDot = new System.Windows.Shapes.Ellipse { Width = 5, Height = 5, Fill = BrushOf("#3B6EB5"), Visibility = Visibility.Collapsed };

        canvas = new Canvas { ClipToBounds = true, SnapsToDevicePixels = false };
        canvas.Children.Add(baseline);
        canvas.Children.Add(midline);
        canvas.Children.Add(downArea);
        canvas.Children.Add(upLine);
        canvas.Children.Add(downLine);
        canvas.Children.Add(upDot);
        canvas.Children.Add(downDot);
        Child = canvas;
    }

    public void Refresh()
    {
        if (canvas.ActualWidth > 4 && canvas.ActualHeight > 4)
            Redraw(canvas.ActualWidth, canvas.ActualHeight);
    }

    protected override Size ArrangeOverride(Size arrangeSize)
    {
        var finalSize = base.ArrangeOverride(arrangeSize);
        double w = Math.Max(0, finalSize.Width - Padding.Left - Padding.Right - BorderThickness.Left - BorderThickness.Right);
        double h = Math.Max(0, finalSize.Height - Padding.Top - Padding.Bottom - BorderThickness.Top - BorderThickness.Bottom);
        if (w > 4 && h > 4) Redraw(w, h);
        return finalSize;
    }

    void Redraw(double width, double height)
    {
        double padX = 3, padTop = 4, padBottom = 4;
        double plotW = Math.Max(1, width - padX * 2);
        double plotH = Math.Max(1, height - padTop - padBottom);
        double bottomY = padTop + plotH;

        baseline.X1 = 0; baseline.X2 = width; baseline.Y1 = bottomY; baseline.Y2 = bottomY;
        midline.X1 = 0; midline.X2 = width; midline.Y1 = padTop + plotH * 0.5; midline.Y2 = padTop + plotH * 0.5;

        Span<double> down = stackalloc double[ThroughputSeries.Capacity];
        Span<double> up = stackalloc double[ThroughputSeries.Capacity];
        int n = series.CopyOrdered(down, up);
        if (n == 0)
        {
            downArea.Visibility = Visibility.Collapsed;
            downLine.Visibility = Visibility.Collapsed;
            upLine.Visibility = Visibility.Collapsed;
            downDot.Visibility = Visibility.Collapsed;
            upDot.Visibility = Visibility.Collapsed;
            return;
        }

        double peak = 0.5;
        for (int i = 0; i < n; i++)
        {
            if (down[i] > peak) peak = down[i];
            if (up[i] > peak) peak = up[i];
        }
        peak *= 1.12;

        double XAt(int idx)
        {
            if (n == 1) return padX + plotW;
            int slots = ThroughputSeries.Capacity - 1;
            int offset = ThroughputSeries.Capacity - n + idx;
            return padX + plotW * offset / slots;
        }
        double YAt(double v) => padTop + plotH * (1.0 - Math.Clamp(v / peak, 0.0, 1.0));

        var dPts = new PointCollection(n);
        var uPts = new PointCollection(n);
        var areaPts = new PointCollection(n + 2);
        areaPts.Add(new Point(XAt(0), bottomY));
        for (int i = 0; i < n; i++)
        {
            double x = XAt(i);
            var dp = new Point(x, YAt(down[i]));
            dPts.Add(dp);
            areaPts.Add(dp);
            uPts.Add(new Point(x, YAt(up[i])));
        }
        areaPts.Add(new Point(XAt(n - 1), bottomY));

        if (n >= 2)
        {
            downArea.Points = areaPts;
            downLine.Points = dPts;
            upLine.Points = uPts;
            downArea.Visibility = Visibility.Visible;
            downLine.Visibility = Visibility.Visible;
            upLine.Visibility = Visibility.Visible;
        }
        else
        {
            downArea.Visibility = Visibility.Collapsed;
            downLine.Visibility = Visibility.Collapsed;
            upLine.Visibility = Visibility.Collapsed;
        }

        var lastD = dPts[^1];
        Canvas.SetLeft(downDot, lastD.X - downDot.Width * 0.5);
        Canvas.SetTop(downDot, lastD.Y - downDot.Height * 0.5);
        downDot.Visibility = Visibility.Visible;

        var lastU = uPts[^1];
        Canvas.SetLeft(upDot, lastU.X - upDot.Width * 0.5);
        Canvas.SetTop(upDot, lastU.Y - upDot.Height * 0.5);
        upDot.Visibility = Visibility.Visible;
    }
}
