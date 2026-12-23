namespace Xingzhou.Desktop;

public partial class Shell
{
    public void RenderAll(string directory)
    {
        if (!preview) throw new InvalidOperationException();
        Directory.CreateDirectory(directory);
        void Draw(string file)
        {
            Surface.Width = 1090; Surface.Height = 715; Surface.Background = BrushOf("#F5F8F9");
            Surface.Measure(new Size(1090, 715)); Surface.Arrange(new Rect(0, 0, 1090, 715)); Surface.UpdateLayout();
            var bmp = new RenderTargetBitmap(1090, 715, 96, 96, PixelFormats.Pbgra32);
            bmp.Render(Surface);
            var enc = new PngBitmapEncoder(); enc.Frames.Add(BitmapFrame.Create(bmp));
            using var output = File.Create(Path.Combine(directory, file + ".png")); enc.Save(output);
        }
        Go(0); Draw("home");
        Go(1); Draw("node");
        foreach (var proto in Enum.GetValues<Protocol>())
        {
            var options = Body.Children.OfType<Border>().First();
            var button = All(options).OfType<Button>().Single(b => AutomationProperties.GetName(b) == TitleOf(proto));
            button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Draw(ModeOf(proto));
        }
        var back = All(Body).OfType<Button>().First(b => AutomationProperties.GetName(b) == "WireGuard");
        back.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        current = Guid.NewGuid(); nodes[current] = new Node
        {
            Name = "示例节点",
            Host = "192.0.2.45",
            Apps = [new("browser.exe", "web"), new("sample.exe", "direct")],
            Sites = [new("example.org", "proxy", true)]
        };
        Go(0); Draw("ready");
        Go(2); Draw("rules");
        Go(3); Draw("browser");
        Go(4); Draw("components");
        Go(5); Draw("server");
    }
    static IEnumerable<DependencyObject> All(DependencyObject obj)
    {
        yield return obj;
        foreach (var item in LogicalTreeHelper.GetChildren(obj).OfType<DependencyObject>())
            foreach (var d in All(item)) yield return d;
    }
}
