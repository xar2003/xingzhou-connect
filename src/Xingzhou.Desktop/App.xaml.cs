namespace Xingzhou.Desktop;

public partial class App : Application { }
internal static class Entry
{
    [STAThread]
    public static int Main(string[] args)
    {
        try
        {
            if (args.Length > 0 && args[0].StartsWith("chrome-extension://", StringComparison.Ordinal))
                return BrowserBridge.Native(args[0]).GetAwaiter().GetResult();
            var storage = new Storage();
            var parts = Components.BuiltIn(storage, typeof(App).Assembly);
            if (args.Length > 0 && args[0] == "--broker")
                return Session.Broker(args, storage, new Engine(parts)).GetAwaiter().GetResult();
            if (args.Length == 1 && args[0] == "--verify-packages")
            {
                foreach (string m in new[] { "wg", "awg", "tcp", "tls" }) parts.VerifyBundled(m);
                foreach (var arch in new[] { "amd64", "arm64" })
                {
                    var image = Deployment.ReadImage(Deployment.Embedded(typeof(App).Assembly, arch), arch);
                    var manual = Path.Combine(AppContext.BaseDirectory, "server", "xz-server-linux-" + arch);
                    if (File.Exists(manual) && !SHA256.HashData(image).SequenceEqual(SHA256.HashData(File.ReadAllBytes(manual)))) return 7;
                }
                return 0;
            }
            var app = new App();
            app.InitializeComponent();
            if (args.Length == 2 && args[0] == "--render")
            {
                var preview = new Shell(storage, parts, true);
                preview.RenderAll(args[1]);
                return 0;
            }
            if (args.Length != 0) return 3;
            using var mutex = new Mutex(true, @"Local\Xingzhou.Connect.App", out bool owner);
            if (!owner) { MessageBox.Show("行舟已在运行，请从任务栏或托盘打开。", "行舟 Connect"); return 0; }
            if (Session.Admin) { MessageBox.Show("请使用普通权限打开行舟。建立隧道时将单独请求授权。", "行舟 Connect"); return 3; }
            return app.Run(new Shell(storage, parts));
        }
        catch (Exception e)
        {
            if (args.Length == 0) MessageBox.Show(Message(e), "行舟 Connect");
            else if (args[0] == "--render") Console.Error.WriteLine(e.GetType().Name + " " + e.Message);
            return 1;
        }
    }
}
