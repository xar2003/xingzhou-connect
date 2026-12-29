namespace Xingzhou.Desktop;

public partial class App : Application { }
internal static class Entry
{
    [STAThread]
    public static int Main(string[] args)
    {
        string? askpassPipe = Environment.GetEnvironmentVariable(SshBootstrap.AskpassPipeEnv);
        if (!string.IsNullOrEmpty(askpassPipe))
            return SshBootstrap.RunAskpassClient(askpassPipe);
        try
        {
            if (args.Length > 0 && args[0].StartsWith("chrome-extension://", StringComparison.Ordinal))
                return BrowserBridge.Native(args[0]).GetAwaiter().GetResult();
            if (args.Length == 4 && args[0] == "--apply-update")
                return int.TryParse(args[1], NumberStyles.None, CultureInfo.InvariantCulture, out int parentPid) && parentPid > 0
                    ? Updater.ApplyStagedUpdate(parentPid, args[2], args[3], launchUpdated: true)
                    : 3;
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
            bool postUpdate = args.Length is 2 or 3 && args[0] == "--post-update";
            if (args.Length != 0 && !postUpdate) return 3;
            using var mutex = new Mutex(false, @"Local\Xingzhou.Connect.App");
            bool owner = false;
            try
            {
                if (postUpdate)
                {
                    var deadline = Stopwatch.StartNew();
                    while (!owner && deadline.Elapsed < TimeSpan.FromSeconds(5))
                    {
                        try { owner = mutex.WaitOne(200); }
                        catch (AbandonedMutexException) { owner = true; }
                    }
                }
                else
                {
                    try { owner = mutex.WaitOne(0); }
                    catch (AbandonedMutexException) { owner = true; }
                }
                if (!owner) { MessageBox.Show("行舟已在运行，请从任务栏或托盘打开。", "行舟 Connect"); return 0; }
                if (Session.Admin) { MessageBox.Show("请使用普通权限打开行舟。建立隧道时将单独请求授权。", "行舟 Connect"); return 3; }
                string? postUpdateBanner = null;
                if (postUpdate)
                {
                    try { Updater.CleanupAfterUpdate(storage, args[1], args.Length == 3 ? args[2] : null); } catch { }
                    postUpdateBanner = $"已更新至行舟 Connect {XingzhouContract.ClientVersion}，原有节点与分流规则已完整保留。";
                }
                return app.Run(new Shell(storage, parts, false, postUpdateBanner));
            }
            finally
            {
                if (owner)
                {
                    try { mutex.ReleaseMutex(); } catch { }
                }
            }
        }
        catch (Exception e)
        {
            if (args.Length == 0 || (args.Length is 2 or 3 && args[0] == "--post-update")) MessageBox.Show(Message(e), "行舟 Connect");
            else if (args[0] is "--render" or "--apply-update") Console.Error.WriteLine(e.GetType().Name + " " + e.Message);
            return 1;
        }
    }
}
