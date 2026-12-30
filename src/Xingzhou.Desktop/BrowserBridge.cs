using System.Security.Principal;
namespace Xingzhou.Desktop;

internal sealed partial record BrowserPeer
{
    static readonly StringComparer Same = StringComparer.OrdinalIgnoreCase;
    public static BrowserPeer? FromHost(uint pid)
    {
        using var host = Process.GetProcessById(checked((int)pid));
        using var current = Process.GetCurrentProcess();
        if (host.SessionId != current.SessionId || !string.Equals(host.MainModule?.FileName, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase)) return null;
        string? full = Launcher(host);
        if (string.IsNullOrEmpty(full) || !Path.IsPathFullyQualified(full)) return null;
        string name = Path.GetFileName(full).ToLowerInvariant();
        return name is "chrome.exe" or "msedge.exe" or "brave.exe" or "chromium.exe" or "vivaldi.exe" or "opera.exe"
            ? new(name) : null;
    }
    public bool Enabled(Node? plan) => plan?.AskBrowser == true && plan.Apps.Any(r => r.Via == "web" && r.Match.Equals(Image, StringComparison.OrdinalIgnoreCase));
    public object State(Node? n, Node? secondary = null)
    {
        bool active = Enabled(n);
        var sites = (active ? n!.Sites : []).Select(r => new { host = r.Match, sub = r.Suffix }).ToArray();
        if (active && secondary != null)
        {
            return new
            {
                op = "state",
                version = 2,
                active = true,
                dual_exit = true,
                primary_label = n!.PrimaryExitLabel,
                secondary_label = Node.SecondaryExitLabelOf(secondary),
                sites
            };
        }
        return new { op = "state", version = 2, active, sites };
    }
}

internal sealed partial class BrowserBridge : IDisposable
{
    const string ID = "ggpilkdahimjjepbdemlodmmpbpminin";
    const string Origin = "chrome-extension://" + ID + "/";
    const string Host = "io.xingzhou.connect";
    static readonly string PipeName = ResolvePipeName();
    static string ResolvePipeName()
    {
        using var id = WindowsIdentity.GetCurrent();
        return "Xingzhou.Browser." + id.User!.Value;
    }
    internal static string Pipe => PipeName;
    static string Manifest => Path.Combine(Storage.DefaultRoot, "browser-host.json");
    static readonly string[] Keys = [@"Software\Google\Chrome\NativeMessagingHosts\" + Host, @"Software\Microsoft\Edge\NativeMessagingHosts\" + Host, @"Software\Chromium\NativeMessagingHosts\" + Host];
    static bool LocalName(string name) => new[] { "local", "localhost", "home.arpa", "lan" }.Any(x => name == x || name.EndsWith("." + x, StringComparison.Ordinal));
    static byte[] Data() => JsonSerializer.SerializeToUtf8Bytes(new { name = Host, description = "Xingzhou Connect", path = Environment.ProcessPath!, type = "stdio", allowed_origins = new[] { Origin } });
    internal static bool HasConflict(object? existingValue, string expectedManifest) =>
        existingValue is string existing && existing.Length > 0 &&
        !string.Equals(existing, expectedManifest, StringComparison.OrdinalIgnoreCase);
    internal static bool ShouldDeleteSubKey(int valueCount, int subKeyCount) =>
        valueCount == 0 && subKeyCount == 0;
    static bool Matches(string key)
    {
        using var k = Registry.CurrentUser.OpenSubKey(key);
        return k?.GetValue("") is string existing && string.Equals(existing, Manifest, StringComparison.OrdinalIgnoreCase);
    }
    public static bool Registered()
    {
        try { return File.Exists(Manifest) && new FileInfo(Manifest).Length <= 4096 && File.ReadAllBytes(Manifest).SequenceEqual(Data()) && Keys.All(Matches); }
        catch { return false; }
    }
    public static string Extension => Path.Combine(AppContext.BaseDirectory, "browser");
    public static void Register()
    {
        if (Session.Admin) throw new InputError("请用普通权限登记。");
        var folder = Extension;
        var manifest = Path.Combine(folder, "manifest.json");
        if (!File.Exists(manifest)) throw new InputError("找不到扩展目录，请保留完整发行包。");
        using var doc = JsonDocument.Parse(File.ReadAllBytes(manifest));
        var hash = SHA256.HashData(Convert.FromBase64String(doc.RootElement.GetProperty("key").GetString()!));
        var id = string.Concat(hash.Take(16).SelectMany(x => new[] { (char)('a' + (x >> 4)), (char)('a' + (x & 15)) }));
        if (id != ID) throw new InputError("浏览器扩展标识与本版不匹配。");
        _ = new Storage().Folder("inbox");
        foreach (string key in Keys)
        {
            using var k = Registry.CurrentUser.OpenSubKey(key);
            if (HasConflict(k?.GetValue(""), Manifest)) throw new InputError("已有同名接口，未改动。");
        }
        Storage.Atomic(Manifest, Data());
        var added = new List<string>();
        try
        {
            foreach (string key in Keys)
            {
                if (Matches(key)) continue;
                using var k = Registry.CurrentUser.CreateSubKey(key);
                if (HasConflict(k.GetValue(""), Manifest)) throw new InputError("登记内容已变化。");
                k.SetValue("", Manifest, RegistryValueKind.String);
                added.Add(key);
            }
            if (!Registered()) throw new InputError("接口未能通过复核。");
        }
        catch { foreach (var key in added) Unlink(key); throw; }
    }
    static void Unlink(string key)
    {
        bool empty = false;
        using (var k = Registry.CurrentUser.OpenSubKey(key, true))
        {
            if (k == null) return;
            if (k.GetValue("") is string existing && string.Equals(existing, Manifest, StringComparison.OrdinalIgnoreCase))
                k.DeleteValue("", false);
            empty = ShouldDeleteSubKey(k.ValueCount, k.SubKeyCount);
        }
        if (empty) Registry.CurrentUser.DeleteSubKey(key, false);
    }
    public void Unregister() { foreach (var key in Keys) Unlink(key); link.Disconnect(); }
    readonly BrowserLink link;
    public BrowserBridge(Dispatcher dispatcher, Func<Node?> active, Func<BrowserPeer, string, Task<bool>> ask, Action refresh)
        : this(dispatcher, active, () => null, (peer, site, _) => ask(peer, site), refresh) { }
    public BrowserBridge(Dispatcher dispatcher, Func<Node?> active, Func<Node?> secondary, Func<BrowserPeer, string, string?, Task<bool>> ask, Action refresh)
    {
        link = new BrowserLink(
            () => dispatcher.Invoke(active),
            () => dispatcher.Invoke(secondary),
            (peer, site, via) => dispatcher.InvokeAsync(() => ask(peer, site, via)).Task.Unwrap(),
            () => dispatcher.InvokeAsync(refresh));
    }
    public string[] Active => link.Peers.Select(p => p.Image).Distinct().Order().ToArray();
    public void Start() => _ = Task.Run(link.Run);
    public Task Sync() => link.Sync();
    public void Dispose() => link.Dispose();
}
