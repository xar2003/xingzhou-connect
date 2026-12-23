using System.Text;
using Xingzhou;

if (args is ["--lan", var artifacts, var mode, var host, var port, var source])
{
    Environment.ExitCode = await LanTest.Run(artifacts, mode, host, port, source);
    return;
}
if (args.Length != 1) throw new ArgumentException("Pass the generated packages directory.");
var package = Path.GetFullPath(args[0]);
string root = Path.Combine(Path.GetTempPath(), "xingzhou-tests-" + Guid.NewGuid().ToString("N"));
var storage = new Storage(root);
int assertions = 0;
void Check(bool ok, string title)
{
    if (!ok) throw new Exception("FAILED " + title);
    assertions++;
}
void Refuse(Action action, string title)
{
    try { action(); }
    catch (Exception ex) when (ex is InputError or CryptographicException or InvalidDataException)
    { Check(true, title); return; }
    throw new Exception("Not rejected: " + title);
}
string Secret() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
string input = $"""
[Interface]
Address = 10.99.0.2/32
DNS = 1.1.1.1, 1.0.0.1
PrivateKey = {Secret()}
MTU = 1380
[Peer]
PublicKey = {Secret()}
PresharedKey = {Secret()}
AllowedIPs = 0.0.0.0/0
Endpoint = 192.0.2.12:51001
PersistentKeepalive = 25
""";
Node wg = Import.Parse(input, "样例");
{
    string link = "Xingzhou.Tests.Broker." + Guid.NewGuid().ToString("N");
    using var server = new NamedPipeServerStream(link,PipeDirection.InOut,1,PipeTransmissionMode.Byte,
        PipeOptions.FirstPipeInstance | PipeOptions.CurrentUserOnly | PipeOptions.Asynchronous);
    using var client = new NamedPipeClientStream(".",link,PipeDirection.InOut,PipeOptions.Asynchronous,
        System.Security.Principal.TokenImpersonationLevel.Identification);
    using var timer = new CancellationTokenSource(TimeSpan.FromSeconds(5));
    await Task.WhenAll(server.WaitForConnectionAsync(timer.Token),client.ConnectAsync(4000,timer.Token));
    using var currentProcess = Process.GetCurrentProcess();
    Check(Session.MatchesDesktop(client,currentProcess),"broker same user, owner, session, image and PID");
    using var another = Process.GetProcesses().First(p=>p.Id!=currentProcess.Id);
    Check(!Session.MatchesDesktop(client,another),"reject different desktop process");
    Console.WriteLine("PASS desktop broker identity and mismatched pipe PID");
}
Node awg = Import.Parse(input.Replace("MTU = 1380", "MTU = 1380\nH1=301\nH2=302\nH3=303\nH4=304\nS1=8\nS2=8"), "测试备用");
Check(wg is { Protocol: Protocol.WireGuard, Port: 51001, Address: "10.99.0.2", SecondaryDNS: "1.0.0.1" }, "wg import");
Check(awg.Mode == "awg" && awg.Parameters.Count == 6, "awg import");
Check(!wg.ToString().Contains(wg.PrivateKey), "ToString redacted");
Refuse(() => Import.Parse(input + "\n[Peer]", "bad"), "multi peer");
Refuse(() => Import.Parse(input + "\nEndpoint = x", "bad"), "duplicate");
Refuse(() => Import.Parse(input.Replace("MTU = 1380", "PostUp = echo unsafe"), "bad"), "script");
Refuse(() => Import.Parse(input.Replace("0.0.0.0/0", "10.0.0.0/8"), "bad"), "no implicit full route");
Refuse(() => Import.Parse(input.Replace("51001", "0"), "bad"), "zero port");
Refuse(() => Import.Parse(input.Replace("51001", "65536"), "bad"), "oversized port");
Refuse(() => Import.Parse(input.Replace("192.0.2.12", "127.0.0.1"), "bad"), "loopback");
Refuse(() => Import.Parse(input.Replace(wg.PrivateKey, "bad secret"), "bad"), "wrong key");
Refuse(() => Validation.Check(awg with { Protocol = Protocol.WireGuard }), "protocol mismatch");
Refuse(() => Validation.Check(new Node { Host = "192.0.2.1", Protocol = Protocol.Tcp }), "explicit TCP consent");
Refuse(() => Import.HostPublicKey("192.0.2.12 ssh-ed25519 abc", "192.0.2.15", 22), "known hosts mismatch");
Check(Validation.Domain("https://WWW.Example.org/a?x=y") == "www.example.org", "host only");
Refuse(() => Validation.AppName(@"C:\test.exe"), "only process names");
var split = wg with { Apps = [new("browser.exe", "web"), new("a.exe", "direct")], Sites = [new("example.org", "direct", true), new("app.example.org", "deny")] };
Validation.Check(split);
Check(Validation.Decide(split, "BROWSER.exe", "app.example.org") == "deny", "subdomain override");
Check(Validation.Decide(split, "BROWSER.exe", "www.example.org") == "direct", "wildcard");
Check(Validation.Decide(split, "other.exe", "www.example.org") == "proxy", "non-browser policy");
Check(Validation.Decide(split, "a.exe", "app.example.org") == "direct", "fixed path");
Refuse(() => Validation.Check(split with { Apps = [new("a.exe", "direct"), new("A.exe", "proxy")] }), "duplicate app");
var ifaces = new[] { new Adapter("A", "192.0.2.2", 21, "a"), new Adapter("B", "192.0.2.3", 22, "b") };
Check(Adapter.Pick("a", ifaces).Name == "A", "adapter identity");
Refuse(() => Adapter.Pick("", ifaces), "ambiguous gateway");
Refuse(() => Adapter.Pick("c", ifaces), "missing adapter");
Adapter[] multiple = [.. ifaces, new Adapter("A", "192.0.2.4", 21, "a")];
Refuse(() => Adapter.Pick("a", multiple), "new source ambiguity");
Check(Adapter.Pick(multiple[2].Selection(multiple), multiple) == multiple[2], "explicit source");
Check(ifaces[0].Selection(ifaces) == "a", "stable id");
Refuse(() => Adapter.Pick(multiple[2].Selection(multiple), ifaces), "missing pinned address");
Console.WriteLine($"PASS parser, routes, selection ({assertions})");
await BrowserTests.Verify(split, Check);
Console.WriteLine($"PASS two private browser channels, frame isolation, disconnect ({assertions})");
try
{
    // No user profile or active adapter is read or modified.
    var id = Guid.NewGuid();
    storage.Save(id, split);
    string file = storage.FileOf(id);
    var blob = File.ReadAllBytes(file);
    Check(!Encoding.UTF8.GetString(blob).Contains(split.PrivateKey), "DPAPI plaintext");
    Check(storage.Load(id).PrivateKey == split.PrivateKey && storage.Load(id).Sites.Length == 2, "DPAPI round trip");
    var other = Guid.NewGuid();
    File.Copy(file, storage.FileOf(other));
    Refuse(() => storage.Load(other), "ciphertext not interchangeable");
    blob[^1] ^= 1;
    File.WriteAllBytes(file, blob);
    Refuse(() => storage.Load(id), "tamper");
    Console.WriteLine("PASS DPAPI, profile binding, tamper handling");
    var parts = new Components(storage, n => File.OpenRead(Path.Combine(package, n)));
    var engine = new Engine(parts);
    Check(Directory.GetFiles(storage.Folder("engines")).Length == 0, "lazy setup");
    string exe = parts.Prepare("wg");
    Check(parts.Installed("wg") && !parts.Installed("awg") && !parts.Installed("tcp"), "only selected engine extracted");
    await engine.Check(split);
    Console.WriteLine("PASS automatic WG setup, offline engine check");
    parts.Prepare("awg", Path.Combine(package, "xz-awg.zip"));
    await engine.Check(awg);
    string raw = Path.Combine(package, "..", "engines", "xz-tcp.exe");
    Check(parts.IdentifyPackage(raw) == "tcp", "dropped exe");
    Check(parts.IdentifyPackage(Path.Combine(package, "xz-awg.zip")) == "awg", "dropped zip");
    parts.Prepare("tcp", raw);
    Check(parts.Installed("tcp"), "local compatible image");
    Refuse(() => parts.Prepare("tcp", exe), "wrong mode");
    Refuse(() => parts.Prepare("wg", Path.Combine(package, "xz-awg.zip")), "wrong package");
    string wrong = Path.Combine(root, "fake.zip");
    File.WriteAllText(wrong, "not a package");
    Refuse(() => parts.IdentifyPackage(wrong), "fake dropped zip");
    Refuse(() => parts.Prepare("wg", wrong), "fake zip");
    Check(Components.VendorHint("wireguard.exe") == Protocol.WireGuard, "vendor hint");
    Check(Components.VendorHint("amneziawg.exe") == Protocol.AmneziaWG, "vendor hint");
    Check(Components.VendorHint("wrong.exe") == null, "unknown vendor");
    Check(parts.Installed("wg"), "failure did not overwrite good binary");
    using (var s = File.OpenWrite(exe)) { s.WriteByte(0); }
    Refuse(() => parts.OpenVerified("wg"), "mutated exe");
    parts.Prepare("wg", Path.Combine(package, "xz-wg.zip"));
    Check(parts.Installed("wg"), "repair via verified manual package");
    Console.WriteLine($"PASS manual ZIP/EXE, vendor hints, integrity and repair ({assertions} assertions)");
}
finally
{
    // Remove only our synthetic files and the directories created by this run.
    foreach (string leaf in new[] { "profiles", "inbox", "engines", "" })
    {
        string folder = Path.Combine(root, leaf);
        if (!Directory.Exists(folder)) continue;
        Storage.NoLink(folder);
        foreach (string item in Directory.EnumerateFiles(folder)) { Storage.NoLink(item); File.Delete(item); }
        Directory.Delete(folder, false);
    }
}
