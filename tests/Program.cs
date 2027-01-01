using System.Text;
using Xingzhou;

if (Environment.GetEnvironmentVariable(SshBootstrap.AskpassPipeEnv) is { Length: > 0 } askpassPipe)
{
    Environment.ExitCode = SshBootstrap.RunAskpassClient(askpassPipe);
    return;
}
if (args.Length>0 && args[0]=="--service-lab")
{
    Environment.ExitCode=await ServiceLab.Run(args[1..]);
    return;
}
if (args is ["--lan", var artifacts, var mode, var host, var port, var source])
{
    Environment.ExitCode = await LanTest.Run(artifacts, mode, host, port, source);
    return;
}
bool coreOnly = args is ["--core-only"];
if (!coreOnly && args.Length != 1) throw new ArgumentException("Pass the generated packages directory.");
var package = coreOnly ? "" : Path.GetFullPath(args[0]);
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
{
    var target=new DeployTarget("192.0.2.45",22,"root","","","wg",51820);
    Check(DeployTarget.PrivateV4("172.16.0.1")&&DeployTarget.PrivateV4("172.31.255.9")&&DeployTarget.PrivateV4("10.40.0.2")&&
          DeployTarget.PrivateV4("192.168.55.30")&&!DeployTarget.PrivateV4("172.32.0.1")&&!DeployTarget.PrivateV4(target.Host),"LAN boundary");
    foreach(var invalid in new[]{target with{User="u;false"},target with{Host="127.0.0.1"},target with{Port=53},target with{SshPort=70000},
        target with{Mode="tcp"},target with{Identity=@"\\server\share\id"},target with{KnownHosts="../keys"}})
        Refuse(invalid.Check,"invalid SSH deployment target");
    var empty=new ServerState{State="absent"};
    empty.Validate(target,"");
    Refuse(()=>(empty with{Port=443}).Validate(target,""),"absent with live endpoint");
    string a=new string('a',64),b=new string('b',64);
    var fresh=new ServerState{State="planned",Host=target.Host,Mode=target.Mode,Port=target.Port,Version="0.1-preview"};
    fresh.Validate(target,"");
    Refuse(()=>(fresh with{Enabled=true}).Validate(target,""),"plan cannot be enabled");
    var ready=fresh with{State="ready",ID=a[..32],Stamp=b[..32],Active=true,Enabled=true,PID=42,SHA256=a};
    ready.Validate(target,"");
    var state=new DeploymentPlan(target,"example","arm64",b,ready);
    Check(!state.CanInstall&&state.CanUpgrade&&!state.CanRollback,"upgrade only");
    Check(!(state with{Remote=ready with{CanClaim=true}}).CanUpgrade,"collect before replacing service");
    var saved=ready with{Previous="0.1-old",PreviousHash=b};
    saved.Validate(target,"");
    Check((state with{Remote=saved}).CanRollback&&!(state with{Remote=saved}).CanUpgrade,"previous is rollback");
    var recovery=ready with{State="recovery",Recoverable=true,Active=false,PID=0};
    recovery.Validate(target,"");
    Check((state with{Remote=recovery}).CanRollback&&!(state with{Remote=recovery}).CanUpgrade,"pending recovery path");
    foreach(var invalid in new[]{ready with{State="stopped"},ready with{Enabled=false},ready with{PID=0},ready with{Mode="awg"},
        ready with{Port=1234},ready with{Source="192.168.35.1"},ready with{ID="bad"},ready with{Stamp=null!},
        ready with{Version="../wrong"},ready with{Previous="0.1",PreviousHash=a},ready with{PreviousHash=b},ready with{SHA256=b.ToUpperInvariant()}})
        Refuse(()=>invalid.Validate(target,""),"inconsistent server confirmation");
    Refuse(()=>Deployment.ReadImage(new MemoryStream(new byte[26]),"arm64"),"truncated helper");
    foreach(var cpu in new[]{"arm64","amd64"}){
        byte[] elf=new byte[1<<20];
        new byte[]{127,69,76,70,2,1}.CopyTo(elf,0);
        elf[18]=cpu=="arm64"?(byte)183:(byte)62;
        Check(Deployment.ReadImage(new MemoryStream(elf),cpu).Length==elf.Length,"server architecture");
        Refuse(()=>Deployment.ReadImage(new MemoryStream(elf),cpu=="arm64"?"amd64":"arm64"),"wrong architecture");
    }
}
{
    string[] trial={"TRIAL wg tcp 4/4 6.10 ms","TRIAL wg udp 4/4 9.15 ms","PROBE 1 VERIFIED","PROBE 2 TLS_FAILED","EGRESS VERIFIED"};
    Engine.CheckTrialReport("wg",trial);
    Refuse(()=>Engine.CheckTrialReport("awg",trial),"protocol mismatch");
    Refuse(()=>Engine.CheckTrialReport("wg",trial[..4]),"partial run");
    Refuse(()=>Engine.CheckTrialReport("wg",[trial[1],trial[0],..trial[2..]]),"mixed trial");
    Refuse(()=>Engine.CheckTrialReport("wg",[..trial[..4],"EGRESS DNS_FAILED"]),"contradictory egress");
    Refuse(()=>Engine.CheckTrialReport("wg",[trial[0].Replace("4/4","3/4"),..trial[1..]]),"incomplete exchange");
    Engine.CheckTrialReport("wg",[..trial[..2],"PROBE 1 DNS_FAILED","PROBE 2 DNS_FAILED","EGRESS DNS_FAILED"]);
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
    var dry=new Xingzhou.Desktop.ReturnSummary("offline");
    dry.Note("pre","BEGIN","PASS");
    dry.Note("wg","DRY_NO_TUN","PASS");
    dry.Note("awg","DRY_NO_TUN","PASS");
    dry.Note("awg","END","PASS");
    Check(dry.AllMeasured && dry.Text()=="XZ2 本机离线 · WG 仅自检 · AWG 仅自检","dry end is not a protocol measurement");
    var pre=new Xingzhou.Desktop.ReturnSummary("offline");
    pre.Note("pre","PRECHECK_CONFLICT","FAIL");
    Check(!pre.AllMeasured && pre.Text().Contains("WG 未执行 · AWG 未执行 · PRECHECK_CONFLICT"),"precheck does not claim a takeover");
    string[] common=["BASELINE","PROFILE_DPAPI","TRAY_READY","BROKER_UAC_TUN","WINDOWS_TCP_UDP","TRAY_HIDDEN","SAME_TCP_ACROSS_TRAY","PROCESS_DENY","SITE_ALLOW","SITE_DENY","RUNTIME_SITE_ACK","RUNTIME_SITE_OPEN","ALLOW_AFTER_DENY","AFTER_RULES","CORE_STILL_RUNNING","NORMAL_DISCONNECT","ADAPTER_REMOVED","DNS_ADDRESS_GATEWAY_RESTORED","IPV4_ROUTE_TABLE_RESTORED","BEST_ROUTES_RESTORED","PRIOR_CORE_RETAINED","TEMPORARY_PROFILE_REMOVED"];
    var full=new Xingzhou.Desktop.ReturnSummary("offline");
    foreach(var step in common.Concat(new[]{"LOCAL_ENCRYPTED_PEER","PUBLIC_ROUTES_AND_TUN_DNS","TUN_DNS"}))full.Note("wg",step,"PASS");
    Check(!full.AllMeasured && full.Text().Contains("WG 未完成"),"missing OS resolver is incomplete");
    full.Note("wg","WINDOWS_RESOLVER","PASS");
    Check(full.AllMeasured && full.Text().Contains("WG 通过 / 恢复正常 · AWG 未执行"),"full takeover and recovery");
    full.Note("wg","ADAPTER_REMOVED","FAIL");
    Check(!full.AllMeasured && full.Text().Contains("恢复待核实"),"incomplete adapter removal");
    var lan=new Xingzhou.Desktop.ReturnSummary("lan");
    foreach(var step in common.Concat(new[]{"NODE_DNS_TLS","ORIGINAL_ROUTES_DNS_UNCHANGED","TUN_DNS_ISOLATED_CONTROL"}))lan.Note("awg",step,"PASS");
    Check(!lan.AllMeasured,"LAN requires standard DNS evidence");
    lan.Note("awg","TUN_DNS_53","REVIEW");
    lan.Note("awg","END","PARTIAL");
    Check(lan.AllMeasured && lan.Text().Contains("AWG 部分通过 / 恢复正常"),"LAN inconclusive DNS retained");
}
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
await CoreV020Tests.Verify(Check, Refuse);
Console.WriteLine($"PASS 0.2.0 import, storage, failover, tray gate, zero-secret health journal ({assertions})");
await CoreV030Tests.Verify(Check, Refuse);
Console.WriteLine($"PASS 0.3.0 AnyTLS, telemetry, diagnostics, Codex R1-R16 ({assertions})");
await CoreV040Tests.Verify(Check, Refuse);
Console.WriteLine($"PASS 0.4.0 RulePresets, RoutePreview, LanSegments, Hot Policy Reload ({assertions})");
await CoreV041Tests.Verify(Check, Refuse);
Console.WriteLine($"PASS 0.4.1 RulesBundle export/import (xingzhou-rules/v1), Win32 handle leak regression ({assertions})");
await CoreV050Tests.Verify(Check, Refuse);
Console.WriteLine($"PASS 0.5.0 AnyTLS one-click server deployment, claim/ack handover, lifecycle ({assertions})");
await CoreV060Tests.Verify(Check, Refuse);
Console.WriteLine($"PASS 0.6.0 zero-trust updater, connection-aware dual-source, signing, staging & rollback ({assertions})");
await CoreV070Tests.Verify(Check, Refuse);
Console.WriteLine($"PASS 0.7.0 multi-member TLS SSH orchestration, allowlist, label encoding & validation ({assertions})");
await CoreV071Tests.Verify(Check, Refuse);
Console.WriteLine($"PASS 0.7.1 DirectDNS discovery, domestic direct preset, TrayAlertGate 16s & shutdown ctrl ({assertions})");
await CoreV072Tests.Verify(Check, Refuse);
Console.WriteLine($"PASS 0.7.2 version bump, expanded domestic direct preset & starter preservation ({assertions})");
await CoreV080Tests.Verify(Check, Refuse);
Console.WriteLine($"PASS 0.8.0 share/sub URIs, subscription sync, storage cleaner & server sub rotation ({assertions})");
await CoreV090Tests.Verify(Check, Refuse);
Console.WriteLine($"PASS 0.9.0 SSH bootstrap, physical-uplink port/TLS probe, ssh folder protection & policy inheritance ({assertions})");
await CoreV095Tests.Verify(Check, Refuse);
Console.WriteLine($"PASS 0.9.5 dual-exit model, presets, broker, PrimaryExitAlertGate, dual telemetry, diagnostics & ServerTargetStore ({assertions})");
await CoreV096Tests.Verify(Check, Refuse);
Console.WriteLine($"PASS 0.9.6 hot-select node/secondary edit impact policy & active-session host isolation ({assertions})");
await CoreV097Tests.Verify(Check, Refuse);
Console.WriteLine($"PASS 0.9.7 REALITY model, share/sub URIs, import, PORT_BLOCKED health & server records ({assertions})");
await CoreV098Tests.Verify(Check, Refuse);
Console.WriteLine($"PASS 0.9.8 WeChat invite extraction/peek/card & P2P clean-IP carpool preset ({assertions})");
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
    if (!coreOnly)
    {
        var parts = new Components(storage, n => File.OpenRead(Path.Combine(package, n)));
        var engine = new Engine(parts);
        Check(Directory.GetFiles(storage.Folder("engines")).Length == 0, "lazy setup");
        string exe = parts.Prepare("wg");
        Check(parts.Installed("wg") && !parts.Installed("awg") && !parts.Installed("tcp") && !parts.Installed("tls"), "only selected engine extracted");
        await engine.Check(split);
        Console.WriteLine("PASS automatic WG setup, offline engine check");
        parts.Prepare("awg", Path.Combine(package, "xz-awg.zip"));
        await engine.Check(awg);
        string raw = Path.Combine(package, "..", "engines", "xz-tcp.exe");
        Check(parts.IdentifyPackage(raw) == "tcp", "dropped exe");
        Check(parts.IdentifyPackage(Path.Combine(package, "xz-awg.zip")) == "awg", "dropped zip");
        Check(parts.IdentifyPackage(Path.Combine(package, "xz-tls.zip")) == "tls", "dropped tls zip");
        parts.Prepare("tcp", raw);
        Check(parts.Installed("tcp"), "local compatible image");
        parts.Prepare("tls", Path.Combine(package, "xz-tls.zip"));
        Check(parts.Installed("tls"), "local compatible tls image");
        var tlsNode = new Node
        {
            Name = "测试TLS",
            Protocol = Protocol.AnyTls,
            Host = "198.51.100.10",
            Port = 443,
            TlsSni = "edge.example.org",
            TlsCertSha256 = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)),
            TlsPskHex = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32))
        };
        await engine.Check(tlsNode);
        Refuse(() => parts.Prepare("tcp", exe), "wrong mode");
        Refuse(() => parts.Prepare("wg", Path.Combine(package, "xz-awg.zip")), "wrong package");
        Refuse(() => parts.Prepare("tls", Path.Combine(package, "xz-wg.zip")), "wrong tls package");
        string wrong = Path.Combine(root, "fake.zip");
        File.WriteAllText(wrong, "not a package");
        Refuse(() => parts.IdentifyPackage(wrong), "fake dropped zip");
        Refuse(() => parts.Prepare("wg", wrong), "fake zip");
        Check(Components.VendorHint("wireguard.exe") == Protocol.WireGuard, "vendor hint");
        Check(Components.VendorHint("amneziawg.exe") == Protocol.AmneziaWG, "vendor hint");
        Check(Components.VendorHint("wrong.exe") == null, "unknown vendor");
        Check(parts.Installed("wg"), "failure did not overwrite good binary");

        // R16: Run tamper & repair on an isolated, never-launched copy so AV/process handles cannot flake.
        string repairRoot = Path.Combine(Path.GetTempPath(), "xingzhou-tests-repair-" + Guid.NewGuid().ToString("N"));
        try
        {
            var repairStorage = new Storage(repairRoot);
            var repairParts = new Components(repairStorage, n => File.OpenRead(Path.Combine(package, n)));
            string isolatedExe = repairParts.Prepare("wg");
            using (var s = File.OpenWrite(isolatedExe)) { s.WriteByte(0); }
            Refuse(() => repairParts.OpenVerified("wg"), "mutated isolated exe");
            repairParts.Prepare("wg", Path.Combine(package, "xz-wg.zip"));
            Check(repairParts.Installed("wg"), "repair isolated copy via verified manual package");
        }
        finally
        {
            foreach (string leaf in new[] { "profiles", "inbox", "engines", "logs", "updates", "ssh", "" })
            {
                string folder = Path.Combine(repairRoot, leaf);
                if (!Directory.Exists(folder)) continue;
                Storage.NoLink(folder);
                foreach (string item in Directory.EnumerateFiles(folder)) { Storage.NoLink(item); File.Delete(item); }
                Directory.Delete(folder, false);
            }
        }
        Console.WriteLine($"PASS manual ZIP/EXE, xz-tls, vendor hints, isolated integrity and repair ({assertions} assertions)");
    }
    else
    {
        Console.WriteLine($"PASS core-only suite ({assertions} assertions)");
    }
}
finally
{
    // Remove only our synthetic files and the directories created by this run.
    foreach (string leaf in new[] { "profiles", "inbox", "engines", "logs", "updates", "ssh", "" })
    {
        string folder = Path.Combine(root, leaf);
        if (!Directory.Exists(folder)) continue;
        Storage.NoLink(folder);
        foreach (string item in Directory.EnumerateFiles(folder)) { Storage.NoLink(item); File.Delete(item); }
        Directory.Delete(folder, false);
    }
}
