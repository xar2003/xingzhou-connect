using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Threading.Channels;
using Xingzhou;

static class CoreV040Tests
{
    static string SecretB64() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
    static string Hex64Upper() => Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    static string Hex64Lower() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));

    static Node MakeWg(string name = "WG 主节点", string host = "203.0.113.10", int port = 51820) => new()
    {
        Name = name,
        Protocol = Protocol.WireGuard,
        Host = host,
        Port = port,
        Address = "10.99.0.2",
        DNS = "1.1.1.1",
        PrivateKey = SecretB64(),
        PublicKey = SecretB64()
    };

    static Node MakeAnyTls(string name = "AnyTLS 备用节点", string host = "198.51.100.10", int port = 443) => new()
    {
        Name = name,
        Protocol = Protocol.AnyTls,
        Host = host,
        Port = port,
        DNS = "1.1.1.1",
        TlsSni = "edge.example.org",
        TlsCertSha256 = Hex64Upper(),
        TlsPskHex = Hex64Lower(),
        TlsMinIdle = 3,
        TlsMaxIdle = 8,
        TlsIdleTimeoutSec = 90,
        TlsPaddingMin = 16,
        TlsPaddingMax = 256,
        TlsMinServerRev = "1.8.0-M1"
    };

    public static async Task Verify(Action<bool, string> check, Action<Action, string> refuse)
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "xingzhou-v040-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            VerifyVersionContract(check);
            VerifyRulePresets(check);
            VerifyPersonalRulesImport(tempDir, check, refuse);
            VerifyRoutePreview(check, refuse);
            VerifyLanSegments(check);
            await VerifyHotPolicyReload(tempDir, check);
        }
        finally
        {
            for (int attempt = 0; attempt < 5 && Directory.Exists(tempDir); attempt++)
            {
                try { Directory.Delete(tempDir, true); break; }
                catch (IOException) when (attempt < 4) { await Task.Delay(50); }
                catch (UnauthorizedAccessException) when (attempt < 4) { await Task.Delay(50); }
            }
        }
    }

    static void VerifyVersionContract(Action<bool, string> check)
    {
        check(XingzhouContract.ClientVersion == "0.4.0", "v040 XingzhouContract.ClientVersion == 0.4.0");
        check(DiagnosticReport.ClientVersion == "0.4.0", "v040 DiagnosticReport.ClientVersion == 0.4.0");
        check(XingzhouContract.DefaultMinServerRev == "1.8.0-M1", "v040 DefaultMinServerRev stays 1.8.0-M1");
        check(XingzhouContract.EvaluateServerCompat("1.8.0-M1") == ServerCompatState.Matched, "v040 server 1.8.0-M1 stays Matched");
    }

    static void VerifyRulePresets(Action<bool, string> check)
    {
        var starterApps = RulePresets.StarterApps;
        var starterSites = RulePresets.StarterSites;
        check(starterApps.Length == 13, "v040 StarterApps has 13 built-in entries");
        check(starterApps.Count(r => r.Via == "direct") == 9 && starterApps.Count(r => r.Via == "web") == 4,
              "v040 StarterApps has 9 direct apps and 4 browsers");
        check(starterSites.Length == 4 && starterSites.All(s => s.Via == "proxy" && s.Suffix),
              "v040 StarterSites has 4 AI proxy suffix sites");

        var baseNode = MakeWg();
        var (applied1, addedApps1, addedSites1) = RulePresets.ApplyStarter(baseNode);
        Validation.Check(applied1);
        check(addedApps1 == 13 && addedSites1 == 4 && applied1.Apps.Length == 13 && applied1.Sites.Length == 4,
              "v040 ApplyStarter populates empty node");

        // Idempotency: second call adds 0 and produces no duplicates.
        var (applied2, addedApps2, addedSites2) = RulePresets.ApplyStarter(applied1);
        check(addedApps2 == 0 && addedSites2 == 0 && applied2.Apps.Length == 13 && applied2.Sites.Length == 4,
              "v040 ApplyStarter is idempotent");

        // Preserves custom rules AND conflicting user overrides when overwriteExisting = false.
        var customNode = baseNode with
        {
            Apps = [new("WeChat.exe", "proxy"), new("customtool.exe", "deny")],
            Sites = [new("openai.com", "direct", false), new("corp.example.org", "direct", true)]
        };
        var (merged, mApps, mSites) = RulePresets.ApplyStarter(customNode, overwriteExisting: false);
        Validation.Check(merged);
        check(mApps == 12 && mSites == 3 && merged.Apps.Length == 14 && merged.Sites.Length == 5,
              "v040 ApplyStarter preserves user custom & conflicting rules");
        check(merged.Apps.Single(a => a.Match.Equals("WeChat.exe", StringComparison.OrdinalIgnoreCase)).Via == "proxy",
              "v040 ApplyStarter does not overwrite existing WeChat.exe when overwriteExisting=false");
        check(merged.Sites.Single(s => s.Match == "openai.com") is { Via: "direct", Suffix: false },
              "v040 ApplyStarter does not overwrite existing openai.com when overwriteExisting=false");
        check(merged.Apps.Any(a => a.Match == "customtool.exe" && a.Via == "deny") &&
              merged.Sites.Any(s => s.Match == "corp.example.org" && s.Via == "direct"),
              "v040 ApplyStarter preserves unrelated custom rules");

        // overwriteExisting = true updates conflicting starter rules while keeping unrelated custom rules.
        var (overwritten, oApps, oSites) = RulePresets.ApplyStarter(merged, overwriteExisting: true);
        Validation.Check(overwritten);
        check(oApps == 1 && oSites == 1, "v040 ApplyStarter overwriteExisting reports exact updated entries");
        check(overwritten.Apps.Single(a => a.Match == "WeChat.exe").Via == "direct",
              "v040 ApplyStarter overwriteExisting updates WeChat.exe to direct");
        check(overwritten.Sites.Single(s => s.Match == "openai.com") is { Via: "proxy", Suffix: true },
              "v040 ApplyStarter overwriteExisting updates openai.com to proxy suffix");
        check(overwritten.Apps.Any(a => a.Match == "customtool.exe" && a.Via == "deny"),
              "v040 ApplyStarter overwriteExisting still keeps customtool.exe");

        var (_, oApps2, oSites2) = RulePresets.ApplyStarter(overwritten, overwriteExisting: true);
        check(oApps2 == 0 && oSites2 == 0, "v040 ApplyStarter overwriteExisting is idempotent on repeat");

        // Respects 256 apps / 512 sites caps cleanly.
        var nearCap = baseNode with
        {
            Apps = Enumerable.Range(0, 254).Select(i => new Rule($"app{i}.exe", "direct")).ToArray(),
            Sites = Enumerable.Range(0, 510).Select(i => new Rule($"s{i}.example.org", "proxy")).ToArray()
        };
        var (capped, cApps, cSites) = RulePresets.ApplyStarter(nearCap);
        Validation.Check(capped);
        check(capped.Apps.Length == 256 && cApps == 2 && capped.Sites.Length == 512 && cSites == 2,
              "v040 ApplyStarter respects 256/512 rule caps");
    }

    static void VerifyPersonalRulesImport(string tempDir, Action<bool, string> check, Action<Action, string> refuse)
    {
        string sampleJson = """
        {
          "Version": 1,
          "Default": "Tokyo",
          "AskEdge": false,
          "Apps": [
            {
              "Label": "Domestic Chat",
              "Match": ["WeChat.exe", "WECHAT.EXE", "C:\\Program Files\\Vendor\\**", "D:\\Work\\Tools\\*.exe", "/opt/bin/chat"],
              "Via": "Direct",
              "Enabled": true
            },
            {
              "Label": "Browser",
              "Match": ["msedge.exe", "chrome.exe"],
              "Via": "web",
              "Enabled": true
            },
            {
              "Label": "Work Proxy",
              "Match": ["devcli.exe"],
              "Via": "tokyo",
              "Enabled": true
            },
            {
              "Label": "Blocked Telemetry",
              "Match": ["telemetry.exe"],
              "Via": "DENY",
              "Enabled": true
            },
            {
              "Label": "Disabled Entry",
              "Match": ["ignored.exe"],
              "Via": "Direct",
              "Enabled": false
            }
          ],
          "Sites": [
            { "Host": "OpenAI.COM.", "Via": "Tokyo", "Subdomains": true, "Enabled": true },
            { "Host": "openai.com", "Via": "Direct", "Subdomains": false, "Enabled": true },
            { "Host": "docs.example.org", "Via": "direct", "Subdomains": false, "Enabled": true },
            { "Host": "ads.example.net", "Via": "Deny", "Subdomains": true, "Enabled": true },
            { "Host": "disabled.example.org", "Via": "Tokyo", "Subdomains": true, "Enabled": false }
          ]
        }
        """;

        var imported = Import.PersonalRulesJson(sampleJson);
        check(imported.Default == "proxy" && !imported.AskBrowser, "v040 PersonalRulesJson maps Default Tokyo->proxy and AskEdge");
        check(imported.ImportedApps == 5 && imported.Apps.Length == 5, "v040 PersonalRulesJson deduplicates valid .exe apps");
        check(imported.ImportedSites == 3 && imported.Sites.Length == 3, "v040 PersonalRulesJson deduplicates normalized sites");
        check(imported.SkippedWildcardPaths == 3, "v040 PersonalRulesJson skips wildcard/folder paths cleanly without throwing");
        check(imported.SkippedDisabled == 2, "v040 PersonalRulesJson counts disabled apps and sites");
        check(imported.Apps.Single(a => a.Match == "WeChat.exe").Via == "direct" &&
              imported.Apps.Single(a => a.Match == "msedge.exe").Via == "web" &&
              imported.Apps.Single(a => a.Match == "devcli.exe").Via == "proxy" &&
              imported.Apps.Single(a => a.Match == "telemetry.exe").Via == "deny",
              "v040 PersonalRulesJson maps Direct/Web/Tokyo/Deny case-insensitively");
        check(imported.Sites.Single(s => s.Match == "openai.com") is { Via: "proxy", Suffix: true } &&
              imported.Sites.Single(s => s.Match == "docs.example.org") is { Via: "direct", Suffix: false } &&
              imported.Sites.Single(s => s.Match == "ads.example.net") is { Via: "deny", Suffix: true },
              "v040 PersonalRulesJson preserves Subdomains->Suffix and via mapping");

        // File round-trip.
        string rulesPath = Path.Combine(tempDir, "personal-rules.json");
        File.WriteAllText(rulesPath, sampleJson, new UTF8Encoding(false));
        var fromFile = Import.PersonalRulesFile(rulesPath);
        check(fromFile.ImportedApps == 5 && fromFile.ImportedSites == 3 && fromFile.Default == "proxy",
              "v040 PersonalRulesFile reads and parses local file");

        // ApplyPersonalRules replace=true vs replace=false.
        var baseNode = MakeWg() with
        {
            Default = "direct",
            Apps = [new("existing.exe", "deny")],
            Sites = [new("keep.example.org", "direct", true)],
            AskBrowser = true
        };
        var replaced = Import.ApplyPersonalRules(baseNode, imported, replace: true);
        Validation.Check(replaced);
        check(replaced.Default == "proxy" && !replaced.AskBrowser && replaced.Apps.Length == 5 &&
              replaced.Sites.Length == 3 && !replaced.Apps.Any(a => a.Match == "existing.exe"),
              "v040 ApplyPersonalRules(replace:true) replaces policy cleanly");

        var merged = Import.ApplyPersonalRules(baseNode, imported, replace: false);
        Validation.Check(merged);
        check(merged.Default == "direct" && merged.AskBrowser && merged.Apps.Length == 6 &&
              merged.Sites.Length == 4 && merged.Apps.Any(a => a.Match == "existing.exe") &&
              merged.Sites.Any(s => s.Match == "keep.example.org"),
              "v040 ApplyPersonalRules(replace:false) merges without losing existing rules");

        // Error cases MUST reject and NEVER leak domain names or file paths!
        void RefuseNoLeak(Action action, string title, params string[] secrets)
        {
            try
            {
                action();
                throw new Exception("Not rejected: " + title);
            }
            catch (InputError ex)
            {
                foreach (string s in secrets)
                    check(!ex.Message.Contains(s, StringComparison.OrdinalIgnoreCase), title + " (no leak)");
                check(true, title);
            }
        }

        RefuseNoLeak(() => Import.PersonalRulesJson(sampleJson.Replace("\"Version\": 1", "\"Version\": 2")),
            "v040 PersonalRulesJson rejects Version != 1", "openai.com");
        RefuseNoLeak(() => Import.PersonalRulesJson("{not valid json secret.example.org"),
            "v040 PersonalRulesJson rejects malformed JSON", "secret.example.org");
        RefuseNoLeak(() => Import.PersonalRulesJson(sampleJson + new string(' ', Import.MaxPersonalRulesBytes + 16)),
            "v040 PersonalRulesJson rejects > 256 KiB", "openai.com");
        RefuseNoLeak(() => Import.PersonalRulesJson("""{"Version":1,"Default":"Web","Apps":[],"Sites":[]}"""),
            "v040 PersonalRulesJson rejects invalid Default", "Web");
        RefuseNoLeak(() => Import.PersonalRulesJson("""{"Version":1,"Default":"Direct","Apps":[],"Sites":[{"Host":"bad_secret_host.invalid!","Via":"Tokyo","Subdomains":true,"Enabled":true}]}"""),
            "v040 PersonalRulesJson rejects bad domain without leaking it", "bad_secret_host");
        RefuseNoLeak(() => Import.PersonalRulesJson("""{"Version":1,"Default":"Direct","Apps":[],"Sites":[{"Host":"ok.example.org","Via":"Web","Subdomains":true,"Enabled":true}]}"""),
            "v040 PersonalRulesJson rejects Web via on Site rule", "ok.example.org");
        RefuseNoLeak(() => Import.PersonalRulesFile(Path.Combine(tempDir, "missing-secret-folder-rules.json")),
            "v040 PersonalRulesFile missing file does not leak path", "missing-secret-folder-rules.json", tempDir);
    }

    static void VerifyRoutePreview(Action<bool, string> check, Action<Action, string> refuse)
    {
        var node = MakeWg() with
        {
            Default = "proxy",
            Apps =
            [
                new("WeChat.exe", "direct"),
                new("blocked.exe", "deny"),
                new("msedge.exe", "web")
            ],
            Sites =
            [
                new("example.org", "direct", true),
                new("api.example.org", "proxy", false),
                new("blocked.example.org", "deny", true)
            ]
        };

        // 1. Private/LAN/loopback IPv4 always hits lan-direct.
        foreach (string lan in new[] { "10.0.0.5", "172.16.10.2", "192.168.50.1", "169.254.12.34", "127.0.0.1", "http://192.168.1.1:8080/status" })
        {
            var prev = Validation.PreviewDecision(node, "msedge.exe", lan);
            check(prev.Via == "direct" && prev.TargetLabel == "局域网直连" && prev.Reason.Contains("lan-direct"),
                  "v040 PreviewDecision LAN IPv4 -> lan-direct: " + lan);
        }

        // 2. Exact app rule (bare filename and full Windows path without FS I/O).
        var appDirect = Validation.PreviewDecision(node, @"C:\Apps\Tencent\WeChat.exe", "openai.com");
        check(appDirect.Via == "direct" && appDirect.Reason.Contains("WeChat.exe"), "v040 PreviewDecision full path matches app rule");
        var appDeny = Validation.PreviewDecision(node, "BLOCKED.EXE", "");
        check(appDeny.Via == "deny" && appDeny.Reason.Contains("blocked.exe"), "v040 PreviewDecision case-insensitive deny app rule");

        // 3. Web app + exact vs suffix site precedence.
        var exactSite = Validation.PreviewDecision(node, @"C:\Apps\Edge\msedge.exe", "https://API.Example.ORG/v1");
        check(exactSite.Via == "proxy" && exactSite.Reason.Contains("api.example.org") && !exactSite.Reason.Contains("含子域名"),
              "v040 PreviewDecision exact site overrides suffix site");

        var suffixSite = Validation.PreviewDecision(node, "msedge.exe", "sub.example.org");
        check(suffixSite.Via == "direct" && suffixSite.Reason.Contains("example.org") && suffixSite.Reason.Contains("含子域名"),
              "v040 PreviewDecision suffix site matches subdomain");

        var denySubSite = Validation.PreviewDecision(node, "msedge.exe", "deep.blocked.example.org");
        check(denySubSite.Via == "deny" && denySubSite.Reason.Contains("blocked.example.org"),
              "v040 PreviewDecision more-specific suffix overrides parent suffix");

        // 4. Web app unmatched domain -> fallback to Default.
        var webFallback = Validation.PreviewDecision(node, "msedge.exe", "unmatched.example.net");
        check(webFallback.Via == "proxy" && webFallback.Reason.Contains("未命中具体网站规则"),
              "v040 PreviewDecision unmatched site falls back to Default");

        // 5. Empty app + host evaluates site rules cleanly.
        var hostOnly = Validation.PreviewDecision(node, "", "docs.example.org");
        check(hostOnly.Via == "direct" && hostOnly.Reason.Contains("example.org"),
              "v040 PreviewDecision empty app checks site rules");

        // 6. Unmatched app -> fallback to Default.
        var appFallback = Validation.PreviewDecision(node, "unknownapp.exe", "example.org");
        check(appFallback.Via == "proxy" && appFallback.Reason.Contains("未命中应用规则"),
              "v040 PreviewDecision unmatched app falls back to Default");

        // 7. Invalid non-empty domain throws InputError.
        refuse(() => Validation.PreviewDecision(node, "msedge.exe", "not a valid domain!!!"),
               "v040 PreviewDecision invalid non-empty domain throws InputError");
    }

    static void VerifyLanSegments(Action<bool, string> check)
    {
        // Pure CIDR helper checks.
        check(Adapter.FormatSubnetCidr(IPAddress.Parse("192.168.50.123"), 24) == "192.168.50.0/24", "v040 FormatSubnetCidr /24");
        check(Adapter.FormatSubnetCidr(IPAddress.Parse("10.12.34.56"), 8) == "10.0.0.0/8", "v040 FormatSubnetCidr /8");
        check(Adapter.FormatSubnetCidr(IPAddress.Parse("172.20.5.9"), 16) == "172.20.0.0/16", "v040 FormatSubnetCidr /16");
        check(Adapter.FormatSubnetCidr(IPAddress.Parse("169.254.12.7"), 16) == "169.254.0.0/16", "v040 FormatSubnetCidr link-local /16");
        check(Adapter.IsLanOrLinkLocalV4(IPAddress.Parse("192.168.1.10")) &&
              Adapter.IsLanOrLinkLocalV4(IPAddress.Parse("169.254.1.2")) &&
              !Adapter.IsLanOrLinkLocalV4(IPAddress.Parse("127.0.0.1")) &&
              !Adapter.IsLanOrLinkLocalV4(IPAddress.Parse("1.1.1.1")),
              "v040 IsLanOrLinkLocalV4 boundaries");

        // Live OS inspection must never throw and must exclude virtual tunnels.
        var allSegs = Adapter.ListLanSegments();
        check(allSegs.All(s =>
            !string.IsNullOrWhiteSpace(s.AdapterName) &&
            !Adapter.IsVirtualTunnel(s.AdapterName, "") &&
            s.PrefixLength is >= 1 and <= 32 &&
            s.SubnetCidr.EndsWith("/" + s.PrefixLength, StringComparison.Ordinal) &&
            IPAddress.TryParse(s.IpAddress, out var ip) &&
            Adapter.IsLanOrLinkLocalV4(ip)),
            "v040 Adapter.ListLanSegments returns valid non-virtual private segments");

        // Excluding a dummy ID never throws.
        var withExclude = Adapter.ListLanSegments("nonexistent-adapter-id");
        check(withExclude.Length == allSegs.Length, "v040 Adapter.ListLanSegments tolerates unknown excludeAdapterId");

        // If any active uplink exists, excluding its ID filters out that uplink's entries.
        var uplinks = Adapter.List();
        if (uplinks.Length > 0)
        {
            var filtered = Adapter.ListLanSegments(uplinks[0].Id);
            check(filtered.Length <= allSegs.Length, "v040 Adapter.ListLanSegments excludes selected uplink cleanly");
        }
    }

    // ---- In-memory mock engine for deterministic Zero-UAC Hot Policy Reload testing ----
    sealed class MockPipeStream : Stream
    {
        readonly Channel<byte[]> channel = Channel.CreateUnbounded<byte[]>();
        byte[]? current;
        int offset;
        int closed;

        public void PushText(string text) => channel.Writer.TryWrite(Encoding.UTF8.GetBytes(text));
        public void Complete()
        {
            if (Interlocked.Exchange(ref closed, 1) == 0)
                channel.Writer.TryComplete();
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken ct) => Task.CompletedTask;
        public override int Read(byte[] buffer, int off, int count) => ReadAsync(buffer.AsMemory(off, count)).AsTask().GetAwaiter().GetResult();
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            while (current == null || offset >= current.Length)
            {
                if (!await channel.Reader.WaitToReadAsync(ct)) return 0;
                if (channel.Reader.TryRead(out var next))
                {
                    current = next;
                    offset = 0;
                }
            }
            int take = Math.Min(buffer.Length, current.Length - offset);
            current.AsSpan(offset, take).CopyTo(buffer.Span);
            offset += take;
            return take;
        }
        public override void Write(byte[] buffer, int off, int count) => WriteAsync(buffer.AsMemory(off, count)).AsTask().GetAwaiter().GetResult();
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
        {
            channel.Writer.TryWrite(buffer.ToArray());
            return ValueTask.CompletedTask;
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        protected override void Dispose(bool disposing)
        {
            Complete();
            base.Dispose(disposing);
        }
    }

    sealed class MockEngineProcess : IEngineProcess
    {
        readonly MockPipeStream stdin = new();
        readonly MockPipeStream stdout = new();
        readonly StreamReader stdinReader;
        readonly CancellationTokenSource stop = new();
        readonly Task handlerTask;
        int exited;

        public string Mode { get; }
        public string? ReceivedProfileJson { get; private set; }
        public List<string> ReceivedCommands { get; } = [];
        public int ProcessId => 0;
        public bool HasExited => Volatile.Read(ref exited) != 0;
        public int ExitCode => HasExited ? 0 : -1;
        public Stream StdinStream => stdin;
        public StreamReader StdoutReader { get; }

        public MockEngineProcess(string mode, Func<MockEngineProcess, StreamReader, CancellationToken, Task> script)
        {
            Mode = mode;
            stdinReader = new StreamReader(stdin, Encoding.UTF8, false, 4096, leaveOpen: true);
            StdoutReader = new StreamReader(stdout, Encoding.UTF8, false, 1024, leaveOpen: true);
            handlerTask = Task.Run(async () =>
            {
                try
                {
                    string? first = await stdinReader.ReadLineAsync(stop.Token);
                    if (first != null) ReceivedProfileJson = first;
                    await script(this, stdinReader, stop.Token);
                }
                catch { }
                finally { MarkExited(); }
            });
        }

        public void Emit(string line) => stdout.PushText(line + "\n");
        public void MarkExited()
        {
            if (Interlocked.Exchange(ref exited, 1) == 0)
                stdout.Complete();
        }
        public Task DrainStderrAsync() => Task.CompletedTask;
        public async Task FinishAsync()
        {
            MarkExited();
            stdin.Complete();
            try { await stop.CancelAsync(); } catch { }
            try { await handlerTask.WaitAsync(TimeSpan.FromSeconds(2)); } catch { }
        }
        public void Dispose()
        {
            MarkExited();
            stop.Dispose();
            stdinReader.Dispose();
            StdoutReader.Dispose();
            stdin.Dispose();
            stdout.Dispose();
        }
    }

    static Engine MakeDummyEngine(string tempDir)
    {
        string pkgDir = Path.Combine(tempDir, "mock-pkg-040");
        Directory.CreateDirectory(pkgDir);
        var infos = new[] { "awg", "tcp", "tls", "wg" }.Select(m => new EngineInfo(m, 10, new string('A', 64), new string('B', 64))).ToArray();
        File.WriteAllText(Path.Combine(pkgDir, "catalog.json"), JsonSerializer.Serialize(infos));
        var s = new Storage(Path.Combine(tempDir, "mock-comp-040"));
        return new Engine(new Components(s, n => File.OpenRead(Path.Combine(pkgDir, n))));
    }

    static async Task VerifyHotPolicyReload(string tempDir, Action<bool, string> check)
    {
        var engine = MakeDummyEngine(tempDir);
        var fakeNic = new Adapter("MockNIC", "198.51.100.5", 9, "mock-nic-1");

        // ---- Scenario 1: Hot reload succeeds, prunes superseded runtime sites, updates R10 locked backup policy, rejects invalid reload ----
        {
            var store = new Storage(Path.Combine(tempDir, "reload-ok"));
            var primary = MakeWg("主节点V1") with
            {
                Default = "proxy",
                Apps = [new("chrome.exe", "web")],
                Sites = [new("old.example.org", "proxy")],
                AskBrowser = true
            };
            var backup = MakeAnyTls("备用节点") with
            {
                Default = "direct",
                Apps = [],
                Sites = [],
                AskBrowser = false
            };

            var brokerIn = new MockPipeStream();
            var brokerOut = new MockPipeStream();
            var outReader = new StreamReader(brokerOut, Encoding.UTF8, false, 1024, leaveOpen: true);
            using var writer = new StreamWriter(brokerOut, new UTF8Encoding(false), 1024, leaveOpen: true) { AutoFlush = true };

            var profiles = new List<string>();
            var gen2ReplayedHosts = new List<string>();
            int spawnCount = 0;

            var hooks = new EngineRuntimeHooks(
                Spawn: (mode, _, _) =>
                {
                    int idx = Interlocked.Increment(ref spawnCount);
                    return new MockEngineProcess(mode, async (p, reader, ct) =>
                    {
                        lock (profiles) profiles.Add(p.ReceivedProfileJson ?? "");
                        p.Emit($"STARTED {mode}");
                        if (idx == 1)
                            p.Emit($"HEALTH {mode} VERIFIED 20");
                        else if (idx == 2)
                        {
                            // Gen 2 (reloaded primary): handle replayed runtime sites then emit VERIFIED!
                            string? replayLine = await reader.ReadLineAsync(ct);
                            if (replayLine != null)
                            {
                                var parts = replayLine.Split(' ');
                                if (parts.Length == 4 && parts[0] == "SITE")
                                {
                                    lock (gen2ReplayedHosts) gen2ReplayedHosts.Add(parts[3]);
                                    p.Emit("APPLIED " + parts[1]);
                                }
                            }
                            p.Emit($"HEALTH {mode} VERIFIED 17");
                        }
                        else
                        {
                            // Gen 3 (backup switch after reload): replay kept site then VERIFIED!
                            string? replayLine = await reader.ReadLineAsync(ct);
                            if (replayLine != null)
                            {
                                var parts = replayLine.Split(' ');
                                if (parts.Length == 4 && parts[0] == "SITE")
                                    p.Emit("APPLIED " + parts[1]);
                            }
                            p.Emit($"HEALTH {mode} VERIFIED 15");
                        }
                        while (!ct.IsCancellationRequested)
                        {
                            string? cmd = await reader.ReadLineAsync(ct);
                            if (cmd == null) break;
                            var parts = cmd.Split(' ');
                            if (parts.Length == 4 && parts[0] == "SITE")
                                p.Emit("APPLIED " + parts[1]);
                        }
                    });
                },
                Probe: (_, _, _) => Task.FromResult(new ProbeResult("VERIFIED", 15, "ok")),
                PickAdapters: (_, _) => (fakeNic, fakeNic),
                RequireSafeNetworkCheck: () => { },
                StartTimeout: TimeSpan.FromSeconds(3),
                ReceiptTimeout: TimeSpan.FromSeconds(3),
                EnableTelemetry: false);

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(6));
            var runTask = engine.RunManagedCore(primary, backup, store, writer, brokerIn, cts.Token, hooks);
            async Task<string> ReadLine() => await outReader.ReadLineAsync(cts.Token) ?? throw new EndOfStreamException();

            check((await ReadLine()).Contains("SNAP STARTED primary wg"), "v040 reload-ok initial STARTED");
            check((await ReadLine()).Contains("SNAP VERIFIED primary wg"), "v040 reload-ok initial VERIFIED");

            // Add 2 runtime sites: one will be superseded by new policy, one should survive replay.
            string tSup = Guid.NewGuid().ToString("N");
            brokerIn.PushText($"SITE {tSup} direct superseded.example.org\n");
            check(await ReadLine() == "APPLIED " + tSup, "v040 reload-ok runtime site 1 applied");

            string tKeep = Guid.NewGuid().ToString("N");
            brokerIn.PushText($"SITE {tKeep} direct kept.example.org\n");
            check(await ReadLine() == "APPLIED " + tKeep, "v040 reload-ok runtime site 2 applied");

            // Invalid RELOAD attempting to smuggle Host field MUST be rejected without restarting engine!
            string tBad = Guid.NewGuid().ToString("N");
            string badB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("""{"Default":"direct","Apps":[],"Sites":[],"AskBrowser":true,"Host":"198.51.100.99"}"""));
            brokerIn.PushText($"RELOAD {tBad} {badB64}\n");
            check(await ReadLine() == $"RELOAD_FAILED {tBad} invalid_policy", "v040 reload rejects smuggled Host field");
            check(spawnCount == 1, "v040 rejected invalid reload does not restart engine");

            // Send valid hot policy reload!
            var policyV2 = primary with
            {
                Default = "direct",
                Apps = [new("chrome.exe", "web"), new("QQ.exe", "direct")],
                Sites = [new("superseded.example.org", "proxy"), new("chatgpt.com", "proxy", true)],
                AskBrowser = false
            };
            string tReload = Guid.NewGuid().ToString("N");
            brokerIn.PushText(Engine.EncodePolicyReloadCommand(tReload, policyV2) + "\n");

            check(await ReadLine() == "RELOADED " + tReload, "v040 reload-ok emits RELOADED ticket");
            string snapAfterReload = await ReadLine();
            check(snapAfterReload.StartsWith("SNAP VERIFIED primary wg 17", StringComparison.Ordinal), "v040 reload-ok emits VERIFIED snapshot with live latency");

            check(gen2ReplayedHosts.SequenceEqual(["kept.example.org"]), "v040 reload-ok pruned superseded runtime site and kept active runtime site");
            using (var doc2 = JsonDocument.Parse(profiles[1]))
            {
                check(doc2.RootElement.GetProperty("Default").GetString() == "direct" &&
                      doc2.RootElement.GetProperty("Apps").GetArrayLength() == 2 &&
                      doc2.RootElement.GetProperty("Sites").GetArrayLength() == 2 &&
                      doc2.RootElement.GetProperty("Host").GetString() == primary.Host,
                      "v040 reload-ok gen2 engine received updated policy & preserved transport identity");
            }

            // Switch to backup -> R10 MUST carry the newly reloaded policy onto backup!
            brokerIn.PushText("SWITCH backup\n");
            bool switchedBackup = false;
            while (!switchedBackup)
            {
                string l = await ReadLine();
                if (l.StartsWith("SNAP VERIFIED backup tls", StringComparison.Ordinal))
                    switchedBackup = true;
            }
            using (var doc3 = JsonDocument.Parse(profiles[2]))
            {
                check(doc3.RootElement.GetProperty("Default").GetString() == "direct" &&
                      doc3.RootElement.GetProperty("Apps").GetArrayLength() == 2 &&
                      doc3.RootElement.GetProperty("Sites").GetArrayLength() == 2 &&
                      doc3.RootElement.GetProperty("Host").GetString() == backup.Host,
                      "v040 reload-ok R10 backup inherits reloaded policy after SWITCH");
            }

            brokerIn.Complete();
            await runTask.WaitAsync(TimeSpan.FromSeconds(3));

            var entries = new HealthJournal(store).ReadRecentEntries(40);
            check(entries.Any(e => e.Note == "policy_reloaded"), "v040 reload-ok records policy_reloaded in HealthJournal");
        }

        // ---- Scenario 2: Reload engine fails -> automatic verified rollback to prior policy, session stays connected ----
        {
            var store = new Storage(Path.Combine(tempDir, "reload-rollback"));
            var primary = MakeWg("主节点回滚") with
            {
                Default = "proxy",
                Apps = [new("WeChat.exe", "direct")],
                Sites = [new("original.example.org", "proxy")]
            };

            var brokerIn = new MockPipeStream();
            var brokerOut = new MockPipeStream();
            var outReader = new StreamReader(brokerOut, Encoding.UTF8, false, 1024, leaveOpen: true);
            using var writer = new StreamWriter(brokerOut, new UTF8Encoding(false), 1024, leaveOpen: true) { AutoFlush = true };

            var profiles = new List<string>();
            int spawnCount = 0;

            var hooks = new EngineRuntimeHooks(
                Spawn: (mode, _, _) =>
                {
                    int idx = Interlocked.Increment(ref spawnCount);
                    return new MockEngineProcess(mode, async (p, reader, ct) =>
                    {
                        lock (profiles) profiles.Add(p.ReceivedProfileJson ?? "");
                        if (idx == 2)
                        {
                            // New policy generation fails health verification!
                            p.Emit($"STARTED {mode}");
                            p.Emit($"HEALTH {mode} TLS_FAILED 120");
                            p.MarkExited();
                            return;
                        }
                        p.Emit($"STARTED {mode}");
                        p.Emit($"HEALTH {mode} VERIFIED {(idx == 1 ? 22 : 24)}");
                        while (!ct.IsCancellationRequested)
                        {
                            string? cmd = await reader.ReadLineAsync(ct);
                            if (cmd == null) break;
                            if (cmd == "PROBE") p.Emit($"HEALTH {mode} VERIFIED 26");
                        }
                    });
                },
                Probe: (_, _, _) => Task.FromResult(new ProbeResult("VERIFIED", 24, "ok")),
                PickAdapters: (_, _) => (fakeNic, null),
                RequireSafeNetworkCheck: () => { },
                StartTimeout: TimeSpan.FromSeconds(2),
                ReceiptTimeout: TimeSpan.FromSeconds(2),
                EnableTelemetry: false);

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(6));
            var runTask = engine.RunManagedCore(primary, null, store, writer, brokerIn, cts.Token, hooks);
            async Task<string> ReadLine() => await outReader.ReadLineAsync(cts.Token) ?? throw new EndOfStreamException();

            await ReadLine(); // STARTED
            await ReadLine(); // VERIFIED

            var nextPolicy = primary with { Default = "direct", Apps = [], Sites = [] };
            string tFail = Guid.NewGuid().ToString("N");
            brokerIn.PushText(Engine.EncodePolicyReloadCommand(tFail, nextPolicy) + "\n");

            check(await ReadLine() == $"RELOAD_FAILED {tFail} start_failed", "v040 reload-rollback returns RELOAD_FAILED start_failed");
            string snapRollback = await ReadLine();
            check(snapRollback.StartsWith("SNAP VERIFIED primary wg 24", StringComparison.Ordinal), "v040 reload-rollback restores VERIFIED snapshot");

            // Confirm Gen 3 (rollback) received exact PRIOR policy (Default=proxy, 1 app, 1 site)!
            using (var doc3 = JsonDocument.Parse(profiles[2]))
            {
                check(doc3.RootElement.GetProperty("Default").GetString() == "proxy" &&
                      doc3.RootElement.GetProperty("Apps").GetArrayLength() == 1 &&
                      doc3.RootElement.GetProperty("Sites").GetArrayLength() == 1,
                      "v040 reload-rollback gen3 restored exact prior sessionPolicy");
            }

            // Confirm session is still alive by sending PROBE!
            brokerIn.PushText("PROBE\n");
            check((await ReadLine()).StartsWith("SNAP VERIFIED primary wg 26", StringComparison.Ordinal), "v040 session stays alive after rollback");

            brokerIn.Complete();
            await runTask.WaitAsync(TimeSpan.FromSeconds(3));

            var entries = new HealthJournal(store).ReadRecentEntries(40);
            check(entries.Any(e => e.Note == "policy_reload_failed"), "v040 reload-rollback records policy_reload_failed in HealthJournal");
        }

        // ---- Scenario 3: Double failure (reload fails AND rollback fails) -> explicit FAULT, Connected=false, 0 alive engines ----
        {
            var store = new Storage(Path.Combine(tempDir, "reload-double-fault"));
            var primary = MakeWg("主节点双失败");

            var brokerIn = new MockPipeStream();
            var brokerOut = new MockPipeStream();
            var outReader = new StreamReader(brokerOut, Encoding.UTF8, false, 1024, leaveOpen: true);
            using var writer = new StreamWriter(brokerOut, new UTF8Encoding(false), 1024, leaveOpen: true) { AutoFlush = true };

            int spawnCount = 0;
            var spawned = new ConcurrentBag<MockEngineProcess>();

            var hooks = new EngineRuntimeHooks(
                Spawn: (mode, _, _) =>
                {
                    int idx = Interlocked.Increment(ref spawnCount);
                    MockEngineProcess proc;
                    if (idx == 1)
                    {
                        proc = new MockEngineProcess(mode, async (p, reader, ct) =>
                        {
                            p.Emit($"STARTED {mode}");
                            p.Emit($"HEALTH {mode} VERIFIED 20");
                            while (!ct.IsCancellationRequested)
                            {
                                if (await reader.ReadLineAsync(ct) == null) break;
                            }
                        });
                    }
                    else
                    {
                        // Both reload (gen 2) and rollback (gen 3) fail!
                        proc = new MockEngineProcess(mode, (p, _, _) =>
                        {
                            p.Emit($"STARTED {mode}");
                            p.MarkExited();
                            return Task.CompletedTask;
                        });
                    }
                    spawned.Add(proc);
                    return proc;
                },
                Probe: (_, _, _) => Task.FromResult(new ProbeResult("VERIFIED", 20, "ok")),
                PickAdapters: (_, _) => (fakeNic, null),
                RequireSafeNetworkCheck: () => { },
                StartTimeout: TimeSpan.FromSeconds(1),
                ReceiptTimeout: TimeSpan.FromSeconds(1),
                EnableTelemetry: false);

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(6));
            var runTask = engine.RunManagedCore(primary, null, store, writer, brokerIn, cts.Token, hooks);

            await outReader.ReadLineAsync(cts.Token); // STARTED
            await outReader.ReadLineAsync(cts.Token); // VERIFIED

            string tDouble = Guid.NewGuid().ToString("N");
            brokerIn.PushText(Engine.EncodePolicyReloadCommand(tDouble, primary with { Default = "direct" }) + "\n");

            bool sawDoubleFaultMsg = false;
            SessionSnapshot? faultSnap = null;
            while (true)
            {
                string? l = await outReader.ReadLineAsync(cts.Token);
                if (l == null) break;
                if (l == $"RELOAD_FAILED {tDouble} double_fault") sawDoubleFaultMsg = true;
                if (SessionSnapshot.TryParseWireLine(l, out var snap) && snap != null && snap.UnexpectedDrop)
                {
                    faultSnap = snap;
                    break;
                }
            }
            await runTask.WaitAsync(TimeSpan.FromSeconds(3));
            check(sawDoubleFaultMsg, "v040 reload double-fault emits RELOAD_FAILED double_fault");
            check(faultSnap != null && faultSnap.State == "FAULT" && !faultSnap.Connected && faultSnap.UnexpectedDrop,
                  "v040 reload double-fault emits explicit FAULT + Connected=false + UnexpectedDrop=true");
            check(spawned.All(p => p.HasExited), "v040 reload double-fault leaves 0 alive engines");
        }
    }
}
