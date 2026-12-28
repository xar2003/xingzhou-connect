using System.Net;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Xingzhou;

static class CoreV071Tests
{
    static string SecretB64() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    static Node MakeWg() => new()
    {
        Name = "WG 0.7.1 测试",
        Protocol = Protocol.WireGuard,
        Host = "203.0.113.10",
        Port = 51820,
        Address = "10.99.0.2",
        DNS = "1.1.1.1",
        PrivateKey = SecretB64(),
        PublicKey = SecretB64()
    };

    public static async Task Verify(Action<bool, string> check, Action<Action, string> refuse)
    {
        VerifyVersionContract(check);
        VerifyDirectDnsDiscoveryAndRequest(check);
        VerifyDomesticDirectPreset(check, refuse);
        VerifyTrayAlertGateSingleMissFix(check);
        VerifyShutdownCtrlEvents(check);
        await VerifyGracefulShutdownNoFalseDrop(check);
    }

    static void VerifyVersionContract(Action<bool, string> check)
    {
        check(XingzhouContract.ClientVersion == "0.7.1", "v071 XingzhouContract.ClientVersion == 0.7.1");
        check(DiagnosticReport.ClientVersion == "0.7.1", "v071 DiagnosticReport.ClientVersion == 0.7.1");
    }

    static void VerifyDirectDnsDiscoveryAndRequest(Action<bool, string> check)
    {
        // Picks router or ISP IPv4 after skipping IPv6, loopback, link-local, multicast, and TUN subnets.
        IPAddress[] mixed1 =
        [
            IPAddress.Parse("fe80::1"),
            IPAddress.Parse("2400:3200::1"),
            IPAddress.Parse("0.0.0.0"),
            IPAddress.Parse("127.0.0.1"),
            IPAddress.Parse("169.254.1.1"),
            IPAddress.Parse("224.0.0.1"),
            IPAddress.Parse("172.31.254.0"),
            IPAddress.Parse("172.31.254.1"),
            IPAddress.Parse("172.31.254.2"),
            IPAddress.Parse("172.31.254.3"),
            IPAddress.Parse("172.30.255.4"),
            IPAddress.Parse("172.30.255.5"),
            IPAddress.Parse("172.30.255.6"),
            IPAddress.Parse("172.30.255.7"),
            IPAddress.Parse("192.168.1.1"),
            IPAddress.Parse("223.5.5.5")
        ];
        check(Adapter.PickPhysicalDirectDns(mixed1) == "192.168.1.1", "v071 PickPhysicalDirectDns picks router IP and skips invalid/TUN entries");

        IPAddress[] mixed2 =
        [
            IPAddress.Parse("2400:3200:baba::1"),
            IPAddress.Parse("172.31.254.2"),
            IPAddress.Parse("172.30.255.5"),
            IPAddress.Parse("223.5.5.5")
        ];
        check(Adapter.PickPhysicalDirectDns(mixed2) == "223.5.5.5", "v071 PickPhysicalDirectDns picks ISP IPv4");

        // Adjacent addresses outside the two /30 TUN subnets remain valid.
        check(Adapter.PickPhysicalDirectDns([IPAddress.Parse("172.31.254.4")]) == "172.31.254.4", "v071 PickPhysicalDirectDns keeps 172.31.254.4");
        check(Adapter.PickPhysicalDirectDns([IPAddress.Parse("172.30.255.3")]) == "172.30.255.3", "v071 PickPhysicalDirectDns keeps 172.30.255.3");
        check(Adapter.PickPhysicalDirectDns([IPAddress.Parse("172.30.255.8")]) == "172.30.255.8", "v071 PickPhysicalDirectDns keeps 172.30.255.8");

        // Returns empty when empty or all invalid.
        check(Adapter.PickPhysicalDirectDns([]) == "", "v071 PickPhysicalDirectDns empty list -> empty string");
        check(Adapter.PickPhysicalDirectDns(
        [
            IPAddress.Parse("fe80::1"),
            IPAddress.Parse("127.0.0.1"),
            IPAddress.Parse("169.254.10.2"),
            IPAddress.Parse("172.31.254.1"),
            IPAddress.Parse("172.31.254.2"),
            IPAddress.Parse("172.30.255.5")
        ]) == "", "v071 PickPhysicalDirectDns only invalid/TUN -> empty string");

        // 4-arg Adapter constructor defaults DirectDns to empty; 5-arg populates it; Node.Request serializes DirectDNS.
        var node = MakeWg();
        var legacyAdapter = new Adapter("WLAN", "192.168.1.20", 12, "nic-legacy");
        check(legacyAdapter.DirectDns == "", "v071 Adapter 4-arg defaults DirectDns to empty");

        var dnsAdapter = new Adapter("WLAN", "192.168.1.20", 12, "nic-dns", "192.168.1.1");
        check(dnsAdapter.DirectDns == "192.168.1.1", "v071 Adapter 5-arg sets DirectDns");

        using (var docWithDns = JsonDocument.Parse(node.Request(dnsAdapter)))
            check(docWithDns.RootElement.TryGetProperty("DirectDNS", out var p) && p.GetString() == "192.168.1.1", "v071 Node.Request serializes DirectDNS");

        using (var docNoDns = JsonDocument.Parse(node.Request(legacyAdapter)))
            check(docNoDns.RootElement.TryGetProperty("DirectDNS", out var p) && p.GetString() == "", "v071 Node.Request serializes empty DirectDNS when adapter has none");

        using (var docNull = JsonDocument.Parse(node.Request(null)))
            check(docNull.RootElement.TryGetProperty("DirectDNS", out var p) && p.GetString() == "", "v071 Node.Request serializes empty DirectDNS when adapter is null");
    }

    static void VerifyDomesticDirectPreset(Action<bool, string> check, Action<Action, string> refuse)
    {
        // Existing starter preset remains completely intact.
        check(RulePresets.StarterApps.Length == 13 && RulePresets.StarterSites.Length == 4, "v071 Starter presets untouched");

        var sites = RulePresets.DomesticDirectSites;
        string[] expectedDomains =
        [
            "bilibili.com", "hdslb.com", "bilivideo.com", "bilivideo.cn", "biliapi.net",
            "taobao.com", "tmall.com", "alicdn.com", "aliyun.com",
            "jd.com", "360buyimg.com",
            "douyin.com", "douyinvod.com", "byteimg.com",
            "xiaohongshu.com", "xhscdn.com",
            "baidu.com", "bdstatic.com", "zhihu.com", "zhimg.com", "qq.com", "gtimg.com", "weibo.com", "weibocdn.com",
            "npmmirror.com", "speedtest.cn", "mirrors.tuna.tsinghua.edu.cn", "mirrors.ustc.edu.cn"
        ];
        check(sites.Length == expectedDomains.Length, $"v071 DomesticDirectSites count == {expectedDomains.Length}");
        check(sites.All(r => r.Via == "direct" && r.Suffix && Validation.Domain(r.Match) == r.Match), "v071 DomesticDirectSites all valid direct suffix rules");
        check(expectedDomains.All(d => sites.Any(r => r.Match == d)), "v071 DomesticDirectSites contains all curated domains and CDNs");

        var baseNode = MakeWg();
        var (applied1, added1) = RulePresets.ApplyDomesticDirect(baseNode);
        Validation.Rules(applied1);
        check(added1 == expectedDomains.Length && applied1.Sites.Length == expectedDomains.Length, "v071 ApplyDomesticDirect adds all curated sites");

        // Idempotent on 2nd call.
        var (applied2, added2) = RulePresets.ApplyDomesticDirect(applied1);
        check(added2 == 0 && applied2.Sites.Length == expectedDomains.Length, "v071 ApplyDomesticDirect is idempotent");

        // Preserves existing user proxy/deny overrides and custom rules when overwriteExisting == false.
        var custom = baseNode with
        {
            Sites =
            [
                new("bilibili.com", "proxy", false),
                new("zhihu.com", "deny", true),
                new("corp.example.org", "proxy", true)
            ]
        };
        var (merged, mAdded) = RulePresets.ApplyDomesticDirect(custom, overwriteExisting: false);
        Validation.Rules(merged);
        check(mAdded == expectedDomains.Length - 2 && merged.Sites.Length == expectedDomains.Length + 1,
              "v071 ApplyDomesticDirect preserves conflicting user overrides");
        check(merged.Sites.Single(r => r.Match == "bilibili.com") is { Via: "proxy", Suffix: false },
              "v071 ApplyDomesticDirect preserves bilibili.com proxy override");
        check(merged.Sites.Single(r => r.Match == "zhihu.com") is { Via: "deny", Suffix: true },
              "v071 ApplyDomesticDirect preserves zhihu.com deny override");
        check(merged.Sites.Single(r => r.Match == "corp.example.org") is { Via: "proxy", Suffix: true },
              "v071 ApplyDomesticDirect preserves unrelated custom rule");

        // overwriteExisting == true updates conflicting preset rules while keeping unrelated custom rules.
        var (overwritten, oAdded) = RulePresets.ApplyDomesticDirect(merged, overwriteExisting: true);
        Validation.Rules(overwritten);
        check(oAdded == 2 && overwritten.Sites.Length == expectedDomains.Length + 1,
              "v071 ApplyDomesticDirect overwriteExisting updates exact conflicting entries");
        check(overwritten.Sites.Single(r => r.Match == "bilibili.com") is { Via: "direct", Suffix: true },
              "v071 ApplyDomesticDirect overwriteExisting sets bilibili.com to direct suffix");
        check(overwritten.Sites.Single(r => r.Match == "zhihu.com") is { Via: "direct", Suffix: true },
              "v071 ApplyDomesticDirect overwriteExisting sets zhihu.com to direct suffix");
        check(overwritten.Sites.Any(r => r.Match == "corp.example.org" && r.Via == "proxy"),
              "v071 ApplyDomesticDirect overwriteExisting preserves custom rule");

        var (_, oAdded2) = RulePresets.ApplyDomesticDirect(overwritten, overwriteExisting: true);
        check(oAdded2 == 0, "v071 ApplyDomesticDirect overwriteExisting is idempotent");

        // Respects 512 site cap.
        var nearCap = baseNode with
        {
            Sites = Enumerable.Range(0, 509).Select(i => new Rule($"s{i}.example.org", "proxy")).ToArray()
        };
        var (capped, cAdded) = RulePresets.ApplyDomesticDirect(nearCap);
        Validation.Rules(capped);
        check(cAdded == 3 && capped.Sites.Length == 512, "v071 ApplyDomesticDirect respects 512 site cap");

        refuse(() => { try { RulePresets.ApplyDomesticDirect(null!); } catch (ArgumentNullException) { throw new InputError("null"); } },
               "v071 ApplyDomesticDirect guards null node");
    }

    static void VerifyTrayAlertGateSingleMissFix(Action<bool, string> check)
    {
        check(TrayAlertGate.PersistMs == 16_000, "v071 TrayAlertGate.PersistMs == 16000");

        var healthy = new SessionSnapshot("VERIFIED", "已连接", "primary", "tls", 32, true, true, false);
        var tcpFail = new SessionSnapshot("TCP_FAILED", "TCP 待核实", "primary", "tls", -1, true, true, false);
        var drop = new SessionSnapshot("FAULT", "连接异常", "primary", "tls", -1, false, true, true);
        var disconnectedFault = new SessionSnapshot("FAULT", "连接异常", "primary", "tls", -1, false, false, false);

        // 11s single-miss transient TCP_FAILED that recovers at t+11s -> ZERO tray alert (new state API).
        var state = TrayAlertState.Initial;
        check(!TrayAlertGate.ShouldShow(tcpFail, 1_000, ref state), "v071 11s transient start suppressed");
        check(!TrayAlertGate.ShouldShow(tcpFail, 6_000, ref state), "v071 11s transient +5s suppressed");
        check(!TrayAlertGate.ShouldShow(tcpFail, 12_000, ref state), "v071 11s transient +11s suppressed");
        check(!TrayAlertGate.ShouldShow(healthy, 12_500, ref state) && state.FaultSinceMs == long.MinValue,
              "v071 11s transient self-heal clears timer with zero alert");

        // 11s single-miss transient on legacy 4-arg overload -> ZERO tray alert.
        long fsLegacy = long.MinValue, lwLegacy = long.MinValue;
        check(!TrayAlertGate.ShouldShow(tcpFail, 1_000, ref fsLegacy, ref lwLegacy), "v071 legacy 11s transient start suppressed");
        check(!TrayAlertGate.ShouldShow(tcpFail, 12_000, ref fsLegacy, ref lwLegacy), "v071 legacy 11s transient +11s suppressed");
        check(!TrayAlertGate.ShouldShow(healthy, 12_500, ref fsLegacy, ref lwLegacy), "v071 legacy 11s transient recovers silently");

        // Persistent >= 16s TCP_FAILED DOES trigger alert.
        var persistState = TrayAlertState.Initial;
        check(!TrayAlertGate.ShouldShow(tcpFail, 2_000, ref persistState), "v071 persistent start suppressed");
        check(!TrayAlertGate.ShouldShow(tcpFail, 17_999, ref persistState), "v071 persistent 15999ms suppressed");
        check(TrayAlertGate.ShouldShow(tcpFail, 18_000, ref persistState), "v071 persistent 16000ms fires alert");

        // Immediate UnexpectedDrop / FAULT STILL triggers immediately at 0ms.
        var dropState = TrayAlertState.Initial;
        check(TrayAlertGate.ShouldShow(drop, 500, ref dropState), "v071 UnexpectedDrop triggers immediately at 0ms");

        var faultState = TrayAlertState.Initial;
        check(TrayAlertGate.ShouldShow(disconnectedFault, 500, ref faultState), "v071 disconnected FAULT triggers immediately at 0ms");
    }

    static void VerifyShutdownCtrlEvents(Action<bool, string> check)
    {
        check(Session.IsShutdownCtrlEvent(2), "v071 IsShutdownCtrlEvent accepts CTRL_CLOSE_EVENT (2)");
        check(Session.IsShutdownCtrlEvent(5), "v071 IsShutdownCtrlEvent accepts CTRL_LOGOFF_EVENT (5)");
        check(Session.IsShutdownCtrlEvent(6), "v071 IsShutdownCtrlEvent accepts CTRL_SHUTDOWN_EVENT (6)");
        check(!Session.IsShutdownCtrlEvent(0), "v071 IsShutdownCtrlEvent rejects CTRL_C_EVENT (0)");
        check(!Session.IsShutdownCtrlEvent(1), "v071 IsShutdownCtrlEvent rejects CTRL_BREAK_EVENT (1)");
        check(!Session.IsShutdownCtrlEvent(3), "v071 IsShutdownCtrlEvent rejects unknown event (3)");
        check(!Session.IsShutdownCtrlEvent(7), "v071 IsShutdownCtrlEvent rejects unknown event (7)");
    }

    sealed class ShutdownPipeStream : Stream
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
                if (channel.Reader.TryRead(out var next)) { current = next; offset = 0; }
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

    sealed class ShutdownMockEngine : IEngineProcess
    {
        readonly ShutdownPipeStream stdin = new();
        readonly ShutdownPipeStream stdout = new();
        readonly StreamReader stdinReader;
        readonly CancellationTokenSource stop = new();
        readonly Task task;
        int exited;

        public int ProcessId => 0;
        public bool HasExited => Volatile.Read(ref exited) != 0;
        public int ExitCode => HasExited ? 0 : -1;
        public Stream StdinStream => stdin;
        public StreamReader StdoutReader { get; }

        public ShutdownMockEngine(string mode)
        {
            stdinReader = new StreamReader(stdin, Encoding.UTF8, false, 4096, leaveOpen: true);
            StdoutReader = new StreamReader(stdout, Encoding.UTF8, false, 1024, leaveOpen: true);
            task = Task.Run(async () =>
            {
                try
                {
                    _ = await stdinReader.ReadLineAsync(stop.Token);
                    stdout.PushText($"STARTED {mode}\n");
                    stdout.PushText($"HEALTH {mode} VERIFIED 18\n");
                    await Task.Delay(Timeout.Infinite, stop.Token);
                }
                catch { }
                finally { MarkExited(); }
            });
        }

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
            try { await task.WaitAsync(TimeSpan.FromSeconds(2)); } catch { }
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

    static async Task VerifyGracefulShutdownNoFalseDrop(Action<bool, string> check)
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "xingzhou-v071-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            string pkgDir = Path.Combine(tempDir, "pkg");
            Directory.CreateDirectory(pkgDir);
            var infos = new[] { "awg", "tcp", "tls", "wg" }.Select(m => new EngineInfo(m, 10, new string('A', 64), new string('B', 64))).ToArray();
            File.WriteAllText(Path.Combine(pkgDir, "catalog.json"), JsonSerializer.Serialize(infos));
            var engine = new Engine(new Components(new Storage(Path.Combine(tempDir, "comp")), n => File.OpenRead(Path.Combine(pkgDir, n))));
            var store = new Storage(Path.Combine(tempDir, "store"));
            var fakeNic = new Adapter("MockNIC", "198.51.100.5", 9, "mock-nic-1", "192.168.1.1");

            ShutdownMockEngine? firstChild = null;
            int spawns = 0;
            var hooks = new EngineRuntimeHooks(
                Spawn: (mode, _, _) =>
                {
                    int idx = Interlocked.Increment(ref spawns);
                    var p = new ShutdownMockEngine(mode);
                    if (idx == 1) firstChild = p;
                    return p;
                },
                Probe: (_, _, _) => Task.FromResult(new ProbeResult("VERIFIED", 18, "ok")),
                PickAdapters: (_, _) => (fakeNic, null),
                RequireSafeNetworkCheck: () => { },
                StartTimeout: TimeSpan.FromSeconds(2),
                ReceiptTimeout: TimeSpan.FromSeconds(2),
                EnableTelemetry: false);

            var brokerIn = new ShutdownPipeStream();
            var brokerOut = new ShutdownPipeStream();
            var outReader = new StreamReader(brokerOut, Encoding.UTF8, false, 1024, leaveOpen: true);
            using var writer = new StreamWriter(brokerOut, new UTF8Encoding(false), 1024, leaveOpen: true) { AutoFlush = true };
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));

            var runTask = engine.RunManagedCore(MakeWg(), null, store, writer, brokerIn, cts.Token, hooks);
            _ = await outReader.ReadLineAsync(cts.Token); // STARTED
            _ = await outReader.ReadLineAsync(cts.Token); // VERIFIED

            // Simulate OS shutdown: pipe EOF and child termination racing together.
            brokerIn.Complete();
            firstChild?.MarkExited();
            await runTask.WaitAsync(TimeSpan.FromSeconds(3));

            var entries = new HealthJournal(store).ReadRecentEntries(40);
            check(spawns == 1, "v071 OS shutdown EOF does not respawn child");
            check(!entries.Any(e => e.State == "DROPPED" || e.Note == "restart_failed"),
                  "v071 OS shutdown EOF emits zero DROPPED/restart_failed entries");
            check(entries.Any(e => e.Kind == "session" && e.State == "DISCONNECTED"),
                  "v071 OS shutdown EOF records graceful DISCONNECTED");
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
}
