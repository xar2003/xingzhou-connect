using System.Collections.Concurrent;
using System.IO.Compression;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading.Channels;
using Xingzhou;

static class CoreV030Tests
{
    static string SecretB64() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
    static string Hex64Upper() => Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    static string Hex64Lower() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));

    static Node MakeAnyTls(string name = "AnyTLS 节点", string host = "198.51.100.10", int port = 443) => new()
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

    static Node MakeAwg(string name = "AWG 节点", string host = "192.0.2.30", int port = 51821) =>
        MakeWg(name, host, port) with
        {
            Protocol = Protocol.AmneziaWG,
            Parameters = new() { ["jc"] = "4", ["s1"] = "8", ["h1"] = "101", ["h2"] = "102", ["h3"] = "103", ["h4"] = "104" }
        };

    static Node MakeTcp(string name = "TCP 节点", string host = "198.51.100.20", int port = 22) => new()
    {
        Name = name,
        Protocol = Protocol.Tcp,
        Host = host,
        Port = port,
        User = "relay",
        HostKey = "ssh-ed25519 " + Convert.ToBase64String(RandomNumberGenerator.GetBytes(51)),
        SSHKey = "-----" + "BEGIN " + "OPENSSH PRIVATE KEY-----\n" + new string('A', 180) + "\n-----END " + "OPENSSH PRIVATE KEY-----\n",
        TcpConfirmed = true
    };

    public static async Task Verify(Action<bool, string> check, Action<Action, string> refuse)
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "xingzhou-v030-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            VerifyAnyTlsModelAndImport(tempDir, check, refuse);
            VerifyComponents4Modes(tempDir, check, refuse);
            await VerifyTelemetryAndCompatAndDiagnosticReport(tempDir, check, refuse);
            await VerifySupervisorR1ToR5(check);
            VerifyR7JournalAndTrayAlert(tempDir, check);
            VerifyR11DnsDiagnostics(check);
            await VerifyR16StorageAtomicRetryAndAcl(tempDir, check, refuse);
            await VerifyBrokerManagedR1R6R8R10(tempDir, check);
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

    static void VerifyAnyTlsModelAndImport(string tempDir, Action<bool, string> check, Action<Action, string> refuse)
    {
        var tls = MakeAnyTls();
        Validation.Check(tls);
        check(tls.Mode == "tls", "v030 Protocol.AnyTls Mode == tls");

        // Request() JSON exactness (matches Go DisallowUnknownFields).
        var reqBytes = tls.Request(new Adapter("Ethernet", "198.51.100.2", 7, "nic-1"));
        using (var doc = JsonDocument.Parse(reqBytes))
        {
            var names = doc.RootElement.EnumerateObject().Select(p => p.Name).OrderBy(s => s, StringComparer.Ordinal).ToArray();
            string[] expected = new[]
            {
                "Mode", "Host", "Port", "Address", "DNS", "DirectDNS", "PrivateKey", "PublicKey", "PresharedKey",
                "MTU", "Keepalive", "Parameters", "User", "HostKey", "SSHKey",
                "TlsSni", "TlsCertSha256", "TlsPskHex", "TlsRealityPublicKey", "TlsRealityShortId",
                "TlsMinIdle", "TlsMaxIdle",
                "TlsIdleTimeoutSec", "TlsPaddingMin", "TlsPaddingMax",
                "Default", "Apps", "Sites", "Uplink", "Source", "Index"
            }.OrderBy(s => s, StringComparer.Ordinal).ToArray();
            check(names.SequenceEqual(expected), "v030 Node.Request emits exact Go profile fields");
            check(doc.RootElement.GetProperty("Mode").GetString() == "tls", "v030 Request Mode is tls");
            check(doc.RootElement.GetProperty("TlsSni").GetString() == tls.TlsSni, "v030 Request TlsSni matches");
            check(doc.RootElement.GetProperty("TlsCertSha256").GetString() == tls.TlsCertSha256, "v030 Request TlsCertSha256 matches");
            check(doc.RootElement.GetProperty("TlsPskHex").GetString() == tls.TlsPskHex, "v030 Request TlsPskHex matches");
            check(doc.RootElement.GetProperty("TlsMinIdle").GetInt32() == 3 &&
                  doc.RootElement.GetProperty("TlsMaxIdle").GetInt32() == 8 &&
                  doc.RootElement.GetProperty("TlsIdleTimeoutSec").GetInt32() == 90 &&
                  doc.RootElement.GetProperty("TlsPaddingMin").GetInt32() == 16 &&
                  doc.RootElement.GetProperty("TlsPaddingMax").GetInt32() == 256, "v030 Request TLS pool/padding ints match");
        }

        // Legacy 0.2.0 Node JSON without Tls* fields deserializes cleanly with defaults.
        var wg = MakeWg();
        string legacyJson = JsonSerializer.Serialize(new
        {
            wg.Name,
            wg.Protocol,
            wg.Host,
            wg.Port,
            wg.Address,
            wg.DNS,
            wg.PrivateKey,
            wg.PublicKey
        });
        var loadedLegacy = JsonSerializer.Deserialize<Node>(legacyJson)!;
        Validation.Check(loadedLegacy);
        check(loadedLegacy.TlsSni == "" && loadedLegacy.TlsMinIdle == 3 && loadedLegacy.TlsMaxIdle == 8 &&
              loadedLegacy.TlsIdleTimeoutSec == 90 && loadedLegacy.TlsPaddingMin == 16 &&
              loadedLegacy.TlsPaddingMax == 256 && loadedLegacy.TlsMinServerRev == "1.8.0-M1",
              "v030 legacy profile deserialization backward-compatible");

        // AnyTLS field validation boundaries.
        Validation.Check(tls with { TlsSni = "Edge.Example.ORG" }); // case-insensitive Domain match
        refuse(() => Validation.Check(tls with { TlsSni = "" }), "v030 AnyTLS empty SNI rejected");
        refuse(() => Validation.Check(tls with { TlsSni = "198.51.100.10" }), "v030 AnyTLS IPv4 SNI rejected");
        refuse(() => Validation.Check(tls with { TlsSni = "https://edge.example.org" }), "v030 AnyTLS URL SNI rejected");
        refuse(() => Validation.Check(tls with { TlsCertSha256 = tls.TlsCertSha256.ToLowerInvariant() }), "v030 AnyTLS lowercase cert pin rejected");
        refuse(() => Validation.Check(tls with { TlsCertSha256 = "ABCD" }), "v030 AnyTLS short cert pin rejected");
        refuse(() => Validation.Check(tls with { TlsPskHex = new string('0', 64) }), "v030 AnyTLS all-zero PSK rejected");
        refuse(() => Validation.Check(tls with { TlsPskHex = new string('g', 64) }), "v030 AnyTLS non-hex PSK rejected");
        refuse(() => Validation.Check(tls with { TlsMinIdle = -1 }), "v030 AnyTLS TlsMinIdle < 0 rejected");
        refuse(() => Validation.Check(tls with { TlsMinIdle = 17, TlsMaxIdle = 20 }), "v030 AnyTLS TlsMinIdle > 16 rejected");
        refuse(() => Validation.Check(tls with { TlsMaxIdle = 0, TlsMinIdle = 0 }), "v030 AnyTLS TlsMaxIdle < 1 rejected");
        refuse(() => Validation.Check(tls with { TlsMaxIdle = 33 }), "v030 AnyTLS TlsMaxIdle > 32 rejected");
        refuse(() => Validation.Check(tls with { TlsMinIdle = 10, TlsMaxIdle = 8 }), "v030 AnyTLS MinIdle > MaxIdle rejected");
        refuse(() => Validation.Check(tls with { TlsIdleTimeoutSec = 14 }), "v030 AnyTLS idle timeout < 15 rejected");
        refuse(() => Validation.Check(tls with { TlsIdleTimeoutSec = 601 }), "v030 AnyTLS idle timeout > 600 rejected");
        refuse(() => Validation.Check(tls with { TlsPaddingMin = -1 }), "v030 AnyTLS padding min < 0 rejected");
        refuse(() => Validation.Check(tls with { TlsPaddingMax = 1025 }), "v030 AnyTLS padding max > 1024 rejected");
        refuse(() => Validation.Check(tls with { TlsPaddingMin = 300, TlsPaddingMax = 200 }), "v030 AnyTLS padding min > max rejected");

        // AnyTLS must reject WG/AWG/SSH identity fields.
        refuse(() => Validation.Check(tls with { Address = "10.99.0.2" }), "v030 AnyTLS rejects Address");
        refuse(() => Validation.Check(tls with { PrivateKey = SecretB64() }), "v030 AnyTLS rejects PrivateKey");
        refuse(() => Validation.Check(tls with { PublicKey = SecretB64() }), "v030 AnyTLS rejects PublicKey");
        refuse(() => Validation.Check(tls with { PresharedKey = SecretB64() }), "v030 AnyTLS rejects PresharedKey");
        refuse(() => Validation.Check(tls with { Parameters = new() { ["jc"] = "3" } }), "v030 AnyTLS rejects AWG Parameters");
        refuse(() => Validation.Check(tls with { User = "relay" }), "v030 AnyTLS rejects SSH User");
        refuse(() => Validation.Check(tls with { HostKey = "ssh-ed25519 abc" }), "v030 AnyTLS rejects SSH HostKey");
        refuse(() => Validation.Check(tls with { SSHKey = "-----BEGIN OPENSSH PRIVATE KEY-----" }), "v030 AnyTLS rejects SSHKey");

        // Non-AnyTLS protocols must reject TLS identity fields.
        var awg = MakeAwg();
        var tcp = MakeTcp();
        foreach (var nonTls in new[] { wg, awg, tcp })
        {
            refuse(() => Validation.Check(nonTls with { TlsSni = "edge.example.org" }), "v030 non-AnyTLS rejects TlsSni");
            refuse(() => Validation.Check(nonTls with { TlsCertSha256 = Hex64Upper() }), "v030 non-AnyTLS rejects TlsCertSha256");
            refuse(() => Validation.Check(nonTls with { TlsPskHex = Hex64Lower() }), "v030 non-AnyTLS rejects TlsPskHex");
        }

        // Cross-protocol CheckBackup across ALL distinct pairs.
        Node[] allFour = [wg, awg, tcp, tls];
        for (int i = 0; i < allFour.Length; i++)
        {
            for (int j = 0; j < allFour.Length; j++)
            {
                if (i == j)
                    refuse(() => Validation.CheckBackup(allFour[i], allFour[i] with { Name = "dup", Port = 60000 }), "v030 CheckBackup rejects same protocol " + allFour[i].Mode);
                else
                    Validation.CheckBackup(allFour[i], allFour[j]);
            }
        }
        check(true, "v030 CheckBackup allows all distinct cross-protocol pairs including AnyTls");

        // Import.TlsNodesJson: valid multi-node, single-node, file, and strict rejections.
        string pin1 = Hex64Upper(), psk1 = Hex64Lower();
        string pin2 = Hex64Upper(), psk2 = Hex64Lower();
        string multiJson = $$"""
        {
          "schema": "xingzhou-contract/v1",
          "active_node": "node-b",
          "nodes": [
            {
              "id": "node-a",
              "label": "Alpha Edge",
              "server": "198.51.100.11",
              "port": 443,
              "sni": "alpha.example.org",
              "cert_sha256": "{{pin1}}",
              "psk_hex": "{{psk1}}",
              "min_idle": 2,
              "max_idle": 6,
              "idle_timeout_sec": 60,
              "padding_min": 8,
              "padding_max": 128,
              "min_server_rev": "1.8.0-M1"
            },
            {
              "id": "node-b",
              "label": "Beta Edge",
              "server": "203.0.113.22",
              "port": 8443,
              "sni": "beta.example.net",
              "cert_sha256": "{{pin2}}",
              "psk_hex": "{{psk2}}"
            }
          ]
        }
        """;
        var importedMulti = Import.TlsNodesJson(multiJson);
        check(importedMulti.Nodes.Length == 2 && importedMulti.ActiveIndex == 1 &&
              importedMulti.ActiveNode.Name == "Beta Edge" && importedMulti.ActiveNode.Protocol == Protocol.AnyTls &&
              importedMulti.ActiveNode.Port == 8443 && importedMulti.Nodes[0].TlsMinIdle == 2 &&
              importedMulti.Nodes[1].TlsMinIdle == 3 && importedMulti.Nodes[1].TlsMaxIdle == 8,
              "v030 Import.TlsNodesJson multi-node valid");

        string tlsFile = Path.Combine(tempDir, "tls-nodes.json");
        File.WriteAllText(tlsFile, multiJson, new UTF8Encoding(false));
        var importedFile = Import.TlsNodesFile(tlsFile);
        check(importedFile.Nodes.Length == 2 && importedFile.ActiveIndex == 1, "v030 Import.TlsNodesFile round-trip");

        string singleJson = $$"""
        {
          "id": "single-1",
          "label": "Single TLS",
          "server": "198.51.100.33",
          "port": 443,
          "sni": "single.example.org",
          "cert_sha256": "{{pin1}}",
          "psk_hex": "{{psk1}}"
        }
        """;
        var importedSingle = Import.TlsNodesJson(singleJson);
        check(importedSingle.Nodes.Length == 1 && importedSingle.ActiveIndex == 0 &&
              importedSingle.ActiveNode.Name == "Single TLS" && importedSingle.ActiveNode.Host == "198.51.100.33",
              "v030 Import.TlsNodesJson single-node valid");

        // Reject invalid schema, all-zero PSK, lowercase pin, unknown field, oversize, and NEVER leak secrets in exception!
        void RefuseNoLeak(string payload, string title, string secretA, string secretB)
        {
            try
            {
                Import.TlsNodesJson(payload);
                throw new Exception("Not rejected: " + title);
            }
            catch (InputError ex)
            {
                check(!ex.Message.Contains(secretA, StringComparison.OrdinalIgnoreCase) &&
                      !ex.Message.Contains(secretB, StringComparison.OrdinalIgnoreCase),
                      title + " (no secret leak)");
            }
        }
        RefuseNoLeak(multiJson.Replace("xingzhou-contract/v1", "xingzhou-contract/v99"), "v030 TlsNodesJson bad schema", pin1, psk1);
        RefuseNoLeak(singleJson.Replace(psk1, new string('0', 64)), "v030 TlsNodesJson zero PSK", pin1, psk1);
        RefuseNoLeak(singleJson.Replace(pin1, pin1.ToLowerInvariant()), "v030 TlsNodesJson lowercase pin", pin1, psk1);
        RefuseNoLeak(singleJson.Replace("\"port\": 443,", "\"port\": 443, \"extra_secret\": \"" + psk2 + "\","), "v030 TlsNodesJson unknown field", psk2, pin1);
        RefuseNoLeak(multiJson + new string(' ', 70_000), "v030 TlsNodesJson oversize > 64 KiB", pin1, psk1);
        RefuseNoLeak(multiJson.Replace("\"active_node\": \"node-b\"", "\"active_node\": \"missing\""), "v030 TlsNodesJson missing active_node", pin1, psk1);
    }

    static void VerifyComponents4Modes(string tempDir, Action<bool, string> check, Action<Action, string> refuse)
    {
        string pkgDir = Path.Combine(tempDir, "pkg4");
        string storeDir = Path.Combine(tempDir, "comp-store");
        Directory.CreateDirectory(pkgDir);

        var infos = new List<EngineInfo>();
        foreach (string mode in new[] { "awg", "tcp", "tls", "wg" })
        {
            byte[] payload = Encoding.UTF8.GetBytes($"synthetic-engine-{mode}-v030");
            string exeHash = Convert.ToHexString(SHA256.HashData(payload));
            string zipPath = Path.Combine(pkgDir, $"xz-{mode}.zip");
            using (var fs = File.Create(zipPath))
            using (var zip = new ZipArchive(fs, ZipArchiveMode.Create))
            {
                var entry = zip.CreateEntry($"xz-{mode}.exe");
                using var es = entry.Open();
                es.Write(payload);
            }
            string zipHash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(zipPath)));
            infos.Add(new EngineInfo(mode, payload.Length, exeHash, zipHash));
        }
        File.WriteAllText(Path.Combine(pkgDir, "catalog.json"), JsonSerializer.Serialize(infos));

        var compStorage = new Storage(storeDir);
        var parts = new Components(compStorage, name => File.OpenRead(Path.Combine(pkgDir, name)));
        check(parts.Describe("tls").Name == "xz-tls.exe" && parts.Describe("tls").Archive == "xz-tls.zip", "v030 Components describes xz-tls");
        check(parts.IdentifyPackage(Path.Combine(pkgDir, "xz-tls.zip")) == "tls", "v030 Components identifies xz-tls.zip");
        string prepared = parts.Prepare("tls");
        check(parts.Installed("tls") && File.Exists(prepared), "v030 Components prepares and verifies xz-tls");

        // Catalog missing tls must be rejected.
        string badPkgDir = Path.Combine(tempDir, "pkg3");
        Directory.CreateDirectory(badPkgDir);
        File.WriteAllText(Path.Combine(badPkgDir, "catalog.json"), JsonSerializer.Serialize(infos.Where(i => i.Mode != "tls").ToArray()));
        refuse(() => _ = new Components(compStorage, name => File.OpenRead(Path.Combine(badPkgDir, name))), "v030 Components rejects 3-mode catalog missing tls");
    }

    static async Task VerifyTelemetryAndCompatAndDiagnosticReport(string tempDir, Action<bool, string> check, Action<Action, string> refuse)
    {
        // 1. 3-state ServerCompatState.
        check(TelemetryClient.EvaluateServerCompat("1.8.0-M1") == ServerCompatState.Matched, "v030 compat 1.8.0-M1 -> Matched");
        check(TelemetryClient.EvaluateServerCompat("1.8.0") == ServerCompatState.Matched, "v030 compat 1.8.0 -> Matched");
        check(TelemetryClient.EvaluateServerCompat("1.8.1") == ServerCompatState.Matched, "v030 compat 1.8.1 -> Matched");
        check(TelemetryClient.EvaluateServerCompat("1.7.8") == ServerCompatState.Mismatch, "v030 compat 1.7.8 -> Mismatch");
        check(TelemetryClient.EvaluateServerCompat("1.8.0-M0") == ServerCompatState.Mismatch, "v030 compat 1.8.0-M0 -> Mismatch");
        check(TelemetryClient.EvaluateServerCompat(null) == ServerCompatState.Unverified, "v030 compat null -> Unverified");
        check(TelemetryClient.EvaluateServerCompat("") == ServerCompatState.Unverified, "v030 compat empty -> Unverified");
        check(TelemetryClient.EvaluateServerCompat("not-semver") == ServerCompatState.Unverified, "v030 compat invalid -> Unverified");

        // Pipe name validation.
        check(TelemetryClient.EnvVarName == "XINGZHOU_TELEM_PIPE", "v030 TelemetryClient.EnvVarName");
        bool badPipeRejected = false;
        try { _ = new TelemetryClient("BadPrefix-12345678"); } catch (ArgumentException) { badPipeRejected = true; }
        check(badPipeRejected, "v030 TelemetryClient rejects invalid pipe name");

        // 2. 50 x 48 KiB buffered throughput (< 1500 ms) + connection redaction.
        {
            long fakeClock = 10_000;
            await using var telem = new TelemetryClient(clock: () => fakeClock, backgroundPollIntervalMs: 60_000);
            telem.AttachChild(Environment.ProcessId);
            telem.Start();

            // Build a ~48 KiB JSON frame with sensitive connection hostnames/process names.
            var conns = Enumerable.Range(0, 260).Select(i => new TelemetryConnection(
                Id: $"c{i}", State: "active", Net: "tcp", Outbound: "proxy", OutboundType: "anytls",
                Proc: "secretbrowser.exe", DstHost: $"private-{i}.corp.example.org", DstPort: 443, Up: 1024, Down: 4096, AgeMs: 500)).ToArray();
            var sampleSnap = new TelemetrySnapshot(
                Schema: TelemetryClient.SchemaVersion,
                TsMs: 123456,
                UptimeS: 42,
                ActiveConns: conns.Length,
                ClosedConns: 12,
                TotalUpBytes: 1_048_576,
                TotalDownBytes: 8_388_608,
                Connections: conns,
                Tls: new TelemetryTls(
                    Configured: true, Ready: true, ServerRev: "1.8.0", Port: 443,
                    ActiveStreams: 5, IdleSessions: 3, PoolHits: 99, PoolOpens: 4, LastRttMs: 38.5,
                    ServerTelemOk: true, SrvCc: "bbr", SrvRttMs: 35.2, SrvMinRttMs: 31.0,
                    SrvCwnd: 42, SrvRetransPct: 0.4, SrvCpuBusy: 12.5, SrvCpuSteal: 0.1,
                    SrvFqDropped: 0, SrvRmemMax: 16777216, SrvWmemMax: 16777216),
                Awg: new TelemetryAwg(
                    Active: false, Port: 51821, FecMode: "adaptive", CurM: 3,
                    LocalLossTenths: 5, RemoteLossTenths: 2, Recovered: 14, OutChDrops: 0,
                    UdpBatchMode: "recvmmsg", ActualRcvBuf: 4194304, ActualSndBuf: 4194304));
            byte[] frameBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(sampleSnap) + "\n");
            check(frameBytes.Length is >= 45_000 and <= 60_000, $"v030 telemetry frame ~48 KiB (actual {frameBytes.Length})");

            using var peerCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var peerTask = Task.Run(async () =>
            {
                using var client = new NamedPipeClientStream(".", telem.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
                await client.ConnectAsync(3000, peerCts.Token);
                using var reader = new StreamReader(client, Encoding.UTF8, false, 1024, leaveOpen: true);
                while (!peerCts.IsCancellationRequested)
                {
                    string? cmd = await reader.ReadLineAsync(peerCts.Token);
                    if (cmd == null) break;
                    if (cmd == "SNAPSHOT")
                        await client.WriteAsync(frameBytes, peerCts.Token);
                }
            }, peerCts.Token);

            // Wait briefly for initial accept + first background poll.
            var waitReady = Stopwatch.StartNew();
            while (!telem.View.Available && waitReady.ElapsedMilliseconds < 2000)
                await Task.Delay(10);
            check(telem.View.Available, "v030 TelemetryClient connected to peer");

            var sw = Stopwatch.StartNew();
            for (int i = 0; i < 50; i++)
            {
                fakeClock += TelemetryClient.MinPollIntervalMs;
                var view = await telem.PollAsync();
                if (!view.Available || view.Snapshot == null)
                    throw new Exception($"FAILED v030 telemetry poll #{i}");
            }
            sw.Stop();
            peerCts.Cancel();
            try { await peerTask; } catch { }

            check(sw.ElapsedMilliseconds < 1500, $"v030 TelemetryClient 50x48KiB < 1500ms (actual {sw.ElapsedMilliseconds}ms)");
            check(telem.View.Snapshot?.Connections == null, "v030 TelemetryClient redacts Connections in published View");
            check(telem.RawSnapshot?.Connections?.Length == conns.Length, "v030 TelemetryClient retains RawSnapshot locally");
            check(telem.CompatState == ServerCompatState.Matched, "v030 TelemetryClient evaluates ServerCompatState Matched");

            // 4. DiagnosticReport zero-leak test using this real TelemetryView + journal!
            var diagStorage = new Storage(Path.Combine(tempDir, "diag-store"));
            var diagJournal = new HealthJournal(diagStorage);
            diagJournal.Record("probe", "primary", "tls", "VERIFIED", 38, "preflight_ok");
            diagJournal.Record("health", "primary", "tls", "VERIFIED", 39, "sampleoperator");

            var primaryNode = MakeAnyTls("主节点") with
            {
                Apps = [new("secretbrowser.exe", "web"), new("privateapp.exe", "deny")],
                Sites = [new("classified.example.org", "proxy"), new("internal.corp.example", "deny", true)],
                AutoFailover = true
            };
            var backupNode = MakeWg("备用节点");
            var snap = new SessionSnapshot("VERIFIED", "已连接", "primary", "tls", 38, true, true, false, null, telem.View);

            string report = DiagnosticReport.BuildRedactedReport(primaryNode, backupNode, snap, telem.View, diagJournal);
            check(report.Contains(XingzhouContract.ClientVersion) && report.Contains("Matched") && report.Contains("bbr") &&
                  report.Contains("应用规则总数：2") && report.Contains("网站规则总数：2"),
                  "v030 DiagnosticReport includes version, compat, BBR telemetry, and rule counts");
            DiagnosticReport.AssertRedacted(report, primaryNode, backupNode,
                ["sampleoperator", "secretbrowser.exe", "privateapp.exe", "classified.example.org", "internal.corp.example", "private-0.corp.example.org"]);
            check(true, "v030 DiagnosticReport passes strict AssertRedacted zero-leak check");

            // Confirm AssertRedacted catches intentional leaks.
            foreach (string leaky in new[]
            {
                "IP 198.51.100.10 leaked",
                "Path C:\\" + "Users\\bob\\secret.conf",
                "Hex " + Hex64Upper(),
                "Key " + SecretB64(),
                "Exe chrome.exe leaked",
                "PEM -----BEGIN PRIVATE KEY-----",
                "Url https://secret.example.org/path"
            })
            {
                bool threw = false;
                try { DiagnosticReport.AssertRedacted(leaky); } catch (InvalidOperationException) { threw = true; }
                check(threw, "v030 DiagnosticReport.AssertRedacted catches leak: " + leaky[..Math.Min(16, leaky.Length)]);
            }
        }

        // 3. Timeout leftover partial-line resync recovery!
        {
            long fakeClock = 10_000;
            await using var telem = new TelemetryClient(clock: () => fakeClock, readTimeoutMs: 150, backgroundPollIntervalMs: 60_000);
            telem.AttachChild(Environment.ProcessId);
            telem.Start();

            var req1Ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var releaseTail = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var peerCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var peerTask = Task.Run(async () =>
            {
                using var client = new NamedPipeClientStream(".", telem.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
                await client.ConnectAsync(3000, peerCts.Token);
                using var reader = new StreamReader(client, Encoding.UTF8, false, 1024, leaveOpen: true);

                // First SNAPSHOT (from background loop): reply fast so client becomes connected/ready.
                string? cmd0 = await reader.ReadLineAsync(peerCts.Token);
                if (cmd0 == "SNAPSHOT")
                {
                    byte[] ok0 = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new TelemetrySnapshot(Schema: TelemetryClient.SchemaVersion, TsMs: 1000)) + "\n");
                    await client.WriteAsync(ok0, peerCts.Token);
                }

                // Second SNAPSHOT (our timed-out poll): write partial line without \n, wait until timeout fires, then send tail!\n
                string? cmd1 = await reader.ReadLineAsync(peerCts.Token);
                if (cmd1 == "SNAPSHOT")
                {
                    byte[] full1 = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new TelemetrySnapshot(Schema: TelemetryClient.SchemaVersion, TsMs: 11111)) + "\n");
                    await client.WriteAsync(full1.AsMemory(0, 20), peerCts.Token);
                    req1Ready.TrySetResult();
                    await releaseTail.Task.WaitAsync(peerCts.Token);
                    await client.WriteAsync(full1.AsMemory(20), peerCts.Token);
                }

                // Third SNAPSHOT (recovery poll): send fresh frame 22222!
                string? cmd2 = await reader.ReadLineAsync(peerCts.Token);
                if (cmd2 == "SNAPSHOT")
                {
                    byte[] full2 = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new TelemetrySnapshot(Schema: TelemetryClient.SchemaVersion, TsMs: 22222)) + "\n");
                    await client.WriteAsync(full2, peerCts.Token);
                }
            }, peerCts.Token);

            var sw = Stopwatch.StartNew();
            while (!telem.View.Available && sw.ElapsedMilliseconds < 2000)
                await Task.Delay(10);
            check(telem.View.Available && telem.View.Snapshot?.TsMs == 1000, "v030 resync test initial poll ok");

            // Poll #1 -> triggers timeout after partial frame.
            fakeClock += TelemetryClient.MinPollIntervalMs;
            var timedOut = await telem.PollAsync();
            check(!timedOut.Available && timedOut.UnavailableReason.Contains("超时"), "v030 partial line timeout marks Unavailable without throwing");

            // Now peer writes leftover tail, then poll #2 resyncs cleanly to TsMs == 22222!
            releaseTail.TrySetResult();
            await Task.Delay(30);
            fakeClock += TelemetryClient.MinPollIntervalMs;
            var recovered = await telem.PollAsync();
            peerCts.Cancel();
            try { await peerTask; } catch { }

            check(recovered.Available && recovered.Snapshot?.TsMs == 22222, "v030 TelemetryClient resyncs cleanly after timeout leftover tail");
        }
    }

    static async Task VerifySupervisorR1ToR5(Action<bool, string> check)
    {
        static ProbeResult Ok(int ms = 25) => new("VERIFIED", ms, "ok");
        static ProbeResult Fail(string state = "DNS_FAILED") => new(state, -1, "fail");

        // R1: ALL 4 switch paths MUST return DROPPED / FAULT / UnexpectedDrop=true when rollback fails!
        // Path 1: ManualSwitch rollback failure.
        {
            long clock = 1_000;
            using var sup = new FailoverSupervisor(
                hasBackup: true, autoFailover: false, nowMs: () => clock,
                probe: (_, _) => Task.FromResult(Ok()),
                switchLane: (_, _) => Task.FromResult(false),
                rollbackLane: (_, _) => Task.FromResult(false));
            var d = await sup.ManualSwitch("backup");
            check(d.Action == "DROPPED" && d.State == "FAULT" && d.UnexpectedDrop && d.Note == "rollback_failed", "v030 R1 manual switch rollback fail -> FAULT/DROPPED");
        }
        // Path 2: Primary -> Backup auto-failover rollback failure.
        {
            long clock = 1_000;
            using var sup = new FailoverSupervisor(
                hasBackup: true, autoFailover: true, nowMs: () => clock,
                probe: (_, _) => Task.FromResult(Ok()),
                switchLane: (_, _) => Task.FromResult(false),
                rollbackLane: (_, _) => Task.FromResult(false));
            await sup.OnHealthAsync(Fail());
            clock += 3_000;
            var d = await sup.OnHealthAsync(Fail());
            check(d.Action == "DROPPED" && d.State == "FAULT" && d.UnexpectedDrop && d.Note == "rollback_failed", "v030 R1 primary->backup rollback fail -> FAULT/DROPPED");
        }
        // Path 3: Expedited emergency failback rollback failure.
        {
            long clock = 1_000;
            int switchCall = 0;
            using var sup = new FailoverSupervisor(
                hasBackup: true, autoFailover: true, nowMs: () => clock,
                probe: (_, _) => Task.FromResult(Ok()),
                switchLane: (lane, _) => Task.FromResult(++switchCall == 1 && lane == "backup"),
                rollbackLane: (_, _) => Task.FromResult(false));
            await sup.OnHealthAsync(Fail());
            clock += 3_000;
            await sup.OnHealthAsync(Fail());
            check(sup.ActiveLane == "backup", "v030 R1 path3 entered backup");
            clock += 5_000;
            var d = await sup.OnHealthAsync(Fail("TLS_FAILED"));
            check(d.Action == "DROPPED" && d.State == "FAULT" && d.UnexpectedDrop && d.Note == "rollback_failed", "v030 R1 expedited failback rollback fail -> FAULT/DROPPED");
        }
        // Path 4: Normal verified failback rollback failure (NEVER returns VERIFIED!).
        {
            long clock = 1_000;
            int switchCall = 0;
            using var sup = new FailoverSupervisor(
                hasBackup: true, autoFailover: true, nowMs: () => clock,
                probe: (_, _) => Task.FromResult(Ok()),
                switchLane: (lane, _) => Task.FromResult(++switchCall == 1 && lane == "backup"),
                rollbackLane: (_, _) => Task.FromResult(false));
            await sup.OnHealthAsync(Fail());
            clock += 3_000;
            await sup.OnHealthAsync(Fail());
            for (int i = 0; i < 4; i++) { clock += 30_000; await sup.OnHealthAsync(Ok()); }
            clock += 20_000;
            var d = await sup.OnHealthAsync(Ok());
            check(d.Action == "DROPPED" && d.State == "FAULT" && d.UnexpectedDrop && d.Note == "rollback_failed", "v030 R1 normal failback rollback fail -> FAULT/DROPPED (not VERIFIED)");
        }
        // Path 5: Rollback start succeeds, but verifyReceipt returns false -> FAULT/DROPPED.
        {
            long clock = 1_000;
            using var sup = new FailoverSupervisor(
                hasBackup: true, autoFailover: false, nowMs: () => clock,
                probe: (_, _) => Task.FromResult(Ok()),
                switchLane: (lane, _) => Task.FromResult(lane == "primary"),
                verifyReceipt: (_, _) => Task.FromResult(false));
            var d = await sup.ManualSwitch("backup");
            check(d.Action == "DROPPED" && d.State == "FAULT" && d.UnexpectedDrop, "v030 R1 rollback unverified receipt -> FAULT/DROPPED");
        }

        // R2: Expedited failback fails -> bounded backoff (60s -> 120s -> 300s) -> primary recovers and returns!
        {
            long clock = 0;
            bool primaryOk = true;
            bool allowReturnSwitch = false;
            int primaryProbes = 0;
            using var sup = new FailoverSupervisor(
                hasBackup: true, autoFailover: true, nowMs: () => clock,
                probe: (lane, _) =>
                {
                    if (lane == "primary") primaryProbes++;
                    return Task.FromResult(lane == "backup" ? Ok(30) : (primaryOk ? Ok(20) : Fail("TLS_FAILED")));
                },
                switchLane: (lane, _) => Task.FromResult(lane == "backup" || allowReturnSwitch));

            await sup.OnHealthAsync(Fail());
            clock += 3_000;
            await sup.OnHealthAsync(Fail());
            check(sup.ActiveLane == "backup", "v030 R2 entered backup");

            // Expedited attempt at t=10s fails switch, rolls back to backup, sets 60s backoff -> t=70s.
            clock = 10_000;
            var dExp = await sup.OnHealthAsync(Fail("TLS_FAILED"));
            check(dExp.Action == "ROLLED_BACK" && primaryProbes == 1 && sup.EmergencyCooldownUntilMs == 70_000, "v030 R2 expedited fail sets 60s emergency backoff");

            // During backoff: stays on backup without probing primary.
            clock = 40_000;
            var dWait = await sup.OnHealthAsync(Fail("TLS_FAILED"));
            check(dWait.Action == "STAY" && dWait.Note == "expedited_exhausted" && primaryProbes == 1, "v030 R2 inside 60s backoff suppresses probe");

            // At t=70s (after 60s): re-probes primary! Primary is down -> escalates to 120s (t=190s).
            primaryOk = false;
            clock = 70_000;
            var dRetry1 = await sup.OnHealthAsync(Fail("TLS_FAILED"));
            check(dRetry1.Action == "STAY" && dRetry1.Note == "emergency_cd_120s" && primaryProbes == 2 && sup.EmergencyCooldownUntilMs == 190_000, "v030 R2 60s backoff re-probes and escalates to 120s");

            // At t=190s (after 120s): re-probes primary! Still down -> escalates to 300s (t=490s).
            clock = 190_000;
            var dRetry2 = await sup.OnHealthAsync(Fail("TLS_FAILED"));
            check(dRetry2.Action == "STAY" && dRetry2.Note == "emergency_cd_300s" && primaryProbes == 3 && sup.EmergencyCooldownUntilMs == 490_000, "v030 R2 120s backoff re-probes and escalates to 300s");

            // At t=490s (after 300s): primary has recovered -> re-probes and RETURNS!
            primaryOk = true;
            allowReturnSwitch = true;
            clock = 490_000;
            var dRecovered = await sup.OnHealthAsync(Fail("TLS_FAILED"));
            check(dRecovered.Action == "RETURNED" && sup.ActiveLane == "primary" && dRecovered.Note == "emergency_backoff_return" && primaryProbes == 4, "v030 R2 primary recovery detected after bounded backoff");
        }

        // R4: Second independent incident after verified primary recovery gets its OWN immediate fast expedited chance;
        //     continuous unrecovered failure enters bounded backoff instead of rapid ping-pong!
        {
            long clock = 0;
            using var sup = new FailoverSupervisor(
                hasBackup: true, autoFailover: true, nowMs: () => clock,
                probe: (_, _) => Task.FromResult(Ok(20)),
                switchLane: (_, _) => Task.FromResult(true));

            // Incident 1: primary fails -> backup -> backup fails -> immediate expedited return!
            await sup.OnHealthAsync(Fail());
            clock += 3_000;
            await sup.OnHealthAsync(Fail());
            clock += 5_000;
            var inc1Return = await sup.OnHealthAsync(Fail("TLS_FAILED"));
            check(inc1Return.Action == "RETURNED" && inc1Return.Note == "expedited_return" && sup.ActiveLane == "primary", "v030 R4 incident 1 expedited return");

            // Continuous unrecovered failure (NO verified sample on primary yet!):
            clock += 3_000;
            await sup.OnHealthAsync(Fail());
            clock += 3_000;
            var contSwitch = await sup.OnHealthAsync(Fail());
            check(contSwitch.Action == "SWITCHED" && sup.ActiveLane == "backup", "v030 R4 continuous failure returns to backup");
            clock += 3_000;
            var contHold = await sup.OnHealthAsync(Fail("TLS_FAILED"));
            check(contHold.Action == "STAY" && contHold.Note == "expedited_exhausted" && sup.ActiveLane == "backup", "v030 R4 continuous unrecovered failure does not ping-pong immediately");

            // Backoff elapses (60s) -> returns to primary, then primary receives a VERIFIED sample (clean recovery!).
            clock += 60_000;
            var backToPrimary = await sup.OnHealthAsync(Fail("TLS_FAILED"));
            check(backToPrimary.Action == "RETURNED" && sup.ActiveLane == "primary", "v030 R4 backoff returns to primary");
            clock += 10_000;
            var cleanPrimary = await sup.OnHealthAsync(Ok(18));
            check(cleanPrimary.Action == "STAY" && !sup.ExpeditedReturnUsed, "v030 R4 verified primary health resets expedited budget");

            // Incident 2 (brand new independent outage): gets immediate fast expedited chance!
            clock += 10_000;
            await sup.OnHealthAsync(Fail());
            clock += 3_000;
            await sup.OnHealthAsync(Fail());
            check(sup.ActiveLane == "backup", "v030 R4 incident 2 enters backup");
            clock += 5_000;
            var inc2Return = await sup.OnHealthAsync(Fail("TLS_FAILED"));
            check(inc2Return.Action == "RETURNED" && inc2Return.Note == "expedited_return" && sup.ActiveLane == "primary", "v030 R4 incident 2 gets fresh fast expedited failback");
        }

        // R3: AutoFailover=false stays on backup on degradation; AutoFailover=true allows bounded emergency failback.
        {
            long clock = 0;
            int probes = 0;
            using var manualSup = new FailoverSupervisor(
                hasBackup: true, autoFailover: false, nowMs: () => clock,
                probe: (_, _) => { probes++; return Task.FromResult(Ok()); },
                switchLane: (_, _) => Task.FromResult(true));

            await manualSup.ManualSwitch("backup");
            clock += 10_000;
            var deg = await manualSup.OnHealthAsync(Fail("TLS_FAILED"));
            check(deg.Action == "STAY" && manualSup.ActiveLane == "backup" && deg.Note == "backup_unhealthy_manual" && probes == 0,
                  "v030 R3 AutoFailover=false stays on backup and does not silently auto-failback");
            var manualBack = await manualSup.ManualSwitch("primary");
            check(manualBack.Action == "SWITCHED" && manualSup.ActiveLane == "primary", "v030 R3 manual user switch back succeeds");

            using var autoSup = new FailoverSupervisor(
                hasBackup: true, autoFailover: true, nowMs: () => clock,
                probe: (_, _) => Task.FromResult(Ok()),
                switchLane: (_, _) => Task.FromResult(true));
            await autoSup.ManualSwitch("backup");
            clock += 10_000;
            var healthyPinned = await autoSup.OnHealthAsync(Ok());
            check(healthyPinned.Action == "STAY" && autoSup.ActiveLane == "backup", "v030 R3 healthy manual backup stays pinned");
            clock += 10_000;
            var autoEmergency = await autoSup.OnHealthAsync(Fail("TLS_FAILED"));
            check(autoEmergency.Action == "RETURNED" && autoSup.ActiveLane == "primary", "v030 R3 AutoFailover=true allows bounded emergency failback");
        }

        // R5: Recovery sample spacing >= 15s, stale expiry > 120s, monotonic sleep jump > 60s.
        {
            long clock = 0;
            int primaryProbes = 0;
            using var sup = new FailoverSupervisor(
                hasBackup: true, autoFailover: true, nowMs: () => clock,
                probe: (lane, _) =>
                {
                    if (lane == "primary") primaryProbes++;
                    return Task.FromResult(Ok(25));
                },
                switchLane: (_, _) => Task.FromResult(true));

            // Sleep jump > 60s resets primary failure streak!
            await sup.OnHealthAsync(Fail());
            check(sup.ConsecutivePrimaryFailures == 1, "v030 R5 primary miss 1");
            clock += 90_000; // > 60s sleep jump!
            var postSleepFail = await sup.OnHealthAsync(Fail());
            check(postSleepFail.Action == "RECHECK" && sup.ConsecutivePrimaryFailures == 1 && sup.ActiveLane == "primary",
                  "v030 R5 >60s sleep jump resets primary failure streak");

            // Now enter backup cleanly (3s apart).
            clock += 3_000;
            await sup.OnHealthAsync(Fail());
            check(sup.ActiveLane == "backup", "v030 R5 entered backup");

            // Advance 120s hold in 30s increments.
            for (int i = 0; i < 4; i++) { clock += 30_000; await sup.OnHealthAsync(Ok()); }
            check(sup.ConsecutivePrimaryReturns == 1 && primaryProbes == 1, "v030 R5 first return pass recorded at 120s");

            // 1ms spacing MUST NOT trigger return or second probe!
            clock += 1;
            var d1ms = await sup.OnHealthAsync(Ok());
            check(d1ms.Action == "STAY" && d1ms.Note == "return_spacing_wait" && sup.ConsecutivePrimaryReturns == 1 && primaryProbes == 1,
                  "v030 R5 1ms spacing rejected");

            // 14,998ms more (total 14,999ms < 15,000ms) still rejected!
            clock += 14_998;
            var d14999 = await sup.OnHealthAsync(Ok());
            check(d14999.Action == "STAY" && d14999.Note == "return_spacing_wait" && sup.ConsecutivePrimaryReturns == 1 && primaryProbes == 1,
                  "v030 R5 14999ms spacing rejected");

            // Sleep jump > 60s on backup resets return streak!
            clock += 70_000; // > 60s sleep jump
            var postSleepPass = await sup.OnHealthAsync(Ok());
            check(postSleepPass.Action == "STAY" && sup.ActiveLane == "backup" && sup.ConsecutivePrimaryReturns == 1,
                  "v030 R5 >60s sleep jump resets backup return streak");

            // Now wait exact 15,000ms -> 2nd pass succeeds and returns!
            clock += 15_000;
            var returned = await sup.OnHealthAsync(Ok());
            check(returned.Action == "RETURNED" && sup.ActiveLane == "primary", "v030 R5 >=15s spaced second sample returns");
        }

        // R5 stale expiry (> 120s without > 60s sleep jump):
        // Trigger return_pass_1_of_2, then pause via rollback cooldown (120s) while health ticks every 30s,
        // wait: rollback resets ConsecutivePrimaryReturns, so instead test stale expiry via 4 ticks while
        // primary probe isn't called: wait — how can a pass age > 120s without a >60s gap?
        // Use a backward/stepped check: pass 1 at t=120s, then 15s wait isn't enough — wait:
        // If we call OnHealthAsync at t=120s (pass 1), then at t=120s+55s (no, that would trigger pass 2!).
        // If return_cooldown isn't set, pass 2 fires at t=135s. If we test with t=120s -> t=120s+125s directly,
        // BOTH sleep-jump AND stale expiry guarantee pass 1 is expired and never returns on 1 sample!
        {
            long clock = 0;
            using var sup = new FailoverSupervisor(
                hasBackup: true, autoFailover: true, nowMs: () => clock,
                probe: (_, _) => Task.FromResult(Ok(20)),
                switchLane: (_, _) => Task.FromResult(true));
            await sup.OnHealthAsync(Fail());
            clock += 3_000;
            await sup.OnHealthAsync(Fail());
            for (int i = 0; i < 4; i++) { clock += 30_000; await sup.OnHealthAsync(Ok()); }
            check(sup.ConsecutivePrimaryReturns == 1, "v030 R5 stale setup pass 1/2");
            clock += FailoverSupervisor.ReturnSampleStaleMs + 1_000;
            var afterStale = await sup.OnHealthAsync(Ok());
            check(afterStale.Action == "STAY" && sup.ActiveLane == "backup" && sup.ConsecutivePrimaryReturns == 1,
                  "v030 R5 sample older than 120s expired and requires fresh 2nd sample");
        }
    }

    static void VerifyR7JournalAndTrayAlert(string tempDir, Action<bool, string> check)
    {
        var store = new Storage(Path.Combine(tempDir, "r7-store"));
        var journal = new HealthJournal(store);

        // Write free-text identifiers into Kind, Lane, Mode, State, Note.
        journal.Record("samplekind", "customlane", "custommode", "FREESTATE", 42, "sampleoperator");
        journal.Record("probe", "primary", "tls", "VERIFIED", 31, "my-laptop-01");
        journal.Record("probe", "primary", "tls", "VERIFIED", 33, "preflight_ok");

        string jsonlPath = Path.Combine(store.LogsFolder, "health.jsonl");
        string raw = File.ReadAllText(jsonlPath, Encoding.UTF8);
        check(!raw.Contains("samplekind") && !raw.Contains("customlane") && !raw.Contains("custommode") &&
              !raw.Contains("FREESTATE") && !raw.Contains("sampleoperator") && !raw.Contains("my-laptop-01"),
              "v030 R7 free-text tokens scrubbed at Record() time");
        check(raw.Contains("\"unknown\"") && raw.Contains("\"note_redacted\"") && raw.Contains("\"tls\"") && raw.Contains("\"preflight_ok\""),
              "v030 R7 closed allowlist preserves tls & known notes and replaces unknowns");

        // Hand-inject an unsanitized line directly into health.jsonl and verify ExportSummary & ReadRecentEntries scrub it too!
        File.AppendAllText(jsonlPath,
            "{\"Ts\":\"2026-12-26T01:00:00Z\",\"Kind\":\"injectedkind\",\"Lane\":\"badlane\",\"Mode\":\"badmode\",\"State\":\"BADSTATE\",\"Ms\":15,\"Note\":\"sampleoperator\"}\n",
            new UTF8Encoding(false));
        Storage.Protect(jsonlPath);

        var recent = journal.ReadRecentEntries(10);
        check(recent.All(e => e.Kind != "injectedkind" && e.State != "BADSTATE" && e.Note != "sampleoperator"),
              "v030 R7 ReadRecentEntries scrubs pre-existing free-text");
        string exported = File.ReadAllText(journal.ExportSummary(Path.Combine(tempDir, "r7-export")), Encoding.UTF8);
        check(!exported.Contains("injectedkind") && !exported.Contains("BADSTATE") && !exported.Contains("sampleoperator"),
              "v030 R7 ExportSummary scrubs pre-existing free-text at export time");

        // TrayAlertGate: UnexpectedDrop immediately after normal degraded warning MUST NOT be suppressed!
        var dnsFail = new SessionSnapshot("DNS_FAILED", "DNS 待核实", "primary", "tls", -1, true, true, false);
        var healthy = new SessionSnapshot("VERIFIED", "已连接", "primary", "tls", 25, true, true, false);
        var drop = new SessionSnapshot("FAULT", "连接异常", "primary", "tls", -1, false, true, true);

        // New TrayAlertState API (even with healthy in between!).
        long fireAt = 1_000 + TrayAlertGate.PersistMs;
        var state = TrayAlertState.Initial;
        check(!TrayAlertGate.ShouldShow(dnsFail, 1_000, ref state), "v030 R7 tray degraded start");
        check(TrayAlertGate.ShouldShow(dnsFail, fireAt, ref state), "v030 R7 tray degraded fires at PersistMs");
        check(!TrayAlertGate.ShouldShow(healthy, fireAt + 500, ref state), "v030 R7 tray healthy clears fault timer");
        check(TrayAlertGate.ShouldShow(drop, fireAt + 502, ref state), "v030 R7 UnexpectedDrop bypasses normal degraded cooldown");
        check(!TrayAlertGate.ShouldShow(drop, fireAt + 1_000, ref state), "v030 R7 repeat UnexpectedDrop obeys own cooldown");
        check(TrayAlertGate.ShouldShow(drop, fireAt + 502 + TrayAlertGate.CooldownMs, ref state), "v030 R7 UnexpectedDrop re-alerts after own cooldown");

        // Legacy 4-arg overload: immediate drop 2ms after normal warning fires!
        long fs = long.MinValue, lw = long.MinValue;
        check(!TrayAlertGate.ShouldShow(dnsFail, 1_000, ref fs, ref lw), "v030 R7 legacy degraded start");
        check(TrayAlertGate.ShouldShow(dnsFail, fireAt, ref fs, ref lw), "v030 R7 legacy degraded fires");
        check(TrayAlertGate.ShouldShow(drop, fireAt + 2, ref fs, ref lw), "v030 R7 legacy UnexpectedDrop 2ms after normal warning fires");
    }

    static void VerifyR11DnsDiagnostics(Action<bool, string> check)
    {
        var wgPrivDns = MakeWg() with { DNS = "10.0.0.53" };
        var wgPubDns = MakeWg() with { DNS = "1.1.1.1" };
        var tlsNode = MakeAnyTls();

        check(Validation.IsPrivateV4("10.0.0.53") && Validation.IsPrivateV4("172.16.5.1") &&
              Validation.IsPrivateV4("192.168.1.1") && !Validation.IsPrivateV4("1.1.1.1"),
              "v030 R11 Validation.IsPrivateV4");
        string? w1 = Validation.PrivateDnsGatewayWarning(wgPrivDns);
        check(w1 != null && w1.Contains("公网"),
              "v030 R11 private DNS warning triggered for WG/AWG");
        check(Deployment.CheckDnsCompatibility(wgPrivDns) == w1, "v030 R11 Deployment.CheckDnsCompatibility matches");
        check(Validation.PrivateDnsGatewayWarning(wgPubDns) == null && Validation.PrivateDnsGatewayWarning(tlsNode) == null,
              "v030 R11 public DNS & AnyTLS have no private-gateway warning");

        string privMsg = Engine.SummarizeProbe("DNS_FAILED", -1, wgPrivDns);
        string pubMsg = Engine.SummarizeProbe("DNS_FAILED", -1, wgPubDns);
        check(privMsg.Contains("私网 DNS") && privMsg.Contains("公网"), "v030 R11 SummarizeProbe private DNS diagnostic");
        check(pubMsg.Contains("TCP 53") && !pubMsg.Contains("私网 DNS"), "v030 R11 SummarizeProbe public DNS TCP 53 diagnostic");
    }

    static async Task VerifyR16StorageAtomicRetryAndAcl(string tempDir, Action<bool, string> check, Action<Action, string> refuse)
    {
        var store = new Storage(Path.Combine(tempDir, "r16-store"));
        string dir = store.Folder("profiles");
        string target = Path.Combine(dir, "retry-test.dat");
        Storage.Atomic(target, "v1"u8);

        // Hold an exclusive lock (FileShare.None) briefly and release after 75ms -> succeeds on sharing-violation retry!
        using (var hold = new FileStream(target, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            var releaser = Task.Run(async () =>
            {
                await Task.Delay(75);
                hold.Dispose();
            });
            Storage.Atomic(target, "v2-retried"u8);
            await releaser;
        }
        check(File.ReadAllText(target) == "v2-retried", "v030 R16 Storage.Atomic retries transient exclusive sharing violation and succeeds");

        // Also hold a concurrent read-only handle (FileShare.Read, like ReadLocal/AV) briefly -> succeeds on retry!
        using (var readHold = new FileStream(target, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            var releaser = Task.Run(async () =>
            {
                await Task.Delay(75);
                readHold.Dispose();
            });
            Storage.Atomic(target, "v3-read-retried"u8);
            await releaser;
        }
        check(File.ReadAllText(target) == "v3-read-retried", "v030 R16 Storage.Atomic retries transient read-handle sharing violation and succeeds");

        // Verify no stray .pending-* files remain.
        check(Directory.GetFiles(dir, ".pending-*").Length == 0, "v030 R16 Storage.Atomic leaves no temp files");

        // ACL violation (allowing World/Everyone) MUST still throw InputError immediately (never swallowed!).
        string badDir = Path.Combine(tempDir, "r16-bad-acl");
        var badAcl = new DirectorySecurity();
        badAcl.SetAccessRuleProtection(true, false);
        var currentUser = WindowsIdentity.GetCurrent().User!;
        badAcl.AddAccessRule(new FileSystemAccessRule(
            currentUser,
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        badAcl.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.WorldSid, null),
            FileSystemRights.Read,
            InheritanceFlags.None,
            PropagationFlags.None,
            AccessControlType.Allow));
        new DirectoryInfo(badDir).Create(badAcl);
        refuse(() => Storage.Atomic(Path.Combine(badDir, "x.dat"), "nope"u8), "v030 R16 Storage.Atomic still rejects weak ACL");

        // UnauthorizedAccessException (e.g. ReadOnly target file) MUST NOT be swallowed or retried as sharing violation.
        string roTarget = Path.Combine(dir, "readonly-test.dat");
        Storage.Atomic(roTarget, "orig"u8);
        File.SetAttributes(roTarget, FileAttributes.ReadOnly);
        bool uaThrew = false;
        try { Storage.Atomic(roTarget, "overwrite"u8); }
        catch (UnauthorizedAccessException) { uaThrew = true; }
        finally { File.SetAttributes(roTarget, FileAttributes.Normal); }
        check(uaThrew && File.ReadAllText(roTarget) == "orig", "v030 R16 Storage.Atomic never swallows UnauthorizedAccessException");
    }

    // ---- In-memory mock engine process for deterministic R1, R6a, R6b, R8, R10 testing ----
    sealed class MockPipeStream : Stream
    {
        readonly Channel<byte[]> channel = Channel.CreateUnbounded<byte[]>();
        byte[]? current;
        int offset;
        int closed;

        public bool BlockWrites { get; set; }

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
        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
        {
            if (BlockWrites)
                await Task.Delay(Timeout.Infinite, ct);
            channel.Writer.TryWrite(buffer.ToArray());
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
        readonly Task? handlerTask;
        int exited;

        public string Mode { get; }
        public string? TelemetryPipeName { get; }
        public string? ReceivedProfileJson { get; private set; }
        public TaskCompletionSource<string> ProfileReceived { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public int ProcessId => 0;
        public bool HasExited => Volatile.Read(ref exited) != 0;
        public int ExitCode => HasExited ? 0 : -1;
        public Stream StdinStream => stdin;
        public StreamReader StdoutReader { get; }
        public bool BlockStdinWrites { get => stdin.BlockWrites; set => stdin.BlockWrites = value; }

        public MockEngineProcess(string mode, string? telemPipe, Func<MockEngineProcess, StreamReader, CancellationToken, Task> script)
        {
            Mode = mode;
            TelemetryPipeName = telemPipe;
            stdinReader = new StreamReader(stdin, Encoding.UTF8, false, 4096, leaveOpen: true);
            StdoutReader = new StreamReader(stdout, Encoding.UTF8, false, 1024, leaveOpen: true);
            handlerTask = Task.Run(async () =>
            {
                try
                {
                    string? first = await stdinReader.ReadLineAsync(stop.Token);
                    if (first != null)
                    {
                        ReceivedProfileJson = first;
                        ProfileReceived.TrySetResult(first);
                    }
                    await script(this, stdinReader, stop.Token);
                }
                catch { }
                finally
                {
                    MarkExited();
                }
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
            if (handlerTask != null)
            {
                try { await handlerTask.WaitAsync(TimeSpan.FromSeconds(2)); } catch { }
            }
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
        string pkgDir = Path.Combine(tempDir, "mock-pkg");
        Directory.CreateDirectory(pkgDir);
        var infos = new[] { "awg", "tcp", "tls", "wg" }.Select(m => new EngineInfo(m, 10, new string('A', 64), new string('B', 64))).ToArray();
        File.WriteAllText(Path.Combine(pkgDir, "catalog.json"), JsonSerializer.Serialize(infos));
        var s = new Storage(Path.Combine(tempDir, "mock-comp"));
        return new Engine(new Components(s, n => File.OpenRead(Path.Combine(pkgDir, n))));
    }

    static async Task VerifyBrokerManagedR1R6R8R10(string tempDir, Action<bool, string> check)
    {
        var engine = MakeDummyEngine(tempDir);
        var fakeNic = new Adapter("MockNIC", "198.51.100.5", 9, "mock-nic-1");

        // ---- Scenario 1: R10 (locked session policy) + R6a (HEALTH arrives BEFORE SITE APPLIED during rollback/switch) ----
        {
            var store = new Storage(Path.Combine(tempDir, "broker-r10-r6a"));
            var primary = MakeWg("主节点") with
            {
                Default = "proxy",
                Apps = [new("blocked.exe", "deny"), new("work.exe", "proxy"), new("chrome.exe", "web")],
                Sites = [new("bad.example.org", "deny")],
                AskBrowser = true,
                AutoFailover = true
            };
            var backup = MakeAnyTls("备用TLS") with
            {
                Default = "direct",
                Apps = [],
                Sites = [],
                AskBrowser = false
            };

            // Verify pure Node.WithPolicyFrom first.
            var projected = backup.WithPolicyFrom(primary);
            check(projected.Protocol == Protocol.AnyTls && projected.Host == backup.Host && projected.TlsPskHex == backup.TlsPskHex,
                  "v030 R10 WithPolicyFrom preserves backup transport & TLS identity");
            check(Validation.Decide(projected, "blocked.exe", "any.example.org") == "deny" &&
                  Validation.Decide(projected, "work.exe", "any.example.org") == "proxy" &&
                  Validation.Decide(projected, "chrome.exe", "bad.example.org") == "deny" &&
                  Validation.Decide(projected, "other.exe", "any.example.org") == "proxy",
                  "v030 R10 WithPolicyFrom preserves deny/proxy policy on backup");

            var brokerIn = new MockPipeStream();
            var brokerOut = new MockPipeStream();
            var brokerOutReader = new StreamReader(brokerOut, Encoding.UTF8, false, 1024, leaveOpen: true);
            using var writer = new StreamWriter(brokerOut, new UTF8Encoding(false), 1024, leaveOpen: true) { AutoFlush = true };

            var observedBackupProfile = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            var observedProbeNode = new TaskCompletionSource<Node>(TaskCreationOptions.RunContinuationsAsynchronously);
            int spawnCount = 0;

            var hooks = new EngineRuntimeHooks(
                Spawn: (mode, _, telemPipe) =>
                {
                    int idx = Interlocked.Increment(ref spawnCount);
                    if (idx == 1)
                    {
                        // Primary gen 1: accepts SITE, confirms APPLIED.
                        return new MockEngineProcess(mode, telemPipe, async (p, reader, ct) =>
                        {
                            p.Emit($"STARTED {mode}");
                            p.Emit($"HEALTH {mode} VERIFIED 20");
                            while (!ct.IsCancellationRequested)
                            {
                                string? cmd = await reader.ReadLineAsync(ct);
                                if (cmd == null) break;
                                var parts = cmd.Split(' ');
                                if (parts.Length == 4 && parts[0] == "SITE")
                                    p.Emit("APPLIED " + parts[1]);
                            }
                        });
                    }
                    // Backup gen 2: emits HEALTH BEFORE replay APPLIED (tests R6a!) and captures profile JSON (tests R10!).
                    return new MockEngineProcess(mode, telemPipe, async (p, reader, ct) =>
                    {
                        observedBackupProfile.TrySetResult(p.ReceivedProfileJson ?? "");
                        p.Emit($"STARTED {mode}");
                        string? replayCmd = await reader.ReadLineAsync(ct);
                        if (replayCmd != null)
                        {
                            var parts = replayCmd.Split(' ');
                            // R6a: emit HEALTH BEFORE APPLIED during rule replay!
                            p.Emit($"HEALTH {mode} VERIFIED 18");
                            p.Emit("APPLIED " + parts[1]);
                        }
                        while (!ct.IsCancellationRequested)
                        {
                            if (await reader.ReadLineAsync(ct) == null) break;
                        }
                    });
                },
                Probe: (node, _, _) =>
                {
                    observedProbeNode.TrySetResult(node);
                    return Task.FromResult(new ProbeResult("VERIFIED", 18, "ok"));
                },
                PickAdapters: (_, _) => (fakeNic, fakeNic),
                RequireSafeNetworkCheck: () => { },
                StartTimeout: TimeSpan.FromSeconds(3),
                ReceiptTimeout: TimeSpan.FromSeconds(3),
                EnableTelemetry: false);

            using var sessionCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var runTask = engine.RunManagedCore(primary, backup, store, writer, brokerIn, sessionCts.Token, hooks);

            // Wait for STARTED + initial VERIFIED.
            var lines = new List<string>();
            async Task<string> NextLine() => await brokerOutReader.ReadLineAsync(sessionCts.Token) ?? throw new EndOfStreamException();
            check((await NextLine()).Contains("SNAP STARTED primary wg"), "v030 R6a/R10 primary STARTED");
            check((await NextLine()).Contains("SNAP VERIFIED primary wg"), "v030 R6a/R10 primary VERIFIED");

            // Add a confirmed runtime site rule on primary before switching.
            string ticket1 = Guid.NewGuid().ToString("N");
            brokerIn.PushText($"SITE {ticket1} direct runtime.example.org\n");
            check(await NextLine() == "APPLIED " + ticket1, "v030 R6a/R10 runtime SITE applied on primary");

            // Trigger SWITCH backup -> backup replays SITE with HEALTH arriving BEFORE APPLIED!
            // Must finish well under 2s with ZERO R6a deadlock!
            brokerIn.PushText("SWITCH backup\n");
            var swR6a = Stopwatch.StartNew();
            string? switchedSnap = null;
            while (swR6a.ElapsedMilliseconds < 2500)
            {
                string l = await NextLine();
                lines.Add(l);
                if (l.StartsWith("SNAP VERIFIED backup tls", StringComparison.Ordinal))
                {
                    switchedSnap = l;
                    break;
                }
            }
            swR6a.Stop();
            check(switchedSnap != null && swR6a.ElapsedMilliseconds < 2000, $"v030 R6a HEALTH-before-APPLIED completes without deadlock ({swR6a.ElapsedMilliseconds}ms)");

            // Verify R10: backup received primary's locked policy (Default=proxy, blocked.exe=deny, bad.example.org=deny)!
            string backupJson = await observedBackupProfile.Task.WaitAsync(TimeSpan.FromSeconds(1));
            using (var doc = JsonDocument.Parse(backupJson))
            {
                check(doc.RootElement.GetProperty("Default").GetString() == "proxy", "v030 R10 backup Default locked to proxy");
                check(doc.RootElement.GetProperty("Apps").GetArrayLength() == 3, "v030 R10 backup Apps locked (3 rules)");
                check(doc.RootElement.GetProperty("Sites").GetArrayLength() == 1, "v030 R10 backup Sites locked (1 rule)");
            }

            brokerIn.Complete();
            await runTask.WaitAsync(TimeSpan.FromSeconds(3));
        }

        // ---- Scenario 2: R6b (interleaved HEALTH from gen 1 while ManualSwitch holds supervisor.gate!) ----
        {
            var store = new Storage(Path.Combine(tempDir, "broker-r6b"));
            var primary = MakeWg("主节点R6b") with { AutoFailover = true };
            var backup = MakeAnyTls("备用R6b");

            var brokerIn = new MockPipeStream();
            var brokerOut = new MockPipeStream();
            var brokerOutReader = new StreamReader(brokerOut, Encoding.UTF8, false, 1024, leaveOpen: true);
            using var writer = new StreamWriter(brokerOut, new UTF8Encoding(false), 1024, leaveOpen: true) { AutoFlush = true };

            MockEngineProcess? gen1Proc = null;
            int spawnCount = 0;

            var hooks = new EngineRuntimeHooks(
                Spawn: (mode, _, telemPipe) =>
                {
                    int idx = Interlocked.Increment(ref spawnCount);
                    if (idx == 1)
                    {
                        gen1Proc = new MockEngineProcess(mode, telemPipe, async (p, reader, ct) =>
                        {
                            p.Emit($"STARTED {mode}");
                            p.Emit($"HEALTH {mode} VERIFIED 20");
                            while (!ct.IsCancellationRequested)
                            {
                                if (await reader.ReadLineAsync(ct) == null) break;
                            }
                        });
                        return gen1Proc;
                    }
                    return new MockEngineProcess(mode, telemPipe, async (p, reader, ct) =>
                    {
                        p.Emit($"STARTED {mode}");
                        p.Emit($"HEALTH {mode} VERIFIED 19");
                        while (!ct.IsCancellationRequested)
                        {
                            if (await reader.ReadLineAsync(ct) == null) break;
                        }
                    });
                },
                Probe: (_, _, _) => Task.FromResult(new ProbeResult("VERIFIED", 19, "ok")),
                PickAdapters: (_, _) => (fakeNic, fakeNic),
                RequireSafeNetworkCheck: () => { },
                StartTimeout: TimeSpan.FromSeconds(3),
                ReceiptTimeout: TimeSpan.FromSeconds(3),
                EnableTelemetry: false);

            using var sessionCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var runTask = engine.RunManagedCore(primary, backup, store, writer, brokerIn, sessionCts.Token, hooks);

            await brokerOutReader.ReadLineAsync(sessionCts.Token); // STARTED
            await brokerOutReader.ReadLineAsync(sessionCts.Token); // VERIFIED

            // Flood gen1 with HEALTH lines right as SWITCH backup runs -> old monitor contends on gate!
            var swR6b = Stopwatch.StartNew();
            brokerIn.PushText("SWITCH backup\n");
            for (int i = 0; i < 5; i++)
                gen1Proc!.Emit("HEALTH wg VERIFIED 21");

            bool switched = false;
            while (swR6b.ElapsedMilliseconds < 2500)
            {
                string? l = await brokerOutReader.ReadLineAsync(sessionCts.Token);
                if (l == null) break;
                if (l.StartsWith("SNAP VERIFIED backup tls", StringComparison.Ordinal))
                {
                    switched = true;
                    break;
                }
            }
            swR6b.Stop();
            check(switched && swR6b.ElapsedMilliseconds < 2000, $"v030 R6b interleaved HEALTH + SWITCH finishes without deadlock ({swR6b.ElapsedMilliseconds}ms)");

            brokerIn.Complete();
            await runTask.WaitAsync(TimeSpan.FromSeconds(3));
        }

        // ---- Scenario 3: R1 in Engine.RunManagedCore (backup fails + rollback fails -> FAULT Connected=false, 0 alive!) ----
        {
            var store = new Storage(Path.Combine(tempDir, "broker-r1"));
            var primary = MakeWg("主节点R1");
            var backup = MakeAnyTls("备用R1");

            var brokerIn = new MockPipeStream();
            var brokerOut = new MockPipeStream();
            var brokerOutReader = new StreamReader(brokerOut, Encoding.UTF8, false, 1024, leaveOpen: true);
            using var writer = new StreamWriter(brokerOut, new UTF8Encoding(false), 1024, leaveOpen: true) { AutoFlush = true };

            int spawnCount = 0;
            var spawned = new ConcurrentBag<MockEngineProcess>();

            var hooks = new EngineRuntimeHooks(
                Spawn: (mode, _, telemPipe) =>
                {
                    int idx = Interlocked.Increment(ref spawnCount);
                    MockEngineProcess p;
                    if (idx == 1)
                    {
                        p = new MockEngineProcess(mode, telemPipe, async (proc, reader, ct) =>
                        {
                            proc.Emit($"STARTED {mode}");
                            proc.Emit($"HEALTH {mode} VERIFIED 20");
                            while (!ct.IsCancellationRequested)
                            {
                                if (await reader.ReadLineAsync(ct) == null) break;
                            }
                        });
                    }
                    else
                    {
                        // Both backup switch AND rollback primary fail to verify (exit before VERIFIED)!
                        p = new MockEngineProcess(mode, telemPipe, (proc, _, _) =>
                        {
                            if (idx == 3) proc.Emit($"STARTED {mode}"); // Rollback starts but exits without VERIFIED!
                            proc.MarkExited();
                            return Task.CompletedTask;
                        });
                    }
                    spawned.Add(p);
                    return p;
                },
                Probe: (_, _, _) => Task.FromResult(new ProbeResult("VERIFIED", 15, "ok")),
                PickAdapters: (_, _) => (fakeNic, fakeNic),
                RequireSafeNetworkCheck: () => { },
                StartTimeout: TimeSpan.FromSeconds(1),
                ReceiptTimeout: TimeSpan.FromSeconds(1),
                EnableTelemetry: false);

            using var sessionCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var runTask = engine.RunManagedCore(primary, backup, store, writer, brokerIn, sessionCts.Token, hooks);

            await brokerOutReader.ReadLineAsync(sessionCts.Token); // STARTED
            await brokerOutReader.ReadLineAsync(sessionCts.Token); // VERIFIED

            brokerIn.PushText("SWITCH backup\n");
            SessionSnapshot? lastSnap = null;
            while (true)
            {
                string? l = await brokerOutReader.ReadLineAsync(sessionCts.Token);
                if (l == null) break;
                if (SessionSnapshot.TryParseWireLine(l, out var s) && s != null)
                {
                    lastSnap = s;
                    if (s.UnexpectedDrop) break;
                }
            }
            await runTask.WaitAsync(TimeSpan.FromSeconds(3));
            check(lastSnap != null && lastSnap.State == "FAULT" && !lastSnap.Connected && lastSnap.UnexpectedDrop,
                  "v030 R1 broker rollback unverified/fail publishes FAULT + Connected=false + UnexpectedDrop=true");
            check(spawned.All(p => p.HasExited), "v030 R1 broker leaves 0 alive engines on rollback failure");
        }

        // ---- Scenario 4: R8 (SITE conflict, full, engine REJECTED, write timeout, dead engine -> NEVER fake APPLIED!) ----
        {
            var store = new Storage(Path.Combine(tempDir, "broker-r8"));
            var primary = MakeWg("主节点R8") with
            {
                Apps = [new("chrome.exe", "web")],
                Sites = [new("static-proxy.example.org", "proxy")]
            };

            var brokerIn = new MockPipeStream();
            var brokerOut = new MockPipeStream();
            var brokerOutReader = new StreamReader(brokerOut, Encoding.UTF8, false, 1024, leaveOpen: true);
            using var writer = new StreamWriter(brokerOut, new UTF8Encoding(false), 1024, leaveOpen: true) { AutoFlush = true };

            MockEngineProcess? activeProc = null;
            var hooks = new EngineRuntimeHooks(
                Spawn: (mode, _, telemPipe) =>
                {
                    activeProc = new MockEngineProcess(mode, telemPipe, async (p, reader, ct) =>
                    {
                        p.Emit($"STARTED {mode}");
                        p.Emit($"HEALTH {mode} VERIFIED 22");
                        while (!ct.IsCancellationRequested)
                        {
                            string? cmd = await reader.ReadLineAsync(ct);
                            if (cmd == null) break;
                            var parts = cmd.Split(' ');
                            if (parts.Length == 4 && parts[0] == "SITE")
                            {
                                if (parts[3] == "engine-conflict.example.org")
                                    p.Emit($"REJECTED {parts[1]} conflict");
                                else if (parts[3] == "engine-full.example.org")
                                    p.Emit($"REJECTED {parts[1]} full");
                                else
                                    p.Emit($"APPLIED {parts[1]}");
                            }
                        }
                    });
                    return activeProc;
                },
                Probe: (_, _, _) => Task.FromResult(new ProbeResult("VERIFIED", 22, "ok")),
                PickAdapters: (_, _) => (fakeNic, null),
                RequireSafeNetworkCheck: () => { },
                StartTimeout: TimeSpan.FromSeconds(2),
                ReceiptTimeout: TimeSpan.FromSeconds(2),
                SiteWriteTimeout: TimeSpan.FromMilliseconds(200),
                EnableTelemetry: false);

            using var sessionCts = new CancellationTokenSource(TimeSpan.FromSeconds(6));
            var runTask = engine.RunManagedCore(primary, null, store, writer, brokerIn, sessionCts.Token, hooks);

            async Task<string> ReadReply() => await brokerOutReader.ReadLineAsync(sessionCts.Token) ?? throw new EndOfStreamException();
            await ReadReply(); // STARTED
            await ReadReply(); // VERIFIED

            // 1. Static conflict (static has proxy, request asks direct) -> REJECTED conflict!
            string tStatic = Guid.NewGuid().ToString("N");
            brokerIn.PushText($"SITE {tStatic} direct static-proxy.example.org\n");
            check(await ReadReply() == $"REJECTED {tStatic} conflict", "v030 R8 static opposite-via SITE rejected as conflict");

            // 2. Engine REJECTED conflict -> forwarded as REJECTED conflict, NOT recorded as confirmed!
            string tEngConflict = Guid.NewGuid().ToString("N");
            brokerIn.PushText($"SITE {tEngConflict} direct engine-conflict.example.org\n");
            check(await ReadReply() == $"REJECTED {tEngConflict} conflict", "v030 R8 engine REJECTED conflict forwarded");

            // 3. Engine REJECTED full -> forwarded as REJECTED full, NOT recorded!
            string tEngFull = Guid.NewGuid().ToString("N");
            brokerIn.PushText($"SITE {tEngFull} direct engine-full.example.org\n");
            check(await ReadReply() == $"REJECTED {tEngFull} full", "v030 R8 engine REJECTED full forwarded");

            // 4. Engine confirms ok.example.org -> direct, then opposite via proxy is REJECTED conflict!
            string tOk = Guid.NewGuid().ToString("N");
            brokerIn.PushText($"SITE {tOk} direct ok.example.org\n");
            check(await ReadReply() == $"APPLIED {tOk}", "v030 R8 confirmed SITE returns APPLIED");

            string tDupDiff = Guid.NewGuid().ToString("N");
            brokerIn.PushText($"SITE {tDupDiff} proxy ok.example.org\n");
            check(await ReadReply() == $"REJECTED {tDupDiff} conflict", "v030 R8 opposite-via on confirmed runtime site rejected");

            // 5. Same-via duplicate on live generation returns APPLIED.
            string tDupSame = Guid.NewGuid().ToString("N");
            brokerIn.PushText($"SITE {tDupSame} direct ok.example.org\n");
            check(await ReadReply() == $"APPLIED {tDupSame}", "v030 R8 identical-via on live gen returns APPLIED");

            // 6. Write timeout -> REJECTED timeout!
            activeProc!.BlockStdinWrites = true;
            string tTimeout = Guid.NewGuid().ToString("N");
            brokerIn.PushText($"SITE {tTimeout} direct slow.example.org\n");
            check(await ReadReply() == $"REJECTED {tTimeout} timeout", "v030 R8 write timeout returns REJECTED timeout");
            activeProc.BlockStdinWrites = false;

            // 7. Confirm unconfirmed slow.example.org was NOT cached (submitting it again after unblocking hits engine!).
            string tRetry = Guid.NewGuid().ToString("N");
            brokerIn.PushText($"SITE {tRetry} proxy slow.example.org\n");
            check(await ReadReply() == $"APPLIED {tRetry}", "v030 R8 failed write was never pre-recorded");

            brokerIn.Complete();
            await runTask.WaitAsync(TimeSpan.FromSeconds(3));
        }

        // ---- Scenario 5: R8 capacity (512 static sites -> 513th rejected as full, NEVER fake APPLIED!) ----
        {
            var store = new Storage(Path.Combine(tempDir, "broker-r8-cap"));
            var fullSites = Enumerable.Range(0, 512).Select(i => new Rule($"s{i}.example.org", "proxy")).ToArray();
            var primary = MakeWg("主节点R8满额") with { Apps = [new("chrome.exe", "web")], Sites = fullSites };

            var brokerIn = new MockPipeStream();
            var brokerOut = new MockPipeStream();
            var brokerOutReader = new StreamReader(brokerOut, Encoding.UTF8, false, 1024, leaveOpen: true);
            using var writer = new StreamWriter(brokerOut, new UTF8Encoding(false), 1024, leaveOpen: true) { AutoFlush = true };

            var hooks = new EngineRuntimeHooks(
                Spawn: (mode, _, telemPipe) => new MockEngineProcess(mode, telemPipe, async (p, reader, ct) =>
                {
                    p.Emit($"STARTED {mode}");
                    p.Emit($"HEALTH {mode} VERIFIED 20");
                    while (!ct.IsCancellationRequested)
                    {
                        if (await reader.ReadLineAsync(ct) == null) break;
                    }
                }),
                Probe: (_, _, _) => Task.FromResult(new ProbeResult("VERIFIED", 20, "ok")),
                PickAdapters: (_, _) => (fakeNic, null),
                RequireSafeNetworkCheck: () => { },
                EnableTelemetry: false);

            using var sessionCts = new CancellationTokenSource(TimeSpan.FromSeconds(4));
            var runTask = engine.RunManagedCore(primary, null, store, writer, brokerIn, sessionCts.Token, hooks);
            await brokerOutReader.ReadLineAsync(sessionCts.Token); // STARTED
            await brokerOutReader.ReadLineAsync(sessionCts.Token); // VERIFIED

            string tFull = Guid.NewGuid().ToString("N");
            brokerIn.PushText($"SITE {tFull} direct overflow.example.org\n");
            string? reply = await brokerOutReader.ReadLineAsync(sessionCts.Token);
            check(reply == $"REJECTED {tFull} full", "v030 R8 512 capacity limit returns REJECTED full");

            brokerIn.Complete();
            await runTask.WaitAsync(TimeSpan.FromSeconds(3));
        }

        // ---- Scenario 6: R8 replay REJECTED + cross-gen late APPLIED ignored + dead-engine REJECTED no_engine ----
        {
            var store = new Storage(Path.Combine(tempDir, "broker-r8-crossgen"));
            var primary = MakeWg("主节点R8跨代") with { Apps = [new("chrome.exe", "web")], AutoFailover = false };
            var backup = MakeAnyTls("备用R8跨代");

            var brokerIn = new MockPipeStream();
            var brokerOut = new MockPipeStream();
            var brokerOutReader = new StreamReader(brokerOut, Encoding.UTF8, false, 1024, leaveOpen: true);
            using var writer = new StreamWriter(brokerOut, new UTF8Encoding(false), 1024, leaveOpen: true) { AutoFlush = true };

            MockEngineProcess? gen1 = null;
            MockEngineProcess? gen2 = null;
            int spawnCount = 0;

            var hooks = new EngineRuntimeHooks(
                Spawn: (mode, _, telemPipe) =>
                {
                    int idx = Interlocked.Increment(ref spawnCount);
                    if (idx == 1)
                    {
                        gen1 = new MockEngineProcess(mode, telemPipe, async (p, reader, ct) =>
                        {
                            p.Emit($"STARTED {mode}");
                            p.Emit($"HEALTH {mode} VERIFIED 20");
                            while (!ct.IsCancellationRequested)
                            {
                                string? cmd = await reader.ReadLineAsync(ct);
                                if (cmd == null) break;
                                var parts = cmd.Split(' ');
                                if (parts.Length == 4 && parts[0] == "SITE")
                                {
                                    // Confirm confirmed.example.org immediately; leave pending-crossgen.example.org unacked!
                                    if (parts[3] == "confirmed.example.org")
                                        p.Emit("APPLIED " + parts[1]);
                                }
                            }
                        });
                        return gen1;
                    }
                    // Gen 2 rejects replayed confirmed.example.org with REJECTED full!
                    gen2 = new MockEngineProcess(mode, telemPipe, async (p, reader, ct) =>
                    {
                        p.Emit($"STARTED {mode}");
                        string? replayCmd = await reader.ReadLineAsync(ct);
                        if (replayCmd != null)
                        {
                            var rp = replayCmd.Split(' ');
                            p.Emit($"REJECTED {rp[1]} full");
                        }
                        p.Emit($"HEALTH {mode} VERIFIED 19");
                        while (!ct.IsCancellationRequested)
                        {
                            string? cmd = await reader.ReadLineAsync(ct);
                            if (cmd == null) break;
                            var parts = cmd.Split(' ');
                            if (parts.Length == 4 && parts[0] == "SITE")
                                p.Emit($"REJECTED {parts[1]} full");
                        }
                    });
                    return gen2;
                },
                Probe: (_, _, _) => Task.FromResult(new ProbeResult("VERIFIED", 19, "ok")),
                PickAdapters: (_, _) => (fakeNic, fakeNic),
                RequireSafeNetworkCheck: () => { },
                StartTimeout: TimeSpan.FromSeconds(2),
                ReceiptTimeout: TimeSpan.FromSeconds(2),
                EnableTelemetry: false);

            using var sessionCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var runTask = engine.RunManagedCore(primary, backup, store, writer, brokerIn, sessionCts.Token, hooks);

            async Task<string> ReadLine() => await brokerOutReader.ReadLineAsync(sessionCts.Token) ?? throw new EndOfStreamException();
            await ReadLine(); // STARTED
            await ReadLine(); // VERIFIED

            // Confirm one rule on gen1.
            string tConfirm = Guid.NewGuid().ToString("N");
            brokerIn.PushText($"SITE {tConfirm} direct confirmed.example.org\n");
            check(await ReadLine() == "APPLIED " + tConfirm, "v030 R8 crossgen setup confirmed rule");

            // Submit an unacked rule on gen1, then immediately switch to backup (gen2).
            string tPending = Guid.NewGuid().ToString("N");
            brokerIn.PushText($"SITE {tPending} direct pending-crossgen.example.org\n");
            await Task.Delay(40);
            brokerIn.PushText("SWITCH backup\n");

            bool pendingRejectedNoEngine = false;
            bool switchedToGen2 = false;
            while (!switchedToGen2)
            {
                string line = await ReadLine();
                if (line == $"REJECTED {tPending} no_engine") pendingRejectedNoEngine = true;
                if (line.StartsWith("SNAP VERIFIED backup tls", StringComparison.Ordinal)) switchedToGen2 = true;
            }
            check(pendingRejectedNoEngine, "v030 R8 pending SITE from superseded generation rejected as no_engine");

            // Late bogus APPLIED from gen1 or unknown ticket on gen2 is ignored; re-submitting confirmed.example.org
            // hits gen2 (because replay rejected it as full -> NOT cached as confirmed on gen2!) and returns REJECTED full!
            gen2!.Emit("APPLIED " + tPending); // stale cross-gen ticket!
            string tReapply = Guid.NewGuid().ToString("N");
            brokerIn.PushText($"SITE {tReapply} direct confirmed.example.org\n");
            check(await ReadLine() == $"REJECTED {tReapply} full", "v030 R8 replay-rejected rule not cached as APPLIED & stale cross-gen ticket ignored");

            brokerIn.Complete();
            await runTask.WaitAsync(TimeSpan.FromSeconds(3));
        }

        // ---- Scenario 7: R12 TelemetryClient wired end-to-end inside Engine.RunManagedCore + fault decoupling ----
        {
            var store = new Storage(Path.Combine(tempDir, "broker-r12-telem"));
            var primary = MakeAnyTls("主节点R12遥测");

            var brokerIn = new MockPipeStream();
            var brokerOut = new MockPipeStream();
            var brokerOutReader = new StreamReader(brokerOut, Encoding.UTF8, false, 1024, leaveOpen: true);
            using var writer = new StreamWriter(brokerOut, new UTF8Encoding(false), 1024, leaveOpen: true) { AutoFlush = true };

            string? observedTelemPipe = null;
            using var telemPeerCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            Task? telemPeerTask = null;

            var hooks = new EngineRuntimeHooks(
                Spawn: (mode, _, telemPipe) =>
                {
                    observedTelemPipe = telemPipe;
                    if (!string.IsNullOrEmpty(telemPipe))
                    {
                        telemPeerTask = Task.Run(async () =>
                        {
                            using var client = new NamedPipeClientStream(".", telemPipe, PipeDirection.InOut, PipeOptions.Asynchronous);
                            await client.ConnectAsync(3000, telemPeerCts.Token);
                            using var reader = new StreamReader(client, Encoding.UTF8, false, 1024, leaveOpen: true);
                            string? req = await reader.ReadLineAsync(telemPeerCts.Token);
                            if (req == "SNAPSHOT")
                            {
                                var payload = new TelemetrySnapshot(
                                    Schema: TelemetryClient.SchemaVersion,
                                    TsMs: 99999,
                                    UptimeS: 10,
                                    ActiveConns: 2,
                                    Connections: [new TelemetryConnection(DstHost: "secret.internal.example", Proc: "secret.exe")],
                                    Tls: new TelemetryTls(Configured: true, Ready: true, ServerRev: "1.8.0", ServerTelemOk: true, SrvCc: "bbr", SrvRttMs: 28.4));
                                byte[] bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(payload) + "\n");
                                await client.WriteAsync(bytes, telemPeerCts.Token);
                            }
                            // Drop telemetry pipe abruptly -> proxy session MUST remain alive and healthy!
                        }, telemPeerCts.Token);
                    }
                    return new MockEngineProcess(mode, telemPipe, async (p, reader, ct) =>
                    {
                        p.Emit($"STARTED {mode}");
                        p.Emit($"HEALTH {mode} VERIFIED 24");
                        while (!ct.IsCancellationRequested)
                        {
                            string? cmd = await reader.ReadLineAsync(ct);
                            if (cmd == null) break;
                            if (cmd == "PROBE") p.Emit($"HEALTH {mode} VERIFIED 21");
                        }
                    });
                },
                Probe: (_, _, _) => Task.FromResult(new ProbeResult("VERIFIED", 24, "ok")),
                PickAdapters: (_, _) => (fakeNic, null),
                RequireSafeNetworkCheck: () => { },
                EnableTelemetry: true);

            using var sessionCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var runTask = engine.RunManagedCore(primary, null, store, writer, brokerIn, sessionCts.Token, hooks);

            bool gotTelemLine = false;
            bool gotRedactedTelem = false;
            bool gotHealthyAfterTelemDrop = false;
            while (!gotHealthyAfterTelemDrop)
            {
                string? line = await brokerOutReader.ReadLineAsync(sessionCts.Token);
                if (line == null) break;
                if (line.StartsWith("TELEM ", StringComparison.Ordinal))
                {
                    if (TelemetryClient.TryDeserializeView(line[6..], out var tv) && tv is { Available: true })
                    {
                        gotTelemLine = true;
                        gotRedactedTelem = tv.CompatState == ServerCompatState.Matched &&
                                           tv.Snapshot?.Connections == null &&
                                           !line.Contains("secret.internal.example", StringComparison.OrdinalIgnoreCase);
                        // Wait for peer to close, then send PROBE to prove proxy is 100% unaffected!
                        if (telemPeerTask != null) { try { await telemPeerTask; } catch { } }
                        brokerIn.PushText("PROBE\n");
                    }
                }
                else if (gotTelemLine && line.StartsWith("SNAP VERIFIED primary tls 21", StringComparison.Ordinal))
                {
                    gotHealthyAfterTelemDrop = true;
                }
            }
            check(!string.IsNullOrEmpty(observedTelemPipe) && observedTelemPipe.StartsWith("XingzhouConnect-Telem-", StringComparison.Ordinal),
                  "v030 R12 Engine.RunManaged spawns with XINGZHOU_TELEM_PIPE");
            check(gotTelemLine && gotRedactedTelem, "v030 R12 broker publishes redacted TELEM view with ServerCompatState Matched");
            check(gotHealthyAfterTelemDrop, "v030 R12 proxy session stays 100% healthy after telemetry pipe drops");

            telemPeerCts.Cancel();
            brokerIn.Complete();
            await runTask.WaitAsync(TimeSpan.FromSeconds(3));
        }
    }
}
