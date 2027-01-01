using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Xingzhou;

static class CoreV095Tests
{
    static string SecretB64() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
    static string HexUpper32() => Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    static string HexLower32() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));

    static Node MakeAnyTls(
        string name = "AnyTLS 主节点",
        string host = "198.51.100.10",
        int port = 443,
        string sni = "primary.example.org",
        string exitRoleLabel = "") => new()
    {
        Name = name,
        Protocol = Protocol.AnyTls,
        Host = host,
        Port = port,
        DNS = "1.1.1.1",
        TlsSni = sni,
        TlsCertSha256 = HexUpper32(),
        TlsPskHex = HexLower32(),
        TlsMinIdle = 3,
        TlsMaxIdle = 8,
        TlsIdleTimeoutSec = 90,
        TlsPaddingMin = 16,
        TlsPaddingMax = 256,
        TlsMinServerRev = "1.8.0-M1",
        ExitRoleLabel = exitRoleLabel
    };

    static Node MakeWg(string name = "WG 备用节点", string host = "203.0.113.20", int port = 51820) => new()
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

    static Components MakeDummyComponents(Storage store, string pkgDir)
    {
        Directory.CreateDirectory(pkgDir);
        var infos = new[] { "awg", "tcp", "tls", "wg" }
            .Select(m => new EngineInfo(
                m,
                1024,
                Convert.ToHexString(RandomNumberGenerator.GetBytes(32)),
                Convert.ToHexString(RandomNumberGenerator.GetBytes(32))))
            .ToArray();
        File.WriteAllText(Path.Combine(pkgDir, "catalog.json"), JsonSerializer.Serialize(infos));
        return new Components(store, n => File.OpenRead(Path.Combine(pkgDir, n)));
    }

    public static async Task Verify(Action<bool, string> check, Action<Action, string> refuse)
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "xingzhou-v095-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            VerifyVersionContract(check);
            VerifyDualExitModelAndValidation(tempDir, check, refuse);
            VerifyRequestWireSchema(check, refuse);
            VerifySecondaryRulesAndBundles(check, refuse);
            VerifyDualExitPresets(check);
            VerifyPrimaryExitAlertGate(check);
            VerifyDualTelemetryAndDiagnostics(tempDir, check);
            await VerifyBrokerArgsDigestAndManagedDualExitAsync(tempDir, check, refuse);
            VerifyServerTargetStore(tempDir, check, refuse);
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
        check(XingzhouContract.ClientVersion == "0.9.8", "v095 XingzhouContract.ClientVersion == 0.9.8");
        check(DiagnosticReport.ClientVersion == "0.9.8", "v095 DiagnosticReport.ClientVersion == 0.9.8");
    }

    static void VerifyDualExitModelAndValidation(string tempDir, Action<bool, string> check, Action<Action, string> refuse)
    {
        var primaryId = Guid.NewGuid();
        var secondaryId = Guid.NewGuid();
        var primary = MakeAnyTls("东京纯净", "198.51.100.11", 443, "clean.example.org", "住宅纯净") with
        {
            SecondaryNodeId = secondaryId
        };
        var secondary = MakeAnyTls("洛杉矶高速", "198.51.100.22", 8443, "fast.example.org", "高速常规");

        check(primary.PrimaryExitLabel == "住宅纯净", "v095 PrimaryExitLabel trims custom role");
        check((primary with { ExitRoleLabel = "   " }).PrimaryExitLabel == "主出口", "v095 PrimaryExitLabel fallback");
        check(Node.SecondaryExitLabelOf(secondary) == "高速常规", "v095 SecondaryExitLabelOf custom role");
        check(Node.SecondaryExitLabelOf(null) == "副出口", "v095 SecondaryExitLabelOf null fallback");
        check(Node.SecondaryExitLabelOf(secondary with { ExitRoleLabel = "" }) == "副出口", "v095 SecondaryExitLabelOf empty fallback");

        // Exact 16-char ExitRoleLabel accepted; 17-char or control chars rejected.
        Validation.Check(primary with { ExitRoleLabel = new string('甲', 16) });
        refuse(() => Validation.Check(primary with { ExitRoleLabel = new string('甲', 17) }), "v095 ExitRoleLabel > 16 rejected");
        refuse(() => Validation.Check(primary with { ExitRoleLabel = "住宅\n纯净" }), "v095 ExitRoleLabel newline rejected");
        refuse(() => Validation.Check(primary with { ExitRoleLabel = "住宅\t纯净" }), "v095 ExitRoleLabel tab rejected");
        refuse(() => Validation.Check(primary with { ExitRoleLabel = "住宅\r纯净" }), "v095 ExitRoleLabel CR rejected");
        refuse(() => Validation.Check(primary with { SecondaryNodeId = Guid.Empty }), "v095 SecondaryNodeId == Guid.Empty rejected");

        // Valid secondary passes CheckSecondary.
        Validation.CheckSecondary(primaryId, primary, secondaryId, secondary);
        check(true, "v095 CheckSecondary accepts two distinct AnyTLS nodes");

        // Reject self, empty id, non-AnyTLS, invalid secondary, and exact duplicate endpoint/identity.
        refuse(() => Validation.CheckSecondary(primaryId, primary, Guid.Empty, secondary), "v095 CheckSecondary rejects Guid.Empty");
        refuse(() => Validation.CheckSecondary(primaryId, primary, primaryId, secondary), "v095 CheckSecondary rejects self ID");
        refuse(() => Validation.CheckSecondary(primaryId, primary with { SecondaryNodeId = primaryId }, secondaryId, secondary),
            "v095 CheckSecondary rejects primary pointing to self");
        var wg = MakeWg();
        refuse(() => Validation.CheckSecondary(primaryId, wg, secondaryId, secondary), "v095 CheckSecondary rejects WG primary");
        refuse(() => Validation.CheckSecondary(primaryId, primary, secondaryId, wg), "v095 CheckSecondary rejects WG secondary");
        refuse(() => Validation.CheckSecondary(primaryId, primary, secondaryId, secondary with { Port = 0 }),
            "v095 CheckSecondary rejects invalid secondary");
        var dupEndpoint = primary with
        {
            Name = "不同名字但同身份",
            TlsSni = primary.TlsSni.ToUpperInvariant(),
            SecondaryNodeId = null
        };
        refuse(() => Validation.CheckSecondary(primaryId, primary, secondaryId, dupEndpoint),
            "v095 CheckSecondary rejects exact duplicate endpoint/identity (case-insensitive SNI)");
        // Differing PSK (same server/port/sni/cert) or differing port is allowed.
        Validation.CheckSecondary(primaryId, primary, secondaryId, dupEndpoint with { TlsPskHex = HexLower32() });
        Validation.CheckSecondary(primaryId, primary, secondaryId, dupEndpoint with { Port = 8443 });
        check(true, "v095 CheckSecondary allows distinct PSK or port");

        // DPAPI round-trip preserves SecondaryNodeId and ExitRoleLabel; self-reference rejected.
        var store = new Storage(Path.Combine(tempDir, "model-store"));
        store.Save(primaryId, primary);
        store.Save(secondaryId, secondary);
        var loadedPrimary = store.Load(primaryId);
        var loadedSecondary = store.Load(secondaryId);
        check(loadedPrimary.SecondaryNodeId == secondaryId && loadedPrimary.ExitRoleLabel == "住宅纯净",
              "v095 DPAPI round-trip preserves SecondaryNodeId and ExitRoleLabel");
        check(loadedSecondary.SecondaryNodeId == null && loadedSecondary.ExitRoleLabel == "高速常规",
              "v095 DPAPI round-trip preserves secondary role");
        refuse(() => store.Save(primaryId, primary with { SecondaryNodeId = primaryId }),
            "v095 Storage.Save rejects SecondaryNodeId pointing to self");

        // Legacy vault JSON without SecondaryNodeId / ExitRoleLabel deserializes identically.
        var legacyJson = JsonSerializer.SerializeToNode(MakeAnyTls("旧版节点"))!.AsObject();
        legacyJson.Remove("SecondaryNodeId");
        legacyJson.Remove("ExitRoleLabel");
        var legacyNode = JsonSerializer.Deserialize<Node>(legacyJson.ToJsonString())!;
        Validation.Check(legacyNode);
        check(legacyNode.SecondaryNodeId == null && legacyNode.ExitRoleLabel == "" && legacyNode.PrimaryExitLabel == "主出口",
              "v095 legacy vault JSON without dual-exit fields deserializes cleanly");
    }

    static void VerifyRequestWireSchema(Action<bool, string> check, Action<Action, string> refuse)
    {
        var nic = new Adapter("Ethernet", "192.0.2.5", 7, "nic-7", "192.0.2.1");
        var primary = MakeAnyTls("主出口", "198.51.100.31", 443, "a.example.org");
        var secondary = MakeAnyTls("副出口", "198.51.100.32", 8443, "b.example.org") with
        {
            TlsMinIdle = 2,
            TlsMaxIdle = 6,
            TlsIdleTimeoutSec = 120,
            TlsPaddingMin = 32,
            TlsPaddingMax = 512
        };

        // 1-arg and 2-arg(null) omit "Secondary" completely.
        byte[] single1 = primary.Request(nic);
        byte[] single2 = primary.Request(nic, null);
        check(single1.SequenceEqual(single2), "v095 Request(nic) matches Request(nic, null)");
        using (var doc = JsonDocument.Parse(single1))
        {
            check(!doc.RootElement.TryGetProperty("Secondary", out _), "v095 single-node Request omits Secondary key completely");
        }

        // Non-TLS Request also omits "Secondary".
        var wg = MakeWg();
        using (var doc = JsonDocument.Parse(wg.Request(nic)))
        {
            check(!doc.RootElement.TryGetProperty("Secondary", out _), "v095 WG Request omits Secondary key completely");
        }
        refuse(() => wg.Request(nic, secondary), "v095 WG Request with secondary rejected");

        // Dual-exit Request emits exact Secondary wire schema.
        byte[] dual = primary.Request(nic, secondary);
        using (var doc = JsonDocument.Parse(dual))
        {
            check(doc.RootElement.TryGetProperty("Secondary", out var secEl) && secEl.ValueKind == JsonValueKind.Object,
                  "v095 dual-exit Request emits Secondary object");
            var keys = secEl.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).ToArray();
            string[] expectedKeys =
            [
                "Host", "Port", "TlsCertSha256", "TlsIdleTimeoutSec", "TlsMaxIdle",
                "TlsMinIdle", "TlsPaddingMax", "TlsPaddingMin", "TlsPskHex",
                "TlsRealityPublicKey", "TlsRealityShortId", "TlsSni"
            ];
            check(keys.SequenceEqual(expectedKeys), "v095 Secondary wire object has exact 12 Go profile.go keys");
            check(secEl.GetProperty("Host").GetString() == secondary.Host &&
                  secEl.GetProperty("Port").GetInt32() == secondary.Port &&
                  secEl.GetProperty("TlsSni").GetString() == secondary.TlsSni &&
                  secEl.GetProperty("TlsCertSha256").GetString() == secondary.TlsCertSha256 &&
                  secEl.GetProperty("TlsPskHex").GetString() == secondary.TlsPskHex &&
                  secEl.GetProperty("TlsMinIdle").GetInt32() == 2 &&
                  secEl.GetProperty("TlsMaxIdle").GetInt32() == 6 &&
                  secEl.GetProperty("TlsIdleTimeoutSec").GetInt32() == 120 &&
                  secEl.GetProperty("TlsPaddingMin").GetInt32() == 32 &&
                  secEl.GetProperty("TlsPaddingMax").GetInt32() == 512,
                  "v095 Secondary wire fields match secondary node exactly");
        }
    }

    static void VerifySecondaryRulesAndBundles(Action<bool, string> check, Action<Action, string> refuse)
    {
        var primary = MakeAnyTls("主出口") with
        {
            Default = "proxy",
            Apps =
            [
                new("chrome.exe", "web"),
                new("steam.exe", "secondary"),
                new("WeChat.exe", "direct"),
                new("work.exe", "proxy"),
                new("tracker.exe", "deny")
            ],
            Sites =
            [
                new("chatgpt.com", "proxy", true),
                new("youtube.com", "secondary", true),
                new("bilibili.com", "direct", true),
                new("ads.example.net", "deny", false)
            ]
        };
        Validation.Check(primary);
        check(Validation.Decide(primary, "steam.exe", "any.example.org") == "secondary", "v095 Decide app -> secondary");
        check(Validation.Decide(primary, "chrome.exe", "www.youtube.com") == "secondary", "v095 Decide site -> secondary");
        var previewApp = Validation.PreviewDecision(primary, "steam.exe", "");
        var previewSite = Validation.PreviewDecision(primary, "chrome.exe", "https://www.youtube.com/watch");
        check(previewApp.Via == "secondary" && previewApp.TargetLabel == "走副出口", "v095 PreviewDecision app -> 走副出口");
        check(previewSite.Via == "secondary" && previewSite.TargetLabel == "走副出口", "v095 PreviewDecision site -> 走副出口");

        // Default must remain strictly "proxy" or "direct".
        refuse(() => Validation.Rules(primary with { Default = "secondary" }), "v095 Default == secondary rejected");

        // WithPolicyFrom preserves "secondary" rules while keeping target transport & exit role.
        var target = MakeAnyTls("目标节点", "198.51.100.44", 443, "target.example.org", "高速常规");
        var projected = target.WithPolicyFrom(primary);
        check(projected.ExitRoleLabel == "高速常规" &&
              projected.Apps.Any(a => a.Match == "steam.exe" && a.Via == "secondary") &&
              projected.Sites.Any(s => s.Match == "youtube.com" && s.Via == "secondary"),
              "v095 WithPolicyFrom preserves secondary rules and target ExitRoleLabel");

        // Policy reload wire encode/decode preserves "secondary" rules.
        string ticket = Guid.NewGuid().ToString("N");
        string encoded = Engine.EncodePolicyReloadCommand(ticket, primary);
        check(Engine.TryDecodePolicyReload(encoded, out var decodedTicket, out var patch) &&
              decodedTicket == ticket &&
              patch != null &&
              patch.Apps.SequenceEqual(primary.Apps) &&
              patch.Sites.SequenceEqual(primary.Sites),
              "v095 PolicyReload encode/decode preserves secondary rules");

        // RulesBundle export/import (xingzhou-rules/v1) supports "secondary" with zero schema break.
        string bundleJson = Import.ExportRulesJson(primary);
        check(bundleJson.Contains("\"xingzhou-rules/v1\"", StringComparison.Ordinal) &&
              !bundleJson.Contains(primary.TlsPskHex, StringComparison.OrdinalIgnoreCase),
              "v095 ExportRulesJson stays xingzhou-rules/v1 with zero secrets");
        var bundle = Import.ParseRulesJson(bundleJson);
        check(bundle.Apps.Any(a => a.Match == "steam.exe" && a.Via == "secondary") &&
              bundle.Sites.Any(s => s.Match == "youtube.com" && s.Via == "secondary"),
              "v095 ParseRulesJson accepts secondary apps and sites");
        var applied = Import.ApplyRulesBundle(MakeAnyTls("空白"), bundle, replace: true);
        check(applied.Apps.SequenceEqual(primary.Apps) && applied.Sites.SequenceEqual(primary.Sites),
              "v095 ApplyRulesBundle preserves secondary rules");
        refuse(() => Import.ParseRulesJson("""{"schema":"xingzhou-rules/v1","default":"secondary","apps":[],"sites":[]}"""),
            "v095 ParseRulesJson rejects default=secondary");
    }

    static void VerifyDualExitPresets(Action<bool, string> check)
    {
        var mediaSites = RulePresets.DualExitMediaToSecondarySites;
        var aiSites = RulePresets.DualExitAiToSecondarySites;
        check(mediaSites.Length == 19 && mediaSites.All(s => s.Via == "secondary" && s.Suffix),
              "v095 DualExitMediaToSecondarySites has 19 secondary suffix domains");
        check(aiSites.Length == 20 && aiSites.All(s => s.Via == "secondary" && s.Suffix),
              "v095 DualExitAiToSecondarySites has 20 secondary suffix domains");
        check(mediaSites.Select(s => s.Match).Distinct(StringComparer.OrdinalIgnoreCase).Count() == 19 &&
              aiSites.Select(s => s.Match).Distinct(StringComparer.OrdinalIgnoreCase).Count() == 20,
              "v095 DualExit presets contain no duplicate domains");

        // Preset 1: High-bandwidth media/repos -> secondary.
        var baseNode = MakeAnyTls("住宅主出口") with
        {
            Apps = [new("custom.exe", "direct")],
            Sites = [new("youtube.com", "proxy", false), new("mycorp.example.org", "direct", true)]
        };
        var (mediaApplied, mediaCount1) = RulePresets.ApplyDualExitHighBandwidthToSecondary(baseNode);
        Validation.Check(mediaApplied);
        check(mediaCount1 == 19 && mediaApplied.Sites.Length == 20,
              "v095 ApplyDualExitHighBandwidthToSecondary overwrites youtube.com and adds 18 others");
        check(mediaApplied.Sites.Single(s => s.Match == "youtube.com") == new Rule("youtube.com", "secondary", true),
              "v095 youtube.com cleanly moved from proxy to secondary");
        check(mediaApplied.Sites.Any(s => s.Match == "mycorp.example.org" && s.Via == "direct") &&
              mediaApplied.Apps.Any(a => a.Match == "custom.exe" && a.Via == "direct"),
              "v095 ApplyDualExitHighBandwidthToSecondary preserves unrelated user rules");
        var (mediaAgain, mediaCount2) = RulePresets.ApplyDualExitHighBandwidthToSecondary(mediaApplied);
        check(mediaCount2 == 0 && mediaAgain.Sites.Length == 20,
              "v095 ApplyDualExitHighBandwidthToSecondary is idempotent");

        // overwriteExisting = false respects existing youtube.com rule.
        var (mediaNoOverwrite, noOverCount) = RulePresets.ApplyDualExitHighBandwidthToSecondary(baseNode, overwriteExisting: false);
        check(noOverCount == 18 &&
              mediaNoOverwrite.Sites.Single(s => s.Match == "youtube.com") == new Rule("youtube.com", "proxy", false),
              "v095 ApplyDualExitHighBandwidthToSecondary(overwriteExisting:false) preserves existing");

        // Preset 2: AI & Google clean -> secondary (cleanly upgrades Starter's proxy AI rules!).
        var (starter, _, _) = RulePresets.ApplyStarter(MakeAnyTls("高速主出口"));
        starter = starter with { Sites = [.. starter.Sites, new("keep.example.org", "direct", false)] };
        var (aiApplied, aiCount1) = RulePresets.ApplyDualExitAiCleanToSecondary(starter);
        Validation.Check(aiApplied);
        check(aiCount1 == 20 && aiApplied.Sites.Length == 21,
              "v095 ApplyDualExitAiCleanToSecondary upgrades 4 Starter AI sites and adds 16 new sites");
        check(aiApplied.Sites.Single(s => s.Match == "chatgpt.com") == new Rule("chatgpt.com", "secondary", true) &&
              aiApplied.Sites.Single(s => s.Match == "antigravity.google") == new Rule("antigravity.google", "secondary", true) &&
              aiApplied.Sites.Single(s => s.Match == "paypal.com") == new Rule("paypal.com", "secondary", true),
              "v095 AI/Google/PayPal domains routed to secondary");
        check(aiApplied.Sites.Any(s => s.Match == "keep.example.org" && s.Via == "direct") &&
              aiApplied.Apps.Length == 13,
              "v095 ApplyDualExitAiCleanToSecondary preserves starter apps and custom sites");
        var (aiAgain, aiCount2) = RulePresets.ApplyDualExitAiCleanToSecondary(aiApplied);
        check(aiCount2 == 0 && aiAgain.Sites.Length == 21,
              "v095 ApplyDualExitAiCleanToSecondary is idempotent");
    }

    static void VerifyPrimaryExitAlertGate(Action<bool, string> check)
    {
        var gate = new PrimaryExitAlertGate();
        check(gate.PersistMs == 18_000 && !gate.Alerted, "v095 PrimaryExitAlertGate default persistMs == 18_000");

        // 1. Never fires when hasSecondaryExit == false, even after sustained failure.
        check(!gate.Observe("TLS_FAILED", 1_000, hasSecondaryExit: false), "v095 gate ignores failure without secondary (t=1s)");
        check(!gate.Observe("TLS_FAILED", 30_000, hasSecondaryExit: false), "v095 gate never fires without secondary (t=30s)");

        // 2. Ignores STARTING / STARTED / RECHECKING states.
        check(!gate.Observe("STARTING", 100_000, hasSecondaryExit: true), "v095 gate ignores STARTING");
        check(!gate.Observe("STARTED", 125_000, hasSecondaryExit: true), "v095 gate ignores STARTED");
        check(!gate.Observe("RECHECKING", 150_000, hasSecondaryExit: true), "v095 gate ignores RECHECKING");

        // 3. No alert on transient <18s blip that recovers to VERIFIED.
        check(!gate.Observe("TLS_FAILED", 200_000, hasSecondaryExit: true), "v095 transient failure starts clock");
        check(!gate.Observe("RECHECKING", 205_000, hasSecondaryExit: true), "v095 transient RECHECKING ignored");
        check(!gate.Observe("TLS_FAILED", 217_999, hasSecondaryExit: true), "v095 <18s does not fire (17.999s)");
        check(!gate.Observe("VERIFIED", 218_000, hasSecondaryExit: true), "v095 VERIFIED clears transient failure");
        check(!gate.Observe("TLS_FAILED", 220_000, hasSecondaryExit: true), "v095 new failure starts fresh clock");
        check(!gate.Observe("TLS_FAILED", 230_000, hasSecondaryExit: true), "v095 10s after fresh start does not fire");

        // 4. Fires EXACTLY ONCE after >=18s sustained failure, and does NOT re-fire while still failed.
        check(gate.Observe("TLS_FAILED", 238_000, hasSecondaryExit: true), "v095 fires once at exact 18s sustained failure");
        check(gate.Alerted, "v095 gate marks Alerted == true");
        check(!gate.Observe("TLS_FAILED", 240_000, hasSecondaryExit: true), "v095 does not re-fire while still failed");
        check(!gate.Observe("DNS_FAILED", 280_000, hasSecondaryExit: true), "v095 does not re-fire on different failure state in same outage");

        // 5. Re-arms cleanly after primary returns to VERIFIED.
        check(!gate.Observe("VERIFIED", 300_000, hasSecondaryExit: true), "v095 VERIFIED re-arms gate");
        check(!gate.Alerted, "v095 gate Alerted reset to false on VERIFIED");
        check(!gate.Observe("TCP_FAILED", 310_000, hasSecondaryExit: true), "v095 second outage starts timer");
        check(!gate.Observe("TCP_FAILED", 327_999, hasSecondaryExit: true), "v095 second outage <18s suppressed");
        check(gate.Observe("TCP_FAILED", 328_000, hasSecondaryExit: true), "v095 second outage fires once at 18s");

        // 6. Explicit Reset() re-arms cleanly (e.g. on reconnect/disconnect).
        gate.Reset();
        check(!gate.Alerted, "v095 Reset clears Alerted");
        check(!gate.Observe("FAULT", 400_000, hasSecondaryExit: true), "v095 post-Reset failure starts fresh");
        check(gate.Observe("FAULT", 418_000, hasSecondaryExit: true), "v095 post-Reset fires at 18s");
    }

    static void VerifyDualTelemetryAndDiagnostics(string tempDir, Action<bool, string> check)
    {
        // 1. Legacy single-node telemetry JSON without secondary_* fields deserializes cleanly.
        string legacyTelemJson = """
        {
          "schema": "xingzhou-telemetry/v1",
          "ts_ms": 1000,
          "uptime_s": 12,
          "mode": "tls",
          "active_conns": 2,
          "closed_conns": 5,
          "total_up_bytes": 1024,
          "total_down_bytes": 2048,
          "tls": { "configured": true, "ready": true, "server_rev": "1.8.0" }
        }
        """;
        var legacyParsed = TelemetryClient.ParseSnapshot(Encoding.UTF8.GetBytes(legacyTelemJson));
        check(legacyParsed != null &&
              legacyParsed.SecondaryTls == null &&
              legacyParsed.SecondaryHealth == null &&
              legacyParsed.SecondaryLatencyMs == null,
              "v095 TelemetryClient backward compat when secondary_* omitted");
        string reserializedLegacy = TelemetryClient.SerializeView(new TelemetryView(true, "", legacyParsed, "12:00:00", ServerCompatState.Matched));
        check(!reserializedLegacy.Contains("secondary_tls", StringComparison.Ordinal) &&
              !reserializedLegacy.Contains("secondary_health", StringComparison.Ordinal) &&
              !reserializedLegacy.Contains("secondary_latency_ms", StringComparison.Ordinal),
              "v095 TelemetryClient omits null secondary_* fields on serialize");

        // 2. Dual-exit telemetry JSON deserializes secondary_tls / secondary_health / secondary_latency_ms.
        string dualTelemJson = """
        {
          "schema": "xingzhou-telemetry/v1",
          "ts_ms": 2000,
          "uptime_s": 88,
          "mode": "tls",
          "active_conns": 7,
          "closed_conns": 20,
          "total_up_bytes": 4096,
          "total_down_bytes": 16384,
          "connections": [
            { "id": "c1", "state": "open", "net": "tcp", "outbound": "secondary", "proc": "secretclient.exe", "dst_host": "secret-video.example.org", "dst_port": 443 }
          ],
          "tls": {
            "configured": true, "ready": true, "server_rev": "1.8.0", "port": 443,
            "active_streams": 3, "idle_sessions": 3, "pool_hits": 40, "pool_opens": 3, "last_rtt_ms": 28.4,
            "server_telem_ok": true, "srv_cc": "bbr", "srv_rtt_ms": 27.1, "srv_minrtt_ms": 25.0,
            "srv_cwnd": 36, "srv_retrans_pct": 0.2, "srv_cpu_busy": 8.0, "srv_cpu_steal": 0.0,
            "srv_fq_dropped": 0, "srv_rmem_max": 16777216, "srv_wmem_max": 16777216
          },
          "secondary_tls": {
            "configured": true, "ready": true, "server_rev": "1.8.0", "port": 8443,
            "active_streams": 4, "idle_sessions": 2, "pool_hits": 65, "pool_opens": 5, "last_rtt_ms": 142.6,
            "server_telem_ok": true, "srv_cc": "bbr", "srv_rtt_ms": 139.2, "srv_minrtt_ms": 131.5,
            "srv_cwnd": 64, "srv_retrans_pct": 0.7, "srv_cpu_busy": 15.3, "srv_cpu_steal": 0.2,
            "srv_fq_dropped": 1, "srv_rmem_max": 16777216, "srv_wmem_max": 16777216
          },
          "secondary_health": "VERIFIED",
          "secondary_latency_ms": 141
        }
        """;
        var dualParsed = TelemetryClient.ParseSnapshot(Encoding.UTF8.GetBytes(dualTelemJson));
        check(dualParsed != null &&
              dualParsed.SecondaryTls is { Configured: true, Ready: true, ActiveStreams: 4, IdleSessions: 2, PoolHits: 65, SrvCc: "bbr", SrvRetransPct: 0.7 } &&
              dualParsed.SecondaryHealth == "VERIFIED" &&
              dualParsed.SecondaryLatencyMs == 141,
              "v095 TelemetryClient deserializes secondary_tls / secondary_health / secondary_latency_ms");

        string serializedView = TelemetryClient.SerializeView(new TelemetryView(true, "", dualParsed, "12:01:00", ServerCompatState.Matched));
        check(TelemetryClient.TryDeserializeView(serializedView, out var roundTrippedView) &&
              roundTrippedView?.Snapshot is { } rtSnap &&
              rtSnap.Connections == null &&
              rtSnap.SecondaryTls?.PoolHits == 65 &&
              rtSnap.SecondaryHealth == "VERIFIED" &&
              rtSnap.SecondaryLatencyMs == 141,
              "v095 TelemetryClient View round-trip keeps secondary telemetry and strips Connections");

        // 3. DiagnosticReport counts secondary rules and renders redacted secondary BBR telemetry with ZERO leaks.
        var secId = Guid.NewGuid();
        var primary = MakeAnyTls("主节点", "198.51.100.77", 443, "clean-primary.example.org", "住宅纯净") with
        {
            SecondaryNodeId = secId,
            Apps =
            [
                new("chrome.exe", "web"),
                new("steam.exe", "secondary"),
                new("ytdlp.exe", "secondary"),
                new("WeChat.exe", "direct"),
                new("work.exe", "proxy"),
                new("blocked.exe", "deny")
            ],
            Sites =
            [
                new("openai.com", "proxy", true),
                new("youtube.com", "secondary", true),
                new("github.com", "secondary", true),
                new("bilibili.com", "direct", true),
                new("ads.example.net", "deny", false)
            ]
        };
        var secondary = MakeAnyTls("副节点", "203.0.113.88", 8443, "fast-sec.example.org", "高速常规");
        var diagStore = new Storage(Path.Combine(tempDir, "diag-v095"));
        var journal = new HealthJournal(diagStore);
        journal.Record("probe", "primary", "tls", "VERIFIED", 28, "preflight_ok");

        var snap = new SessionSnapshot("VERIFIED", "已连接", "primary", "tls", 28, true, false, false, null, roundTrippedView);
        string report = DiagnosticReport.BuildRedactedReport(primary, null, snap, roundTrippedView, journal, secondary);

        check(report.Contains("0.9.8", StringComparison.Ordinal) &&
              report.Contains("应用规则总数：6（proxy=1, secondary=2, direct=1, deny=1, web=1）", StringComparison.Ordinal) &&
              report.Contains("网站规则总数：5（proxy=1, secondary=2, direct=1, deny=1）", StringComparison.Ordinal),
              "v095 DiagnosticReport counts secondary apps and sites separately");
        check(report.Contains("副出口协议（双出口并行）", StringComparison.Ordinal) &&
              report.Contains("高速常规", StringComparison.Ordinal) &&
              report.Contains("副出口 TLS 会话池", StringComparison.Ordinal) &&
              report.Contains("副出口云侧 BBR/TCP", StringComparison.Ordinal) &&
              report.Contains("Retrans=0.7%", StringComparison.Ordinal) &&
              report.Contains("141ms", StringComparison.Ordinal),
              "v095 DiagnosticReport renders redacted secondary exit summary and BBR telemetry");

        DiagnosticReport.AssertRedacted(
            report,
            primary,
            backup: null,
            extraForbidden: ["secretclient.exe", "secret-video.example.org", "203.0.113.88", "fast-sec.example.org", "steam.exe", "youtube.com"],
            secondary: secondary);
        check(true, "v095 DiagnosticReport passes strict AssertRedacted with zero secondary IP/SNI/key/domain leaks");

        // Even a pathological ExitRoleLabel matching an IP is safely sanitized.
        var trickySecondary = secondary with { ExitRoleLabel = "203.0.113.88" };
        string trickyReport = DiagnosticReport.BuildRedactedReport(primary, null, snap, roundTrippedView, journal, trickySecondary);
        DiagnosticReport.AssertRedacted(trickyReport, primary, null, null, trickySecondary);
        check(trickyReport.Contains("[REDACTED_IP]", StringComparison.Ordinal),
              "v095 DiagnosticReport redacts IP accidentally placed in ExitRoleLabel");
    }

    sealed class DualExitPipeStream : Stream
    {
        readonly Channel<byte[]> chunks = Channel.CreateUnbounded<byte[]>();
        byte[] current = [];
        int offset;

        public void PushText(string text) => chunks.Writer.TryWrite(Encoding.UTF8.GetBytes(text));
        public void Complete() => chunks.Writer.TryComplete();

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken ct) => Task.CompletedTask;
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            while (offset >= current.Length)
            {
                if (!await chunks.Reader.WaitToReadAsync(ct)) return 0;
                if (!chunks.Reader.TryRead(out var next)) continue;
                current = next;
                offset = 0;
            }
            int take = Math.Min(buffer.Length, current.Length - offset);
            current.AsMemory(offset, take).CopyTo(buffer);
            offset += take;
            return take;
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            var copy = new byte[count];
            Buffer.BlockCopy(buffer, offset, copy, 0, count);
            chunks.Writer.TryWrite(copy);
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
        {
            chunks.Writer.TryWrite(buffer.ToArray());
            return ValueTask.CompletedTask;
        }
    }

    sealed class DualExitMockEngine : IEngineProcess
    {
        readonly DualExitPipeStream stdinPipe = new();
        readonly DualExitPipeStream stdoutPipe = new();
        readonly CancellationTokenSource cts = new();
        readonly Task worker;
        int exited;

        public string? ReceivedProfileJson { get; private set; }
        public int ProcessId => Environment.ProcessId;
        public bool HasExited => Volatile.Read(ref exited) != 0;
        public int ExitCode => HasExited ? 0 : -1;
        public Stream StdinStream => stdinPipe;
        public StreamReader StdoutReader { get; }

        public DualExitMockEngine(string mode, Func<DualExitMockEngine, StreamReader, CancellationToken, Task> script)
        {
            StdoutReader = new StreamReader(stdoutPipe, Encoding.UTF8, false, 1024, leaveOpen: true);
            worker = Task.Run(async () =>
            {
                try
                {
                    using var reader = new StreamReader(stdinPipe, Encoding.UTF8, false, 1024, leaveOpen: true);
                    ReceivedProfileJson = await reader.ReadLineAsync(cts.Token);
                    await script(this, reader, cts.Token);
                }
                catch (OperationCanceledException) { }
                finally
                {
                    Volatile.Write(ref exited, 1);
                    stdoutPipe.Complete();
                }
            });
        }

        public void Emit(string line) => stdoutPipe.PushText(line + "\n");
        public Task DrainStderrAsync() => Task.CompletedTask;

        public async Task FinishAsync()
        {
            stdinPipe.Complete();
            try { await cts.CancelAsync(); } catch { }
            try { await worker.WaitAsync(TimeSpan.FromSeconds(2)); } catch { }
            Volatile.Write(ref exited, 1);
        }

        public void Dispose()
        {
            try { cts.Cancel(); } catch { }
            cts.Dispose();
        }
    }

    static async Task VerifyBrokerArgsDigestAndManagedDualExitAsync(string tempDir, Action<bool, string> check, Action<Action, string> refuse)
    {
        var token = Guid.NewGuid();
        int pid = Environment.ProcessId;
        var primaryId = Guid.NewGuid();
        var backupId = Guid.NewGuid();
        var secondaryId = Guid.NewGuid();

        var primary = MakeAnyTls("主出口", "198.51.100.51", 443, "p.example.org", "住宅纯净") with
        {
            BackupNodeId = backupId,
            AutoFailover = true,
            SecondaryNodeId = secondaryId,
            Apps = [new("chrome.exe", "web")],
            Sites = [new("chatgpt.com", "proxy", true)]
        };
        var backup = MakeWg("备用WG", "203.0.113.52", 51820);
        var secondary = MakeAnyTls("副出口", "198.51.100.53", 8443, "s.example.org", "高速常规");

        // 1. All 4 valid CLI arg shapes (5, 7, 8, 10) build & parse cleanly with ZERO secrets on CLI.
        string[] args5 = Session.BuildBrokerArgs(token, pid, primaryId, primary);
        string[] args7 = Session.BuildBrokerArgs(token, pid, primaryId, primary, backupId, backup);
        string[] args8 = Session.BuildBrokerArgs(token, pid, primaryId, primary, secondaryId: secondaryId, secondary: secondary);
        string[] args10 = Session.BuildBrokerArgs(token, pid, primaryId, primary, backupId, backup, secondaryId, secondary);

        check(args5.Length == 5 && args7.Length == 7 && args8.Length == 8 && args10.Length == 10,
              "v095 BuildBrokerArgs emits exact 5/7/8/10 arg counts");
        string joined10 = string.Join(" ", args10);
        check(!joined10.Contains(primary.Host, StringComparison.Ordinal) &&
              !joined10.Contains(secondary.Host, StringComparison.Ordinal) &&
              !joined10.Contains(secondary.TlsSni, StringComparison.OrdinalIgnoreCase) &&
              !joined10.Contains(secondary.TlsPskHex, StringComparison.OrdinalIgnoreCase) &&
              !joined10.Contains(backup.PrivateKey, StringComparison.Ordinal),
              "v095 Broker CLI args contain ZERO secrets/hosts/SNI/keys");

        check(Session.TryParseBrokerArgs(args5, out var p5) && p5 != null && p5.BackupId == null && p5.SecondaryId == null,
              "v095 TryParseBrokerArgs parses 5-arg primary-only");
        check(Session.TryParseBrokerArgs(args7, out var p7) && p7 != null && p7.BackupId == backupId && p7.SecondaryId == null,
              "v095 TryParseBrokerArgs parses 7-arg primary+backup");
        check(Session.TryParseBrokerArgs(args8, out var p8) && p8 != null && p8.BackupId == null && p8.SecondaryId == secondaryId && p8.SecondaryDigest == Session.Digest(secondary),
              "v095 TryParseBrokerArgs parses 8-arg primary+--secondary");
        check(Session.TryParseBrokerArgs(args10, out var p10) && p10 != null && p10.BackupId == backupId && p10.SecondaryId == secondaryId && p10.SecondaryDigest == Session.Digest(secondary),
              "v095 TryParseBrokerArgs parses 10-arg primary+backup+--secondary");

        // Invalid CLI shapes rejected.
        string[][] badArgs =
        [
            [.. args8[..7]],                                                              // 7 args with --secondary
            [.. args5, "--other", secondaryId.ToString("N"), Session.Digest(secondary)],  // wrong flag
            [.. args5, "--secondary", primaryId.ToString("N"), Session.Digest(secondary)],// secondary == primary
            [.. args5, "--secondary", Guid.Empty.ToString("N"), Session.Digest(secondary)],// empty secondary guid
            [.. args5, "--secondary", "not-a-guid", Session.Digest(secondary)],           // invalid guid
            [.. args5, "--secondary", secondaryId.ToString("N"), ""],                     // empty digest
            [.. args7, "--secondary", secondaryId.ToString("N")],                         // 9 args truncated
            [.. args10, "extra"]                                                          // 11 args
        ];
        foreach (var bad in badArgs)
            check(!Session.TryParseBrokerArgs(bad, out _), $"v095 TryParseBrokerArgs rejects malformed ({bad.Length} args)");

        // 2. TryLoadVerifiedBrokerNodes verifies secondary digest and detects stale/tampered secondary.
        var store = new Storage(Path.Combine(tempDir, "broker-store"));
        store.Save(primaryId, primary);
        store.Save(backupId, backup);
        store.Save(secondaryId, secondary);

        check(Session.TryLoadVerifiedBrokerNodes(p10!, store, out var lp, out var lb, out var ls, out var failCode) &&
              lp != null && lb != null && ls != null && failCode == "" &&
              ls.Host == secondary.Host && ls.ExitRoleLabel == "高速常规",
              "v095 TryLoadVerifiedBrokerNodes loads & verifies primary + backup + secondary");

        // Tamper / stale secondary digest -> returns CHANGED!
        var staleArgs = p8! with { SecondaryDigest = new string('0', 64) };
        check(!Session.TryLoadVerifiedBrokerNodes(staleArgs, store, out _, out _, out _, out var staleCode) &&
              staleCode == "CHANGED",
              "v095 TryLoadVerifiedBrokerNodes detects secondary digest mismatch -> CHANGED");

        // Non-AnyTLS secondary in storage rejected by CheckSecondary!
        var badSecId = Guid.NewGuid();
        store.Save(badSecId, MakeWg("非TLS副出口", "203.0.113.99", 51821));
        var badSecParsed = new Session.BrokerArgs(token, pid, primaryId, Session.Digest(primary), null, null, badSecId, Session.Digest(store.Load(badSecId)));
        refuse(() => Session.TryLoadVerifiedBrokerNodes(badSecParsed, store, out _, out _, out _, out _),
            "v095 TryLoadVerifiedBrokerNodes rejects non-AnyTLS secondary");

        // 3. Live NamedPipe BrokerInternalAsync sends "CHANGED" on secondary digest mismatch!
        {
            var pipeToken = Guid.NewGuid();
            string pipeName = "Xingzhou.Connect." + pipeToken.ToString("N");
            string[] mismatchCli =
            [
                "--broker",
                pipeToken.ToString("N"),
                Environment.ProcessId.ToString(CultureInfo.InvariantCulture),
                primaryId.ToString("N"),
                Session.Digest(primary),
                "--secondary",
                secondaryId.ToString("N"),
                new string('F', 64)
            ];
            var dummyEngine = new Engine(MakeDummyComponents(store, Path.Combine(tempDir, "broker-pkg")));

            using var serverPipe = new NamedPipeServerStream(
                pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly | PipeOptions.FirstPipeInstance);
            using var pipeCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var acceptTask = serverPipe.WaitForConnectionAsync(pipeCts.Token);
            var brokerTask = Session.BrokerInternalAsync(mismatchCli, store, dummyEngine, requireAdmin: false);
            await acceptTask;
            using var serverReader = new StreamReader(serverPipe, Encoding.UTF8, false, 1024, leaveOpen: true);
            string? brokerReply = await serverReader.ReadLineAsync(pipeCts.Token);
            int brokerExit = await brokerTask.WaitAsync(pipeCts.Token);
            check(brokerReply == "CHANGED" && brokerExit == 4,
                  "v095 Broker sends CHANGED and exits 4 on --secondary digest mismatch");
        }

        // 4. Managed runtime:
        //    - dual-exit initial launch receives Secondary
        //    - AutoFailover MUST NOT silently switch away from primary on consecutive TLS_FAILED!
        //    - runtime SITE secondary succeeds
        //    - hot RELOAD preserves Secondary
        //    - explicit manual SWITCH backup omits Secondary on WG
        //    - manual SWITCH primary restores Secondary on AnyTLS
        {
            var managedStore = new Storage(Path.Combine(tempDir, "managed-dual"));
            var dummyEngine = new Engine(MakeDummyComponents(managedStore, Path.Combine(tempDir, "managed-pkg")));
            var fakeNic = new Adapter("MockNIC", "198.51.100.5", 9, "mock-nic-1");
            var brokerIn = new DualExitPipeStream();
            var brokerOut = new DualExitPipeStream();
            var outReader = new StreamReader(brokerOut, Encoding.UTF8, false, 1024, leaveOpen: true);
            using var writer = new StreamWriter(brokerOut, new UTF8Encoding(false), 1024, leaveOpen: true) { AutoFlush = true };

            var capturedProfiles = new List<(string Mode, string Json)>();
            int probeCalls = 0;
            int spawnIndex = 0;
            var hooks = new EngineRuntimeHooks(
                Spawn: (mode, _, _) =>
                {
                    int idx = Interlocked.Increment(ref spawnIndex);
                    return new DualExitMockEngine(mode, async (p, reader, ct) =>
                    {
                        lock (capturedProfiles)
                            capturedProfiles.Add((mode, p.ReceivedProfileJson ?? ""));
                        p.Emit($"STARTED {mode}");
                        p.Emit($"HEALTH {mode} VERIFIED 22");
                        if (idx == 1)
                        {
                            // Emit 3 consecutive TLS_FAILED health signals; dual-exit MUST NOT auto-failover!
                            p.Emit($"HEALTH {mode} TLS_FAILED 0");
                            p.Emit($"HEALTH {mode} TLS_FAILED 0");
                            p.Emit($"HEALTH {mode} TLS_FAILED 0");
                            p.Emit($"HEALTH {mode} VERIFIED 21");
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
                Probe: (_, _, _) =>
                {
                    Interlocked.Increment(ref probeCalls);
                    return Task.FromResult(new ProbeResult("VERIFIED", 20, "ok"));
                },
                PickAdapters: (_, _) => (fakeNic, fakeNic),
                RequireSafeNetworkCheck: () => { },
                StartTimeout: TimeSpan.FromSeconds(3),
                ReceiptTimeout: TimeSpan.FromSeconds(3),
                EnableTelemetry: false);

            using var sessionCts = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            var runTask = dummyEngine.RunManagedCore(
                primary, backup, managedStore, writer, brokerIn, sessionCts.Token, hooks,
                primaryId, backupId, secondaryId, secondary);

            async Task<string> NextLine() => await outReader.ReadLineAsync(sessionCts.Token) ?? throw new EndOfStreamException();

            check((await NextLine()).Contains("SNAP STARTED primary tls"), "v095 dual-exit primary STARTED");
            check((await NextLine()).Contains("SNAP VERIFIED primary tls"), "v095 dual-exit primary VERIFIED");

            // Observe the 3 TLS_FAILED lines + recovery: all MUST stay on primary with 0 auto-failover probes!
            string fail1 = await NextLine();
            string fail2 = await NextLine();
            string fail3 = await NextLine();
            string recovered = await NextLine();
            check(fail1.StartsWith("SNAP TLS_FAILED primary tls", StringComparison.Ordinal) &&
                  fail2.StartsWith("SNAP TLS_FAILED primary tls", StringComparison.Ordinal) &&
                  fail3.StartsWith("SNAP TLS_FAILED primary tls", StringComparison.Ordinal) &&
                  recovered.StartsWith("SNAP VERIFIED primary tls", StringComparison.Ordinal) &&
                  Volatile.Read(ref probeCalls) == 0 &&
                  Volatile.Read(ref spawnIndex) == 1,
                  "v095 dual-exit suppresses silent AutoFailover on primary failures");

            // Runtime SITE with via="secondary" accepted & APPLIED!
            string siteTicket = Guid.NewGuid().ToString("N");
            brokerIn.PushText($"SITE {siteTicket} secondary youtube.com\n");
            check(await NextLine() == "APPLIED " + siteTicket, "v095 runtime SITE via=secondary APPLIED");

            // Hot policy RELOAD with new secondary site preserves live Secondary node!
            var reloadedPolicy = primary with
            {
                Sites = [new("chatgpt.com", "proxy", true), new("github.com", "secondary", true)]
            };
            string reloadTicket = Guid.NewGuid().ToString("N");
            brokerIn.PushText(Engine.EncodePolicyReloadCommand(reloadTicket, reloadedPolicy) + "\n");
            string? reloadedLine = null;
            for (int i = 0; i < 6; i++)
            {
                string l = await NextLine();
                if (l == "RELOADED " + reloadTicket) { reloadedLine = l; break; }
            }
            check(reloadedLine == "RELOADED " + reloadTicket, "v095 hot policy RELOAD with secondary rules succeeds");
            _ = await NextLine(); // SNAP VERIFIED primary tls

            // Explicit manual SWITCH to WG backup -> MUST omit Secondary!
            brokerIn.PushText("SWITCH backup\n");
            bool switchedBackup = false;
            for (int i = 0; i < 6; i++)
            {
                string l = await NextLine();
                if (l.StartsWith("SNAP VERIFIED backup wg", StringComparison.Ordinal)) { switchedBackup = true; break; }
            }
            check(switchedBackup, "v095 explicit manual SWITCH backup to WG succeeds");

            // Switch back to AnyTLS primary -> MUST restore Secondary!
            brokerIn.PushText("SWITCH primary\n");
            bool switchedPrimary = false;
            for (int i = 0; i < 6; i++)
            {
                string l = await NextLine();
                if (l.StartsWith("SNAP VERIFIED primary tls", StringComparison.Ordinal)) { switchedPrimary = true; break; }
            }
            check(switchedPrimary, "v095 SWITCH primary back to AnyTLS succeeds");

            brokerIn.Complete();
            await runTask.WaitAsync(TimeSpan.FromSeconds(3));

            check(capturedProfiles.Count == 4, $"v095 captured 4 engine launches (actual {capturedProfiles.Count})");
            using (var d0 = JsonDocument.Parse(capturedProfiles[0].Json))
                check(d0.RootElement.TryGetProperty("Secondary", out var s0) && s0.GetProperty("Host").GetString() == secondary.Host,
                      "v095 gen1 primary AnyTLS received Secondary");
            using (var d1 = JsonDocument.Parse(capturedProfiles[1].Json))
                check(d1.RootElement.TryGetProperty("Secondary", out var s1) && s1.GetProperty("Host").GetString() == secondary.Host &&
                      d1.RootElement.GetProperty("Sites").EnumerateArray().Any(x => x.GetProperty("Match").GetString() == "github.com" && x.GetProperty("Via").GetString() == "secondary"),
                      "v095 gen2 hot RELOAD AnyTLS preserved Secondary and applied secondary rule");
            using (var d2 = JsonDocument.Parse(capturedProfiles[2].Json))
                check(capturedProfiles[2].Mode == "wg" && !d2.RootElement.TryGetProperty("Secondary", out _),
                      "v095 gen3 WG backup omitted Secondary completely");
            using (var d3 = JsonDocument.Parse(capturedProfiles[3].Json))
                check(capturedProfiles[3].Mode == "tls" && d3.RootElement.TryGetProperty("Secondary", out var s3) && s3.GetProperty("Host").GetString() == secondary.Host,
                      "v095 gen4 return to AnyTLS primary restored Secondary");
        }
    }

    static void VerifyServerTargetStore(string tempDir, Action<bool, string> check, Action<Action, string> refuse)
    {
        var store = new Storage(Path.Combine(tempDir, "targets-store"));
        var targetStore = new ServerTargetStore(store);

        // Absent file returns empty array.
        check(targetStore.LoadAll().Length == 0, "v095 ServerTargetStore empty initially");

        string keyPath = Path.Combine(store.SshFolder, "id_ed25519");
        string khPath = Path.Combine(store.SshFolder, "known_hosts");

        var tokyo = new DeployTarget("198.51.100.10", 22, "root", keyPath, khPath, "tls", 443, "tokyo.example.org", "eth0");
        var la = new DeployTarget("203.0.113.20", 2222, "ubuntu", keyPath, khPath, "tls", 8443, "la.example.org", "auto");

        var after1 = targetStore.Upsert(tokyo, "东京纯净");
        check(after1.Length == 1 &&
              after1[0].Id == "198.51.100.10:22:tls" &&
              after1[0].Label == "东京纯净" &&
              after1[0].Sni == "tokyo.example.org" &&
              after1[0].WanDev == "eth0",
              "v095 ServerTargetStore Upsert creates normalized entry");

        // Vault file exists under ssh/targets.vault and is DPAPI-encrypted (no plaintext host/SNI/user).
        check(File.Exists(targetStore.VaultPath), "v095 targets.vault created in ssh folder");
        string rawVaultText = Encoding.UTF8.GetString(File.ReadAllBytes(targetStore.VaultPath));
        check(!rawVaultText.Contains("198.51.100.10", StringComparison.Ordinal) &&
              !rawVaultText.Contains("tokyo.example.org", StringComparison.OrdinalIgnoreCase) &&
              !rawVaultText.Contains("id_ed25519", StringComparison.OrdinalIgnoreCase),
              "v095 targets.vault is DPAPI-protected (zero plaintext)");

        // Upsert second server -> ordered most recent first.
        var after2 = targetStore.Upsert(la, "洛杉矶 9929");
        check(after2.Length == 2 && after2[0].Host == "203.0.113.20" && after2[1].Host == "198.51.100.10",
              "v095 ServerTargetStore orders by LastUsedUtc desc");

        // Upsert existing server with null/empty label -> deduplicates, preserves label, updates port & moves to top!
        var tokyoUpdated = tokyo with { Port = 8443, Sni = "tokyo2.example.org" };
        var after3 = targetStore.Upsert(tokyoUpdated, label: null);
        check(after3.Length == 2 &&
              after3[0].Id == "198.51.100.10:22:tls" &&
              after3[0].Label == "东京纯净" &&
              after3[0].Port == 8443 &&
              after3[0].Sni == "tokyo2.example.org",
              "v095 ServerTargetStore Upsert deduplicates, preserves label when null, and promotes to top");

        // Reload from disk round-trip matches exactly.
        var reloaded = targetStore.LoadAll();
        check(reloaded.SequenceEqual(after3), "v095 ServerTargetStore LoadAll exact DPAPI round-trip");

        // Remove by id (case-insensitive) and ignore missing id.
        var afterRemoveMissing = targetStore.Remove("nonexistent:22:tls");
        check(afterRemoveMissing.Length == 2, "v095 ServerTargetStore Remove unknown id is no-op");
        var afterRemove = targetStore.Remove("203.0.113.20:2222:TLS");
        check(afterRemove.Length == 1 && afterRemove[0].Id == "198.51.100.10:22:tls",
              "v095 ServerTargetStore Remove deletes target");

        // Validation rejections: control chars, label > 40, private key text in path, invalid host/port.
        refuse(() => targetStore.Upsert(tokyo, "bad\nlabel"), "v095 ServerTargetStore rejects control char in label");
        refuse(() => targetStore.Upsert(tokyo, new string('A', 41)), "v095 ServerTargetStore rejects >40 char label");
        refuse(() => targetStore.Upsert(tokyo with { Identity = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc" }, "ok"),
            "v095 ServerTargetStore rejects PEM key content in IdentityPath");
        refuse(() => targetStore.Upsert(tokyo with { Host = "127.0.0.1" }, "ok"),
            "v095 ServerTargetStore rejects loopback host");

        // Max 32 cap: insert 35 distinct servers -> keeps newest 32, evicts oldest 3!
        var capStore = new ServerTargetStore(new Storage(Path.Combine(tempDir, "targets-cap")));
        for (int i = 1; i <= 35; i++)
        {
            var t = new DeployTarget($"198.51.100.{i}", 22, "root", keyPath, khPath, "tls", 443, $"n{i}.example.org");
            capStore.Upsert(t, $"节点-{i:D2}");
        }
        var capped = capStore.LoadAll();
        check(capped.Length == ServerTargetStore.MaxTargets &&
              capped[0].Host == "198.51.100.35" &&
              capped[^1].Host == "198.51.100.4" &&
              !capped.Any(x => x.Host is "198.51.100.1" or "198.51.100.2" or "198.51.100.3"),
              "v095 ServerTargetStore enforces max 32 cap evicting oldest");

        // StorageCleaner MUST NEVER touch ssh/targets.vault!
        var parts = MakeDummyComponents(store, Path.Combine(tempDir, "cleaner-pkg"));
        var scan = StorageCleaner.Scan(store, parts, minStagingAge: TimeSpan.Zero);
        check(!scan.Items.Any(i => i.Name.Contains("targets.vault", StringComparison.OrdinalIgnoreCase)),
              "v095 StorageCleaner.Scan ignores ssh/targets.vault");
        _ = StorageCleaner.Clean(store, parts, minStagingAge: TimeSpan.Zero);
        check(File.Exists(targetStore.VaultPath) && targetStore.LoadAll().Length == 1,
              "v095 StorageCleaner.Clean leaves ssh/targets.vault completely untouched");
    }
}
