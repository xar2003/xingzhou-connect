using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xingzhou;

static class CoreV041Tests
{
    static string SecretB64() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
    static string Hex64Upper() => Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    static string Hex64Lower() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));

    static Node MakeWg(string name = "WG 节点", string host = "203.0.113.41", int port = 51820) => new()
    {
        Name = name,
        Protocol = Protocol.WireGuard,
        Host = host,
        Port = port,
        Address = "10.99.0.2",
        DNS = "1.1.1.1",
        SecondaryDNS = "1.0.0.1",
        PrivateKey = SecretB64(),
        PublicKey = SecretB64(),
        PresharedKey = SecretB64()
    };

    static Node MakeAnyTls(string name = "AnyTLS 节点", string host = "198.51.100.41", int port = 443) => new()
    {
        Name = name,
        Protocol = Protocol.AnyTls,
        Host = host,
        Port = port,
        DNS = "1.1.1.1",
        TlsSni = "secret-sni.example.org",
        TlsCertSha256 = Hex64Upper(),
        TlsPskHex = Hex64Lower(),
        TlsMinIdle = 3,
        TlsMaxIdle = 8,
        TlsIdleTimeoutSec = 90,
        TlsPaddingMin = 16,
        TlsPaddingMax = 256,
        TlsMinServerRev = "1.8.0-M1"
    };

    static string DummyOpenSshKey() =>
        "-----BEGIN " + "OPENSSH PRIVATE KEY-----\n" + new string('B', 140) + "\n-----END " + "OPENSSH PRIVATE KEY-----";

    static Node MakeTcp(string name = "TCP 节点", string host = "192.0.2.41", int port = 2222) => new()
    {
        Name = name,
        Protocol = Protocol.Tcp,
        Host = host,
        Port = port,
        User = "relayops",
        HostKey = "ssh-ed25519 " + new string('A', 68),
        SSHKey = DummyOpenSshKey(),
        TcpConfirmed = true
    };

    public static async Task Verify(Action<bool, string> check, Action<Action, string> refuse)
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "xingzhou-v041-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            VerifyRulesBundleRoundTripAndZeroSecrets(check, refuse);
            VerifyRulesFileRoundTripAndSafety(tempDir, check);
            VerifyRulesBundleApplyAndCaps(check);
            VerifyRulesBundleStrictRejections(check);
            VerifyHandleLeakRegression(tempDir, check);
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

    static void RefuseNoLeak(Action<bool, string> check, Action action, string title, params string[] forbidden)
    {
        try
        {
            action();
            throw new Exception("Not rejected: " + title);
        }
        catch (InputError ex)
        {
            foreach (string token in forbidden)
            {
                if (!string.IsNullOrEmpty(token))
                    check(!ex.Message.Contains(token, StringComparison.OrdinalIgnoreCase), title + " (no leak)");
            }
            check(true, title);
        }
    }

    static void VerifyRulesBundleRoundTripAndZeroSecrets(Action<bool, string> check, Action<Action, string> refuse)
    {
        check(Import.RulesBundleSchema == "xingzhou-rules/v1", "v041 RulesBundleSchema == xingzhou-rules/v1");
        check(Import.MaxRulesBundleBytes == 256 * 1024, "v041 MaxRulesBundleBytes == 256 KiB");

        Rule[] apps =
        [
            new("WeChat.exe", "direct"),
            new("msedge.exe", "web"),
            new("devcli.exe", "proxy"),
            new("telemetry.exe", "deny")
        ];
        Rule[] sites =
        [
            new("openai.com", "proxy", true),
            new("docs.example.org", "direct", false),
            new("ads.example.net", "deny", true)
        ];

        var wg = MakeWg() with { Default = "direct", AskBrowser = false, Apps = apps, Sites = sites };
        var tls = MakeAnyTls() with { Default = "proxy", AskBrowser = true, Apps = apps, Sites = sites };
        var tcp = MakeTcp() with { Default = "proxy", AskBrowser = false, Apps = apps, Sites = sites };

        foreach (var node in new[] { wg, tls, tcp })
        {
            string json = Import.ExportRulesJson(node);
            check(!string.IsNullOrWhiteSpace(json), $"v041 ExportRulesJson produces non-empty JSON ({node.Mode})");

            // Structural check: closed top-level and item keys only.
            using (var doc = JsonDocument.Parse(json))
            {
                var root = doc.RootElement;
                var keys = root.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).ToArray();
                check(keys.SequenceEqual(["apps", "ask_browser", "default", "schema", "sites"]),
                      $"v041 ExportRulesJson has exact 5 top-level keys ({node.Mode})");
                check(root.GetProperty("schema").GetString() == Import.RulesBundleSchema,
                      $"v041 ExportRulesJson schema == xingzhou-rules/v1 ({node.Mode})");

                foreach (var appEl in root.GetProperty("apps").EnumerateArray())
                {
                    var appKeys = appEl.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).ToArray();
                    check(appKeys.SequenceEqual(["match", "via"]), $"v041 ExportRulesJson app item has only match/via ({node.Mode})");
                }
                foreach (var siteEl in root.GetProperty("sites").EnumerateArray())
                {
                    var siteKeys = siteEl.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).ToArray();
                    check(siteKeys.SequenceEqual(["match", "suffix", "via"]), $"v041 ExportRulesJson site item has only match/via/suffix ({node.Mode})");
                }
            }

            // Zero secret/host/port/key/path leakage check.
            string[] secrets =
            [
                node.Name, node.Host, node.Port.ToString(), node.Address, node.DNS, node.SecondaryDNS,
                node.PrivateKey, node.PublicKey, node.PresharedKey,
                node.TlsSni, node.TlsCertSha256, node.TlsPskHex,
                node.User, node.HostKey, node.SSHKey, "OPENSSH PRIVATE KEY", ":\\"
            ];
            foreach (string s in secrets)
            {
                if (!string.IsNullOrEmpty(s))
                    check(!json.Contains(s, StringComparison.OrdinalIgnoreCase), $"v041 ExportRulesJson zero leak ({node.Mode})");
            }

            // Round-trip parse.
            var parsed = Import.ParseRulesJson(json);
            check(parsed.Default == node.Default &&
                  parsed.AskBrowser == node.AskBrowser &&
                  parsed.Apps.SequenceEqual(node.Apps) &&
                  parsed.Sites.SequenceEqual(node.Sites),
                  $"v041 ExportRulesJson -> ParseRulesJson exact round-trip ({node.Mode})");
        }

        // ExportRulesJson validates rules first.
        refuse(() => Import.ExportRulesJson(wg with { Default = "invalid" }), "v041 ExportRulesJson rejects invalid default");
        refuse(() => Import.ExportRulesJson(wg with { Sites = [new("bad.example.org", "web", false)] }), "v041 ExportRulesJson rejects web on site");
    }

    static void VerifyRulesFileRoundTripAndSafety(string tempDir, Action<bool, string> check)
    {
        var node = MakeAnyTls() with
        {
            Default = "direct",
            AskBrowser = false,
            Apps = [new("WeChat.exe", "direct"), new("msedge.exe", "web"), new("notepad++.exe", "proxy")],
            Sites = [new("chatgpt.com", "proxy", true), new("local.example.org", "direct", false)]
        };

        string outPath = Path.Combine(tempDir, "nested", "xingzhou-rules.json");
        Import.ExportRulesFile(outPath, node);
        check(File.Exists(outPath), "v041 ExportRulesFile creates file and missing parent directory");

        byte[] raw = File.ReadAllBytes(outPath);
        check(!(raw.Length >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF),
              "v041 ExportRulesFile writes UTF-8 without BOM");

        var roundTripped = Import.ReadRulesFile(outPath);
        check(roundTripped.Default == "direct" &&
              !roundTripped.AskBrowser &&
              roundTripped.Apps.SequenceEqual(node.Apps) &&
              roundTripped.Sites.SequenceEqual(node.Sites),
              "v041 ExportRulesFile -> ReadRulesFile round-trip");

        // ReadRulesFile tolerates UTF-8 BOM cleanly.
        string bomPath = Path.Combine(tempDir, "bom-rules.json");
        File.WriteAllBytes(bomPath, [0xEF, 0xBB, 0xBF, .. raw]);
        var fromBom = Import.ReadRulesFile(bomPath);
        check(fromBom.Apps.SequenceEqual(node.Apps) && fromBom.Sites.SequenceEqual(node.Sites),
              "v041 ReadRulesFile accepts UTF-8 BOM");

        // Invalid UTF-8 bytes rejected without leaking path.
        string badUtf8Path = Path.Combine(tempDir, "secret-invalid-utf8.json");
        File.WriteAllBytes(badUtf8Path, [0xFF, 0xFE, 0x80, 0x81, 0x7B, 0x7D]);
        RefuseNoLeak(check, () => Import.ReadRulesFile(badUtf8Path),
            "v041 ReadRulesFile rejects invalid UTF-8 without leaking path", "secret-invalid-utf8.json", tempDir);

        // Missing file rejected without leaking path.
        string missingPath = Path.Combine(tempDir, "missing-secret-bundle.json");
        RefuseNoLeak(check, () => Import.ReadRulesFile(missingPath),
            "v041 ReadRulesFile missing file does not leak path", "missing-secret-bundle.json", tempDir);

        // UNC, ADS, and directory paths rejected cleanly without leaking path.
        RefuseNoLeak(check, () => Import.ExportRulesFile(@"\\server-secret\share\rules-export.json", node),
            "v041 ExportRulesFile rejects UNC path", "server-secret", "rules-export.json");
        RefuseNoLeak(check, () => Import.ExportRulesFile(outPath + ":hiddenstream", node),
            "v041 ExportRulesFile rejects ADS path", "hiddenstream", tempDir);
        RefuseNoLeak(check, () => Import.ExportRulesFile(tempDir, node),
            "v041 ExportRulesFile rejects directory path", tempDir);
        RefuseNoLeak(check, () => Import.ReadRulesFile(@"\\server-secret\share\rules-import.json"),
            "v041 ReadRulesFile rejects UNC path", "server-secret", "rules-import.json");
    }

    static void VerifyRulesBundleApplyAndCaps(Action<bool, string> check)
    {
        // Optional fields default cleanly and case-insensitive duplicates keep first occurrence.
        var minimal = Import.ParseRulesJson("""{"schema":"xingzhou-rules/v1","default":"direct"}""");
        check(minimal.Default == "direct" && minimal.AskBrowser && minimal.Apps.Length == 0 && minimal.Sites.Length == 0,
              "v041 ParseRulesJson defaults ask_browser=true and empty apps/sites");

        var deduped = Import.ParseRulesJson("""
        {
          "schema": "xingzhou-rules/v1",
          "default": "proxy",
          "ask_browser": false,
          "apps": [
            { "match": "WeChat.exe", "via": "direct" },
            { "match": "WECHAT.EXE", "via": "proxy" },
            { "match": "msedge.exe", "via": "web" }
          ],
          "sites": [
            { "match": "OpenAI.COM.", "via": "proxy", "suffix": true },
            { "match": "openai.com", "via": "direct", "suffix": false },
            { "match": "docs.example.org", "via": "direct" }
          ]
        }
        """);
        check(deduped.Apps.Length == 2 &&
              deduped.Apps[0] == new Rule("WeChat.exe", "direct", false) &&
              deduped.Apps[1] == new Rule("msedge.exe", "web", false),
              "v041 ParseRulesJson deduplicates apps case-insensitively keeping first");
        check(deduped.Sites.Length == 2 &&
              deduped.Sites[0] == new Rule("openai.com", "proxy", true) &&
              deduped.Sites[1] == new Rule("docs.example.org", "direct", false),
              "v041 ParseRulesJson normalizes and deduplicates sites keeping first with suffix default false");

        // Replace vs Merge behavior.
        var baseNode = MakeWg() with
        {
            Default = "direct",
            AskBrowser = true,
            Apps = [new("existing.exe", "deny"), new("wechat.exe", "proxy")],
            Sites = [new("keep.example.org", "direct", true), new("openai.com", "deny", false)]
        };

        var replaced = Import.ApplyRulesBundle(baseNode, deduped, replace: true);
        Validation.Check(replaced);
        check(replaced.Default == "proxy" &&
              !replaced.AskBrowser &&
              replaced.Host == baseNode.Host &&
              replaced.PrivateKey == baseNode.PrivateKey &&
              replaced.Apps.SequenceEqual(deduped.Apps) &&
              replaced.Sites.SequenceEqual(deduped.Sites),
              "v041 ApplyRulesBundle(replace:true) replaces policy and preserves transport");

        var merged = Import.ApplyRulesBundle(baseNode, deduped, replace: false);
        Validation.Check(merged);
        check(merged.Default == "direct" &&
              merged.AskBrowser &&
              merged.Apps.Length == 3 &&
              merged.Apps.Single(a => a.Match.Equals("wechat.exe", StringComparison.OrdinalIgnoreCase)).Via == "proxy" &&
              merged.Apps.Any(a => a.Match == "existing.exe" && a.Via == "deny") &&
              merged.Apps.Any(a => a.Match == "msedge.exe" && a.Via == "web") &&
              merged.Sites.Length == 3 &&
              merged.Sites.Single(s => s.Match == "openai.com") == new Rule("openai.com", "deny", false) &&
              merged.Sites.Any(s => s.Match == "keep.example.org") &&
              merged.Sites.Any(s => s.Match == "docs.example.org"),
              "v041 ApplyRulesBundle(replace:false) merges non-duplicates without overwriting Default/AskBrowser/existing rules");

        // Exact 256 apps / 512 sites accepted by ParseRulesJson.
        var maxApps = Enumerable.Range(0, 256).Select(i => new Rule($"app{i}.exe", "direct")).ToArray();
        var maxSites = Enumerable.Range(0, 512).Select(i => new Rule($"s{i}.example.org", "proxy", i % 2 == 0)).ToArray();
        string maxJson = Import.ExportRulesJson(baseNode with { Apps = maxApps, Sites = maxSites });
        var parsedMax = Import.ParseRulesJson(maxJson);
        check(parsedMax.Apps.Length == 256 && parsedMax.Sites.Length == 512,
              "v041 ParseRulesJson accepts exact 256 apps and 512 sites");

        // Merge caps cleanly at 256 / 512.
        var nearCap = baseNode with
        {
            Apps = Enumerable.Range(0, 255).Select(i => new Rule($"base{i}.exe", "direct")).ToArray(),
            Sites = Enumerable.Range(0, 511).Select(i => new Rule($"b{i}.example.org", "direct")).ToArray()
        };
        var cappedMerge = Import.ApplyRulesBundle(nearCap, deduped, replace: false);
        Validation.Check(cappedMerge);
        check(cappedMerge.Apps.Length == 256 && cappedMerge.Sites.Length == 512,
              "v041 ApplyRulesBundle(replace:false) respects 256/512 caps");

        // Replace caps cleanly at 256 / 512 even for oversized synthetic RulesBundle.
        var overBundle = new RulesBundle(
            "proxy",
            true,
            Enumerable.Range(0, 260).Select(i => new Rule($"syn{i}.exe", "direct")).ToArray(),
            Enumerable.Range(0, 520).Select(i => new Rule($"syn{i}.example.org", "proxy")).ToArray());
        var cappedReplace = Import.ApplyRulesBundle(baseNode, overBundle, replace: true);
        Validation.Check(cappedReplace);
        check(cappedReplace.Apps.Length == 256 && cappedReplace.Sites.Length == 512,
              "v041 ApplyRulesBundle(replace:true) respects 256/512 caps");

        // ParseRulesJson rejects > 256 apps or > 512 sites without leaking names.
        string apps257 = string.Join(",", Enumerable.Range(0, 257).Select(i => $"{{\"match\":\"secretapp{i}.exe\",\"via\":\"direct\"}}"));
        RefuseNoLeak(check, () => Import.ParseRulesJson($"{{\"schema\":\"xingzhou-rules/v1\",\"default\":\"proxy\",\"apps\":[{apps257}]}}"),
            "v041 ParseRulesJson rejects 257 apps", "secretapp0.exe", "secretapp256.exe");

        string sites513 = string.Join(",", Enumerable.Range(0, 513).Select(i => $"{{\"match\":\"secret{i}.example.org\",\"via\":\"proxy\"}}"));
        RefuseNoLeak(check, () => Import.ParseRulesJson($"{{\"schema\":\"xingzhou-rules/v1\",\"default\":\"proxy\",\"sites\":[{sites513}]}}"),
            "v041 ParseRulesJson rejects 513 sites", "secret0.example.org", "secret512.example.org");
    }

    static void VerifyRulesBundleStrictRejections(Action<bool, string> check)
    {
        // Legacy personal-edition rules.json MUST be rejected cleanly with zero leak.
        string legacyPersonal = """
        {
          "Version": 1,
          "Default": "Tokyo",
          "AskEdge": false,
          "Apps": [{ "Label": "Chat", "Match": ["SecretApp.exe"], "Via": "Direct", "Enabled": true }],
          "Sites": [{ "Host": "legacy-secret.example.org", "Via": "Tokyo", "Subdomains": true, "Enabled": true }]
        }
        """;
        RefuseNoLeak(check, () => Import.ParseRulesJson(legacyPersonal),
            "v041 ParseRulesJson rejects legacy personal rules.json", "Tokyo", "AskEdge", "SecretApp.exe", "legacy-secret.example.org");

        // Wrong or missing schema.
        RefuseNoLeak(check, () => Import.ParseRulesJson("""{"schema":"xingzhou-rules/v2","default":"proxy"}"""),
            "v041 ParseRulesJson rejects wrong schema", "xingzhou-rules/v2");
        RefuseNoLeak(check, () => Import.ParseRulesJson("""{"default":"proxy","apps":[],"sites":[]}"""),
            "v041 ParseRulesJson rejects missing schema");

        // Unknown keys at root, app, and site levels.
        RefuseNoLeak(check, () => Import.ParseRulesJson("""{"schema":"xingzhou-rules/v1","default":"proxy","host":"203.0.113.99","apps":[],"sites":[]}"""),
            "v041 ParseRulesJson rejects unknown root key", "203.0.113.99", "host");
        RefuseNoLeak(check, () => Import.ParseRulesJson("""{"schema":"xingzhou-rules/v1","default":"proxy","apps":[{"match":"SecretApp.exe","via":"direct","extra_field":"leaked"}],"sites":[]}"""),
            "v041 ParseRulesJson rejects unknown app item key", "SecretApp.exe", "extra_field", "leaked");
        RefuseNoLeak(check, () => Import.ParseRulesJson("""{"schema":"xingzhou-rules/v1","default":"proxy","apps":[],"sites":[{"match":"secret-site.example.org","via":"proxy","suffix":true,"extra_field":"leaked"}]}"""),
            "v041 ParseRulesJson rejects unknown site item key", "secret-site.example.org", "extra_field", "leaked");

        // Duplicate keys.
        RefuseNoLeak(check, () => Import.ParseRulesJson("""{"schema":"xingzhou-rules/v1","default":"proxy","default":"direct"}"""),
            "v041 ParseRulesJson rejects duplicate root key");

        // Invalid default / ask_browser / via / match / suffix.
        RefuseNoLeak(check, () => Import.ParseRulesJson("""{"schema":"xingzhou-rules/v1","default":"tokyo"}"""),
            "v041 ParseRulesJson rejects tokyo default", "tokyo");
        RefuseNoLeak(check, () => Import.ParseRulesJson("""{"schema":"xingzhou-rules/v1","default":"web"}"""),
            "v041 ParseRulesJson rejects web default", "web");
        RefuseNoLeak(check, () => Import.ParseRulesJson("""{"schema":"xingzhou-rules/v1","default":"proxy","ask_browser":"true"}"""),
            "v041 ParseRulesJson rejects non-bool ask_browser");
        RefuseNoLeak(check, () => Import.ParseRulesJson("""{"schema":"xingzhou-rules/v1","default":"proxy","apps":[{"match":"secret.exe","via":"tokyo"}]}"""),
            "v041 ParseRulesJson rejects bad app via", "secret.exe", "tokyo");
        RefuseNoLeak(check, () => Import.ParseRulesJson("""{"schema":"xingzhou-rules/v1","default":"proxy","apps":[{"match":"C:\\Apps\\secret.exe","via":"direct"}]}"""),
            "v041 ParseRulesJson rejects full path in app match", "secret.exe", "C:\\Apps");
        RefuseNoLeak(check, () => Import.ParseRulesJson("""{"schema":"xingzhou-rules/v1","default":"proxy","apps":[{"match":"not_an_exe_secret","via":"direct"}]}"""),
            "v041 ParseRulesJson rejects non-exe app match", "not_an_exe_secret");
        RefuseNoLeak(check, () => Import.ParseRulesJson("""{"schema":"xingzhou-rules/v1","default":"proxy","sites":[{"match":"web-secret.example.org","via":"web"}]}"""),
            "v041 ParseRulesJson rejects web via on site", "web-secret.example.org");
        RefuseNoLeak(check, () => Import.ParseRulesJson("""{"schema":"xingzhou-rules/v1","default":"proxy","sites":[{"match":"tokyo-secret.example.org","via":"tokyo"}]}"""),
            "v041 ParseRulesJson rejects tokyo via on site", "tokyo-secret.example.org", "tokyo");
        RefuseNoLeak(check, () => Import.ParseRulesJson("""{"schema":"xingzhou-rules/v1","default":"proxy","sites":[{"match":"bad_secret_host.invalid!","via":"proxy"}]}"""),
            "v041 ParseRulesJson rejects invalid site domain", "bad_secret_host");
        RefuseNoLeak(check, () => Import.ParseRulesJson("""{"schema":"xingzhou-rules/v1","default":"proxy","sites":[{"match":"ok.example.org","via":"proxy","suffix":"yes"}]}"""),
            "v041 ParseRulesJson rejects non-bool site suffix", "ok.example.org", "yes");

        // Size limit, malformed JSON, comments, trailing commas, NUL, non-object root.
        RefuseNoLeak(check, () => Import.ParseRulesJson("{\"schema\":\"xingzhou-rules/v1\",\"default\":\"proxy\"}" + new string(' ', Import.MaxRulesBundleBytes + 16)),
            "v041 ParseRulesJson rejects > 256 KiB");
        RefuseNoLeak(check, () => Import.ParseRulesJson("{not valid json secret-malformed.example.org"),
            "v041 ParseRulesJson rejects malformed JSON", "secret-malformed.example.org");
        RefuseNoLeak(check, () => Import.ParseRulesJson("/* comment */ {\"schema\":\"xingzhou-rules/v1\",\"default\":\"proxy\"}"),
            "v041 ParseRulesJson rejects JSON comments");
        RefuseNoLeak(check, () => Import.ParseRulesJson("""{"schema":"xingzhou-rules/v1","default":"proxy",}"""),
            "v041 ParseRulesJson rejects trailing comma");
        RefuseNoLeak(check, () => Import.ParseRulesJson("{\"schema\":\"xingzhou-rules/v1\",\"default\":\"proxy\"}\0"),
            "v041 ParseRulesJson rejects NUL character");
        RefuseNoLeak(check, () => Import.ParseRulesJson("[]"),
            "v041 ParseRulesJson rejects non-object root");
        RefuseNoLeak(check, () => Import.ParseRulesJson("   "),
            "v041 ParseRulesJson rejects whitespace-only text");
    }

    static void VerifyHandleLeakRegression(string tempDir, Action<bool, string> check)
    {
        var store = new Storage(Path.Combine(tempDir, "handle-regression"));
        var journal = new HealthJournal(store);
        string logsDir = store.LogsFolder;

        // Warm up caches, ACLs, mutex path, and static initializers.
        for (int i = 0; i < 5; i++)
        {
            Storage.Protect(logsDir);
            journal.Record("health", "primary", "tls", "VERIFIED", 42);
            _ = Session.Admin;
        }

        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();

        using var proc = Process.GetCurrentProcess();
        proc.Refresh();
        int beforeHandles = proc.HandleCount;

        // Run 200 iterations WITHOUT invoking GC; prior Win32 token leaks grew by >3,000 handles here.
        for (int i = 0; i < 200; i++)
        {
            Storage.Protect(logsDir);
            journal.Record("health", "primary", "tls", "VERIFIED", 42);
            _ = Session.Admin;
        }

        proc.Refresh();
        int afterHandles = proc.HandleCount;
        int growth = afterHandles - beforeHandles;

        check(growth < 40, $"v041 Win32 handle leak regression: 200 iterations handle growth={growth} (< 40, before={beforeHandles}, after={afterHandles})");
    }
}
