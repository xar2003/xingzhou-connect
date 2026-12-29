using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xingzhou;

static class CoreV080Tests
{
    static string HexUpper32() => Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    static string HexLower32() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
    static string HexLower16() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
    static string SecretB64() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    static string ToBase64UrlNoPad(byte[] data) =>
        Convert.ToBase64String(data).Replace('+', '-').Replace('/', '_').TrimEnd('=');

    static byte[] MakeSyntheticElf(string arch, byte tag)
    {
        byte[] elf = new byte[1 << 20];
        new byte[] { 127, 69, 76, 70, 2, 1 }.CopyTo(elf, 0);
        elf[18] = arch == "arm64" ? (byte)183 : (byte)62;
        elf[64] = tag;
        elf[65] = (byte)(tag ^ 0x80);
        return elf;
    }

    static Components MakeDummyComponents(string dir, out Dictionary<string, string> hashes)
    {
        string pkgDir = Path.Combine(dir, "pkg");
        Directory.CreateDirectory(pkgDir);
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        var infos = new List<EngineInfo>();
        foreach (string m in new[] { "awg", "tcp", "tls", "wg" })
        {
            string h = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            string zh = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            map[m] = h;
            infos.Add(new EngineInfo(m, 1024, h, zh));
        }
        hashes = map;
        File.WriteAllText(Path.Combine(pkgDir, "catalog.json"), JsonSerializer.Serialize(infos));
        return new Components(new Storage(Path.Combine(dir, "comp")), n => File.OpenRead(Path.Combine(pkgDir, n)));
    }

    static (string IdPath, string KnownHostsPath) CreateDummySshFiles(string tempDir)
    {
        string idPath = Path.Combine(tempDir, "deploy_key");
        string khPath = Path.Combine(tempDir, "known_hosts");
        if (!File.Exists(idPath)) File.WriteAllText(idPath, "placeholder-key");
        if (!File.Exists(khPath)) File.WriteAllText(khPath, "placeholder-known-hosts");
        return (idPath, khPath);
    }

    static Node MakeAnyTls(
        string name = "东京 AnyTLS",
        string host = "203.0.113.20",
        int port = 443,
        string sni = "edge.example.org") => new()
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
        TlsMinServerRev = XingzhouContract.DefaultMinServerRev
    };

    public static async Task Verify(Action<bool, string> check, Action<Action, string> refuse)
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "xingzhou-v080-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            VerifyVersionContract(check);
            VerifyShareUri(check, refuse);
            VerifySubUriAndMasking(check, refuse);
            await VerifyPayloadMergeAndFetch(tempDir, check, refuse);
            VerifyStorageAndDiagnosticZeroLeak(tempDir, check, refuse);
            VerifyStorageCleaner(tempDir, check);
            await VerifyDeploymentAndServerLink(tempDir, check, refuse);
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
        check(XingzhouContract.ClientVersion == "0.9.0", "v080 XingzhouContract.ClientVersion == 0.9.0");
        check(DiagnosticReport.ClientVersion == "0.9.0", "v080 DiagnosticReport.ClientVersion == 0.9.0");
    }

    static void VerifyShareUri(Action<bool, string> check, Action<Action, string> refuse)
    {
        // Default pool/padding parameters omitted from URI.
        var defaultNode = MakeAnyTls("东京 · 主节点");
        string shareUri = Subscription.BuildShareUri(defaultNode);
        check(Subscription.IsShareUri(shareUri) && !Subscription.IsSubUri(shareUri) && Subscription.IsSupportedUri(shareUri),
              "v080 BuildShareUri emits recognizable share URI");
        check(!shareUri.Contains("&mi=", StringComparison.Ordinal) && !shareUri.Contains("&px=", StringComparison.Ordinal),
              "v080 BuildShareUri omits default pool/padding params");
        check(Subscription.MaskUri(shareUri).Contains("&k=***", StringComparison.Ordinal) &&
              !Subscription.MaskUri(shareUri).Contains(ToBase64UrlNoPad(Convert.FromHexString(defaultNode.TlsPskHex)), StringComparison.Ordinal),
              "v080 MaskUri redacts share key k");

        var parsedDefault = Subscription.ParseShareUri(shareUri);
        check(parsedDefault.Protocol == Protocol.AnyTls &&
              parsedDefault.Name == defaultNode.Name &&
              parsedDefault.Host == defaultNode.Host &&
              parsedDefault.Port == defaultNode.Port &&
              parsedDefault.TlsSni == defaultNode.TlsSni &&
              parsedDefault.TlsCertSha256 == defaultNode.TlsCertSha256 &&
              parsedDefault.TlsPskHex == defaultNode.TlsPskHex &&
              parsedDefault.TlsMinIdle == 3 &&
              parsedDefault.TlsMaxIdle == 8 &&
              parsedDefault.TlsIdleTimeoutSec == 90 &&
              parsedDefault.TlsPaddingMin == 16 &&
              parsedDefault.TlsPaddingMax == 256,
              "v080 ParseShareUri round-trips default AnyTLS node");

        // Non-default pool/padding parameters preserved.
        var customPool = defaultNode with
        {
            TlsMinIdle = 2,
            TlsMaxIdle = 12,
            TlsIdleTimeoutSec = 120,
            TlsPaddingMin = 32,
            TlsPaddingMax = 512,
            TlsCertSha256 = defaultNode.TlsCertSha256.ToUpperInvariant()
        };
        string customUri = Subscription.BuildShareUri(customPool);
        check(customUri.Contains("&mi=2&ma=12&it=120&pn=32&px=512", StringComparison.Ordinal),
              "v080 BuildShareUri includes non-default pool/padding params");
        var parsedCustom = Subscription.ParseShareUri(customUri);
        check(parsedCustom.TlsMinIdle == 2 && parsedCustom.TlsMaxIdle == 12 &&
              parsedCustom.TlsIdleTimeoutSec == 120 && parsedCustom.TlsPaddingMin == 32 &&
              parsedCustom.TlsPaddingMax == 512,
              "v080 ParseShareUri round-trips non-default pool/padding params");

        // Missing n defaults to "AnyTLS 分享节点"; >40 char n is clamped.
        string noName = shareUri[..shareUri.IndexOf("&n=", StringComparison.Ordinal)];
        check(Subscription.ParseShareUri(noName).Name == "AnyTLS 分享节点",
              "v080 ParseShareUri defaults missing name");
        string longName = noName + "&n=" + Uri.EscapeDataString(new string('测', 50));
        check(Subscription.ParseShareUri(longName).Name.Length == 40,
              "v080 ParseShareUri clamps oversized name to 40 chars");

        // Reject WG node for BuildShareUri.
        var wg = new Node
        {
            Name = "WG", Protocol = Protocol.WireGuard, Host = "203.0.113.10", Port = 51820,
            Address = "10.99.0.2", DNS = "1.1.1.1", PrivateKey = SecretB64(), PublicKey = SecretB64()
        };
        refuse(() => Subscription.BuildShareUri(wg), "v080 BuildShareUri rejects WireGuard node");

        // Negative cases for ParseShareUri.
        string goodFp = HexUpper32();
        string goodKey = ToBase64UrlNoPad(RandomNumberGenerator.GetBytes(32));
        string zeroKey = ToBase64UrlNoPad(new byte[32]);
        foreach (string bad in new[]
        {
            "",
            $"http://tls?v=1&h=203.0.113.10&p=443&sni=edge.example.org&fp={goodFp}&k={goodKey}",
            $"xingzhou://sub?v=1&h=203.0.113.10&p=443&sni=edge.example.org&fp={goodFp}&tok={goodKey}",
            $"xingzhou://tls?v=2&h=203.0.113.10&p=443&sni=edge.example.org&fp={goodFp}&k={goodKey}",
            $"xingzhou://tls?v=1&h=192.168.1.10&p=443&sni=edge.example.org&fp={goodFp}&k={goodKey}",
            $"xingzhou://tls?v=1&h=10.0.0.5&p=443&sni=edge.example.org&fp={goodFp}&k={goodKey}",
            $"xingzhou://tls?v=1&h=127.0.0.1&p=443&sni=edge.example.org&fp={goodFp}&k={goodKey}",
            $"xingzhou://tls?v=1&h=203.0.113.10&p=443&sni=edge.example.org&fp={goodFp}&k={zeroKey}",
            $"xingzhou://tls?v=1&h=203.0.113.10&p=443&sni=edge.example.org&fp={goodFp}&k=abc",
            $"xingzhou://tls?v=1&h=203.0.113.10&p=443&sni=edge.example.org&fp=ABCD&k={goodKey}",
            $"xingzhou://tls?v=1&h=203.0.113.10&p=443&sni=edge.example.org&fp={goodFp}&k={goodKey}&n=bad%0Aname",
            $"xingzhou://tls?v=1&h=203.0.113.10&p=443&sni=edge.example.org&fp={goodFp}&k={goodKey}\n",
            $"xingzhou://tls?v=1&h=203.0.113.10&p=443&sni=edge.example.org&fp={goodFp}&k={goodKey}&mi=9&ma=2"
        })
        {
            refuse(() => Subscription.ParseShareUri(bad), "v080 ParseShareUri rejects invalid URI");
        }
    }

    static void VerifySubUriAndMasking(Action<bool, string> check, Action<Action, string> refuse)
    {
        string fpLower = HexLower32();
        string tokHex = HexLower32();
        string tokB64 = ToBase64UrlNoPad(Convert.FromHexString(tokHex));

        string subUri = Subscription.BuildSubUri("198.51.100.25", 8443, "Sub.Example.ORG", fpLower, tokHex, "张三订阅");
        check(Subscription.IsSubUri(subUri) && !Subscription.IsShareUri(subUri) && Subscription.IsSupportedUri(subUri),
              "v080 BuildSubUri emits recognizable sub URI");
        check(subUri.Contains($"&fp={fpLower.ToUpperInvariant()}", StringComparison.Ordinal) &&
              subUri.Contains("&sni=sub.example.org", StringComparison.Ordinal) &&
              subUri.Contains($"&tok={tokB64}", StringComparison.Ordinal),
              "v080 BuildSubUri normalizes fp uppercase, sni lowercase, tok base64url");

        var parsed = Subscription.ParseSubUri(subUri);
        check(parsed.Host == "198.51.100.25" &&
              parsed.Port == 8443 &&
              parsed.Sni == "sub.example.org" &&
              parsed.CertSha256 == fpLower.ToUpperInvariant() &&
              parsed.SubTokenHex == tokHex &&
              parsed.Name == "张三订阅" &&
              parsed.CanonicalUri == subUri,
              "v080 ParseSubUri round-trips cleanly");

        string masked = Subscription.MaskUri(subUri);
        check(masked.Contains("&tok=***", StringComparison.Ordinal) &&
              !masked.Contains(tokB64, StringComparison.Ordinal) &&
              !parsed.ToString().Contains(tokHex, StringComparison.OrdinalIgnoreCase) &&
              !parsed.ToString().Contains(tokB64, StringComparison.Ordinal),
              "v080 MaskUri and ParsedSubUri.ToString() redact subscription token");

        // Negative cases for ParseSubUri and BuildSubUri.
        string zeroTok = HexLower32();
        zeroTok = new string('0', 64);
        string zeroTokB64 = ToBase64UrlNoPad(new byte[32]);
        string goodFp = HexUpper32();
        foreach (string bad in new[]
        {
            "",
            $"xingzhou://tls?v=1&h=198.51.100.25&p=443&sni=sub.example.org&fp={goodFp}&k={tokB64}",
            $"xingzhou://sub?v=2&h=198.51.100.25&p=443&sni=sub.example.org&fp={goodFp}&tok={tokB64}",
            $"xingzhou://sub?v=1&h=172.16.0.5&p=443&sni=sub.example.org&fp={goodFp}&tok={tokB64}",
            $"xingzhou://sub?v=1&h=100.64.0.10&p=443&sni=sub.example.org&fp={goodFp}&tok={tokB64}",
            $"xingzhou://sub?v=1&h=198.51.100.25&p=0&sni=sub.example.org&fp={goodFp}&tok={tokB64}",
            $"xingzhou://sub?v=1&h=198.51.100.25&p=443&sni=bad&fp={goodFp}&tok={tokB64}",
            $"xingzhou://sub?v=1&h=198.51.100.25&p=443&sni=sub.example.org&fp={goodFp}&tok={zeroTokB64}",
            $"xingzhou://sub?v=1&h=198.51.100.25&p=443&sni=sub.example.org&fp={goodFp}&tok={tokB64}=",
            $"xingzhou://sub?v=1&h=198.51.100.25&p=443&sni=sub.example.org&fp={goodFp}&tok={tokB64}&extra=1",
            $"xingzhou://sub?v=1&h=198.51.100.25&p=443&sni=sub.example.org&fp={goodFp}&tok={tokB64}&n={Uri.EscapeDataString(new string('名', 41))}",
            $"xingzhou://sub?v=1&h=198.51.100.25&p=443&sni=sub.example.org&fp={goodFp}&tok={tokB64}\r"
        })
        {
            refuse(() => Subscription.ParseSubUri(bad), "v080 ParseSubUri rejects invalid URI");
        }
        refuse(() => Subscription.BuildSubUri("198.51.100.25", 443, "sub.example.org", goodFp, zeroTok, "bad"),
               "v080 BuildSubUri rejects all-zero token");
        refuse(() => Subscription.BuildSubUri("192.168.1.2", 443, "sub.example.org", goodFp, tokHex, "bad"),
               "v080 BuildSubUri rejects private IPv4");
    }

    static async Task VerifyPayloadMergeAndFetch(string tempDir, Action<bool, string> check, Action<Action, string> refuse)
    {
        string fp = HexUpper32();
        string tok = HexLower32();
        string subUri = Subscription.BuildSubUri("203.0.113.50", 443, "edge.example.org", fp, tok, "同事订阅");
        var parsedSub = Subscription.ParseSubUri(subUri);

        string newFp = HexLower32();
        string newPsk = HexUpper32();
        string payloadJson = JsonSerializer.Serialize(new
        {
            schema = Subscription.SubSchema,
            server_version = "0.8.0",
            member_id = "m_0123456789ab",
            member_label = "Alice Phone",
            updated_utc = "2026-12-29T05:10:00Z",
            nodes = new[]
            {
                new
                {
                    mode = "tls",
                    host = "",
                    port = 8443,
                    sni = "rotated.example.org",
                    cert_sha256 = newFp,
                    psk_hex = newPsk,
                    min_idle = 4,
                    max_idle = 10,
                    idle_timeout_sec = 120,
                    padding_min = 24,
                    padding_max = 384,
                    min_server_rev = "1.8.0-M1"
                }
            }
        });

        var parts = MakeDummyComponents(Path.Combine(tempDir, "sub-fetch"), out _);
        string? seenUri = null;
        var synced = await Subscription.FetchAsync(
            parts,
            subUri,
            fetcherOverride: (canonical, _) =>
            {
                seenUri = canonical;
                return Task.FromResult(payloadJson);
            });

        check(seenUri == parsedSub.CanonicalUri, "v080 FetchAsync passes canonical URI to fetcherOverride");
        check(synced.ServerVersion == "0.8.0" &&
              synced.MemberId == "m_0123456789ab" &&
              synced.MemberLabel == "Alice Phone" &&
              synced.UpdatedUtc == "2026-12-29T05:10:00Z",
              "v080 FetchAsync parses subscription envelope metadata");
        check(synced.Node.Host == "203.0.113.50" &&
              synced.Node.Port == 8443 &&
              synced.Node.TlsSni == "rotated.example.org" &&
              synced.Node.TlsCertSha256 == newFp.ToUpperInvariant() &&
              synced.Node.TlsPskHex == newPsk.ToLowerInvariant() &&
              synced.Node.TlsMinIdle == 4 &&
              synced.Node.TlsMaxIdle == 10 &&
              synced.Node.TlsIdleTimeoutSec == 120 &&
              synced.Node.TlsPaddingMin == 24 &&
              synced.Node.TlsPaddingMax == 384 &&
              synced.Node.SubscriptionUri == parsedSub.CanonicalUri &&
              synced.Node.SubscriptionMemberId == "m_0123456789ab" &&
              synced.Node.SubscriptionSyncedUtc == "2026-12-29T05:10:00Z" &&
              synced.Node.HasSubscription,
              "v080 ParseSubscriptionPayload fills empty host from source and normalizes fields");

        // Reject invalid payloads.
        refuse(() => Subscription.ParseSubscriptionPayload(payloadJson.Replace(Subscription.SubSchema, "xingzhou-sub/v9"), parsedSub),
               "v080 ParseSubscriptionPayload rejects wrong schema");
        refuse(() => Subscription.ParseSubscriptionPayload("""{"schema":"xingzhou-sub/v1","nodes":[]}""", parsedSub),
               "v080 ParseSubscriptionPayload rejects empty nodes array");
        refuse(() => Subscription.ParseSubscriptionPayload(payloadJson.Replace("\"host\":\"\"", "\"host\":\"10.0.0.9\""), parsedSub),
               "v080 ParseSubscriptionPayload rejects private host mismatching source");
        refuse(() => Subscription.ParseSubscriptionPayload(payloadJson.Replace(newPsk, new string('0', 64)), parsedSub),
               "v080 ParseSubscriptionPayload rejects all-zero PSK");

        // MergePreservingLocalRules keeps ALL local routing/preferences intact!
        var backupId = Guid.NewGuid();
        var existing = MakeAnyTls("我的自定义节点名", "198.51.100.1", 443, "old.example.org") with
        {
            InterfaceId = "nic-eth0-id",
            Default = "direct",
            Apps = [new("WeChat.exe", "direct"), new("msedge.exe", "web")],
            Sites = [new("openai.com", "proxy", true)],
            AskBrowser = false,
            BackupNodeId = backupId,
            AutoFailover = true
        };
        var merged = Subscription.MergePreservingLocalRules(existing, synced.Node);
        check(merged.Name == "我的自定义节点名" &&
              merged.InterfaceId == "nic-eth0-id" &&
              merged.Default == "direct" &&
              merged.Apps.SequenceEqual(existing.Apps) &&
              merged.Sites.SequenceEqual(existing.Sites) &&
              !merged.AskBrowser &&
              merged.BackupNodeId == backupId &&
              merged.AutoFailover,
              "v080 MergePreservingLocalRules preserves 100% of local routing & failover settings");
        check(merged.Host == synced.Node.Host &&
              merged.Port == synced.Node.Port &&
              merged.TlsSni == synced.Node.TlsSni &&
              merged.TlsCertSha256 == synced.Node.TlsCertSha256 &&
              merged.TlsPskHex == synced.Node.TlsPskHex &&
              merged.SubscriptionUri == synced.Node.SubscriptionUri &&
              merged.SubscriptionMemberId == synced.Node.SubscriptionMemberId &&
              merged.SubscriptionSyncedUtc == synced.Node.SubscriptionSyncedUtc,
              "v080 MergePreservingLocalRules updates all connection & subscription fields");
    }

    static void VerifyStorageAndDiagnosticZeroLeak(string tempDir, Action<bool, string> check, Action<Action, string> refuse)
    {
        var store = new Storage(Path.Combine(tempDir, "vault-sub"));
        string fp = HexUpper32();
        string tok = HexLower32();
        string subUri = Subscription.BuildSubUri("203.0.113.44", 443, "edge.example.org", fp, tok, "测试订阅");
        var node = MakeAnyTls("订阅节点") with
        {
            SubscriptionUri = subUri,
            SubscriptionMemberId = "m_aabbccddeeff",
            SubscriptionSyncedUtc = "2026-12-29T05:15:00Z",
            Apps = [new("browser.exe", "web")],
            Sites = [new("secret-site.example.org", "proxy", true)]
        };

        var id = Guid.NewGuid();
        store.Save(id, node);
        byte[] cipher = File.ReadAllBytes(store.FileOf(id));
        string cipherText = Encoding.UTF8.GetString(cipher);
        check(!cipherText.Contains(subUri, StringComparison.OrdinalIgnoreCase) &&
              !cipherText.Contains(ToBase64UrlNoPad(Convert.FromHexString(tok)), StringComparison.Ordinal),
              "v080 DPAPI vault stores SubscriptionUri encrypted");

        var loaded = store.Load(id);
        check(loaded.HasSubscription &&
              loaded.SubscriptionUri == subUri &&
              loaded.SubscriptionMemberId == "m_aabbccddeeff" &&
              loaded.SubscriptionSyncedUtc == "2026-12-29T05:15:00Z",
              "v080 Node subscription metadata round-trips through DPAPI storage");

        // Node.Request MUST NOT emit subscription fields to Go engine.
        using (var reqDoc = JsonDocument.Parse(loaded.Request()))
        {
            check(!reqDoc.RootElement.TryGetProperty("SubscriptionUri", out _) &&
                  !reqDoc.RootElement.TryGetProperty("SubscriptionMemberId", out _) &&
                  !reqDoc.RootElement.TryGetProperty("SubscriptionSyncedUtc", out _) &&
                  !reqDoc.RootElement.TryGetProperty("HasSubscription", out _),
                  "v080 Node.Request omits subscription metadata");
        }

        // DiagnosticReport MUST contain ZERO trace of SubscriptionUri, token, or member id.
        string report = DiagnosticReport.BuildRedactedReport(loaded);
        DiagnosticReport.AssertRedacted(report, loaded, extraForbidden: [tok, ToBase64UrlNoPad(Convert.FromHexString(tok)), "m_aabbccddeeff", "xingzhou://"]);
        check(!report.Contains("xingzhou://", StringComparison.OrdinalIgnoreCase) &&
              !report.Contains(subUri, StringComparison.OrdinalIgnoreCase) &&
              !report.Contains("m_aabbccddeeff", StringComparison.OrdinalIgnoreCase),
              "v080 DiagnosticReport contains zero subscription URI or token");

        // Invalid subscription metadata rejected by Validation.Check.
        refuse(() => Validation.Check(node with { SubscriptionUri = "https://example.org/sub" }), "v080 rejects non-xingzhou SubscriptionUri");
        refuse(() => Validation.Check(node with { SubscriptionMemberId = "owner" }), "v080 rejects invalid SubscriptionMemberId");
        refuse(() => Validation.Check(node with { SubscriptionSyncedUtc = "2026\nbad" }), "v080 rejects control char in SubscriptionSyncedUtc");
    }

    static void VerifyStorageCleaner(string tempDir, Action<bool, string> check)
    {
        var store = new Storage(Path.Combine(tempDir, "cleaner-store"));
        var parts = MakeDummyComponents(Path.Combine(tempDir, "cleaner-parts"), out var hashes);
        // Point parts at `store` so active whitelist resolves against `store\engines`.
        string pkgDir = Path.Combine(tempDir, "cleaner-store-pkg");
        Directory.CreateDirectory(pkgDir);
        var infos = hashes.Select(kv => new EngineInfo(kv.Key, 1024, kv.Value, Convert.ToHexString(RandomNumberGenerator.GetBytes(32)))).ToArray();
        File.WriteAllText(Path.Combine(pkgDir, "catalog.json"), JsonSerializer.Serialize(infos));
        var storeParts = new Components(store, n => File.OpenRead(Path.Combine(pkgDir, n)));

        string enginesDir = store.Folder("engines");
        string updatesDir = store.Folder("updates");
        string profilesDir = store.Folder("profiles");
        string logsDir = store.Folder("logs");
        string inboxDir = store.Folder("inbox");
        string installDir = Path.Combine(tempDir, "cleaner-install");
        Directory.CreateDirectory(installDir);

        string activeTls = storeParts.Location(storeParts.Describe("tls"));
        string oldTls = Path.Combine(enginesDir, "tls-0000000000000001.exe");
        string pendingOld = Path.Combine(enginesDir, ".pending-" + new string('a', 32));
        string lockedOld = Path.Combine(enginesDir, "wg-0000000000000002.exe");

        string staleStaging = Path.Combine(updatesDir, "staging-old");
        string freshStaging = Path.Combine(updatesDir, "staging-new");
        string staleTmp = Path.Combine(updatesDir, "partial.tmp");
        string oldBackup = Path.Combine(installDir, ".update-backup-old");
        string freshBackup = Path.Combine(installDir, ".update-backup-new");
        string keepInstallFile = Path.Combine(installDir, "Xingzhou.Connect.exe");

        string vaultFile = Path.Combine(profilesDir, Guid.NewGuid().ToString("N") + ".vault");
        string logFile = Path.Combine(logsDir, "health.jsonl");
        string inboxFile = Path.Combine(inboxDir, "note.txt");
        string updateJson = Path.Combine(store.Root, "update.json");
        string browserHost = Path.Combine(store.Root, "browser-host.json");

        File.WriteAllBytes(activeTls, new byte[120]);
        File.WriteAllBytes(oldTls, new byte[200]);
        File.WriteAllBytes(pendingOld, new byte[50]);
        File.WriteAllBytes(lockedOld, new byte[80]);
        Directory.CreateDirectory(staleStaging);
        File.WriteAllBytes(Path.Combine(staleStaging, "payload.bin"), new byte[300]);
        Directory.SetLastWriteTimeUtc(staleStaging, DateTime.UtcNow.AddHours(-12));

        Directory.CreateDirectory(freshStaging);
        File.WriteAllBytes(Path.Combine(freshStaging, "fresh.bin"), new byte[100]);
        Directory.SetLastWriteTimeUtc(freshStaging, DateTime.UtcNow);

        File.WriteAllBytes(staleTmp, new byte[40]);
        File.SetLastWriteTimeUtc(staleTmp, DateTime.UtcNow.AddHours(-12));

        Directory.CreateDirectory(oldBackup);
        File.WriteAllBytes(Path.Combine(oldBackup, "old.exe"), new byte[400]);
        Directory.SetLastWriteTimeUtc(oldBackup, DateTime.UtcNow.AddHours(-12));

        Directory.CreateDirectory(freshBackup);
        File.WriteAllBytes(Path.Combine(freshBackup, "new.exe"), new byte[100]);
        Directory.SetLastWriteTimeUtc(freshBackup, DateTime.UtcNow);

        File.WriteAllBytes(keepInstallFile, new byte[64]);
        File.WriteAllBytes(vaultFile, new byte[64]);
        File.WriteAllText(logFile, "{}\n");
        File.WriteAllText(inboxFile, "keep");
        File.WriteAllText(updateJson, "{}");
        File.WriteAllText(browserHost, "{}");

        // Scan with default 6h staging age.
        var scan = StorageCleaner.Scan(store, storeParts, installDir);
        var names = scan.Items.Select(i => i.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        check(names.Contains("tls-0000000000000001.exe") &&
              names.Contains(".pending-" + new string('a', 32)) &&
              names.Contains("wg-0000000000000002.exe") &&
              names.Contains("staging-old") &&
              names.Contains("partial.tmp") &&
              names.Contains(".update-backup-old"),
              "v080 StorageCleaner.Scan finds old engines, stale staging/tmp, and old backup");
        check(!names.Contains(Path.GetFileName(activeTls)) &&
              !names.Contains("staging-new") &&
              !names.Contains(".update-backup-new"),
              "v080 StorageCleaner.Scan skips active engine and fresh staging/backup");
        check(scan.Count == 6 && scan.TotalBytes == 200 + 50 + 80 + 300 + 40 + 400,
              "v080 StorageCleaner.Scan reports exact count and total bytes");

        // Hold an exclusive handle on lockedOld to verify SkippedLocked without throwing!
        using (new FileStream(lockedOld, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            var result = StorageCleaner.Clean(store, storeParts, installDir);
            check(result.DeletedFiles == 3 &&
                  result.DeletedDirectories == 2 &&
                  result.SkippedLocked == 1 &&
                  result.FreedBytes == 200 + 50 + 40 + 300 + 400,
                  "v080 StorageCleaner.Clean deletes eligible items and safely skips locked binary");
        }

        check(!File.Exists(oldTls) && !File.Exists(pendingOld) && !File.Exists(staleTmp) &&
              !Directory.Exists(staleStaging) && !Directory.Exists(oldBackup),
              "v080 StorageCleaner.Clean removed old/stale artifacts");
        check(File.Exists(lockedOld), "v080 locked file stayed intact without crashing");
        check(File.Exists(activeTls) &&
              Directory.Exists(freshStaging) &&
              Directory.Exists(freshBackup) &&
              File.Exists(keepInstallFile) &&
              File.Exists(vaultFile) &&
              File.Exists(logFile) &&
              File.Exists(inboxFile) &&
              File.Exists(updateJson) &&
              File.Exists(browserHost),
              "v080 StorageCleaner.Clean never touches active engine, fresh staging/backup, vault, logs, inbox, or config");

        // Explicit manual clean with TimeSpan.Zero removes fresh staging/backup and unlocked old engine.
        var manual = StorageCleaner.Clean(store, storeParts, installDir, TimeSpan.Zero);
        check(manual.DeletedFiles == 1 && manual.DeletedDirectories == 2 && manual.SkippedLocked == 0 &&
              !File.Exists(lockedOld) && !Directory.Exists(freshStaging) && !Directory.Exists(freshBackup) &&
              File.Exists(activeTls) && File.Exists(vaultFile),
              "v080 StorageCleaner.Clean with TimeSpan.Zero cleans remaining stale artifacts safely");
    }

    sealed class FakeSubServer : IRemoteServerLink
    {
        public string Local => "";
        public DeployTarget Target { get; set; }
        public Func<string[], byte[]>? Handler { get; set; }

        public FakeSubServer(DeployTarget target) => Target = target;

        public Task<(string Hostname, string Arch)> Identify(CancellationToken ct) =>
            Task.FromResult(("sub-host-080", "amd64"));

        public Task<byte[]> Invoke(byte[] image, string[] args, CancellationToken ct)
        {
            ServerLink.ValidateInvokeArgs(args);
            if (Handler == null) throw new InputError("missing handler");
            return Task.FromResult(Handler(args));
        }
    }

    static string BuildSingleClientJson(string host, int port, string sni, string certSha256, string pskHex) =>
        JsonSerializer.Serialize(new
        {
            schema = XingzhouContract.Schema,
            active_node = "node-sub",
            nodes = new[]
            {
                new
                {
                    id = "node-sub",
                    label = "member",
                    server = host,
                    port,
                    sni,
                    cert_sha256 = certSha256,
                    psk_hex = pskHex,
                    min_idle = 3,
                    max_idle = 8,
                    idle_timeout_sec = 90,
                    padding_min = 16,
                    padding_max = 256,
                    min_server_rev = XingzhouContract.DefaultMinServerRev
                }
            }
        });

    static async Task AssertInputError(Func<Task> action, string label, Action<bool, string> check)
    {
        try { await action(); }
        catch (InputError) { check(true, label); return; }
        throw new Exception("Expected InputError: " + label);
    }

    static async Task VerifyDeploymentAndServerLink(string tempDir, Action<bool, string> check, Action<Action, string> refuse)
    {
        string stamp0 = HexLower16();
        string memberId = "m_1234567890ab";

        // ServerLink allowlist and error code mapping.
        ServerLink.ValidateInvokeArgs(["rotate-tls-member-sub", "--expect", stamp0, "--member", memberId]);
        check(true, "v080 ServerLink.ValidateInvokeArgs accepts rotate-tls-member-sub");
        var subErr = ServerLink.Failure("XZ_SERVER: SUB_TOKENS_PRESENT: active sub tokens");
        check(subErr.Message == "当前服务器存在已签发订阅链接的活跃成员，请先吊销并清理后再回滚至 0.8.0 以下版本。",
              "v080 ServerLink.Failure maps SUB_TOKENS_PRESENT");

        // Deployment.SupportsTlsSubscriptions across 0.7.2 vs 0.8.0.
        var (idPath, khPath) = CreateDummySshFiles(tempDir);
        var target = new DeployTarget("203.0.113.80", 22, "root", idPath, khPath, "tls", 443, "edge.example.org", "eth0");
        byte[] img = MakeSyntheticElf("amd64", 0x80);
        string imgHash = Convert.ToHexStringLower(SHA256.HashData(img));
        string cert = HexUpper32();
        var baseRemote = new ServerState
        {
            State = "ready", ID = HexLower16(), Stamp = stamp0, Mode = "tls",
            Host = target.Host, Port = target.Port, Version = "0.7.2", SHA256 = imgHash,
            Active = true, Enabled = true, PID = 8080, SNI = target.EffectiveSni,
            CertSHA256 = cert, WanDev = "eth0", BbrEnabled = true,
            SupportsMembers = true, ActiveMembers = 1, MaxMembers = 16, SupportsSubscriptions = false
        };
        check(!Deployment.SupportsTlsSubscriptions(null), "v080 SupportsTlsSubscriptions(null) == false");
        check(!Deployment.SupportsTlsSubscriptions(baseRemote), "v080 SupportsTlsSubscriptions(0.7.2, false) == false");
        check(Deployment.SupportsTlsSubscriptions(baseRemote with { Version = "0.8.0" }), "v080 SupportsTlsSubscriptions(0.8.0, false) == true");
        check(Deployment.SupportsTlsSubscriptions(baseRemote with { Version = "0.7.2", SupportsSubscriptions = true }), "v080 SupportsTlsSubscriptions(flag=true) == true");
        check(!Deployment.SupportsTlsSubscriptions(baseRemote with { Mode = "wg", Version = "0.8.0" }), "v080 SupportsTlsSubscriptions(wg) == false");
        refuse(() => (baseRemote with { Mode = "wg", SNI = "", CertSHA256 = "", WanDev = "", BbrEnabled = false, SupportsMembers = false, ActiveMembers = 0, MaxMembers = 0, SupportsSubscriptions = true })
                     .Validate(target with { Mode = "wg", Port = 51820 }, ""), "v080 WG rejects SupportsSubscriptions=true");

        var storage = new Storage(Path.Combine(tempDir, "deploy-sub-vault"));
        var parts = MakeDummyComponents(Path.Combine(tempDir, "deploy-sub-parts"), out _);
        var remote080 = baseRemote with { Version = "0.8.0", SupportsSubscriptions = true };
        remote080.Validate(target, "");
        var plan = new DeploymentPlan(target, "sub-host-080", "amd64", imgHash, remote080);
        var fake = new FakeSubServer(target);
        var deploy = new Deployment(storage, parts, _ => new MemoryStream(img, false), t => { fake.Target = t; return fake; });

        // IssueTlsMember with share_uri + sub_uri returned.
        string psk = HexLower32();
        string tok = HexLower32();
        string clientJson = BuildSingleClientJson(target.Host, target.Port, target.EffectiveSni, cert, psk);
        string subUri = Subscription.BuildSubUri(target.Host, target.Port, target.EffectiveSni, cert, tok, "Alice");
        string shareUri = Subscription.BuildShareUri(Import.TlsNodesJson(clientJson).ActiveNode);
        fake.Handler = args =>
        {
            check(args[0] == "issue-tls-member", "v080 IssueTlsMember invokes issue-tls-member");
            return JsonSerializer.SerializeToUtf8Bytes(new
            {
                schema = 1,
                stamp = HexLower16(),
                hot_reloaded = true,
                member = new
                {
                    id = memberId, label = "Alice", status = "active", is_owner = false,
                    created_utc = "2026-12-29T05:00:00Z", has_subscription = true
                },
                client_json = clientJson,
                share_uri = shareUri,
                sub_uri = subUri
            });
        };
        var issued = await deploy.IssueTlsMember(plan, "Alice");
        check(issued.Member.HasSubscription && issued.ShareUri == shareUri && issued.SubUri == subUri,
              "v080 IssueTlsMember parses has_subscription, share_uri, and sub_uri");

        // IssueTlsMember synthesizes share_uri when omitted.
        fake.Handler = _ => JsonSerializer.SerializeToUtf8Bytes(new
        {
            schema = 1, stamp = HexLower16(), hot_reloaded = true,
            member = new { id = memberId, label = "Alice", status = "active", is_owner = false, created_utc = "2026-12-29T05:00:00Z" },
            client_json = clientJson
        });
        var synthesized = await deploy.IssueTlsMember(plan, "Alice");
        check(Subscription.IsShareUri(synthesized.ShareUri) && synthesized.SubUri == "" && !synthesized.Member.HasSubscription,
              "v080 IssueTlsMember synthesizes share_uri when omitted");

        // IssueTlsMember rejects mismatched sub_uri (wrong host / cert).
        string badSubUri = Subscription.BuildSubUri("198.51.100.99", target.Port, target.EffectiveSni, cert, tok, "Evil");
        fake.Handler = _ => JsonSerializer.SerializeToUtf8Bytes(new
        {
            schema = 1, stamp = HexLower16(), hot_reloaded = true,
            member = new { id = memberId, label = "Alice", status = "active", is_owner = false, created_utc = "2026-12-29T05:00:00Z", has_subscription = true },
            client_json = clientJson,
            sub_uri = badSubUri
        });
        await AssertInputError(() => deploy.IssueTlsMember(plan, "Alice"), "v080 IssueTlsMember rejects mismatched sub_uri host", check);

        string badFpSubUri = Subscription.BuildSubUri(target.Host, target.Port, target.EffectiveSni, HexUpper32(), tok, "Evil");
        fake.Handler = _ => JsonSerializer.SerializeToUtf8Bytes(new
        {
            schema = 1, stamp = HexLower16(), hot_reloaded = true,
            member = new { id = memberId, label = "Alice", status = "active", is_owner = false, created_utc = "2026-12-29T05:00:00Z", has_subscription = true },
            client_json = clientJson,
            sub_uri = badFpSubUri
        });
        await AssertInputError(() => deploy.IssueTlsMember(plan, "Alice"), "v080 IssueTlsMember rejects mismatched sub_uri cert", check);

        // RotateTlsMemberSub happy path + redaction + mismatch rejection.
        string newTok = HexLower32();
        string rotatedUri = Subscription.BuildSubUri(target.Host, target.Port, target.EffectiveSni, cert, newTok, "Alice");
        fake.Handler = args =>
        {
            check(args.SequenceEqual(["rotate-tls-member-sub", "--expect", stamp0, "--member", memberId]),
                  "v080 RotateTlsMemberSub sends exact args");
            return JsonSerializer.SerializeToUtf8Bytes(new
            {
                schema = 1,
                stamp = HexLower16(),
                hot_reloaded = true,
                member = new
                {
                    id = memberId, label = "Alice", status = "active", is_owner = false,
                    created_utc = "2026-12-29T05:00:00Z", has_subscription = true
                },
                sub_uri = rotatedUri
            });
        };
        var rotated = await deploy.RotateTlsMemberSub(plan, memberId);
        check(rotated.HotReloaded && rotated.Member.Id == memberId && rotated.Member.HasSubscription && rotated.SubUri == rotatedUri,
              "v080 RotateTlsMemberSub returns validated canonical sub_uri");
        check(!rotated.ToString().Contains(newTok, StringComparison.OrdinalIgnoreCase) &&
              !rotated.ToString().Contains("xingzhou://", StringComparison.OrdinalIgnoreCase),
              "v080 RotatedTlsMemberSubResult.ToString() redacts sub_uri");

        await AssertInputError(() => deploy.RotateTlsMemberSub(plan, "owner"), "v080 RotateTlsMemberSub rejects owner", check);
        await AssertInputError(() => deploy.RotateTlsMemberSub(plan with { Remote = baseRemote }, memberId),
                               "v080 RotateTlsMemberSub rejects pre-0.8.0 server", check);

        fake.Handler = _ => JsonSerializer.SerializeToUtf8Bytes(new
        {
            schema = 1, stamp = HexLower16(), hot_reloaded = true,
            member = new { id = memberId, label = "Alice", status = "active", is_owner = false, created_utc = "2026-12-29T05:00:00Z", has_subscription = true },
            sub_uri = badSubUri
        });
        await AssertInputError(() => deploy.RotateTlsMemberSub(plan, memberId), "v080 RotateTlsMemberSub rejects mismatched sub_uri", check);
    }
}
