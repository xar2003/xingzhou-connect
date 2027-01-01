using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xingzhou;

static class CoreV060Tests
{
    public static async Task Verify(Action<bool, string> check, Action<Action, string> refuse)
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "xingzhou-v060-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            VerifyContractAndStorage(tempDir, check, refuse);
            VerifySemVer(check, refuse);
            VerifyAutoCheckCadence(check);
            VerifyMirrorNormalization(check, refuse);
            VerifySettingsPersistence(tempDir, check);
            VerifyCandidateSourceOrder(check);
            VerifySigningAndManifestValidation(check, refuse);
            await VerifyDualSourceCheckAndSecurity(tempDir, check);
            await VerifyDownloadStageApplyRollbackAndCleanup(tempDir, check);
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

    static void VerifyContractAndStorage(string tempDir, Action<bool, string> check, Action<Action, string> refuse)
    {
        check(XingzhouContract.ClientVersion == "0.9.8", "v060 XingzhouContract.ClientVersion == 0.9.8");
        check(DiagnosticReport.ClientVersion == "0.9.8", "v060 DiagnosticReport.ClientVersion == 0.9.8");
        check(Updater.DefaultMirrorBaseUrl == "https://dl.xiao.uno/xingzhou/", "v060 DefaultMirrorBaseUrl == https://dl.xiao.uno/xingzhou/");
        check(Updater.OfficialGitHubBaseUrl == Updater.OfficialReleaseBaseUrl, "v060 OfficialGitHubBaseUrl matches OfficialReleaseBaseUrl");

        // Verify pinned official release public key SPKI decodes cleanly as ECDSA P-256.
        byte[] spki = Convert.FromBase64String(Updater.OfficialReleasePublicKeySpki);
        using (var pub = ECDsa.Create())
        {
            pub.ImportSubjectPublicKeyInfo(spki, out int read);
            check(read == spki.Length && pub.KeySize == 256, "v060 pinned OfficialReleasePublicKeySpki is valid P-256 SPKI");
        }

        // Verify Storage.UpdatesFolder creates private updates folder.
        var storage = new Storage(Path.Combine(tempDir, "storage-updates"));
        string updatesDir = storage.UpdatesFolder;
        check(Directory.Exists(updatesDir) && Path.GetFileName(updatesDir) == "updates", "v060 Storage.UpdatesFolder creates updates folder");
        Storage.Protect(updatesDir);
        refuse(() => storage.Folder("unknown"), "v060 Storage.Folder still rejects unknown subfolder");
    }

    static void VerifySemVer(Action<bool, string> check, Action<Action, string> refuse)
    {
        string[] ordered = ["0.5.1", "0.6.0-alpha.1", "0.6.0-rc.1", "0.6.0-rc.2", "0.6.0-rc.10", "0.6.0", "0.6.1", "0.10.0", "1.0.0"];
        for (int i = 0; i < ordered.Length; i++)
        {
            check(Updater.CompareSemVer(ordered[i], ordered[i]) == 0, $"v060 SemVer equality {ordered[i]}");
            for (int j = i + 1; j < ordered.Length; j++)
            {
                check(Updater.CompareSemVer(ordered[i], ordered[j]) < 0, $"v060 SemVer {ordered[i]} < {ordered[j]}");
                check(Updater.CompareSemVer(ordered[j], ordered[i]) > 0, $"v060 SemVer {ordered[j]} > {ordered[i]}");
            }
        }

        foreach (string bad in new[] { "", "v0.6.0", "0.6", "01.6.0", "0.6.0-", "0.6.0-rc..1", "0.6.0-01", "0.6.0+meta", "1.2.3.4", "not-a-ver", "0.6.0-" + new string('a', 50) })
            refuse(() => Updater.CompareSemVer(bad, "0.6.0"), $"v060 SemVer rejects invalid '{bad}'");
    }

    static void VerifyAutoCheckCadence(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 27, 12, 0, 0, TimeSpan.Zero);
        check(!Updater.ShouldAutoCheck(new UpdateSettings(AutoCheck: false, LastCheckedUtc: null), now), "v060 AutoCheck=false returns false");
        check(Updater.ShouldAutoCheck(new UpdateSettings(AutoCheck: true, LastCheckedUtc: null), now), "v060 LastCheckedUtc=null returns true");
        check(!Updater.ShouldAutoCheck(new UpdateSettings(AutoCheck: true, LastCheckedUtc: now - TimeSpan.FromHours(23) - TimeSpan.FromMinutes(59)), now), "v060 23h59m returns false");
        check(Updater.ShouldAutoCheck(new UpdateSettings(AutoCheck: true, LastCheckedUtc: now - TimeSpan.FromHours(24)), now), "v060 exact 24h returns true");
        check(Updater.ShouldAutoCheck(new UpdateSettings(AutoCheck: true, LastCheckedUtc: now - TimeSpan.FromHours(24) - TimeSpan.FromMinutes(1)), now), "v060 24h01m returns true");
        check(!Updater.ShouldAutoCheck(new UpdateSettings(AutoCheck: true, LastCheckedUtc: now + TimeSpan.FromMinutes(30)), now), "v060 +30m minor skew returns false");
        check(Updater.ShouldAutoCheck(new UpdateSettings(AutoCheck: true, LastCheckedUtc: now + TimeSpan.FromHours(2)), now), "v060 clock jumped backwards (>1h future) recovers to true");
    }

    static void VerifyMirrorNormalization(Action<bool, string> check, Action<Action, string> refuse)
    {
        check(Updater.NormalizeMirrorUrl(null) == "", "v060 NormalizeMirrorUrl null -> empty");
        check(Updater.NormalizeMirrorUrl("   ") == "", "v060 NormalizeMirrorUrl whitespace -> empty");
        check(Updater.NormalizeMirrorUrl(Updater.DefaultMirrorBaseUrl) == Updater.DefaultMirrorBaseUrl, "v060 NormalizeMirrorUrl keeps DefaultMirrorBaseUrl");
        check(Updater.NormalizeMirrorUrl("https://dl.xiao.uno/xingzhou") == Updater.DefaultMirrorBaseUrl, "v060 NormalizeMirrorUrl appends trailing slash");
        check(Updater.NormalizeMirrorUrl("  https://Mirror.Example.ORG/rel/xz  ") == "https://mirror.example.org/rel/xz/", "v060 NormalizeMirrorUrl lowercases host and trims");

        string credUrl = "https://" + "u" + ":" + "p" + "@mirror.example.org/xz/";
        foreach (string bad in new[]
        {
            "http://dl.xiao.uno/xingzhou/",
            "file:///C:/temp/",
            credUrl,
            "https://mirror.example.org/xz/?token=1",
            "https://mirror.example.org/xz/?",
            "https://mirror.example.org/xz/#frag",
            "https://mirror.example.org/xz/../other/",
            "https://127.0.0.1/xz/",
            "https://[::1]/xz/",
            "https://localhost/xz/",
            "https://api.localhost/xz/",
            "https://box.local/xz/",
            "https://nas.lan/xz/",
            "https://10.0.0.1/xz/",
            "https://172.16.0.1/xz/",
            "https://172.31.255.254/xz/",
            "https://192.168.1.1/xz/",
            "https://169.254.169.254/latest/",
            "https://0.0.0.0/xz/",
            "https://intranet/xz/",
            "https://mirror.example.org/" + new string('a', 520)
        })
        {
            refuse(() => Updater.NormalizeMirrorUrl(bad), "v060 NormalizeMirrorUrl rejects: " + bad[..Math.Min(48, bad.Length)]);
        }
    }

    static void VerifySettingsPersistence(string tempDir, Action<bool, string> check)
    {
        var storage = new Storage(Path.Combine(tempDir, "settings-store"));
        using var updater = new Updater(storage);

        // 1. Absent update.json -> defaults to DefaultMirrorBaseUrl.
        var fresh = updater.LoadSettings();
        check(fresh.AutoCheck &&
              fresh.MirrorUrl == Updater.DefaultMirrorBaseUrl &&
              fresh.MirrorBaseUrl == Updater.DefaultMirrorBaseUrl &&
              fresh.LastCheckedUtc == null,
              "v060 fresh LoadSettings defaults to DefaultMirrorBaseUrl");

        // 2. Explicit empty string "" saved -> preserved as GitHub-only mode!
        var githubOnly = fresh with { AutoCheck = false, MirrorUrl = "" };
        updater.SaveSettings(githubOnly);
        var loadedEmpty = updater.LoadSettings();
        check(!loadedEmpty.AutoCheck && loadedEmpty.MirrorUrl == "" && loadedEmpty.MirrorBaseUrl == "",
              "v060 explicit empty MirrorUrl preserves GitHub-only mode");

        // 3. RestoreDefaultMirror restores DefaultMirrorBaseUrl cleanly.
        var restored = Updater.RestoreDefaultMirror(loadedEmpty);
        check(restored.MirrorUrl == Updater.DefaultMirrorBaseUrl && !restored.AutoCheck,
              "v060 RestoreDefaultMirror restores DefaultMirrorBaseUrl while preserving AutoCheck");
        var ts = new DateTimeOffset(2026, 12, 27, 8, 30, 0, TimeSpan.Zero);
        updater.SaveSettings(restored with { AutoCheck = true, LastCheckedUtc = ts });
        var reloaded = updater.LoadSettings();
        check(reloaded.AutoCheck &&
              reloaded.MirrorUrl == Updater.DefaultMirrorBaseUrl &&
              reloaded.LastCheckedUtc == ts,
              "v060 SaveSettings/LoadSettings round-trip preserves all fields");

        // 4. Omitted mirror_url or null mirror_url in update.json -> falls back to DefaultMirrorBaseUrl.
        string settingsFile = Path.Combine(storage.Root, "update.json");
        Storage.Atomic(settingsFile, Encoding.UTF8.GetBytes("""{"auto_check":true,"last_checked_utc":null}"""));
        check(updater.LoadSettings().MirrorUrl == Updater.DefaultMirrorBaseUrl, "v060 omitted mirror_url defaults to DefaultMirrorBaseUrl");

        Storage.Atomic(settingsFile, Encoding.UTF8.GetBytes("""{"auto_check":true,"mirror_url":null,"last_checked_utc":null}"""));
        check(updater.LoadSettings().MirrorUrl == Updater.DefaultMirrorBaseUrl, "v060 null mirror_url defaults to DefaultMirrorBaseUrl");

        // 5. Malformed update.json -> safe defaults without throwing.
        Storage.Atomic(settingsFile, Encoding.UTF8.GetBytes("{corrupt json"));
        var safeDefault = updater.LoadSettings();
        check(safeDefault.AutoCheck && safeDefault.MirrorUrl == Updater.DefaultMirrorBaseUrl && safeDefault.LastCheckedUtc == null,
              "v060 malformed update.json falls back cleanly to CreateDefaultSettings()");
    }

    static void VerifyCandidateSourceOrder(Action<bool, string> check)
    {
        var withDefaultMirror = Updater.CreateDefaultSettings();

        var disconnected = Updater.BuildCandidateSources(withDefaultMirror, isConnected: false);
        check(disconnected.Count == 2 &&
              disconnected[0].Label == "国内镜像" &&
              disconnected[0].BaseUrl == Updater.DefaultMirrorBaseUrl &&
              !disconnected[0].IsOfficial &&
              disconnected[1].Label == "GitHub Releases" &&
              disconnected[1].BaseUrl == Updater.OfficialGitHubBaseUrl &&
              disconnected[1].IsOfficial,
              "v060 BuildCandidateSources(isConnected:false) puts Mirror first, GitHub second");

        var connected = Updater.BuildCandidateSources(withDefaultMirror, isConnected: true);
        check(connected.Count == 2 &&
              connected[0].Label == "GitHub Releases" &&
              connected[0].BaseUrl == Updater.OfficialGitHubBaseUrl &&
              connected[0].IsOfficial &&
              connected[1].Label == "国内镜像" &&
              connected[1].BaseUrl == Updater.DefaultMirrorBaseUrl &&
              !connected[1].IsOfficial,
              "v060 BuildCandidateSources(isConnected:true) puts GitHub first, Mirror second");

        var githubOnly = new UpdateSettings(AutoCheck: true, MirrorUrl: "");
        var onlyDisc = Updater.BuildCandidateSources(githubOnly, isConnected: false);
        var onlyConn = Updater.BuildCandidateSources(githubOnly, isConnected: true);
        check(onlyDisc.Count == 1 && onlyDisc[0].IsOfficial && onlyConn.Count == 1 && onlyConn[0].IsOfficial,
              "v060 BuildCandidateSources with empty mirror uses GitHub only in both states");
    }

    static (ECDsa Key, string PublicSpkiB64) CreateTestKeyPair()
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string spki = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
        return (key, spki);
    }

    static string SignManifest(ECDsa key, byte[] manifestBytes)
    {
        byte[] payload = Updater.BuildSignedPayload(manifestBytes);
        byte[] sig = key.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return Convert.ToBase64String(sig);
    }

    static byte[] BuildManifestBytes(
        string version,
        long assetSize,
        string assetSha256,
        string minClientVersion = "0.6.0",
        string? assetNameOverride = null,
        string[]? notes = null)
    {
        string assetName = assetNameOverride ?? $"Xingzhou-Connect-{version}.zip";
        var obj = new Dictionary<string, object>
        {
            ["schema"] = Updater.ManifestSchema,
            ["version"] = version,
            ["published_utc"] = "2026-12-27T00:00:00Z",
            ["asset_name"] = assetName,
            ["asset_size"] = assetSize,
            ["asset_sha256"] = assetSha256,
            ["min_client_version"] = minClientVersion,
            ["notes"] = notes ?? ["改进安全自动更新", "优化默认镜像分流"]
        };
        return JsonSerializer.SerializeToUtf8Bytes(obj);
    }

    static void VerifySigningAndManifestValidation(Action<bool, string> check, Action<Action, string> refuse)
    {
        using var kp1 = CreateTestKeyPair().Key;
        string pub1 = Convert.ToBase64String(kp1.ExportSubjectPublicKeyInfo());
        using var kp2 = CreateTestKeyPair().Key;
        string pub2 = Convert.ToBase64String(kp2.ExportSubjectPublicKeyInfo());

        string hash = Convert.ToHexStringLower(SHA256.HashData("fake-release-zip"u8));
        byte[] validRaw = BuildManifestBytes("0.7.0", 2048, hash);
        string validSig = SignManifest(kp1, validRaw);

        // Valid manifest + signature passes.
        var parsed = Updater.ParseAndVerifyManifest(validRaw, validSig, pub1);
        check(parsed.Version == "0.7.0" &&
              parsed.AssetName == "Xingzhou-Connect-0.7.0.zip" &&
              parsed.AssetSize == 2048 &&
              parsed.AssetSha256 == hash &&
              parsed.Notes.Length == 2,
              "v060 valid signed manifest parses and verifies");

        // 1-byte tamper rejected BEFORE trusting JSON.
        byte[] tampered = validRaw.ToArray();
        tampered[10] ^= 0x01;
        check(!Updater.VerifySignature(tampered, validSig, pub1), "v060 1-byte tampered manifest fails VerifySignature");
        refuse(() => Updater.ParseAndVerifyManifest(tampered, validSig, pub1), "v060 tampered manifest rejected");

        // Wrong public key rejected.
        check(!Updater.VerifySignature(validRaw, validSig, pub2), "v060 wrong public key fails VerifySignature");
        refuse(() => Updater.ParseAndVerifyManifest(validRaw, validSig, pub2), "v060 wrong public key rejected");

        // Missing domain separator rejected.
        string rawOnlySig = Convert.ToBase64String(kp1.SignData(validRaw, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        check(!Updater.VerifySignature(validRaw, rawOnlySig, pub1), "v060 signature without domain separator fails");
        refuse(() => Updater.ParseAndVerifyManifest(validRaw, rawOnlySig, pub1), "v060 missing domain separator rejected");

        // Unknown JSON key (even properly signed) rejected.
        byte[] extraKeyRaw = Encoding.UTF8.GetBytes(
            $$"""{"schema":"xingzhou-update/v1","version":"0.7.0","published_utc":"2026-12-27T00:00:00Z","asset_name":"Xingzhou-Connect-0.7.0.zip","asset_size":2048,"asset_sha256":"{{hash}}","extra":"nope"}""");
        refuse(() => Updater.ParseAndVerifyManifest(extraKeyRaw, SignManifest(kp1, extraKeyRaw), pub1), "v060 unknown JSON key rejected");

        // Duplicate JSON key rejected.
        byte[] dupKeyRaw = Encoding.UTF8.GetBytes(
            $$"""{"schema":"xingzhou-update/v1","version":"0.7.0","version":"0.7.0","published_utc":"2026-12-27T00:00:00Z","asset_name":"Xingzhou-Connect-0.7.0.zip","asset_size":2048,"asset_sha256":"{{hash}}"}""");
        refuse(() => Updater.ParseAndVerifyManifest(dupKeyRaw, SignManifest(kp1, dupKeyRaw), pub1), "v060 duplicate JSON key rejected");

        // Mismatched / path-traversal asset_name rejected.
        byte[] evilAssetRaw = BuildManifestBytes("0.7.0", 2048, hash, assetNameOverride: "../evil.zip");
        refuse(() => Updater.ParseAndVerifyManifest(evilAssetRaw, SignManifest(kp1, evilAssetRaw), pub1), "v060 traversal asset_name rejected");
    }

    sealed class FakeHttpHandler : HttpMessageHandler
    {
        readonly Func<HttpRequestMessage, HttpResponseMessage> handler;
        public List<HttpRequestMessage> Requests { get; } = [];

        public FakeHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) => this.handler = handler;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request);
            return Task.FromResult(handler(request));
        }
    }

    static HttpResponseMessage OkBytes(byte[] bytes) => new(HttpStatusCode.OK)
    {
        Content = new ByteArrayContent(bytes)
    };

    static HttpResponseMessage RedirectTo(string location)
    {
        var resp = new HttpResponseMessage(HttpStatusCode.Found);
        resp.Headers.Location = new Uri(location, UriKind.Absolute);
        return resp;
    }

    static async Task VerifyDualSourceCheckAndSecurity(string tempDir, Action<bool, string> check)
    {
        var (key, pubSpki) = CreateTestKeyPair();
        using var _ = key;

        string mirrorBase = Updater.DefaultMirrorBaseUrl;
        string officialBase = Updater.OfficialGitHubBaseUrl;
        string hash = Convert.ToHexStringLower(SHA256.HashData("zip-payload"u8));

        byte[] manifest070 = BuildManifestBytes("0.7.0", 2048, hash, minClientVersion: "0.6.0");
        string sig070 = SignManifest(key, manifest070);

        // 1. Disconnected (isConnected: false) -> Mirror succeeds first; privacy headers verified; LastCheckedUtc saved!
        {
            var store = new Storage(Path.Combine(tempDir, "check-mirror-ok"));
            using var handler = new FakeHttpHandler(req =>
            {
                string u = req.RequestUri!.AbsoluteUri;
                if (u == mirrorBase + "latest.json") return OkBytes(manifest070);
                if (u == mirrorBase + "latest.json.sig") return OkBytes(Encoding.UTF8.GetBytes(sig070));
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });
            using var updater = new Updater(store, handler, pubSpki, currentVersion: "0.6.0");

            var res = await updater.CheckAsync(isConnected: false);
            check(res.UpdateAvailable && res.Eligible && res.SourceLabel == "国内镜像" && res.Warning == null && res.Manifest?.Version == "0.7.0",
                  "v060 disconnected check uses Domestic Mirror first");
            check(handler.Requests.All(r => r.RequestUri!.AbsoluteUri.StartsWith(mirrorBase, StringComparison.Ordinal)),
                  "v060 disconnected check did not hit GitHub when mirror succeeded");
            check(updater.LoadSettings().LastCheckedUtc.HasValue, "v060 check updates LastCheckedUtc in update.json");

            // Privacy audit: ONLY generic User-Agent, zero Cookie, zero tracking headers!
            foreach (var r in handler.Requests)
            {
                check(r.Headers.UserAgent.ToString() == "Xingzhou-Connect-Updater", "v060 generic User-Agent only");
                check(!r.Headers.Contains("Cookie"), "v060 zero Cookie header sent");
                check(r.Headers.Count() == 1, "v060 zero extra tracking headers sent");
            }
        }

        // 2. Disconnected -> Mirror returns 503 -> falls back cleanly to GitHub Releases (with HTTPS 302 redirect)!
        {
            var store = new Storage(Path.Combine(tempDir, "check-mirror-503"));
            using var handler = new FakeHttpHandler(req =>
            {
                string u = req.RequestUri!.AbsoluteUri;
                if (u.StartsWith(mirrorBase, StringComparison.Ordinal))
                    return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
                if (u == officialBase + "latest.json")
                    return RedirectTo("https://objects.githubusercontent.com/release/latest.json?sig=ok");
                if (u == "https://objects.githubusercontent.com/release/latest.json?sig=ok")
                    return OkBytes(manifest070);
                if (u == officialBase + "latest.json.sig")
                    return OkBytes(Encoding.UTF8.GetBytes(sig070));
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });
            using var updater = new Updater(store, handler, pubSpki, currentVersion: "0.6.0");

            var res = await updater.CheckAsync(isConnected: false);
            check(res.UpdateAvailable && res.SourceLabel == "GitHub Releases" && !string.IsNullOrEmpty(res.Warning),
                  "v060 mirror 503 falls back to GitHub Releases across HTTPS 302 redirect");
        }

        // 3. Disconnected -> Mirror returns tampered signature -> falls back cleanly to GitHub Releases!
        {
            var store = new Storage(Path.Combine(tempDir, "check-mirror-tamper"));
            using var handler = new FakeHttpHandler(req =>
            {
                string u = req.RequestUri!.AbsoluteUri;
                if (u == mirrorBase + "latest.json") return OkBytes(manifest070);
                if (u == mirrorBase + "latest.json.sig") return OkBytes(Encoding.UTF8.GetBytes(Convert.ToBase64String(new byte[64])));
                if (u == officialBase + "latest.json") return OkBytes(manifest070);
                if (u == officialBase + "latest.json.sig") return OkBytes(Encoding.UTF8.GetBytes(sig070));
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });
            using var updater = new Updater(store, handler, pubSpki, currentVersion: "0.6.0");

            var res = await updater.CheckAsync(isConnected: false);
            check(res.UpdateAvailable && res.SourceLabel == "GitHub Releases" && res.Warning != null && res.Warning.Contains("国内镜像"),
                  "v060 tampered mirror signature falls back cleanly to GitHub Releases");
        }

        // 4. Connected (isConnected: true) -> GitHub tried FIRST (never touches mirror when GitHub succeeds)!
        {
            var store = new Storage(Path.Combine(tempDir, "check-connected-gh-first"));
            using var handler = new FakeHttpHandler(req =>
            {
                string u = req.RequestUri!.AbsoluteUri;
                if (u == officialBase + "latest.json") return OkBytes(manifest070);
                if (u == officialBase + "latest.json.sig") return OkBytes(Encoding.UTF8.GetBytes(sig070));
                return new HttpResponseMessage(HttpStatusCode.InternalServerError);
            });
            using var updater = new Updater(store, handler, pubSpki, currentVersion: "0.6.0");

            var res = await updater.CheckForUpdateAsync(isConnected: true);
            check(res.UpdateAvailable && res.SourceLabel == "GitHub Releases" && res.Warning == null,
                  "v060 connected check prefers GitHub Releases first");
            check(handler.Requests.All(r => r.RequestUri!.AbsoluteUri.StartsWith(officialBase, StringComparison.Ordinal)),
                  "v060 connected check did not touch mirror when GitHub succeeded");
        }

        // 5. Connected (isConnected: true) -> GitHub fails (503) -> falls back cleanly to Domestic Mirror!
        {
            var store = new Storage(Path.Combine(tempDir, "check-connected-fallback-mirror"));
            using var handler = new FakeHttpHandler(req =>
            {
                string u = req.RequestUri!.AbsoluteUri;
                if (u.StartsWith(officialBase, StringComparison.Ordinal))
                    return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
                if (u == mirrorBase + "latest.json") return OkBytes(manifest070);
                if (u == mirrorBase + "latest.json.sig") return OkBytes(Encoding.UTF8.GetBytes(sig070));
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });
            using var updater = new Updater(store, handler, pubSpki, currentVersion: "0.6.0");

            var res = await updater.CheckAsync(isConnected: true);
            check(res.UpdateAvailable && res.SourceLabel == "国内镜像" && res.Warning != null && res.Warning.Contains("GitHub Releases"),
                  "v060 connected check falls back from failed GitHub to Domestic Mirror");
        }

        // 6. Anti-downgrade & min_client_version checks!
        {
            byte[] manifestOld = BuildManifestBytes("0.5.1", 2048, hash, minClientVersion: "0.5.0");
            string sigOld = SignManifest(key, manifestOld);
            var store = new Storage(Path.Combine(tempDir, "check-downgrade"));
            using var handler = new FakeHttpHandler(req =>
            {
                string u = req.RequestUri!.AbsoluteUri;
                if (u.EndsWith("latest.json", StringComparison.Ordinal)) return OkBytes(manifestOld);
                if (u.EndsWith("latest.json.sig", StringComparison.Ordinal)) return OkBytes(Encoding.UTF8.GetBytes(sigOld));
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });
            using var updater = new Updater(store, handler, pubSpki, currentVersion: "0.6.0");
            var res = await updater.CheckAsync(new UpdateSettings(true, ""), recordLastChecked: false);
            check(!res.UpdateAvailable && res.Eligible, "v060 anti-downgrade: signed 0.5.1 reports UpdateAvailable=false on 0.6.0");
        }
        {
            byte[] manifestMinHigh = BuildManifestBytes("0.7.0", 2048, hash, minClientVersion: "0.6.5");
            string sigMinHigh = SignManifest(key, manifestMinHigh);
            var store = new Storage(Path.Combine(tempDir, "check-min-ver"));
            using var handler = new FakeHttpHandler(req =>
            {
                string u = req.RequestUri!.AbsoluteUri;
                if (u.EndsWith("latest.json", StringComparison.Ordinal)) return OkBytes(manifestMinHigh);
                if (u.EndsWith("latest.json.sig", StringComparison.Ordinal)) return OkBytes(Encoding.UTF8.GetBytes(sigMinHigh));
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });
            using var updater = new Updater(store, handler, pubSpki, currentVersion: "0.6.0");
            var res = await updater.CheckAsync(new UpdateSettings(true, ""), recordLastChecked: false);
            check(res.UpdateAvailable && !res.Eligible, "v060 min_client_version=0.6.5 marks 0.6.0 as UpdateAvailable=true, Eligible=false");
        }

        // 7. HTTPS -> HTTP downgrade redirect strictly blocked!
        {
            var store = new Storage(Path.Combine(tempDir, "check-downgrade-redirect"));
            using var handler = new FakeHttpHandler(_ => RedirectTo("http://objects.githubusercontent.com/evil/latest.json"));
            using var updater = new Updater(store, handler, pubSpki, currentVersion: "0.6.0");
            bool blocked = false;
            try
            {
                await updater.CheckAsync(new UpdateSettings(true, ""), recordLastChecked: false);
            }
            catch (InputError ex)
            {
                blocked = ex.Message.Contains("降级") || ex.Message.Contains("HTTP");
            }
            check(blocked, "v060 HTTPS -> HTTP downgrade redirect strictly blocked");
        }

        // 8. Redirect to loopback IP strictly blocked (anti-SSRF)!
        {
            var store = new Storage(Path.Combine(tempDir, "check-ssrf-redirect"));
            using var handler = new FakeHttpHandler(_ => RedirectTo("https://127.0.0.1/latest.json"));
            using var updater = new Updater(store, handler, pubSpki, currentVersion: "0.6.0");
            bool blocked = false;
            try
            {
                await updater.CheckAsync(new UpdateSettings(true, ""), recordLastChecked: false);
            }
            catch (InputError)
            {
                blocked = true;
            }
            check(blocked, "v060 redirect to loopback IP strictly blocked");
        }
    }

    static byte[] CreateSyntheticReleaseZip(string version, Dictionary<string, byte[]> files, bool addZipSlipEntry = false)
    {
        string prefix = $"Xingzhou-Connect-{version}/";
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var sums = new StringBuilder();
            foreach (var (rel, content) in files.OrderBy(kv => kv.Key, StringComparer.Ordinal))
            {
                var entry = zip.CreateEntry(prefix + rel, CompressionLevel.Optimal);
                using (var s = entry.Open())
                    s.Write(content, 0, content.Length);
                string hex = Convert.ToHexStringLower(SHA256.HashData(content));
                sums.Append(hex).Append("  ").Append(rel).Append('\n');
            }

            var sumEntry = zip.CreateEntry(prefix + "SHA256SUMS", CompressionLevel.Optimal);
            byte[] sumBytes = Encoding.UTF8.GetBytes(sums.ToString());
            using (var s = sumEntry.Open())
                s.Write(sumBytes, 0, sumBytes.Length);

            if (addZipSlipEntry)
            {
                var evil = zip.CreateEntry(prefix + "../../evil.txt", CompressionLevel.Optimal);
                using var s = evil.Open();
                s.Write("pwned"u8);
            }
        }
        return ms.ToArray();
    }

    static void PopulateMockInstallDir(string dir, string marker)
    {
        Directory.CreateDirectory(dir);
        Directory.CreateDirectory(Path.Combine(dir, "browser"));
        Directory.CreateDirectory(Path.Combine(dir, "docs"));
        File.WriteAllText(Path.Combine(dir, "Xingzhou.Connect.exe"), $"EXE-{marker}");
        File.WriteAllText(Path.Combine(dir, "README.md"), $"README-{marker}");
        File.WriteAllText(Path.Combine(dir, "browser", "manifest.json"), $"{{\"v\":\"{marker}\"}}");
        File.WriteAllText(Path.Combine(dir, "docs", "SERVER.md"), $"SERVER-{marker}");
        File.WriteAllText(Path.Combine(dir, "my-notes.txt"), "USER-NOTES-KEEP-ME");
    }

    static async Task VerifyDownloadStageApplyRollbackAndCleanup(string tempDir, Action<bool, string> check)
    {
        var (key, pubSpki) = CreateTestKeyPair();
        using var _ = key;

        string mirrorBase = Updater.DefaultMirrorBaseUrl;
        string officialBase = Updater.OfficialGitHubBaseUrl;

        var v070Files = new Dictionary<string, byte[]>
        {
            ["Xingzhou.Connect.exe"] = Encoding.UTF8.GetBytes("EXE-0.7.0-" + new string('X', 256)),
            ["README.md"] = Encoding.UTF8.GetBytes("README-0.7.0-UPDATED"),
            ["browser/manifest.json"] = Encoding.UTF8.GetBytes("""{"v":"0.7.0"}"""),
            ["docs/SERVER.md"] = Encoding.UTF8.GetBytes("SERVER-0.7.0")
        };
        byte[] validZip = CreateSyntheticReleaseZip("0.7.0", v070Files);
        string validZipHash = Convert.ToHexStringLower(SHA256.HashData(validZip));
        byte[] manifestBytes = BuildManifestBytes("0.7.0", validZip.Length, validZipHash);
        string manifestSig = SignManifest(key, manifestBytes);

        // 1. Full end-to-end: CheckAsync (mirror) -> DownloadAndStageAsync (mirror asset fails -> falls back to GitHub!) -> ApplyStagedUpdate -> CleanupAfterUpdate.
        {
            var store = new Storage(Path.Combine(tempDir, "e2e-apply-store"));
            string targetDir = Path.Combine(tempDir, "e2e-install");
            PopulateMockInstallDir(targetDir, "0.6.0");

            using var handler = new FakeHttpHandler(req =>
            {
                string u = req.RequestUri!.AbsoluteUri;
                if (u == mirrorBase + "latest.json") return OkBytes(manifestBytes);
                if (u == mirrorBase + "latest.json.sig") return OkBytes(Encoding.UTF8.GetBytes(manifestSig));
                if (u == mirrorBase + "Xingzhou-Connect-0.7.0.zip") return new HttpResponseMessage(HttpStatusCode.BadGateway);
                if (u == officialBase + "Xingzhou-Connect-0.7.0.zip") return OkBytes(validZip);
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            bool selfCheckCalled = false;
            var stages = new List<string>();
            var progress = new SyncProgress<UpdateProgress>(p => stages.Add(p.Stage));

            using var updater = new Updater(
                store,
                handler,
                pubSpki,
                currentVersion: "0.6.0",
                verifyStagedExe: (exePath, _) =>
                {
                    selfCheckCalled = File.Exists(exePath);
                    return Task.FromResult(selfCheckCalled);
                });

            var checkRes = await updater.CheckAsync(isConnected: false);
            check(checkRes.UpdateAvailable && checkRes.SourceLabel == "国内镜像", "v060 e2e check from mirror");

            var staged = await updater.DownloadAndStageAsync(checkRes, targetDir, progress, isConnected: false);
            check(selfCheckCalled, "v060 e2e self-check callback invoked on staged exe");
            check(staged.TargetWritable && staged.SourceLabel == "GitHub Releases",
                  "v060 e2e asset download fell back to GitHub Releases and verified writable target");
            check(stages.Contains("downloading") && stages.Contains("extracting") && stages.Contains("verifying") && stages.Contains("selfcheck") && stages.Contains("staged"),
                  "v060 e2e reported all progress stages");

            int applyRc = Updater.ApplyStagedUpdate(0, staged.PackageDir, targetDir, launchUpdated: false);
            check(applyRc == 0, "v060 e2e ApplyStagedUpdate returned 0");
            check(File.ReadAllText(Path.Combine(targetDir, "Xingzhou.Connect.exe")).StartsWith("EXE-0.7.0-", StringComparison.Ordinal),
                  "v060 e2e Xingzhou.Connect.exe updated to 0.7.0");
            check(File.ReadAllText(Path.Combine(targetDir, "README.md")) == "README-0.7.0-UPDATED",
                  "v060 e2e README.md updated");
            check(File.ReadAllText(Path.Combine(targetDir, "browser", "manifest.json")) == """{"v":"0.7.0"}""",
                  "v060 e2e nested browser/manifest.json updated");
            check(File.ReadAllText(Path.Combine(targetDir, "my-notes.txt")) == "USER-NOTES-KEEP-ME",
                  "v060 e2e unrelated user file my-notes.txt preserved");

            string[] backups = Directory.GetDirectories(targetDir, ".update-backup-*");
            check(backups.Length == 1 && File.ReadAllText(Path.Combine(backups[0], "README.md")) == "README-0.6.0",
                  "v060 e2e backup dir holds original 0.6.0 files");

            // CleanupAfterUpdate removes backupDir and stagingRoot, while ignoring unrelated dirs!
            string innocentDir = Path.Combine(tempDir, "do-not-delete");
            string outsideStaging = Path.Combine(tempDir, "staging-outside");
            Directory.CreateDirectory(innocentDir);
            Directory.CreateDirectory(outsideStaging);

            Updater.CleanupAfterUpdate(store, innocentDir, outsideStaging);
            check(Directory.Exists(innocentDir) && Directory.Exists(outsideStaging),
                  "v060 CleanupAfterUpdate refuses to delete unrelated or out-of-scope folders");

            Updater.CleanupAfterUpdate(store, backups[0], staged.StagingRoot);
            check(!Directory.Exists(backups[0]) && !Directory.Exists(staged.StagingRoot),
                  "v060 CleanupAfterUpdate cleans verified .update-backup-* and staging-* folders");
        }

        // 2. Corrupted ZIP hash rejected & staging folder cleaned up!
        {
            var store = new Storage(Path.Combine(tempDir, "corrupt-zip-store"));
            string targetDir = Path.Combine(tempDir, "corrupt-zip-install");
            PopulateMockInstallDir(targetDir, "0.6.0");

            byte[] corruptZip = validZip.ToArray();
            corruptZip[^1] ^= 0xFF;

            using var handler = new FakeHttpHandler(req =>
            {
                string u = req.RequestUri!.AbsoluteUri;
                if (u.EndsWith("latest.json", StringComparison.Ordinal)) return OkBytes(manifestBytes);
                if (u.EndsWith("latest.json.sig", StringComparison.Ordinal)) return OkBytes(Encoding.UTF8.GetBytes(manifestSig));
                if (u.EndsWith("Xingzhou-Connect-0.7.0.zip", StringComparison.Ordinal)) return OkBytes(corruptZip);
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });
            using var updater = new Updater(store, handler, pubSpki, currentVersion: "0.6.0", verifyStagedExe: (_, _) => Task.FromResult(true));
            var checkRes = await updater.CheckAsync(new UpdateSettings(true, ""), recordLastChecked: false);

            bool rejected = false;
            try
            {
                await updater.DownloadAndStageAsync(checkRes, targetDir);
            }
            catch (InputError)
            {
                rejected = true;
            }
            check(rejected, "v060 corrupted ZIP hash rejected");
            check(Directory.GetDirectories(store.UpdatesFolder, "staging-*").Length == 0,
                  "v060 corrupted ZIP leaves zero staging folders behind");
        }

        // 3. Zip-Slip ../../evil.txt inside validly signed ZIP rejected & nothing written outside!
        {
            var store = new Storage(Path.Combine(tempDir, "zipslip-store"));
            string targetDir = Path.Combine(tempDir, "zipslip-install");
            PopulateMockInstallDir(targetDir, "0.6.0");

            byte[] slipZip = CreateSyntheticReleaseZip("0.7.0", v070Files, addZipSlipEntry: true);
            string slipHash = Convert.ToHexStringLower(SHA256.HashData(slipZip));
            byte[] slipManifest = BuildManifestBytes("0.7.0", slipZip.Length, slipHash);
            string slipSig = SignManifest(key, slipManifest);

            using var handler = new FakeHttpHandler(req =>
            {
                string u = req.RequestUri!.AbsoluteUri;
                if (u.EndsWith("latest.json", StringComparison.Ordinal)) return OkBytes(slipManifest);
                if (u.EndsWith("latest.json.sig", StringComparison.Ordinal)) return OkBytes(Encoding.UTF8.GetBytes(slipSig));
                if (u.EndsWith("Xingzhou-Connect-0.7.0.zip", StringComparison.Ordinal)) return OkBytes(slipZip);
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });
            using var updater = new Updater(store, handler, pubSpki, currentVersion: "0.6.0", verifyStagedExe: (_, _) => Task.FromResult(true));
            var checkRes = await updater.CheckAsync(new UpdateSettings(true, ""), recordLastChecked: false);

            bool rejected = false;
            try
            {
                await updater.DownloadAndStageAsync(checkRes, targetDir);
            }
            catch (InputError)
            {
                rejected = true;
            }
            check(rejected, "v060 Zip-Slip ../../evil.txt entry rejected");
            check(!File.Exists(Path.Combine(store.UpdatesFolder, "evil.txt")) &&
                  Directory.GetDirectories(store.UpdatesFolder, "staging-*").Length == 0,
                  "v060 Zip-Slip wrote nothing and cleaned staging");
        }

        // 4. Transactional Rollback during ApplyStagedUpdate:
        //    (A) Pre-flight tampered staged file vs SHA256SUMS -> returns 9, target untouched.
        //    (B) Mid-apply failure after moving existing files into backup -> rolls back & restores ALL original files cleanly!
        {
            var store = new Storage(Path.Combine(tempDir, "rollback-store"));
            string targetDir = Path.Combine(tempDir, "rollback-install");
            PopulateMockInstallDir(targetDir, "0.6.0");

            using var handler = new FakeHttpHandler(req =>
            {
                string u = req.RequestUri!.AbsoluteUri;
                if (u.EndsWith("latest.json", StringComparison.Ordinal)) return OkBytes(manifestBytes);
                if (u.EndsWith("latest.json.sig", StringComparison.Ordinal)) return OkBytes(Encoding.UTF8.GetBytes(manifestSig));
                if (u.EndsWith("Xingzhou-Connect-0.7.0.zip", StringComparison.Ordinal)) return OkBytes(validZip);
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });
            using var updater = new Updater(store, handler, pubSpki, currentVersion: "0.6.0", verifyStagedExe: (_, _) => Task.FromResult(true));
            var checkRes = await updater.CheckAsync(new UpdateSettings(true, ""), recordLastChecked: false);
            var staged = await updater.DownloadAndStageAsync(checkRes, targetDir);

            // (A) Tamper staged README.md -> ApplyStagedUpdate rejects before touching targetDir.
            string stagedReadme = Path.Combine(staged.PackageDir, "README.md");
            string origStagedReadme = File.ReadAllText(stagedReadme);
            File.WriteAllText(stagedReadme, "TAMPERED-ON-DISK");
            int tamperRc = Updater.ApplyStagedUpdate(0, staged.PackageDir, targetDir, launchUpdated: false);
            check(tamperRc == 9, "v060 rollback-A tampered staged file returns 9");
            check(File.ReadAllText(Path.Combine(targetDir, "README.md")) == "README-0.6.0" &&
                  Directory.GetDirectories(targetDir, ".update-backup-*").Length == 0,
                  "v060 rollback-A leaves original install untouched");

            // Restore valid staged file for mid-apply rollback test (B).
            File.WriteAllText(stagedReadme, origStagedReadme);

            // (B) Plant a directory collision at targetDir\docs\SERVER.md so earlier files (Xingzhou.Connect.exe, README.md,
            //     browser/manifest.json) are moved to backup and partially copied before docs/SERVER.md copy throws!
            string collisionPath = Path.Combine(targetDir, "docs", "SERVER.md");
            File.Delete(collisionPath);
            Directory.CreateDirectory(collisionPath);

            int midFailRc = Updater.ApplyStagedUpdate(0, staged.PackageDir, targetDir, launchUpdated: false);
            check(midFailRc == 9, "v060 rollback-B mid-apply collision returns 9");
            check(File.ReadAllText(Path.Combine(targetDir, "Xingzhou.Connect.exe")) == "EXE-0.6.0",
                  "v060 rollback-B restored original Xingzhou.Connect.exe");
            check(File.ReadAllText(Path.Combine(targetDir, "README.md")) == "README-0.6.0",
                  "v060 rollback-B restored original README.md");
            check(File.ReadAllText(Path.Combine(targetDir, "browser", "manifest.json")) == """{"v":"0.6.0"}""",
                  "v060 rollback-B restored original browser/manifest.json");
            check(File.ReadAllText(Path.Combine(targetDir, "my-notes.txt")) == "USER-NOTES-KEEP-ME",
                  "v060 rollback-B preserved unrelated user file my-notes.txt");
            check(Directory.GetDirectories(targetDir, ".update-backup-*").Length == 0,
                  "v060 rollback-B removed empty backup directory after restoring");
        }
    }

    sealed class SyncProgress<T>(Action<T> onReport) : IProgress<T>
    {
        public void Report(T value) => onReport(value);
    }
}
