using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xingzhou;

static class CoreV050Tests
{
    static string HexUpper32() => Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    static string HexLower32() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
    static string HexLower16() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));

    static byte[] MakeSyntheticElf(string arch, byte tag)
    {
        byte[] elf = new byte[1 << 20];
        new byte[] { 127, 69, 76, 70, 2, 1 }.CopyTo(elf, 0);
        elf[18] = arch == "arm64" ? (byte)183 : (byte)62;
        elf[64] = tag;
        elf[65] = (byte)(tag ^ 0x5A);
        return elf;
    }

    static Components MakeDummyComponents(string dir)
    {
        string pkgDir = Path.Combine(dir, "pkg");
        Directory.CreateDirectory(pkgDir);
        var infos = new[] { "awg", "tcp", "tls", "wg" }
            .Select(m => new EngineInfo(m, 10, new string('A', 64), new string('B', 64)))
            .ToArray();
        File.WriteAllText(Path.Combine(pkgDir, "catalog.json"), JsonSerializer.Serialize(infos));
        return new Components(new Storage(Path.Combine(dir, "comp")), n => File.OpenRead(Path.Combine(pkgDir, n)));
    }

    public static async Task Verify(Action<bool, string> check, Action<Action, string> refuse)
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "xingzhou-v050-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            VerifyVersionContract(check);
            VerifyDeployTargetAndServerLink(tempDir, check, refuse);
            VerifyServerStateValidation(tempDir, check, refuse);
            await VerifyEndToEndLifecycle(tempDir, "amd64", check);
            await VerifyEndToEndLifecycle(tempDir, "arm64", check);
            await VerifyInterruptedHandoverAndCollect(tempDir, check);
            await VerifyTamperedClaimRejectedBeforeSaveOrAck(tempDir, check);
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
        check(XingzhouContract.ClientVersion == "0.8.0", "v050 XingzhouContract.ClientVersion == 0.8.0");
        check(DiagnosticReport.ClientVersion == "0.8.0", "v050 DiagnosticReport.ClientVersion == 0.8.0");
    }

    static (string IdPath, string KnownHostsPath) CreateDummySshFiles(string tempDir)
    {
        string idPath = Path.Combine(tempDir, "deploy_key");
        string khPath = Path.Combine(tempDir, "known_hosts");
        if (!File.Exists(idPath)) File.WriteAllText(idPath, "placeholder-key");
        if (!File.Exists(khPath)) File.WriteAllText(khPath, "placeholder-known-hosts");
        return (idPath, khPath);
    }

    static void VerifyDeployTargetAndServerLink(string tempDir, Action<bool, string> check, Action<Action, string> refuse)
    {
        var (idPath, khPath) = CreateDummySshFiles(tempDir);

        // Valid TLS targets: port 443, 8443, 1, 65535; default SNI, custom SNI; auto and explicit WanDev.
        var tlsDefault = new DeployTarget("203.0.113.50", 22, "root", idPath, khPath, "tls", 443);
        tlsDefault.Check();
        check(tlsDefault.EffectiveSni == DeployTarget.DefaultTlsSni && tlsDefault.EffectiveSni == "node-01.xingzhou.internal",
              "v050 DeployTarget default EffectiveSni");
        check(tlsDefault.EffectiveWanDev == "auto", "v050 DeployTarget default EffectiveWanDev == auto");

        var tlsCustom = new DeployTarget("198.51.100.50", 2222, "ops_user", idPath, khPath, "tls", 8443, "  Edge-01.Example.ORG ", " enp1s0 ");
        tlsCustom.Check();
        check(tlsCustom.EffectiveSni == "edge-01.example.org", "v050 DeployTarget normalizes custom SNI");
        check(tlsCustom.EffectiveWanDev == "enp1s0", "v050 DeployTarget trims explicit WanDev");

        (tlsDefault with { Port = 1, WanDev = "eth0_1" }).Check();
        (tlsDefault with { Port = 65535, WanDev = "ens3.100" }).Check();
        (tlsDefault with { WanDev = "auto" }).Check();
        check(true, "v050 DeployTarget accepts valid TLS ports and wan-dev names");

        // WG/AWG port 1024..65535 intact.
        var wgOk = new DeployTarget("203.0.113.50", 22, "root", idPath, khPath, "wg", 51820);
        wgOk.Check();
        (wgOk with { Port = 1024, Mode = "awg" }).Check();
        refuse(() => (wgOk with { Port = 443 }).Check(), "v050 WG still rejects port 443 (< 1024)");
        refuse(() => (wgOk with { Mode = "awg", Port = 80 }).Check(), "v050 AWG still rejects port 80 (< 1024)");

        // TLS invalid ports.
        foreach (int badPort in new[] { 22, 0, -1, 65536 })
            refuse(() => (tlsDefault with { Port = badPort }).Check(), $"v050 TLS rejects port {badPort}");

        // TLS SNI exact 253 / 254 length boundary and invalid forms.
        string maxValidSni = new string('a', 62) + "." + new string('b', 62) + "." + new string('c', 62) + "." + new string('d', 60) + ".com";
        check(maxValidSni.Length == 253, "v050 exact 253-char valid SNI boundary");
        (tlsDefault with { Sni = maxValidSni }).Check();
        string longSni = new string('a', 62) + "." + new string('b', 62) + "." + new string('c', 62) + "." + new string('d', 61) + ".com";
        check(longSni.Length == 254, "v050 exact 254-char oversized SNI boundary");
        foreach (string badSni in new[]
        {
            "localhost",
            "-bad.example.org",
            "bad-.example.org",
            "edge.123",
            "edge.example.org;id",
            "edge.example.org $(id)",
            "edge.example.org/path",
            "edge.example.org\nid",
            longSni
        })
            refuse(() => (tlsDefault with { Sni = badSni }).Check(), "v050 TLS rejects invalid SNI: " + badSni.Replace("\n", "\\n"));

        // TLS invalid WanDev.
        foreach (string badDev in new[]
        {
            "-eth0",
            "eth0;id",
            "eth0 && ls",
            "eth 0",
            "eth0/1",
            "eth0$x",
            "eth0\nid",
            new string('a', 33)
        })
            refuse(() => (tlsDefault with { WanDev = badDev }).Check(), "v050 TLS rejects invalid WanDev: " + badDev.Replace("\n", "\\n"));

        // Invalid hosts.
        foreach (string badHost in new[] { "127.0.0.1", "169.254.1.10", "1.1.1.1", "10.99.0.2", "example.org", "0.0.0.0", "224.0.0.1" })
            refuse(() => (tlsDefault with { Host = badHost }).Check(), "v050 TLS rejects invalid host: " + badHost);

        // Closed Invoke command allowlist and atom validation.
        foreach (string cmd in new[]
        {
            "status", "plan", "install", "claim", "ack", "restart", "upgrade", "rollback", "uninstall",
            "status-tls", "plan-tls", "install-tls", "claim-tls", "ack-tls", "restart-tls", "upgrade-tls", "rollback-tls", "uninstall-tls"
        })
            ServerLink.ValidateInvokeArgs([cmd]);
        string maxAtom = new string('a', 249) + ".com";
        check(maxAtom.Length == 253, "v050 maxAtom length == 253");
        ServerLink.ValidateInvokeArgs(["plan-tls", "--host", "203.0.113.50", "--port", "443", "--sni", maxAtom, "--wan-dev", "eth0_1"]);
        check(true, "v050 ServerLink.ValidateInvokeArgs accepts all 18 commands and 253-char atoms with underscore");

        refuse(() => ServerLink.ValidateInvokeArgs([]), "v050 Invoke rejects empty args");
        refuse(() => ServerLink.ValidateInvokeArgs(["serve-tls"]), "v050 Invoke rejects unknown command serve-tls");
        refuse(() => ServerLink.ValidateInvokeArgs(["status-tls", "--sni", "a.b;id"]), "v050 Invoke rejects semicolon");
        refuse(() => ServerLink.ValidateInvokeArgs(["status-tls", "--sni", "a.b$(id)"]), "v050 Invoke rejects subshell");
        refuse(() => ServerLink.ValidateInvokeArgs(["status-tls", "--sni", "a b"]), "v050 Invoke rejects space");
        refuse(() => ServerLink.ValidateInvokeArgs(["status-tls", "--sni", "a/b"]), "v050 Invoke rejects slash");
        refuse(() => ServerLink.ValidateInvokeArgs(["status-tls", "--sni", new string('a', 254)]), "v050 Invoke rejects > 253 char atom");
        refuse(() => ServerLink.ValidateInvokeArgs(Enumerable.Repeat("status-tls", 17).ToArray()), "v050 Invoke rejects > 16 args");

        // ServerLink.Failure mappings for TLS rollback and port busy.
        var rbErr = ServerLink.Failure("XZ_SERVER: INSTALL_TLS_ROLLED_BACK: start failed");
        check(rbErr.Message == "AnyTLS 安装启动失败，已自动撤销本轮安装并确认服务不存在。", "v050 Failure maps INSTALL_TLS_ROLLED_BACK");
        var busyErr = ServerLink.Failure("XZ_SERVER: PORT_BUSY: tcp 443 in use");
        check(busyErr.Message == "服务器端口已被占用，请更换空闲端口后重新检查。", "v050 Failure maps PORT_BUSY");
    }

    static void VerifyServerStateValidation(string tempDir, Action<bool, string> check, Action<Action, string> refuse)
    {
        var (idPath, khPath) = CreateDummySshFiles(tempDir);
        var target = new DeployTarget("203.0.113.50", 22, "root", idPath, khPath, "tls", 443);

        // absent
        var absent = new ServerState { State = "absent" };
        absent.Validate(target, "");
        refuse(() => (absent with { Port = 443 }).Validate(target, ""), "v050 absent rejects non-zero port");
        refuse(() => (absent with { BbrEnabled = true }).Validate(target, ""), "v050 absent rejects BbrEnabled=true");
        refuse(() => (absent with { SNI = target.EffectiveSni }).Validate(target, ""), "v050 absent rejects non-empty SNI");

        // planned (resolves WanDev from "auto" -> "enp1s0", preserves BbrEnabled both true/false)
        var planned = new ServerState
        {
            State = "planned",
            Mode = "tls",
            Host = target.Host,
            Port = target.Port,
            SNI = target.EffectiveSni,
            WanDev = "enp1s0",
            Version = "0.5.0",
            BbrEnabled = true
        };
        planned.Validate(target, "");
        planned.Validate(target, "192.168.1.5"); // TLS does not bind Source to LAN source
        (planned with { BbrEnabled = false }).Validate(target, "");
        check(planned.BbrEnabled, "v050 planned preserves BbrEnabled=true");

        refuse(() => (planned with { SNI = "other.example.org" }).Validate(target, ""), "v050 planned rejects mismatched SNI");
        refuse(() => (planned with { Enabled = true }).Validate(target, ""), "v050 planned rejects Enabled=true");
        refuse(() => (planned with { CanClaim = true }).Validate(target, ""), "v050 planned rejects CanClaim=true");
        refuse(() => (planned with { CertSHA256 = HexUpper32() }).Validate(target, ""), "v050 planned rejects CertSHA256");
        refuse(() => (planned with { WanDev = "" }).Validate(target, ""), "v050 planned rejects empty WanDev");
        refuse(() => (planned with { Source = "192.168.1.5" }).Validate(target, "192.168.1.5"), "v050 TLS planned rejects non-empty Source");

        // ready / stopped / recovery
        string id = HexLower16();
        string stamp = HexLower16();
        string hash1 = HexLower32();
        string hash2 = HexLower32();
        string cert = HexUpper32();
        var ready = new ServerState
        {
            State = "ready",
            ID = id,
            Stamp = stamp,
            Mode = "tls",
            Host = target.Host,
            Port = target.Port,
            Version = "0.5.0",
            SHA256 = hash1,
            Active = true,
            Enabled = true,
            PID = 1234,
            SNI = "existing.example.org",
            CertSHA256 = cert,
            WanDev = "enp1s0",
            BbrEnabled = true
        };
        ready.Validate(target, "");
        check(ready.Running && ready.BbrEnabled, "v050 ready state valid and Running=true");

        // JSON round-trip preserves new TLS fields.
        var roundTrip = JsonSerializer.Deserialize<ServerState>(JsonSerializer.SerializeToUtf8Bytes(ready))!;
        roundTrip.Validate(target, "");
        check(roundTrip == ready && roundTrip.BbrEnabled && roundTrip.CertSHA256 == cert && roundTrip.SNI == "existing.example.org" && roundTrip.WanDev == "enp1s0",
              "v050 ServerState JSON round-trip preserves SNI, CertSHA256, WanDev, BbrEnabled");

        var stopped = ready with { State = "stopped", Active = false, PID = 0 };
        stopped.Validate(target, "");
        check(!stopped.Running, "v050 stopped state valid");

        var recovery = ready with { State = "recovery", Active = false, PID = 0, Recoverable = true };
        recovery.Validate(target, "");
        check(recovery.Recoverable && !recovery.Running, "v050 recovery state valid");

        // Port mismatch helpful error message.
        try
        {
            (ready with { Port = 8443 }).Validate(target, "");
            throw new Exception("Expected port mismatch rejection");
        }
        catch (InputError ex)
        {
            check(ex.Message.Contains("8443") && ex.Message.Contains("existing.example.org") && ex.Message.Contains("AnyTLS"),
                  "v050 TLS port mismatch returns helpful message with actual port and SNI");
        }

        // Reject invalid ports on mismatch (22 / 0 / 70000).
        refuse(() => (ready with { Port = 22 }).Validate(target, ""), "v050 TLS rejects reported port 22");
        refuse(() => (ready with { Port = 0 }).Validate(target, ""), "v050 TLS rejects reported port 0");

        // Reject missing/tampered CertSHA256, invalid SNI, invalid WanDev, bad state flags, bad previous hash.
        foreach (var bad in new[]
        {
            ready with { CertSHA256 = "" },
            ready with { CertSHA256 = cert.ToLowerInvariant() },
            ready with { CertSHA256 = cert[..62] },
            ready with { SNI = "" },
            ready with { SNI = "Bad.Example.Org" },
            ready with { SNI = "no-dot" },
            ready with { WanDev = "" },
            ready with { WanDev = "eth0;id" },
            ready with { Mode = "wg" },
            ready with { Host = "203.0.113.99" },
            ready with { Source = "192.168.1.5" },
            ready with { Active = false },
            ready with { PID = 0 },
            ready with { Recoverable = true },
            ready with { Previous = "0.4.9", PreviousHash = hash1 },
            ready with { Previous = "", PreviousHash = hash2 },
            ready with { Previous = "0.4.9", PreviousHash = "" }
        })
            refuse(() => bad.Validate(target, ""), "v050 TLS ServerState rejects tampered/inconsistent state");
    }

    sealed class FakeTlsServer : IRemoteServerLink
    {
        readonly string hostname;
        readonly string arch;
        public string Local => "";
        public DeployTarget Target { get; set; }

        public List<string[]> Commands { get; } = [];
        public bool FailNextClaim { get; set; }
        public Func<string, string>? MutateClaimJson { get; set; }

        public string State { get; set; } = "absent";
        public string ID { get; set; } = "";
        public string Stamp { get; set; } = "";
        public string Version { get; set; } = "";
        public string CurrentHash { get; set; } = "";
        public string PreviousVersion { get; set; } = "";
        public string PreviousHash { get; set; } = "";
        public string SNI { get; set; } = "";
        public string WanDev { get; set; } = "enp1s0";
        public string CertSHA256 { get; set; } = "";
        public string PskHex { get; set; } = "";
        public int Port { get; set; }
        public int PID { get; set; }
        public bool Active { get; set; }
        public bool Enabled { get; set; }
        public bool CanClaim { get; set; }
        public bool Recoverable { get; set; }
        public bool BbrEnabled { get; set; } = true;
        public byte[]? PendingClaimBytes { get; set; }
        public string LastAckReceipt { get; set; } = "";

        readonly Func<string, string> versionForHash;

        public FakeTlsServer(DeployTarget target, string hostname, string arch, Func<string, string> versionForHash)
        {
            Target = target;
            this.hostname = hostname;
            this.arch = arch;
            this.versionForHash = versionForHash;
        }

        public Task<(string Hostname, string Arch)> Identify(CancellationToken ct) =>
            Task.FromResult((hostname, arch));

        ServerState BuildReport() => State == "absent"
            ? new ServerState { State = "absent" }
            : new ServerState
            {
                State = State,
                ID = ID,
                Stamp = Stamp,
                Mode = "tls",
                Host = Target.Host,
                Port = Port,
                Version = Version,
                SHA256 = CurrentHash,
                Previous = PreviousVersion,
                PreviousHash = PreviousHash,
                Active = Active,
                Enabled = Enabled,
                PID = PID,
                CanClaim = CanClaim,
                Recoverable = Recoverable,
                SNI = SNI,
                CertSHA256 = CertSHA256,
                WanDev = WanDev,
                BbrEnabled = BbrEnabled
            };

        static byte[] JsonBytes(ServerState s) => JsonSerializer.SerializeToUtf8Bytes(s);

        static string GetFlag(string[] args, string flag)
        {
            int idx = Array.IndexOf(args, flag);
            if (idx < 0 || idx + 1 >= args.Length) throw new InputError("missing flag " + flag);
            return args[idx + 1];
        }

        public Task<byte[]> Invoke(byte[] image, string[] args, CancellationToken ct)
        {
            // Enforce real ServerLink allowlist & atom regex on every command emitted by Deployment!
            ServerLink.ValidateInvokeArgs(args);
            Commands.Add([.. args]);

            string imageHash = Convert.ToHexStringLower(SHA256.HashData(image));
            string imgVer = versionForHash(imageHash);

            switch (args[0])
            {
                case "status-tls":
                    return Task.FromResult(JsonBytes(BuildReport()));

                case "plan-tls":
                {
                    if (State != "absent") throw new InputError("already installed");
                    string host = GetFlag(args, "--host");
                    int port = int.Parse(GetFlag(args, "--port"), CultureInfo.InvariantCulture);
                    string sni = GetFlag(args, "--sni");
                    string wan = GetFlag(args, "--wan-dev");
                    string resolvedWan = wan == "auto" ? "enp1s0" : wan;
                    return Task.FromResult(JsonBytes(new ServerState
                    {
                        State = "planned",
                        Mode = "tls",
                        Host = host,
                        Port = port,
                        SNI = sni,
                        WanDev = resolvedWan,
                        Version = imgVer,
                        BbrEnabled = BbrEnabled
                    }));
                }

                case "install-tls":
                {
                    if (State != "absent") throw new InputError("already installed");
                    string host = GetFlag(args, "--host");
                    int port = int.Parse(GetFlag(args, "--port"), CultureInfo.InvariantCulture);
                    string sni = GetFlag(args, "--sni");
                    string wan = GetFlag(args, "--wan-dev");
                    ID = HexLower16();
                    Stamp = HexLower16();
                    Version = imgVer;
                    CurrentHash = imageHash;
                    PreviousVersion = "";
                    PreviousHash = "";
                    Port = port;
                    SNI = sni;
                    WanDev = wan == "auto" ? "enp1s0" : wan;
                    CertSHA256 = HexUpper32();
                    PskHex = HexLower32();
                    State = "ready";
                    Active = true;
                    Enabled = true;
                    PID = 4100;
                    CanClaim = true;
                    Recoverable = false;

                    string claimJson = JsonSerializer.Serialize(new
                    {
                        schema = XingzhouContract.Schema,
                        active_node = "node-01",
                        nodes = new[]
                        {
                            new
                            {
                                id = "node-01",
                                label = "Xingzhou Node 01 (TD-TLS-1)",
                                server = host,
                                port,
                                sni,
                                cert_sha256 = CertSHA256,
                                psk_hex = PskHex,
                                min_idle = 3,
                                max_idle = 8,
                                idle_timeout_sec = 90,
                                padding_min = 16,
                                padding_max = 256,
                                min_server_rev = XingzhouContract.DefaultMinServerRev
                            }
                        }
                    });
                    PendingClaimBytes = new UTF8Encoding(false).GetBytes(claimJson);
                    return Task.FromResult(JsonBytes(BuildReport()));
                }

                case "claim-tls":
                {
                    if (GetFlag(args, "--expect") != Stamp) throw ServerLink.Failure("XZ_SERVER: STALE");
                    if (!CanClaim || PendingClaimBytes == null) throw new InputError("nothing to claim");
                    if (FailNextClaim)
                    {
                        FailNextClaim = false;
                        throw new InputError("模拟网络抖动：claim-tls 连接中断。");
                    }
                    if (MutateClaimJson != null)
                    {
                        string mutated = MutateClaimJson(new UTF8Encoding(false).GetString(PendingClaimBytes));
                        return Task.FromResult(new UTF8Encoding(false).GetBytes(mutated));
                    }
                    return Task.FromResult(PendingClaimBytes.ToArray());
                }

                case "ack-tls":
                {
                    if (GetFlag(args, "--expect") != Stamp) throw ServerLink.Failure("XZ_SERVER: STALE");
                    if (!CanClaim || PendingClaimBytes == null) throw new InputError("nothing to ack");
                    string receipt = GetFlag(args, "--receipt");
                    string expected = Convert.ToHexStringLower(SHA256.HashData(PendingClaimBytes));
                    if (receipt != expected) throw new InputError("receipt mismatch");
                    LastAckReceipt = receipt;
                    CanClaim = false;
                    PendingClaimBytes = null;
                    Stamp = HexLower16();
                    return Task.FromResult(JsonBytes(BuildReport()));
                }

                case "upgrade-tls":
                {
                    if (GetFlag(args, "--expect") != Stamp) throw ServerLink.Failure("XZ_SERVER: STALE");
                    if (State != "ready" || CanClaim) throw new InputError("cannot upgrade");
                    PreviousVersion = Version;
                    PreviousHash = CurrentHash;
                    Version = imgVer;
                    CurrentHash = imageHash;
                    PID += 10;
                    Stamp = HexLower16();
                    return Task.FromResult(JsonBytes(BuildReport()));
                }

                case "rollback-tls":
                {
                    if (GetFlag(args, "--expect") != Stamp) throw ServerLink.Failure("XZ_SERVER: STALE");
                    if (Recoverable)
                    {
                        // Recovery rollback restores Current image cleanly.
                        State = "ready";
                        Active = true;
                        Enabled = true;
                        PID = 4300;
                        Recoverable = false;
                        Stamp = HexLower16();
                        return Task.FromResult(JsonBytes(BuildReport()));
                    }
                    if (PreviousHash == "") throw ServerLink.Failure("XZ_SERVER: NO_ROLLBACK");
                    (Version, PreviousVersion) = (PreviousVersion, Version);
                    (CurrentHash, PreviousHash) = (PreviousHash, CurrentHash);
                    State = "ready";
                    Active = true;
                    Enabled = true;
                    PID += 10;
                    Stamp = HexLower16();
                    return Task.FromResult(JsonBytes(BuildReport()));
                }

                case "restart-tls":
                {
                    if (GetFlag(args, "--expect") != Stamp) throw ServerLink.Failure("XZ_SERVER: STALE");
                    if (State is not ("ready" or "stopped")) throw new InputError("cannot restart");
                    State = "ready";
                    Active = true;
                    Enabled = true;
                    PID = PID > 1 ? PID + 10 : 4400;
                    Stamp = HexLower16();
                    return Task.FromResult(JsonBytes(BuildReport()));
                }

                case "uninstall-tls":
                {
                    if (GetFlag(args, "--expect") != Stamp) throw ServerLink.Failure("XZ_SERVER: STALE");
                    State = "absent";
                    ID = Stamp = Version = CurrentHash = PreviousVersion = PreviousHash = SNI = CertSHA256 = WanDev = PskHex = "";
                    Port = PID = 0;
                    Active = Enabled = CanClaim = Recoverable = false;
                    PendingClaimBytes = null;
                    return Task.FromResult(JsonBytes(BuildReport()));
                }

                default:
                    throw new InputError("unexpected command: " + args[0]);
            }
        }
    }

    static async Task VerifyEndToEndLifecycle(string tempDir, string arch, Action<bool, string> check)
    {
        string runDir = Path.Combine(tempDir, "lifecycle-" + arch);
        var storage = new Storage(Path.Combine(runDir, "vault"));
        var parts = MakeDummyComponents(Path.Combine(runDir, "parts"));
        var (idPath, khPath) = CreateDummySshFiles(tempDir);

        byte[] imgV1 = MakeSyntheticElf(arch, 0x11);
        byte[] imgV2 = MakeSyntheticElf(arch, 0x22);
        string hashV1 = Convert.ToHexStringLower(SHA256.HashData(imgV1));
        string hashV2 = Convert.ToHexStringLower(SHA256.HashData(imgV2));
        byte[] activeImage = imgV1;

        var target = new DeployTarget("203.0.113.50", 22, "root", idPath, khPath, "tls", 443, "", "");
        target.Check();

        var fake = new FakeTlsServer(target, "tokyo-01", arch, h => h == hashV1 ? "0.5.0" : "0.5.1");
        int checkedNodes = 0;
        var deploy = new Deployment(
            storage,
            parts,
            a => { if (a != arch) throw new InputError("wrong arch"); return new MemoryStream(activeImage, false); },
            t => { fake.Target = t; return fake; },
            (node, _) => { Validation.Check(node); checkedNodes++; return Task.CompletedTask; });

        // 1. Fresh Inspect -> status-tls (absent) -> plan-tls (planned).
        var plan1 = await deploy.Inspect(target);
        check(plan1.CanInstall && !plan1.CanUpgrade && !plan1.CanRollback, $"v050 {arch} fresh Inspect CanInstall=true");
        check(plan1.Architecture == arch && plan1.ImageHash == hashV1, $"v050 {arch} Inspect records arch and v1 hash");
        check(plan1.Remote.State == "planned" && plan1.Remote.SNI == DeployTarget.DefaultTlsSni &&
              plan1.Remote.WanDev == "enp1s0" && plan1.Remote.BbrEnabled, $"v050 {arch} plan-tls returned planned + WanDev + BBR");
        check(fake.Commands.Count == 2 &&
              fake.Commands[0].SequenceEqual(["status-tls"]) &&
              fake.Commands[1].SequenceEqual(["plan-tls", "--host", "203.0.113.50", "--port", "443", "--sni", DeployTarget.DefaultTlsSni, "--wan-dev", "auto"]),
              $"v050 {arch} Inspect emitted exact status-tls + plan-tls args");

        // 2. One-click Apply("install") -> install-tls -> claim-tls -> DPAPI vault + starter rules -> ack-tls.
        fake.Commands.Clear();
        var installed = await deploy.Apply(plan1, "install");
        check(installed.Running && !installed.CanClaim && installed.SHA256 == hashV1 && installed.BbrEnabled,
              $"v050 {arch} Apply(install) completed with CanClaim=false and Running=true");
        check(checkedNodes == 1, $"v050 {arch} nodeChecker ran during install");
        check(fake.Commands.Count == 3 &&
              fake.Commands[0][0] == "install-tls" &&
              fake.Commands[1][0] == "claim-tls" &&
              fake.Commands[2][0] == "ack-tls" &&
              fake.LastAckReceipt.Length == 64,
              $"v050 {arch} install ran install-tls -> claim-tls -> ack-tls with 64-hex receipt");

        // Verify DPAPI vault contains encrypted AnyTLS node with exact identity + starter rules.
        var nodeId = Guid.ParseExact(installed.ID, "N");
        var savedNode = storage.Load(nodeId);
        check(savedNode.Protocol == Protocol.AnyTls &&
              savedNode.Name == "203.0.113.50 · AnyTLS" &&
              savedNode.Host == "203.0.113.50" &&
              savedNode.Port == 443 &&
              savedNode.TlsSni == DeployTarget.DefaultTlsSni &&
              savedNode.TlsCertSha256 == installed.CertSHA256 &&
              savedNode.TlsPskHex == fake.PskHex,
              $"v050 {arch} DPAPI vault node matches server AnyTLS credentials");
        check(savedNode.Apps.Any(r => r.Match == "WeChat.exe" && r.Via == "direct") &&
              savedNode.Apps.Any(r => r.Match == "QQ.exe" && r.Via == "direct") &&
              savedNode.Apps.Any(r => r.Match == "DingTalk.exe" && r.Via == "direct") &&
              savedNode.Apps.Any(r => r.Match == "WeMeetApp.exe" && r.Via == "direct") &&
              savedNode.Apps.Any(r => r.Match == "msedge.exe" && r.Via == "web") &&
              savedNode.Sites.Any(r => r.Match == "chatgpt.com" && r.Via == "proxy" && r.Suffix),
              $"v050 {arch} saved AnyTLS node has starter split-routing rules applied");

        // Verify ciphertext on disk contains NO plaintext PSK and ZERO tls-nodes.json exists anywhere under storage.Root!
        byte[] vaultCipher = File.ReadAllBytes(storage.FileOf(nodeId));
        check(!Encoding.UTF8.GetString(vaultCipher).Contains(fake.PskHex, StringComparison.OrdinalIgnoreCase),
              $"v050 {arch} DPAPI vault file has zero plaintext PSK");
        string[] allFiles = Directory.GetFiles(storage.Root, "*", SearchOption.AllDirectories);
        check(!allFiles.Any(f => Path.GetFileName(f).Equals("tls-nodes.json", StringComparison.OrdinalIgnoreCase)),
              $"v050 {arch} zero plaintext tls-nodes.json created on disk");

        // 5. Apply("upgrade") with v2 image.
        activeImage = imgV2;
        fake.Commands.Clear();
        var planUpgrade = await deploy.Inspect(target);
        check(!planUpgrade.CanInstall && planUpgrade.CanUpgrade && !planUpgrade.CanRollback,
              $"v050 {arch} Inspect with v2 image shows CanUpgrade=true");
        string stampBeforeUpgrade = planUpgrade.Remote.Stamp;
        var upgraded = await deploy.Apply(planUpgrade, "upgrade");
        check(upgraded.Running && upgraded.ID == installed.ID && upgraded.CertSHA256 == installed.CertSHA256 &&
              upgraded.SNI == installed.SNI && upgraded.SHA256 == hashV2 && upgraded.PreviousHash == hashV1 &&
              upgraded.Previous == "0.5.0" && upgraded.Version == "0.5.1",
              $"v050 {arch} Apply(upgrade) updated SHA256/PreviousHash and preserved ID & CertSHA256");
        check(fake.Commands.Last().SequenceEqual(["upgrade-tls", "--expect", stampBeforeUpgrade]),
              $"v050 {arch} upgrade sent exact upgrade-tls --expect STAMP");

        // 6a. Apply("rollback") normal rollback to v1.
        var planRollback = await deploy.Inspect(target);
        check(planRollback.CanRollback && !planRollback.CanUpgrade, $"v050 {arch} post-upgrade Inspect shows CanRollback=true");
        string stampBeforeRollback = planRollback.Remote.Stamp;
        var rolledBack = await deploy.Apply(planRollback, "rollback");
        check(rolledBack.Running && rolledBack.ID == installed.ID && rolledBack.SHA256 == hashV1 &&
              rolledBack.PreviousHash == hashV2 && rolledBack.CertSHA256 == installed.CertSHA256,
              $"v050 {arch} Apply(rollback) restored v1 image cleanly");
        check(fake.Commands.Last().SequenceEqual(["rollback-tls", "--expect", stampBeforeRollback]),
              $"v050 {arch} rollback sent exact rollback-tls --expect STAMP");

        // 6b. Apply("rollback") from recovery state (State == "recovery", Recoverable == true).
        fake.State = "recovery";
        fake.Active = false;
        fake.PID = 0;
        fake.Recoverable = true;
        fake.Stamp = HexLower16();
        var planRecovery = await deploy.Inspect(target);
        check(planRecovery.Remote.State == "recovery" && planRecovery.Remote.Recoverable &&
              planRecovery.CanRollback && !planRecovery.CanUpgrade,
              $"v050 {arch} recovery state exposes CanRollback=true");
        var recovered = await deploy.Apply(planRecovery, "rollback");
        check(recovered.Running && !recovered.Recoverable && recovered.ID == installed.ID && recovered.SHA256 == hashV1,
              $"v050 {arch} recovery Apply(rollback) restored running service");

        // 7. Apply("restart") from ready AND from stopped.
        var planRestart = await deploy.Inspect(target);
        int pidBeforeRestart = planRestart.Remote.PID;
        var restarted = await deploy.Apply(planRestart, "restart");
        check(restarted.Running && restarted.ID == installed.ID && restarted.SHA256 == hashV1 && restarted.PID != pidBeforeRestart,
              $"v050 {arch} Apply(restart) restarted running service");
        check(fake.Commands.Last().SequenceEqual(["restart-tls", "--expect", planRestart.Remote.Stamp]),
              $"v050 {arch} restart sent exact restart-tls --expect STAMP");

        fake.State = "stopped";
        fake.Active = false;
        fake.PID = 0;
        fake.Stamp = HexLower16();
        var planStopped = await deploy.Inspect(target);
        var startedFromStopped = await deploy.Apply(planStopped, "restart");
        check(startedFromStopped.Running && startedFromStopped.ID == installed.ID,
              $"v050 {arch} Apply(restart) starts stopped TLS service");

        // 8. Apply("uninstall") returns absent and preserves local DPAPI node!
        var planUninstall = await deploy.Inspect(target);
        var uninstalled = await deploy.Apply(planUninstall, "uninstall");
        check(uninstalled.State == "absent", $"v050 {arch} Apply(uninstall) returns State=absent");
        check(fake.Commands.Last().SequenceEqual(["uninstall-tls", "--expect", planUninstall.Remote.Stamp]),
              $"v050 {arch} uninstall sent exact uninstall-tls --expect STAMP");
        var preservedNode = storage.Load(nodeId);
        check(preservedNode.TlsPskHex == savedNode.TlsPskHex && preservedNode.TlsCertSha256 == savedNode.TlsCertSha256,
              $"v050 {arch} uninstall preserves local DPAPI node");
    }

    static async Task VerifyInterruptedHandoverAndCollect(string tempDir, Action<bool, string> check)
    {
        string runDir = Path.Combine(tempDir, "handover-recover");
        var storage = new Storage(Path.Combine(runDir, "vault"));
        var parts = MakeDummyComponents(Path.Combine(runDir, "parts"));
        var (idPath, khPath) = CreateDummySshFiles(tempDir);

        byte[] img = MakeSyntheticElf("amd64", 0x33);
        var target = new DeployTarget("198.51.100.77", 22, "root", idPath, khPath, "tls", 8443, "edge.example.org", "eth0");
        target.Check();

        var fake = new FakeTlsServer(target, "osaka-01", "amd64", _ => "0.5.0") { FailNextClaim = true };
        var deploy = new Deployment(
            storage,
            parts,
            _ => new MemoryStream(img, false),
            t => { fake.Target = t; return fake; },
            (node, _) => { Validation.Check(node); return Task.CompletedTask; });

        var plan = await deploy.Inspect(target);
        bool failedDuringClaim = false;
        try
        {
            await deploy.Apply(plan, "install");
        }
        catch (InputError ex)
        {
            failedDuringClaim = ex.Message.Contains("取回") && ex.Message.Contains("勿重装");
        }
        check(failedDuringClaim, "v050 interrupted claim-tls throws handover recovery guidance");
        check(fake.CanClaim && fake.LastAckReceipt == "", "v050 interrupted claim-tls keeps server CanClaim=true and does not ack");
        check(!storage.NodeIds().Any(), "v050 interrupted claim-tls writes no partial vault file");

        // Re-inspect and collect cleanly!
        var pendingPlan = await deploy.Inspect(target);
        check(pendingPlan.Remote.Running && pendingPlan.Remote.CanClaim && !pendingPlan.CanInstall && !pendingPlan.CanUpgrade,
              "v050 re-Inspect after interrupted handover exposes collectable state");

        var collected = await deploy.Apply(pendingPlan, "collect");
        check(collected.Running && !collected.CanClaim && fake.LastAckReceipt.Length == 64,
              "v050 Apply(collect) finishes claim-tls + DPAPI save + ack-tls cleanly");

        var saved = storage.Load(Guid.ParseExact(collected.ID, "N"));
        check(saved.Protocol == Protocol.AnyTls &&
              saved.Host == "198.51.100.77" &&
              saved.Port == 8443 &&
              saved.TlsSni == "edge.example.org" &&
              saved.TlsCertSha256 == collected.CertSHA256 &&
              saved.TlsPskHex == fake.PskHex,
              "v050 collected DPAPI node matches custom port/SNI credentials");
    }

    static async Task VerifyTamperedClaimRejectedBeforeSaveOrAck(string tempDir, Action<bool, string> check)
    {
        var (idPath, khPath) = CreateDummySshFiles(tempDir);
        byte[] img = MakeSyntheticElf("amd64", 0x44);

        var cases = new (string Label, Func<FakeTlsServer, Func<string, string>> Tamper)[]
        {
            ("CertSHA256", f => json => json.Replace(f.CertSHA256, HexUpper32(), StringComparison.Ordinal)),
            ("SNI", f => json => json.Replace(f.SNI, "evil.example.org", StringComparison.Ordinal)),
            ("Port", f => json => json.Replace("\"port\":443", "\"port\":9443", StringComparison.Ordinal))
        };

        foreach (var (label, tamperFactory) in cases)
        {
            string runDir = Path.Combine(tempDir, "tamper-" + label);
            var storage = new Storage(Path.Combine(runDir, "vault"));
            var parts = MakeDummyComponents(Path.Combine(runDir, "parts"));
            var target = new DeployTarget("203.0.113.88", 22, "root", idPath, khPath, "tls", 443);
            var fake = new FakeTlsServer(target, "tamper-host", "amd64", _ => "0.5.0");
            fake.MutateClaimJson = tamperFactory(fake);

            var deploy = new Deployment(
                storage,
                parts,
                _ => new MemoryStream(img, false),
                t => { fake.Target = t; return fake; },
                (node, _) => { Validation.Check(node); return Task.CompletedTask; });

            var plan = await deploy.Inspect(target);
            bool rejected = false;
            try
            {
                await deploy.Apply(plan, "install");
            }
            catch (InputError ex)
            {
                rejected = ex.Message.Contains("不一致") || ex.Message.Contains("交付待确认");
            }
            check(rejected, $"v050 tampered {label} in claim-tls is rejected");
            check(!storage.NodeIds().Any(), $"v050 tampered {label} writes ZERO vault files");
            check(fake.CanClaim && fake.LastAckReceipt == "" && !fake.Commands.Any(c => c[0] == "ack-tls"),
                  $"v050 tampered {label} NEVER sends ack-tls");
        }
    }
}
