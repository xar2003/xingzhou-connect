using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xingzhou;

static class CoreV070Tests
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
        elf[65] = (byte)(tag ^ 0xA5);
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

    static (string IdPath, string KnownHostsPath) CreateDummySshFiles(string tempDir)
    {
        string idPath = Path.Combine(tempDir, "deploy_key");
        string khPath = Path.Combine(tempDir, "known_hosts");
        if (!File.Exists(idPath)) File.WriteAllText(idPath, "placeholder-key");
        if (!File.Exists(khPath)) File.WriteAllText(khPath, "placeholder-known-hosts");
        return (idPath, khPath);
    }

    static string DecodeBase64Url(string b64url)
    {
        string padded = b64url.Replace('-', '+').Replace('_', '/');
        padded += (padded.Length % 4) switch
        {
            2 => "==",
            3 => "=",
            _ => ""
        };
        return Encoding.UTF8.GetString(Convert.FromBase64String(padded));
    }

    public static async Task Verify(Action<bool, string> check, Action<Action, string> refuse)
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "xingzhou-v070-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            VerifyVersionContract(check);
            VerifyMemberHelpers(check, refuse);
            VerifyServerLinkCommandsAndErrors(check, refuse);
            VerifyServerStateCompatibility(tempDir, check, refuse);
            await VerifyMemberOperationsEndToEnd(tempDir, check);
            await VerifyMemberGuardrailsAndTampering(tempDir, check);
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
        check(XingzhouContract.ClientVersion == "0.9.7", "v070 XingzhouContract.ClientVersion == 0.9.7");
        check(DiagnosticReport.ClientVersion == "0.9.7", "v070 DiagnosticReport.ClientVersion == 0.9.7");
        check(Deployment.MaxTlsMembers == 16, "v070 Deployment.MaxTlsMembers == 16");
    }

    static void VerifyMemberHelpers(Action<bool, string> check, Action<Action, string> refuse)
    {
        check(Deployment.NormalizeMemberLabel("张三的手机") == "张三的手机", "v070 label accepts Chinese");
        check(Deployment.NormalizeMemberLabel("  Alice Laptop 01  ") == "Alice Laptop 01", "v070 label trims English and spaces");
        string ascii40 = new string('A', 40);
        string cjk40 = new string('行', 40);
        check(Deployment.NormalizeMemberLabel(ascii40) == ascii40, "v070 label accepts 40 ASCII chars");
        check(Deployment.NormalizeMemberLabel(cjk40) == cjk40, "v070 label accepts 40 CJK chars");

        foreach (string? bad in new[]
        {
            null,
            "",
            "   ",
            "Alice\nBob",
            "\rAlice",
            "Alice\tBob",
            "Alice\0Bob",
            "Alice\u007f",
            new string('A', 41),
            new string('舟', 41),
            string.Concat(Enumerable.Repeat("😀", 21))
        })
        {
            refuse(() => Deployment.NormalizeMemberLabel(bad), "v070 NormalizeMemberLabel rejects invalid input");
            refuse(() => Deployment.EncodeMemberLabelBase64Url(bad!), "v070 EncodeMemberLabelBase64Url rejects invalid input");
        }

        string encZh = Deployment.EncodeMemberLabelBase64Url("  张三 · iPhone 16  ");
        check(!encZh.Contains('+') && !encZh.Contains('/') && !encZh.Contains('='), "v070 Base64URL omits +, /, =");
        check(DecodeBase64Url(encZh) == "张三 · iPhone 16", "v070 Base64URL round-trips Chinese/spaces");

        string encCjk40 = Deployment.EncodeMemberLabelBase64Url(cjk40);
        check(encCjk40.Length == 160 && DecodeBase64Url(encCjk40) == cjk40, "v070 40 CJK chars encode to 160 ASCII Base64URL chars");
        ServerLink.ValidateInvokeArgs(["issue-tls-member", "--expect", HexLower16(), "--label-b64", encCjk40]);
        check(true, "v070 encoded 40-CJK label passes ServerLink.ValidateInvokeArgs");

        check(Deployment.IsValidMemberId("m_0123456789ab"), "v070 IsValidMemberId accepts valid lowercase hex");
        check(Deployment.IsValidMemberId("m_abcdef012345"), "v070 IsValidMemberId accepts a-f hex");
        foreach (string? badId in new[]
        {
            null, "", "owner", "m_0123456789AB", "m_0123456789a", "m_0123456789abc",
            "x_0123456789ab", "m_0123456789ag", "m_0123456789ab;id", "m_0123456789ab\n"
        })
        {
            check(!Deployment.IsValidMemberId(badId), $"v070 IsValidMemberId rejects '{badId ?? "<null>"}'");
        }
    }

    static void VerifyServerLinkCommandsAndErrors(Action<bool, string> check, Action<Action, string> refuse)
    {
        string stamp = HexLower16();
        string memberId = "m_0a1b2c3d4e5f";
        string labelB64 = Deployment.EncodeMemberLabelBase64Url("同事-笔记本");

        ServerLink.ValidateInvokeArgs(["list-tls-members", "--expect", stamp]);
        ServerLink.ValidateInvokeArgs(["issue-tls-member", "--expect", stamp, "--label-b64", labelB64]);
        ServerLink.ValidateInvokeArgs(["revoke-tls-member", "--expect", stamp, "--member", memberId]);
        ServerLink.ValidateInvokeArgs(["prune-tls-member", "--expect", stamp, "--member", memberId]);
        check(true, "v070 ServerLink.ValidateInvokeArgs accepts all 4 new member commands");

        refuse(() => ServerLink.ValidateInvokeArgs(["delete-tls-member", "--expect", stamp]), "v070 rejects unknown member command");
        refuse(() => ServerLink.ValidateInvokeArgs(["issue-tls-member", "--expect", stamp, "--label-b64", "abc=def"]), "v070 rejects '=' padding in label-b64");
        refuse(() => ServerLink.ValidateInvokeArgs(["issue-tls-member", "--expect", stamp, "--label-b64", "abc;id"]), "v070 rejects shell semicolon");
        refuse(() => ServerLink.ValidateInvokeArgs(["revoke-tls-member", "--expect", stamp, "--member", "m_1$(id)"]), "v070 rejects command substitution");
        refuse(() => ServerLink.ValidateInvokeArgs(["prune-tls-member", "--expect", stamp, "--member", "m_1 2"]), "v070 rejects space in member arg");
        refuse(() => ServerLink.ValidateInvokeArgs(["issue-tls-member", "--expect", stamp, "--label-b64", new string('a', 254)]), "v070 rejects >253 char atom");

        var expected = new (string Code, string Message)[]
        {
            ("MAX_MEMBERS", "已达本服务器活跃成员数量上限（最多 16 个），请先吊销不使用的成员凭据。"),
            ("MEMBER_NOT_FOUND", "未找到指定的成员凭据记录，请刷新列表后重试。"),
            ("MEMBER_REVOKED", "该成员凭据已被吊销。"),
            ("MEMBER_ACTIVE", "活跃成员不可直接删除记录，请先执行「一键吊销」。"),
            ("OWNER_PROTECTED", "主机所有者主凭据不可吊销或删除。"),
            ("MEMBERS_PRESENT", "当前服务器存在已签发的成员凭据，请先吊销并清理后再回滚至旧版服务端。"),
            ("UNSUPPORTED_SERVER_VERSION", "当前服务端尚未升级至 0.7.0 成员管理单元，请先点击「更新服务」升级后再使用。"),
            ("INVALID_LABEL", "成员备注格式无效（请使用 1–40 个可见字符，勿含换行或控制符）。"),
            ("PIPE_REQUIRED", "凭据签发仅允许通过安全管道回传，已中止操作。")
        };
        foreach (var (code, msg) in expected)
        {
            var err = ServerLink.Failure($"XZ_SERVER: {code}: detail");
            check(err.Message == msg, $"v070 ServerLink.Failure maps {code}");
        }
    }

    static void VerifyServerStateCompatibility(string tempDir, Action<bool, string> check, Action<Action, string> refuse)
    {
        var (idPath, khPath) = CreateDummySshFiles(tempDir);
        var tlsTarget = new DeployTarget("203.0.113.50", 22, "root", idPath, khPath, "tls", 443);
        var wgTarget = new DeployTarget("203.0.113.50", 22, "root", idPath, khPath, "wg", 51820);

        // 0.6.0 backward compatibility: omitted member fields default to false/0/0.
        string id = HexLower16(), stamp = HexLower16(), hash = HexLower32(), cert = HexUpper32();
        string legacyJson = JsonSerializer.Serialize(new
        {
            State = "ready",
            ID = id,
            Stamp = stamp,
            Mode = "tls",
            Host = tlsTarget.Host,
            Port = 443,
            Version = "0.6.0",
            SHA256 = hash,
            Active = true,
            Enabled = true,
            PID = 1234,
            SNI = tlsTarget.EffectiveSni,
            CertSHA256 = cert,
            WanDev = "eth0",
            BbrEnabled = true
        });
        var legacy = JsonSerializer.Deserialize<ServerState>(legacyJson)!;
        legacy.Validate(tlsTarget, "");
        check(!legacy.SupportsMembers && legacy.ActiveMembers == 0 && legacy.MaxMembers == 0, "v070 0.6.0 ServerState defaults cleanly");

        // 0.7.0 planned TLS state allows SupportsMembers + MaxMembers (0 or 16) with ActiveMembers == 0.
        var plannedLegacy = new ServerState
        {
            State = "planned", Mode = "tls", Host = tlsTarget.Host, Port = 443,
            SNI = tlsTarget.EffectiveSni, WanDev = "eth0", Version = "0.6.0", BbrEnabled = true
        };
        plannedLegacy.Validate(tlsTarget, "");
        var planned070 = plannedLegacy with { Version = "0.7.0", SupportsMembers = true, MaxMembers = 16 };
        planned070.Validate(tlsTarget, "");
        (planned070 with { MaxMembers = 0 }).Validate(tlsTarget, "");
        check(planned070.SupportsMembers && planned070.MaxMembers == 16, "v070 planned TLS supports member metadata");
        refuse(() => (planned070 with { ActiveMembers = 1 }).Validate(tlsTarget, ""), "v070 planned TLS rejects ActiveMembers > 0");
        refuse(() => (planned070 with { MaxMembers = 8 }).Validate(tlsTarget, ""), "v070 planned TLS rejects MaxMembers == 8");

        // 0.7.0 ready/stopped/recovery TLS state with ActiveMembers 0..16.
        var ready070 = legacy with { Version = "0.7.0", SupportsMembers = true, ActiveMembers = 0, MaxMembers = 16 };
        ready070.Validate(tlsTarget, "");
        (ready070 with { ActiveMembers = 16 }).Validate(tlsTarget, "");
        (ready070 with { State = "stopped", Active = false, PID = 0, ActiveMembers = 3 }).Validate(tlsTarget, "");
        (ready070 with { State = "recovery", Active = false, PID = 0, Recoverable = true, ActiveMembers = 2 }).Validate(tlsTarget, "");

        var roundTrip = JsonSerializer.Deserialize<ServerState>(JsonSerializer.SerializeToUtf8Bytes(ready070 with { ActiveMembers = 5 }))!;
        roundTrip.Validate(tlsTarget, "");
        check(roundTrip.SupportsMembers && roundTrip.ActiveMembers == 5 && roundTrip.MaxMembers == 16, "v070 ServerState JSON round-trip preserves member fields");

        foreach (var bad in new[]
        {
            ready070 with { MaxMembers = 0 },
            ready070 with { MaxMembers = 8 },
            ready070 with { ActiveMembers = 17 },
            ready070 with { ActiveMembers = -1 },
            legacy with { ActiveMembers = 1 },
            legacy with { MaxMembers = 16 }
        })
            refuse(() => bad.Validate(tlsTarget, ""), "v070 TLS ServerState rejects inconsistent member counts");

        // Non-TLS (wg/awg) rejects member capability flags.
        var wgReady = new ServerState
        {
            State = "ready", ID = id, Stamp = stamp, Mode = "wg", Host = wgTarget.Host, Port = wgTarget.Port,
            Version = "0.7.0", SHA256 = hash, Active = true, Enabled = true, PID = 2222
        };
        wgReady.Validate(wgTarget, "");
        refuse(() => (wgReady with { SupportsMembers = true }).Validate(wgTarget, ""), "v070 WG rejects SupportsMembers=true");
        refuse(() => (wgReady with { ActiveMembers = 1 }).Validate(wgTarget, ""), "v070 WG rejects ActiveMembers=1");
        refuse(() => (wgReady with { MaxMembers = 16 }).Validate(wgTarget, ""), "v070 WG rejects MaxMembers=16");
        var wgPlanned = new ServerState { State = "planned", Mode = "wg", Host = wgTarget.Host, Port = wgTarget.Port, Version = "0.7.0" };
        wgPlanned.Validate(wgTarget, "");
        refuse(() => (wgPlanned with { SupportsMembers = true }).Validate(wgTarget, ""), "v070 WG planned rejects SupportsMembers=true");
    }

    sealed class FakeMemberServer : IRemoteServerLink
    {
        public string Local => "";
        public DeployTarget Target { get; set; }
        public string Hostname { get; set; } = "tokyo-070";
        public string Arch { get; set; } = "amd64";
        public List<string[]> Commands { get; } = [];
        public Func<string[], byte[], byte[]>? Handler { get; set; }

        public FakeMemberServer(DeployTarget target) => Target = target;

        public Task<(string Hostname, string Arch)> Identify(CancellationToken ct) =>
            Task.FromResult((Hostname, Arch));

        public Task<byte[]> Invoke(byte[] image, string[] args, CancellationToken ct)
        {
            ServerLink.ValidateInvokeArgs(args);
            Commands.Add([.. args]);
            if (Handler == null) throw new InputError("no handler configured");
            return Task.FromResult(Handler(args, image));
        }
    }

    static string BuildSingleClientJson(string host, int port, string sni, string certSha256, string pskHex, string label = "member") =>
        JsonSerializer.Serialize(new
        {
            schema = XingzhouContract.Schema,
            active_node = "node-m",
            nodes = new[]
            {
                new
                {
                    id = "node-m",
                    label,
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

    static async Task VerifyMemberOperationsEndToEnd(string tempDir, Action<bool, string> check)
    {
        string runDir = Path.Combine(tempDir, "e2e");
        var storage = new Storage(Path.Combine(runDir, "vault"));
        var parts = MakeDummyComponents(Path.Combine(runDir, "parts"));
        var (idPath, khPath) = CreateDummySshFiles(tempDir);

        byte[] img = MakeSyntheticElf("amd64", 0x70);
        string imgHash = Convert.ToHexStringLower(SHA256.HashData(img));
        string cert = HexUpper32();
        string stamp0 = HexLower16();
        string stamp1 = HexLower16();
        string stamp2 = HexLower16();
        string stamp3 = HexLower16();
        string stamp4 = HexLower16();
        string memberId = "m_112233445566";
        string revokedId = "m_aabbccddeeff";
        string issuedPsk = HexLower32();

        var target = new DeployTarget("203.0.113.70", 22, "root", idPath, khPath, "tls", 443, "edge.example.org", "eth0");
        var remote = new ServerState
        {
            State = "ready",
            ID = HexLower16(),
            Stamp = stamp0,
            Mode = "tls",
            Host = target.Host,
            Port = target.Port,
            Version = "0.7.0",
            SHA256 = imgHash,
            Active = true,
            Enabled = true,
            PID = 7000,
            SNI = target.EffectiveSni,
            CertSHA256 = cert,
            WanDev = "eth0",
            BbrEnabled = true,
            SupportsMembers = true,
            ActiveMembers = 1,
            MaxMembers = 16
        };
        var plan = new DeploymentPlan(target, "tokyo-070", "amd64", imgHash, remote);
        var fake = new FakeMemberServer(target);
        var deploy = new Deployment(storage, parts, _ => new MemoryStream(img, false), t => { fake.Target = t; return fake; });

        // 1. ListTlsMembers
        fake.Handler = (args, _) =>
        {
            check(args.SequenceEqual(["list-tls-members", "--expect", stamp0]), "v070 ListTlsMembers sends exact args");
            return JsonSerializer.SerializeToUtf8Bytes(new
            {
                schema = 1,
                stamp = stamp1,
                max_members = 16,
                live_stats = true,
                members = new object[]
                {
                    new
                    {
                        id = "owner", label = "主机所有者", status = "active", is_owner = true,
                        created_utc = "2026-12-27T01:00:00Z", revoked_utc = "",
                        active_sessions = 2, last_seen_utc = "2026-12-27T03:00:00Z", rx_bytes = 123456L, tx_bytes = 654321L
                    },
                    new
                    {
                        id = memberId, label = "张三手机", status = "active", is_owner = false,
                        created_utc = "2026-12-27T02:00:00Z", revoked_utc = "",
                        active_sessions = 1, last_seen_utc = "2026-12-27T03:05:00Z", rx_bytes = 1024L, tx_bytes = 2048L
                    },
                    new
                    {
                        id = revokedId, label = "旧设备", status = "revoked", is_owner = false,
                        created_utc = "2026-12-26T02:00:00Z", revoked_utc = "2026-12-26T18:00:00Z",
                        active_sessions = 0, last_seen_utc = "", rx_bytes = 0L, tx_bytes = 0L
                    }
                }
            });
        };
        var list = await deploy.ListTlsMembers(plan);
        check(list.Stamp == stamp1 && list.MaxMembers == 16 && list.LiveStats && list.Members.Length == 3, "v070 ListTlsMembers parsed envelope");
        check(list.Members[0].IsOwner && list.Members[0].IsActive && !list.Members[0].IsRevoked && list.Members[0].RxBytes == 123456L, "v070 ListTlsMembers owner record");
        check(list.Members[1].Id == memberId && list.Members[1].IsActive && list.Members[1].ActiveSessions == 1, "v070 ListTlsMembers active member");
        check(list.Members[2].Id == revokedId && list.Members[2].IsRevoked && !list.Members[2].IsActive, "v070 ListTlsMembers revoked member");

        // 2. IssueTlsMember (with optional stats omitted in JSON!)
        string expectedLabelB64 = Deployment.EncodeMemberLabelBase64Url("李四的平板");
        string clientJson = BuildSingleClientJson(target.Host, target.Port, target.EffectiveSni, cert, issuedPsk, "李四的平板");
        fake.Handler = (args, _) =>
        {
            check(args.SequenceEqual(["issue-tls-member", "--expect", stamp0, "--label-b64", expectedLabelB64]), "v070 IssueTlsMember sends exact args");
            return JsonSerializer.SerializeToUtf8Bytes(new
            {
                schema = 1,
                stamp = stamp2,
                hot_reloaded = true,
                member = new
                {
                    id = memberId,
                    label = "李四的平板",
                    status = "active",
                    is_owner = false,
                    created_utc = "2026-12-27T03:10:00Z",
                    revoked_utc = ""
                },
                client_json = clientJson
            });
        };
        var issued = await deploy.IssueTlsMember(plan, "  李四的平板  ");
        check(issued.Stamp == stamp2 && issued.HotReloaded && issued.Member.Id == memberId && issued.Member.IsActive, "v070 IssueTlsMember parsed result");
        check(issued.ClientJson == clientJson, "v070 IssueTlsMember preserved verified client_json");
        check(!issued.ToString().Contains(issuedPsk, StringComparison.OrdinalIgnoreCase) && !issued.ToString().Contains("client_json", StringComparison.OrdinalIgnoreCase),
              "v070 IssuedTlsMemberResult.ToString() redacts PSK");
        check(!Directory.Exists(storage.Root) || Directory.GetFiles(storage.Root, "*", SearchOption.AllDirectories).Length == 0,
              "v070 Deployment member ops write ZERO plaintext files to disk");

        // 3. RevokeTlsMember
        fake.Handler = (args, _) =>
        {
            check(args.SequenceEqual(["revoke-tls-member", "--expect", stamp0, "--member", memberId]), "v070 RevokeTlsMember sends exact args");
            return JsonSerializer.SerializeToUtf8Bytes(new
            {
                schema = 1,
                stamp = stamp3,
                member_id = memberId,
                status = "revoked",
                hot_reloaded = true,
                dropped_connections = 3
            });
        };
        var revoked = await deploy.RevokeTlsMember(plan, memberId);
        check(revoked.Stamp == stamp3 && revoked.MemberId == memberId && revoked.HotReloaded && revoked.DroppedConnections == 3,
              "v070 RevokeTlsMember returned dropped connections and updated stamp");

        // 4. PruneTlsMember
        fake.Handler = (args, _) =>
        {
            check(args.SequenceEqual(["prune-tls-member", "--expect", stamp0, "--member", revokedId]), "v070 PruneTlsMember sends exact args");
            return JsonSerializer.SerializeToUtf8Bytes(new
            {
                schema = 1,
                stamp = stamp4,
                member_id = revokedId,
                pruned = true
            });
        };
        var pruned = await deploy.PruneTlsMember(plan, revokedId);
        check(pruned.Stamp == stamp4 && pruned.MemberId == revokedId, "v070 PruneTlsMember returned updated stamp");
    }

    static async Task AssertInputError(Func<Task> action, string label, Action<bool, string> check)
    {
        try
        {
            await action();
        }
        catch (InputError)
        {
            check(true, label);
            return;
        }
        throw new Exception("Expected InputError: " + label);
    }

    static async Task VerifyMemberGuardrailsAndTampering(string tempDir, Action<bool, string> check)
    {
        string runDir = Path.Combine(tempDir, "guard");
        var storage = new Storage(Path.Combine(runDir, "vault"));
        var parts = MakeDummyComponents(Path.Combine(runDir, "parts"));
        var (idPath, khPath) = CreateDummySshFiles(tempDir);

        byte[] img = MakeSyntheticElf("arm64", 0x71);
        string imgHash = Convert.ToHexStringLower(SHA256.HashData(img));
        string cert = HexUpper32();
        string stamp = HexLower16();
        string memberId = "m_deadbeef1234";

        var target = new DeployTarget("198.51.100.70", 22, "root", idPath, khPath, "tls", 8443, "edge.example.org", "eth0");
        var remote = new ServerState
        {
            State = "ready", ID = HexLower16(), Stamp = stamp, Mode = "tls",
            Host = target.Host, Port = target.Port, Version = "0.7.0", SHA256 = imgHash,
            Active = true, Enabled = true, PID = 8000, SNI = target.EffectiveSni,
            CertSHA256 = cert, WanDev = "eth0", BbrEnabled = true,
            SupportsMembers = true, ActiveMembers = 0, MaxMembers = 16
        };
        var plan = new DeploymentPlan(target, "osaka-070", "arm64", imgHash, remote);
        var fake = new FakeMemberServer(target) { Arch = "arm64", Hostname = "osaka-070" };
        var deploy = new Deployment(storage, parts, _ => new MemoryStream(img, false), t => { fake.Target = t; return fake; });

        // Reject "owner" and invalid IDs BEFORE any SSH call.
        await AssertInputError(() => deploy.RevokeTlsMember(plan, "owner"), "v070 RevokeTlsMember rejects owner", check);
        await AssertInputError(() => deploy.PruneTlsMember(plan, "owner"), "v070 PruneTlsMember rejects owner", check);
        await AssertInputError(() => deploy.RevokeTlsMember(plan, "bad_id"), "v070 RevokeTlsMember rejects invalid id", check);
        await AssertInputError(() => deploy.PruneTlsMember(plan, "bad_id"), "v070 PruneTlsMember rejects invalid id", check);
        check(fake.Commands.Count == 0, "v070 owner/invalid ID rejections sent zero SSH commands");

        // Reject pre-0.7.0 server (!SupportsMembers).
        var pre070Plan = plan with { Remote = remote with { Version = "0.6.0", SupportsMembers = false, ActiveMembers = 0, MaxMembers = 0 } };
        await AssertInputError(() => deploy.ListTlsMembers(pre070Plan), "v070 ListTlsMembers refuses pre-0.7.0 server", check);
        await AssertInputError(() => deploy.IssueTlsMember(pre070Plan, "Bob"), "v070 IssueTlsMember refuses pre-0.7.0 server", check);
        await AssertInputError(() => deploy.RevokeTlsMember(pre070Plan, memberId), "v070 RevokeTlsMember refuses pre-0.7.0 server", check);
        await AssertInputError(() => deploy.PruneTlsMember(pre070Plan, memberId), "v070 PruneTlsMember refuses pre-0.7.0 server", check);

        // Reject CanClaim / stopped / non-TLS plans.
        var claimPlan = plan with { Remote = remote with { CanClaim = true } };
        await AssertInputError(() => deploy.ListTlsMembers(claimPlan), "v070 ListTlsMembers refuses CanClaim=true", check);
        var stoppedPlan = plan with { Remote = remote with { State = "stopped", Active = false, PID = 0 } };
        await AssertInputError(() => deploy.IssueTlsMember(stoppedPlan, "Bob"), "v070 IssueTlsMember refuses stopped server", check);
        check(fake.Commands.Count == 0, "v070 preflight rejections sent zero SSH commands");

        // Reject hostname mismatch on Identify.
        fake.Hostname = "impostor-host";
        await AssertInputError(() => deploy.ListTlsMembers(plan), "v070 rejects Identify hostname mismatch", check);
        fake.Hostname = "osaka-070";

        // Reject mismatched CertSHA256 / Host / Port / SNI in IssueTlsMember client_json.
        var badClientJsons = new (string Name, string Json)[]
        {
            ("CertSHA256", BuildSingleClientJson(target.Host, target.Port, target.EffectiveSni, HexUpper32(), HexLower32())),
            ("Host", BuildSingleClientJson("198.51.100.99", target.Port, target.EffectiveSni, cert, HexLower32())),
            ("Port", BuildSingleClientJson(target.Host, 443, target.EffectiveSni, cert, HexLower32())),
            ("SNI", BuildSingleClientJson(target.Host, target.Port, "evil.example.org", cert, HexLower32())),
            ("AllZeroPSK", BuildSingleClientJson(target.Host, target.Port, target.EffectiveSni, cert, new string('0', 64))),
            ("ShortPSK", BuildSingleClientJson(target.Host, target.Port, target.EffectiveSni, cert, "abcd"))
        };
        foreach (var (name, badJson) in badClientJsons)
        {
            fake.Handler = (_, _) => JsonSerializer.SerializeToUtf8Bytes(new
            {
                schema = 1,
                stamp = HexLower16(),
                hot_reloaded = true,
                member = new { id = memberId, label = "Bob", status = "active", is_owner = false, created_utc = "2026-12-27T03:00:00Z" },
                client_json = badJson
            });
            await AssertInputError(() => deploy.IssueTlsMember(plan, "Bob"), $"v070 IssueTlsMember rejects tampered {name}", check);
        }

        // Reject wrong schema, owner returned from issue, mismatched revoke member_id/status, prune=false.
        fake.Handler = (_, _) => JsonSerializer.SerializeToUtf8Bytes(new
        {
            schema = 2, stamp = HexLower16(), max_members = 16, live_stats = true, members = Array.Empty<object>()
        });
        await AssertInputError(() => deploy.ListTlsMembers(plan), "v070 rejects schema != 1", check);

        fake.Handler = (_, _) => JsonSerializer.SerializeToUtf8Bytes(new
        {
            schema = 1, stamp = HexLower16(), hot_reloaded = true,
            member = new { id = "owner", label = "Owner", status = "active", is_owner = true, created_utc = "2026-12-27T03:00:00Z" },
            client_json = BuildSingleClientJson(target.Host, target.Port, target.EffectiveSni, cert, HexLower32())
        });
        await AssertInputError(() => deploy.IssueTlsMember(plan, "Bob"), "v070 IssueTlsMember rejects owner record", check);

        fake.Handler = (_, _) => JsonSerializer.SerializeToUtf8Bytes(new
        {
            schema = 1, stamp = HexLower16(), member_id = "m_000000000000", status = "revoked", hot_reloaded = true, dropped_connections = 0
        });
        await AssertInputError(() => deploy.RevokeTlsMember(plan, memberId), "v070 RevokeTlsMember rejects mismatched member_id", check);

        fake.Handler = (_, _) => JsonSerializer.SerializeToUtf8Bytes(new
        {
            schema = 1, stamp = HexLower16(), member_id = memberId, pruned = false
        });
        await AssertInputError(() => deploy.PruneTlsMember(plan, memberId), "v070 PruneTlsMember rejects pruned=false", check);
    }
}
