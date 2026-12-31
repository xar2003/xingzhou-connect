using System.Text;
using Xingzhou;

static class CoreV097Tests
{
    static string B64Url(byte[] raw) =>
        Convert.ToBase64String(raw).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static Task Verify(Action<bool, string> check, Action<Action, string> refuse)
    {
        check(XingzhouContract.ClientVersion == "0.9.7", "v097 XingzhouContract.ClientVersion == 0.9.7");
        check(DiagnosticReport.ClientVersion == "0.9.7", "v097 DiagnosticReport.ClientVersion == 0.9.7");
        check(DeployTarget.DefaultTlsSni == "www.apple.com", "v097 default deploy SNI is a real public REALITY target");

        string pbk = B64Url(RandomNumberGenerator.GetBytes(32));
        string sid = "a1b2c3d4e5f60718";
        string psk = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));

        // 1. Validation helpers
        check(pbk.Length == 43 && Validation.IsRealityPublicKey(pbk), "v097 valid 43-char base64url REALITY key");
        check(!Validation.IsRealityPublicKey(pbk + "="), "v097 padded key rejected");
        check(!Validation.IsRealityPublicKey(B64Url(new byte[32])), "v097 all-zero key rejected");
        check(!Validation.IsRealityPublicKey(pbk[..42] + "+"), "v097 non-url base64 char rejected");
        check(Validation.IsRealityShortId(sid) && Validation.IsRealityShortId("ab"), "v097 valid short ids");
        check(!Validation.IsRealityShortId("") && !Validation.IsRealityShortId("0123456789abcdef0") && !Validation.IsRealityShortId("xyz"),
            "v097 invalid short ids rejected");
        check(Validation.IsPublicRealitySni("www.apple.com") && Validation.IsPublicRealitySni("learn.microsoft.com"), "v097 public SNI accepted");
        check(!Validation.IsPublicRealitySni("la-9929-01.xingzhou.internal") && !Validation.IsPublicRealitySni("nas.local") &&
              !Validation.IsPublicRealitySni("192.0.2.45"), "v097 fake/private SNI rejected for REALITY");

        // 2. Node validation: REALITY needs no cert pin, legacy still does.
        var reality = new Node
        {
            Name = "洛杉矶 9929",
            Protocol = Protocol.AnyTls,
            Host = "192.0.2.45",
            Port = 443,
            DNS = "1.1.1.1",
            TlsSni = "www.apple.com",
            TlsPskHex = psk,
            TlsRealityPublicKey = pbk,
            TlsRealityShortId = sid
        };
        Validation.Check(reality);
        check(reality.IsReality, "v097 REALITY node validates without certificate pin");
        refuse(() => Validation.Check(reality with { TlsSni = "node-01.xingzhou.internal" }), "v097 REALITY refuses .internal SNI");
        refuse(() => Validation.Check(reality with { TlsRealityShortId = "zz" }), "v097 REALITY refuses bad short id");
        refuse(() => Validation.Check(reality with { TlsRealityPublicKey = "", TlsRealityShortId = "" }), "v097 legacy node still needs cert pin");
        refuse(() => Validation.Check(reality with { TlsRealityPublicKey = "" }), "v097 short id without public key refused");
        var legacy = reality with { TlsRealityPublicKey = "", TlsRealityShortId = "", TlsSni = "edge.xingzhou.internal", TlsCertSha256 = new string('A', 64) };
        Validation.Check(legacy);
        check(!legacy.IsReality, "v097 legacy Pin-TLS node still valid");

        // 3. Engine request carries REALITY material for primary and secondary.
        string req = Encoding.UTF8.GetString(reality.Request(null, legacy with { Host = "198.51.100.88", Name = "东京" }));
        check(req.Contains("\"TlsRealityPublicKey\":\"" + pbk + "\"") && req.Contains("\"TlsRealityShortId\":\"" + sid + "\""),
            "v097 engine request includes primary REALITY key and short id");

        // 4. Reconnect policy notices REALITY credential changes.
        check(NodeSwitchPolicy.TunnelConfigDiffers(reality, reality with { TlsRealityPublicKey = B64Url(RandomNumberGenerator.GetBytes(32)) }),
            "v097 REALITY key change requires reconnect");
        check(NodeSwitchPolicy.TunnelConfigDiffers(reality, reality with { TlsRealityShortId = "ff" }), "v097 short id change requires reconnect");

        // 5. Share code round trip (REALITY uses pbk+sid, never fp).
        string share = Subscription.BuildShareUri(reality);
        check(share.Contains("&pbk=" + pbk) && share.Contains("&sid=" + sid) && !share.Contains("&fp="), "v097 REALITY share code uses pbk/sid");
        var parsedShare = Subscription.ParseShareUri(share);
        check(parsedShare.TlsRealityPublicKey == pbk && parsedShare.TlsRealityShortId == sid && parsedShare.TlsPskHex == psk &&
              parsedShare.TlsCertSha256 == "", "v097 REALITY share code round trip");
        check(!Subscription.BuildShareUri(legacy).Contains("pbk="), "v097 legacy share code unchanged");

        // 6. Subscription URI round trip, plus a byte-exact URI in the Go server format.
        string tokHex = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
        string sub = Subscription.BuildRealitySubUri("192.0.2.45", 443, "www.apple.com", pbk, sid, tokHex, "同学-笔记本");
        var parsedSub = Subscription.ParseSubUri(sub);
        check(parsedSub.RealityPublicKey == pbk && parsedSub.RealityShortId == sid, "v097 REALITY sub URI round trip");
        string goTok = B64Url(RandomNumberGenerator.GetBytes(32));
        string goUri = $"xingzhou://sub?v=1&h=192.0.2.45&p=443&sni=www.apple.com&pbk={pbk}&sid={sid}&tok={goTok}&n=member";
        var parsedGo = Subscription.ParseSubUri(goUri);
        check(parsedGo.RealityPublicKey == pbk && parsedGo.RealityShortId == sid, "v097 parses Go xz-server REALITY sub URI format");
        refuse(() => Subscription.ParseSubUri(goUri.Replace("&sid=" + sid, "&sid=" + sid + "&fp=" + new string('A', 64))),
            "v097 sub URI mixing fp with pbk refused");

        // 7. Subscription refresh migrates credentials but preserves local rules.
        var local = legacy with
        {
            Name = "我的本地名",
            ExitRoleLabel = "住宅纯净",
            Apps = [new("chrome.exe", "web")],
            Sites = [new("chatgpt.com", "proxy", true)]
        };
        var merged = Subscription.MergePreservingLocalRules(local, reality with { Name = "server-name" });
        check(merged.IsReality && merged.TlsRealityPublicKey == pbk && merged.TlsCertSha256 == "" && merged.TlsSni == "www.apple.com",
            "v097 merge adopts REALITY credentials");
        check(merged.Apps.Length == 1 && merged.Sites.Length == 1 && merged.ExitRoleLabel == "住宅纯净",
            "v097 merge keeps local rules and role label");

        // 8. tls-nodes.json from a REALITY xz-server imports cleanly.
        string json = $$"""
        {"schema":"xingzhou-contract/v1","active_node":"node-01","nodes":[{"id":"node-01","label":"Xingzhou Node 01 (TD-TLS-1)",
        "server":"192.0.2.45","port":443,"sni":"www.apple.com","reality_public_key":"{{pbk}}","reality_short_id":"{{sid}}",
        "psk_hex":"{{psk}}","min_idle":3,"max_idle":8,"idle_timeout_sec":90,"padding_min":16,"padding_max":256,"min_server_rev":"1.8.0"}]}
        """;
        var imported = Import.TlsNodesJson(json);
        var node = imported.Nodes[imported.ActiveIndex];
        check(node.IsReality && node.TlsRealityPublicKey == pbk && node.TlsRealityShortId == sid && node.TlsCertSha256 == "",
            "v097 REALITY tls-nodes.json import");

        // 9. PORT_BLOCKED is an honest, alerting health state (never 'DNS 待核实').
        var blocked = new SessionSnapshot("PORT_BLOCKED", "端口疑似阻断", "primary", "tls", 5000,
            Connected: true, CanSwitchLane: false, UnexpectedDrop: false, Detail: null, Telemetry: null);
        check(TrayAlertGate.IsAlerting(blocked), "v097 PORT_BLOCKED raises tray alert");
        var gate = new PrimaryExitAlertGate();
        check(!gate.Observe("PORT_BLOCKED", 1_000, hasSecondaryExit: true), "v097 PORT_BLOCKED gate waits for persistence");
        check(gate.Observe("PORT_BLOCKED", 1_000 + PrimaryExitAlertGate.DefaultPersistMs, hasSecondaryExit: true),
            "v097 sustained PORT_BLOCKED asks user (never silent switch)");

        // 10. Server records: REALITY state validates without cert, and can be enabled on legacy.
        var target = new DeployTarget("192.0.2.45", 22, "root", "", "", "tls", 443, "www.apple.com", "");
        string id = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        string stamp = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        string sha = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
        var legacyState = new ServerState
        {
            State = "ready", ID = id, Stamp = stamp, Mode = "tls", Host = "192.0.2.45", Port = 443,
            Version = "0.9.7", SHA256 = sha, SNI = "edge.xingzhou.internal", CertSHA256 = new string('C', 64), WanDev = "ens17",
            PID = 2431, Active = true, Enabled = true, SupportsMembers = true, MaxMembers = Deployment.MaxTlsMembers,
            SupportsSubscriptions = true, SupportsReality = true
        };
        legacyState.Validate(target, "");
        var plan = new DeploymentPlan(target, "gw", "amd64", sha, legacyState);
        check(plan.CanEnableReality && !legacyState.IsReality, "v097 legacy running server offers REALITY upgrade");
        var realityState = legacyState with { SNI = "www.apple.com", CertSHA256 = "", RealityPublicKey = pbk, RealityShortID = sid };
        realityState.Validate(target, "");
        check(realityState.IsReality && !(plan with { Remote = realityState }).CanEnableReality, "v097 REALITY server state validates, no re-enable");
        refuse(() => (realityState with { SNI = "edge.xingzhou.internal" }).Validate(target, ""), "v097 REALITY state with fake SNI refused");
        refuse(() => (legacyState with { CertSHA256 = "" }).Validate(target, ""), "v097 legacy state without cert refused");

        return Task.CompletedTask;
    }
}
