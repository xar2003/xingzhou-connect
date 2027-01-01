namespace Xingzhou.Desktop;

public partial class Shell
{
    public void RenderAll(string directory)
    {
        if (!preview) throw new InvalidOperationException();
        Directory.CreateDirectory(directory);
        void Draw(string file, bool scrollBottom = false)
        {
            Surface.Width = 1090; Surface.Height = 715; Surface.Background = BrushOf("#F5F8F9");
            Surface.Measure(new Size(1090, 715)); Surface.Arrange(new Rect(0, 0, 1090, 715)); Surface.UpdateLayout();
            if (scrollBottom)
                Scroll.ScrollToBottom();
            else
                Scroll.ScrollToTop();
            Surface.UpdateLayout();
            var bmp = new RenderTargetBitmap(1090, 715, 96, 96, PixelFormats.Pbgra32);
            bmp.Render(Surface);
            var enc = new PngBitmapEncoder(); enc.Frames.Add(BitmapFrame.Create(bmp));
            using var output = File.Create(Path.Combine(directory, file + ".png")); enc.Save(output);
        }
        Go(0); Draw("home");
        previewClipboardInvite = new InvitePreview("xingzhou://sub?v=1", "室友小王-笔记本", "192.0.2.45", 443, IsSubscription: true, IsReality: true, ExtractedFromChat: true);
        Go(0); Draw("carpool-home");
        previewClipboardInvite = null;
        Go(1);
        foreach (var proto in Enum.GetValues<Protocol>())
        {
            var button = All(Body).OfType<Button>().Single(b => AutomationProperties.GetName(b) == TitleOf(proto));
            button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Draw(ModeOf(proto));
        }
        var back = All(Body).OfType<Button>().First(b => AutomationProperties.GetName(b) == TitleOf(Protocol.AnyTls));
        back.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));

        Guid backupId = Guid.NewGuid();
        nodes[backupId] = new Node
        {
            Name = "示例备用 WG",
            Protocol = Protocol.WireGuard,
            Host = "198.51.100.22",
            Port = 51820,
            Address = "10.99.0.2",
            DNS = "1.1.1.1"
        };
        const string previewRealityPubA = "mW8rK4xQ2pL9vN7tF3cH6jD1sG5yB0zA8eU4iO2wR6k";
        const string previewRealitySidA = "a1b2c3d4e5f60718";
        const string previewRealityPubB = "qP5nM2vX9cL4kR7wT1yH8jF3dS6gB0zA5eU9iO3wK2m";
        const string previewRealitySidB = "9f8e7d6c5b4a3210";

        Guid secondaryId = Guid.NewGuid();
        nodes[secondaryId] = new Node
        {
            Name = "东京高速 · 常规机房",
            Protocol = Protocol.AnyTls,
            ExitRoleLabel = "高速常规",
            Host = "198.51.100.88",
            Port = 443,
            TlsSni = "learn.microsoft.com",
            TlsRealityPublicKey = previewRealityPubB,
            TlsRealityShortId = previewRealitySidB,
            TlsPskHex = new string('c', 64),
            TlsMinIdle = 3,
            TlsMaxIdle = 8,
            TlsIdleTimeoutSec = 90,
            TlsPaddingMin = 16,
            TlsPaddingMax = 256,
            TlsMinServerRev = "1.8.0-M1"
        };
        current = Guid.NewGuid();
        nodes[current] = new Node
        {
            Name = "示例节点 · AnyTLS",
            Protocol = Protocol.AnyTls,
            Host = "192.0.2.45",
            Port = 443,
            TlsSni = DeployTarget.DefaultTlsSni,
            TlsRealityPublicKey = previewRealityPubA,
            TlsRealityShortId = previewRealitySidA,
            TlsPskHex = new string('b', 64),
            TlsMinIdle = 3,
            TlsMaxIdle = 8,
            TlsIdleTimeoutSec = 90,
            TlsPaddingMin = 16,
            TlsPaddingMax = 256,
            TlsMinServerRev = "1.8.0-M1",
            SubscriptionUri = Subscription.BuildRealitySubUri("192.0.2.45", 443, DeployTarget.DefaultTlsSni, previewRealityPubA, previewRealitySidA, string.Concat(Enumerable.Repeat("d4e5", 16)), "示例节点 · AnyTLS"),
            SubscriptionMemberId = "m_7a9c4e1b203f",
            SubscriptionSyncedUtc = "2026-12-31T01:15:00Z",
            BackupNodeId = backupId,
            AutoFailover = true,
            Apps =
            [
                new("WeChat.exe", "direct"),
                new("DingTalk.exe", "direct"),
                new("msedge.exe", "web"),
                new("chrome.exe", "web"),
                new("devcli.exe", "proxy"),
                new("telemetry.exe", "deny")
            ],
            Sites =
            [
                new("chatgpt.com", "proxy", true),
                new("openai.com", "proxy", true),
                new("docs.example.org", "direct", false),
                new("ads.example.net", "deny", true)
            ]
        };
        var sampleUpdateManifest = new UpdateManifest(
            Schema: Updater.ManifestSchema,
            Version: "0.9.9",
            PublishedUtc: "2027-01-01T02:00:00Z",
            AssetName: "Xingzhou-Connect-0.9.9.zip",
            AssetSize: 55_480_320,
            AssetSha256: string.Concat(Enumerable.Repeat("9a4f", 16)),
            MinClientVersion: "0.9.0",
            Notes:
            [
                "新增一键微信拼车邀请卡与聊天整段智能提取口令，好友零门槛 30 秒导入并立即连接",
                "首页新增剪贴板拼车口令自动感知横幅，开箱自动启用国内网站直连与迅雷/BT 直连保护",
                "车主首页新增「邀请拼车」直达签发入口，分流规则页支持一键添加常见 P2P/BT 下载器强制直连"
            ]);
        var sampleUpdateCheck = new UpdateCheckResult(
            UpdateAvailable: true,
            Eligible: true,
            CurrentVersion: "0.9.8",
            Manifest: sampleUpdateManifest,
            SourceLabel: "国内镜像",
            BaseUrl: Updater.DefaultMirrorBaseUrl,
            Warning: null,
            CheckedAtUtc: DateTimeOffset.UtcNow);
        ApplyUpdateCheckResult(sampleUpdateCheck);
        previewDirectDns = "192.0.2.53";
        Go(0); Draw("ready");

        // Offline render of the verified Update & Smart Routing Settings panel (0.9.6 -> 0.9.7).
        var previewUpdateSettings = new UpdateSettings(
            AutoCheck: true,
            MirrorUrl: Updater.DefaultMirrorBaseUrl,
            LastCheckedUtc: DateTimeOffset.UtcNow);
        TitleBlock.Text = "软件更新";
        Tools.Children.Clear();
        Buttons.Children.Clear();
        Body.Children.Clear();
        Body.Children.Add(BuildUpdatePanel(
            previewUpdateSettings,
            sampleUpdateCheck,
            isConnectedProvider: () => false,
            readOnlyPreview: true));
        Say("所有更新源均强制经内嵌 ECDSA P-256 公钥离线验签；后台每天仅检查一次，绝不自动下载或强制重启。");
        Draw("update");

        latestUpdateCheck = null;
        RefreshUpdateChip();

        // Seed realistic 60-sample throughput sparkline ramp (80 -> 380 -> 510 Mbps down / 40 -> 180 Mbps up).
        throughput.Reset();
        for (int i = 0; i < ThroughputSeries.Capacity; i++)
        {
            double t = i / (double)(ThroughputSeries.Capacity - 1);
            double wave = Math.Sin(i * 0.42) * 24.0 + Math.Cos(i * 0.21) * 14.0;
            double down = Math.Max(45.0, 80.0 + 430.0 * Math.Pow(t, 0.85) + wave);
            double up = Math.Max(18.0, 40.0 + 140.0 * Math.Pow(t, 0.9) + Math.Sin(i * 0.37) * 11.0);
            if (i == ThroughputSeries.Capacity - 1) { down = 510.4; up = 180.2; }
            throughput.PushSample(down, up);
        }

        // Offline render of active AnyTLS (TD-TLS-1) + live sparkline + BBR layered telemetry strip + LAN passthrough strip.
        var sampleTelemSnap = new TelemetrySnapshot(
            Schema: TelemetryClient.SchemaVersion,
            TsMs: 1766700000000,
            UptimeS: 412,
            Mode: "tls",
            ActiveConns: 14,
            ClosedConns: 83,
            TotalUpBytes: 12_980_224,
            TotalDownBytes: 90_387_456,
            Tls: new TelemetryTls(
                Configured: true,
                Ready: true,
                ServerRev: "1.8.0",
                Port: 443,
                ActiveStreams: 4,
                IdleSessions: 3,
                PoolHits: 128,
                PoolOpens: 5,
                LastRttMs: 36.4,
                ServerTelemOk: true,
                SrvCc: "bbr",
                SrvRttMs: 33.8,
                SrvMinRttMs: 30.2,
                SrvCwnd: 48,
                SrvRetransPct: 0.2,
                SrvCpuBusy: 6.4,
                SrvCpuSteal: 0.1,
                SrvFqDropped: 0,
                SrvRmemMax: 16777216,
                SrvWmemMax: 16777216));
        previewTelemetry = new TelemetryView(true, "", sampleTelemSnap, "14:28:05", ServerCompatState.Matched);
        previewSnapshot = new SessionSnapshot(
            "VERIFIED",
            "已连接",
            "primary",
            "tls",
            36,
            Connected: true,
            CanSwitchLane: true,
            UnexpectedDrop: false,
            Detail: null,
            Telemetry: previewTelemetry);
        previewConnected = true;
        status = "已连接";
        Go(0); Draw("tls-active");

        // Render Rules page while connected (hot-apply button visible + 3 tabs + colored inline dropdowns).
        ruleTab = 0;
        Go(2); Draw("rules");
        includeInstalledApps = true;
        ruleTab = 2;
        Go(2); Draw("rules-running");
        includeInstalledApps = false;
        ruleTab = 1;
        Go(2); Draw("rules-sites");
        ruleTab = 0;

        // 0.9.6 Dual-Exit Preview: Residential Primary + Datacenter Secondary live Home, Rules & Multi-Node Editor.
        Guid singlePrimaryId = current;
        Guid dualPrimaryId = Guid.NewGuid();
        nodes[dualPrimaryId] = new Node
        {
            Name = "洛杉矶 9929 · 住宅纯净",
            Protocol = Protocol.AnyTls,
            ExitRoleLabel = "住宅纯净",
            SecondaryNodeId = secondaryId,
            Host = "192.0.2.45",
            Port = 443,
            TlsSni = DeployTarget.DefaultTlsSni,
            TlsRealityPublicKey = previewRealityPubA,
            TlsRealityShortId = previewRealitySidA,
            TlsPskHex = new string('b', 64),
            TlsMinIdle = 3,
            TlsMaxIdle = 8,
            TlsIdleTimeoutSec = 90,
            TlsPaddingMin = 16,
            TlsPaddingMax = 256,
            TlsMinServerRev = "1.8.0-M1",
            Apps =
            [
                new("WeChat.exe", "direct"),
                new("DingTalk.exe", "direct"),
                new("msedge.exe", "web"),
                new("chrome.exe", "web"),
                new("steam.exe", "secondary"),
                new("devcli.exe", "proxy")
            ],
            Sites =
            [
                new("chatgpt.com", "proxy", true),
                new("claude.ai", "proxy", true),
                new("antigravity.google", "proxy", true),
                new("youtube.com", "secondary", true),
                new("github.com", "secondary", true),
                new("bilibili.com", "direct", true),
                new("ads.example.net", "deny", true)
            ]
        };
        current = dualPrimaryId;
        var dualTelemSnap = sampleTelemSnap with
        {
            UptimeS = 684,
            ActiveConns = 22,
            ClosedConns = 146,
            Tls = sampleTelemSnap.Tls! with
            {
                ActiveStreams = 4,
                IdleSessions = 3,
                PoolHits = 184,
                PoolOpens = 5,
                LastRttMs = 138.2,
                SrvRttMs = 132.4,
                SrvMinRttMs = 128.0,
                SrvRetransPct = 0.1
            },
            SecondaryTls = new TelemetryTls(
                Configured: true,
                Ready: true,
                ServerRev: "1.8.0",
                Port: 443,
                ActiveStreams: 6,
                IdleSessions: 3,
                PoolHits: 312,
                PoolOpens: 6,
                LastRttMs: 42.1,
                ServerTelemOk: true,
                SrvCc: "bbr",
                SrvRttMs: 39.6,
                SrvMinRttMs: 36.2,
                SrvCwnd: 64,
                SrvRetransPct: 0.2,
                SrvCpuBusy: 5.1,
                SrvCpuSteal: 0.1,
                SrvFqDropped: 0,
                SrvRmemMax: 16777216,
                SrvWmemMax: 16777216),
            SecondaryHealth = "VERIFIED",
            SecondaryLatencyMs = 42
        };
        previewTelemetry = new TelemetryView(true, "", dualTelemSnap, "14:32:18", ServerCompatState.Matched);
        previewSnapshot = new SessionSnapshot(
            "VERIFIED",
            "已连接 · 双出口协同",
            "primary",
            "tls",
            138,
            Connected: true,
            CanSwitchLane: false,
            UnexpectedDrop: false,
            Detail: null,
            Telemetry: previewTelemetry);
        status = "已连接 · 双出口协同";
        Go(0); Draw("dual-exit-home");

        ruleTab = 1;
        Go(2); Draw("dual-exit-rules");
        ruleTab = 0;

        // Offline render of the Mullvad-style local-preview redacted diagnostic report panel.
        string redactedReport = BuildVerifiedDiagnosticReport();
        TitleBlock.Text = "脱敏诊断报告（本地预览）";
        Tools.Children.Clear();
        Buttons.Children.Clear();
        Body.Children.Clear();
        Body.Children.Add(BuildDiagnosticPreviewPanel(redactedReport, null, null, null, null));
        AddActions(Buttons, Btn("导出健康日志", () => { }), Btn("保存到本地…", () => { }), Btn("复制报告", () => { }, true));
        Say("本报告仅在本地生成与预览，绝不自动上传。已通过零敏感字段自检。");
        Draw("diagnostics");

        previewConnected = false;
        previewSnapshot = null;
        previewTelemetry = null;
        throughput.Reset();
        status = "未连接";

        // Render node.png showcasing 0.9.6 1-click multi-node switcher, role tag chips, and dual-exit binding.
        Go(1); Draw("node");

        current = singlePrimaryId;
        nodes.Remove(dualPrimaryId);

        Go(3); Draw("browser");
        Go(4); Draw("components");

#if XZ_LAB
        Go(5); Draw("server-tls");
#else
        // 0.9.6 Pure-Beginner 4-Step Guided Deploy Preview (password-to-key mode, zero saved-server clutter).
        previewBeginnerMode = true;
        previewHostOverride = "";
        previewDeployment = null;
        previewMemberList = null;
        previewSavedTargets = null;
        previewPreProbe = null;
        previewPostProbe = null;
        previewBootstrapResult = null;
        Go(5); Draw("server-beginner");
        previewBeginnerMode = false;
        previewHostOverride = null;

        var tlsTarget = new DeployTarget("192.0.2.45", 22, "root", "", "", "tls", 443, DeployTarget.DefaultTlsSni, "");
        previewSavedTargets =
        [
            new SavedServerTarget(
                ServerTargetStore.MakeId("192.0.2.45", 22, "tls"),
                "洛杉矶 9929 · 住宅纯净",
                "192.0.2.45", 22, "root", "", "", "tls", 443, DeployTarget.DefaultTlsSni, "", "2026-12-30T04:10:00Z"),
            new SavedServerTarget(
                ServerTargetStore.MakeId("198.51.100.88", 19255, "tls"),
                "东京高速 · 常规机房",
                "198.51.100.88", 19255, "root", "", "", "tls", 8443, DeployTarget.DefaultTlsSni, "", "2026-12-29T18:20:00Z")
        ];
        var tlsPlanned = new ServerState
        {
            State = "planned",
            Version = "0.9.8",
            Host = tlsTarget.Host,
            Mode = tlsTarget.Mode,
            Port = tlsTarget.Port,
            SNI = DeployTarget.DefaultTlsSni,
            WanDev = "enp1s0",
            BbrEnabled = true,
            SupportsMembers = true,
            MaxMembers = Deployment.MaxTlsMembers,
            SupportsSubscriptions = true,
            SupportsReality = true
        };
        previewDeployment = new DeploymentPlan(tlsTarget, "example-gateway", "arm64", new string('a', 64), tlsPlanned);
        previewBootstrapResult = new SshBootstrapResult(
            IdentityPath: "",
            KnownHostsPath: "",
            HostFingerprint: "SHA256:9xExampleSyntheticHostFingerprint095Preview",
            PubkeyAuthFixed: false,
            PasswordAuthLocked: true,
            KeyVerified: true,
            Summary: "已完成免密 Ed25519 密钥部署、纯密钥登录验通，并安全关闭 SSH 密码登录。");
        previewPreProbe = new PortProbeResult(
            PortProbeStatus.PortClosedRefused,
            tlsTarget.Host,
            tlsTarget.Port,
            26,
            -1,
            UsedPhysicalUplink: true,
            ServerCertPrefix: "",
            CertMatched: false,
            Summary: "国内直连畅通（端口暂未监听，部署后即可连接）",
            Detail: "经物理网卡直连探测收到明确 RST 响应。");
        Go(5); Draw("server-tls");
        previewPreProbe = null;

        var tlsActiveState = tlsPlanned with
        {
            State = "ready",
            ID = current.ToString("N"),
            PID = 2431,
            Active = true,
            Enabled = true,
            SHA256 = new string('a', 64),
            CertSHA256 = "",
            RealityPublicKey = previewRealityPubA,
            RealityShortID = previewRealitySidA,
            Previous = "0.9.7",
            PreviousHash = new string('b', 64),
            SupportsMembers = true,
            SupportsSubscriptions = true,
            SupportsReality = true,
            ActiveMembers = 2,
            MaxMembers = Deployment.MaxTlsMembers
        };
        previewDeployment = previewDeployment with { Remote = tlsActiveState };
        previewPostProbe = new PortProbeResult(
            PortProbeStatus.TlsMatched,
            tlsTarget.Host,
            tlsTarget.Port,
            24,
            51,
            UsedPhysicalUplink: true,
            ServerCertPrefix: new string('C', 16),
            CertMatched: true,
            Summary: "国内直连 REALITY 伪装验证通过（真实公网 CA 证书 · TCP 24 ms · TLS 51 ms）",
            Detail: "经物理网卡直连完成 TLS 1.3 握手，回落证书通过公网 CA 与伪装域名校验。");
        previewMemberList = new TlsMemberListResult(
            Stamp: new string('d', 32),
            MaxMembers: Deployment.MaxTlsMembers,
            LiveStats: true,
            Members:
            [
                new TlsMemberRecord(
                    Id: "owner",
                    Label: "主机所有者（主凭据）",
                    Status: "active",
                    IsOwner: true,
                    CreatedUtc: "2026-11-12T08:30:00Z",
                    RevokedUtc: "",
                    ActiveSessions: 4,
                    LastSeenUtc: "2026-12-27T03:09:42Z",
                    RxBytes: 8_420_196_352,
                    TxBytes: 1_245_184_000),
                new TlsMemberRecord(
                    Id: "m_7a9c4e1b203f",
                    Label: "同学-笔记本",
                    Status: "active",
                    IsOwner: false,
                    CreatedUtc: "2026-12-18T14:22:00Z",
                    RevokedUtc: "",
                    ActiveSessions: 2,
                    LastSeenUtc: "2026-12-27T03:08:10Z",
                    RxBytes: 2_382_364_672,
                    TxBytes: 312_475_648,
                    HasSubscription: true),
                new TlsMemberRecord(
                    Id: "m_3f10b8d4c912",
                    Label: "家里台式机",
                    Status: "active",
                    IsOwner: false,
                    CreatedUtc: "2026-12-21T09:15:00Z",
                    RevokedUtc: "",
                    ActiveSessions: 1,
                    LastSeenUtc: "2026-12-27T02:55:00Z",
                    RxBytes: 1_048_576_000,
                    TxBytes: 198_180_864,
                    HasSubscription: false),
                new TlsMemberRecord(
                    Id: "m_9e4421aa057c",
                    Label: "旧测试机",
                    Status: "revoked",
                    IsOwner: false,
                    CreatedUtc: "2026-12-01T10:00:00Z",
                    RevokedUtc: "2026-12-24T16:40:00Z",
                    ActiveSessions: 0,
                    LastSeenUtc: "2026-12-24T16:38:00Z",
                    RxBytes: 0,
                    TxBytes: 0)
            ]);
        Go(5); Draw("server-tls-members", scrollBottom: true);
        Draw("server-tls-ready");
        Draw("server-tls-active");

        // Offline render of the one-time member credential handover panel (strictly synthetic RFC 5737 data).
        string syntheticMemberJson =
            "{\n" +
            "  \"schema\": \"xingzhou-contract/v1\",\n" +
            "  \"active_node\": \"m_7a9c4e1b203f\",\n" +
            "  \"nodes\": [{\n" +
            "    \"id\": \"m_7a9c4e1b203f\",\n" +
            "    \"label\": \"同学-笔记本\",\n" +
            "    \"server\": \"192.0.2.45\",\n" +
            "    \"port\": 443,\n" +
            "    \"sni\": \"" + DeployTarget.DefaultTlsSni + "\",\n" +
            "    \"reality_public_key\": \"" + previewRealityPubA + "\",\n" +
            "    \"reality_short_id\": \"" + previewRealitySidA + "\",\n" +
            "    \"psk_hex\": \"" + string.Concat(Enumerable.Repeat("a1b2", 16)) + "\"\n" +
            "  }]\n" +
            "}";
        var sampleIssued = new IssuedTlsMemberResult(
            Stamp: new string('e', 32),
            HotReloaded: true,
            Member: new TlsMemberRecord(
                Id: "m_7a9c4e1b203f",
                Label: "同学-笔记本",
                Status: "active",
                IsOwner: false,
                CreatedUtc: "2026-12-31T01:05:12Z",
                RevokedUtc: "",
                ActiveSessions: 0,
                LastSeenUtc: "",
                RxBytes: 0,
                TxBytes: 0),
            ClientJson: syntheticMemberJson,
            ShareUri: Subscription.BuildShareUri(new Node
            {
                Name = "同学-笔记本",
                Protocol = Protocol.AnyTls,
                Host = "192.0.2.45",
                Port = 443,
                DNS = "1.1.1.1",
                TlsSni = DeployTarget.DefaultTlsSni,
                TlsRealityPublicKey = previewRealityPubA,
                TlsRealityShortId = previewRealitySidA,
                TlsPskHex = string.Concat(Enumerable.Repeat("a1b2", 16))
            }),
            SubUri: Subscription.BuildRealitySubUri("192.0.2.45", 443, DeployTarget.DefaultTlsSni, previewRealityPubA, previewRealitySidA, string.Concat(Enumerable.Repeat("d4e5", 16)), "同学-笔记本"));
        TitleBlock.Text = "一次性交付凭据";
        Tools.Children.Clear();
        Buttons.Children.Clear();
        Body.Children.Clear();
        var issuedPanel = MemberDialogs.BuildMemberIssuedPanel(
            sampleIssued,
            "192.0.2.45",
            443,
            onExport: () => { },
            onCopy: () => { },
            onImportLocal: () => { },
            onClose: () => { },
            onCopySub: () => { },
            onCopyShare: () => { },
            onCopyInviteCard: () => { });
        Body.Children.Add(issuedPanel);
        Say("服务端不保留明文交付副本；关闭本窗口后无法再次查看该密钥（如遗失，吊销后 3 秒重新签发即可）。");
        Draw("member-issued");

        previewMemberList = null;
        previewSavedTargets = null;
        previewDeployment = null;
        previewPostProbe = null;
        previewBootstrapResult = null;

        // Switch back to a WG node so server WG/AWG deploy renders match existing preview coverage.
        current = backupId;
        nodes[current] = nodes[current] with { Name = "示例节点", Host = "192.0.2.45" };
        Go(5); Draw("server");
        var target = new DeployTarget("192.0.2.45", 22, "root", "", "", "wg", 51820);
        var example = new ServerState { State = "planned", Version = "0.9.8", Host = target.Host, Mode = target.Mode, Port = target.Port };
        previewDeployment = new DeploymentPlan(target, "example-gateway", "arm64", new string('a', 64), example);
        Go(5); Draw("server-plan");
        previewDeployment = previewDeployment with
        {
            Remote = example with
            {
                State = "ready",
                ID = current.ToString("N"),
                PID = 2431,
                Active = true,
                Enabled = true,
                SHA256 = new string('a', 64),
                Previous = "0.9.0",
                PreviousHash = new string('b', 64)
            }
        };
        Go(5); Draw("server-active");
        previewDeployment = previewDeployment with { Target = target with { Host = "192.168.42.20" }, Remote = previewDeployment.Remote with { Host = "192.168.42.20", Source = "192.168.42.21" } };
        nodes[current] = nodes[current] with { Host = "192.168.42.20" };
        Go(5); Draw("server-lan");
        previewDeployment = null;
#endif
    }
    static IEnumerable<DependencyObject> All(DependencyObject obj)
    {
        yield return obj;
        foreach (var item in LogicalTreeHelper.GetChildren(obj).OfType<DependencyObject>())
            foreach (var d in All(item)) yield return d;
    }
}
