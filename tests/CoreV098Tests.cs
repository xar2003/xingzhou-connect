using System.Security.Cryptography;
using System.Text;
using Xingzhou;

static class CoreV098Tests
{
    static string B64Url(byte[] raw) =>
        Convert.ToBase64String(raw).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    static string HexUpper32() => Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    static string HexLower32() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
    static string SecretB64() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    static Node MakeWg() => new()
    {
        Name = "WG 0.9.8 测试",
        Protocol = Protocol.WireGuard,
        Host = "203.0.113.10",
        Port = 51820,
        Address = "10.99.0.2",
        DNS = "1.1.1.1",
        PrivateKey = SecretB64(),
        PublicKey = SecretB64()
    };

    public static Task Verify(Action<bool, string> check, Action<Action, string> refuse)
    {
        VerifyVersionContract(check);
        VerifyWeChatInviteExtractionPeekAndCard(check, refuse);
        VerifyInviteRejectionAndZeroSecretLeak(check, refuse);
        VerifyP2pCleanIpAndCarpoolStarterPresets(check, refuse);
        return Task.CompletedTask;
    }

    static void VerifyVersionContract(Action<bool, string> check)
    {
        check(XingzhouContract.ClientVersion == "0.9.8", "v098 XingzhouContract.ClientVersion == 0.9.8");
        check(DiagnosticReport.ClientVersion == "0.9.8", "v098 DiagnosticReport.ClientVersion == 0.9.8");
        check(Subscription.DefaultDownloadLandingUrl == "https://dl.xiao.uno/xingzhou/",
              "v098 Subscription.DefaultDownloadLandingUrl == https://dl.xiao.uno/xingzhou/");
    }

    static void VerifyWeChatInviteExtractionPeekAndCard(Action<bool, string> check, Action<Action, string> refuse)
    {
        string pbk = B64Url(RandomNumberGenerator.GetBytes(32));
        string sid = "a1b2c3d4e5f60718";
        string tokHex = HexLower32();
        string pskHex = HexLower32();
        string fpUpper = HexUpper32();

        // 1. REALITY xingzhou://sub?... with UTF-8 Chinese percent-encoded label.
        string realitySubUri = Subscription.BuildRealitySubUri(
            "192.0.2.45",
            443,
            "www.apple.com",
            pbk,
            sid,
            tokHex,
            "室友小王-笔记本");
        check(realitySubUri.Contains("%E5%AE%A4%E5%8F%8B%E5%B0%8F%E7%8E%8B-%E7%AC%94%E8%AE%B0%E6%9C%AC", StringComparison.Ordinal),
              "v098 BuildRealitySubUri percent-encodes UTF-8 Chinese label");

        // Bare URI extraction & peek (ExtractedFromChat == false).
        check(Subscription.TryExtractUri($"  {realitySubUri}\r\n ", out string bareSubExtracted) &&
              bareSubExtracted == realitySubUri,
              "v098 TryExtractUri extracts bare REALITY sub URI");
        check(Subscription.ExtractSupportedUri($"  {realitySubUri}  ") == realitySubUri,
              "v098 ExtractSupportedUri accepts bare REALITY sub URI");
        check(Subscription.TryPeekInvite($"  {realitySubUri}  ", out var bareSubPeek) &&
              bareSubPeek is
              {
                  ExtractedUri: var bareUri,
                  DisplayLabel: "室友小王-笔记本",
                  Host: "192.0.2.45",
                  Port: 443,
                  IsSubscription: true,
                  IsReality: true,
                  ExtractedFromChat: false
              } && bareUri == realitySubUri,
              "v098 TryPeekInvite inspects bare REALITY sub URI with ExtractedFromChat == false");

        // BuildCarpoolInviteCard round-trip (LF and CRLF WeChat copy-paste).
        string subCard = Subscription.BuildCarpoolInviteCard(realitySubUri);
        check(subCard.Contains("【行舟 Connect 拼车邀请 · 室友小王-笔记本】", StringComparison.Ordinal) &&
              subCard.Contains($"v{XingzhouContract.ClientVersion}", StringComparison.Ordinal) &&
              subCard.Contains(Subscription.DefaultDownloadLandingUrl, StringComparison.Ordinal) &&
              subCard.Contains(realitySubUri, StringComparison.Ordinal) &&
              subCard.Contains("迅雷/BT 直连保护", StringComparison.Ordinal) &&
              !subCard.Contains('\r'),
              "v098 BuildCarpoolInviteCard renders clean LF multi-line card with derived label and version");

        foreach (string pastedCard in new[] { subCard, subCard.Replace("\n", "\r\n") })
        {
            check(Subscription.TryExtractUri(pastedCard, out string fromCard) && fromCard == realitySubUri,
                  "v098 TryExtractUri round-trips BuildCarpoolInviteCard (LF/CRLF)");
            check(Subscription.ExtractSupportedUri(pastedCard) == realitySubUri,
                  "v098 ExtractSupportedUri round-trips BuildCarpoolInviteCard (LF/CRLF)");
            check(Subscription.TryPeekInvite(pastedCard, out var cardPeek) &&
                  cardPeek is
                  {
                      DisplayLabel: "室友小王-笔记本",
                      Host: "192.0.2.45",
                      Port: 443,
                      IsSubscription: true,
                      IsReality: true,
                      ExtractedFromChat: true
                  } && cardPeek.ExtractedUri == realitySubUri,
                  "v098 TryPeekInvite marks ExtractedFromChat == true on invite card (LF/CRLF)");
        }

        // 2. REALITY and Legacy Pin-TLS xingzhou://tls?... share URIs.
        var realityNode = new Node
        {
            Name = "室友小王-台式机",
            Protocol = Protocol.AnyTls,
            Host = "198.51.100.88",
            Port = 8443,
            DNS = "1.1.1.1",
            TlsSni = "learn.microsoft.com",
            TlsPskHex = pskHex,
            TlsRealityPublicKey = pbk,
            TlsRealityShortId = sid
        };
        string realityShareUri = Subscription.BuildShareUri(realityNode);
        string shareCard = Subscription.BuildCarpoolInviteCard(
            realityShareUri,
            memberLabel: "  二号室友\r\n测试  ",
            clientVersion: "0.9.8",
            downloadUrl: "https://dl.xiao.uno/xingzhou/");
        check(shareCard.Contains("【行舟 Connect 拼车邀请 · 二号室友测试】", StringComparison.Ordinal),
              "v098 BuildCarpoolInviteCard strips control characters from custom memberLabel");
        check(Subscription.ExtractSupportedUri(shareCard) == realityShareUri,
              "v098 ExtractSupportedUri round-trips REALITY share invite card");
        check(Subscription.TryPeekInvite(shareCard, out var sharePeek) &&
              sharePeek is
              {
                  DisplayLabel: "室友小王-台式机",
                  Host: "198.51.100.88",
                  Port: 8443,
                  IsSubscription: false,
                  IsReality: true,
                  ExtractedFromChat: true
              } && sharePeek.ExtractedUri == realityShareUri,
              "v098 TryPeekInvite round-trips REALITY share invite card");

        var legacyNode = new Node
        {
            Name = "传统指纹节点",
            Protocol = Protocol.AnyTls,
            Host = "203.0.113.66",
            Port = 443,
            DNS = "1.1.1.1",
            TlsSni = "edge.example.org",
            TlsCertSha256 = fpUpper,
            TlsPskHex = pskHex
        };
        string legacyShareUri = Subscription.BuildShareUri(legacyNode);
        check(Subscription.TryPeekInvite(legacyShareUri, out var legacySharePeek) &&
              legacySharePeek is { IsSubscription: false, IsReality: false, ExtractedFromChat: false, DisplayLabel: "传统指纹节点" },
              "v098 TryPeekInvite identifies legacy Pin-TLS share URI");

        // Unnamed subscription URI falls back DisplayLabel to Host:Port.
        string unnamedSubUri = Subscription.BuildSubUri("203.0.113.77", 8443, "sub.example.org", fpUpper, tokHex, "");
        check(Subscription.TryPeekInvite(unnamedSubUri, out var unnamedPeek) &&
              unnamedPeek is { DisplayLabel: "203.0.113.77:8443", IsSubscription: true, IsReality: false },
              "v098 TryPeekInvite falls back to Host:Port when sub URI omits n=");

        // Oversized & control-only memberLabel clamping/defaulting in BuildCarpoolInviteCard.
        string longLabelCard = Subscription.BuildCarpoolInviteCard(realitySubUri, new string('拼', 55));
        check(longLabelCard.Contains($"【行舟 Connect 拼车邀请 · {new string('拼', 40)}】", StringComparison.Ordinal),
              "v098 BuildCarpoolInviteCard clamps memberLabel to 40 chars");

        // 3. Messy WeChat/QQ chat wrappers (trailing 。, ）, 】, 」, 》, emojis, download URL, CRLF/LF, duplicate quote).
        string[] messyWrappers =
        [
            $"兄弟上车啦🚀先把安装包下了：https://dl.xiao.uno/xingzhou/\r\n口令：{realitySubUri}。",
            $"【拼车专享（{realitySubUri}）】记得别开迅雷！",
            $"「{realitySubUri}」，复制整段打开客户端就行！",
            $"👉{realitySubUri}🎉快连试试！",
            $"“{realityShareUri}”；有问题微信喊我。",
            $"《{realityShareUri}》.",
            $"({realitySubUri})!",
            $"[{realitySubUri}];",
            $"引用消息：{realitySubUri}\r\n------\r\n再发一遍：{realitySubUri}",
            "XINGZHOU://SUB?" + realitySubUri["xingzhou://sub?".Length..]
        ];

        for (int i = 0; i < messyWrappers.Length; i++)
        {
            string expected = messyWrappers[i].Contains("xingzhou://tls?", StringComparison.OrdinalIgnoreCase)
                ? realityShareUri
                : realitySubUri;
            check(Subscription.TryExtractUri(messyWrappers[i], out string got) && got == expected,
                  $"v098 TryExtractUri handles messy WeChat wrapper #{i + 1}");
            check(Subscription.ExtractSupportedUri(messyWrappers[i]) == expected,
                  $"v098 ExtractSupportedUri handles messy WeChat wrapper #{i + 1}");
            check(Subscription.TryPeekInvite(messyWrappers[i], out var messyPeek) &&
                  messyPeek != null &&
                  messyPeek.ExtractedUri == expected,
                  $"v098 TryPeekInvite handles messy WeChat wrapper #{i + 1}");
        }

        refuse(() => Subscription.BuildCarpoolInviteCard("今天晚上吃火锅吗？"),
               "v098 BuildCarpoolInviteCard rejects non-URI chat message");
    }

    static void VerifyInviteRejectionAndZeroSecretLeak(Action<bool, string> check, Action<Action, string> refuse)
    {
        string pbk = B64Url(RandomNumberGenerator.GetBytes(32));
        string sid = "01020304";
        string tokHexA = HexLower32();
        string tokHexB = HexLower32();
        string tokB64A = B64Url(Convert.FromHexString(tokHexA));
        string pskHex = HexLower32();
        string pskB64 = B64Url(Convert.FromHexString(pskHex));

        string subA = Subscription.BuildRealitySubUri("192.0.2.45", 443, "www.apple.com", pbk, sid, tokHexA, "成员甲");
        string subB = Subscription.BuildRealitySubUri("192.0.2.46", 443, "www.apple.com", pbk, sid, tokHexB, "成员乙");
        var shareNode = new Node
        {
            Name = "分享节点甲",
            Protocol = Protocol.AnyTls,
            Host = "198.51.100.33",
            Port = 443,
            DNS = "1.1.1.1",
            TlsSni = "www.apple.com",
            TlsPskHex = pskHex,
            TlsRealityPublicKey = pbk,
            TlsRealityShortId = sid
        };
        string shareA = Subscription.BuildShareUri(shareNode);

        // 1. Multi-token ambiguity: 2 distinct tokens MUST be rejected rather than guessed.
        foreach (string multi in new[]
        {
            $"甲的口令：{subA}\n乙的口令：{subB}",
            $"订阅：{subA}\r\n备用分享码：{shareA}"
        })
        {
            check(!Subscription.TryExtractUri(multi, out string emptyOut) && emptyOut == "",
                  "v098 TryExtractUri returns false when 2 distinct tokens exist");
            check(!Subscription.TryPeekInvite(multi, out var nullPeek) && nullPeek == null,
                  "v098 TryPeekInvite returns false when 2 distinct tokens exist");
            bool threwMultiMsg = false;
            try
            {
                _ = Subscription.ExtractSupportedUri(multi);
            }
            catch (InputError ex)
            {
                threwMultiMsg = ex.Message.Contains("多条", StringComparison.Ordinal);
            }
            check(threwMultiMsg, "v098 ExtractSupportedUri throws explicit multi-token InputError");
        }

        // 2. Empty, unrelated chat, oversized clipboard (>16384 chars), and private/loopback IP rejection.
        foreach (string? nonInvite in new string?[]
        {
            null,
            "",
            "   \r\n\t  ",
            "只发了下载链接 https://dl.xiao.uno/xingzhou/ 忘了发口令",
            "vmess://eyJhZGQiOiIxOTIuMC4yLjEifQ=="
        })
        {
            check(!Subscription.TryExtractUri(nonInvite, out _), "v098 TryExtractUri false on non-invite");
            check(!Subscription.TryPeekInvite(nonInvite, out var p) && p == null, "v098 TryPeekInvite false on non-invite");
            refuse(() => Subscription.ExtractSupportedUri(nonInvite), "v098 ExtractSupportedUri rejects non-invite");
        }

        string hugeClipboard = new string('哈', 16400) + "\n" + subA;
        check(!Subscription.TryPeekInvite(hugeClipboard, out var hugePeek) && hugePeek == null,
              "v098 TryPeekInvite skips >16384-char clipboard without throwing");

        // Private / loopback / CGNAT IPs wrapped inside WeChat text MUST still be rejected!
        foreach (string badHost in new[] { "192.168.1.10", "10.0.0.8", "172.16.5.4", "100.64.0.9", "127.0.0.1" })
        {
            string forgedChat = $"快连内网节点：xingzhou://sub?v=1&h={badHost}&p=443&sni=www.apple.com&pbk={pbk}&sid={sid}&tok={tokB64A}&n=bad。";
            check(!Subscription.TryPeekInvite(forgedChat, out var badPeek) && badPeek == null,
                  $"v098 TryPeekInvite rejects private/non-global host {badHost}");
            refuse(() => Subscription.ExtractSupportedUri(forgedChat),
                   $"v098 ExtractSupportedUri rejects private/non-global host {badHost}");
        }

        // 3. Zero-secret guarantee: DisplayLabel and InvitePreview.ToString() NEVER expose tok or k.
        string unnamedSub = $"xingzhou://sub?v=1&h=192.0.2.45&p=443&sni=www.apple.com&pbk={pbk}&sid={sid}&tok={tokB64A}";
        check(Subscription.TryPeekInvite(unnamedSub, out var subPreview) && subPreview != null &&
              !subPreview.DisplayLabel.Contains(tokB64A, StringComparison.Ordinal) &&
              !subPreview.DisplayLabel.Contains(tokHexA, StringComparison.OrdinalIgnoreCase) &&
              !subPreview.ToString().Contains(tokB64A, StringComparison.Ordinal) &&
              !subPreview.ToString().Contains(tokHexA, StringComparison.OrdinalIgnoreCase),
              "v098 TryPeekInvite DisplayLabel and ToString() never expose secret tok");

        check(Subscription.TryPeekInvite(shareA, out var sharePreview) && sharePreview != null &&
              !sharePreview.DisplayLabel.Contains(pskB64, StringComparison.Ordinal) &&
              !sharePreview.DisplayLabel.Contains(pskHex, StringComparison.OrdinalIgnoreCase) &&
              !sharePreview.ToString().Contains(pskB64, StringComparison.Ordinal) &&
              !sharePreview.ToString().Contains(pskHex, StringComparison.OrdinalIgnoreCase),
              "v098 TryPeekInvite DisplayLabel and ToString() never expose secret share key k");
    }

    static void VerifyP2pCleanIpAndCarpoolStarterPresets(Action<bool, string> check, Action<Action, string> refuse)
    {
        string[] expectedP2pExes =
        [
            "Thunder.exe",
            "ThunderPlatform.exe",
            "ThunderVIP.exe",
            "DownloadSDKServer.exe",
            "xunlei.exe",
            "qBittorrent.exe",
            "uTorrent.exe",
            "BitTorrent.exe",
            "BitComet.exe",
            "Motrix.exe",
            "aria2c.exe",
            "BitSpirit.exe",
            "fdm.exe"
        ];

        var p2pApps = RulePresets.P2pDirectApps;
        check(p2pApps.Length == 13, "v098 P2pDirectApps has exact 13 entries");
        check(p2pApps.Select(r => r.Match).Distinct(StringComparer.OrdinalIgnoreCase).Count() == 13,
              "v098 P2pDirectApps has 13 unique entries");
        check(p2pApps.All(r => r.Via == "direct" && !r.Suffix && Validation.AppName(r.Match) == r.Match),
              "v098 P2pDirectApps entries are all valid direct app rules");
        check(expectedP2pExes.All(exe => p2pApps.Any(r => r.Match == exe)),
              "v098 P2pDirectApps contains all 13 Thunder/BT/downloader executables");

        // 1. ApplyP2pDirectProtection standalone + idempotency + 256-cap + null guard.
        var baseNode = MakeWg();
        var (p2pNode1, p2pAdded1) = RulePresets.ApplyP2pDirectProtection(baseNode);
        Validation.Check(p2pNode1);
        check(p2pAdded1 == 13 && p2pNode1.Apps.Length == 13,
              "v098 ApplyP2pDirectProtection adds all 13 P2P direct rules");
        foreach (string exe in expectedP2pExes)
        {
            check(Validation.Decide(p2pNode1, exe, "tracker.openbittorrent.com") == "direct",
                  $"v098 Decide routes {exe} directly to protect shared carpool IP");
        }

        var (p2pNode2, p2pAdded2) = RulePresets.ApplyP2pDirectProtection(p2pNode1);
        check(p2pAdded2 == 0 && p2pNode2.Apps.Length == 13,
              "v098 ApplyP2pDirectProtection is idempotent");

        var nearAppCap = baseNode with
        {
            Apps = Enumerable.Range(0, 252).Select(i => new Rule($"app{i}.exe", "proxy")).ToArray()
        };
        var (cappedP2p, cappedAdded) = RulePresets.ApplyP2pDirectProtection(nearAppCap);
        Validation.Rules(cappedP2p);
        check(cappedAdded == 4 && cappedP2p.Apps.Length == 256,
              "v098 ApplyP2pDirectProtection respects 256-app rule cap");

        refuse(() => { try { RulePresets.ApplyP2pDirectProtection(null!); } catch (ArgumentNullException) { throw new InputError("null"); } },
               "v098 ApplyP2pDirectProtection guards null node");
        refuse(() => { try { RulePresets.ApplyCarpoolStarter(null!); } catch (ArgumentNullException) { throw new InputError("null"); } },
               "v098 ApplyCarpoolStarter guards null node");

        // 2. ApplyCarpoolStarter combines Starter (13 apps + 4 sites) + P2P (13 apps) + DomesticDirect (40 sites) = 26 apps + 44 sites.
        var (carpool1, cApps1, cSites1) = RulePresets.ApplyCarpoolStarter(baseNode);
        Validation.Check(carpool1);
        check(cApps1 == 26 && carpool1.Apps.Length == 26,
              "v098 ApplyCarpoolStarter populates 26 app rules (13 Starter + 13 P2P)");
        check(cSites1 == 44 && carpool1.Sites.Length == 44,
              "v098 ApplyCarpoolStarter populates 44 site rules (4 AI Starter + 40 DomesticDirect)");
        check(expectedP2pExes.All(exe => carpool1.Apps.Any(r => r.Match == exe && r.Via == "direct")),
              "v098 ApplyCarpoolStarter sets all 13 P2P/BT apps to direct");
        check(RulePresets.DomesticDirectSites.All(d => carpool1.Sites.Any(r => r.Match == d.Match && r.Via == "direct" && r.Suffix)),
              "v098 ApplyCarpoolStarter sets all 40 DomesticDirectSites to direct suffix");
        check(RulePresets.StarterApps.All(a => carpool1.Apps.Any(r => r.Match == a.Match && r.Via == a.Via)),
              "v098 ApplyCarpoolStarter includes all 13 StarterApps");
        check(RulePresets.StarterSites.All(s => carpool1.Sites.Any(r => r.Match == s.Match && r.Via == "proxy" && r.Suffix)),
              "v098 ApplyCarpoolStarter includes all 4 AI StarterSites");

        // Idempotency on second call.
        var (carpool2, cApps2, cSites2) = RulePresets.ApplyCarpoolStarter(carpool1);
        check(cApps2 == 0 && cSites2 == 0 && carpool2.Apps.Length == 26 && carpool2.Sites.Length == 44,
              "v098 ApplyCarpoolStarter is idempotent on second call");

        // 3. Existing custom user rules are NOT overwritten when overwriteExisting: false, and ARE updated when true.
        var userCustom = baseNode with
        {
            Apps =
            [
                new("qBittorrent.exe", "deny"),
                new("WeChat.exe", "proxy"),
                new("mygame.exe", "proxy")
            ],
            Sites =
            [
                new("bilibili.com", "proxy", false),
                new("chatgpt.com", "direct", false),
                new("intranet.example.org", "direct", true)
            ]
        };

        var (preserved, pApps, pSites) = RulePresets.ApplyCarpoolStarter(userCustom, overwriteExisting: false);
        Validation.Check(preserved);
        check(pApps == 24 && preserved.Apps.Length == 27,
              "v098 ApplyCarpoolStarter(overwriteExisting:false) adds 24 missing apps while keeping 3 user apps");
        check(pSites == 42 && preserved.Sites.Length == 45,
              "v098 ApplyCarpoolStarter(overwriteExisting:false) adds 42 missing sites while keeping 3 user sites");
        check(preserved.Apps.Single(r => r.Match == "qBittorrent.exe").Via == "deny" &&
              preserved.Apps.Single(r => r.Match == "WeChat.exe").Via == "proxy" &&
              preserved.Apps.Single(r => r.Match == "mygame.exe").Via == "proxy",
              "v098 ApplyCarpoolStarter(overwriteExisting:false) preserves explicit user app overrides");
        check(preserved.Sites.Single(r => r.Match == "bilibili.com") is { Via: "proxy", Suffix: false } &&
              preserved.Sites.Single(r => r.Match == "chatgpt.com") is { Via: "direct", Suffix: false } &&
              preserved.Sites.Single(r => r.Match == "intranet.example.org") is { Via: "direct", Suffix: true },
              "v098 ApplyCarpoolStarter(overwriteExisting:false) preserves explicit user site overrides");

        var (overwritten, oApps, oSites) = RulePresets.ApplyCarpoolStarter(preserved, overwriteExisting: true);
        Validation.Check(overwritten);
        check(oApps == 2 && oSites == 2 && overwritten.Apps.Length == 27 && overwritten.Sites.Length == 45,
              "v098 ApplyCarpoolStarter(overwriteExisting:true) updates 2 conflicting apps and 2 conflicting sites");
        check(overwritten.Apps.Single(r => r.Match == "qBittorrent.exe").Via == "direct" &&
              overwritten.Apps.Single(r => r.Match == "WeChat.exe").Via == "direct" &&
              overwritten.Apps.Single(r => r.Match == "mygame.exe").Via == "proxy",
              "v098 ApplyCarpoolStarter(overwriteExisting:true) resets preset apps while preserving unrelated custom app");
        check(overwritten.Sites.Single(r => r.Match == "bilibili.com") is { Via: "direct", Suffix: true } &&
              overwritten.Sites.Single(r => r.Match == "chatgpt.com") is { Via: "proxy", Suffix: true } &&
              overwritten.Sites.Single(r => r.Match == "intranet.example.org") is { Via: "direct", Suffix: true },
              "v098 ApplyCarpoolStarter(overwriteExisting:true) resets preset sites while preserving unrelated custom site");
    }
}
