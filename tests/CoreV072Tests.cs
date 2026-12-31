using Xingzhou;

static class CoreV072Tests
{
    static string SecretB64() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    static Node MakeWg() => new()
    {
        Name = "WG 0.7.2 测试",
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
        VerifyStarterPresetsUntouched(check);
        VerifyExpandedDomesticDirectPreset(check, refuse);
        return Task.CompletedTask;
    }

    static void VerifyVersionContract(Action<bool, string> check)
    {
        check(XingzhouContract.ClientVersion == "0.9.7", "v072 XingzhouContract.ClientVersion == 0.9.7");
        check(DiagnosticReport.ClientVersion == "0.9.7", "v072 DiagnosticReport.ClientVersion == 0.9.7");
    }

    static void VerifyStarterPresetsUntouched(Action<bool, string> check)
    {
        var starterApps = RulePresets.StarterApps;
        check(starterApps.Length == 13, "v072 StarterApps length remains 13");
        check(starterApps.Count(r => r.Via == "direct") == 9 && starterApps.Count(r => r.Via == "web") == 4,
              "v072 StarterApps keeps 9 direct and 4 web entries");

        string[] expectedStarterSites = ["chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com"];
        var starterSites = RulePresets.StarterSites;
        check(starterSites.Length == expectedStarterSites.Length &&
              starterSites.All(r => r.Via == "proxy" && r.Suffix) &&
              expectedStarterSites.All(d => starterSites.Any(r => r.Match == d)),
              "v072 StarterSites remains exact 4 AI proxy suffix entries");
    }

    static void VerifyExpandedDomesticDirectPreset(Action<bool, string> check, Action<Action, string> refuse)
    {
        string[] original28 =
        [
            "bilibili.com", "hdslb.com", "bilivideo.com", "bilivideo.cn", "biliapi.net",
            "taobao.com", "tmall.com", "alicdn.com", "aliyun.com",
            "jd.com", "360buyimg.com",
            "douyin.com", "douyinvod.com", "byteimg.com",
            "xiaohongshu.com", "xhscdn.com",
            "baidu.com", "bdstatic.com", "zhihu.com", "zhimg.com", "qq.com", "gtimg.com", "weibo.com", "weibocdn.com",
            "npmmirror.com", "speedtest.cn", "mirrors.tuna.tsinghua.edu.cn", "mirrors.ustc.edu.cn"
        ];
        string[] added12 =
        [
            "volcengine.com", "volccdn.com", "volces.com", "volcengineapi.com",
            "bytegoofy.com", "bytednsdoc.com", "yhgfb-cn-static.com", "gcloudcache.com",
            "feishu.cn", "larkoffice.com", "myqcloud.com", "huaweicloud.com"
        ];

        var sites = RulePresets.DomesticDirectSites;
        check(sites.Length == 40, "v072 DomesticDirectSites has exactly 40 entries");
        check(sites.Select(r => r.Match).Distinct(StringComparer.OrdinalIgnoreCase).Count() == 40,
              "v072 DomesticDirectSites has 40 unique entries (case-insensitive)");
        check(sites.All(r => r.Via == "direct" && r.Suffix &&
                             r.Match == r.Match.ToLowerInvariant() &&
                             Validation.Domain(r.Match) == r.Match),
              "v072 DomesticDirectSites entries are all valid lowercase direct suffix rules");
        check(original28.All(d => sites.Any(r => r.Match == d)),
              "v072 DomesticDirectSites preserves all original 28 entries");
        check(added12.All(d => sites.Any(r => r.Match == d)),
              "v072 DomesticDirectSites includes all 12 curated Chinese Cloud/Volcengine/Feishu entries");

        var baseNode = MakeWg();
        var (applied1, addedCount1) = RulePresets.ApplyDomesticDirect(baseNode);
        Validation.Rules(applied1);
        check(addedCount1 == 40 && applied1.Sites.Length == 40,
              "v072 ApplyDomesticDirect adds all 40 entries to empty node");

        var (applied2, addedCount2) = RulePresets.ApplyDomesticDirect(applied1);
        check(addedCount2 == 0 && applied2.Sites.Length == 40,
              "v072 ApplyDomesticDirect is idempotent");

        // Preserves explicit user proxy override on volcengine.com when overwriteExisting=false.
        var customNode = baseNode with
        {
            Sites =
            [
                new("volcengine.com", "proxy", false),
                new("corp.example.org", "proxy", true)
            ]
        };
        var (merged, mAdded) = RulePresets.ApplyDomesticDirect(customNode, overwriteExisting: false);
        Validation.Rules(merged);
        check(mAdded == 39 && merged.Sites.Length == 41,
              "v072 ApplyDomesticDirect adds 39 new entries while keeping user override and custom rule");
        check(merged.Sites.Single(r => r.Match == "volcengine.com") is { Via: "proxy", Suffix: false },
              "v072 ApplyDomesticDirect preserves explicit proxy override on volcengine.com");
        check(merged.Sites.Single(r => r.Match == "corp.example.org") is { Via: "proxy", Suffix: true },
              "v072 ApplyDomesticDirect preserves unrelated custom rule");

        // overwriteExisting=true overwrites volcengine.com to direct suffix while preserving custom rule.
        var (overwritten, oAdded) = RulePresets.ApplyDomesticDirect(merged, overwriteExisting: true);
        Validation.Rules(overwritten);
        check(oAdded == 1 && overwritten.Sites.Length == 41,
              "v072 ApplyDomesticDirect overwriteExisting reports 1 updated entry");
        check(overwritten.Sites.Single(r => r.Match == "volcengine.com") is { Via: "direct", Suffix: true },
              "v072 ApplyDomesticDirect overwriteExisting updates volcengine.com to direct suffix");
        check(overwritten.Sites.Single(r => r.Match == "corp.example.org") is { Via: "proxy", Suffix: true },
              "v072 ApplyDomesticDirect overwriteExisting still keeps unrelated custom rule");

        var (_, oAdded2) = RulePresets.ApplyDomesticDirect(overwritten, overwriteExisting: true);
        check(oAdded2 == 0, "v072 ApplyDomesticDirect overwriteExisting is idempotent");

        // Respects 512-site cap cleanly.
        var nearCap = baseNode with
        {
            Sites = Enumerable.Range(0, 508).Select(i => new Rule($"s{i}.example.org", "proxy")).ToArray()
        };
        var (capped, cAdded) = RulePresets.ApplyDomesticDirect(nearCap);
        Validation.Rules(capped);
        check(cAdded == 4 && capped.Sites.Length == 512,
              "v072 ApplyDomesticDirect respects 512-site cap");

        refuse(() => { try { RulePresets.ApplyDomesticDirect(null!); } catch (ArgumentNullException) { throw new InputError("null"); } },
               "v072 ApplyDomesticDirect guards null node");
    }
}
