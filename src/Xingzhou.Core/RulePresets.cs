namespace Xingzhou;

public static class RulePresets
{
    static readonly Rule[] StarterAppsData =
    [
        new("Weixin.exe", "direct"),
        new("WeixinExt.exe", "direct"),
        new("WeChat.exe", "direct"),
        new("WeChatAppEx.exe", "direct"),
        new("QQ.exe", "direct"),
        new("WeMeetApp.exe", "direct"),
        new("wemeet.exe", "direct"),
        new("DingTalk.exe", "direct"),
        new("QQLive.exe", "direct"),
        new("msedge.exe", "web"),
        new("chrome.exe", "web"),
        new("firefox.exe", "web"),
        new("brave.exe", "web")
    ];

    static readonly Rule[] P2pDirectAppsData =
    [
        new("Thunder.exe", "direct"),
        new("ThunderPlatform.exe", "direct"),
        new("ThunderVIP.exe", "direct"),
        new("DownloadSDKServer.exe", "direct"),
        new("xunlei.exe", "direct"),
        new("qBittorrent.exe", "direct"),
        new("uTorrent.exe", "direct"),
        new("BitTorrent.exe", "direct"),
        new("BitComet.exe", "direct"),
        new("Motrix.exe", "direct"),
        new("aria2c.exe", "direct"),
        new("BitSpirit.exe", "direct"),
        new("fdm.exe", "direct")
    ];

    static readonly Rule[] StarterSitesData =
    [
        new("chatgpt.com", "proxy", true),
        new("openai.com", "proxy", true),
        new("oaistatic.com", "proxy", true),
        new("oaiusercontent.com", "proxy", true)
    ];

    static readonly Rule[] DomesticDirectSitesData =
    [
        new("bilibili.com", "direct", true),
        new("hdslb.com", "direct", true),
        new("bilivideo.com", "direct", true),
        new("bilivideo.cn", "direct", true),
        new("biliapi.net", "direct", true),
        new("taobao.com", "direct", true),
        new("tmall.com", "direct", true),
        new("alicdn.com", "direct", true),
        new("aliyun.com", "direct", true),
        new("jd.com", "direct", true),
        new("360buyimg.com", "direct", true),
        new("douyin.com", "direct", true),
        new("douyinvod.com", "direct", true),
        new("byteimg.com", "direct", true),
        new("xiaohongshu.com", "direct", true),
        new("xhscdn.com", "direct", true),
        new("baidu.com", "direct", true),
        new("bdstatic.com", "direct", true),
        new("zhihu.com", "direct", true),
        new("zhimg.com", "direct", true),
        new("qq.com", "direct", true),
        new("gtimg.com", "direct", true),
        new("weibo.com", "direct", true),
        new("weibocdn.com", "direct", true),
        new("npmmirror.com", "direct", true),
        new("speedtest.cn", "direct", true),
        new("mirrors.tuna.tsinghua.edu.cn", "direct", true),
        new("mirrors.ustc.edu.cn", "direct", true),
        new("volcengine.com", "direct", true),
        new("volccdn.com", "direct", true),
        new("volces.com", "direct", true),
        new("volcengineapi.com", "direct", true),
        new("bytegoofy.com", "direct", true),
        new("bytednsdoc.com", "direct", true),
        new("yhgfb-cn-static.com", "direct", true),
        new("gcloudcache.com", "direct", true),
        new("feishu.cn", "direct", true),
        new("larkoffice.com", "direct", true),
        new("myqcloud.com", "direct", true),
        new("huaweicloud.com", "direct", true)
    ];

    static readonly Rule[] DualExitMediaToSecondarySitesData =
    [
        new("youtube.com", "secondary", true),
        new("googlevideo.com", "secondary", true),
        new("ytimg.com", "secondary", true),
        new("ggpht.com", "secondary", true),
        new("github.com", "secondary", true),
        new("githubusercontent.com", "secondary", true),
        new("githubassets.com", "secondary", true),
        new("docker.io", "secondary", true),
        new("docker.com", "secondary", true),
        new("npmjs.org", "secondary", true),
        new("pypi.org", "secondary", true),
        new("netflix.com", "secondary", true),
        new("nflxvideo.net", "secondary", true),
        new("twitch.tv", "secondary", true),
        new("ttvnw.net", "secondary", true),
        new("steamcommunity.com", "secondary", true),
        new("steampowered.com", "secondary", true),
        new("steamstatic.com", "secondary", true),
        new("cloudflarestorage.com", "secondary", true)
    ];

    static readonly Rule[] DualExitAiToSecondarySitesData =
    [
        new("openai.com", "secondary", true),
        new("chatgpt.com", "secondary", true),
        new("oaistatic.com", "secondary", true),
        new("oaiusercontent.com", "secondary", true),
        new("chat.com", "secondary", true),
        new("claude.ai", "secondary", true),
        new("anthropic.com", "secondary", true),
        new("google.com", "secondary", true),
        new("googleapis.com", "secondary", true),
        new("gstatic.com", "secondary", true),
        new("googleusercontent.com", "secondary", true),
        new("antigravity.google", "secondary", true),
        new("gemini.google.com", "secondary", true),
        new("aistudio.google.com", "secondary", true),
        new("perplexity.ai", "secondary", true),
        new("cursor.com", "secondary", true),
        new("cursor.sh", "secondary", true),
        new("x.com", "secondary", true),
        new("twitter.com", "secondary", true),
        new("paypal.com", "secondary", true)
    ];

    public static Rule[] StarterApps => [.. StarterAppsData];
    public static Rule[] P2pDirectApps => [.. P2pDirectAppsData];
    public static Rule[] StarterSites => [.. StarterSitesData];
    public static Rule[] DomesticDirectSites => [.. DomesticDirectSitesData];
    public static Rule[] DualExitMediaToSecondarySites => [.. DualExitMediaToSecondarySitesData];
    public static Rule[] DualExitAiToSecondarySites => [.. DualExitAiToSecondarySitesData];

    public static (Node Updated, int AddedApps, int AddedSites) ApplyStarter(Node node, bool overwriteExisting = false)
    {
        ArgumentNullException.ThrowIfNull(node);

        var apps = new List<Rule>(node.Apps);
        var appIndex = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < apps.Count; i++)
            appIndex.TryAdd(apps[i].Match, i);

        int addedApps = 0;
        foreach (var rule in StarterAppsData)
        {
            if (appIndex.TryGetValue(rule.Match, out int existingIdx))
            {
                if (overwriteExisting && apps[existingIdx] != rule)
                {
                    apps[existingIdx] = rule;
                    addedApps++;
                }
                continue;
            }
            if (apps.Count >= 256) break;
            appIndex[rule.Match] = apps.Count;
            apps.Add(rule);
            addedApps++;
        }

        var sites = new List<Rule>(node.Sites);
        var siteIndex = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < sites.Count; i++)
            siteIndex.TryAdd(sites[i].Match, i);

        int addedSites = 0;
        foreach (var rule in StarterSitesData)
        {
            if (siteIndex.TryGetValue(rule.Match, out int existingIdx))
            {
                if (overwriteExisting && sites[existingIdx] != rule)
                {
                    sites[existingIdx] = rule;
                    addedSites++;
                }
                continue;
            }
            if (sites.Count >= 512) break;
            siteIndex[rule.Match] = sites.Count;
            sites.Add(rule);
            addedSites++;
        }

        var updated = node with
        {
            Apps = [.. apps],
            Sites = [.. sites]
        };
        Validation.Rules(updated);
        return (updated, addedApps, addedSites);
    }

    public static (Node Updated, int AddedSites) ApplyDomesticDirect(Node node, bool overwriteExisting = false) =>
        ApplySitePreset(node, DomesticDirectSitesData, overwriteExisting);

    public static (Node Updated, int AddedApps) ApplyP2pDirectProtection(Node node, bool overwriteExisting = false)
    {
        ArgumentNullException.ThrowIfNull(node);

        var apps = new List<Rule>(node.Apps);
        var appIndex = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < apps.Count; i++)
            appIndex.TryAdd(apps[i].Match, i);

        int addedApps = 0;
        foreach (var rule in P2pDirectAppsData)
        {
            if (appIndex.TryGetValue(rule.Match, out int existingIdx))
            {
                if (overwriteExisting && apps[existingIdx] != rule)
                {
                    apps[existingIdx] = rule;
                    addedApps++;
                }
                continue;
            }
            if (apps.Count >= 256) break;
            appIndex[rule.Match] = apps.Count;
            apps.Add(rule);
            addedApps++;
        }

        var updated = node with
        {
            Apps = [.. apps]
        };
        Validation.Rules(updated);
        return (updated, addedApps);
    }

    public static (Node Updated, int AddedApps, int AddedSites) ApplyCarpoolStarter(Node node, bool overwriteExisting = false)
    {
        ArgumentNullException.ThrowIfNull(node);

        var (afterStarter, starterApps, starterSites) = ApplyStarter(node, overwriteExisting);
        var (afterP2p, p2pApps) = ApplyP2pDirectProtection(afterStarter, overwriteExisting);
        var (finalNode, domesticSites) = ApplyDomesticDirect(afterP2p, overwriteExisting);
        return (finalNode, starterApps + p2pApps, starterSites + domesticSites);
    }

    public static (Node Updated, int AddedSites) ApplyDualExitHighBandwidthToSecondary(Node node, bool overwriteExisting = true) =>
        ApplySitePreset(node, DualExitMediaToSecondarySitesData, overwriteExisting);

    public static (Node Updated, int AddedSites) ApplyDualExitAiCleanToSecondary(Node node, bool overwriteExisting = true) =>
        ApplySitePreset(node, DualExitAiToSecondarySitesData, overwriteExisting);

    static (Node Updated, int AddedSites) ApplySitePreset(Node node, Rule[] presetSites, bool overwriteExisting)
    {
        ArgumentNullException.ThrowIfNull(node);

        var sites = new List<Rule>(node.Sites);
        var siteIndex = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < sites.Count; i++)
            siteIndex.TryAdd(sites[i].Match, i);

        int addedSites = 0;
        foreach (var rule in presetSites)
        {
            if (siteIndex.TryGetValue(rule.Match, out int existingIdx))
            {
                if (overwriteExisting && sites[existingIdx] != rule)
                {
                    sites[existingIdx] = rule;
                    addedSites++;
                }
                continue;
            }
            if (sites.Count >= 512) break;
            siteIndex[rule.Match] = sites.Count;
            sites.Add(rule);
            addedSites++;
        }

        var updated = node with
        {
            Sites = [.. sites]
        };
        Validation.Rules(updated);
        return (updated, addedSites);
    }
}
