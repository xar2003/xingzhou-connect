namespace Xingzhou;

public sealed record ParsedSubUri(
    string Host,
    int Port,
    string Sni,
    string CertSha256,
    string SubTokenHex,
    string Name,
    string CanonicalUri,
    string RealityPublicKey = "",
    string RealityShortId = "")
{
    [JsonIgnore] public bool IsReality => !string.IsNullOrWhiteSpace(RealityPublicKey);

    public override string ToString() =>
        $"ParsedSubUri({Host}:{Port}, Sni={Sni}, Uri={Subscription.MaskUri(CanonicalUri)})";
}

public sealed record SubscriptionSyncResult(
    Node Node,
    string ServerVersion,
    string MemberId,
    string MemberLabel,
    string UpdatedUtc);

public sealed record InvitePreview(
    string ExtractedUri,
    string DisplayLabel,
    string Host,
    int Port,
    bool IsSubscription,
    bool IsReality,
    bool ExtractedFromChat)
{
    public override string ToString() =>
        $"InvitePreview({DisplayLabel}, {Host}:{Port}, Sub={IsSubscription}, Reality={IsReality}, Chat={ExtractedFromChat}, Uri={Subscription.MaskUri(ExtractedUri)})";
}

public static class Subscription
{
    public const string SubSchema = "xingzhou-sub/v1";
    public const string DefaultDownloadLandingUrl = "https://dl.xiao.uno/xingzhou/";
    public const int MaxUriLength = 2048;
    public const int MaxSubPayloadBytes = 32768;
    public const int MaxSubStderrBytes = 4096;
    const int MaxInvitePeekChars = 16384;

    const string SharePrefix = "xingzhou://tls?";
    const string SubPrefix = "xingzhou://sub?";
    const int DefaultMinIdle = 3;
    const int DefaultMaxIdle = 8;
    const int DefaultIdleTimeoutSec = 90;
    const int DefaultPaddingMin = 16;
    const int DefaultPaddingMax = 256;

    static readonly TimeSpan FetchTimeout = TimeSpan.FromSeconds(15);
    static readonly Regex MemberIdRx = new(@"\Am_[0-9a-f]{12}\z", RegexOptions.Compiled);
    static readonly Regex Rfc3339Rx = new(
        @"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})\z",
        RegexOptions.Compiled);
    static readonly Regex MaskSecretParamRx = new(@"([?&](?:tok|k)=)[^&#\s]*", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly Regex Base64Url43Rx = new(@"\A[A-Za-z0-9_-]{43}\z", RegexOptions.Compiled);
    static readonly Regex InviteTokenRx = new(
        @"xingzhou://(?:sub|tls)\?[^\s\u0000-\u001F\u007F-\u009F\u200B-\u200F\u2028-\u202F\u2060-\u206F\uFE00-\uFE0F\uFEFF\uD800-\uDFFF\u2190-\u27BF\u2B00-\u2BFF""'<>`\\#,;!?:「」『』【】（）()\[\]{}《》〈〉“”‘’，。；！？、：…—]+",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly char[] TrailingChatPunctuation =
    [
        '.', ',', ';', '!', '?', ':', ')', ']', '}', '>', '\'', '"', '`',
        '。', '，', '；', '！', '？', '：', '）', '】', '」', '』', '》', '〈', '〉', '、', '“', '”', '‘', '’', '…', '—'
    ];

    static readonly HashSet<string> AllowedShareKeys = new(StringComparer.Ordinal)
    {
        "v", "h", "p", "sni", "fp", "pbk", "sid", "k", "n", "mi", "ma", "it", "pn", "px"
    };

    static readonly HashSet<string> AllowedSubKeys = new(StringComparer.Ordinal)
    {
        "v", "h", "p", "sni", "fp", "pbk", "sid", "tok", "n"
    };

    static readonly JsonDocumentOptions StrictSubJsonOptions = new()
    {
        MaxDepth = 8,
        CommentHandling = JsonCommentHandling.Disallow,
        AllowTrailingCommas = false
    };

    public static bool IsShareUri(string? raw) =>
        !string.IsNullOrEmpty(raw) && raw.Trim().StartsWith(SharePrefix, StringComparison.OrdinalIgnoreCase);

    public static bool IsSubUri(string? raw) =>
        !string.IsNullOrEmpty(raw) && raw.Trim().StartsWith(SubPrefix, StringComparison.OrdinalIgnoreCase);

    public static bool IsSupportedUri(string? raw) => IsShareUri(raw) || IsSubUri(raw);

    static List<string> CollectDistinctUriCandidates(string? rawText)
    {
        var results = new List<string>(2);
        if (string.IsNullOrWhiteSpace(rawText))
            return results;

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (Match match in InviteTokenRx.Matches(rawText))
        {
            string candidate = match.Value.TrimEnd(TrailingChatPunctuation);
            if (candidate.Length <= SubPrefix.Length)
                continue;

            string prefix = candidate[..SubPrefix.Length];
            if (prefix.Equals(SubPrefix, StringComparison.OrdinalIgnoreCase) && !prefix.Equals(SubPrefix, StringComparison.Ordinal))
                candidate = SubPrefix + candidate[SubPrefix.Length..];
            else if (prefix.Equals(SharePrefix, StringComparison.OrdinalIgnoreCase) && !prefix.Equals(SharePrefix, StringComparison.Ordinal))
                candidate = SharePrefix + candidate[SharePrefix.Length..];

            if (!candidate.AsSpan(SubPrefix.Length).Contains('='))
                continue;

            if (seen.Add(candidate))
                results.Add(candidate);
        }
        return results;
    }

    public static bool TryExtractUri(string? rawText, out string extractedUri)
    {
        var candidates = CollectDistinctUriCandidates(rawText);
        if (candidates.Count == 1 && candidates[0].Length <= MaxUriLength)
        {
            extractedUri = candidates[0];
            return true;
        }
        extractedUri = "";
        return false;
    }

    public static string ExtractSupportedUri(string? rawText)
    {
        if (string.IsNullOrWhiteSpace(rawText))
            throw new InputError("请粘贴好友发来的拼车邀请消息、专属订阅链接（xingzhou://sub?...）或分享码（xingzhou://tls?...）。");

        var candidates = CollectDistinctUriCandidates(rawText);
        if (candidates.Count > 1)
            throw new InputError("检测到多条不同的拼车口令，请每次仅粘贴一条。");

        if (!TryExtractUri(rawText, out string uri))
            throw new InputError("未能识别有效的行舟口令，请粘贴包含 xingzhou://sub?... 或 xingzhou://tls?... 的消息。");

        if (IsSubUri(uri))
            _ = ParseSubUri(uri);
        else if (IsShareUri(uri))
            _ = ParseShareUri(uri);
        else
            throw new InputError("未能识别有效的行舟口令，请粘贴包含 xingzhou://sub?... 或 xingzhou://tls?... 的消息。");

        return uri;
    }

    public static bool TryPeekInvite(string? rawText, out InvitePreview? preview)
    {
        preview = null;
        if (string.IsNullOrWhiteSpace(rawText) || rawText.Length > MaxInvitePeekChars)
            return false;

        try
        {
            if (!TryExtractUri(rawText, out string uri))
                return false;

            bool fromChat = !string.Equals(rawText.Trim(), uri, StringComparison.Ordinal);
            if (IsSubUri(uri))
            {
                var p = ParseSubUri(uri);
                string label = string.IsNullOrWhiteSpace(p.Name) ? $"{p.Host}:{p.Port}" : p.Name;
                preview = new InvitePreview(uri, label, p.Host, p.Port, IsSubscription: true, IsReality: p.IsReality, ExtractedFromChat: fromChat);
                return true;
            }
            if (IsShareUri(uri))
            {
                var n = ParseShareUri(uri);
                string label = string.IsNullOrWhiteSpace(n.Name) ? $"{n.Host}:{n.Port}" : n.Name;
                preview = new InvitePreview(uri, label, n.Host, n.Port, IsSubscription: false, IsReality: n.IsReality, ExtractedFromChat: fromChat);
                return true;
            }
            return false;
        }
        catch
        {
            preview = null;
            return false;
        }
    }

    static string SanitizeInviteText(string? raw, int maxLen, string fallback)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return fallback;
        var sb = new StringBuilder(Math.Min(raw.Length, maxLen + 8));
        foreach (char ch in raw)
        {
            if (!char.IsControl(ch))
                sb.Append(ch);
        }
        string cleaned = sb.ToString().Trim();
        if (cleaned.Length == 0)
            return fallback;
        if (cleaned.Length <= maxLen)
            return cleaned;
        int len = char.IsHighSurrogate(cleaned[maxLen - 1]) ? maxLen - 1 : maxLen;
        string clamped = cleaned[..len].TrimEnd();
        return clamped.Length > 0 ? clamped : fallback;
    }

    public static string BuildCarpoolInviteCard(
        string subOrShareUri,
        string? memberLabel = null,
        string? clientVersion = null,
        string? downloadUrl = null)
    {
        string cleanUri = ExtractSupportedUri(subOrShareUri);
        string candidateLabel = SanitizeInviteText(memberLabel, maxLen: 40, fallback: "");
        if (candidateLabel.Length == 0 && TryPeekInvite(cleanUri, out var peek) && peek != null)
            candidateLabel = SanitizeInviteText(peek.DisplayLabel, maxLen: 40, fallback: "");
        string label = candidateLabel.Length > 0 ? candidateLabel : "拼车成员";

        string ver = SanitizeInviteText(clientVersion, maxLen: 32, fallback: XingzhouContract.ClientVersion);
        string dl = SanitizeInviteText(downloadUrl, maxLen: 512, fallback: DefaultDownloadLandingUrl);

        return $"【行舟 Connect 拼车邀请 · {label}】\n" +
               $"1. 免代理直连下载 Windows 客户端（v{ver}）：\n" +
               $"{dl}\n" +
               "2. 复制本条完整消息后打开行舟，首页会自动识别口令，点「一键导入并立即连接」即可（也可点「导入订阅」整段粘贴）：\n" +
               $"{cleanUri}\n" +
               "拼车公约：一人一码请勿外传；已默认开启国内网站与迅雷/BT 直连保护，请勿强行挂 BT 走节点，共同维护纯净出口。";
    }

    public static string MaskUri(string? uri)
    {
        if (string.IsNullOrEmpty(uri)) return "";
        return MaskSecretParamRx.Replace(uri, "$1***");
    }

    static bool IsGlobalV4(string host)
    {
        if (!Validation.IsV4(host)) return false;
        var b = IPAddress.Parse(host).GetAddressBytes();
        if (b[0] == 10) return false;                                 // 10.0.0.0/8
        if (b[0] == 100 && (b[1] & 0xC0) == 64) return false;         // 100.64.0.0/10
        if (b[0] == 172 && b[1] is >= 16 and <= 31) return false;     // 172.16.0.0/12
        if (b[0] == 192 && b[1] == 168) return false;                 // 192.168.0.0/16
        return true;
    }

    static bool IsHex64(string? value) =>
        value is { Length: 64 } && value.All(char.IsAsciiHexDigit);

    static bool IsHex64NonZero(string? value) =>
        IsHex64(value) && value!.Any(static c => c != '0');

    static string NormalizeSni(string? raw, string label)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Any(char.IsControl) || raw.Contains("://", StringComparison.Ordinal))
            throw new InputError($"{label}域名格式无效。");
        string trimmed = raw.Trim();
        if (trimmed.EndsWith('.'))
            throw new InputError($"{label}域名格式无效。");
        string lower = trimmed.ToLowerInvariant();
        if (Validation.Domain(lower) != lower)
            throw new InputError($"{label}域名格式无效。");
        return lower;
    }

    static string ClampName(string? raw, string fallback)
    {
        if (raw == null) return fallback;
        if (raw.Any(char.IsControl))
            throw new InputError("节点名称包含无效控制字符。");
        string trimmed = raw.Trim();
        if (trimmed.Length == 0) return fallback;
        if (trimmed.Length <= 40) return trimmed;
        int len = char.IsHighSurrogate(trimmed[39]) ? 39 : 40;
        string clamped = trimmed[..len].TrimEnd();
        return clamped.Length > 0 ? clamped : trimmed[..len];
    }

    static string Hex32ToBase64UrlNoPad(string hex64, string fieldLabel)
    {
        if (!IsHex64NonZero(hex64))
            throw new InputError($"{fieldLabel}必须为非全零的 64 位十六进制。");
        byte[] bytes = Convert.FromHexString(hex64);
        try
        {
            if (bytes.Length != 32 || !bytes.Any(static b => b != 0))
                throw new InputError($"{fieldLabel}必须为非全零的 32 字节密钥。");
            return Convert.ToBase64String(bytes).Replace('+', '-').Replace('/', '_').TrimEnd('=');
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    static string Base64UrlNoPadToHex64Lower(string raw, string fieldLabel)
    {
        if (!Base64Url43Rx.IsMatch(raw))
            throw new InputError($"{fieldLabel}格式无效，应为 32 字节无填充 Base64URL。");
        string padded = raw.Replace('-', '+').Replace('_', '/') + "=";
        byte[] bytes;
        try
        {
            bytes = Convert.FromBase64String(padded);
        }
        catch (FormatException)
        {
            throw new InputError($"{fieldLabel}编码无效。");
        }
        try
        {
            if (bytes.Length != 32 || !bytes.Any(static b => b != 0))
                throw new InputError($"{fieldLabel}必须为非全零的 32 字节密钥。");
            string canonical = Convert.ToBase64String(bytes).Replace('+', '-').Replace('/', '_').TrimEnd('=');
            if (!string.Equals(canonical, raw, StringComparison.Ordinal))
                throw new InputError($"{fieldLabel}编码不规范。");
            return Convert.ToHexStringLower(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    static Dictionary<string, string> ParseQueryStrict(string raw, string expectedPrefix, HashSet<string> allowedKeys, string uriLabel)
    {
        if (string.IsNullOrEmpty(raw))
            throw new InputError($"{uriLabel}为空。");
        if (raw.Any(char.IsControl))
            throw new InputError($"{uriLabel}包含无效控制字符。");
        string trimmed = raw.Trim();
        if (trimmed.Length == 0 || trimmed.Length > MaxUriLength)
            throw new InputError($"{uriLabel}长度无效。");
        if (trimmed.Any(char.IsWhiteSpace) || trimmed.Contains('\\') || trimmed.Contains('#'))
            throw new InputError($"{uriLabel}包含无效字符。");
        if (!trimmed.StartsWith(expectedPrefix, StringComparison.OrdinalIgnoreCase))
            throw new InputError($"{uriLabel}协议前缀无效。");

        string expectedHost = expectedPrefix["xingzhou://".Length..^1];
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) ||
            !uri.Scheme.Equals("xingzhou", StringComparison.OrdinalIgnoreCase) ||
            !uri.Host.Equals(expectedHost, StringComparison.OrdinalIgnoreCase) ||
            !string.IsNullOrEmpty(uri.UserInfo) ||
            !string.IsNullOrEmpty(uri.Fragment) ||
            uri.AbsolutePath is not ("" or "/"))
            throw new InputError($"{uriLabel}格式无效。");

        string query = trimmed[expectedPrefix.Length..];
        if (query.Length == 0)
            throw new InputError($"{uriLabel}缺少查询参数。");

        var dict = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (string part in query.Split('&'))
        {
            if (part.Length == 0)
                throw new InputError($"{uriLabel}包含空参数段。");
            int eq = part.IndexOf('=');
            if (eq <= 0 || eq == part.Length - 1)
                throw new InputError($"{uriLabel}包含无效参数。");
            string key = part[..eq];
            string valRaw = part[(eq + 1)..];
            if (!allowedKeys.Contains(key))
                throw new InputError($"{uriLabel}包含不支持的参数。");
            if (dict.ContainsKey(key))
                throw new InputError($"{uriLabel}包含重复参数。");
            string val;
            try
            {
                val = Uri.UnescapeDataString(valRaw);
            }
            catch (UriFormatException)
            {
                throw new InputError($"{uriLabel}参数编码无效。");
            }
            if (val.Any(char.IsControl))
                throw new InputError($"{uriLabel}参数包含控制字符。");
            dict[key] = val;
        }
        return dict;
    }

    static string RequireParam(Dictionary<string, string> q, string key, string label) =>
        q.TryGetValue(key, out string? value) && value.Length > 0
            ? value
            : throw new InputError($"链接缺少必要参数：{label}。");

    public static string BuildShareUri(Node node)
    {
        ArgumentNullException.ThrowIfNull(node);
        if (node.Protocol != Protocol.AnyTls)
            throw new InputError("仅支持为 AnyTLS 节点生成分享链接。");
        Validation.Check(node);

        string keyB64 = Hex32ToBase64UrlNoPad(node.TlsPskHex, "预共享密钥");
        string sni = node.TlsSni.ToLowerInvariant();
        string encodedName = Uri.EscapeDataString(node.Name);

        var sb = new StringBuilder(256);
        sb.Append(SharePrefix)
          .Append("v=1&h=").Append(node.Host)
          .Append("&p=").Append(node.Port.ToString(CultureInfo.InvariantCulture))
          .Append("&sni=").Append(sni);
        if (node.IsReality)
        {
            sb.Append("&pbk=").Append(node.TlsRealityPublicKey.Trim())
              .Append("&sid=").Append(node.TlsRealityShortId.Trim().ToLowerInvariant());
        }
        else
        {
            sb.Append("&fp=").Append(node.TlsCertSha256.ToUpperInvariant());
        }
        sb.Append("&k=").Append(keyB64)
          .Append("&n=").Append(encodedName);

        bool nonDefaultPool = node.TlsMinIdle != DefaultMinIdle ||
                              node.TlsMaxIdle != DefaultMaxIdle ||
                              node.TlsIdleTimeoutSec != DefaultIdleTimeoutSec ||
                              node.TlsPaddingMin != DefaultPaddingMin ||
                              node.TlsPaddingMax != DefaultPaddingMax;
        if (nonDefaultPool)
        {
            sb.Append("&mi=").Append(node.TlsMinIdle.ToString(CultureInfo.InvariantCulture))
              .Append("&ma=").Append(node.TlsMaxIdle.ToString(CultureInfo.InvariantCulture))
              .Append("&it=").Append(node.TlsIdleTimeoutSec.ToString(CultureInfo.InvariantCulture))
              .Append("&pn=").Append(node.TlsPaddingMin.ToString(CultureInfo.InvariantCulture))
              .Append("&px=").Append(node.TlsPaddingMax.ToString(CultureInfo.InvariantCulture));
        }

        string uri = sb.ToString();
        if (uri.Length > MaxUriLength)
            throw new InputError("生成的分享链接超过长度上限。");
        return uri;
    }

    public static Node ParseShareUri(string raw)
    {
        var q = ParseQueryStrict(raw, SharePrefix, AllowedShareKeys, "分享链接");
        if (RequireParam(q, "v", "v") != "1")
            throw new InputError("不支持的分享链接版本。");

        string host = RequireParam(q, "h", "h");
        if (!IsGlobalV4(host))
            throw new InputError("分享链接服务器地址必须为有效的公网 IPv4 地址。");

        int port = Validation.Number(RequireParam(q, "p", "p"), 1, 65535, "端口");
        string sni = NormalizeSni(RequireParam(q, "sni", "sni"), "SNI ");

        bool hasFp = q.TryGetValue("fp", out string? fpRaw) && fpRaw.Length > 0;
        bool hasPbk = q.TryGetValue("pbk", out string? pbkRaw) && pbkRaw.Length > 0;
        bool hasSid = q.TryGetValue("sid", out string? sidRaw) && sidRaw.Length > 0;

        if (hasFp && (hasPbk || hasSid))
            throw new InputError("分享链接不能同时包含证书指纹（fp）与 REALITY 参数（pbk/sid）。");
        if (!hasFp && !hasPbk)
            throw new InputError("分享链接缺少证书指纹（fp）或 REALITY 公钥（pbk）。");

        string fpUpper = "";
        string realityPubKey = "";
        string realityShortId = "";
        if (hasPbk)
        {
            if (!hasSid)
                throw new InputError("REALITY 分享链接缺少 ShortID（sid）。");
            if (pbkRaw != pbkRaw!.Trim() || !Validation.IsRealityPublicKey(pbkRaw))
                throw new InputError("分享链接 REALITY 公钥（pbk）格式无效。");
            if (sidRaw != sidRaw!.Trim() || !Validation.IsRealityShortId(sidRaw))
                throw new InputError("分享链接 REALITY ShortID（sid）格式无效。");
            if (!Validation.IsPublicRealitySni(sni))
                throw new InputError("REALITY 模式必须填写可公开访问的真实 TLS 1.3 伪装域名（如 www.apple.com），不能使用 .internal 假域名。");
            realityPubKey = pbkRaw;
            realityShortId = sidRaw.ToLowerInvariant();
        }
        else
        {
            if (!IsHex64(fpRaw))
                throw new InputError("分享链接证书 SHA-256 指纹必须为 64 位十六进制。");
            fpUpper = fpRaw!.ToUpperInvariant();
        }

        string pskHex = Base64UrlNoPadToHex64Lower(RequireParam(q, "k", "k"), "预共享密钥");
        string name = q.TryGetValue("n", out string? rawName) ? ClampName(rawName, "AnyTLS 分享节点") : "AnyTLS 分享节点";

        int minIdle = q.TryGetValue("mi", out string? miRaw) ? Validation.Number(miRaw, 0, 16, "最小空闲会话") : DefaultMinIdle;
        int maxIdle = q.TryGetValue("ma", out string? maRaw) ? Validation.Number(maRaw, 1, 32, "最大空闲会话") : DefaultMaxIdle;
        int idleTimeout = q.TryGetValue("it", out string? itRaw) ? Validation.Number(itRaw, 15, 600, "空闲超时") : DefaultIdleTimeoutSec;
        int padMin = q.TryGetValue("pn", out string? pnRaw) ? Validation.Number(pnRaw, 0, 1024, "最小填充") : DefaultPaddingMin;
        int padMax = q.TryGetValue("px", out string? pxRaw) ? Validation.Number(pxRaw, 0, 1024, "最大填充") : DefaultPaddingMax;

        var node = new Node
        {
            Name = name,
            Protocol = Protocol.AnyTls,
            Host = host,
            Port = port,
            DNS = "1.1.1.1",
            TlsSni = sni,
            TlsCertSha256 = fpUpper,
            TlsPskHex = pskHex,
            TlsRealityPublicKey = realityPubKey,
            TlsRealityShortId = realityShortId,
            TlsMinIdle = minIdle,
            TlsMaxIdle = maxIdle,
            TlsIdleTimeoutSec = idleTimeout,
            TlsPaddingMin = padMin,
            TlsPaddingMax = padMax,
            TlsMinServerRev = XingzhouContract.DefaultMinServerRev
        };
        Validation.Check(node);
        return node;
    }

    static string FormatSubUri(string host, int port, string sni, string fpUpper, string tokenB64, string name)
    {
        var sb = new StringBuilder(256);
        sb.Append(SubPrefix)
          .Append("v=1&h=").Append(host)
          .Append("&p=").Append(port.ToString(CultureInfo.InvariantCulture))
          .Append("&sni=").Append(sni)
          .Append("&fp=").Append(fpUpper)
          .Append("&tok=").Append(tokenB64);
        if (name.Length > 0)
            sb.Append("&n=").Append(Uri.EscapeDataString(name));
        string uri = sb.ToString();
        if (uri.Length > MaxUriLength)
            throw new InputError("订阅链接超过长度上限。");
        return uri;
    }

    static string FormatRealitySubUri(string host, int port, string sni, string pbk, string sidLower, string tokenB64, string name)
    {
        var sb = new StringBuilder(256);
        sb.Append(SubPrefix)
          .Append("v=1&h=").Append(host)
          .Append("&p=").Append(port.ToString(CultureInfo.InvariantCulture))
          .Append("&sni=").Append(sni)
          .Append("&pbk=").Append(pbk)
          .Append("&sid=").Append(sidLower)
          .Append("&tok=").Append(tokenB64);
        if (name.Length > 0)
            sb.Append("&n=").Append(Uri.EscapeDataString(name));
        string uri = sb.ToString();
        if (uri.Length > MaxUriLength)
            throw new InputError("订阅链接超过长度上限。");
        return uri;
    }

    static string ValidateSubName(string? name)
    {
        if (string.IsNullOrEmpty(name)) return "";
        if (name.Any(char.IsControl))
            throw new InputError("订阅名称包含无效控制字符。");
        string cleanName = name.Trim();
        if (cleanName.Length > 40)
            throw new InputError("订阅名称不能超过 40 个字符。");
        return cleanName;
    }

    public static string BuildSubUri(string host, int port, string sni, string certSha256, string subTokenHex, string name)
    {
        if (!IsGlobalV4(host))
            throw new InputError("订阅服务器地址必须为有效的公网 IPv4 地址。");
        if (port is < 1 or > 65535)
            throw new InputError("订阅端口应在 1 到 65535 之间。");
        string normalizedSni = NormalizeSni(sni, "SNI ");
        if (!IsHex64(certSha256))
            throw new InputError("订阅证书 SHA-256 指纹必须为 64 位十六进制。");
        string fpUpper = certSha256.ToUpperInvariant();
        string tokB64 = Hex32ToBase64UrlNoPad(subTokenHex, "订阅令牌");
        string cleanName = ValidateSubName(name);
        return FormatSubUri(host, port, normalizedSni, fpUpper, tokB64, cleanName);
    }

    public static string BuildRealitySubUri(
        string host,
        int port,
        string sni,
        string realityPublicKey,
        string realityShortId,
        string subTokenHex,
        string name)
    {
        if (!IsGlobalV4(host))
            throw new InputError("订阅服务器地址必须为有效的公网 IPv4 地址。");
        if (port is < 1 or > 65535)
            throw new InputError("订阅端口应在 1 到 65535 之间。");
        string normalizedSni = NormalizeSni(sni, "SNI ");
        if (!Validation.IsPublicRealitySni(normalizedSni))
            throw new InputError("REALITY 模式必须填写可公开访问的真实 TLS 1.3 伪装域名（如 www.apple.com），不能使用 .internal 假域名。");
        string pbk = (realityPublicKey ?? "").Trim();
        if (!Validation.IsRealityPublicKey(pbk))
            throw new InputError("订阅 REALITY 公钥（pbk）格式无效。");
        string sid = (realityShortId ?? "").Trim().ToLowerInvariant();
        if (!Validation.IsRealityShortId(sid))
            throw new InputError("订阅 REALITY ShortID（sid）格式无效。");
        string tokB64 = Hex32ToBase64UrlNoPad(subTokenHex, "订阅令牌");
        string cleanName = ValidateSubName(name);
        return FormatRealitySubUri(host, port, normalizedSni, pbk, sid, tokB64, cleanName);
    }

    public static ParsedSubUri ParseSubUri(string raw)
    {
        var q = ParseQueryStrict(raw, SubPrefix, AllowedSubKeys, "订阅链接");
        if (RequireParam(q, "v", "v") != "1")
            throw new InputError("不支持的订阅链接版本。");

        string host = RequireParam(q, "h", "h");
        if (!IsGlobalV4(host))
            throw new InputError("订阅链接服务器地址必须为有效的公网 IPv4 地址。");

        int port = Validation.Number(RequireParam(q, "p", "p"), 1, 65535, "端口");
        string sni = NormalizeSni(RequireParam(q, "sni", "sni"), "SNI ");

        bool hasFp = q.TryGetValue("fp", out string? fpRaw) && fpRaw.Length > 0;
        bool hasPbk = q.TryGetValue("pbk", out string? pbkRaw) && pbkRaw.Length > 0;
        bool hasSid = q.TryGetValue("sid", out string? sidRaw) && sidRaw.Length > 0;

        if (hasFp && (hasPbk || hasSid))
            throw new InputError("订阅链接不能同时包含证书指纹（fp）与 REALITY 参数（pbk/sid）。");
        if (!hasFp && !hasPbk)
            throw new InputError("订阅链接缺少证书指纹（fp）或 REALITY 公钥（pbk）。");

        string tokRaw = RequireParam(q, "tok", "tok");
        string tokenHex = Base64UrlNoPadToHex64Lower(tokRaw, "订阅令牌");

        string name = "";
        if (q.TryGetValue("n", out string? rawName))
        {
            name = rawName.Trim();
            if (name.Length > 40)
                throw new InputError("订阅链接名称不能超过 40 个字符。");
        }

        if (hasPbk)
        {
            if (!hasSid)
                throw new InputError("REALITY 订阅链接缺少 ShortID（sid）。");
            if (pbkRaw != pbkRaw!.Trim() || !Validation.IsRealityPublicKey(pbkRaw))
                throw new InputError("订阅链接 REALITY 公钥（pbk）格式无效。");
            if (sidRaw != sidRaw!.Trim() || !Validation.IsRealityShortId(sidRaw))
                throw new InputError("订阅链接 REALITY ShortID（sid）格式无效。");
            if (!Validation.IsPublicRealitySni(sni))
                throw new InputError("REALITY 模式必须填写可公开访问的真实 TLS 1.3 伪装域名（如 www.apple.com），不能使用 .internal 假域名。");
            string sidLower = sidRaw.ToLowerInvariant();
            string canonicalReality = FormatRealitySubUri(host, port, sni, pbkRaw, sidLower, tokRaw, name);
            return new ParsedSubUri(host, port, sni, "", tokenHex, name, canonicalReality, pbkRaw, sidLower);
        }

        if (!IsHex64(fpRaw))
            throw new InputError("订阅链接证书 SHA-256 指纹必须为 64 位十六进制。");
        string fpUpper = fpRaw!.ToUpperInvariant();
        string canonical = FormatSubUri(host, port, sni, fpUpper, tokRaw, name);
        return new ParsedSubUri(host, port, sni, fpUpper, tokenHex, name, canonical);
    }

    static void RejectDuplicateKeys(JsonElement obj, string label)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var prop in obj.EnumerateObject())
        {
            if (!seen.Add(prop.Name))
                throw new InputError($"{label}包含重复字段。");
        }
    }

    static string ReadOptionalString(JsonElement obj, string name)
    {
        if (!obj.TryGetProperty(name, out var el) || el.ValueKind == JsonValueKind.Null) return "";
        if (el.ValueKind != JsonValueKind.String)
            throw new InputError($"订阅响应字段 {name} 类型无效。");
        string value = el.GetString() ?? "";
        if (value.Any(char.IsControl))
            throw new InputError($"订阅响应字段 {name} 包含控制字符。");
        return value;
    }

    static string ReadRequiredString(JsonElement obj, string name)
    {
        if (!obj.TryGetProperty(name, out var el) || el.ValueKind != JsonValueKind.String)
            throw new InputError($"订阅响应缺少有效字段：{name}。");
        string value = el.GetString() ?? "";
        if (value.Any(char.IsControl))
            throw new InputError($"订阅响应字段 {name} 包含控制字符。");
        return value;
    }

    static int ReadRequiredInt(JsonElement obj, string name)
    {
        if (!obj.TryGetProperty(name, out var el) || el.ValueKind != JsonValueKind.Number || !el.TryGetInt32(out int val))
            throw new InputError($"订阅响应缺少有效字段：{name}。");
        return val;
    }

    static int ReadOptionalInt(JsonElement obj, string name, int fallback)
    {
        if (!obj.TryGetProperty(name, out var el) || el.ValueKind == JsonValueKind.Null) return fallback;
        if (el.ValueKind != JsonValueKind.Number || !el.TryGetInt32(out int val))
            throw new InputError($"订阅响应字段 {name} 必须为整数。");
        return val;
    }

    public static SubscriptionSyncResult ParseSubscriptionPayload(string json, ParsedSubUri source)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (string.IsNullOrWhiteSpace(json) || json.Contains('\0'))
            throw new InputError("订阅响应为空或包含非法字符。");
        byte[] utf8 = Encoding.UTF8.GetBytes(json);
        try
        {
            if (utf8.Length > MaxSubPayloadBytes)
                throw new InputError("订阅响应超出 32 KiB 大小上限。");

            JsonDocument doc;
            try
            {
                doc = JsonDocument.Parse(json.TrimStart('\uFEFF'), StrictSubJsonOptions);
            }
            catch (JsonException)
            {
                throw new InputError("订阅响应 JSON 格式无效。");
            }

            using (doc)
            {
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                    throw new InputError("订阅响应根节点必须为对象。");
                RejectDuplicateKeys(root, "订阅响应");

                string schema = ReadRequiredString(root, "schema");
                if (schema != SubSchema)
                    throw new InputError("订阅响应协议版本不受支持，需为 xingzhou-sub/v1。");

                string serverVersion = ReadOptionalString(root, "server_version").Trim();
                if (serverVersion.Length > 48)
                    throw new InputError("订阅响应服务端版本号过长。");

                string memberId = ReadOptionalString(root, "member_id").Trim();
                if (memberId.Length > 0 && !MemberIdRx.IsMatch(memberId))
                    throw new InputError("订阅响应成员标识格式无效。");

                string memberLabel = ReadOptionalString(root, "member_label").Trim();
                if (memberLabel.Length > 40)
                    throw new InputError("订阅响应成员备注超过 40 个字符。");

                string rawUpdated = ReadOptionalString(root, "updated_utc").Trim();
                string updatedUtc;
                if (rawUpdated.Length > 0 &&
                    Rfc3339Rx.IsMatch(rawUpdated) &&
                    DateTimeOffset.TryParse(rawUpdated, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsedDt))
                {
                    updatedUtc = parsedDt.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
                }
                else
                {
                    updatedUtc = DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
                }

                if (!root.TryGetProperty("nodes", out var nodesEl) || nodesEl.ValueKind != JsonValueKind.Array)
                    throw new InputError("订阅响应缺少有效的节点列表。");

                int count = nodesEl.GetArrayLength();
                if (count is < 1 or > 8)
                    throw new InputError("订阅响应节点数量必须在 1–8 个之间。");

                JsonElement? picked = null;
                foreach (var entry in nodesEl.EnumerateArray())
                {
                    if (entry.ValueKind != JsonValueKind.Object)
                        throw new InputError("订阅响应节点项必须为对象。");
                    RejectDuplicateKeys(entry, "订阅节点");

                    string mode = ReadOptionalString(entry, "mode").Trim().ToLowerInvariant();
                    string proto = ReadOptionalString(entry, "protocol").Trim().ToLowerInvariant();
                    bool isTls = (mode.Length == 0 || mode == "tls") &&
                                 (proto.Length == 0 || proto is "tls" or "anytls");
                    if (isTls)
                    {
                        picked = entry;
                        break;
                    }
                }

                if (picked is not { } nodeEl)
                    throw new InputError("订阅响应中未包含可用的 AnyTLS 节点。");

                string host = ReadOptionalString(nodeEl, "host").Trim();
                if (host.Length == 0)
                    host = ReadOptionalString(nodeEl, "server").Trim();
                if (host.Length == 0)
                {
                    host = source.Host;
                }
                else if (!Validation.IsV4(host) || (!IsGlobalV4(host) && !string.Equals(host, source.Host, StringComparison.Ordinal)))
                {
                    throw new InputError("订阅节点服务器地址无效，已拒绝。");
                }

                int port = ReadRequiredInt(nodeEl, "port");
                if (port is < 1 or > 65535)
                    throw new InputError("订阅节点端口超出有效范围。");

                string sni = NormalizeSni(ReadRequiredString(nodeEl, "sni"), "订阅节点 SNI ");

                string realityPubKey = ReadOptionalString(nodeEl, "reality_public_key").Trim();
                string realityShortId = ReadOptionalString(nodeEl, "reality_short_id").Trim().ToLowerInvariant();
                string certRaw = ReadOptionalString(nodeEl, "cert_sha256").Trim();
                string certUpper = "";
                if (realityPubKey.Length > 0)
                {
                    if (!Validation.IsRealityPublicKey(realityPubKey))
                        throw new InputError("订阅节点 REALITY 公钥无效。");
                    if (!Validation.IsRealityShortId(realityShortId))
                        throw new InputError("订阅节点 REALITY ShortID 无效。");
                    if (!Validation.IsPublicRealitySni(sni))
                        throw new InputError("订阅节点 REALITY 伪装域名无效。");
                    if (certRaw.Length > 0)
                    {
                        if (!IsHex64(certRaw))
                            throw new InputError("订阅节点证书 SHA-256 指纹无效。");
                        certUpper = certRaw.ToUpperInvariant();
                    }
                }
                else
                {
                    if (realityShortId.Length > 0)
                        throw new InputError("订阅节点缺少 REALITY 公钥。");
                    if (!IsHex64(certRaw))
                        throw new InputError("订阅节点证书 SHA-256 指纹无效。");
                    certUpper = certRaw.ToUpperInvariant();
                }

                string pskRaw = ReadRequiredString(nodeEl, "psk_hex");
                if (!IsHex64NonZero(pskRaw))
                    throw new InputError("订阅节点预共享密钥无效。");
                string pskLower = pskRaw.ToLowerInvariant();

                int minIdle = ReadOptionalInt(nodeEl, "min_idle", DefaultMinIdle);
                int maxIdle = ReadOptionalInt(nodeEl, "max_idle", DefaultMaxIdle);
                int idleTimeout = ReadOptionalInt(nodeEl, "idle_timeout_sec", DefaultIdleTimeoutSec);
                int padMin = ReadOptionalInt(nodeEl, "padding_min", DefaultPaddingMin);
                int padMax = ReadOptionalInt(nodeEl, "padding_max", DefaultPaddingMax);

                string minServerRev = ReadOptionalString(nodeEl, "min_server_rev").Trim();
                if (minServerRev.Length == 0)
                    minServerRev = XingzhouContract.DefaultMinServerRev;
                else if (!XingzhouContract.IsValidServerRev(minServerRev))
                    throw new InputError("订阅节点最低服务端版本号格式无效。");

                string label = ReadOptionalString(nodeEl, "label");
                if (string.IsNullOrWhiteSpace(label))
                    label = ReadOptionalString(nodeEl, "name");
                string fallbackName = !string.IsNullOrWhiteSpace(source.Name)
                    ? source.Name
                    : (!string.IsNullOrWhiteSpace(memberLabel) ? memberLabel : $"{host} · AnyTLS");
                string finalName = ClampName(label, fallbackName);

                var node = new Node
                {
                    Name = finalName,
                    Protocol = Protocol.AnyTls,
                    Host = host,
                    Port = port,
                    DNS = "1.1.1.1",
                    TlsSni = sni,
                    TlsCertSha256 = certUpper,
                    TlsPskHex = pskLower,
                    TlsRealityPublicKey = realityPubKey,
                    TlsRealityShortId = realityShortId,
                    TlsMinIdle = minIdle,
                    TlsMaxIdle = maxIdle,
                    TlsIdleTimeoutSec = idleTimeout,
                    TlsPaddingMin = padMin,
                    TlsPaddingMax = padMax,
                    TlsMinServerRev = minServerRev,
                    SubscriptionUri = source.CanonicalUri,
                    SubscriptionMemberId = memberId,
                    SubscriptionSyncedUtc = updatedUtc
                };
                Validation.Check(node);
                return new SubscriptionSyncResult(node, serverVersion, memberId, memberLabel, updatedUtc);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(utf8);
        }
    }

    public static Node MergePreservingLocalRules(Node existing, Node fetched)
    {
        ArgumentNullException.ThrowIfNull(existing);
        ArgumentNullException.ThrowIfNull(fetched);
        Validation.Check(fetched);

        var merged = existing with
        {
            Name = string.IsNullOrWhiteSpace(existing.Name) ? fetched.Name : existing.Name,
            Protocol = fetched.Protocol,
            Host = fetched.Host,
            Port = fetched.Port,
            Address = "",
            PrivateKey = "",
            PublicKey = "",
            PresharedKey = "",
            Parameters = new(),
            User = "",
            HostKey = "",
            SSHKey = "",
            TcpConfirmed = false,
            TlsSni = fetched.TlsSni,
            TlsCertSha256 = fetched.TlsCertSha256,
            TlsPskHex = fetched.TlsPskHex,
            TlsRealityPublicKey = fetched.TlsRealityPublicKey,
            TlsRealityShortId = fetched.TlsRealityShortId,
            TlsMinIdle = fetched.TlsMinIdle,
            TlsMaxIdle = fetched.TlsMaxIdle,
            TlsIdleTimeoutSec = fetched.TlsIdleTimeoutSec,
            TlsPaddingMin = fetched.TlsPaddingMin,
            TlsPaddingMax = fetched.TlsPaddingMax,
            TlsMinServerRev = fetched.TlsMinServerRev,
            SubscriptionUri = fetched.SubscriptionUri,
            SubscriptionMemberId = fetched.SubscriptionMemberId,
            SubscriptionSyncedUtc = fetched.SubscriptionSyncedUtc
        };
        Validation.Check(merged);
        return merged;
    }

    static async Task<byte[]> ReadBoundedAsync(Stream stream, int maxBytes, CancellationToken ct)
    {
        byte[] buffer = new byte[4096];
        using var ms = new MemoryStream(Math.Min(maxBytes, 4096));
        try
        {
            int total = 0;
            while (true)
            {
                int n = await stream.ReadAsync(buffer.AsMemory(), ct).ConfigureAwait(false);
                if (n == 0) return ms.ToArray();
                total += n;
                if (total > maxBytes)
                    throw new InputError("订阅响应超出大小上限，已中止。");
                ms.Write(buffer, 0, n);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
            if (ms.TryGetBuffer(out var seg) && seg.Array != null)
                CryptographicOperations.ZeroMemory(seg.Array);
        }
    }

    static InputError MapFetchStderr(string stderr)
    {
        if (stderr.Contains("SUB_AUTH_OR_REVOKED", StringComparison.Ordinal))
            return new InputError("订阅凭据无效或已被服务器吊销，请联系服主重新签发。");
        if (stderr.Contains("SUB_CERT_MISMATCH", StringComparison.Ordinal))
            return new InputError("服务器证书指纹与订阅链接不匹配，已拒绝同步（可能存在中间人或服务器已重装）。");
        if (stderr.Contains("SUB_CONNECT_FAILED", StringComparison.Ordinal))
            return new InputError("无法连接订阅服务器，请检查网络或确认服务器 0.8.0 服务正在运行。");
        if (stderr.Contains("SUB_BAD_URI", StringComparison.Ordinal) || stderr.Contains("SUB_INVALID_URI", StringComparison.Ordinal))
            return new InputError("订阅链接格式无效，已拒绝同步。");
        if (stderr.Contains("SUB_BAD_RESPONSE", StringComparison.Ordinal))
            return new InputError("服务器返回的订阅内容格式无效，已拒绝同步。");
        if (stderr.Contains("SUB_TIMEOUT", StringComparison.Ordinal))
            return new InputError("订阅同步超时，请稍后重试。");
        return new InputError("订阅同步失败，请检查网络连接或联系服主核实服务状态。");
    }

    public static async Task<SubscriptionSyncResult> FetchAsync(
        Components components,
        string subUri,
        CancellationToken ct = default,
        Func<string, CancellationToken, Task<string>>? fetcherOverride = null)
    {
        var parsed = ParseSubUri(subUri);
        if (fetcherOverride != null)
        {
            string overrideJson = await fetcherOverride(parsed.CanonicalUri, ct).ConfigureAwait(false);
            return ParseSubscriptionPayload(overrideJson, parsed);
        }

        ArgumentNullException.ThrowIfNull(components);
        components.Prepare("tls");
        string exePath;
        using (var verified = components.OpenVerified("tls"))
            exePath = verified.Name;

        var start = new ProcessStartInfo(exePath)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Path.GetDirectoryName(exePath)!,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        start.ArgumentList.Add("fetch-sub");
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        start.Environment.Clear();
        start.Environment["WINDIR"] = windows;
        start.Environment["SystemRoot"] = windows;
        start.Environment["PATH"] = Environment.SystemDirectory;
        start.Environment["TEMP"] = Path.GetTempPath();
        start.Environment["TMP"] = Path.GetTempPath();

        using var bound = CancellationTokenSource.CreateLinkedTokenSource(ct);
        bound.CancelAfter(FetchTimeout);
        var token = bound.Token;
        token.ThrowIfCancellationRequested();

        using var child = Process.Start(start) ?? throw new InputError("无法启动 AnyTLS 内核执行订阅同步。");
        byte[]? inputBytes = null;
        byte[]? stdoutBytes = null;
        byte[]? stderrBytes = null;
        try
        {
            var stdoutTask = ReadBoundedAsync(child.StandardOutput.BaseStream, MaxSubPayloadBytes, token);
            var stderrTask = ReadBoundedAsync(child.StandardError.BaseStream, MaxSubStderrBytes, token);

            inputBytes = new UTF8Encoding(false).GetBytes(parsed.CanonicalUri + "\n");
            bool pipeError = false;
            try
            {
                await child.StandardInput.BaseStream.WriteAsync(inputBytes, token).ConfigureAwait(false);
                await child.StandardInput.BaseStream.FlushAsync(token).ConfigureAwait(false);
                child.StandardInput.Close();
            }
            catch (IOException)
            {
                pipeError = true;
            }

            await child.WaitForExitAsync(token).ConfigureAwait(false);
            stdoutBytes = await stdoutTask.ConfigureAwait(false);
            stderrBytes = await stderrTask.ConfigureAwait(false);

            if (child.ExitCode != 0 || pipeError)
            {
                string errText = Encoding.UTF8.GetString(stderrBytes);
                throw MapFetchStderr(errText);
            }

            string payloadJson;
            try
            {
                payloadJson = new UTF8Encoding(false, true).GetString(stdoutBytes);
            }
            catch (DecoderFallbackException)
            {
                throw new InputError("服务器返回的订阅响应编码无效。");
            }

            return ParseSubscriptionPayload(payloadJson, parsed);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new InputError("订阅同步超时，请稍后重试。");
        }
        finally
        {
            try
            {
                if (!child.HasExited)
                    child.Kill(entireProcessTree: true);
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception) { }
            if (inputBytes != null) CryptographicOperations.ZeroMemory(inputBytes);
            if (stdoutBytes != null) CryptographicOperations.ZeroMemory(stdoutBytes);
            if (stderrBytes != null) CryptographicOperations.ZeroMemory(stderrBytes);
        }
    }
}
