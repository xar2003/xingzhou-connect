using System.Buffers.Binary;

namespace Xingzhou;

public sealed class InputError(string message) : Exception(message);
public enum Protocol { WireGuard, AmneziaWG, Tcp, AnyTls }
public sealed record Rule(string Match, string Via, bool Suffix = false);
public sealed record RoutePreview(string Via, string TargetLabel, string Reason);
public sealed record LanSegment(string AdapterName, string IpAddress, int PrefixLength, string SubnetCidr);
public sealed record Adapter(string Name, string Source, int Index, string Id, string DirectDns = "")
{
    public override string ToString() => Name + "  ·  " + Source;

    static readonly Regex VirtualNicPattern = new(@"(?i)(sing-tun|wireguard|wintun|amneziawg|tokyodesk)", RegexOptions.Compiled);

    public static bool IsVirtualTunnel(string name, string description) =>
        name.Equals("XingzhouConnect", StringComparison.OrdinalIgnoreCase) ||
        VirtualNicPattern.IsMatch(name) ||
        VirtualNicPattern.IsMatch(description);

    internal static string PickPhysicalDirectDns(IEnumerable<IPAddress> dnsAddresses)
    {
        foreach (var ip in dnsAddresses)
        {
            if (ip.AddressFamily != AddressFamily.InterNetwork) continue;
            string ipStr = ip.ToString();
            if (!Validation.IsV4(ipStr)) continue;
            var b = ip.GetAddressBytes();
            if (b[0] == 172 && b[1] == 31 && b[2] == 254 && b[3] <= 3) continue;
            if (b[0] == 172 && b[1] == 30 && b[2] == 255 && b[3] is >= 4 and <= 7) continue;
            return ipStr;
        }
        return "";
    }

    public static Adapter[] List()
    {
        var items = new List<Adapter>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up ||
               nic.NetworkInterfaceType is not (NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211) ||
               IsVirtualTunnel(nic.Name, nic.Description)) continue;
            try
            {
                var p = nic.GetIPProperties();
                if (!p.GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any))) continue;
                int index = p.GetIPv4Properties().Index;
                string directDns = PickPhysicalDirectDns(p.DnsAddresses);
                foreach (var a in p.UnicastAddresses)
                {
                    var ip = a.Address;
                    if (ip.AddressFamily != AddressFamily.InterNetwork || !Validation.IsV4(ip.ToString())) continue;
                    items.Add(new(nic.Name, ip.ToString(), index, nic.Id, directDns));
                }
            }
            catch (NetworkInformationException) { }
        }
        return items.OrderBy(n => n.Index).ToArray();
    }

    internal static bool IsLanOrLinkLocalV4(IPAddress ip)
    {
        if (ip.AddressFamily != AddressFamily.InterNetwork) return false;
        var b = ip.GetAddressBytes();
        return b[0] == 10 ||
               (b[0] == 172 && b[1] is >= 16 and <= 31) ||
               (b[0] == 192 && b[1] == 168) ||
               (b[0] == 169 && b[1] == 254);
    }

    internal static string FormatSubnetCidr(IPAddress ip, int prefixLength)
    {
        int prefix = Math.Clamp(prefixLength, 1, 32);
        uint addr = BinaryPrimitives.ReadUInt32BigEndian(ip.GetAddressBytes());
        uint mask = ~0u << (32 - prefix);
        uint net = addr & mask;
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, net);
        return $"{new IPAddress(bytes)}/{prefix}";
    }

    public static LanSegment[] ListLanSegments(string? excludeAdapterId = null)
    {
        var results = new List<LanSegment>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string? excludeRaw = string.IsNullOrWhiteSpace(excludeAdapterId) ? null : excludeAdapterId.Trim();
        bool excludeHasPinnedIp = excludeRaw != null && excludeRaw.Contains('|');

        NetworkInterface[] nics;
        try { nics = NetworkInterface.GetAllNetworkInterfaces(); }
        catch (NetworkInformationException) { return []; }

        foreach (var nic in nics)
        {
            if (nic.OperationalStatus != OperationalStatus.Up ||
                nic.NetworkInterfaceType is not (NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211) ||
                IsVirtualTunnel(nic.Name, nic.Description))
                continue;

            if (excludeRaw != null && !excludeHasPinnedIp &&
                string.Equals(nic.Id, excludeRaw, StringComparison.OrdinalIgnoreCase))
                continue;

            try
            {
                var p = nic.GetIPProperties();
                foreach (var a in p.UnicastAddresses)
                {
                    var ip = a.Address;
                    if (!IsLanOrLinkLocalV4(ip)) continue;
                    string ipStr = ip.ToString();
                    if (excludeRaw != null && excludeHasPinnedIp &&
                        string.Equals(nic.Id + "|" + ipStr, excludeRaw, StringComparison.OrdinalIgnoreCase))
                        continue;
                    int prefix = a.PrefixLength is >= 1 and <= 32 ? a.PrefixLength : 24;
                    string cidr = FormatSubnetCidr(ip, prefix);
                    if (seen.Add(nic.Name + "|" + ipStr + "|" + cidr))
                        results.Add(new LanSegment(nic.Name, ipStr, prefix, cidr));
                }
            }
            catch (NetworkInformationException) { }
            catch (PlatformNotSupportedException) { }
        }

        return results
            .OrderBy(s => s.AdapterName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(s => s.IpAddress, StringComparer.Ordinal)
            .ToArray();
    }
    // Keep a stable interface ID across DHCP changes. Pin a particular source
    // address only when the selected adapter has multiple IPv4 addresses.
    public string Selection(Adapter[] choices) => choices.Count(a => a.Id == Id) > 1 ? Id + "|" + Source : Id;
    public static Adapter Pick(string id, Adapter[] choices)
    {
        var hits = string.IsNullOrEmpty(id) ? choices : choices.Where(a => a.Id == id || a.Id + "|" + a.Source == id).ToArray();
        if (hits.Length != 1) throw new InputError(hits.Length == 0 ? "没有可用的上网网卡，请检查网关。" : "检测到多个上网地址，请明确选择主网卡。");
        return hits[0];
    }
}

// The only persisted profile is the DPAPI encrypted form. In particular, a
// displayed name or an exception must never serialize any of the key fields.
public sealed record Node
{
    public string Name { get; init; } = "我的节点";
    public Protocol Protocol { get; init; }
    public string Host { get; init; } = "";
    public int Port { get; init; } = 51820;
    public string Address { get; init; } = "";
    public string DNS { get; init; } = "1.1.1.1";
    public string SecondaryDNS { get; init; } = "";
    public int MTU { get; init; } = 1380;
    public int Keepalive { get; init; } = 25;
    public string PrivateKey { get; init; } = "";
    public string PublicKey { get; init; } = "";
    public string PresharedKey { get; init; } = "";
    public Dictionary<string, string> Parameters { get; init; } = new();
    public string User { get; init; } = "";
    public string HostKey { get; init; } = "";
    public string SSHKey { get; init; } = "";
    public string TlsSni { get; init; } = "";
    public string TlsCertSha256 { get; init; } = "";
    public string TlsPskHex { get; init; } = "";
    public string TlsRealityPublicKey { get; init; } = "";
    public string TlsRealityShortId { get; init; } = "";
    [JsonIgnore] public bool IsReality => Protocol == Protocol.AnyTls && !string.IsNullOrWhiteSpace(TlsRealityPublicKey);
    public int TlsMinIdle { get; init; } = 3;
    public int TlsMaxIdle { get; init; } = 8;
    public int TlsIdleTimeoutSec { get; init; } = 90;
    public int TlsPaddingMin { get; init; } = 16;
    public int TlsPaddingMax { get; init; } = 256;
    public string TlsMinServerRev { get; init; } = "1.8.0-M1";
    public string SubscriptionUri { get; init; } = "";
    public string SubscriptionMemberId { get; init; } = "";
    public string SubscriptionSyncedUtc { get; init; } = "";
    [JsonIgnore] public bool HasSubscription => !string.IsNullOrWhiteSpace(SubscriptionUri);
    public string InterfaceId { get; init; } = "";
    public string Default { get; init; } = "proxy";
    public Rule[] Apps { get; init; } = [];
    public Rule[] Sites { get; init; } = [];
    public bool AskBrowser { get; init; } = true;
    public bool TcpConfirmed { get; init; }
    public Guid? BackupNodeId { get; init; }
    public bool AutoFailover { get; init; }
    public Guid? SecondaryNodeId { get; init; }
    public string ExitRoleLabel { get; init; } = "";
    [JsonIgnore]
    public string PrimaryExitLabel => string.IsNullOrWhiteSpace(ExitRoleLabel) ? "主出口" : ExitRoleLabel.Trim();
    public static string SecondaryExitLabelOf(Node? secondary) =>
        secondary == null || string.IsNullOrWhiteSpace(secondary.ExitRoleLabel) ? "副出口" : secondary.ExitRoleLabel.Trim();
    [JsonIgnore]
    public string Mode => Protocol switch
    {
        Protocol.WireGuard => "wg",
        Protocol.AmneziaWG => "awg",
        Protocol.Tcp => "tcp",
        Protocol.AnyTls => "tls",
        _ => throw new InputError("未知协议。")
    };
    public override string ToString() => Name;

    // R10: Project a single locked session routing policy onto another transport node,
    // keeping transport/identity fields from `this` while copying Default, Apps, Sites, AskBrowser.
    public Node WithPolicyFrom(Node policySource)
    {
        ArgumentNullException.ThrowIfNull(policySource);
        return this with
        {
            Default = policySource.Default,
            Apps = [.. policySource.Apps],
            Sites = [.. policySource.Sites],
            AskBrowser = policySource.AskBrowser
        };
    }

    public bool PolicyEquals(Node? other) =>
        other != null &&
        Default == other.Default &&
        AskBrowser == other.AskBrowser &&
        Apps.SequenceEqual(other.Apps) &&
        Sites.SequenceEqual(other.Sites);

    static readonly JsonSerializerOptions RequestJsonOptions = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public byte[] Request(Adapter? nic = null) => Request(nic, null);

    public byte[] Request(Adapter? nic, Node? secondary)
    {
        Validation.Check(this);
        if (secondary != null)
            Validation.CheckSecondary(Guid.Empty, this, Guid.NewGuid(), secondary);
        return JsonSerializer.SerializeToUtf8Bytes(new
        {
            Mode,
            Host,
            Port,
            Address,
            DNS,
            DirectDNS = nic?.DirectDns ?? "",
            PrivateKey,
            PublicKey,
            PresharedKey,
            MTU,
            Keepalive,
            Parameters,
            User,
            HostKey,
            SSHKey,
            TlsSni,
            TlsCertSha256,
            TlsPskHex,
            TlsRealityPublicKey,
            TlsRealityShortId,
            TlsMinIdle,
            TlsMaxIdle,
            TlsIdleTimeoutSec,
            TlsPaddingMin,
            TlsPaddingMax,
            Secondary = secondary == null ? null : new
            {
                secondary.Host,
                secondary.Port,
                secondary.TlsSni,
                secondary.TlsCertSha256,
                secondary.TlsPskHex,
                secondary.TlsRealityPublicKey,
                secondary.TlsRealityShortId,
                secondary.TlsMinIdle,
                secondary.TlsMaxIdle,
                secondary.TlsIdleTimeoutSec,
                secondary.TlsPaddingMin,
                secondary.TlsPaddingMax
            },
            Default,
            Apps,
            Sites,
            Uplink = nic?.Name ?? "",
            Source = nic?.Source ?? "",
            Index = nic?.Index ?? 0
        }, RequestJsonOptions);
    }
}
public static class Validation
{
    public static int Number(string raw, int min, int max, string field)
    {
        if (!int.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out int x) || x < min || x > max)
            throw new InputError($"{field}应为 {min} 到 {max} 之间的整数。");
        return x;
    }
    public static bool IsV4(string value)
    {
        if (!IPAddress.TryParse(value, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork || ip.ToString() != value) return false;
        var octets = ip.GetAddressBytes();
        return octets[0] is > 0 and < 224 and not 127 && !(octets[0] == 169 && octets[1] == 254);
    }
    public static bool IsPrivateV4(string address)
    {
        if (!IsV4(address)) return false;
        var b = IPAddress.Parse(address).GetAddressBytes();
        return b[0] == 10 || (b[0] == 172 && b[1] is >= 16 and <= 31) || (b[0] == 192 && b[1] == 168);
    }
    public static string? PrivateDnsGatewayWarning(Node node)
    {
        ArgumentNullException.ThrowIfNull(node);
        if (node.Protocol is Protocol.WireGuard or Protocol.AmneziaWG && IsPrivateV4(node.DNS))
            return "首选 DNS 为私网地址；行舟内置服务端网关仅转发公网目标，可能导致 DNS 解析失败。如使用自建服务端允许私网解析，可忽略此提示。";
        return null;
    }
    static bool IsHex64Upper(string? value) =>
        value is { Length: 64 } &&
        value.All(static c => c is (>= '0' and <= '9') or (>= 'A' and <= 'F'));
    static bool IsHex64NonZero(string? value) =>
        value is { Length: 64 } &&
        value.All(char.IsAsciiHexDigit) &&
        value.Any(static c => c != '0');

    static readonly Regex RealityPubKeyRx = new(@"\A[A-Za-z0-9_-]{43}\z", RegexOptions.Compiled);
    static readonly Regex RealityShortIdRx = new(@"\A[0-9a-fA-F]{1,16}\z", RegexOptions.Compiled);
    static readonly string[] PrivateSniSuffixes = [".internal", ".local", ".localhost", ".lan", ".home.arpa"];

    public static bool IsRealityPublicKey(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        string trimmed = value.Trim();
        if (trimmed.Length != 43 || !RealityPubKeyRx.IsMatch(trimmed)) return false;
        string padded = trimmed.Replace('-', '+').Replace('_', '/') + "=";
        byte[] data;
        try { data = Convert.FromBase64String(padded); }
        catch (FormatException) { return false; }
        try
        {
            if (data.Length != 32 || !data.Any(static b => b != 0)) return false;
            string canonical = Convert.ToBase64String(data).Replace('+', '-').Replace('/', '_').TrimEnd('=');
            return string.Equals(canonical, trimmed, StringComparison.Ordinal);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(data);
        }
    }

    public static bool IsRealityShortId(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        string trimmed = value.Trim();
        return trimmed.Length is >= 1 and <= 16 && RealityShortIdRx.IsMatch(trimmed);
    }

    public static bool IsPublicRealitySni(string? host)
    {
        if (string.IsNullOrWhiteSpace(host) ||
            host.Any(char.IsControl) ||
            host.Contains("://", StringComparison.Ordinal))
            return false;
        string trimmed = host.Trim();
        if (trimmed.EndsWith('.')) return false;
        string lower = trimmed.ToLowerInvariant();
        if (IPAddress.TryParse(lower, out _)) return false;
        try
        {
            if (Domain(lower) != lower) return false;
        }
        catch (InputError)
        {
            return false;
        }
        foreach (string suffix in PrivateSniSuffixes)
        {
            if (lower.EndsWith(suffix, StringComparison.Ordinal))
                return false;
        }
        return true;
    }
    public static string Domain(string raw)
    {
        var h = raw.Trim().TrimEnd('.');
        if (h.Contains("://") && Uri.TryCreate(h, UriKind.Absolute, out var url) && url.Scheme is "http" or "https" && url.UserInfo == "")
            h = url.IdnHost;
        try { h = new IdnMapping { UseStd3AsciiRules = true }.GetAscii(h).ToLowerInvariant(); }
        catch (ArgumentException) { throw new InputError("域名格式有误。"); }
        if (h.Length > 253 || !h.Contains('.') || h.Split('.').Any(s => s.Length is 0 or > 63 || !Regex.IsMatch(s, @"^[a-z0-9-]+$") || s.StartsWith('-') || s.EndsWith('-')) ||
           !char.IsAsciiLetter(h.Split('.')[^1][0])) throw new InputError("请输入域名，例如 example.org。");
        return h;
    }
    public static string AppName(string name)
    {
        if (name != name.Trim() || name.Length is < 5 or > 164 || name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 ||
           !name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) throw new InputError("填写程序名，例如 browser.exe。");
        return name;
    }
    static void Key(string k, string label)
    {
        if (k.Length == 44) try
            {
                byte[] data = Convert.FromBase64String(k);
                if (data.Length == 32 && data.Any(b => b != 0) && Convert.ToBase64String(data) == k) return;
            }
            catch (FormatException) { }
        throw new InputError(label + "格式不正确，应为 32 字节的 Base64 密钥。");
    }
    public static void Rules(Node n)
    {
        if (n.Default is not ("proxy" or "direct") || n.Apps.Length > 256 || n.Sites.Length > 512)
            throw new InputError("请检查默认出口和规则数量。");
        foreach (bool app in new[] { true, false })
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in app ? n.Apps : n.Sites)
            {
                if (r.Via is not ("proxy" or "secondary" or "direct" or "deny") && !(app && r.Via == "web")) throw new InputError("无效的分流出口。");
                if (app ? AppName(r.Match) != r.Match || r.Suffix : Domain(r.Match) != r.Match) throw new InputError("规则格式不正确。");
                if (!seen.Add(r.Match)) throw new InputError("同一应用或域名请只保留一条规则。");
            }
        }
    }
    public static void CheckBackup(Node primary, Node? backup) =>
        CheckBackup(Guid.Empty, primary, primary.BackupNodeId, backup);

    public static void CheckBackup(Guid primaryId, Node primary, Guid? backupId, Node? backup)
    {
        if (primaryId != Guid.Empty && (primary.BackupNodeId == primaryId || backupId == primaryId))
            throw new InputError("备用节点不能指向当前节点本身。");
        if (backupId == Guid.Empty)
            throw new InputError("备用节点标识无效。");
        if (backup == null)
        {
            if (primary.BackupNodeId.HasValue)
                throw new InputError("未找到所选的备用节点。");
            return;
        }
        Check(primary);
        Check(backup);
        if (ReferenceEquals(primary, backup) || primary == backup)
            throw new InputError("备用节点不能与主节点相同。");
        if (primary.Protocol == backup.Protocol)
            throw new InputError("备用节点需使用与主节点不同的协议。");
    }

    public static void CheckSecondary(Guid primaryId, Node primary, Guid secondaryId, Node secondary)
    {
        ArgumentNullException.ThrowIfNull(primary);
        ArgumentNullException.ThrowIfNull(secondary);
        if (secondaryId == Guid.Empty || secondaryId == primaryId || (primaryId != Guid.Empty && primary.SecondaryNodeId == primaryId))
            throw new InputError("副出口节点不能指向当前节点本身，且标识必须有效。");
        Check(primary);
        Check(secondary);
        if (primary.Protocol != Protocol.AnyTls || secondary.Protocol != Protocol.AnyTls)
            throw new InputError("双出口并行分流仅支持两个 AnyTLS 节点。");
        if (primary.Host == secondary.Host &&
            primary.Port == secondary.Port &&
            primary.TlsSni.Equals(secondary.TlsSni, StringComparison.OrdinalIgnoreCase) &&
            primary.TlsCertSha256 == secondary.TlsCertSha256 &&
            primary.TlsRealityPublicKey == secondary.TlsRealityPublicKey &&
            primary.TlsRealityShortId.Equals(secondary.TlsRealityShortId, StringComparison.OrdinalIgnoreCase) &&
            primary.TlsPskHex.Equals(secondary.TlsPskHex, StringComparison.OrdinalIgnoreCase))
            throw new InputError("副出口节点不能与主出口使用完全相同的服务端地址与身份。");
    }

    public static void Check(Node n)
    {
        if (string.IsNullOrWhiteSpace(n.Name) || n.Name.Length > 40 || n.Name.Any(char.IsControl)) throw new InputError("节点名称需在 1–40 个字符之间。");
        if (n.BackupNodeId == Guid.Empty) throw new InputError("备用节点标识无效。");
        if (n.SecondaryNodeId == Guid.Empty) throw new InputError("副出口节点标识无效。");
        if (n.ExitRoleLabel is { Length: > 16 } || (n.ExitRoleLabel != null && n.ExitRoleLabel.Any(char.IsControl)))
            throw new InputError("出口角色标签不能超过 16 个字符，且不能包含控制字符。");
        if (!IsV4(n.Host)) throw new InputError("服务器请填写 IPv4 地址，暂不支持域名和 IPv6。");
        if (n.Port is < 1 or > 65535) throw new InputError("端口应在 1 到 65535 之间。");
        if (!Enum.IsDefined(n.Protocol)) throw new InputError("未知协议。");
        if (n.SubscriptionUri != "")
        {
            if (n.SubscriptionUri.Length > 1024 ||
                n.SubscriptionUri.Any(static c => char.IsControl(c) || char.IsWhiteSpace(c)) ||
                !n.SubscriptionUri.StartsWith("xingzhou://sub?", StringComparison.Ordinal))
                throw new InputError("订阅链接格式无效。");
            _ = Subscription.ParseSubUri(n.SubscriptionUri);
        }
        if (n.SubscriptionMemberId != "" && !Regex.IsMatch(n.SubscriptionMemberId, @"\Am_[0-9a-f]{12}\z"))
            throw new InputError("订阅成员标识格式无效。");
        if (n.SubscriptionSyncedUtc != "" && (n.SubscriptionSyncedUtc.Length > 64 || n.SubscriptionSyncedUtc.Any(char.IsControl)))
            throw new InputError("订阅同步时间格式无效。");
        Rules(n);
        if (n.Protocol == Protocol.AnyTls)
        {
            if (n.Address != "" || n.PrivateKey != "" || n.PublicKey != "" || n.PresharedKey != "" || n.Parameters.Count != 0 ||
                n.User != "" || n.HostKey != "" || n.SSHKey != "")
                throw new InputError("AnyTLS 配置不应包含 WireGuard、AmneziaWG 或 SSH 身份字段。");
            if (!string.IsNullOrEmpty(n.TlsRealityPublicKey))
            {
                if (n.TlsRealityPublicKey != n.TlsRealityPublicKey.Trim() || !IsRealityPublicKey(n.TlsRealityPublicKey))
                    throw new InputError("REALITY 公钥格式无效，应为 32 字节无填充 Base64URL（43 位字符）。");
                if (string.IsNullOrEmpty(n.TlsRealityShortId) ||
                    n.TlsRealityShortId != n.TlsRealityShortId.Trim() ||
                    !IsRealityShortId(n.TlsRealityShortId))
                    throw new InputError("REALITY ShortID 格式无效，应为 1–16 位十六进制字符。");
                if (string.IsNullOrWhiteSpace(n.TlsSni) ||
                    n.TlsSni.Contains("://", StringComparison.Ordinal) ||
                    !IsPublicRealitySni(n.TlsSni))
                    throw new InputError("REALITY 模式必须填写可公开访问的真实 TLS 1.3 伪装域名（如 www.apple.com），不能使用 .internal 假域名。");
                if (!string.IsNullOrEmpty(n.TlsCertSha256) && !IsHex64Upper(n.TlsCertSha256))
                    throw new InputError("AnyTLS 证书 SHA-256 指纹必须为 64 位大写十六进制。");
            }
            else
            {
                if (!string.IsNullOrEmpty(n.TlsRealityShortId))
                    throw new InputError("填写 ShortID 时需要同时提供 REALITY 公钥。");
                if (string.IsNullOrWhiteSpace(n.TlsSni) || Domain(n.TlsSni) != n.TlsSni.ToLowerInvariant())
                    throw new InputError("AnyTLS SNI 域名格式无效。");
                if (!IsHex64Upper(n.TlsCertSha256))
                    throw new InputError("AnyTLS 证书 SHA-256 指纹必须为 64 位大写十六进制。");
            }
            if (!IsHex64NonZero(n.TlsPskHex))
                throw new InputError("AnyTLS 预共享密钥必须为非全零的 64 位十六进制。");
            if (n.TlsMinIdle is < 0 or > 16 || n.TlsMaxIdle is < 1 or > 32 || n.TlsMinIdle > n.TlsMaxIdle)
                throw new InputError("AnyTLS 空闲会话池参数超出范围。");
            if (n.TlsIdleTimeoutSec is < 15 or > 600)
                throw new InputError("AnyTLS 会话空闲超时必须在 15–600 秒之间。");
            if (n.TlsPaddingMin is < 0 or > 1024 || n.TlsPaddingMax is < 0 or > 1024 || n.TlsPaddingMin > n.TlsPaddingMax)
                throw new InputError("AnyTLS 填充长度范围必须在 0–1024 字节之间且最小值不大于最大值。");
            if (!string.IsNullOrEmpty(n.TlsMinServerRev) && !XingzhouContract.IsValidServerRev(n.TlsMinServerRev))
                throw new InputError("AnyTLS 最低服务端版本号格式无效。");
            if (n.DNS != "" && !IsV4(n.DNS))
                throw new InputError("请检查首选 DNS IPv4 地址。");
            if (n.SecondaryDNS != "" && !IsV4(n.SecondaryDNS))
                throw new InputError("请检查备用 DNS IPv4 地址。");
            return;
        }
        if (n.TlsSni != "" || n.TlsCertSha256 != "" || n.TlsPskHex != "" ||
            n.TlsRealityPublicKey != "" || n.TlsRealityShortId != "")
            throw new InputError("非 AnyTLS 协议不应包含 TLS 身份参数。");
        if (n.Protocol == Protocol.Tcp)
        {
            if (!n.TcpConfirmed) throw new InputError("请先确认纯 TCP 模式的限制。");
            if (n.User == "root" || !Regex.IsMatch(n.User, @"\A[a-z_][a-z0-9_-]{0,31}\z")) throw new InputError("请使用非 root 的 SSH 用户。");
            if (!Regex.IsMatch(n.HostKey, @"\Assh-ed25519 [a-zA-Z0-9+/]{68}\z")) throw new InputError("请提供服务器 Ed25519 主机公钥。");
            if (n.SSHKey.Length is < 128 or > 32768 || !n.SSHKey.StartsWith("-----BEGIN " + "OPENSSH PRIVATE KEY-----", StringComparison.Ordinal))
                throw new InputError("请选择专用的 OpenSSH 私钥文件。");
            if (n.Address != "" || n.PrivateKey != "" || n.PublicKey != "" || n.PresharedKey != "" || n.Parameters.Count != 0) throw new InputError("纯 TCP 不应包含 UDP 身份。");
            return;
        }
        if (n.User != "" || n.SSHKey != "" || n.HostKey != "") throw new InputError("UDP 配置中不应出现 SSH 身份。");
        if (!IsV4(n.Address) || !IsV4(n.DNS) || (n.SecondaryDNS != "" && !IsV4(n.SecondaryDNS))) throw new InputError("请检查隧道内 IPv4 地址和 DNS。");
        if (n.MTU is < 1280 or > 1420 || n.Keepalive is < 0 or > 65535) throw new InputError("MTU 或保活间隔超出范围。");
        Key(n.PrivateKey, "客户端私钥"); Key(n.PublicKey, "服务器公钥");
        if (n.PresharedKey.Length > 0) Key(n.PresharedKey, "预共享密钥");
        if ((n.Protocol == Protocol.WireGuard) != (n.Parameters.Count == 0)) throw new InputError("配置与所选协议不符，不能忽略 AmneziaWG 参数。");
        foreach (var (k, v) in n.Parameters)
        {
            if (Regex.IsMatch(k, @"\Ai[1-5]\z"))
            {
                if (v.Length is < 1 or > 1024 || v.Any(c => c is < ' ' or > '~'))
                    throw new InputError("AmneziaWG CPS 参数无效。");
                continue;
            }
            if (!Regex.IsMatch(k, @"\A(jc|jmin|jmax|s[1-4]|h[1-4])\z") || !Regex.IsMatch(v, @"\A[0-9]{1,10}(-[0-9]{1,10})?\z"))
                throw new InputError("AmneziaWG 参数无效。");
        }
    }
    public static string Decide(Node n, string process, string host)
    {
        var rule = n.Apps.FirstOrDefault(r => string.Equals(r.Match, process, StringComparison.OrdinalIgnoreCase));
        if (rule == null) return n.Default;
        if (rule.Via != "web") return rule.Via;
        return n.Sites.Where(r => r.Match == host || r.Suffix && host.EndsWith("." + r.Match, StringComparison.Ordinal))
            .MaxBy(r => r.Match.Length)?.Via ?? n.Default;
    }

    static bool IsLanOrLoopbackV4(string host)
    {
        if (!IPAddress.TryParse(host, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork || ip.ToString() != host)
            return false;
        var b = ip.GetAddressBytes();
        return b[0] == 10 ||
               (b[0] == 172 && b[1] is >= 16 and <= 31) ||
               (b[0] == 192 && b[1] == 168) ||
               (b[0] == 169 && b[1] == 254) ||
               b[0] == 127;
    }

    static string PreviewViaLabel(string via) => via switch
    {
        "proxy" => "走代理",
        "secondary" => "走副出口",
        "direct" => "本地直连",
        "deny" => "已拦截",
        "web" => "按网站分流",
        _ => via
    };

    static string ExtractPreviewAppName(string? appInput)
    {
        if (string.IsNullOrWhiteSpace(appInput)) return "";
        string cleaned = appInput.Trim().Trim('"').Replace('/', '\\').TrimEnd('\\');
        return cleaned.Length == 0 ? "" : Path.GetFileName(cleaned);
    }

    static Rule? MatchMostSpecificSite(Node n, string domain) =>
        n.Sites
            .Where(r => string.Equals(r.Match, domain, StringComparison.OrdinalIgnoreCase) ||
                        (r.Suffix && domain.EndsWith("." + r.Match, StringComparison.OrdinalIgnoreCase)))
            .OrderByDescending(r => r.Match.Length)
            .ThenBy(r => r.Suffix ? 1 : 0)
            .FirstOrDefault();

    public static RoutePreview PreviewDecision(Node n, string appInput, string hostInput)
    {
        ArgumentNullException.ThrowIfNull(n);

        string trimmedHost = (hostInput ?? "").Trim();
        if (trimmedHost.Length > 0)
        {
            string lanCandidate = trimmedHost;
            if (lanCandidate.Contains("://", StringComparison.Ordinal) &&
                Uri.TryCreate(lanCandidate, UriKind.Absolute, out var uri) &&
                uri.Scheme is "http" or "https" &&
                uri.UserInfo == "")
            {
                lanCandidate = uri.Host;
            }
            if (IsLanOrLoopbackV4(lanCandidate))
                return new RoutePreview("direct", "局域网直连", "命中私有/局域网网段，经 lan-direct 原生直通（不走代理，也不强绑主上网口）。");
        }

        string appName = ExtractPreviewAppName(appInput);
        if (appName.Length > 0)
        {
            var appRule = n.Apps.FirstOrDefault(r => string.Equals(r.Match, appName, StringComparison.OrdinalIgnoreCase));
            if (appRule == null)
                return new RoutePreview(n.Default, PreviewViaLabel(n.Default), "未命中应用规则，使用默认出口");
            if (appRule.Via != "web")
                return new RoutePreview(appRule.Via, PreviewViaLabel(appRule.Via), $"命中应用规则：{appRule.Match} → {PreviewViaLabel(appRule.Via)}");

            if (trimmedHost.Length == 0)
                return new RoutePreview(n.Default, PreviewViaLabel(n.Default), "未命中具体网站规则，使用默认出口");

            string domain = Domain(trimmedHost);
            var site = MatchMostSpecificSite(n, domain);
            if (site != null)
                return new RoutePreview(site.Via, PreviewViaLabel(site.Via), $"应用按网站分流，命中网站规则：{site.Match}{(site.Suffix ? "（含子域名）" : "")}");

            return new RoutePreview(n.Default, PreviewViaLabel(n.Default), "未命中具体网站规则，使用默认出口");
        }

        if (trimmedHost.Length > 0)
        {
            string domain = Domain(trimmedHost);
            var site = MatchMostSpecificSite(n, domain);
            if (site != null)
                return new RoutePreview(site.Via, PreviewViaLabel(site.Via), $"应用按网站分流，命中网站规则：{site.Match}{(site.Suffix ? "（含子域名）" : "")}");

            return new RoutePreview(n.Default, PreviewViaLabel(n.Default), "未命中具体网站规则，使用默认出口");
        }

        return new RoutePreview(n.Default, PreviewViaLabel(n.Default), "未命中应用规则，使用默认出口");
    }
}
