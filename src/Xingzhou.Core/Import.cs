using System.Buffers.Binary;

namespace Xingzhou;

public static class Import
{
    public const int MaxText = 65536;
    static readonly HashSet<string> BaseFields = new(StringComparer.OrdinalIgnoreCase) {
        "Address","DNS","MTU","PrivateKey"
    };
    static readonly HashSet<string> PeerFields = new(StringComparer.OrdinalIgnoreCase) {
        "PublicKey","PresharedKey","AllowedIPs","Endpoint","PersistentKeepalive"
    };
    static readonly string OpenSshBegin = "-----BEGIN " + "OPENSSH PRIVATE KEY-----";
    static readonly string OpenSshEnd = "-----END " + "OPENSSH PRIVATE KEY-----";

    public static string ReadText(string file)
    {
        using var stream = Storage.ReadLocal(file, MaxText);
        using var reader = new StreamReader(stream, new UTF8Encoding(false, true), true);
        try { return reader.ReadToEnd(); }
        catch (DecoderFallbackException)
        {
            throw new InputError("配置文件不是有效的 UTF-8 文本，请转换为 UTF-8 编码后重试。");
        }
    }

    static bool IsV6(string value) =>
        value.Length > 0 &&
        !value.Contains('%') &&
        value.Contains(':') &&
        IPAddress.TryParse(value, out var ip) &&
        ip.AddressFamily == AddressFamily.InterNetworkV6;

    static string ClampName(string name, List<string> notices)
    {
        if (string.IsNullOrEmpty(name)) return name;
        string trimmed = name.Trim();
        if (trimmed.Length <= 40) return trimmed;
        int len = char.IsHighSurrogate(trimmed[39]) ? 39 : 40;
        string clamped = trimmed[..len].TrimEnd();
        notices.Add("节点名称超过 40 个字符，已自动截断");
        return clamped.Length > 0 ? clamped : trimmed[..len];
    }

    public static Node Parse(string text, string name) => ParseWithNotice(text, name).Node;

    public static (Node Node, string? Notice) ParseWithNotice(string text, string name)
    {
        if (string.IsNullOrWhiteSpace(text) || text.Length > MaxText || text.Contains('\0'))
            throw new InputError("配置为空或过大。");
        var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var awg = new Dictionary<string, string>();
        var notices = new List<string>();
        int section = 0, line = 0;
        foreach (var raw in text.TrimStart('\uFEFF').Split('\n'))
        {
            line++;
            string s = raw.Split('#', 2)[0].Trim();
            if (s.Length == 0 || s.StartsWith(';')) continue;
            if (s.Equals("[Interface]", StringComparison.OrdinalIgnoreCase) && section == 0) { section = 1; continue; }
            if (s.Equals("[Peer]", StringComparison.OrdinalIgnoreCase) && section == 1) { section = 2; continue; }
            if (section == 0 || s.StartsWith('[')) throw new InputError($"第 {line} 行分段无效，仅支持单个节点。");
            int sep = s.IndexOf('=');
            if (sep < 1 || sep == s.Length - 1) throw new InputError($"第 {line} 行缺少配置值。");
            string k = s[..sep].Trim(), v = s[(sep + 1)..].Trim(), lower = k.ToLowerInvariant();
            if (lower is "preup" or "postup" or "predown" or "postdown")
                throw new InputError("拒绝导入包含启动或停止脚本的配置。请仅提供客户端配置。");
            if (section == 1 && Regex.IsMatch(lower, @"\A(jc|jmin|jmax|s[1-4]|h[1-4]|i[1-5])\z"))
            {
                if (!awg.TryAdd(lower, v)) throw new InputError($"第 {line} 行参数重复。");
                continue;
            }
            if (!(section == 1 ? BaseFields : PeerFields).Contains(k))
                throw new InputError($"第 {line} 行字段「{k}」暂不支持，未忽略该字段。");
            if (!fields.TryAdd(k, v)) throw new InputError($"第 {line} 行字段重复。");
        }
        string Required(string field) => fields.TryGetValue(field, out var v) && v != "" ? v : throw new InputError("配置缺少 " + field + "。");
        if (section != 2) throw new InputError("请导入包含 [Interface] 和 [Peer] 的客户端配置。");

        string[] endpoint = Required("Endpoint").Split(':');
        if (endpoint.Length != 2 || !Validation.IsV4(endpoint[0])) throw new InputError("Endpoint 需要 IPv4 地址和端口。");

        // Address: allow single IPv4 CIDR plus optional valid IPv6 CIDRs (skipped with notice).
        var addressTokens = Required("Address").Split(',', StringSplitOptions.TrimEntries);
        string? v4Address = null;
        int v6AddressCount = 0;
        foreach (var token in addressTokens)
        {
            var parts = token.Split('/');
            if (parts.Length != 2) throw new InputError("Address 需要单个 IPv4 地址及前缀长度。");
            if (Validation.IsV4(parts[0]))
            {
                Validation.Number(parts[1], 1, 32, "前缀长度");
                if (v4Address != null) throw new InputError("Address 仅支持单个 IPv4 地址及前缀长度。");
                v4Address = parts[0];
            }
            else if (IsV6(parts[0]) && int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out int prefix6) && prefix6 is >= 1 and <= 128)
            {
                v6AddressCount++;
            }
            else
            {
                throw new InputError("Address 需要单个 IPv4 地址及前缀长度。");
            }
        }
        if (v4Address == null) throw new InputError("Address 需要单个 IPv4 地址及前缀长度。");
        if (v6AddressCount > 0) notices.Add("已跳过 Address 中的 IPv6 地址");

        // AllowedIPs: allow 0.0.0.0/0 or dual-stack 0.0.0.0/0, ::/0 in either order.
        var allowed = Required("AllowedIPs").Split(',', StringSplitOptions.TrimEntries);
        bool hasV4All = false, hasV6All = false;
        foreach (var item in allowed)
        {
            if (item == "0.0.0.0/0" && !hasV4All) hasV4All = true;
            else if (item == "::/0" && !hasV6All) hasV6All = true;
            else throw new InputError("当前仅支持 AllowedIPs 为 0.0.0.0/0（或 0.0.0.0/0, ::/0）的 IPv4 客户端配置。未扩大导入配置的路由范围。");
        }
        if (!hasV4All)
            throw new InputError("当前仅支持 AllowedIPs 为 0.0.0.0/0（或 0.0.0.0/0, ::/0）的 IPv4 客户端配置。未扩大导入配置的路由范围。");
        if (hasV6All) notices.Add("已跳过 AllowedIPs 中的 IPv6 路由 (::/0)");

        // DNS: allow IPv4 plus optional valid IPv6 entries (extract up to 2 IPv4, skip IPv6 with notice).
        var dnsTokens = fields.GetValueOrDefault("DNS", "1.1.1.1").Split(',', StringSplitOptions.TrimEntries);
        var v4Dns = new List<string>();
        int v6DnsCount = 0;
        foreach (var token in dnsTokens)
        {
            if (Validation.IsV4(token))
            {
                v4Dns.Add(token);
            }
            else if (IsV6(token))
            {
                v6DnsCount++;
            }
            else
            {
                throw new InputError("DNS 应填写一个或两个有效 IPv4 地址。");
            }
        }
        if (v4Dns.Count == 0) throw new InputError("DNS 至少需要一个有效的 IPv4 地址。");
        if (v6DnsCount > 0) notices.Add("已跳过 DNS 中的 IPv6 地址");
        if (v4Dns.Count > 2) notices.Add("DNS 超过两个 IPv4 地址，已保留前两个");

        string keepaliveRaw = fields.GetValueOrDefault("PersistentKeepalive", "25");
        int keepalive = keepaliveRaw.Equals("off", StringComparison.OrdinalIgnoreCase)
            ? 0
            : Validation.Number(keepaliveRaw, 0, 65535, "保活间隔");

        var node = new Node
        {
            Name = ClampName(name, notices),
            Protocol = awg.Count > 0 ? Protocol.AmneziaWG : Protocol.WireGuard,
            Host = endpoint[0],
            Port = Validation.Number(endpoint[1], 1, 65535, "端口"),
            Address = v4Address,
            DNS = v4Dns[0],
            SecondaryDNS = v4Dns.Count > 1 ? v4Dns[1] : "",
            MTU = Validation.Number(fields.GetValueOrDefault("MTU", "1380"), 1280, 1420, "MTU"),
            Keepalive = keepalive,
            PublicKey = Required("PublicKey"),
            PrivateKey = Required("PrivateKey"),
            PresharedKey = fields.GetValueOrDefault("PresharedKey", ""),
            Parameters = awg
        };
        Validation.Check(node);
        string? notice = notices.Count == 0 ? null : string.Join("；", notices) + "。";
        return (node, notice);
    }

    public static string HostPublicKey(string input, string host, int port)
    {
        string trimmed = input.Trim();
        string[] fields = trimmed.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
        if (trimmed.IndexOfAny(['\r', '\n']) >= 0 || fields.Length < 2) throw new InputError("请提供一条已核实的 SSH 主机公钥。");
        if (fields[0] == "ssh-ed25519") return fields[0] + " " + fields[1];
        if (fields.Length >= 3 && fields[1] == "ssh-ed25519")
        {
            string bracketed = $"[{host}]:{port}";
            bool matched = false;
            foreach (var entry in fields[0].Split(','))
            {
                if (entry.Length == 0 || entry == "!" + host || entry == "!" + bracketed)
                    throw new InputError("主机公钥类型、地址或端口与节点不符。");
                if (entry == bracketed || (port == 22 && entry == host))
                    matched = true;
            }
            if (matched) return fields[1] + " " + fields[2];
        }
        throw new InputError("主机公钥类型、地址或端口与节点不符。");
    }

    public static string? CheckSshKeyWarning(string keyText)
    {
        if (string.IsNullOrWhiteSpace(keyText) || keyText.Length > MaxText) return null;
        var b64 = new StringBuilder();
        bool inside = false, closed = false;
        foreach (var raw in keyText.Split('\n'))
        {
            string line = raw.Trim();
            if (!inside)
            {
                if (line == OpenSshBegin) inside = true;
                continue;
            }
            if (line == OpenSshEnd)
            {
                closed = true;
                break;
            }
            b64.Append(line);
        }
        if (!closed || b64.Length == 0) return null;
        byte[] blob;
        try { blob = Convert.FromBase64String(b64.ToString()); }
        catch (FormatException) { return null; }
        try
        {
            ReadOnlySpan<byte> magic = "openssh-key-v1\0"u8;
            if (blob.Length < magic.Length + 8 || !blob.AsSpan(0, magic.Length).SequenceEqual(magic))
                return null;
            int offset = magic.Length;
            if (!TryReadSshString(blob, ref offset, out string? cipherName) ||
                !TryReadSshString(blob, ref offset, out string? kdfName))
                return null;
            if (cipherName != "none" || kdfName != "none")
                return "检测到该 OpenSSH 私钥设置了密码短语。纯 TCP 模式与免交互部署仅支持无密码专用私钥，请改用无密码短语的专用密钥。";
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(blob);
        }
    }

    static bool TryReadSshString(byte[] blob, ref int offset, out string? value)
    {
        value = null;
        if (offset + 4 > blob.Length) return false;
        uint len = BinaryPrimitives.ReadUInt32BigEndian(blob.AsSpan(offset, 4));
        offset += 4;
        if (len > 128 || offset + (int)len > blob.Length) return false;
        value = Encoding.ASCII.GetString(blob, offset, (int)len);
        offset += (int)len;
        return true;
    }
}
