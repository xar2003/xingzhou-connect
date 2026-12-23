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
    public static string ReadText(string file)
    {
        using var stream = Storage.ReadLocal(file, MaxText);
        using var reader = new StreamReader(stream, new UTF8Encoding(false, true), true);
        return reader.ReadToEnd();
    }
    public static Node Parse(string content, string name)
    {
        if (string.IsNullOrWhiteSpace(content) || content.Length > MaxText || content.Contains('\0'))
            throw new InputError("配置为空或过大。");
        var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var awg = new Dictionary<string, string>();
        int section = 0, line = 0;
        foreach (var raw in content.TrimStart('\uFEFF').Split('\n'))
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
            if (section == 1 && Regex.IsMatch(lower, @"\A(jc|jmin|jmax|s[1-4]|h[1-4])\z"))
            {
                if (!awg.TryAdd(lower, v)) throw new InputError($"第 {line} 行参数重复。");
                continue;
            }
            if (!(section == 1 ? BaseFields : PeerFields).Contains(k)) throw new InputError($"第 {line} 行字段暂不支持，未忽略该字段。");
            if (!fields.TryAdd(k, v)) throw new InputError($"第 {line} 行字段重复。");
        }
        string Required(string field) => fields.TryGetValue(field, out var v) && v != "" ? v : throw new InputError("配置缺少 " + field + "。");
        if (section != 2) throw new InputError("请导入包含 [Interface] 和 [Peer] 的客户端配置。");
        string[] endpoint = Required("Endpoint").Split(':');
        if (endpoint.Length != 2 || !Validation.IsV4(endpoint[0])) throw new InputError("Endpoint 需要 IPv4 地址和端口。");
        var address = Required("Address").Split('/');
        if (address.Length != 2 || !Validation.IsV4(address[0])) throw new InputError("Address 需要单个 IPv4 地址及前缀长度。");
        Validation.Number(address[1], 1, 32, "前缀长度");
        var allowed = Required("AllowedIPs").Split(',', StringSplitOptions.TrimEntries);
        if (allowed.Length != 1 || allowed[0] != "0.0.0.0/0")
            throw new InputError("当前仅支持 AllowedIPs 为 0.0.0.0/0 的 IPv4 客户端配置。未扩大导入配置的路由范围。");
        var dns = fields.GetValueOrDefault("DNS", "1.1.1.1").Split(',', StringSplitOptions.TrimEntries);
        if (dns.Length is 0 or > 2 || !dns.All(Validation.IsV4)) throw new InputError("DNS 应填写一个或两个 IPv4 地址。");
        var node = new Node
        {
            Name = name,
            Protocol = awg.Count > 0 ? Protocol.AmneziaWG : Protocol.WireGuard,
            Host = endpoint[0],
            Port = Validation.Number(endpoint[1], 1, 65535, "端口"),
            Address = address[0],
            DNS = dns[0],
            SecondaryDNS = dns.Length > 1 ? dns[1] : "",
            MTU = Validation.Number(fields.GetValueOrDefault("MTU", "1380"), 1280, 1420, "MTU"),
            Keepalive = Validation.Number(fields.GetValueOrDefault("PersistentKeepalive", "0"), 0, 65535, "保活间隔"),
            PublicKey = Required("PublicKey"),
            PrivateKey = Required("PrivateKey"),
            PresharedKey = fields.GetValueOrDefault("PresharedKey", ""),
            Parameters = awg
        };
        Validation.Check(node);
        return node;
    }
    public static string HostPublicKey(string input, string host, int port)
    {
        string[] fields = input.Trim().Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
        if (input.Trim().IndexOfAny(['\r', '\n']) >= 0 || fields.Length < 2) throw new InputError("请提供一条已核实的 SSH 主机公钥。");
        if (fields[0] == "ssh-ed25519") return fields[0] + " " + fields[1];
        if (fields.Length >= 3 && fields[1] == "ssh-ed25519" && fields[0] == (port == 22 ? host : $"[{host}]:{port}"))
            return fields[1] + " " + fields[2];
        throw new InputError("主机公钥类型、地址或端口与节点不符。");
    }
}
