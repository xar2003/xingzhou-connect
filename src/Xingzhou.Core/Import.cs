using System.Buffers.Binary;
using System.Text.Encodings.Web;

namespace Xingzhou;

public sealed record TlsNodesImportResult(Node[] Nodes, int ActiveIndex, string ActiveNodeId)
{
    public Node ActiveNode => Nodes[ActiveIndex];
}

public sealed record RulesBundle(
    string Default,
    bool AskBrowser,
    Rule[] Apps,
    Rule[] Sites);

public static class Import
{
    public const int MaxText = 65536;
    public const string RulesBundleSchema = "xingzhou-rules/v1";
    public const int MaxRulesBundleBytes = 256 * 1024;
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

    static readonly HashSet<string> AllowedStoreKeys = new(StringComparer.Ordinal)
    {
        "schema", "active_node", "nodes"
    };

    static readonly HashSet<string> AllowedTlsNodeKeys = new(StringComparer.Ordinal)
    {
        "id", "label", "server", "port", "sni", "cert_sha256", "psk_hex",
        "reality_public_key", "reality_short_id",
        "min_idle", "max_idle", "idle_timeout_sec", "padding_min", "padding_max", "min_server_rev"
    };

    static readonly Regex TlsNodeIdRx = new(@"\A[a-zA-Z0-9._-]{1,64}\z", RegexOptions.Compiled);

    public static TlsNodesImportResult TlsNodesFile(string path) =>
        TlsNodesJson(ReadText(path));

    public static TlsNodesImportResult TlsNodesJson(string text)
    {
        if (string.IsNullOrWhiteSpace(text) || text.Contains('\0') || Encoding.UTF8.GetByteCount(text) > MaxText)
            throw new InputError("TLS 节点配置为空或超过 64 KiB 限制。");

        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(text.TrimStart('\uFEFF'), new JsonDocumentOptions
            {
                MaxDepth = 16,
                CommentHandling = JsonCommentHandling.Disallow,
                AllowTrailingCommas = false
            });
        }
        catch (JsonException)
        {
            throw new InputError("TLS 节点 JSON 格式无效。");
        }

        using (doc)
        {
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                throw new InputError("TLS 节点 JSON 根节点必须为对象。");

            bool hasNodes = root.TryGetProperty("nodes", out var nodesEl);
            bool hasServer = root.TryGetProperty("server", out _);

            if (hasServer && !hasNodes)
            {
                // Single-node JSON object.
                if (root.TryGetProperty("schema", out var singleSchema))
                {
                    if (singleSchema.ValueKind != JsonValueKind.String || singleSchema.GetString() != XingzhouContract.Schema)
                        throw new InputError("tls-nodes.json 契约版本不匹配，需为 xingzhou-contract/v1。");
                }
                var (node, id) = ParseTlsNodeElement(root, allowSchemaKey: true, requireId: false);
                return new TlsNodesImportResult([node], 0, id);
            }

            if (!hasNodes)
            {
                if (root.TryGetProperty("schema", out var badSchema) &&
                    (badSchema.ValueKind != JsonValueKind.String || badSchema.GetString() != XingzhouContract.Schema))
                    throw new InputError("tls-nodes.json 契约版本不匹配，需为 xingzhou-contract/v1。");
                throw new InputError("TLS 节点配置缺少有效的节点列表。");
            }

            foreach (var prop in root.EnumerateObject())
            {
                if (!AllowedStoreKeys.Contains(prop.Name))
                    throw new InputError("TLS 节点配置包含未支持的顶层字段。");
            }

            if (!root.TryGetProperty("schema", out var schemaEl) ||
                schemaEl.ValueKind != JsonValueKind.String ||
                schemaEl.GetString() != XingzhouContract.Schema)
                throw new InputError("tls-nodes.json 契约版本不匹配，需为 xingzhou-contract/v1。");

            if (nodesEl.ValueKind != JsonValueKind.Array)
                throw new InputError("TLS 节点列表格式无效。");

            int count = nodesEl.GetArrayLength();
            if (count is < 1 or > 32)
                throw new InputError("TLS 节点数量必须在 1–32 个之间。");

            string activeId = "";
            if (root.TryGetProperty("active_node", out var activeEl))
            {
                if (activeEl.ValueKind != JsonValueKind.String)
                    throw new InputError("tls-nodes.json 的活动节点字段格式无效。");
                activeId = activeEl.GetString() ?? "";
            }

            var nodes = new Node[count];
            var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int activeIndex = -1;
            int idx = 0;
            foreach (var item in nodesEl.EnumerateArray())
            {
                var (node, id) = ParseTlsNodeElement(item, allowSchemaKey: false, requireId: true);
                if (!ids.Add(id))
                    throw new InputError("TLS 节点列表包含重复 ID。");
                if (string.Equals(id, activeId, StringComparison.Ordinal))
                    activeIndex = idx;
                nodes[idx++] = node;
            }

            if (string.IsNullOrWhiteSpace(activeId) || activeIndex < 0)
                throw new InputError("tls-nodes.json 的活动节点不在节点列表中。");

            return new TlsNodesImportResult(nodes, activeIndex, activeId);
        }
    }

    static (Node Node, string Id) ParseTlsNodeElement(JsonElement el, bool allowSchemaKey, bool requireId)
    {
        if (el.ValueKind != JsonValueKind.Object)
            throw new InputError("TLS 节点项必须为对象。");

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var prop in el.EnumerateObject())
        {
            if (!seen.Add(prop.Name))
                throw new InputError("TLS 节点配置包含重复字段。");
            if (allowSchemaKey && prop.Name == "schema") continue;
            if (!AllowedTlsNodeKeys.Contains(prop.Name))
                throw new InputError("TLS 节点配置包含未支持的字段。");
        }

        string ReadRequiredString(string key, string label)
        {
            if (!el.TryGetProperty(key, out var v) || v.ValueKind != JsonValueKind.String)
                throw new InputError($"TLS 节点缺少有效的 {label}。");
            return v.GetString() ?? "";
        }

        string ReadOptionalString(string key, string fallback)
        {
            if (!el.TryGetProperty(key, out var v)) return fallback;
            if (v.ValueKind != JsonValueKind.String)
                throw new InputError("TLS 节点字符串字段格式无效。");
            return v.GetString() ?? "";
        }

        int ReadRequiredInt(string key, string label)
        {
            if (!el.TryGetProperty(key, out var v) || v.ValueKind != JsonValueKind.Number || !v.TryGetInt32(out int num))
                throw new InputError($"TLS 节点缺少有效的 {label}。");
            return num;
        }

        int ReadOptionalInt(string key, int fallback, string label)
        {
            if (!el.TryGetProperty(key, out var v)) return fallback;
            if (v.ValueKind != JsonValueKind.Number || !v.TryGetInt32(out int num))
                throw new InputError($"TLS 节点 {label} 必须为整数。");
            return num;
        }

        string id = requireId ? ReadRequiredString("id", "节点 ID") : ReadOptionalString("id", "tls-node-1");
        if (!TlsNodeIdRx.IsMatch(id))
            throw new InputError("TLS 节点 ID 格式无效。");

        string label = ReadOptionalString("label", "");
        if (label.Any(char.IsControl))
            throw new InputError("TLS 节点名称包含控制字符。");
        var notices = new List<string>();
        string name = ClampName(string.IsNullOrWhiteSpace(label) ? id : label, notices);
        if (string.IsNullOrWhiteSpace(name))
            name = "AnyTLS 节点";

        string server = ReadRequiredString("server", "服务器地址");
        int port = ReadRequiredInt("port", "端口");
        string sni = ReadRequiredString("sni", "SNI 域名");
        string realityPublicKey = ReadOptionalString("reality_public_key", "").Trim();
        string realityShortId = ReadOptionalString("reality_short_id", "").Trim().ToLowerInvariant();
        string certSha256 = string.IsNullOrEmpty(realityPublicKey)
            ? ReadRequiredString("cert_sha256", "证书 SHA-256 指纹")
            : ReadOptionalString("cert_sha256", "").Trim();
        string pskHex = ReadRequiredString("psk_hex", "预共享密钥");

        int minIdle = ReadOptionalInt("min_idle", 3, "min_idle");
        int maxIdle = ReadOptionalInt("max_idle", 8, "max_idle");
        int idleTimeoutSec = ReadOptionalInt("idle_timeout_sec", 90, "idle_timeout_sec");
        int paddingMin = ReadOptionalInt("padding_min", 16, "padding_min");
        int paddingMax = ReadOptionalInt("padding_max", 256, "padding_max");
        string minServerRev = ReadOptionalString("min_server_rev", XingzhouContract.DefaultMinServerRev);
        if (string.IsNullOrWhiteSpace(minServerRev) || !XingzhouContract.IsValidServerRev(minServerRev))
            throw new InputError("TLS 节点最低服务端版本号格式无效。");

        var node = new Node
        {
            Name = name,
            Protocol = Protocol.AnyTls,
            Host = server,
            Port = port,
            DNS = "1.1.1.1",
            TlsSni = sni,
            TlsCertSha256 = certSha256,
            TlsPskHex = pskHex,
            TlsRealityPublicKey = realityPublicKey,
            TlsRealityShortId = realityShortId,
            TlsMinIdle = minIdle,
            TlsMaxIdle = maxIdle,
            TlsIdleTimeoutSec = idleTimeoutSec,
            TlsPaddingMin = paddingMin,
            TlsPaddingMax = paddingMax,
            TlsMinServerRev = minServerRev
        };
        Validation.Check(node);
        return (node, id);
    }

    static readonly HashSet<string> AllowedRulesBundleKeys = new(StringComparer.Ordinal)
    {
        "schema", "default", "ask_browser", "apps", "sites"
    };

    static readonly HashSet<string> AllowedRuleAppKeys = new(StringComparer.Ordinal)
    {
        "match", "via"
    };

    static readonly HashSet<string> AllowedRuleSiteKeys = new(StringComparer.Ordinal)
    {
        "match", "via", "suffix"
    };

    static readonly JsonSerializerOptions RulesExportJsonOptions = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    sealed record ExportedRulesBundleDoc(
        [property: JsonPropertyName("schema")] string Schema,
        [property: JsonPropertyName("default")] string Default,
        [property: JsonPropertyName("ask_browser")] bool AskBrowser,
        [property: JsonPropertyName("apps")] ExportedAppRuleDoc[] Apps,
        [property: JsonPropertyName("sites")] ExportedSiteRuleDoc[] Sites);

    sealed record ExportedAppRuleDoc(
        [property: JsonPropertyName("match")] string Match,
        [property: JsonPropertyName("via")] string Via);

    sealed record ExportedSiteRuleDoc(
        [property: JsonPropertyName("match")] string Match,
        [property: JsonPropertyName("via")] string Via,
        [property: JsonPropertyName("suffix")] bool Suffix);

    public static string ExportRulesJson(Node node)
    {
        ArgumentNullException.ThrowIfNull(node);
        Validation.Rules(node);

        var doc = new ExportedRulesBundleDoc(
            RulesBundleSchema,
            node.Default,
            node.AskBrowser,
            node.Apps.Select(r => new ExportedAppRuleDoc(r.Match, r.Via)).ToArray(),
            node.Sites.Select(r => new ExportedSiteRuleDoc(r.Match, r.Via, r.Suffix)).ToArray());

        string json = JsonSerializer.Serialize(doc, RulesExportJsonOptions);
        if (Encoding.UTF8.GetByteCount(json) > MaxRulesBundleBytes)
            throw new InputError("导出的规则内容超过 256 KiB 限制。");
        return json;
    }

    public static void ExportRulesFile(string path, Node node)
    {
        ArgumentNullException.ThrowIfNull(node);
        if (string.IsNullOrWhiteSpace(path) || path.IndexOf('\0') >= 0)
            throw new InputError("请选择有效的规则文件保存路径。");

        string full;
        try
        {
            full = Path.GetFullPath(path);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new InputError("请选择有效的规则文件保存路径。");
        }

        if (!Regex.IsMatch(full, @"^[A-Za-z]:\\") || full[2..].Contains(':'))
            throw new InputError("请将规则文件保存到本机磁盘。");

        try
        {
            if (new DriveInfo(full[..3]).DriveType == DriveType.Network)
                throw new InputError("请将规则文件保存到本机磁盘。");
        }
        catch (InputError) { throw; }
        catch (Exception ex) when (ex is IOException or ArgumentException or UnauthorizedAccessException)
        {
            throw new InputError("请将规则文件保存到本机磁盘。");
        }

        string? dir = Path.GetDirectoryName(full);
        string fileName = Path.GetFileName(full);
        if (string.IsNullOrEmpty(dir) || string.IsNullOrEmpty(fileName) || Directory.Exists(full))
            throw new InputError("请选择有效的规则文件保存路径。");

        string json = ExportRulesJson(node);
        byte[] body = new UTF8Encoding(false).GetBytes(json);

        string temp = Path.Combine(dir, ".xingzhou-rules-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            for (var p = dir; p != null; p = Path.GetDirectoryName(p))
                if (Path.Exists(p)) Storage.NoLink(p);
            if (Path.Exists(full)) Storage.NoLink(full);

            Directory.CreateDirectory(dir);
            Storage.NoLink(dir);

            using (var fs = File.Open(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.Write(body);
                fs.Flush(true);
            }

            if (Path.Exists(full)) Storage.NoLink(full);
            File.Move(temp, full, true);
        }
        catch (InputError)
        {
            throw;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw new InputError("无法保存规则文件，请确认目标位于本机可写位置且未被占用。");
        }
        finally
        {
            if (File.Exists(temp))
            {
                try { File.Delete(temp); } catch { }
            }
        }
    }

    public static RulesBundle ReadRulesFile(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.IndexOf('\0') >= 0)
            throw new InputError("请选择有效的规则文件。");

        byte[] raw;
        try
        {
            using var stream = Storage.ReadLocal(path, MaxRulesBundleBytes);
            using var ms = new MemoryStream((int)Math.Min(stream.Length, MaxRulesBundleBytes));
            byte[] buf = new byte[8192];
            int total = 0, n;
            while ((n = stream.Read(buf, 0, buf.Length)) > 0)
            {
                total += n;
                if (total > MaxRulesBundleBytes)
                    throw new InputError("规则文件超过 256 KiB 限制。");
                ms.Write(buf, 0, n);
            }
            raw = ms.ToArray();
        }
        catch (InputError)
        {
            throw;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw new InputError("无法读取规则文件，请确认文件存在、位于本机磁盘且未被独占锁定。");
        }

        string text;
        try
        {
            text = new UTF8Encoding(false, true).GetString(raw);
        }
        catch (DecoderFallbackException)
        {
            throw new InputError("规则文件不是有效的 UTF-8 文本，请转换为 UTF-8 编码后重试。");
        }

        if (text.Length > 0 && text[0] == '\uFEFF')
            text = text[1..];
        return ParseRulesJson(text);
    }

    public static RulesBundle ParseRulesJson(string text)
    {
        if (string.IsNullOrEmpty(text) || text.Contains('\0') || Encoding.UTF8.GetByteCount(text) > MaxRulesBundleBytes)
            throw new InputError("规则文件为空或超过 256 KiB 限制。");

        string trimmed = text.TrimStart('\uFEFF');
        if (string.IsNullOrWhiteSpace(trimmed))
            throw new InputError("规则文件为空或超过 256 KiB 限制。");

        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(trimmed, new JsonDocumentOptions
            {
                MaxDepth = 16,
                CommentHandling = JsonCommentHandling.Disallow,
                AllowTrailingCommas = false
            });
        }
        catch (JsonException)
        {
            throw new InputError("规则文件 JSON 格式无效。");
        }

        using (doc)
        {
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                throw new InputError("规则文件根节点必须为 JSON 对象。");

            var seenRoot = new HashSet<string>(StringComparer.Ordinal);
            bool hasUnknownRoot = false;
            foreach (var prop in root.EnumerateObject())
            {
                if (!seenRoot.Add(prop.Name))
                    throw new InputError("规则文件包含重复的顶层字段。");
                if (!AllowedRulesBundleKeys.Contains(prop.Name))
                    hasUnknownRoot = true;
            }

            if (!root.TryGetProperty("schema", out var schemaEl) ||
                schemaEl.ValueKind != JsonValueKind.String ||
                schemaEl.GetString() != RulesBundleSchema)
                throw new InputError("规则文件格式不受支持，仅支持行舟通用版规则文件（xingzhou-rules/v1）。");

            if (hasUnknownRoot)
                throw new InputError("规则文件包含未支持的顶层字段。");

            if (!root.TryGetProperty("default", out var defaultEl) ||
                defaultEl.ValueKind != JsonValueKind.String)
                throw new InputError("规则文件缺少有效的默认出口设置。");

            string defaultVia = defaultEl.GetString() ?? "";
            if (defaultVia is not ("proxy" or "direct"))
                throw new InputError("规则文件的默认出口无效，仅支持 proxy 或 direct。");

            bool askBrowser = true;
            if (root.TryGetProperty("ask_browser", out var askEl))
            {
                if (askEl.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                    throw new InputError("规则文件的浏览器询问字段必须为布尔值。");
                askBrowser = askEl.GetBoolean();
            }

            var apps = new List<Rule>();
            var seenApps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (root.TryGetProperty("apps", out var appsEl))
            {
                if (appsEl.ValueKind != JsonValueKind.Array)
                    throw new InputError("规则文件的应用规则列表格式无效。");
                if (appsEl.GetArrayLength() > 256)
                    throw new InputError("规则文件的应用规则超过 256 条上限。");

                foreach (var item in appsEl.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Object)
                        throw new InputError("规则文件的应用规则项必须为对象。");

                    var seenKeys = new HashSet<string>(StringComparer.Ordinal);
                    foreach (var prop in item.EnumerateObject())
                    {
                        if (!seenKeys.Add(prop.Name))
                            throw new InputError("规则文件的应用规则项包含重复字段。");
                        if (!AllowedRuleAppKeys.Contains(prop.Name))
                            throw new InputError("规则文件的应用规则项包含未支持的字段。");
                    }

                    if (!item.TryGetProperty("match", out var matchEl) || matchEl.ValueKind != JsonValueKind.String)
                        throw new InputError("规则文件的应用规则缺少有效程序名。");
                    string appName;
                    try
                    {
                        appName = Validation.AppName((matchEl.GetString() ?? "").Trim());
                    }
                    catch (InputError)
                    {
                        throw new InputError("规则文件包含无效的程序名条目。");
                    }

                    if (!item.TryGetProperty("via", out var viaEl) || viaEl.ValueKind != JsonValueKind.String)
                        throw new InputError("规则文件的应用规则缺少有效出口设置。");
                    string via = viaEl.GetString() ?? "";
                    if (via is not ("proxy" or "secondary" or "direct" or "deny" or "web"))
                        throw new InputError("规则文件包含无效的应用出口设置。");

                    if (seenApps.Add(appName))
                        apps.Add(new Rule(appName, via, false));
                }
            }

            var sites = new List<Rule>();
            var seenSites = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (root.TryGetProperty("sites", out var sitesEl))
            {
                if (sitesEl.ValueKind != JsonValueKind.Array)
                    throw new InputError("规则文件的网站规则列表格式无效。");
                if (sitesEl.GetArrayLength() > 512)
                    throw new InputError("规则文件的网站规则超过 512 条上限。");

                foreach (var item in sitesEl.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Object)
                        throw new InputError("规则文件的网站规则项必须为对象。");

                    var seenKeys = new HashSet<string>(StringComparer.Ordinal);
                    foreach (var prop in item.EnumerateObject())
                    {
                        if (!seenKeys.Add(prop.Name))
                            throw new InputError("规则文件的网站规则项包含重复字段。");
                        if (!AllowedRuleSiteKeys.Contains(prop.Name))
                            throw new InputError("规则文件的网站规则项包含未支持的字段。");
                    }

                    if (!item.TryGetProperty("match", out var matchEl) || matchEl.ValueKind != JsonValueKind.String)
                        throw new InputError("规则文件的网站规则缺少有效域名。");
                    string domain;
                    try
                    {
                        domain = Validation.Domain(matchEl.GetString() ?? "");
                    }
                    catch (InputError)
                    {
                        throw new InputError("规则文件包含无效的域名条目。");
                    }

                    if (!item.TryGetProperty("via", out var viaEl) || viaEl.ValueKind != JsonValueKind.String)
                        throw new InputError("规则文件的网站规则缺少有效出口设置。");
                    string via = viaEl.GetString() ?? "";
                    if (via is not ("proxy" or "secondary" or "direct" or "deny"))
                        throw new InputError("规则文件包含无效的网站出口设置。");

                    bool suffix = false;
                    if (item.TryGetProperty("suffix", out var suffixEl))
                    {
                        if (suffixEl.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                            throw new InputError("规则文件的子域名匹配标记必须为布尔值。");
                        suffix = suffixEl.GetBoolean();
                    }

                    if (seenSites.Add(domain))
                        sites.Add(new Rule(domain, via, suffix));
                }
            }

            return new RulesBundle(defaultVia, askBrowser, [.. apps], [.. sites]);
        }
    }

    public static Node ApplyRulesBundle(Node node, RulesBundle bundle, bool replace = true)
    {
        ArgumentNullException.ThrowIfNull(node);
        ArgumentNullException.ThrowIfNull(bundle);

        Rule[] bundleApps = bundle.Apps ?? [];
        Rule[] bundleSites = bundle.Sites ?? [];

        Node updated;
        if (replace)
        {
            var apps = new List<Rule>();
            var seenApps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in bundleApps)
            {
                if (apps.Count >= 256) break;
                if (r != null && seenApps.Add(r.Match))
                    apps.Add(r with { Suffix = false });
            }

            var sites = new List<Rule>();
            var seenSites = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in bundleSites)
            {
                if (sites.Count >= 512) break;
                if (r != null && seenSites.Add(r.Match))
                    sites.Add(r);
            }

            updated = node with
            {
                Default = bundle.Default,
                AskBrowser = bundle.AskBrowser,
                Apps = [.. apps],
                Sites = [.. sites]
            };
        }
        else
        {
            var apps = new List<Rule>(node.Apps);
            var seenApps = new HashSet<string>(apps.Select(a => a.Match), StringComparer.OrdinalIgnoreCase);
            foreach (var r in bundleApps)
            {
                if (apps.Count >= 256) break;
                if (r != null && seenApps.Add(r.Match))
                    apps.Add(r with { Suffix = false });
            }

            var sites = new List<Rule>(node.Sites);
            var seenSites = new HashSet<string>(sites.Select(s => s.Match), StringComparer.OrdinalIgnoreCase);
            foreach (var r in bundleSites)
            {
                if (sites.Count >= 512) break;
                if (r != null && seenSites.Add(r.Match))
                    sites.Add(r);
            }

            updated = node with
            {
                Apps = [.. apps],
                Sites = [.. sites]
            };
        }

        Validation.Rules(updated);
        return updated;
    }
}
