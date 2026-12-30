namespace Xingzhou;

// Per-server non-secret SSH management coordinates persisted under ssh/targets.vault.
// STRICTLY ZERO passwords, private key contents, or PSKs — only local file paths & coordinates.
public sealed record SavedServerTarget(
    string Id,
    string Label,
    string Host,
    int SshPort,
    string User,
    string IdentityPath,
    string KnownHostsPath,
    string Mode,
    int Port,
    string Sni = "",
    string WanDev = "",
    string LastUsedUtc = "")
{
    public override string ToString() =>
        string.IsNullOrWhiteSpace(Label) ? $"{User}@{Host}:{SshPort}" : Label;
}

public sealed class ServerTargetStore(Storage storage)
{
    public const int MaxTargets = 32;
    public const int MaxVaultBytes = 64 * 1024;
    const int MaxPathLength = 512;
    const int MaxLabelLength = 40;

    static readonly byte[] VaultEntropy = Encoding.UTF8.GetBytes("Xingzhou.Connect/server-targets/v1");
    static readonly Regex UserRx = new(@"\A[a-z_][a-z0-9_-]{0,31}\z", RegexOptions.Compiled);
    static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = false,
        MaxDepth = 8
    };

    readonly Storage storage = storage ?? throw new ArgumentNullException(nameof(storage));

    public string VaultPath => Path.Combine(storage.SshFolder, "targets.vault");

    public static string MakeId(string host, int sshPort, string mode)
    {
        string normalizedHost = (host ?? "").Trim().ToLowerInvariant();
        string normalizedMode = (mode ?? "").Trim().ToLowerInvariant();
        return $"{normalizedHost}:{sshPort.ToString(CultureInfo.InvariantCulture)}:{normalizedMode}";
    }

    static bool HasControl(string? value) =>
        value != null && value.Any(char.IsControl);

    static void ValidatePathField(string path, string fieldLabel)
    {
        if (path == null) throw new InputError($"{fieldLabel}无效。");
        if (path.Length == 0) return;
        if (path.Length > MaxPathLength || HasControl(path) ||
            path.StartsWith(@"\\", StringComparison.Ordinal) ||
            path.Contains("-----BEGIN", StringComparison.OrdinalIgnoreCase))
            throw new InputError($"{fieldLabel}格式无效，仅允许本机文件路径。");
    }

    static SavedServerTarget ValidateEntry(SavedServerTarget item)
    {
        ArgumentNullException.ThrowIfNull(item);
        string host = (item.Host ?? "").Trim();
        string mode = (item.Mode ?? "").Trim().ToLowerInvariant();
        string user = (item.User ?? "").Trim();
        string identity = (item.IdentityPath ?? "").Trim();
        string knownHosts = (item.KnownHostsPath ?? "").Trim();
        string sni = (item.Sni ?? "").Trim().ToLowerInvariant();
        string wanDev = (item.WanDev ?? "").Trim();
        string label = (item.Label ?? "").Trim();
        string lastUsedUtc = (item.LastUsedUtc ?? "").Trim();

        if (HasControl(item.Host) || HasControl(item.Mode) || HasControl(item.User) ||
            HasControl(item.IdentityPath) || HasControl(item.KnownHostsPath) ||
            HasControl(item.Sni) || HasControl(item.WanDev) || HasControl(item.Label) ||
            HasControl(item.Id) || HasControl(item.LastUsedUtc))
            throw new InputError("服务器管理配置包含无效的控制字符。");

        if (!Validation.IsV4(host) || item.SshPort is < 1 or > 65535 ||
            mode is not ("wg" or "awg" or "tls") || !UserRx.IsMatch(user))
            throw new InputError("请核对服务器 IPv4、SSH 端口、Linux 用户和协议。");

        if (mode == "tls")
        {
            if (item.Port is < 1 or > 65535 or 22)
                throw new InputError("AnyTLS TCP 端口须为 1–65535 且不能为 22。");
            if (sni.Length > 0 && !DeployTarget.IsValidTlsSni(sni))
                throw new InputError("AnyTLS SNI 域名格式无效。");
            if (wanDev.Length > 0 && !DeployTarget.IsValidWanDev(wanDev))
                throw new InputError("AnyTLS WAN 网卡名格式无效。");
        }
        else if (item.Port is < 1024 or > 65535)
        {
            throw new InputError("协议端口超出有效范围。");
        }

        ValidatePathField(identity, "SSH 私钥路径");
        ValidatePathField(knownHosts, "known_hosts 路径");

        if (label.Length > MaxLabelLength)
            throw new InputError("服务器备注不能超过 40 个字符。");
        if (lastUsedUtc.Length > 64)
            throw new InputError("服务器使用时间格式无效。");

        string normalizedId = MakeId(host, item.SshPort, mode);
        return new SavedServerTarget(
            normalizedId,
            label,
            host,
            item.SshPort,
            user,
            identity,
            knownHosts,
            mode,
            item.Port,
            mode == "tls" ? sni : "",
            mode == "tls" ? wanDev : "",
            lastUsedUtc);
    }

    static SavedServerTarget[] SortAndCap(IEnumerable<SavedServerTarget> items) =>
        items
            .OrderByDescending(x => x.LastUsedUtc, StringComparer.Ordinal)
            .ThenBy(x => x.Id, StringComparer.Ordinal)
            .Take(MaxTargets)
            .ToArray();

    public SavedServerTarget[] LoadAll()
    {
        string path = VaultPath;
        if (!File.Exists(path)) return [];
        Storage.Protect(path);
        long length = new FileInfo(path).Length;
        if (length <= 0 || length > MaxVaultBytes)
            throw new InputError("服务器管理配置文件大小异常。");

        byte[] raw = ProtectedData.Unprotect(File.ReadAllBytes(path), VaultEntropy, DataProtectionScope.CurrentUser);
        try
        {
            if (raw.Length > MaxVaultBytes)
                throw new InputError("服务器管理配置内容超过大小上限。");
            var loaded = JsonSerializer.Deserialize<SavedServerTarget[]>(raw, JsonOpts)
                ?? throw new InputError("服务器管理配置内容为空。");
            var dedup = new Dictionary<string, SavedServerTarget>(StringComparer.OrdinalIgnoreCase);
            foreach (var item in loaded)
            {
                if (item == null) continue;
                var validated = ValidateEntry(item);
                if (!dedup.TryGetValue(validated.Id, out var prev) ||
                    StringComparer.Ordinal.Compare(validated.LastUsedUtc, prev.LastUsedUtc) > 0)
                {
                    dedup[validated.Id] = validated;
                }
            }
            return SortAndCap(dedup.Values);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(raw);
        }
    }

    void SaveAll(SavedServerTarget[] items)
    {
        string path = VaultPath;
        var ordered = SortAndCap(items);
        byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(ordered, JsonOpts);
        try
        {
            if (plaintext.Length > MaxVaultBytes)
                throw new InputError("服务器管理配置超出 64 KiB 限制。");
            byte[] sealedData = ProtectedData.Protect(plaintext, VaultEntropy, DataProtectionScope.CurrentUser);
            if (sealedData.Length > MaxVaultBytes)
                throw new InputError("服务器管理加密文件超出 64 KiB 限制。");
            Storage.Atomic(path, sealedData);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    static string NextMonotonicUtc(IEnumerable<SavedServerTarget> existing)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        foreach (var item in existing)
        {
            if (!string.IsNullOrEmpty(item.LastUsedUtc) &&
                DateTimeOffset.TryParse(
                    item.LastUsedUtc,
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                    out var parsed) &&
                parsed >= now)
            {
                now = parsed.AddTicks(1);
            }
        }
        return now.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ", CultureInfo.InvariantCulture);
    }

    public SavedServerTarget[] Upsert(DeployTarget target, string? label = null)
    {
        ArgumentNullException.ThrowIfNull(target);
        if (HasControl(label))
            throw new InputError("服务器备注不能包含控制字符。");
        string trimmedLabel = (label ?? "").Trim();
        if (trimmedLabel.Length > MaxLabelLength)
            throw new InputError("服务器备注不能超过 40 个字符。");

        var list = LoadAll().ToList();
        string id = MakeId(target.Host, target.SshPort, target.Mode);
        var existing = list.FirstOrDefault(x => string.Equals(x.Id, id, StringComparison.OrdinalIgnoreCase));
        string effectiveLabel = trimmedLabel.Length > 0
            ? trimmedLabel
            : (existing != null && !string.IsNullOrWhiteSpace(existing.Label) ? existing.Label : target.Host.Trim());
        string stamp = NextMonotonicUtc(list);

        var candidate = ValidateEntry(new SavedServerTarget(
            id,
            effectiveLabel,
            target.Host,
            target.SshPort,
            target.User,
            target.Identity,
            target.KnownHosts,
            target.Mode,
            target.Port,
            target.Sni,
            target.WanDev,
            stamp));

        list.RemoveAll(x => string.Equals(x.Id, candidate.Id, StringComparison.OrdinalIgnoreCase));
        list.Add(candidate);
        var ordered = SortAndCap(list);
        SaveAll(ordered);
        return ordered;
    }

    public SavedServerTarget[] Remove(string id)
    {
        var current = LoadAll();
        if (string.IsNullOrWhiteSpace(id)) return current;
        string trimmed = id.Trim();
        var remaining = current
            .Where(x => !string.Equals(x.Id, trimmed, StringComparison.OrdinalIgnoreCase))
            .ToArray();
        if (remaining.Length == current.Length) return current;
        SaveAll(remaining);
        return remaining;
    }
}
