using System.IO.Compression;
using System.Net.Http;

namespace Xingzhou;

public sealed record UpdateSettings(
    bool AutoCheck = true,
    string MirrorUrl = Updater.DefaultMirrorBaseUrl,
    DateTimeOffset? LastCheckedUtc = null)
{
    [JsonIgnore]
    public string MirrorBaseUrl
    {
        get => MirrorUrl;
        init => MirrorUrl = value;
    }
}

public sealed record UpdateSource(
    string Label,
    string BaseUrl,
    bool IsOfficial = false)
{
    public string Name => Label;
}

public sealed record UpdateManifest(
    string Schema,
    string Version,
    string PublishedUtc,
    string AssetName,
    long AssetSize,
    string AssetSha256,
    string MinClientVersion,
    string[] Notes);

public sealed record UpdateCheckResult(
    bool UpdateAvailable,
    bool Eligible,
    string CurrentVersion,
    UpdateManifest? Manifest,
    string SourceLabel,
    string BaseUrl,
    string? Warning,
    DateTimeOffset CheckedAtUtc);

public sealed record StagedUpdate(
    UpdateManifest Manifest,
    string StagingRoot,
    string PackageDir,
    string StagedExePath,
    bool TargetWritable,
    string SourceLabel);

public sealed record UpdateProgress(
    string Stage,
    long BytesReceived,
    long TotalBytes,
    string Message);

public sealed class Updater : IDisposable
{
    public const string ManifestSchema = "xingzhou-update/v1";
    public const string OfficialGitHubBaseUrl = "https://github.com/xar2003/xingzhou-connect/releases/latest/download/";
    public const string OfficialReleaseBaseUrl = OfficialGitHubBaseUrl;
    public const string DefaultMirrorBaseUrl = "https://dl.xiao.uno/xingzhou/";
    public const string OfficialReleasePublicKeySpki = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEG1ooBk6e/aEVCoE8IDJHYl86hUhQphGXmUMJa9wLQSJJfITG4HkyHLob+6X0RQ4f6jZUOiegwmQN3LSPXY/xhg==";
    public static readonly TimeSpan AutoCheckInterval = TimeSpan.FromHours(24);
    public const int MaxManifestBytes = 64 * 1024;
    public const int MaxSignatureBytes = 512;
    public const long MinAssetBytes = 256;
    public const long MaxAssetBytes = 150L * 1024 * 1024;

    const string UserAgentValue = "Xingzhou-Connect-Updater";
    const string OfficialSourceLabel = "GitHub Releases";
    const string MirrorSourceLabel = "国内镜像";
    const int MaxSettingsBytes = 4096;
    const int MaxRedirects = 5;
    const int MaxZipEntries = 64;
    const long MaxTotalUncompressedBytes = 250L * 1024 * 1024;
    const int MaxNotesCount = 12;
    const int MaxNoteLength = 160;
    const int MaxVersionLength = 48;
    const int MaxMirrorUrlLength = 512;
    const int MaxRedirectUrlLength = 2048;

    static readonly byte[] DomainPrefix = "xingzhou-update/v1\n"u8.ToArray();
    static readonly TimeSpan SourceCheckTimeout = TimeSpan.FromSeconds(10);
    static readonly TimeSpan DownloadTimeout = TimeSpan.FromMinutes(10);
    static readonly TimeSpan SelfCheckTimeout = TimeSpan.FromSeconds(15);

    static readonly Regex SemVerRx = new(
        @"\A(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?\z",
        RegexOptions.Compiled);
    static readonly Regex UtcTimestampRx = new(
        @"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\z",
        RegexOptions.Compiled);
    static readonly Regex Hex64LowerRx = new(@"\A[0-9a-f]{64}\z", RegexOptions.Compiled);
    static readonly Regex LocalWinPathRx = new(@"\A[A-Za-z]:\\", RegexOptions.Compiled);

    static readonly HashSet<string> AllowedManifestKeys = new(StringComparer.Ordinal)
    {
        "schema",
        "version",
        "published_utc",
        "asset_name",
        "asset_size",
        "asset_sha256",
        "min_client_version",
        "notes"
    };

    static readonly HashSet<string> AllowedSettingsKeys = new(StringComparer.Ordinal)
    {
        "auto_check",
        "mirror_url",
        "last_checked_utc"
    };

    static readonly HashSet<string> WindowsReservedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    readonly Storage storage;
    readonly HttpClient http;
    readonly string publicKeySpki;
    readonly string currentVersion;
    readonly string officialBaseUrl;
    readonly bool allowLoopbackHttp;
    readonly Func<string, CancellationToken, Task<bool>>? verifyStagedExe;

    public Updater(Storage storage, string? publicKeySpkiBase64 = null, string? currentVersion = null)
        : this(
            storage,
            CreateDefaultHandler(),
            ownsHandler: true,
            publicKeySpkiBase64,
            currentVersion,
            OfficialGitHubBaseUrl,
            allowLoopbackHttp: false,
            verifyStagedExe: null)
    {
    }

    internal Updater(
        Storage storage,
        HttpMessageHandler handler,
        string? publicKeySpkiBase64 = null,
        string? currentVersion = null,
        string? officialBaseUrl = null,
        bool allowLoopbackHttp = false,
        Func<string, CancellationToken, Task<bool>>? verifyStagedExe = null)
        : this(
            storage,
            handler ?? throw new ArgumentNullException(nameof(handler)),
            ownsHandler: false,
            publicKeySpkiBase64,
            currentVersion,
            officialBaseUrl,
            allowLoopbackHttp,
            verifyStagedExe)
    {
    }

    Updater(
        Storage storage,
        HttpMessageHandler handler,
        bool ownsHandler,
        string? publicKeySpkiBase64,
        string? currentVersion,
        string? officialBaseUrl,
        bool allowLoopbackHttp,
        Func<string, CancellationToken, Task<bool>>? verifyStagedExe)
    {
        this.storage = storage ?? throw new ArgumentNullException(nameof(storage));
        this.allowLoopbackHttp = allowLoopbackHttp;
        this.verifyStagedExe = verifyStagedExe;

        publicKeySpki = string.IsNullOrWhiteSpace(publicKeySpkiBase64)
            ? OfficialReleasePublicKeySpki
            : publicKeySpkiBase64.Trim();

        string ver = string.IsNullOrWhiteSpace(currentVersion)
            ? XingzhouContract.ClientVersion
            : currentVersion.Trim();
        _ = ParseSemVer(ver);
        this.currentVersion = ver;

        string rawOfficial = string.IsNullOrWhiteSpace(officialBaseUrl)
            ? OfficialGitHubBaseUrl
            : officialBaseUrl.Trim();
        this.officialBaseUrl = NormalizeBaseUrlInternal(rawOfficial, allowLoopbackHttp);

        http = new HttpClient(handler, disposeHandler: ownsHandler)
        {
            Timeout = Timeout.InfiniteTimeSpan
        };
    }

    public void Dispose() => http.Dispose();

    static SocketsHttpHandler CreateDefaultHandler() => new()
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        AutomaticDecompression = DecompressionMethods.None,
        ConnectTimeout = TimeSpan.FromSeconds(10),
        PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        ConnectCallback = async (ctx, ct) =>
        {
            var addresses = await Dns.GetHostAddressesAsync(ctx.DnsEndPoint.Host, ct).ConfigureAwait(false);
            var publicAddresses = addresses.Where(IsPublicIpAddress).ToArray();
            if (publicAddresses.Length == 0)
                throw new InputError("更新源解析到受限的内网或回环地址，已拒绝连接。");

            Exception? last = null;
            foreach (var addr in publicAddresses)
            {
                var sock = new Socket(addr.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    await sock.ConnectAsync(new IPEndPoint(addr, ctx.DnsEndPoint.Port), ct).ConfigureAwait(false);
                    return new NetworkStream(sock, ownsSocket: true);
                }
                catch (Exception ex)
                {
                    sock.Dispose();
                    last = ex;
                }
            }
            throw last ?? new HttpRequestException("Unable to connect to update host.");
        }
    };

    string SettingsPath => Path.Combine(storage.Root, "update.json");

    public static UpdateSettings CreateDefaultSettings() =>
        new(AutoCheck: true, MirrorUrl: DefaultMirrorBaseUrl, LastCheckedUtc: null);

    public static UpdateSettings RestoreDefaultMirror(UpdateSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        return settings with { MirrorUrl = DefaultMirrorBaseUrl };
    }

    public static IReadOnlyList<UpdateSource> BuildCandidateSources(UpdateSettings settings, bool isConnected = false)
    {
        ArgumentNullException.ThrowIfNull(settings);
        return BuildCandidateSourcesInternal(settings, isConnected, OfficialGitHubBaseUrl, allowLoopbackHttp: false);
    }

    static List<UpdateSource> BuildCandidateSourcesInternal(
        UpdateSettings settings,
        bool isConnected,
        string officialUrl,
        bool allowLoopbackHttp)
    {
        string mirrorUrl = string.IsNullOrWhiteSpace(settings.MirrorUrl)
            ? ""
            : NormalizeBaseUrlInternal(settings.MirrorUrl.Trim(), allowLoopbackHttp);

        var official = new UpdateSource(OfficialSourceLabel, officialUrl, IsOfficial: true);
        if (string.IsNullOrEmpty(mirrorUrl))
            return [official];

        var mirror = new UpdateSource(MirrorSourceLabel, mirrorUrl, IsOfficial: false);
        return isConnected
            ? [official, mirror]
            : [mirror, official];
    }

    public UpdateSettings LoadSettings()
    {
        string path = SettingsPath;
        if (!File.Exists(path))
            return CreateDefaultSettings();

        Storage.Protect(path);

        try
        {
            var info = new FileInfo(path);
            if (info.Length is <= 0 or > MaxSettingsBytes)
                return CreateDefaultSettings();

            byte[] raw = File.ReadAllBytes(path);
            if (raw.Length is <= 0 or > MaxSettingsBytes)
                return CreateDefaultSettings();

            using var doc = JsonDocument.Parse(raw, new JsonDocumentOptions
            {
                MaxDepth = 8,
                CommentHandling = JsonCommentHandling.Disallow,
                AllowTrailingCommas = false
            });

            if (doc.RootElement.ValueKind != JsonValueKind.Object)
                return CreateDefaultSettings();

            bool autoCheck = true;
            string mirrorUrl = DefaultMirrorBaseUrl;
            DateTimeOffset? lastCheckedUtc = null;
            var seen = new HashSet<string>(StringComparer.Ordinal);

            foreach (var prop in doc.RootElement.EnumerateObject())
            {
                if (!AllowedSettingsKeys.Contains(prop.Name) || !seen.Add(prop.Name))
                    return CreateDefaultSettings();

                switch (prop.Name)
                {
                    case "auto_check":
                        if (prop.Value.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                            return CreateDefaultSettings();
                        autoCheck = prop.Value.GetBoolean();
                        break;

                    case "mirror_url":
                        if (prop.Value.ValueKind == JsonValueKind.Null)
                        {
                            mirrorUrl = DefaultMirrorBaseUrl;
                        }
                        else if (prop.Value.ValueKind == JsonValueKind.String)
                        {
                            // Explicitly saved "" preserves GitHub-only mode; non-empty must be valid HTTPS.
                            string? rawMirror = prop.Value.GetString();
                            mirrorUrl = string.IsNullOrWhiteSpace(rawMirror)
                                ? ""
                                : NormalizeMirrorUrl(rawMirror);
                        }
                        else
                        {
                            return CreateDefaultSettings();
                        }
                        break;

                    case "last_checked_utc":
                        if (prop.Value.ValueKind == JsonValueKind.Null)
                        {
                            lastCheckedUtc = null;
                        }
                        else if (prop.Value.ValueKind == JsonValueKind.String)
                        {
                            string? ts = prop.Value.GetString();
                            if (string.IsNullOrWhiteSpace(ts) ||
                                !DateTimeOffset.TryParse(
                                    ts,
                                    CultureInfo.InvariantCulture,
                                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                                    out var parsed))
                                return CreateDefaultSettings();
                            lastCheckedUtc = parsed;
                        }
                        else
                        {
                            return CreateDefaultSettings();
                        }
                        break;
                }
            }

            return new UpdateSettings(autoCheck, mirrorUrl, lastCheckedUtc);
        }
        catch (Exception ex) when (ex is JsonException or InputError or FormatException or IOException)
        {
            return CreateDefaultSettings();
        }
    }

    public void SaveSettings(UpdateSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        string normalizedMirror = NormalizeMirrorUrl(settings.MirrorUrl);

        // Ensure storage.Root exists with private ACL before atomic write.
        _ = storage.Folder("updates");

        using var ms = new MemoryStream(256);
        using (var writer = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = true }))
        {
            writer.WriteStartObject();
            writer.WriteBoolean("auto_check", settings.AutoCheck);
            writer.WriteString("mirror_url", normalizedMirror);
            if (settings.LastCheckedUtc.HasValue)
            {
                string formatted = settings.LastCheckedUtc.Value
                    .ToUniversalTime()
                    .ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture);
                writer.WriteString("last_checked_utc", formatted);
            }
            else
            {
                writer.WriteNull("last_checked_utc");
            }
            writer.WriteEndObject();
        }
        ms.WriteByte((byte)'\n');

        Storage.Atomic(SettingsPath, ms.GetBuffer().AsSpan(0, checked((int)ms.Length)));
    }

    public static string NormalizeMirrorUrl(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return "";
        return NormalizeBaseUrlInternal(raw.Trim(), allowLoopbackHttp: false);
    }

    static string NormalizeBaseUrlInternal(string trimmed, bool allowLoopbackHttp)
    {
        if (trimmed.Length > MaxMirrorUrlLength)
            throw new InputError("镜像地址过长（最多 512 个字符）。");
        if (trimmed.Any(static c => char.IsControl(c) || char.IsWhiteSpace(c)) || trimmed.Contains('\\'))
            throw new InputError("镜像地址包含无效字符。");
        if (trimmed.Contains('?') || trimmed.Contains('#'))
            throw new InputError("镜像地址不应包含查询参数或锚点片段。");
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
            throw new InputError("镜像地址格式无效，请填写完整的 https:// 地址。");

        ValidateEndpointUri(uri, allowQuery: false, allowLoopbackHttp: allowLoopbackHttp, maxLength: MaxMirrorUrlLength);

        // Check raw path segments BEFORE Uri canonicalization collapses "/../" or "/./".
        int schemeEnd = trimmed.IndexOf("://", StringComparison.Ordinal);
        int rawPathStart = schemeEnd >= 0 ? trimmed.IndexOf('/', schemeEnd + 3) : -1;
        if (rawPathStart >= 0)
        {
            string rawPath = trimmed[rawPathStart..];
            foreach (string rawSeg in rawPath.Split('/', StringSplitOptions.RemoveEmptyEntries))
            {
                string unescaped;
                try { unescaped = Uri.UnescapeDataString(rawSeg); }
                catch (UriFormatException) { throw new InputError("镜像地址包含无效的编码路径段。"); }
                if (rawSeg is "." or ".." || unescaped is "." or ".." || unescaped.Contains('/') || unescaped.Contains('\\'))
                    throw new InputError("镜像地址包含非法路径段。");
            }
        }

        string[] segments = uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        foreach (string seg in segments)
        {
            if (seg is "." or "..")
                throw new InputError("镜像地址包含非法路径段。");
        }

        string hostPart = uri.HostNameType == UriHostNameType.IPv6
            ? $"[{uri.IdnHost}]"
            : uri.IdnHost.ToLowerInvariant();
        string portPart = uri.IsDefaultPort ? "" : ":" + uri.Port.ToString(CultureInfo.InvariantCulture);
        string pathPart = uri.AbsolutePath;
        if (string.IsNullOrEmpty(pathPart))
            pathPart = "/";
        else if (!pathPart.EndsWith('/'))
            pathPart += "/";

        string normalized = $"{uri.Scheme.ToLowerInvariant()}://{hostPart}{portPart}{pathPart}";
        if (normalized.Length > MaxMirrorUrlLength)
            throw new InputError("镜像地址过长（最多 512 个字符）。");
        return normalized;
    }

    static void ValidateEndpointUri(Uri uri, bool allowQuery, bool allowLoopbackHttp, int maxLength)
    {
        if (!uri.IsAbsoluteUri)
            throw new InputError("更新地址必须为绝对地址。");

        string raw = uri.OriginalString;
        if (raw.Length > maxLength || raw.Any(char.IsControl))
            throw new InputError("更新地址无效。");

        if (!string.IsNullOrEmpty(uri.UserInfo))
            throw new InputError("更新地址不允许包含账号或密码凭据。");

        if (!allowQuery && (!string.IsNullOrEmpty(uri.Query) || !string.IsNullOrEmpty(uri.Fragment)))
            throw new InputError("更新地址不允许包含查询参数或片段。");

        if (allowQuery && !string.IsNullOrEmpty(uri.Fragment))
            throw new InputError("更新地址不允许包含片段。");

        string scheme = uri.Scheme.ToLowerInvariant();
        if (scheme == "https")
        {
            if (string.IsNullOrWhiteSpace(uri.Host))
                throw new InputError("更新地址缺少主机名。");
            if (!allowLoopbackHttp && IsForbiddenHost(uri))
                throw new InputError("更新地址不允许指向本机、局域网或保留地址。");
            return;
        }

        if (allowLoopbackHttp && scheme == "http" && uri.IsLoopback)
            return;

        throw new InputError("更新地址必须使用 https:// 协议。");
    }

    static bool IsForbiddenHost(Uri uri)
    {
        if (uri.IsLoopback)
            return true;

        string host = uri.IdnHost.Trim().TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(host))
            return true;

        if (host == "localhost" ||
            host.EndsWith(".localhost", StringComparison.Ordinal) ||
            host.EndsWith(".local", StringComparison.Ordinal) ||
            host.EndsWith(".lan", StringComparison.Ordinal))
            return true;

        if (IPAddress.TryParse(host, out var ip))
            return !IsPublicIpAddress(ip);

        // Reject single-label intranet hostnames without a dot.
        if (!host.Contains('.'))
            return true;

        return false;
    }

    static bool IsPublicIpAddress(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip))
            return false;

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.IsIPv4MappedToIPv6)
                return IsPublicIpAddress(ip.MapToIPv4());
            if (ip.Equals(IPAddress.IPv6Any) || ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast)
                return false;
            byte[] b6 = ip.GetAddressBytes();
            // Reject fc00::/7 (ULA) and unspecified/reserved prefixes.
            if ((b6[0] & 0xFE) == 0xFC || b6[0] == 0x00)
                return false;
            return true;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] b = ip.GetAddressBytes();
            if (b[0] == 0) return false;                                     // 0.0.0.0/8
            if (b[0] == 10) return false;                                    // 10.0.0.0/8
            if (b[0] == 100 && (b[1] & 0xC0) == 64) return false;            // 100.64.0.0/10
            if (b[0] == 127) return false;                                   // 127.0.0.0/8
            if (b[0] == 169 && b[1] == 254) return false;                    // 169.254.0.0/16
            if (b[0] == 172 && b[1] is >= 16 and <= 31) return false;        // 172.16.0.0/12
            if (b[0] == 192 && b[1] == 168) return false;                    // 192.168.0.0/16
            if (b[0] >= 224) return false;                                   // multicast & reserved
            return true;
        }

        return false;
    }

    public static bool ShouldAutoCheck(UpdateSettings settings, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(settings);
        if (!settings.AutoCheck)
            return false;
        if (!settings.LastCheckedUtc.HasValue)
            return true;

        DateTimeOffset last = settings.LastCheckedUtc.Value.ToUniversalTime();
        DateTimeOffset now = nowUtc.ToUniversalTime();
        if (last > now + TimeSpan.FromHours(1))
            return true;

        return (now - last) >= AutoCheckInterval;
    }

    readonly record struct SemVer(int Major, int Minor, int Patch, string[] PreRelease) : IComparable<SemVer>
    {
        public int CompareTo(SemVer other)
        {
            int c = Major.CompareTo(other.Major);
            if (c != 0) return c;
            c = Minor.CompareTo(other.Minor);
            if (c != 0) return c;
            c = Patch.CompareTo(other.Patch);
            if (c != 0) return c;

            bool leftHasPre = PreRelease.Length > 0;
            bool rightHasPre = other.PreRelease.Length > 0;
            if (!leftHasPre && !rightHasPre) return 0;
            if (!leftHasPre) return 1;
            if (!rightHasPre) return -1;

            int count = Math.Min(PreRelease.Length, other.PreRelease.Length);
            for (int i = 0; i < count; i++)
            {
                string a = PreRelease[i];
                string b = other.PreRelease[i];
                bool aNum = long.TryParse(a, NumberStyles.None, CultureInfo.InvariantCulture, out long av);
                bool bNum = long.TryParse(b, NumberStyles.None, CultureInfo.InvariantCulture, out long bv);
                if (aNum && bNum)
                {
                    c = av.CompareTo(bv);
                    if (c != 0) return c;
                }
                else if (aNum != bNum)
                {
                    return aNum ? -1 : 1;
                }
                else
                {
                    c = StringComparer.Ordinal.Compare(a, b);
                    if (c != 0) return c;
                }
            }
            return PreRelease.Length.CompareTo(other.PreRelease.Length);
        }
    }

    static SemVer ParseSemVer(string? raw)
    {
        if (string.IsNullOrEmpty(raw) || raw.Length > MaxVersionLength)
            throw new InputError("版本号格式无效。");

        var m = SemVerRx.Match(raw);
        if (!m.Success)
            throw new InputError("版本号格式无效。");

        if (!int.TryParse(m.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out int major) ||
            !int.TryParse(m.Groups[2].Value, NumberStyles.None, CultureInfo.InvariantCulture, out int minor) ||
            !int.TryParse(m.Groups[3].Value, NumberStyles.None, CultureInfo.InvariantCulture, out int patch))
            throw new InputError("版本号超出有效范围。");

        string[] pre = m.Groups[4].Success ? m.Groups[4].Value.Split('.') : [];
        return new SemVer(major, minor, patch, pre);
    }

    public static int CompareSemVer(string left, string right) =>
        Math.Sign(ParseSemVer(left).CompareTo(ParseSemVer(right)));

    public static byte[] BuildSignedPayload(ReadOnlySpan<byte> manifestRawBytes)
    {
        byte[] payload = new byte[DomainPrefix.Length + manifestRawBytes.Length];
        DomainPrefix.CopyTo(payload, 0);
        manifestRawBytes.CopyTo(payload.AsSpan(DomainPrefix.Length));
        return payload;
    }

    public static bool VerifySignature(
        ReadOnlySpan<byte> manifestRawBytes,
        string signatureBase64,
        string? publicKeySpkiBase64 = null)
    {
        if (manifestRawBytes.IsEmpty || manifestRawBytes.Length > MaxManifestBytes)
            return false;
        if (string.IsNullOrWhiteSpace(signatureBase64) || signatureBase64.Length > MaxSignatureBytes)
            return false;

        string keyB64 = string.IsNullOrWhiteSpace(publicKeySpkiBase64)
            ? OfficialReleasePublicKeySpki
            : publicKeySpkiBase64.Trim();

        try
        {
            byte[] sigBytes = Convert.FromBase64String(signatureBase64.Trim());
            if (sigBytes.Length != 64)
                return false;

            byte[] spkiBytes = Convert.FromBase64String(keyB64);
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(spkiBytes, out int bytesRead);
            if (bytesRead != spkiBytes.Length || ecdsa.KeySize != 256)
                return false;

            byte[] payload = BuildSignedPayload(manifestRawBytes);
            return ecdsa.VerifyData(
                payload,
                sigBytes,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
        {
            return false;
        }
    }

    public static UpdateManifest ParseAndVerifyManifest(
        ReadOnlySpan<byte> manifestRawBytes,
        string signatureBase64,
        string? publicKeySpkiBase64 = null)
    {
        if (manifestRawBytes.IsEmpty || manifestRawBytes.Length > MaxManifestBytes)
            throw new InputError("更新清单大小无效，已拒绝。");
        if (string.IsNullOrWhiteSpace(signatureBase64) || signatureBase64.Length > MaxSignatureBytes)
            throw new InputError("更新清单签名大小无效，已拒绝。");

        // Verify cryptographic signature BEFORE parsing or trusting any JSON content.
        if (!VerifySignature(manifestRawBytes, signatureBase64, publicKeySpkiBase64))
            throw new InputError("更新清单数字签名校验失败，已拒绝不受信任的更新源。");

        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(manifestRawBytes.ToArray(), new JsonDocumentOptions
            {
                MaxDepth = 16,
                CommentHandling = JsonCommentHandling.Disallow,
                AllowTrailingCommas = false
            });
        }
        catch (JsonException)
        {
            throw new InputError("更新清单 JSON 格式无效。");
        }

        using (doc)
        {
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
                throw new InputError("更新清单根节点必须为对象。");

            var seen = new HashSet<string>(StringComparer.Ordinal);
            string? schema = null;
            string? version = null;
            string? publishedUtc = null;
            string? assetName = null;
            long? assetSize = null;
            string? assetSha256 = null;
            string minClientVersion = "0.0.0";
            string[] notes = [];

            foreach (var prop in doc.RootElement.EnumerateObject())
            {
                if (!AllowedManifestKeys.Contains(prop.Name) || !seen.Add(prop.Name))
                    throw new InputError("更新清单包含未授权或重复字段。");

                switch (prop.Name)
                {
                    case "schema":
                        if (prop.Value.ValueKind != JsonValueKind.String)
                            throw new InputError("更新清单 schema 字段无效。");
                        schema = prop.Value.GetString();
                        break;

                    case "version":
                        if (prop.Value.ValueKind != JsonValueKind.String)
                            throw new InputError("更新清单 version 字段无效。");
                        version = prop.Value.GetString();
                        break;

                    case "published_utc":
                        if (prop.Value.ValueKind != JsonValueKind.String)
                            throw new InputError("更新清单 published_utc 字段无效。");
                        publishedUtc = prop.Value.GetString();
                        break;

                    case "asset_name":
                        if (prop.Value.ValueKind != JsonValueKind.String)
                            throw new InputError("更新清单 asset_name 字段无效。");
                        assetName = prop.Value.GetString();
                        break;

                    case "asset_size":
                        if (prop.Value.ValueKind != JsonValueKind.Number || !prop.Value.TryGetInt64(out long sz))
                            throw new InputError("更新清单 asset_size 字段无效。");
                        assetSize = sz;
                        break;

                    case "asset_sha256":
                        if (prop.Value.ValueKind != JsonValueKind.String)
                            throw new InputError("更新清单 asset_sha256 字段无效。");
                        assetSha256 = prop.Value.GetString();
                        break;

                    case "min_client_version":
                        if (prop.Value.ValueKind == JsonValueKind.Null)
                        {
                            minClientVersion = "0.0.0";
                        }
                        else if (prop.Value.ValueKind == JsonValueKind.String)
                        {
                            string candidate = prop.Value.GetString() ?? "";
                            minClientVersion = string.IsNullOrEmpty(candidate) ? "0.0.0" : candidate;
                        }
                        else
                        {
                            throw new InputError("更新清单 min_client_version 字段无效。");
                        }
                        break;

                    case "notes":
                        if (prop.Value.ValueKind == JsonValueKind.Null)
                        {
                            notes = [];
                        }
                        else if (prop.Value.ValueKind == JsonValueKind.Array)
                        {
                            int count = prop.Value.GetArrayLength();
                            if (count > MaxNotesCount)
                                throw new InputError("更新说明条目数超出上限。");
                            var list = new List<string>(count);
                            foreach (var item in prop.Value.EnumerateArray())
                            {
                                if (item.ValueKind != JsonValueKind.String)
                                    throw new InputError("更新说明条目必须为字符串。");
                                string rawNote = item.GetString() ?? "";
                                string cleaned = SanitizeNote(rawNote);
                                if (cleaned.Length > 0)
                                    list.Add(cleaned);
                            }
                            notes = list.ToArray();
                        }
                        else
                        {
                            throw new InputError("更新清单 notes 字段无效。");
                        }
                        break;
                }
            }

            if (schema != ManifestSchema)
                throw new InputError("不支持的更新清单架构版本。");

            if (string.IsNullOrEmpty(version))
                throw new InputError("更新清单缺少版本号。");
            _ = ParseSemVer(version);
            _ = ParseSemVer(minClientVersion);

            if (string.IsNullOrEmpty(publishedUtc) ||
                !UtcTimestampRx.IsMatch(publishedUtc) ||
                !DateTimeOffset.TryParseExact(
                    publishedUtc,
                    "yyyy-MM-dd'T'HH:mm:ss'Z'",
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                    out _))
                throw new InputError("更新清单发布时间格式无效。");

            string expectedAsset = $"Xingzhou-Connect-{version}.zip";
            if (!string.Equals(assetName, expectedAsset, StringComparison.Ordinal))
                throw new InputError("更新包文件名与版本不匹配，已拒绝。");

            if (!assetSize.HasValue || assetSize.Value < MinAssetBytes || assetSize.Value > MaxAssetBytes)
                throw new InputError("更新包体积超出允许范围。");

            if (string.IsNullOrEmpty(assetSha256) || !Hex64LowerRx.IsMatch(assetSha256))
                throw new InputError("更新包 SHA-256 摘要格式无效。");

            return new UpdateManifest(
                schema,
                version,
                publishedUtc,
                assetName!,
                assetSize.Value,
                assetSha256,
                minClientVersion,
                notes);
        }
    }

    static string SanitizeNote(string raw)
    {
        var sb = new StringBuilder(Math.Min(raw.Length, MaxNoteLength));
        foreach (char c in raw)
        {
            if (char.IsControl(c)) continue;
            sb.Append(c);
            if (sb.Length >= MaxNoteLength) break;
        }
        return sb.ToString().Trim();
    }

    public Task<UpdateCheckResult> CheckAsync(
        UpdateSettings? settingsOverride,
        bool recordLastChecked,
        CancellationToken ct) =>
        CheckAsync(settingsOverride, recordLastChecked, isConnected: false, ct);

    public async Task<UpdateCheckResult> CheckAsync(
        UpdateSettings? settingsOverride = null,
        bool recordLastChecked = true,
        bool isConnected = false,
        CancellationToken ct = default)
    {
        var settings = settingsOverride ?? LoadSettings();
        string mirrorUrl = string.IsNullOrWhiteSpace(settings.MirrorUrl)
            ? ""
            : NormalizeBaseUrlInternal(settings.MirrorUrl.Trim(), allowLoopbackHttp);

        var sources = BuildCandidateSourcesInternal(settings with { MirrorUrl = mirrorUrl }, isConnected, officialBaseUrl, allowLoopbackHttp);

        string? warning = null;
        InputError? lastInputError = null;

        for (int i = 0; i < sources.Count; i++)
        {
            var source = sources[i];
            ct.ThrowIfCancellationRequested();
            using var perSourceCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            perSourceCts.CancelAfter(SourceCheckTimeout);

            try
            {
                var manifestUri = new Uri(new Uri(source.BaseUrl, UriKind.Absolute), "latest.json");
                var sigUri = new Uri(new Uri(source.BaseUrl, UriKind.Absolute), "latest.json.sig");

                byte[] manifestBytes = await GetBoundedBytesAsync(manifestUri, MaxManifestBytes, perSourceCts.Token).ConfigureAwait(false);
                byte[] sigBytes = await GetBoundedBytesAsync(sigUri, MaxSignatureBytes, perSourceCts.Token).ConfigureAwait(false);
                string sigText = Encoding.UTF8.GetString(sigBytes).Trim();

                var manifest = ParseAndVerifyManifest(manifestBytes, sigText, publicKeySpki);
                var now = DateTimeOffset.UtcNow;
                bool updateAvailable = CompareSemVer(manifest.Version, currentVersion) > 0;
                bool eligible = CompareSemVer(currentVersion, manifest.MinClientVersion) >= 0;

                if (recordLastChecked)
                {
                    SaveSettings(settings with
                    {
                        MirrorUrl = mirrorUrl,
                        LastCheckedUtc = now
                    });
                }

                return new UpdateCheckResult(
                    UpdateAvailable: updateAvailable,
                    Eligible: eligible,
                    CurrentVersion: currentVersion,
                    Manifest: manifest,
                    SourceLabel: source.Label,
                    BaseUrl: source.BaseUrl,
                    Warning: warning,
                    CheckedAtUtc: now);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (InputError ex)
            {
                lastInputError = ex;
                if (i + 1 < sources.Count)
                    warning = $"{source.Label}校验失败（{ex.Message}），已自动回退至 {sources[i + 1].Label}。";
            }
            catch (Exception)
            {
                if (i + 1 < sources.Count)
                    warning = $"{source.Label}连接失败，已自动回退至 {sources[i + 1].Label}。";
            }
        }

        if (lastInputError != null)
            throw lastInputError;

        throw new InputError("无法连接更新源，请检查网络或配置镜像地址后重试。");
    }

    public Task<UpdateCheckResult> CheckForUpdateAsync(
        UpdateSettings? settingsOverride = null,
        bool recordLastChecked = true,
        bool isConnected = false,
        CancellationToken ct = default) =>
        CheckAsync(settingsOverride, recordLastChecked, isConnected, ct);

    async Task<HttpResponseMessage> SendWithSafeRedirectsAsync(Uri initialUri, CancellationToken ct)
    {
        ValidateEndpointUri(initialUri, allowQuery: false, allowLoopbackHttp: allowLoopbackHttp, maxLength: MaxRedirectUrlLength);
        Uri currentUri = initialUri;

        for (int hop = 0; hop <= MaxRedirects; hop++)
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, currentUri);
            req.Headers.TryAddWithoutValidation("User-Agent", UserAgentValue);

            var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            int code = (int)resp.StatusCode;

            if (code is 301 or 302 or 303 or 307 or 308)
            {
                Uri? location = resp.Headers.Location;
                resp.Dispose();

                if (location == null || hop == MaxRedirects)
                    throw new InputError("更新源重定向次数过多或目标无效。");

                Uri nextUri = location.IsAbsoluteUri ? location : new Uri(currentUri, location);

                // Strictly forbid HTTPS -> HTTP downgrade even when allowLoopbackHttp is enabled in tests.
                if (string.Equals(currentUri.Scheme, "https", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(nextUri.Scheme, "https", StringComparison.OrdinalIgnoreCase))
                    throw new InputError("更新源尝试降级到不安全的 HTTP 连接，已拦截。");

                ValidateEndpointUri(nextUri, allowQuery: true, allowLoopbackHttp: allowLoopbackHttp, maxLength: MaxRedirectUrlLength);
                currentUri = nextUri;
                continue;
            }

            if (!resp.IsSuccessStatusCode)
            {
                resp.Dispose();
                throw new HttpRequestException($"Update source returned HTTP {code}.");
            }

            return resp;
        }

        throw new InputError("更新源重定向次数过多。");
    }

    async Task<byte[]> GetBoundedBytesAsync(Uri uri, int maxBytes, CancellationToken ct)
    {
        using var resp = await SendWithSafeRedirectsAsync(uri, ct).ConfigureAwait(false);
        if (resp.Content.Headers.ContentLength is long cl && cl > maxBytes)
            throw new InputError("更新源响应体积超出安全限制。");

        await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var ms = new MemoryStream(Math.Min(maxBytes, 4096));
        byte[] buf = new byte[4096];
        int total = 0;
        while (true)
        {
            int read = await stream.ReadAsync(buf.AsMemory(), ct).ConfigureAwait(false);
            if (read == 0) break;
            total += read;
            if (total > maxBytes)
                throw new InputError("更新源响应体积超出安全限制。");
            ms.Write(buf, 0, read);
        }
        return ms.ToArray();
    }

    public Task<StagedUpdate> DownloadAndStageAsync(
        UpdateCheckResult check,
        string targetInstallDir,
        IProgress<UpdateProgress>? progress,
        CancellationToken ct) =>
        DownloadAndStageAsync(check, targetInstallDir, progress, isConnected: false, ct);

    public async Task<StagedUpdate> DownloadAndStageAsync(
        UpdateCheckResult check,
        string targetInstallDir,
        IProgress<UpdateProgress>? progress = null,
        bool isConnected = false,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(check);
        if (!check.UpdateAvailable || !check.Eligible || check.Manifest is null)
            throw new InputError("当前无可安装的合格更新。");

        string cleanTargetDir = ValidateLocalDirectoryPath(targetInstallDir, mustExist: true);
        var manifest = check.Manifest;

        string updatesRoot = storage.UpdatesFolder;
        CleanupStaleStagingFolders(updatesRoot);

        string stagingRoot = Path.Combine(updatesRoot, $"staging-{manifest.Version}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(stagingRoot);

        try
        {
            string downloadZipPath = Path.Combine(stagingRoot, "download.zip");
            string usedSourceLabel = await DownloadVerifiedZipAsync(check, manifest, downloadZipPath, isConnected, progress, ct).ConfigureAwait(false);

            progress?.Report(new UpdateProgress("extracting", manifest.AssetSize, manifest.AssetSize, "正在解压安装包并执行路径安全检查..."));
            string extractedRoot = Path.Combine(stagingRoot, "extracted");
            string packageDir = ExtractZipSafely(downloadZipPath, extractedRoot, manifest.Version);

            // Free downloaded zip once extracted cleanly.
            try { File.Delete(downloadZipPath); } catch { }

            progress?.Report(new UpdateProgress("verifying", manifest.AssetSize, manifest.AssetSize, "正在核验安装包内全部文件 SHA-256..."));
            _ = VerifyDirectorySha256Sums(packageDir, allowExtraFiles: false);

            string stagedExe = Path.Combine(packageDir, "Xingzhou.Connect.exe");
            progress?.Report(new UpdateProgress("selfcheck", manifest.AssetSize, manifest.AssetSize, "正在对新版主程序执行脱机自检..."));

            bool ok = verifyStagedExe != null
                ? await verifyStagedExe(stagedExe, ct).ConfigureAwait(false)
                : await RunVerifyPackagesAsync(stagedExe, ct).ConfigureAwait(false);
            if (!ok)
                throw new InputError("新版主程序脱机自检失败，已取消更新。");

            bool targetWritable = CanWriteDirectory(cleanTargetDir);
            progress?.Report(new UpdateProgress("staged", manifest.AssetSize, manifest.AssetSize, "更新包校验通过，已就绪。"));

            return new StagedUpdate(
                Manifest: manifest,
                StagingRoot: stagingRoot,
                PackageDir: packageDir,
                StagedExePath: stagedExe,
                TargetWritable: targetWritable,
                SourceLabel: usedSourceLabel);
        }
        catch
        {
            SafeDeleteTree(stagingRoot);
            throw;
        }
    }

    public Task<StagedUpdate> DownloadAndStageUpdateAsync(
        UpdateCheckResult check,
        string targetInstallDir,
        IProgress<UpdateProgress>? progress = null,
        bool isConnected = false,
        CancellationToken ct = default) =>
        DownloadAndStageAsync(check, targetInstallDir, progress, isConnected, ct);

    async Task<string> DownloadVerifiedZipAsync(
        UpdateCheckResult check,
        UpdateManifest manifest,
        string destZipPath,
        bool isConnected,
        IProgress<UpdateProgress>? progress,
        CancellationToken ct)
    {
        var candidates = new List<UpdateSource>(2)
        {
            new(check.SourceLabel, check.BaseUrl, string.Equals(check.BaseUrl, officialBaseUrl, StringComparison.OrdinalIgnoreCase))
        };

        try
        {
            var savedSettings = LoadSettings();
            foreach (var src in BuildCandidateSourcesInternal(savedSettings, isConnected, officialBaseUrl, allowLoopbackHttp))
            {
                if (!candidates.Any(c => string.Equals(c.BaseUrl, src.BaseUrl, StringComparison.OrdinalIgnoreCase)))
                    candidates.Add(src);
            }
        }
        catch
        {
            if (!candidates.Any(c => string.Equals(c.BaseUrl, officialBaseUrl, StringComparison.OrdinalIgnoreCase)))
                candidates.Add(new UpdateSource(OfficialSourceLabel, officialBaseUrl, IsOfficial: true));
        }

        if (!candidates.Any(c => string.Equals(c.BaseUrl, officialBaseUrl, StringComparison.OrdinalIgnoreCase)))
            candidates.Add(new UpdateSource(OfficialSourceLabel, officialBaseUrl, IsOfficial: true));

        InputError? lastInputError = null;

        for (int i = 0; i < candidates.Count; i++)
        {
            var source = candidates[i];
            ct.ThrowIfCancellationRequested();

            if (File.Exists(destZipPath))
            {
                try { File.Delete(destZipPath); } catch { }
            }

            progress?.Report(new UpdateProgress(
                "downloading",
                0,
                manifest.AssetSize,
                i == 0
                    ? $"正在从 {source.Label} 下载 {manifest.AssetName}..."
                    : $"{candidates[i - 1].Label} 下载失败，正在回退至 {source.Label} 下载 {manifest.AssetName}..."));

            using var dlCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            dlCts.CancelAfter(DownloadTimeout);

            try
            {
                var assetUri = new Uri(new Uri(source.BaseUrl, UriKind.Absolute), manifest.AssetName);
                using var resp = await SendWithSafeRedirectsAsync(assetUri, dlCts.Token).ConfigureAwait(false);

                if (resp.Content.Headers.ContentLength is long cl && (cl <= 0 || cl > manifest.AssetSize))
                    throw new InputError("安装包大小与签名清单不一致。");

                await using var netStream = await resp.Content.ReadAsStreamAsync(dlCts.Token).ConfigureAwait(false);
                using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

                long received = 0;
                long lastReported = 0;
                byte[] buffer = new byte[64 * 1024];

                await using (var fs = new FileStream(destZipPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 64 * 1024, useAsync: true))
                {
                    while (true)
                    {
                        int read = await netStream.ReadAsync(buffer.AsMemory(), dlCts.Token).ConfigureAwait(false);
                        if (read == 0) break;

                        if (received + read > manifest.AssetSize)
                            throw new InputError("安装包实际大小超过签名清单声明，已终止。");

                        hasher.AppendData(buffer, 0, read);
                        await fs.WriteAsync(buffer.AsMemory(0, read), dlCts.Token).ConfigureAwait(false);
                        received += read;

                        if (received - lastReported >= 128 * 1024 || received == manifest.AssetSize)
                        {
                            lastReported = received;
                            progress?.Report(new UpdateProgress("downloading", received, manifest.AssetSize, $"正在从 {source.Label} 下载更新包..."));
                        }
                    }
                    await fs.FlushAsync(dlCts.Token).ConfigureAwait(false);
                }

                if (received != manifest.AssetSize)
                    throw new InputError("安装包下载不完整或体积与签名清单不符。");

                string actualHash = Convert.ToHexStringLower(hasher.GetHashAndReset());
                if (!CryptographicOperations.FixedTimeEquals(
                        Encoding.ASCII.GetBytes(actualHash),
                        Encoding.ASCII.GetBytes(manifest.AssetSha256)))
                    throw new InputError("安装包 SHA-256 校验失败，已拒绝。");

                return source.Label;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (InputError ex)
            {
                lastInputError = ex;
                if (i == candidates.Count - 1)
                    throw;
            }
            catch (Exception)
            {
                if (i == candidates.Count - 1)
                    throw new InputError("下载更新包失败，请检查网络连接后重试。");
            }
        }

        throw lastInputError ?? new InputError("下载更新包失败。");
    }

    static string ExtractZipSafely(string zipPath, string extractedRoot, string expectedVersion)
    {
        Directory.CreateDirectory(extractedRoot);
        string extractedFull = Path.GetFullPath(extractedRoot);
        string extractedPrefix = EnsureTrailingSeparator(extractedFull);
        string expectedTopFolder = $"Xingzhou-Connect-{expectedVersion}";
        string expectedTopPrefix = expectedTopFolder + "/";

        using var archive = ZipFile.OpenRead(zipPath);
        if (archive.Entries.Count == 0 || archive.Entries.Count > MaxZipEntries)
            throw new InputError("安装包条目数量异常，已拒绝解压。");

        long totalUncompressed = 0;
        var seenEntries = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        byte[] buf = new byte[64 * 1024];

        foreach (var entry in archive.Entries)
        {
            // Reject Unix symlinks (S_IFLNK = 0120000 = 0xA000) and Windows reparse points.
            int unixMode = (entry.ExternalAttributes >> 16) & 0xFFFF;
            if ((unixMode & 0xF000) == 0xA000 || (entry.ExternalAttributes & (int)FileAttributes.ReparsePoint) != 0)
                throw new InputError("安装包包含不受支持的符号链接，已拒绝。");

            string rawName = entry.FullName;
            if (string.IsNullOrEmpty(rawName) ||
                rawName.Contains('\\') ||
                rawName.Contains('\0') ||
                rawName.StartsWith('/') ||
                !rawName.StartsWith(expectedTopPrefix, StringComparison.Ordinal))
                throw new InputError("安装包目录结构不符合预期，已拒绝。");

            bool isDirectory = rawName.EndsWith('/');
            string trimmed = isDirectory ? rawName.TrimEnd('/') : rawName;
            string[] segments = trimmed.Split('/');
            if (segments.Length == 0 || !string.Equals(segments[0], expectedTopFolder, StringComparison.Ordinal))
                throw new InputError("安装包根目录名称异常，已拒绝。");

            foreach (string seg in segments)
            {
                ValidateSafePathSegment(seg);
            }

            if (isDirectory)
                continue;

            if (!seenEntries.Add(rawName))
                throw new InputError("安装包包含重复文件条目，已拒绝。");

            string destPath = Path.GetFullPath(Path.Combine(extractedFull, rawName.Replace('/', Path.DirectorySeparatorChar)));
            if (!destPath.StartsWith(extractedPrefix, StringComparison.OrdinalIgnoreCase))
                throw new InputError("检测到非法解压路径，已拒绝。");

            string? destDir = Path.GetDirectoryName(destPath);
            if (string.IsNullOrEmpty(destDir) ||
                (!destDir.Equals(extractedFull, StringComparison.OrdinalIgnoreCase) &&
                 !destDir.StartsWith(extractedPrefix, StringComparison.OrdinalIgnoreCase)))
                throw new InputError("检测到非法解压目录，已拒绝。");

            Directory.CreateDirectory(destDir);

            using var entryStream = entry.Open();
            using var outStream = new FileStream(destPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            while (true)
            {
                int read = entryStream.Read(buf, 0, buf.Length);
                if (read == 0) break;
                totalUncompressed += read;
                if (totalUncompressed > MaxTotalUncompressedBytes)
                    throw new InputError("安装包解压后体积超出安全上限。");
                outStream.Write(buf, 0, read);
            }
            outStream.Flush(true);
        }

        string packageDir = Path.Combine(extractedFull, expectedTopFolder);
        if (!Directory.Exists(packageDir))
            throw new InputError("安装包缺少顶层发行目录。");
        return packageDir;
    }

    static void ValidateSafePathSegment(string seg)
    {
        if (string.IsNullOrEmpty(seg) || seg is "." or "..")
            throw new InputError("检测到非法相对路径段，已拒绝。");
        if (seg.Contains(':') || seg.EndsWith(' ') || seg.EndsWith('.'))
            throw new InputError("文件名包含不允许的字符。");
        if (seg.Any(char.IsControl) || seg.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
            throw new InputError("文件名包含非法字符。");
        string stem = Path.GetFileNameWithoutExtension(seg);
        if (WindowsReservedNames.Contains(stem))
            throw new InputError("文件名包含保留设备名，已拒绝。");
    }

    static Dictionary<string, string> VerifyDirectorySha256Sums(string packageDir, bool allowExtraFiles)
    {
        string fullRoot = ValidateLocalDirectoryPath(packageDir, mustExist: true);
        string rootPrefix = EnsureTrailingSeparator(fullRoot);
        string sumsPath = Path.Combine(fullRoot, "SHA256SUMS");
        if (!File.Exists(sumsPath))
            throw new InputError("安装包缺少 SHA256SUMS 校验清单。");

        Storage.NoLink(sumsPath);
        var sumInfo = new FileInfo(sumsPath);
        if (sumInfo.Length is <= 0 or > MaxManifestBytes)
            throw new InputError("SHA256SUMS 文件体积异常。");

        string[] lines = File.ReadAllLines(sumsPath, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true));
        var expected = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        foreach (string rawLine in lines)
        {
            if (string.IsNullOrEmpty(rawLine))
                continue;
            if (rawLine.Length < 67 || rawLine[64] != ' ' || rawLine[65] != ' ')
                throw new InputError("SHA256SUMS 格式无效。");

            string hex = rawLine[..64];
            string rel = rawLine[66..];
            if (!Hex64LowerRx.IsMatch(hex))
                throw new InputError("SHA256SUMS 包含非法摘要。");
            if (string.IsNullOrEmpty(rel) ||
                rel.Contains('\\') ||
                rel.StartsWith('/') ||
                rel.EndsWith('/') ||
                string.Equals(rel, "SHA256SUMS", StringComparison.OrdinalIgnoreCase))
                throw new InputError("SHA256SUMS 包含非法相对路径。");

            foreach (string seg in rel.Split('/'))
                ValidateSafePathSegment(seg);

            if (!expected.TryAdd(rel, hex))
                throw new InputError("SHA256SUMS 包含重复文件项。");

            string fullFile = Path.GetFullPath(Path.Combine(fullRoot, rel.Replace('/', Path.DirectorySeparatorChar)));
            if (!fullFile.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase))
                throw new InputError("SHA256SUMS 路径越界。");

            VerifyIntermediateNoLink(fullRoot, fullFile);
            if (!File.Exists(fullFile))
                throw new InputError($"安装包缺少文件：{rel}");
            Storage.NoLink(fullFile);

            using var fs = new FileStream(fullFile, FileMode.Open, FileAccess.Read, FileShare.Read);
            string actual = Convert.ToHexStringLower(SHA256.HashData(fs));
            if (!string.Equals(actual, hex, StringComparison.Ordinal))
                throw new InputError($"文件哈希校验失败：{rel}");
        }

        if (expected.Count == 0 || !expected.ContainsKey("Xingzhou.Connect.exe"))
            throw new InputError("SHA256SUMS 缺少主程序条目。");

        if (!allowExtraFiles)
        {
            foreach (string diskFile in Directory.EnumerateFiles(fullRoot, "*", SearchOption.AllDirectories))
            {
                Storage.NoLink(diskFile);
                string rel = Path.GetRelativePath(fullRoot, diskFile).Replace('\\', '/');
                if (string.Equals(rel, "SHA256SUMS", StringComparison.OrdinalIgnoreCase))
                    continue;
                if (!expected.ContainsKey(rel))
                    throw new InputError($"安装包包含未签名核验的多余文件：{rel}");
            }
        }

        return expected;
    }

    static async Task<bool> RunVerifyPackagesAsync(string stagedExePath, CancellationToken ct)
    {
        if (!File.Exists(stagedExePath))
            return false;
        Storage.NoLink(stagedExePath);

        var psi = new ProcessStartInfo
        {
            FileName = stagedExePath,
            WorkingDirectory = Path.GetDirectoryName(stagedExePath)!,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        psi.ArgumentList.Add("--verify-packages");

        using var proc = Process.Start(psi);
        if (proc == null)
            return false;

        Task<string> outDrain = proc.StandardOutput.ReadToEndAsync(CancellationToken.None);
        Task<string> errDrain = proc.StandardError.ReadToEndAsync(CancellationToken.None);

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(SelfCheckTimeout);

        try
        {
            await proc.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
            try { await Task.WhenAll(outDrain, errDrain).WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch { }
            return proc.ExitCode == 0;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            try { proc.Kill(entireProcessTree: true); } catch { }
            throw;
        }
        catch
        {
            try { proc.Kill(entireProcessTree: true); } catch { }
            return false;
        }
    }

    public static bool CanWriteDirectory(string directory)
    {
        try
        {
            string full = ValidateLocalDirectoryPath(directory, mustExist: true);
            string probe = Path.Combine(full, $".xz-write-probe-{Guid.NewGuid():N}");
            try
            {
                using (new FileStream(probe, FileMode.CreateNew, FileAccess.Write, FileShare.None, 64, FileOptions.DeleteOnClose))
                {
                }
                return true;
            }
            finally
            {
                if (File.Exists(probe))
                {
                    try { File.Delete(probe); } catch { }
                }
            }
        }
        catch
        {
            return false;
        }
    }

    public static int ApplyStagedUpdate(
        int parentPid,
        string stagedPackageDir,
        string targetInstallDir,
        bool launchUpdated = true)
    {
        string cleanStaged;
        string cleanTarget;
        Dictionary<string, string> stagedSums;

        try
        {
            cleanStaged = ValidateLocalDirectoryPath(stagedPackageDir, mustExist: true);
            cleanTarget = ValidateLocalDirectoryPath(targetInstallDir, mustExist: true);

            string stagedPrefix = EnsureTrailingSeparator(cleanStaged);
            string targetPrefix = EnsureTrailingSeparator(cleanTarget);
            if (cleanStaged.Equals(cleanTarget, StringComparison.OrdinalIgnoreCase) ||
                cleanStaged.StartsWith(targetPrefix, StringComparison.OrdinalIgnoreCase) ||
                cleanTarget.StartsWith(stagedPrefix, StringComparison.OrdinalIgnoreCase))
                return 9;

            // Re-verify 100% of staged files BEFORE touching targetInstallDir.
            stagedSums = VerifyDirectorySha256Sums(cleanStaged, allowExtraFiles: false);
        }
        catch
        {
            return 9;
        }

        if (parentPid > 0)
        {
            if (parentPid == Environment.ProcessId)
                return 9;
            try
            {
                using var parent = Process.GetProcessById(parentPid);
                if (!parent.WaitForExit(20_000))
                    return 9;
            }
            catch (ArgumentException) { }
            catch (InvalidOperationException) { }
            catch
            {
                return 9;
            }
        }

        string nonce = Guid.NewGuid().ToString("N")[..12];
        string backupDir = Path.Combine(cleanTarget, ".update-backup-" + nonce);
        var backedUp = new List<string>();
        var written = new List<string>();
        var createdDirs = new List<string>();

        var filesToSwap = new List<string>(stagedSums.Count + 1);
        filesToSwap.AddRange(stagedSums.Keys);
        filesToSwap.Add("SHA256SUMS");

        try
        {
            Directory.CreateDirectory(backupDir);

            // 1. Move existing release files from targetInstallDir into backupDir.
            foreach (string rel in filesToSwap)
            {
                string nativeRel = rel.Replace('/', Path.DirectorySeparatorChar);
                string targetFile = Path.Combine(cleanTarget, nativeRel);
                VerifyIntermediateNoLink(cleanTarget, targetFile);

                if (File.Exists(targetFile))
                {
                    Storage.NoLink(targetFile);
                    string bakFile = Path.Combine(backupDir, nativeRel);
                    Directory.CreateDirectory(Path.GetDirectoryName(bakFile)!);
                    MoveFileWithRetry(targetFile, bakFile, overwrite: true, timeoutMs: 5000);
                    backedUp.Add(rel);
                }
            }

            // 2. Copy all verified staged files into targetInstallDir.
            foreach (string rel in filesToSwap)
            {
                string nativeRel = rel.Replace('/', Path.DirectorySeparatorChar);
                string srcFile = Path.Combine(cleanStaged, nativeRel);
                string destFile = Path.Combine(cleanTarget, nativeRel);

                EnsureParentDirectoriesRecorded(cleanTarget, Path.GetDirectoryName(destFile)!, createdDirs);
                written.Add(rel);
                File.Copy(srcFile, destFile, overwrite: false);
            }

            // 3. Re-verify EVERY hash in targetInstallDir\SHA256SUMS.
            var appliedSums = VerifyDirectorySha256Sums(cleanTarget, allowExtraFiles: true);
            if (appliedSums.Count != stagedSums.Count)
                throw new InputError("更新后校验条目数不匹配。");
            foreach (var (rel, expectedHash) in stagedSums)
            {
                if (!appliedSums.TryGetValue(rel, out string? appliedHash) ||
                    !string.Equals(appliedHash, expectedHash, StringComparison.Ordinal))
                    throw new InputError($"更新后文件哈希不一致：{rel}");
            }
        }
        catch
        {
            // Transactional rollback: remove partially written release files and restore every backed-up file.
            for (int i = written.Count - 1; i >= 0; i--)
            {
                string p = Path.Combine(cleanTarget, written[i].Replace('/', Path.DirectorySeparatorChar));
                if (File.Exists(p))
                    DeleteFileWithRetry(p, timeoutMs: 2000);
            }

            for (int i = backedUp.Count - 1; i >= 0; i--)
            {
                string nativeRel = backedUp[i].Replace('/', Path.DirectorySeparatorChar);
                string bakFile = Path.Combine(backupDir, nativeRel);
                string targetFile = Path.Combine(cleanTarget, nativeRel);
                try
                {
                    if (File.Exists(bakFile))
                    {
                        Directory.CreateDirectory(Path.GetDirectoryName(targetFile)!);
                        MoveFileWithRetry(bakFile, targetFile, overwrite: true, timeoutMs: 3000);
                    }
                }
                catch { }
            }

            for (int i = createdDirs.Count - 1; i >= 0; i--)
            {
                try
                {
                    if (Directory.Exists(createdDirs[i]) && !Directory.EnumerateFileSystemEntries(createdDirs[i]).Any())
                        Directory.Delete(createdDirs[i], false);
                }
                catch { }
            }

            DeleteEmptySubtree(backupDir);

            if (launchUpdated)
                TryLaunchExe(Path.Combine(cleanTarget, "Xingzhou.Connect.exe"), cleanTarget, []);

            return 9;
        }

        if (launchUpdated)
        {
            string? stagingRoot = ResolveStagingRootFromPackageDir(cleanStaged);
            var launchArgs = new List<string>(3) { "--post-update", backupDir };
            if (!string.IsNullOrEmpty(stagingRoot))
                launchArgs.Add(stagingRoot);
            TryLaunchExe(Path.Combine(cleanTarget, "Xingzhou.Connect.exe"), cleanTarget, launchArgs);
        }

        return 0;
    }

    public static void CleanupAfterUpdate(Storage storage, string? backupDir, string? stagingRoot)
    {
        ArgumentNullException.ThrowIfNull(storage);

        if (!string.IsNullOrWhiteSpace(backupDir))
        {
            try
            {
                string trimmed = backupDir.Trim().TrimEnd('\\', '/');
                string full = ValidateLocalDirectoryPath(trimmed, mustExist: true);
                string name = Path.GetFileName(full);
                if (name.StartsWith(".update-backup-", StringComparison.Ordinal) &&
                    name.Length > ".update-backup-".Length)
                {
                    SafeDeleteTree(full);
                }
            }
            catch { }
        }

        if (!string.IsNullOrWhiteSpace(stagingRoot))
        {
            try
            {
                string updatesDir = Path.GetFullPath(storage.UpdatesFolder);
                string updatesPrefix = EnsureTrailingSeparator(updatesDir);
                string trimmed = stagingRoot.Trim().TrimEnd('\\', '/');
                string full = ValidateLocalDirectoryPath(trimmed, mustExist: true);
                string name = Path.GetFileName(full);
                if (full.StartsWith(updatesPrefix, StringComparison.OrdinalIgnoreCase) &&
                    name.StartsWith("staging-", StringComparison.Ordinal) &&
                    name.Length > "staging-".Length)
                {
                    SafeDeleteTree(full);
                }
            }
            catch { }
        }
    }

    static string? ResolveStagingRootFromPackageDir(string packageDir)
    {
        try
        {
            var pkgInfo = new DirectoryInfo(packageDir);
            if (pkgInfo.Parent?.Name.Equals("extracted", StringComparison.OrdinalIgnoreCase) == true &&
                pkgInfo.Parent.Parent is { } rootInfo &&
                rootInfo.Name.StartsWith("staging-", StringComparison.Ordinal))
            {
                return rootInfo.FullName;
            }
        }
        catch { }
        return null;
    }

    static void TryLaunchExe(string exePath, string workingDir, IReadOnlyList<string> args)
    {
        try
        {
            if (!File.Exists(exePath)) return;
            Storage.NoLink(exePath);
            var psi = new ProcessStartInfo
            {
                FileName = exePath,
                WorkingDirectory = workingDir,
                UseShellExecute = false
            };
            foreach (string arg in args)
                psi.ArgumentList.Add(arg);
            Process.Start(psi);
        }
        catch { }
    }

    static void EnsureParentDirectoriesRecorded(string rootDir, string targetParent, List<string> createdDirs)
    {
        string fullRoot = Path.GetFullPath(rootDir);
        string fullParent = Path.GetFullPath(targetParent);
        if (fullParent.Equals(fullRoot, StringComparison.OrdinalIgnoreCase))
            return;

        var missing = new Stack<string>();
        string? cursor = fullParent;
        while (!string.IsNullOrEmpty(cursor) && !cursor.Equals(fullRoot, StringComparison.OrdinalIgnoreCase))
        {
            if (Directory.Exists(cursor))
            {
                Storage.NoLink(cursor);
                break;
            }
            missing.Push(cursor);
            cursor = Path.GetDirectoryName(cursor);
        }

        while (missing.Count > 0)
        {
            string dir = missing.Pop();
            Directory.CreateDirectory(dir);
            createdDirs.Add(dir);
        }
    }

    static void MoveFileWithRetry(string sourcePath, string destPath, bool overwrite, int timeoutMs)
    {
        var sw = Stopwatch.StartNew();
        while (true)
        {
            try
            {
                File.Move(sourcePath, destPath, overwrite);
                return;
            }
            catch (Exception ex) when ((ex is IOException or UnauthorizedAccessException) && sw.ElapsedMilliseconds < timeoutMs)
            {
                Thread.Sleep(100);
            }
        }
    }

    static void DeleteFileWithRetry(string path, int timeoutMs)
    {
        var sw = Stopwatch.StartNew();
        while (true)
        {
            try
            {
                if (!File.Exists(path)) return;
                Storage.NoLink(path);
                File.SetAttributes(path, FileAttributes.Normal);
                File.Delete(path);
                return;
            }
            catch (Exception ex) when ((ex is IOException or UnauthorizedAccessException) && sw.ElapsedMilliseconds < timeoutMs)
            {
                Thread.Sleep(80);
            }
            catch
            {
                return;
            }
        }
    }

    static void DeleteEmptySubtree(string dir)
    {
        try
        {
            if (!Directory.Exists(dir)) return;
            Storage.NoLink(dir);
            foreach (string sub in Directory.EnumerateDirectories(dir))
                DeleteEmptySubtree(sub);
            if (!Directory.EnumerateFileSystemEntries(dir).Any())
                Directory.Delete(dir, false);
        }
        catch { }
    }

    static void CleanupStaleStagingFolders(string updatesRoot)
    {
        try
        {
            if (!Directory.Exists(updatesRoot)) return;
            Storage.NoLink(updatesRoot);
            foreach (string sub in Directory.EnumerateDirectories(updatesRoot, "staging-*"))
            {
                SafeDeleteTree(sub);
            }
        }
        catch { }
    }

    static void SafeDeleteTree(string dir)
    {
        try
        {
            if (!Directory.Exists(dir)) return;
            Storage.NoLink(dir);
            foreach (string file in Directory.EnumerateFiles(dir))
            {
                try
                {
                    Storage.NoLink(file);
                    File.SetAttributes(file, FileAttributes.Normal);
                    File.Delete(file);
                }
                catch { }
            }
            foreach (string sub in Directory.EnumerateDirectories(dir))
            {
                SafeDeleteTree(sub);
            }
            Directory.Delete(dir, false);
        }
        catch { }
    }

    static string ValidateLocalDirectoryPath(string path, bool mustExist)
    {
        if (string.IsNullOrWhiteSpace(path))
            throw new InputError("目录路径不能为空。");

        string full = Path.GetFullPath(path.Trim().TrimEnd('\\', '/'));
        if (full.Length == 2 && full[1] == ':')
            full += "\\";

        if (!LocalWinPathRx.IsMatch(full) || full[2..].Contains(':'))
            throw new InputError("仅支持本机磁盘目录。");

        if (new DriveInfo(full[..3]).DriveType == DriveType.Network)
            throw new InputError("不支持网络共享目录。");

        if (mustExist && !Directory.Exists(full))
            throw new InputError("目标目录不存在。");

        for (string? d = full; !string.IsNullOrEmpty(d); d = Path.GetDirectoryName(d))
        {
            if (Directory.Exists(d))
                Storage.NoLink(d);
        }

        return full;
    }

    static void VerifyIntermediateNoLink(string rootDir, string childPath)
    {
        string fullRoot = Path.GetFullPath(rootDir);
        string? cursor = Path.GetDirectoryName(Path.GetFullPath(childPath));
        while (!string.IsNullOrEmpty(cursor) &&
               !cursor.Equals(fullRoot, StringComparison.OrdinalIgnoreCase) &&
               cursor.Length > fullRoot.Length)
        {
            if (Directory.Exists(cursor))
                Storage.NoLink(cursor);
            cursor = Path.GetDirectoryName(cursor);
        }
    }

    static string EnsureTrailingSeparator(string path) =>
        path.EndsWith(Path.DirectorySeparatorChar) ? path : path + Path.DirectorySeparatorChar;
}
