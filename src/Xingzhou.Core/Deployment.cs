using System.Reflection;

namespace Xingzhou;

public sealed record ServerState
{
    public string State { get; init; } = "";
    public string ID { get; init; } = "";
    public string Stamp { get; init; } = "";
    public string Mode { get; init; } = "";
    public string Host { get; init; } = "";
    public string Source { get; init; } = "";
    public string Version { get; init; } = "";
    public string SHA256 { get; init; } = "";
    public string Previous { get; init; } = "";
    public string PreviousHash { get; init; } = "";
    public int Port { get; init; }
    public int PID { get; init; }
    public bool Active { get; init; }
    public bool Enabled { get; init; }
    public bool CanClaim { get; init; }
    public bool Recoverable { get; init; }
    public string SNI { get; init; } = "";
    public string CertSHA256 { get; init; } = "";
    public string WanDev { get; init; } = "";
    public bool BbrEnabled { get; init; }
    public bool SupportsMembers { get; init; }
    public int ActiveMembers { get; init; }
    public int MaxMembers { get; init; }
    public bool SupportsSubscriptions { get; init; }
    public string RealityPublicKey { get; init; } = "";
    public string RealityShortID { get; init; } = "";
    public bool SupportsReality { get; init; }
    public override string ToString() => State;
    [JsonIgnore] public bool Running => State == "ready" && Active && Enabled && PID > 1;
    [JsonIgnore] public bool IsReality => !string.IsNullOrWhiteSpace(RealityPublicKey);
    public void Validate(DeployTarget target, string source)
    {
        static bool HexLower(string? s, int n) => s != null && s.Length == n && s.All(ch => char.IsAsciiHexDigitLower(ch));
        static bool HexUpper(string? s, int n) => s != null && s.Length == n && s.All(ch => ch is (>= '0' and <= '9') or (>= 'A' and <= 'F'));
        static bool Release(string? s) => s != null && Regex.IsMatch(s, @"\A[0-9][A-Za-z0-9.-]{0,47}\z");
        if (this == new ServerState { State = "absent" }) return;
        if (target.Mode == "tls")
        {
            if (Host != target.Host || Source != "")
                throw new InputError("服务器已有其他节点或来源限制不同。请核对原地址和网卡。");
            if (Mode != "tls")
                throw new InputError("服务器回复的协议或端口无效。");
            if (Port != target.Port)
            {
                if (Port is >= 1 and <= 65535 && Port != 22 && DeployTarget.IsValidTlsSni(SNI))
                    throw new InputError($"已有 AnyTLS 服务监听 TCP 端口 {Port}（SNI: {SNI}）。请将 TCP 端口改为 {Port} 后重新检查。");
                throw new InputError("服务器回复的协议或端口无效。");
            }
            if (!DeployTarget.IsValidTlsSni(SNI) || !DeployTarget.IsValidWanDev(WanDev))
                throw new InputError("服务器记录不完整，未继续操作。");
            if (State == "planned")
            {
                if (Release(Version) && SNI == target.EffectiveSni &&
                    ActiveMembers == 0 && MaxMembers is 0 or Deployment.MaxTlsMembers &&
                    this == new ServerState
                    {
                        State = "planned", Mode = "tls", Host = Host, Port = Port,
                        SNI = SNI, WanDev = WanDev, Version = Version, BbrEnabled = BbrEnabled,
                        SupportsMembers = SupportsMembers, MaxMembers = MaxMembers,
                        SupportsSubscriptions = SupportsSubscriptions,
                        SupportsReality = SupportsReality
                    })
                    return;
                throw new InputError("服务器记录不完整，未继续操作。");
            }
            bool credValid = IsReality
                ? (RealityPublicKey == RealityPublicKey.Trim() &&
                   Validation.IsRealityPublicKey(RealityPublicKey) &&
                   RealityShortID == RealityShortID.Trim() &&
                   Validation.IsRealityShortId(RealityShortID) &&
                   Validation.IsPublicRealitySni(SNI) &&
                   (CertSHA256 == "" || HexUpper(CertSHA256, 64)))
                : (RealityPublicKey == "" &&
                   RealityShortID == "" &&
                   HexUpper(CertSHA256, 64));
            if (State is not ("ready" or "stopped" or "recovery") ||
               (State == "ready") != (Active && Enabled && !Recoverable) || (Active ? PID <= 1 : PID != 0) ||
               !HexLower(ID, 32) || !HexLower(Stamp, 32) || !HexLower(SHA256, 64) || !Release(Version) || Recoverable != (State == "recovery") ||
               !credValid ||
               ActiveMembers < 0 || MaxMembers is not (0 or Deployment.MaxTlsMembers) ||
               (SupportsMembers ? (MaxMembers != Deployment.MaxTlsMembers || ActiveMembers > MaxMembers) : (ActiveMembers != 0 || MaxMembers != 0)) ||
               (Previous != "" || PreviousHash != "") && (!Release(Previous) || !HexLower(PreviousHash, 64) || PreviousHash == SHA256))
                throw new InputError("服务器记录不完整，未继续操作。");
            return;
        }
        if (Host != target.Host || Source != source)
            throw new InputError("服务器已有其他节点或来源限制不同。请核对原地址和网卡。");
        if (Mode != target.Mode || Port != target.Port)
        {
            if (Mode is "wg" or "awg" && Port is >= 1024 and <= 65535)
                throw new InputError($"已有服务使用 {(Mode == "wg" ? "WireGuard" : "AmneziaWG")}，UDP 端口 {Port}。请选用该协议和端口后重新检查。");
            throw new InputError("服务器回复的协议或端口无效。");
        }
        if (State == "planned" && Release(Version) &&
            this == new ServerState { State = "planned", Version = Version, Mode = Mode, Host = Host, Source = Source, Port = Port }) return;
        if (State is not ("ready" or "stopped" or "recovery") ||
           (State == "ready") != (Active && Enabled && !Recoverable) || (Active ? PID <= 1 : PID != 0) ||
           !HexLower(ID, 32) || !HexLower(Stamp, 32) || !HexLower(SHA256, 64) || !Release(Version) || Recoverable != (State == "recovery") ||
           SNI != "" || CertSHA256 != "" || WanDev != "" || BbrEnabled ||
           SupportsMembers || ActiveMembers != 0 || MaxMembers != 0 || SupportsSubscriptions ||
           RealityPublicKey != "" || RealityShortID != "" || SupportsReality ||
           (Previous != "" || PreviousHash != "") && (!Release(Previous) || !HexLower(PreviousHash, 64) || PreviousHash == SHA256))
            throw new InputError("服务器记录不完整，未继续操作。");
    }
}
public sealed record TlsMemberRecord(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("label")] string Label,
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("is_owner")] bool IsOwner,
    [property: JsonPropertyName("created_utc")] string CreatedUtc,
    [property: JsonPropertyName("revoked_utc")] string RevokedUtc,
    [property: JsonPropertyName("active_sessions")] int ActiveSessions,
    [property: JsonPropertyName("last_seen_utc")] string LastSeenUtc,
    [property: JsonPropertyName("rx_bytes")] long RxBytes,
    [property: JsonPropertyName("tx_bytes")] long TxBytes,
    [property: JsonPropertyName("has_subscription")] bool HasSubscription = false)
{
    [JsonIgnore] public bool IsActive => Status == "active";
    [JsonIgnore] public bool IsRevoked => Status == "revoked";
}

public sealed record TlsMemberListResult(
    [property: JsonPropertyName("stamp")] string Stamp,
    [property: JsonPropertyName("max_members")] int MaxMembers,
    [property: JsonPropertyName("live_stats")] bool LiveStats,
    [property: JsonPropertyName("members")] TlsMemberRecord[] Members);

public sealed record IssuedTlsMemberResult(
    [property: JsonPropertyName("stamp")] string Stamp,
    [property: JsonPropertyName("hot_reloaded")] bool HotReloaded,
    [property: JsonPropertyName("member")] TlsMemberRecord Member,
    [property: JsonPropertyName("client_json")] string ClientJson,
    [property: JsonPropertyName("share_uri")] string ShareUri = "",
    [property: JsonPropertyName("sub_uri")] string SubUri = "")
{
    public override string ToString() => $"IssuedTlsMember({Member.Id}, {Member.Label}, HotReloaded={HotReloaded})";
}

public sealed record RotatedTlsMemberSubResult(
    [property: JsonPropertyName("stamp")] string Stamp,
    [property: JsonPropertyName("hot_reloaded")] bool HotReloaded,
    [property: JsonPropertyName("member")] TlsMemberRecord Member,
    [property: JsonPropertyName("sub_uri")] string SubUri)
{
    public override string ToString() => $"RotatedTlsMemberSub({Member.Id}, {Member.Label}, HotReloaded={HotReloaded})";
}

public sealed record RevokedTlsMemberResult(
    [property: JsonPropertyName("stamp")] string Stamp,
    [property: JsonPropertyName("member_id")] string MemberId,
    [property: JsonPropertyName("hot_reloaded")] bool HotReloaded,
    [property: JsonPropertyName("dropped_connections")] int DroppedConnections);

public sealed record PrunedTlsMemberResult(
    [property: JsonPropertyName("stamp")] string Stamp,
    [property: JsonPropertyName("member_id")] string MemberId);

public sealed record DeploymentPlan(DeployTarget Target, string Name, string Architecture, string ImageHash, ServerState Remote)
{
    public bool CanInstall => Remote.State == "planned";
    public bool CanUpgrade => Remote.Running && !Remote.CanClaim && Remote.SHA256 != ImageHash && Remote.PreviousHash != ImageHash;
    public bool CanRollback => Remote.Recoverable || Remote.PreviousHash != "";
    public bool CanEnableReality => Target.Mode == "tls" && Remote.Running && !Remote.CanClaim && !Remote.IsReality;
    public override string ToString() => Name + " · " + Architecture + " · " + Remote.State;
}

public sealed class Deployment
{
    public const int MaxTlsMembers = 16;
    static readonly Regex MemberIdRx = new(@"\Am_[0-9a-f]{12}\z", RegexOptions.Compiled);
    static readonly Regex StampRx = new(@"\A[0-9a-f]{32}\z", RegexOptions.Compiled);
    static readonly JsonDocumentOptions StrictMemberJsonOptions = new()
    {
        MaxDepth = 16,
        CommentHandling = JsonCommentHandling.Disallow,
        AllowTrailingCommas = false
    };

    public static string NormalizeMemberLabel(string? raw)
    {
        if (raw == null || raw.Any(char.IsControl))
            throw new InputError("成员备注格式无效（请使用 1–40 个可见字符，勿含换行或控制符）。");
        string trimmed = raw.Trim();
        if (trimmed.Length is < 1 or > 40 || trimmed.EnumerateRunes().Count() > 40)
            throw new InputError("成员备注格式无效（请使用 1–40 个可见字符，勿含换行或控制符）。");
        return trimmed;
    }

    public static string EncodeMemberLabelBase64Url(string label)
    {
        string normalized = NormalizeMemberLabel(label);
        byte[] utf8 = new UTF8Encoding(false).GetBytes(normalized);
        try
        {
            return Convert.ToBase64String(utf8).Replace('+', '-').Replace('/', '_').TrimEnd('=');
        }
        finally
        {
            CryptographicOperations.ZeroMemory(utf8);
        }
    }

    public static bool IsValidMemberId(string? id) => id != null && MemberIdRx.IsMatch(id);

    public static bool SupportsTlsSubscriptions(ServerState? remote)
    {
        if (remote == null || remote.Mode != "tls") return false;
        if (remote.SupportsSubscriptions) return true;
        if (string.IsNullOrWhiteSpace(remote.Version)) return false;
        try { return Updater.CompareSemVer(remote.Version, "0.8.0") >= 0; }
        catch (InputError) { return false; }
    }

    readonly Storage storage;
    readonly Components parts;
    readonly Func<string, Stream> imageSource;
    readonly Func<DeployTarget, IRemoteServerLink> linkFactory;
    readonly Func<Node, CancellationToken, Task>? nodeChecker;

    public Deployment(Storage storage, Components parts, Func<string, Stream> imageSource)
        : this(storage, parts, imageSource, t => new ServerLink(t), null) { }

    internal Deployment(
        Storage storage,
        Components parts,
        Func<string, Stream> imageSource,
        Func<DeployTarget, IRemoteServerLink> linkFactory,
        Func<Node, CancellationToken, Task>? nodeChecker = null)
    {
        this.storage = storage;
        this.parts = parts;
        this.imageSource = imageSource;
        this.linkFactory = linkFactory;
        this.nodeChecker = nodeChecker;
    }

    // R11: Built-in server gateway only forwards public destinations; warn when private DNS is configured.
    public static string? CheckDnsCompatibility(Node node) => Validation.PrivateDnsGatewayWarning(node);

    public static Stream Embedded(Assembly asm, string arch) =>
        asm.GetManifestResourceStream("server.xz-server-linux-" + arch) ?? throw new InputError("缺少内置服务器程序，请使用完整版本。");
    public static byte[] ReadImage(Stream source, string arch)
    {
        using (source)
        {
            if (arch is not ("arm64" or "amd64") || source.Length is < 1048576 or > 67108864) throw new InputError("服务端镜像长度异常。");
            byte[] image = new byte[(int)source.Length];
            source.ReadExactly(image);
            if (!image.AsSpan(0, 6).SequenceEqual(new byte[] { 127, 69, 76, 70, 2, 1 }) || BitConverter.ToUInt16(image, 18) != (arch == "arm64" ? 183 : 62))
                throw new InputError("服务端镜像架构不匹配。");
            return image;
        }
    }
    static bool IsTls(DeployTarget target) => target.Mode == "tls";
    static string[] StatusArgs(DeployTarget target) => IsTls(target) ? ["status-tls"] : ["status"];
    static string[] InstallArgs(string operation, IRemoteServerLink link)
    {
        var target = link.Target;
        string[] a = [operation, "--mode", target.Mode, "--host", target.Host, "--port", target.Port.ToString(CultureInfo.InvariantCulture)];
        return link.Local == "" ? a : [.. a, "--lan-source", link.Local];
    }
    static string[] PlanArgs(IRemoteServerLink link)
    {
        var t = link.Target;
        return IsTls(t)
            ? ["plan-tls", "--host", t.Host, "--port", t.Port.ToString(CultureInfo.InvariantCulture), "--sni", t.EffectiveSni, "--wan-dev", t.EffectiveWanDev]
            : InstallArgs("plan", link);
    }
    static string[] InstallCmdArgs(IRemoteServerLink link)
    {
        var t = link.Target;
        return IsTls(t)
            ? ["install-tls", "--host", t.Host, "--port", t.Port.ToString(CultureInfo.InvariantCulture), "--sni", t.EffectiveSni, "--wan-dev", t.EffectiveWanDev]
            : InstallArgs("install", link);
    }
    static string[] OpArgs(DeployTarget target, string operation, string stamp) =>
        IsTls(target) ? [operation + "-tls", "--expect", stamp] : [operation, "--expect", stamp];
    static string[] ClaimArgs(DeployTarget target, string stamp) =>
        IsTls(target) ? ["claim-tls", "--expect", stamp] : ["claim", "--expect", stamp];
    static string[] AckArgs(DeployTarget target, string stamp, string receipt) =>
        IsTls(target) ? ["ack-tls", "--expect", stamp, "--receipt", receipt] : ["ack", "--expect", stamp, "--receipt", receipt];

    static async Task<ServerState> Execute(IRemoteServerLink link, byte[] image, string[] args, CancellationToken ct)
    {
        var body = await link.Invoke(image, args, ct);
        try
        {
            var r = JsonSerializer.Deserialize<ServerState>(body) ?? throw new InputError("远端未返回可验证状态。");
            r.Validate(link.Target, link.Local);
            return r;
        }
        finally { CryptographicOperations.ZeroMemory(body); }
    }
    public async Task<DeploymentPlan> Inspect(DeployTarget target, IProgress<string>? progress = null, CancellationToken ct = default)
    {
        var link = linkFactory(target);
        progress?.Report("核对 SSH 主机和系统架构…");
        var (name, arch) = await link.Identify(ct);
        byte[] image = ReadImage(imageSource(arch), arch);
        string hash = Convert.ToHexStringLower(SHA256.HashData(image));
        progress?.Report("核对现有服务、端口和文件归属…");
        var server = await Execute(link, image, StatusArgs(target), ct);
        if (server.State == "absent")
        {
            server = await Execute(link, image, PlanArgs(link), ct);
            if (server.State != "planned") throw new InputError("预检未完成，未安装。");
        }
        return new(target, name, arch, hash, server);
    }
    static bool SameIdentity(Node a, Node b)
    {
        if (a.Mode != b.Mode) return false;
        if (a.Mode == "tls")
            return a.Host == b.Host && a.Port == b.Port &&
                   string.Equals(a.TlsSni, b.TlsSni, StringComparison.OrdinalIgnoreCase) &&
                   a.TlsCertSha256 == b.TlsCertSha256 &&
                   a.TlsRealityPublicKey == b.TlsRealityPublicKey &&
                   string.Equals(a.TlsRealityShortId, b.TlsRealityShortId, StringComparison.OrdinalIgnoreCase) &&
                   string.Equals(a.TlsPskHex, b.TlsPskHex, StringComparison.OrdinalIgnoreCase);
        return a.Host == b.Host && a.Port == b.Port && a.Address == b.Address &&
               a.PublicKey == b.PublicKey && a.PrivateKey == b.PrivateKey && a.PresharedKey == b.PresharedKey &&
               a.Parameters.Count == b.Parameters.Count && a.Parameters.All(kv => b.Parameters.TryGetValue(kv.Key, out var val) && val == kv.Value);
    }

    static bool MatchesServerTlsIdentity(Node node, ServerState remote)
    {
        if (node.Protocol != Protocol.AnyTls ||
            node.Host != remote.Host ||
            node.Port != remote.Port ||
            !string.Equals(node.TlsSni, remote.SNI, StringComparison.OrdinalIgnoreCase))
            return false;
        if (remote.IsReality)
        {
            return node.IsReality &&
                   node.TlsRealityPublicKey == remote.RealityPublicKey &&
                   string.Equals(node.TlsRealityShortId, remote.RealityShortID, StringComparison.OrdinalIgnoreCase) &&
                   (string.IsNullOrEmpty(remote.CertSHA256)
                       ? string.IsNullOrEmpty(node.TlsCertSha256)
                       : node.TlsCertSha256 == remote.CertSHA256);
        }
        return !node.IsReality && node.TlsCertSha256 == remote.CertSHA256;
    }

    async Task<ServerState> Receive(IRemoteServerLink link, byte[] image, ServerState s, Node? policyDonor, bool allowInPlaceUpdate, CancellationToken ct)
    {
        if (!s.Running || !s.CanClaim) throw new InputError("服务端没有待取配置，无法重新生成原私钥。");
        var data = await link.Invoke(image, ClaimArgs(link.Target, s.Stamp), ct);
        try
        {
            string text;
            try { text = new UTF8Encoding(false, true).GetString(data); }
            catch (DecoderFallbackException) { throw new InputError("远端返回的配置编码无效，已保留服务器导出。"); }

            var id = Guid.ParseExact(s.ID, "N");
            Node? existingLocal = storage.TryLoad(id);
            bool hasDonorRules = policyDonor != null && (policyDonor.Apps.Length > 0 || policyDonor.Sites.Length > 0);
            bool shouldUpdateInPlace = false;
            Node node;
            if (s.Mode == "tls")
            {
                var imported = Import.TlsNodesJson(text);
                if (imported.Nodes.Length != 1)
                    throw new InputError("AnyTLS 节点凭据与部署计划不一致，已保留服务器导出。");
                var rawNode = imported.ActiveNode;
                if (!MatchesServerTlsIdentity(rawNode, s))
                    throw new InputError("AnyTLS 节点凭据与部署计划不一致，已保留服务器导出。");

                bool canUpgradeExistingToReality =
                    existingLocal != null &&
                    existingLocal.Protocol == Protocol.AnyTls &&
                    existingLocal.Host == s.Host &&
                    existingLocal.Port == s.Port &&
                    (allowInPlaceUpdate || (s.IsReality && !existingLocal.IsReality));

                if (canUpgradeExistingToReality)
                {
                    shouldUpdateInPlace = true;
                    node = existingLocal! with
                    {
                        Protocol = Protocol.AnyTls,
                        Host = rawNode.Host,
                        Port = rawNode.Port,
                        TlsSni = rawNode.TlsSni,
                        TlsCertSha256 = rawNode.IsReality ? "" : rawNode.TlsCertSha256,
                        TlsRealityPublicKey = rawNode.TlsRealityPublicKey,
                        TlsRealityShortId = rawNode.TlsRealityShortId,
                        TlsPskHex = rawNode.TlsPskHex,
                        TlsMinIdle = rawNode.TlsMinIdle,
                        TlsMaxIdle = rawNode.TlsMaxIdle,
                        TlsIdleTimeoutSec = rawNode.TlsIdleTimeoutSec,
                        TlsPaddingMin = rawNode.TlsPaddingMin,
                        TlsPaddingMax = rawNode.TlsPaddingMax,
                        TlsMinServerRev = rawNode.TlsMinServerRev
                    };
                    Validation.Check(node);
                }
                else
                {
                    var namedNode = rawNode with { Name = $"{s.Host} · AnyTLS" };
                    if (hasDonorRules)
                    {
                        node = namedNode.WithPolicyFrom(policyDonor!);
                        Validation.Rules(node);
                    }
                    else
                    {
                        (node, _, _) = RulePresets.ApplyStarter(namedNode);
                    }
                }
            }
            else
            {
                node = Import.Parse(text, $"{s.Host} · {s.Mode.ToUpperInvariant()}");
                if (node.Host != s.Host || node.Port != s.Port || node.Mode != s.Mode || node.Address != "10.99.0.2" || node.DNS != "1.1.1.1")
                    throw new InputError("节点内容与部署计划不一致，已保留服务器导出。");
                if (hasDonorRules)
                {
                    node = node.WithPolicyFrom(policyDonor!);
                    Validation.Rules(node);
                }
            }

            if (nodeChecker != null) await nodeChecker(node, ct);
            else await new Engine(parts).Check(node, false, ct);

            if (shouldUpdateInPlace || !File.Exists(storage.FileOf(id)))
                storage.Save(id, node);
            if (!SameIdentity(storage.Load(id), node)) throw new InputError("本机同名标识的节点身份不同，未覆盖。");
            var after = await Execute(link, image, AckArgs(link.Target, s.Stamp, Convert.ToHexStringLower(SHA256.HashData(data))), ct);
            if (after.ID != s.ID || after.CanClaim || !after.Running || after.SHA256 != s.SHA256) throw new InputError("配置已保存在本机，服务器交付确认待复核。");
            return after;
        }
        finally { CryptographicOperations.ZeroMemory(data); }
    }

    public async Task<string[]> TestLan(DeploymentPlan plan, CancellationToken ct = default)
    {
        var s = plan.Remote;
        var t = plan.Target;
        var nic = t.Source();
        if (!s.Running || s.CanClaim || nic == null || s.Source != nic.Source || t.Mode is not ("wg" or "awg"))
            throw new InputError("请先检查局域网服务、直连地址和本机节点。");
        s.Validate(t, nic.Source);
        var node = storage.Load(Guid.ParseExact(s.ID, "N"));
        if (node.Mode != s.Mode || node.Host != s.Host || node.Port != s.Port)
            throw new InputError("本机节点与服务器记录不同，已停止。");
        parts.Prepare(node.Mode);
        if (nic != t.Source()) throw new InputError("直连网卡已变化，请重新检查。");
        return await new Engine(parts).VerifyLan(node, nic, ct);
    }

    public Task<ServerState> Apply(DeploymentPlan plan, string operation, IProgress<string>? progress, CancellationToken ct) =>
        Apply(plan, operation, progress, ct, policyDonor: null);

    public async Task<ServerState> Apply(DeploymentPlan plan, string operation, IProgress<string>? progress = null, CancellationToken ct = default, Node? policyDonor = null)
    {
        var t = plan.Target;
        var s = plan.Remote;
        var link = linkFactory(t);
        s.Validate(t, link.Local);
        bool supported = operation switch
        {
            "install" => plan.CanInstall,
            "collect" => s.Running && s.CanClaim,
            "upgrade" => plan.CanUpgrade,
            "rollback" => plan.CanRollback,
            "enable-reality" => plan.CanEnableReality,
            "restart" or "uninstall" => s.State is "ready" or "stopped",
            _ => false
        };
        if (!supported) throw new InputError("当前服务器状态不支持此操作。请重新检查。");
        progress?.Report("复核主机、网卡及本机组件…");
        var (host, arch) = await link.Identify(ct);
        if (host != plan.Name || arch != plan.Architecture) throw new InputError("主机身份或架构发生变化，未执行。");
        var image = ReadImage(imageSource(arch), arch);
        if (Convert.ToHexStringLower(SHA256.HashData(image)) != plan.ImageHash) throw new InputError("安装镜像已改变，未执行。");
        if (operation is "install" or "collect" or "enable-reality")
        {
            if (nodeChecker == null) parts.Prepare(t.Mode);
            _ = storage.Folder("profiles");
        }
        if (operation == "enable-reality")
        {
            if (!s.SupportsReality && s.SHA256 != plan.ImageHash)
            {
                progress?.Report("正在先升级服务端至 0.9.7（支持 REALITY）…");
                string prepOp = s.PreviousHash == plan.ImageHash ? "rollback" : "upgrade";
                var upgraded = await Execute(link, image, OpArgs(t, prepOp, s.Stamp), ct);
                if (!upgraded.Running || upgraded.SHA256 != plan.ImageHash || upgraded.ID != s.ID ||
                    upgraded.CanClaim || upgraded.PreviousHash != s.SHA256)
                    throw new InputError("服务端前置升级状态与预期不符，请重新检查。");
                s = upgraded;
            }
            string effectiveSni = Validation.IsPublicRealitySni(t.EffectiveSni)
                ? t.EffectiveSni
                : DeployTarget.DefaultTlsSni;
            progress?.Report("正在切换服务端为 REALITY 伪装模式并复核 systemd 状态…");
            var afterReality = await Execute(link, image, ["enable-reality-tls", "--expect", s.Stamp, "--sni", effectiveSni], ct);
            if (!afterReality.Running || afterReality.ID != s.ID || !afterReality.CanClaim || !afterReality.IsReality ||
                !string.Equals(afterReality.SNI, effectiveSni, StringComparison.OrdinalIgnoreCase))
                throw new InputError("REALITY 切换状态与预期不符，请重新检查。");
            s = afterReality;
            progress?.Report("正在加密更新本机节点（保留全部分流规则）并回读核对…");
            try { s = await Receive(link, image, s, policyDonor, allowInPlaceUpdate: true, ct); }
            catch (Exception ex) when (ex is InputError or IOException or CryptographicException or JsonException or UnauthorizedAccessException)
            {
                throw new InputError("服务端已启用 REALITY。本机节点交付待确认，请重新检查并取回节点，勿重装。" + (ex is InputError ? ex.Message : ""));
            }
            return s;
        }
        progress?.Report("正在执行并复核 systemd 状态…");
        if (operation != "collect")
        {
            var args = operation == "install" ? InstallCmdArgs(link) : OpArgs(t, operation, s.Stamp);
            var after = await Execute(link, image, args, ct);
            if (operation == "uninstall")
            {
                if (after.State != "absent") throw new InputError("卸载未确认，请查看服务器。");
                return after;
            }
            string hash = operation switch
            {
                "install" or "upgrade" => plan.ImageHash,
                "rollback" when !s.Recoverable => s.PreviousHash,
                _ => s.SHA256
            };
            if (!after.Running || after.SHA256 != hash || operation != "install" && after.ID != s.ID ||
               operation == "install" && !after.CanClaim ||
               (operation == "upgrade" || operation == "rollback" && !s.Recoverable) && after.PreviousHash != s.SHA256)
                throw new InputError("服务状态或版本与预期不符，请重新检查。");
            s = after;
        }
        if (operation is "install" or "collect")
        {
            progress?.Report("正在加密保存节点并回读核对…");
            try { s = await Receive(link, image, s, policyDonor, allowInPlaceUpdate: false, ct); }
            catch (Exception ex) when (ex is InputError or IOException or CryptographicException or JsonException or UnauthorizedAccessException)
            {
                throw new InputError("服务已安装。节点交付待确认，请重新检查并取回节点，勿重装。" + (ex is InputError ? ex.Message : ""));
            }
        }
        return s;
    }

    async Task<(IRemoteServerLink Link, byte[] Image)> PrepareMemberLink(DeploymentPlan plan, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(plan);
        if (plan.Target.Mode != "tls" || !plan.Remote.Running || plan.Remote.CanClaim)
            throw new InputError("请先检查并确认 AnyTLS 服务端处于运行且已完成交付状态。");
        if (!plan.Remote.SupportsMembers)
            throw new InputError("当前服务端尚未升级至 0.7.0 成员管理单元，请先点击「更新服务」升级后再使用。");
        plan.Remote.Validate(plan.Target, "");

        var link = linkFactory(plan.Target);
        var (host, arch) = await link.Identify(ct);
        if (host != plan.Name || arch != plan.Architecture)
            throw new InputError("主机身份或架构发生变化，未执行。");
        var image = ReadImage(imageSource(arch), arch);
        if (Convert.ToHexStringLower(SHA256.HashData(image)) != plan.ImageHash)
            throw new InputError("安装镜像已改变，未执行。");
        return (link, image);
    }

    static void ValidateNonOwnerMemberId(string? memberId)
    {
        if (memberId == "owner")
            throw new InputError("主机所有者主凭据不可吊销或删除。");
        if (!IsValidMemberId(memberId))
            throw new InputError("成员标识格式无效。");
    }

    static JsonDocument ParseMemberEnvelope(byte[] data, out string stamp)
    {
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse((ReadOnlyMemory<byte>)data, StrictMemberJsonOptions);
        }
        catch (JsonException)
        {
            throw new InputError("远端返回的成员响应 JSON 格式无效。");
        }
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
        {
            doc.Dispose();
            throw new InputError("远端返回的成员响应格式无效。");
        }
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var prop in root.EnumerateObject())
        {
            if (!seen.Add(prop.Name))
            {
                doc.Dispose();
                throw new InputError("远端返回的成员响应包含重复字段。");
            }
        }
        if (!root.TryGetProperty("schema", out var schemaEl) ||
            schemaEl.ValueKind != JsonValueKind.Number ||
            !schemaEl.TryGetInt32(out int schema) ||
            schema != 1)
        {
            doc.Dispose();
            throw new InputError("远端返回的成员响应版本不匹配。");
        }
        stamp = ReadRequiredMemberString(root, "stamp", doc);
        if (!StampRx.IsMatch(stamp))
        {
            doc.Dispose();
            throw new InputError("远端返回的成员状态印记无效。");
        }
        return doc;
    }

    static string ReadRequiredMemberString(JsonElement obj, string name, JsonDocument doc)
    {
        if (!obj.TryGetProperty(name, out var el) || el.ValueKind != JsonValueKind.String)
        {
            doc.Dispose();
            throw new InputError($"远端返回的成员响应缺少有效字段：{name}。");
        }
        return el.GetString() ?? "";
    }

    static string ReadOptionalMemberString(JsonElement obj, string name, JsonDocument doc)
    {
        if (!obj.TryGetProperty(name, out var el)) return "";
        if (el.ValueKind != JsonValueKind.String)
        {
            doc.Dispose();
            throw new InputError($"远端返回的成员响应字段类型无效：{name}。");
        }
        return el.GetString() ?? "";
    }

    static bool ReadRequiredMemberBool(JsonElement obj, string name, JsonDocument doc)
    {
        if (!obj.TryGetProperty(name, out var el) || el.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            doc.Dispose();
            throw new InputError($"远端返回的成员响应缺少有效字段：{name}。");
        }
        return el.GetBoolean();
    }

    static bool ReadOptionalMemberBool(JsonElement obj, string name, JsonDocument doc)
    {
        if (!obj.TryGetProperty(name, out var el)) return false;
        if (el.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            doc.Dispose();
            throw new InputError($"远端返回的成员响应字段类型无效：{name}。");
        }
        return el.GetBoolean();
    }

    static int ReadRequiredMemberInt(JsonElement obj, string name, JsonDocument doc)
    {
        if (!obj.TryGetProperty(name, out var el) || el.ValueKind != JsonValueKind.Number || !el.TryGetInt32(out int val))
        {
            doc.Dispose();
            throw new InputError($"远端返回的成员响应缺少有效字段：{name}。");
        }
        return val;
    }

    static int ReadOptionalMemberInt(JsonElement obj, string name, JsonDocument doc)
    {
        if (!obj.TryGetProperty(name, out var el)) return 0;
        if (el.ValueKind != JsonValueKind.Number || !el.TryGetInt32(out int val))
        {
            doc.Dispose();
            throw new InputError($"远端返回的成员响应字段类型无效：{name}。");
        }
        return val;
    }

    static long ReadOptionalMemberLong(JsonElement obj, string name, JsonDocument doc)
    {
        if (!obj.TryGetProperty(name, out var el)) return 0;
        if (el.ValueKind != JsonValueKind.Number || !el.TryGetInt64(out long val))
        {
            doc.Dispose();
            throw new InputError($"远端返回的成员响应字段类型无效：{name}。");
        }
        return val;
    }

    static TlsMemberRecord ParseMemberRecord(JsonElement el, JsonDocument doc, bool requireStats)
    {
        if (el.ValueKind != JsonValueKind.Object)
            throw new InputError("远端返回的成员记录格式无效。");
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var prop in el.EnumerateObject())
        {
            if (!seen.Add(prop.Name))
                throw new InputError("远端返回的成员记录包含重复字段。");
        }

        string id = ReadRequiredMemberString(el, "id", doc);
        string rawLabel = ReadRequiredMemberString(el, "label", doc);
        string label = NormalizeMemberLabel(rawLabel);
        string status = ReadRequiredMemberString(el, "status", doc);
        bool isOwner = ReadRequiredMemberBool(el, "is_owner", doc);
        string createdUtc = ReadRequiredMemberString(el, "created_utc", doc);
        string revokedUtc = ReadOptionalMemberString(el, "revoked_utc", doc);
        int activeSessions = requireStats ? ReadRequiredMemberInt(el, "active_sessions", doc) : ReadOptionalMemberInt(el, "active_sessions", doc);
        string lastSeenUtc = ReadOptionalMemberString(el, "last_seen_utc", doc);
        long rxBytes = requireStats
            ? (el.TryGetProperty("rx_bytes", out var rxEl) && rxEl.ValueKind == JsonValueKind.Number && rxEl.TryGetInt64(out long rxv) ? rxv : throw new InputError("远端返回的成员响应缺少有效字段：rx_bytes。"))
            : ReadOptionalMemberLong(el, "rx_bytes", doc);
        long txBytes = requireStats
            ? (el.TryGetProperty("tx_bytes", out var txEl) && txEl.ValueKind == JsonValueKind.Number && txEl.TryGetInt64(out long txv) ? txv : throw new InputError("远端返回的成员响应缺少有效字段：tx_bytes。"))
            : ReadOptionalMemberLong(el, "tx_bytes", doc);
        bool hasSubscription = ReadOptionalMemberBool(el, "has_subscription", doc);

        if (isOwner ? (id != "owner" || status != "active") : (!IsValidMemberId(id) || status is not ("active" or "revoked")))
            throw new InputError("远端返回的成员标识或状态无效。");
        if (createdUtc.Any(char.IsControl) || revokedUtc.Any(char.IsControl) || lastSeenUtc.Any(char.IsControl))
            throw new InputError("远端返回的成员时间戳包含控制字符。");
        if (activeSessions < 0 || rxBytes < 0 || txBytes < 0)
            throw new InputError("远端返回的成员统计数据无效。");

        return new TlsMemberRecord(id, label, status, isOwner, createdUtc, revokedUtc, activeSessions, lastSeenUtc, rxBytes, txBytes, hasSubscription);
    }

    public async Task<TlsMemberListResult> ListTlsMembers(DeploymentPlan plan, CancellationToken ct = default)
    {
        var (link, image) = await PrepareMemberLink(plan, ct);
        byte[] data = await link.Invoke(image, ["list-tls-members", "--expect", plan.Remote.Stamp], ct);
        try
        {
            using var doc = ParseMemberEnvelope(data, out string stamp);
            var root = doc.RootElement;
            int maxMembers = ReadRequiredMemberInt(root, "max_members", doc);
            if (maxMembers != MaxTlsMembers)
                throw new InputError("远端返回的成员数量上限无效。");
            bool liveStats = ReadRequiredMemberBool(root, "live_stats", doc);
            if (!root.TryGetProperty("members", out var membersEl) || membersEl.ValueKind != JsonValueKind.Array)
                throw new InputError("远端返回的成员列表格式无效。");
            int count = membersEl.GetArrayLength();
            if (count > 256)
                throw new InputError("远端返回的成员列表超出安全上限。");

            var members = new TlsMemberRecord[count];
            var seenIds = new HashSet<string>(StringComparer.Ordinal);
            int idx = 0, activeNonOwner = 0;
            foreach (var item in membersEl.EnumerateArray())
            {
                var record = ParseMemberRecord(item, doc, requireStats: true);
                if (!seenIds.Add(record.Id))
                    throw new InputError("远端返回的成员列表包含重复 ID。");
                if (!record.IsOwner && record.IsActive) activeNonOwner++;
                members[idx++] = record;
            }
            if (activeNonOwner > maxMembers)
                throw new InputError("远端返回的活跃成员数量超出上限。");
            return new TlsMemberListResult(stamp, maxMembers, liveStats, members);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(data);
        }
    }

    public async Task<IssuedTlsMemberResult> IssueTlsMember(DeploymentPlan plan, string label, CancellationToken ct = default)
    {
        string labelB64 = EncodeMemberLabelBase64Url(label);
        var (link, image) = await PrepareMemberLink(plan, ct);
        byte[] data = await link.Invoke(image, ["issue-tls-member", "--expect", plan.Remote.Stamp, "--label-b64", labelB64], ct);
        try
        {
            using var doc = ParseMemberEnvelope(data, out string stamp);
            var root = doc.RootElement;
            bool hotReloaded = ReadRequiredMemberBool(root, "hot_reloaded", doc);
            if (!root.TryGetProperty("member", out var memberEl))
                throw new InputError("远端未返回新建成员信息。");
            var member = ParseMemberRecord(memberEl, doc, requireStats: false);
            if (member.IsOwner || !member.IsActive)
                throw new InputError("远端返回的新建成员状态无效。");
            string clientJson = ReadRequiredMemberString(root, "client_json", doc);

            var imported = Import.TlsNodesJson(clientJson);
            if (imported.Nodes.Length != 1)
                throw new InputError("签发的成员凭据格式无效，已中止回传。");
            var node = imported.ActiveNode;
            if (!MatchesServerTlsIdentity(node, plan.Remote) ||
                node.TlsPskHex.Length != 64 ||
                !node.TlsPskHex.All(char.IsAsciiHexDigit) ||
                !node.TlsPskHex.Any(static c => c != '0'))
                throw new InputError("签发的成员凭据与当前服务器身份不一致，已中止回传。");

            string shareUri = ReadOptionalMemberString(root, "share_uri", doc);
            if (string.IsNullOrEmpty(shareUri))
            {
                shareUri = Subscription.BuildShareUri(node);
            }
            else
            {
                var parsedShare = Subscription.ParseShareUri(shareUri);
                if (!MatchesServerTlsIdentity(parsedShare, plan.Remote) ||
                    !string.Equals(parsedShare.TlsPskHex, node.TlsPskHex, StringComparison.OrdinalIgnoreCase))
                    throw new InputError("签发的分享链接与当前服务器身份不一致，已中止回传。");
            }

            string subUri = ReadOptionalMemberString(root, "sub_uri", doc);
            if (!string.IsNullOrEmpty(subUri))
                subUri = ValidateServerSubUri(subUri, plan.Remote);

            return new IssuedTlsMemberResult(stamp, hotReloaded, member, clientJson, shareUri, subUri);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(data);
        }
    }

    static string ValidateServerSubUri(string subUri, ServerState remote)
    {
        var parsedSub = Subscription.ParseSubUri(subUri);
        bool authMatch = remote.IsReality
            ? (parsedSub.IsReality &&
               parsedSub.RealityPublicKey == remote.RealityPublicKey &&
               string.Equals(parsedSub.RealityShortId, remote.RealityShortID, StringComparison.OrdinalIgnoreCase))
            : (!parsedSub.IsReality && parsedSub.CertSha256 == remote.CertSHA256);
        if (parsedSub.Host != remote.Host ||
            parsedSub.Port != remote.Port ||
            !string.Equals(parsedSub.Sni, remote.SNI, StringComparison.OrdinalIgnoreCase) ||
            !authMatch)
            throw new InputError("签发的订阅链接与当前服务器身份不一致，已中止回传。");
        return parsedSub.CanonicalUri;
    }

    public async Task<RotatedTlsMemberSubResult> RotateTlsMemberSub(DeploymentPlan plan, string memberId, CancellationToken ct = default)
    {
        ValidateNonOwnerMemberId(memberId);
        var (link, image) = await PrepareMemberLink(plan, ct);
        if (!SupportsTlsSubscriptions(plan.Remote))
            throw new InputError("当前服务端尚未升级至 0.8.0 订阅管理单元，请先点击「更新服务」升级后再使用。");
        byte[] data = await link.Invoke(image, ["rotate-tls-member-sub", "--expect", plan.Remote.Stamp, "--member", memberId], ct);
        try
        {
            using var doc = ParseMemberEnvelope(data, out string stamp);
            var root = doc.RootElement;
            bool hotReloaded = ReadRequiredMemberBool(root, "hot_reloaded", doc);
            if (!root.TryGetProperty("member", out var memberEl))
                throw new InputError("远端未返回更新后的成员信息。");
            var member = ParseMemberRecord(memberEl, doc, requireStats: false);
            if (member.IsOwner || !member.IsActive || member.Id != memberId)
                throw new InputError("远端返回的成员订阅轮换结果与请求不一致。");
            string subUri = ReadRequiredMemberString(root, "sub_uri", doc);
            string canonicalSubUri = ValidateServerSubUri(subUri, plan.Remote);
            return new RotatedTlsMemberSubResult(stamp, hotReloaded, member, canonicalSubUri);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(data);
        }
    }

    public async Task<RevokedTlsMemberResult> RevokeTlsMember(DeploymentPlan plan, string memberId, CancellationToken ct = default)
    {
        ValidateNonOwnerMemberId(memberId);
        var (link, image) = await PrepareMemberLink(plan, ct);
        byte[] data = await link.Invoke(image, ["revoke-tls-member", "--expect", plan.Remote.Stamp, "--member", memberId], ct);
        try
        {
            using var doc = ParseMemberEnvelope(data, out string stamp);
            var root = doc.RootElement;
            string returnedId = ReadRequiredMemberString(root, "member_id", doc);
            string status = ReadRequiredMemberString(root, "status", doc);
            bool hotReloaded = ReadRequiredMemberBool(root, "hot_reloaded", doc);
            int dropped = ReadRequiredMemberInt(root, "dropped_connections", doc);
            if (returnedId != memberId || status != "revoked" || dropped < 0)
                throw new InputError("远端返回的成员吊销结果与请求不一致。");
            return new RevokedTlsMemberResult(stamp, returnedId, hotReloaded, dropped);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(data);
        }
    }

    public async Task<PrunedTlsMemberResult> PruneTlsMember(DeploymentPlan plan, string memberId, CancellationToken ct = default)
    {
        ValidateNonOwnerMemberId(memberId);
        var (link, image) = await PrepareMemberLink(plan, ct);
        byte[] data = await link.Invoke(image, ["prune-tls-member", "--expect", plan.Remote.Stamp, "--member", memberId], ct);
        try
        {
            using var doc = ParseMemberEnvelope(data, out string stamp);
            var root = doc.RootElement;
            string returnedId = ReadRequiredMemberString(root, "member_id", doc);
            bool pruned = ReadRequiredMemberBool(root, "pruned", doc);
            if (returnedId != memberId || !pruned)
                throw new InputError("远端返回的成员清理结果与请求不一致。");
            return new PrunedTlsMemberResult(stamp, returnedId);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(data);
        }
    }
}
