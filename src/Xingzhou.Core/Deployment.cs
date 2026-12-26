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
    public override string ToString() => State;
    [JsonIgnore] public bool Running => State == "ready" && Active && Enabled && PID > 1;
    public void Validate(DeployTarget target, string source)
    {
        static bool Hex(string? s, int n) => s != null && s.Length == n && s.All(ch => char.IsAsciiHexDigitLower(ch));
        static bool Release(string? s) => s != null && Regex.IsMatch(s, @"\A[0-9][A-Za-z0-9.-]{0,47}\z");
        if (this == new ServerState { State = "absent" }) return;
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
           !Hex(ID, 32) || !Hex(Stamp, 32) || !Hex(SHA256, 64) || !Release(Version) || Recoverable != (State == "recovery") ||
           (Previous != "" || PreviousHash != "") && (!Release(Previous) || !Hex(PreviousHash, 64) || PreviousHash == SHA256))
            throw new InputError("服务器记录不完整，未继续操作。");
    }
}
public sealed record DeploymentPlan(DeployTarget Target, string Name, string Architecture, string ImageHash, ServerState Remote)
{
    public bool CanInstall => Remote.State == "planned";
    public bool CanUpgrade => Remote.Running && !Remote.CanClaim && Remote.SHA256 != ImageHash && Remote.PreviousHash != ImageHash;
    public bool CanRollback => Remote.Recoverable || Remote.PreviousHash != "";
    public override string ToString() => Name + " · " + Architecture + " · " + Remote.State;
}

public sealed class Deployment(Storage storage, Components parts, Func<string, Stream> imageSource)
{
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
    static string[] InstallArgs(string operation, ServerLink link)
    {
        var target = link.Target;
        string[] a = [operation, "--mode", target.Mode, "--host", target.Host, "--port", target.Port.ToString(CultureInfo.InvariantCulture)];
        return link.Local == "" ? a : [.. a, "--lan-source", link.Local];
    }
    static async Task<ServerState> Execute(ServerLink link, byte[] image, string[] args, CancellationToken ct)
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
        var link = new ServerLink(target);
        progress?.Report("核对 SSH 主机和系统架构…");
        var (name, arch) = await link.Identify(ct);
        byte[] image = ReadImage(imageSource(arch), arch);
        string hash = Convert.ToHexStringLower(SHA256.HashData(image));
        progress?.Report("核对现有服务、端口和文件归属…");
        var server = await Execute(link, image, ["status"], ct);
        if (server.State == "absent")
        {
            server = await Execute(link, image, InstallArgs("plan", link), ct);
            if (server.State != "planned") throw new InputError("预检未完成，未安装。");
        }
        return new(target, name, arch, hash, server);
    }
    static bool SameIdentity(Node a, Node b) => a.Mode == b.Mode && a.Host == b.Host && a.Port == b.Port && a.Address == b.Address &&
        a.PublicKey == b.PublicKey && a.PrivateKey == b.PrivateKey && a.PresharedKey == b.PresharedKey &&
        a.Parameters.Count == b.Parameters.Count && a.Parameters.All(kv => b.Parameters.TryGetValue(kv.Key, out var val) && val == kv.Value);
    async Task<ServerState> Receive(ServerLink link, byte[] image, ServerState s, CancellationToken ct)
    {
        if (!s.Running || !s.CanClaim) throw new InputError("服务端没有待取配置，无法重新生成原私钥。");
        var data = await link.Invoke(image, ["claim", "--expect", s.Stamp], ct);
        try
        {
            var node = Import.Parse(new UTF8Encoding(false, true).GetString(data), $"{s.Host} · {s.Mode.ToUpperInvariant()}");
            if (node.Host != s.Host || node.Port != s.Port || node.Mode != s.Mode || node.Address != "10.99.0.2" || node.DNS != "1.1.1.1")
                throw new InputError("节点内容与部署计划不一致，已保留服务器导出。");
            await new Engine(parts).Check(node, false, ct);
            var id = Guid.ParseExact(s.ID, "N");
            if (!File.Exists(storage.FileOf(id))) storage.Save(id, node);
            if (!SameIdentity(storage.Load(id), node)) throw new InputError("本机同名标识的节点身份不同，未覆盖。");
            var after = await Execute(link, image, ["ack", "--expect", s.Stamp, "--receipt", Convert.ToHexStringLower(SHA256.HashData(data))], ct);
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

    public async Task<ServerState> Apply(DeploymentPlan plan, string operation, IProgress<string>? progress = null, CancellationToken ct = default)
    {
        var t = plan.Target;
        var s = plan.Remote;
        var link = new ServerLink(t);
        s.Validate(t, link.Local);
        bool supported = operation switch
        {
            "install" => plan.CanInstall,
            "collect" => s.Running && s.CanClaim,
            "upgrade" => plan.CanUpgrade,
            "rollback" => plan.CanRollback,
            "restart" or "uninstall" => s.State is "ready" or "stopped",
            _ => false
        };
        if (!supported) throw new InputError("当前服务器状态不支持此操作。请重新检查。");
        progress?.Report("复核主机、网卡及本机组件…");
        var (host, arch) = await link.Identify(ct);
        if (host != plan.Name || arch != plan.Architecture) throw new InputError("主机身份或架构发生变化，未执行。");
        var image = ReadImage(imageSource(arch), arch);
        if (Convert.ToHexStringLower(SHA256.HashData(image)) != plan.ImageHash) throw new InputError("安装镜像已改变，未执行。");
        if (operation is "install" or "collect")
        {
            parts.Prepare(t.Mode);
            _ = storage.Folder("profiles");
        }
        progress?.Report("正在执行并复核 systemd 状态…");
        if (operation != "collect")
        {
            var args = operation == "install" ? InstallArgs("install", link) : [operation, "--expect", s.Stamp];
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
            try { s = await Receive(link, image, s, ct); }
            catch (Exception ex) when (ex is InputError or IOException or CryptographicException or JsonException or UnauthorizedAccessException)
            {
                throw new InputError("服务已安装。节点交付待确认，请重新检查并取回节点，勿重装。" + (ex is InputError ? ex.Message : ""));
            }
        }
        return s;
    }
}
