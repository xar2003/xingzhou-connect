namespace Xingzhou;

public sealed record DeployTarget(
    string Host,
    int SshPort,
    string User,
    string Identity,
    string KnownHosts,
    string Mode,
    int Port,
    string Sni = "",
    string WanDev = "")
{
    public const string DefaultTlsSni = "www.apple.com";
    static readonly Regex TlsSniRx = new(@"\A([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}\z", RegexOptions.Compiled);
    static readonly Regex WanDevRx = new(@"\A[A-Za-z0-9._-]{1,32}\z", RegexOptions.Compiled);
    public string EffectiveSni => string.IsNullOrWhiteSpace(Sni) ? DefaultTlsSni : Sni.Trim().ToLowerInvariant();
    public string EffectiveWanDev => string.IsNullOrWhiteSpace(WanDev) ? "auto" : WanDev.Trim();
    internal static bool IsValidTlsSni(string? value) =>
        value is { Length: >= 1 and <= 253 } && TlsSniRx.IsMatch(value);
    internal static bool IsValidWanDev(string? value) =>
        value is { Length: >= 1 and <= 32 } && value[0] != '-' && (value == "auto" || WanDevRx.IsMatch(value));
    public override string ToString() => $"{User}@{Host}:{SshPort}";
    public static string DefaultHosts => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".ssh", "known_hosts");
    public static bool PrivateV4(string address)
    {
        if (!Validation.IsV4(address)) return false;
        var b = IPAddress.Parse(address).GetAddressBytes();
        return b[0] == 10 || b[0] == 172 && b[1] is >= 16 and <= 31 || b[0] == 192 && b[1] == 168;
    }
    public void Check()
    {
        if (!Validation.IsV4(Host) || Host is "1.1.1.1" or "10.99.0.2" || SshPort is < 1 or > 65535 ||
           Mode is not ("wg" or "awg" or "tls") || string.IsNullOrEmpty(User) || !Regex.IsMatch(User, @"\A[a-z_][a-z0-9_-]{0,31}\z"))
            throw new InputError("请核对 IPv4、Linux 用户、SSH 端口和协议端口。");
        if (Mode == "tls")
        {
            if (Port is < 1 or > 65535 or 22)
                throw new InputError("AnyTLS TCP 端口须为 1–65535 且不能为 22（保留给 SSH）。");
            if ((!string.IsNullOrEmpty(Sni) && Sni.Any(char.IsControl)) || !IsValidTlsSni(EffectiveSni))
                throw new InputError("AnyTLS SNI 域名格式无效。");
            if ((!string.IsNullOrEmpty(WanDev) && WanDev.Any(char.IsControl)) || !IsValidWanDev(EffectiveWanDev))
                throw new InputError("AnyTLS WAN 网卡名格式无效（请留空使用 auto，或填写 1–32 位字母/数字/._-）。");
        }
        else if (Port is < 1024 or > 65535)
        {
            throw new InputError("请核对 IPv4、Linux 用户、SSH 端口和 UDP 端口。");
        }
        foreach (var path in new[] { Identity, KnownHosts })
        {
            if (!Path.IsPathFullyQualified(path) || !Regex.IsMatch(path, @"\A[A-Za-z]:\\") || path.IndexOfAny(['"', '\r', '\n', '%', '$', '~', '*', '?', '\0']) >= 0 ||
               path[2..].Contains(':') || Path.GetFullPath(path) != path || new DriveInfo(path[..3]).DriveType == DriveType.Network)
                throw new InputError("请选择本机 SSH 私钥和已核实的 known_hosts 文件。");
            if (!File.Exists(path)) throw new InputError("请检查密钥和 known_hosts。首次登录需先核实主机指纹。");
            for (var p = path; p != null; p = Path.GetDirectoryName(p)) Storage.NoLink(p);
        }
        if (Identity.Equals(KnownHosts, StringComparison.OrdinalIgnoreCase) || Path.GetExtension(Identity).Equals(".pub", StringComparison.OrdinalIgnoreCase))
            throw new InputError("请选择 SSH 私钥文件，不要选择公钥或主机记录。");
    }
    [DllImport("iphlpapi.dll")] static extern uint GetBestInterface(uint dest, out uint index);
    public Adapter? Source()
    {
        if (!PrivateV4(Host)) return null;
        var dst = IPAddress.Parse(Host);
        if (GetBestInterface(BitConverter.ToUInt32(dst.GetAddressBytes()), out uint index) != 0) throw new InputError("找不到私网主机的直连路径。");
        var match = (from n in NetworkInterface.GetAllNetworkInterfaces()
                     where n.OperationalStatus == OperationalStatus.Up &&
                       (n.NetworkInterfaceType is NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211) &&
                       !Regex.IsMatch(n.Name + " " + n.Description, @"(?i)(vpn|tunnel|sing-tun|wintun|wireguard|tun\d+)")
                     let ip = n.GetIPProperties()
                     where n.Supports(NetworkInterfaceComponent.IPv4) && ip.GetIPv4Properties().Index == index
                     from a in ip.UnicastAddresses
                     where a.Address.AddressFamily == AddressFamily.InterNetwork && a.PrefixLength is >= 8 and <= 30 &&
                       PrivateV4(a.Address.ToString()) && !a.Address.Equals(dst) &&
                       a.Address.GetAddressBytes().Zip(dst.GetAddressBytes(), (x, y) => x ^ y).Zip(a.IPv4Mask.GetAddressBytes(), (v, m) => v & m).All(x => x == 0)
                     select new Adapter(n.Name, a.Address.ToString(), (int)index, n.Id)).ToArray();
        return match.Length == 1 ? match[0] : throw new InputError("私网部署需要唯一的直连网卡和本机来源地址。");
    }
}

internal interface IRemoteServerLink
{
    string Local { get; }
    DeployTarget Target { get; }
    Task<(string Hostname, string Arch)> Identify(CancellationToken ct);
    Task<byte[]> Invoke(byte[] image, string[] args, CancellationToken ct);
}

// OpenSSH performs all authentication. No unattended password prompt,
// agent forwarding, shell fragments from users, or host-key enrollment.
public sealed class ServerLink : IRemoteServerLink
{
    readonly DeployTarget target;
    readonly Adapter? source;
    public string Local => source?.Source ?? "";
    public DeployTarget Target => target;
    public ServerLink(DeployTarget destination)
    {
        destination.Check();
        target = destination;
        source = target.Source();
    }
    static async Task<byte[]> ReadBounded(Stream stream, CancellationToken ct)
    {
        byte[] data = new byte[32769];
        try
        {
            int total = 0;
            while (total < data.Length)
            {
                int n = await stream.ReadAsync(data.AsMemory(total), ct);
                if (n == 0) return data[..total];
                total += n;
            }
            throw new InputError("SSH 返回超出预期，已停止。");
        }
        finally { CryptographicOperations.ZeroMemory(data); }
    }
    internal static InputError Failure(string error)
    {
        if (error.Contains("Host key verification failed", StringComparison.OrdinalIgnoreCase) || error.Contains("host key is known", StringComparison.OrdinalIgnoreCase) ||
           error.Contains("HOST IDENTIFICATION HAS CHANGED", StringComparison.Ordinal))
            return new("SSH 主机指纹未核实或已改变。请通过可信控制台比对并登记后再试。");
        if (error.Contains("Permission denied", StringComparison.OrdinalIgnoreCase)) return new("SSH 身份验证失败，请检查用户、私钥及访问权限。");
        if (error.Contains("sudo:", StringComparison.OrdinalIgnoreCase) || error.Contains("SUDO_REQUIRED", StringComparison.Ordinal))
            return new("当前用户无法非交互使用 sudo。请使用已有授权的管理账户或在服务器手动部署。");
        var code = Regex.Match(error, @"XZ_SERVER: ([A-Z_]+)\b").Groups[1].Value;
        return new(code switch
        {
            "STALE" => "服务器状态已变化。请重新检查，勿重复提交。",
            "BUSY" => "另一项维护正在进行，请稍后重新检查。",
            "CONFLICT" or "OWNERSHIP" => "发现同名服务、意外文件或文件变动。已保留现场，请检查归属及完整性。",
            "INSTALL_ROLLED_BACK" => "安装启动失败，已撤销本轮安装并确认服务不存在。",
            "INSTALL_TLS_ROLLED_BACK" => "AnyTLS 安装启动失败，已自动撤销本轮安装并确认服务不存在。",
            "UPDATE_ROLLED_BACK" => "切换失败，上一版已恢复并通过进程和端口检查。",
            "RECOVERY_REQUIRED" => "变更未能完整确认。请检查服务和保留文件，不要重复安装。",
            "NO_ROLLBACK" => "没有可回滚的上一版。",
            "USE_ROLLBACK" => "本地程序是上一版，请使用回滚。",
            "PORT_BUSY" => "服务器端口已被占用，请更换空闲端口后重新检查。",
            "START_FAILED" or "UNHEALTHY" => "服务未通过运行检查，请查看该服务的 systemd 日志。",
            "LAN_PATH" or "LAN_LOCAL_SOURCE" or "LAN_SOURCE_REQUIRED" => "服务器私网地址或来源限制不匹配。",
            "SYSTEMD_REQUIRED" => "服务器需要 systemd 247 或更新版本。",
            "MAX_MEMBERS" => "已达本服务器活跃成员数量上限（最多 16 个），请先吊销不使用的成员凭据。",
            "MEMBER_NOT_FOUND" => "未找到指定的成员凭据记录，请刷新列表后重试。",
            "MEMBER_REVOKED" => "该成员凭据已被吊销。",
            "MEMBER_ACTIVE" => "活跃成员不可直接删除记录，请先执行「一键吊销」。",
            "OWNER_PROTECTED" => "主机所有者主凭据不可吊销或删除。",
            "MEMBERS_PRESENT" => "当前服务器存在已签发的成员凭据，请先吊销并清理后再回滚至旧版服务端。",
            "SUB_TOKENS_PRESENT" => "当前服务器存在已签发订阅链接的活跃成员，请先吊销并清理后再回滚至 0.8.0 以下版本。",
            "UNSUPPORTED_SERVER_VERSION" => "当前服务端尚未升级至 0.7.0 成员管理单元，请先点击「更新服务」升级后再使用。",
            "INVALID_LABEL" => "成员备注格式无效（请使用 1–40 个可见字符，勿含换行或控制符）。",
            "PIPE_REQUIRED" => "凭据签发仅允许通过安全管道回传，已中止操作。",
            "REALITY_ALREADY_ENABLED" => "该服务器已启用 REALITY 伪装模式，无需重复迁移。",
            "ENABLE_REALITY_ROLLED_BACK" => "升级 REALITY 失败，已自动恢复原 Pin-TLS 配置并保持服务运行。",
            "INVALID_REALITY_SNI" => "REALITY 伪装域名无效，请使用可公开访问的真实 TLS 1.3 域名（如 www.apple.com）。",
            _ when error.Contains("XZ_UPLOAD_CHECK") => "服务端程序上传校验失败。",
            _ => "SSH 操作未确认。请检查主机、密钥及服务状态，勿重复执行写入。"
        });
    }

    async Task<byte[]> Exchange(string command, ReadOnlyMemory<byte> input, CancellationToken ct)
    {
        target.Check();
        if (source != target.Source()) throw new InputError("网卡或地址变化，请重新检查。");
        string binary = Path.Combine(Environment.SystemDirectory, "OpenSSH", "ssh.exe");
        if (!File.Exists(binary)) throw new InputError("请先安装 Windows OpenSSH 客户端。");
        var start = new ProcessStartInfo(binary)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            WorkingDirectory = Environment.SystemDirectory
        };
        foreach (var arg in new[]{
            "-T","-4","-F","none","-o","BatchMode=yes","-o","IdentitiesOnly=yes","-o","IdentityAgent=none",
            "-o","StrictHostKeyChecking=yes","-o","GlobalKnownHostsFile=none","-o","UpdateHostKeys=no","-o","CheckHostIP=no",
            "-o","UserKnownHostsFile=\""+target.KnownHosts.Replace('\\','/')+"\"",
            "-o","PreferredAuthentications=publickey","-o","ClearAllForwardings=yes","-o","ForwardAgent=no","-o","ForwardX11=no",
            "-o","ConnectTimeout=12","-o","ServerAliveInterval=10","-o","ServerAliveCountMax=3",
            "-p",target.SshPort.ToString(CultureInfo.InvariantCulture),"-i",target.Identity}) start.ArgumentList.Add(arg);
        if (source != null) { start.ArgumentList.Add("-b"); start.ArgumentList.Add(source.Source); }
        start.ArgumentList.Add(target.User + "@" + target.Host);
        start.ArgumentList.Add(command);
        using var bound = CancellationTokenSource.CreateLinkedTokenSource(ct);
        bound.CancelAfter(TimeSpan.FromSeconds(160));
        ct = bound.Token;
        ct.ThrowIfCancellationRequested();
        using var child = Process.Start(start) ?? throw new InputError("无法启动 Windows OpenSSH。");
        byte[]? output = null, errors = null;
        try
        {
            var stdout = ReadBounded(child.StandardOutput.BaseStream, ct);
            var stderr = ReadBounded(child.StandardError.BaseStream, ct);
            bool pipeError = false;
            try
            {
                if (!input.IsEmpty) await child.StandardInput.BaseStream.WriteAsync(input, ct);
                child.StandardInput.Close();
            }
            catch (IOException) { pipeError = true; }
            await child.WaitForExitAsync(ct);
            errors = await stderr;
            output = await stdout;
            if (child.ExitCode != 0 || pipeError) throw Failure(Encoding.UTF8.GetString(errors));
            var ret = output;
            output = null;
            return ret;
        }
        catch (OperationCanceledException)
        {
            throw new InputError("SSH 已超时或取消，远端结果未知。请重新检查状态，不要直接重试。");
        }
        finally
        {
            if (!child.HasExited) child.Kill();
            if (output != null) CryptographicOperations.ZeroMemory(output);
            if (errors != null) CryptographicOperations.ZeroMemory(errors);
        }
    }
    public async Task<(string Hostname, string Arch)> Identify(CancellationToken ct)
    {
        string shell = "set -eu; test \"$(uname -s)\" = Linux; if [ \"$(id -u)\" != 0 ]; then sudo -n true; fi; hostname -s; uname -m";
        var response = await Exchange(shell, ReadOnlyMemory<byte>.Empty, ct);
        var fields = Encoding.UTF8.GetString(response).Trim().Split('\n', StringSplitOptions.TrimEntries);
        if (fields.Length != 2 || !Regex.IsMatch(fields[0], @"\A[A-Za-z0-9][A-Za-z0-9.-]{0,62}\z")) throw new InputError("无法核对 Linux 主机身份。");
        var arch = fields[1] switch { "x86_64" => "amd64", "aarch64" => "arm64", _ => throw new InputError("仅支持 Linux x86-64 和 ARM64。") };
        return (fields[0], arch);
    }

    static readonly Regex InvokeAtomRx = new(@"\A[A-Za-z0-9._-]{1,253}\z", RegexOptions.Compiled);

    internal static void ValidateInvokeArgs(string[] args)
    {
        if (args.Length is < 1 or > 16 || args.Any(v => v == null || !InvokeAtomRx.IsMatch(v)) ||
            args[0] is not (
                "status" or "plan" or "install" or "claim" or "ack" or "restart" or "upgrade" or "rollback" or "uninstall" or
                "status-tls" or "plan-tls" or "install-tls" or "claim-tls" or "ack-tls" or "restart-tls" or "upgrade-tls" or "rollback-tls" or "uninstall-tls" or
                "enable-reality-tls" or
                "list-tls-members" or "issue-tls-member" or "revoke-tls-member" or "prune-tls-member" or "rotate-tls-member-sub"))
            throw new InputError("无效的部署参数。");
    }

    // Each transfer lives in a private root-owned directory. Only a closed
    // command vocabulary and validated atoms reach the remote shell.
    internal Task<byte[]> Invoke(byte[] image, string[] args, CancellationToken ct)
    {
        ValidateInvokeArgs(args);
        string sum = Convert.ToHexStringLower(SHA256.HashData(image));
        var script = """
            set -eu
            PATH=/usr/sbin:/usr/bin:/sbin:/bin
            export PATH
            umask 077
            d=$(mktemp -d /var/tmp/xz-setup.XXXXXXXXXXXX)
            trap 'rm -f -- "$d/helper"; rmdir -- "$d"' EXIT
            trap 'exit 121' HUP INT TERM
            cat >"$d/helper"
            actual=$(sha256sum "$d/helper" | cut -d ' ' -f 1)
            if [ "$actual" != _SUM_ ]; then echo XZ_UPLOAD_CHECK >&2; exit 125; fi
            chmod 0700 "$d/helper"
            cd /
            "$d/helper" _ARGS_ </dev/null
            """.Replace("_SUM_", sum).Replace("_ARGS_", string.Join(" ", args)).Replace("\r", "");
        var quoted = "'" + script.Replace("'", "'\"'\"'") + "'";
        string command = "if [ \"$(id -u)\" = 0 ]; then exec /bin/sh -c " + quoted + "; else exec sudo -n /bin/sh -c " + quoted + "; fi";
        return Exchange(command, image, ct);
    }

    Task<byte[]> IRemoteServerLink.Invoke(byte[] image, string[] args, CancellationToken ct) =>
        Invoke(image, args, ct);
}
