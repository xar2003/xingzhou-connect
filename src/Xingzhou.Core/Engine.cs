using System.IO.Pipes;
using System.Security;
using Microsoft.Win32.SafeHandles;
namespace Xingzhou;

public sealed class Engine(Components components)
{
    public static string ActiveConflict()
    {
#if XZ_LAN_LAB
        // Only the separate LAN test assembly embeds isolated-only engines.
        return LabGuard.Conflict();
#else
        var conflict = NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up &&
           (n.Name.Equals("XingzhouConnect", StringComparison.OrdinalIgnoreCase) ||
            Regex.IsMatch(n.Description, @"(?i)(sing-tun|wireguard|wintun|amneziawg)") ||
            n.Name.Equals("tun0", StringComparison.OrdinalIgnoreCase))).ToArray();
        return conflict.Length == 0 ? "" : "已有隧道在线。请先结束原连接，行舟不会替你断开。";
#endif
    }
    static void RequireSafeNetwork()
    {
        string conflict = ActiveConflict();
        if (conflict != "") throw new InputError(conflict);
    }
    Process Launch(string mode, string action)
    {
        using var verified = components.OpenVerified(mode);
        var start = new ProcessStartInfo(verified.Name)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Path.GetDirectoryName(verified.Name)!,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        start.ArgumentList.Add(action);
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        start.Environment.Clear();
        start.Environment["WINDIR"] = windows;
        start.Environment["SystemRoot"] = windows;
        start.Environment["PATH"] = Environment.SystemDirectory;
        start.Environment["TEMP"] = Path.GetTempPath();
        start.Environment["TMP"] = Path.GetTempPath();
        return Process.Start(start) ?? throw new InputError("无法启动内核。");
    }
    static async Task SendAsync(Process child, Node node, Adapter? nic, CancellationToken ct)
    {
        byte[] bytes = node.Request(nic);
        try
        {
            await child.StandardInput.BaseStream.WriteAsync(bytes, ct);
            await child.StandardInput.BaseStream.WriteAsync(new byte[] { 10 }, ct);
            await child.StandardInput.BaseStream.FlushAsync(ct);
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }
    static async Task Finish(Process child)
    {
        try { child.StandardInput.Close(); } catch (IOException) { }
        if (child.HasExited) return;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(9));
        try { await child.WaitForExitAsync(timeout.Token); }
        catch (OperationCanceledException)
        {
            if (!child.HasExited) child.Kill();
            await child.WaitForExitAsync();
        }
    }
    public async Task Check(Node n, bool online = false, CancellationToken stop = default)
    {
        Validation.Check(n);
        Adapter? adapter = null;
        if (online) { RequireSafeNetwork(); adapter = Adapter.Pick(n.InterfaceId, Adapter.List()); }
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
        timeout.CancelAfter(TimeSpan.FromSeconds(online ? 22 : 13));
        using var proc = Launch(n.Mode, online ? "probe" : "check");
        try
        {
            var errors = proc.StandardError.BaseStream.CopyToAsync(Stream.Null);
            var output = proc.StandardOutput.ReadToEndAsync(timeout.Token);
            await SendAsync(proc, n, adapter, timeout.Token);
            proc.StandardInput.Close();
            await proc.WaitForExitAsync(timeout.Token);
            await errors;
            string line = (await output).Trim();
            if (online && line == "DNS_FAILED " + n.Mode) throw new InputError("节点内未取得可用的公网 DNS 应答，请核对隧道和解析器。");
            if (online && line == "TLS_FAILED " + n.Mode) throw new InputError("节点内已取得 DNS 应答，两个目标都未通过 TLS 校验。");
            if (proc.ExitCode != 0 || line != (online ? "VERIFIED " : "CHECKED ") + n.Mode)
                throw new InputError(online ? "未验证出口，请核对服务端、密钥、路由与端口。" : "内核拒绝此配置，请核对协议、密钥与主机公钥。");
        }
        finally { await Finish(proc); }
    }

    // The LAN challenge only exists on the paired private deployment. This
    // path never starts a TUN, asks for elevation or changes the default NIC.
    internal async Task<string[]> VerifyLan(Node node, Adapter nic, CancellationToken stop)
    {
        Validation.Check(node);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
        timeout.CancelAfter(TimeSpan.FromSeconds(35));
        using var child = Launch(node.Mode, "trial");
        try
        {
            var errors = child.StandardError.BaseStream.CopyToAsync(Stream.Null);
            var stdout = child.StandardOutput.ReadToEndAsync(timeout.Token);
            await SendAsync(child, node, nic, timeout.Token);
            child.StandardInput.Close();
            await child.WaitForExitAsync(timeout.Token);
            await errors;
            var lines = (await stdout).Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
            if (child.ExitCode != 0) throw new InputError("局域网收发未通过，请检查服务、来源地址、密钥和 UDP 端口。");
            CheckTrialReport(node.Mode, lines);
            return lines;
        }
        catch (OperationCanceledException) { throw new InputError("通道测试超时或已取消，未切换网络。"); }
        finally { await Finish(child); }
    }

    public static void CheckTrialReport(string mode, string[] lines)
    {
        const string invalid = "通道测试记录不完整，不能确认结果。";
        if (mode is not ("wg" or "awg") || lines.Length != 5) throw new InputError(invalid);
        bool dns = true, verified = false;
        for (int i = 0; i < 2; i++)
        {
            string transport = i == 0 ? "tcp" : "udp";
            if (!Regex.IsMatch(lines[i], $@"\ATRIAL {mode} {transport} 4/4 [0-9]{{1,6}}\.[0-9]{{2}} ms\z")) throw new InputError(invalid);
            string prefix = $"PROBE {i + 1} ";
            if (!lines[i + 2].StartsWith(prefix, StringComparison.Ordinal)) throw new InputError(invalid);
            string result = lines[i + 2][prefix.Length..];
            if (result is not ("VERIFIED" or "DNS_FAILED" or "TLS_FAILED")) throw new InputError(invalid);
            dns &= result == "DNS_FAILED";
            verified |= result == "VERIFIED";
        }
        if (lines[4] != "EGRESS " + (verified ? "VERIFIED" : dns ? "DNS_FAILED" : "TLS_FAILED")) throw new InputError(invalid);
    }

    // Only this broker may start a real TUN. Everything before elevation is
    // independently checked a second time under the same Windows user.
    internal async Task Run(Node n, StreamWriter output, Stream commands, CancellationToken stop)
    {
        Validation.Check(n);
#if XZ_LAB
        if (LabGuard.CheckTarget(n) != "") throw new InputError("测试网卡或环境已变化。");
#endif
        RequireSafeNetwork();
#if XZ_LAN_LAB
        var adapter = LabGuard.OnLink(n);
#else
        var adapter = Adapter.Pick(n.InterfaceId, Adapter.List());
#endif
        stop.ThrowIfCancellationRequested();
#if XZ_LAB
        LabGuard.Stage="LAUNCH";
#endif
        using var child = Launch(n.Mode, "run");
        using var channel = CancellationTokenSource.CreateLinkedTokenSource(stop);
        Task? receiver = null;
        try
        {
            var errors = child.StandardError.BaseStream.CopyToAsync(Stream.Null);
#if XZ_LAB
            LabGuard.Stage="FRAME";
#endif
            await SendAsync(child, n, adapter, stop);
#if XZ_LAB
            LabGuard.Stage="FIRST_REPLY";
#endif
            receiver = Task.Run(async () =>
            {
                try
                {
                    var buffer = new byte[512];
                    while (!channel.IsCancellationRequested)
                    {
                        int size = await commands.ReadAsync(buffer, channel.Token);
                        if (size == 0) break;
                        await child.StandardInput.BaseStream.WriteAsync(buffer.AsMemory(0, size), channel.Token);
                        await child.StandardInput.BaseStream.FlushAsync(channel.Token);
                    }
                }
                catch (Exception ex) when (ex is IOException or OperationCanceledException) { }
                finally { await channel.CancelAsync(); }
            });
            while (!channel.IsCancellationRequested)
            {
                string? line = await child.StandardOutput.ReadLineAsync(channel.Token);
                if (line == null)
                {
#if XZ_LAB
                    if(child.HasExited) LabGuard.Stage="CHILD_"+child.ExitCode;
#endif
                    break;
                }
#if XZ_LAN_LAB
                if (line.StartsWith("APPLIED ", StringComparison.Ordinal))
                    await output.WriteLineAsync("DNS_WFP "+await DnsEvidence.Read());
#endif
                if (line == "STARTED " + n.Mode || line == "VERIFIED " + n.Mode || line == "DNS_FAILED " + n.Mode || line == "TLS_FAILED " + n.Mode ||
                    Regex.IsMatch(line, @"\AAPPLIED [a-f0-9]{32}\z"))
                    await output.WriteLineAsync(line.AsMemory(), stop);
                else throw new InputError("内核通信异常。");
            }
            if (!channel.IsCancellationRequested) throw new InputError("内核意外退出。");
            await errors.WaitAsync(channel.Token);
        }
        catch (OperationCanceledException) when (channel.IsCancellationRequested) { }
        finally
        {
            await channel.CancelAsync();
            if (receiver != null) await receiver;
            await Finish(child);
        }
    }
}

public sealed class Session : IAsyncDisposable
{
    [DllImport("kernel32.dll")] static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);
    [DllImport("kernel32.dll")] static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint pid);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);
    // CurrentUserOnly on the client compares the token's default *owner*
    // (often Administrators after UAC). Bind the authenticated pipe to
    // the user SID of the exact desktop process, even across elevation.
    public static bool MatchesDesktop(NamedPipeClientStream pipe, Process parent)
    {
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint pid) || pid != parent.Id || parent.HasExited ||
            !string.Equals(parent.MainModule?.FileName, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase) ||
            parent.SessionId != Process.GetCurrentProcess().SessionId) return false;
        using var me = WindowsIdentity.GetCurrent();
        if (me.User is not { } sid || !sid.Equals(pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier)))) return false;
        if (!OpenProcessToken(parent.SafeHandle, 0x0008 /* TOKEN_QUERY */, out var token)) return false;
        using (token)
        using (var peer = new WindowsIdentity(token.DangerousGetHandle()))
            return peer.User is { } peerSid && sid.Equals(peerSid) && !parent.HasExited;
    }
    static string Channel(Guid id) => "Xingzhou.Connect." + id.ToString("N");
    readonly Guid token = Guid.NewGuid();
    readonly CancellationTokenSource shutdown = new();
    NamedPipeServerStream? server;
    Process? broker;
    readonly System.Collections.Concurrent.ConcurrentDictionary<string, TaskCompletionSource<bool>> changes = new();
    readonly SemaphoreSlim sending = new(1, 1);
    public async Task ApplySite(string host, string via)
    {
        if (server is not { IsConnected: true } || via is not ("proxy" or "direct") || Validation.Domain(host) != host)
            throw new InputError("浏览器请求或当前会话不可用。");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        await sending.WaitAsync(timeout.Token);
        string id = Guid.NewGuid().ToString("N");
        try
        {
            var ack = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            changes[id] = ack;
            await server.WriteAsync(Encoding.ASCII.GetBytes($"SITE {id} {via} {host}\n"), timeout.Token);
            await server.FlushAsync(timeout.Token);
            await ack.Task.WaitAsync(timeout.Token);
        }
        finally { changes.TryRemove(id, out _); sending.Release(); }
    }
    public static bool Admin => new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
    public async Task Connect(Guid nodeId, Node shown, IProgress<string> updates)
    {
        if (server != null) throw new InvalidOperationException();
        if (Admin) throw new InputError("请用普通用户打开行舟，连接时再按需要授权。");
        server = new NamedPipeServerStream(Channel(token), PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly | PipeOptions.FirstPipeInstance);
        string program = Environment.ProcessPath ?? throw new InvalidOperationException();
        var info = new ProcessStartInfo(program) { Verb = "runas", UseShellExecute = true, WindowStyle = ProcessWindowStyle.Hidden, WorkingDirectory = AppContext.BaseDirectory };
        foreach (string a in new[] { "--broker", token.ToString("N"), Environment.ProcessId.ToString(CultureInfo.InvariantCulture), nodeId.ToString("N"), Digest(shown) })
            info.ArgumentList.Add(a);
#if XZ_LAB
        LabGuard.Stage="ELEVATE";
#endif
        broker = Process.Start(info) ?? throw new InputError("未启动受权进程。");
#if XZ_LAB
        LabGuard.Stage="WAIT_PIPE";
#endif
        using var start = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token);
        start.CancelAfter(TimeSpan.FromSeconds(20));
        var link = server.WaitForConnectionAsync(start.Token);
        if (await Task.WhenAny(link, broker.WaitForExitAsync(start.Token)) != link) throw new InputError("受权进程未能建立会话。");
        await link;
#if XZ_LAB
        LabGuard.Stage="PIPE_CLIENT";
#endif
        if (!GetNamedPipeClientProcessId(server.SafePipeHandle, out var pid) || pid != broker.Id || broker.HasExited) throw new SecurityException();
#if XZ_LAB
        LabGuard.Stage="READ_PIPE";
#endif
        using var reader = new StreamReader(server, Encoding.UTF8, false, 1024, true);
        bool started = false;
        while (!shutdown.IsCancellationRequested)
        {
            var line = await reader.ReadLineAsync(started ? shutdown.Token : start.Token);
            if (line == null) break;
#if XZ_LAN_LAB
            if(Regex.IsMatch(line,@"\ADNS_WFP [A-Z_0-9]{1,60}\z")){DnsEvidence.Status=line[8..];continue;}
#endif
            if (line.StartsWith("APPLIED ", StringComparison.Ordinal))
            {
                if (changes.TryGetValue(line[8..], out var ack)) ack.TrySetResult(true);
                continue;
            }
#if XZ_LAB
            if(Regex.IsMatch(line,@"\ALAB_ERROR [A-Za-z0-9_ ]{1,96}\z")){LabGuard.Stage=line;throw new InputError("启动失败。");}
#endif
            if (line == "CONFLICT") throw new InputError("检测到其他已连接的隧道，未切换。");
            if (line == "CHANGED") throw new InputError("节点已变更，请重载后再试。");
            if (line == "ERROR") throw new InputError("启动失败，请检查上网网卡、内核和系统权限。");
            if (line == "STARTED " + shown.Mode) started = true;
            if (!started || !new[] { "STARTED ", "VERIFIED ", "DNS_FAILED ", "TLS_FAILED " }.Any(prefix => line == prefix + shown.Mode))
                throw new InputError("通信异常，已结束本次会话。");
            updates.Report(line);
        }
        if (!shutdown.IsCancellationRequested) throw new InputError("本次会话已结束。");
    }
    public void Stop() => shutdown.Cancel();
    public async ValueTask DisposeAsync()
    {
        Stop();
        if (server != null) await server.DisposeAsync();
        if (broker != null)
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            try
            {
                await broker.WaitForExitAsync(timeout.Token);
#if XZ_LAB
                try{LabGuard.Stage+="_"+broker.ExitCode;}catch(System.ComponentModel.Win32Exception){LabGuard.Stage+="_UNKNOWN";}
#endif
            }
            catch (OperationCanceledException) { throw new InputError("退出状态待确认，请核对本次网卡。"); }
            finally { broker.Dispose(); }
        }
        shutdown.Dispose();
    }
    static string Digest(Node n) => Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(n)));

    public static async Task<int> Broker(string[] args, Storage storage, Engine engine)
    {
        if (!Admin || args.Length != 5 || args[0] != "--broker" || !Guid.TryParseExact(args[1], "N", out var token)
            || !int.TryParse(args[2], out int parentId) || parentId <= 0 || !Guid.TryParseExact(args[3], "N", out var nodeId)) return 4;
        using var parent = Process.GetProcessById(parentId);
        using var pipe = new NamedPipeClientStream(".", Channel(token), PipeDirection.InOut, PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification);
        await pipe.ConnectAsync(5000);
        if (!MatchesDesktop(pipe, parent)) return 4;
        using var writer = new StreamWriter(pipe, new UTF8Encoding(false), 1024, true) { AutoFlush = true };
        using var stop = new CancellationTokenSource();
        try
        {
#if XZ_LAB
            LabGuard.Stage="DECRYPT";
#endif
            Node node = storage.Load(nodeId);
            if (Digest(node) != args[4]) { await writer.WriteLineAsync("CHANGED"); return 4; }
            if (Engine.ActiveConflict() != "") { await writer.WriteLineAsync("CONFLICT"); return 4; }
#if XZ_LAB
            LabGuard.Stage="VALIDATE";
#endif
            await engine.Run(node, writer, pipe, stop.Token);
            return 0;
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { return 0; }
#if XZ_LAB
        catch(Exception ex) { try { await writer.WriteLineAsync("LAB_ERROR "+LabGuard.Stage+" "+LabGuard.Cause(ex)); }catch{} return 4; }
#else
        catch { try { await writer.WriteLineAsync("ERROR"); } catch { } return 4; }
#endif
    }
}
