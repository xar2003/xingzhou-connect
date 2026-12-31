using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Security;
using Microsoft.Win32.SafeHandles;

namespace Xingzhou;

public sealed record ProbeResult(string State, int LatencyMs, string Summary)
{
    public bool Verified => State == "VERIFIED";
}

internal interface IEngineProcess : IDisposable
{
    int ProcessId { get; }
    bool HasExited { get; }
    int ExitCode { get; }
    Stream StdinStream { get; }
    StreamReader StdoutReader { get; }
    Task DrainStderrAsync();
    Task FinishAsync();
}

internal sealed record EngineRuntimeHooks(
    Func<string, string, string?, IEngineProcess>? Spawn = null,
    Func<Node, Adapter, CancellationToken, Task<ProbeResult>>? Probe = null,
    Func<Node, Node?, (Adapter Primary, Adapter? Backup)>? PickAdapters = null,
    Action? RequireSafeNetworkCheck = null,
    Func<long>? Clock = null,
    TimeSpan? StartTimeout = null,
    TimeSpan? ReceiptTimeout = null,
    TimeSpan? SiteWriteTimeout = null,
    bool EnableTelemetry = true);

public sealed class Engine(Components components)
{
    static readonly HashSet<string> HealthStates = new(StringComparer.Ordinal)
    {
        "VERIFIED", "PORT_BLOCKED", "DNS_FAILED", "TCP_FAILED", "TLS_FAILED", "CERT_FAILED"
    };

    public const int MaxPolicyReloadBytes = 256 * 1024;
    const int MaxPolicyReloadLineChars = 360 * 1024;

    static readonly Regex AppliedLineRx = new(@"\AAPPLIED ([0-9a-f]{32})\z", RegexOptions.Compiled);
    static readonly Regex RejectedLineRx = new(@"\AREJECTED ([0-9a-f]{32}) ([a-z_]{1,24})\z", RegexOptions.Compiled);
    static readonly Regex ReloadLineRx = new(@"\ARELOAD ([0-9a-f]{32}) ([A-Za-z0-9+/=]{4,})\z", RegexOptions.Compiled);

    static readonly JsonSerializerOptions PolicyReloadJsonOpts = new()
    {
        MaxDepth = 8,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        PropertyNameCaseInsensitive = false
    };

    internal sealed record PolicyReloadPayload(
        string Default,
        Rule[] Apps,
        Rule[] Sites,
        bool AskBrowser);

    internal static string EncodePolicyReloadCommand(string ticket, Node policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        if (!Regex.IsMatch(ticket, @"\A[0-9a-f]{32}\z"))
            throw new InputError("无效的策略重载票据。");
        Validation.Rules(policy);
        var payload = new PolicyReloadPayload(policy.Default, [.. policy.Apps], [.. policy.Sites], policy.AskBrowser);
        byte[] utf8 = JsonSerializer.SerializeToUtf8Bytes(payload, PolicyReloadJsonOpts);
        if (utf8.Length > MaxPolicyReloadBytes)
            throw new InputError("规则策略过大，超过 256 KiB 限制。");
        return $"RELOAD {ticket} {Convert.ToBase64String(utf8)}";
    }

    internal static bool TryDecodePolicyReload(string line, out string ticket, out Node? policyPatch)
    {
        ticket = "";
        policyPatch = null;
        if (string.IsNullOrEmpty(line) || line.Length > MaxPolicyReloadLineChars)
            return false;
        var m = ReloadLineRx.Match(line);
        if (!m.Success) return false;
        ticket = m.Groups[1].Value;
        try
        {
            byte[] raw = Convert.FromBase64String(m.Groups[2].Value);
            if (raw.Length == 0 || raw.Length > MaxPolicyReloadBytes)
                return false;
            var payload = JsonSerializer.Deserialize<PolicyReloadPayload>(raw, PolicyReloadJsonOpts);
            if (payload == null || payload.Apps == null || payload.Sites == null)
                return false;
            var candidate = new Node
            {
                Default = payload.Default ?? "",
                Apps = payload.Apps,
                Sites = payload.Sites,
                AskBrowser = payload.AskBrowser
            };
            Validation.Rules(candidate);
            policyPatch = candidate;
            return true;
        }
        catch
        {
            return false;
        }
    }

    TelemetryView latestTelemetry = new(false, "TelemetryUnavailable: 等待会话启动", null, "", ServerCompatState.Unverified);

    public TelemetryView LatestTelemetry => Volatile.Read(ref latestTelemetry);
    public ServerCompatState LatestServerCompat => LatestTelemetry.CompatState;

    sealed class RealEngineProcess(Process proc) : IEngineProcess
    {
        public int ProcessId
        {
            get
            {
                try { return proc.Id; }
                catch { return 0; }
            }
        }
        public bool HasExited
        {
            get
            {
                try { return proc.HasExited; }
                catch { return true; }
            }
        }
        public int ExitCode
        {
            get
            {
                try { return proc.ExitCode; }
                catch { return -1; }
            }
        }
        public Stream StdinStream => proc.StandardInput.BaseStream;
        public StreamReader StdoutReader => proc.StandardOutput;
        public Task DrainStderrAsync() => proc.StandardError.BaseStream.CopyToAsync(Stream.Null);
        public Task FinishAsync() => Finish(proc);
        public void Dispose() => proc.Dispose();
    }

    public static string FormatConflict(string adapter)
    {
        if (string.IsNullOrWhiteSpace(adapter))
            return "已有隧道在线。请先结束原连接，行舟不会替你断开。";
        if (adapter.Equals("XingzhouConnect", StringComparison.OrdinalIgnoreCase))
            return "检测到上次行舟隧道网卡（XingzhouConnect）仍在运行。请先关闭正在运行的行舟连接，或等待旧会话退出后再试。";
        if (adapter.Contains("TokyoDesk", StringComparison.OrdinalIgnoreCase))
            return $"检测到远程工具虚拟网卡「{adapter}」处于活动状态。请先断开或退出对应远程连接后再启动行舟，行舟不会替你断开。";
        return $"检测到其他已连接的隧道网卡「{adapter}」。请先在原客户端中结束该连接，行舟不会替你断开。";
    }

    public static string ActiveConflict()
    {
#if XZ_LAN_LAB
        // Only the separate LAN test assembly embeds isolated-only engines.
        return LabGuard.Conflict();
#else
        var conflict = NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up &&
           (n.Name.Equals("XingzhouConnect", StringComparison.OrdinalIgnoreCase) ||
            n.Name.Contains("TokyoDesk", StringComparison.OrdinalIgnoreCase) ||
            Regex.IsMatch(n.Description, @"(?i)(sing-tun|wireguard|wintun|amneziawg|tokyodesk)") ||
            n.Name.Equals("tun0", StringComparison.OrdinalIgnoreCase))).ToArray();
        if (conflict.Length == 0) return "";
        var hit = conflict.FirstOrDefault(n => n.Name.Equals("XingzhouConnect", StringComparison.OrdinalIgnoreCase)) ?? conflict[0];
        return FormatConflict(hit.Name);
#endif
    }

    static void RequireSafeNetwork()
    {
        string conflict = ActiveConflict();
        if (conflict != "") throw new InputError(conflict);
    }

    public static bool TryParseHealthLine(string line, string expectedMode, out string state, out int latencyMs)
    {
        state = "";
        latencyMs = -1;
        if (string.IsNullOrWhiteSpace(line)) return false;
        string[] parts = line.Trim().Split(' ');
        if (parts.Length is 3 or 4 && parts[0] == "HEALTH" && parts[1] == expectedMode && HealthStates.Contains(parts[2]))
        {
            if (parts.Length == 4 && !TryParseLatency(parts[3], out latencyMs)) return false;
            state = parts[2];
            return true;
        }
        if (parts.Length is 2 or 3 && HealthStates.Contains(parts[0]) && parts[1] == expectedMode)
        {
            if (parts.Length == 3 && !TryParseLatency(parts[2], out latencyMs)) return false;
            state = parts[0];
            return true;
        }
        return false;
    }

    static bool TryParseLatency(string raw, out int ms)
    {
        string trimmed = raw.EndsWith("ms", StringComparison.OrdinalIgnoreCase) ? raw[..^2] : raw;
        return int.TryParse(trimmed, NumberStyles.None, CultureInfo.InvariantCulture, out ms) && ms is >= 0 and <= 600_000;
    }

    public static string SummarizeProbe(string state, int latencyMs) =>
        SummarizeProbe(state, latencyMs, null);

    // R11: Distinguish private DNS vs built-in public-only server gateway when DNS_FAILED occurs.
    public static string SummarizeProbe(string state, int latencyMs, Node? node)
    {
        string lat = latencyMs >= 0 ? $"（{latencyMs} ms）" : "";
        return state switch
        {
            "CHECKED" => "内核已接受配置，尚未测试实际网络。",
            "VERIFIED" => "出口检查通过" + lat + "，系统路由未更改。",
            "PORT_BLOCKED" => "无法连接到服务器端口（疑似防火墙/安全组未放行或国内单端口阻断），请先实测端口或切换端口/启用 REALITY。",
            "DNS_FAILED" when node != null && Validation.IsPrivateV4(node.DNS) =>
                "所选私网 DNS 的 TCP 53 无响应；行舟内置服务端网关仅转发公网目标，请改用公网 DNS 或核对自建服务端策略。",
            "DNS_FAILED" when node?.Protocol is Protocol.Tcp or Protocol.AnyTls =>
                "节点内 DNS（TCP 53 / DoT 853）无响应，未取得可用的公网 DNS 应答，请核对隧道和解析器。",
            "DNS_FAILED" => "所选 DNS 的 TCP 53 无响应，节点内未取得可用的公网 DNS 应答，请核对隧道和解析器。",
            "TCP_FAILED" => "节点内已取得 DNS 应答，未能建立公网 TCP 连接。",
            "CERT_FAILED" => "节点内已建立连接，但远端 TLS 证书校验未通过。",
            "TLS_FAILED" => "节点内已取得 DNS 应答，两个目标都未通过 TLS 校验。",
            _ => "未验证出口，请核对服务端、密钥、路由与端口。"
        };
    }

    static string? FormatDiagnosticDetail(string state, Node node)
    {
        if (state == "PORT_BLOCKED")
            return "服务器端口无响应或疑似被阻断（请检查安全组、端口或启用 REALITY 伪装）";
        if (state != "DNS_FAILED") return null;
        return Validation.IsPrivateV4(node.DNS)
            ? "所选私网 DNS 的 TCP 53 无响应（内置服务端仅转发公网目标）"
            : "所选 DNS 的 TCP 53 无响应";
    }

    Process Launch(string mode, string action, string? telemetryPipeName = null)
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
        if (!string.IsNullOrWhiteSpace(telemetryPipeName))
            start.Environment[TelemetryClient.EnvVarName] = telemetryPipeName;
        return Process.Start(start) ?? throw new InputError("无法启动内核。");
    }

    static async Task SendAsync(Stream stdin, Node node, Adapter? nic, CancellationToken ct, Node? secondary = null)
    {
        byte[] bytes = node.Request(nic, secondary);
        try
        {
            await stdin.WriteAsync(bytes, ct);
            await stdin.WriteAsync(new byte[] { 10 }, ct);
            await stdin.FlushAsync(ct);
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    static Task SendAsync(Process child, Node node, Adapter? nic, CancellationToken ct, Node? secondary = null) =>
        SendAsync(child.StandardInput.BaseStream, node, nic, ct, secondary);

    static async Task Finish(Process child)
    {
        try { child.StandardInput.Close(); } catch (Exception ex) when (ex is IOException or ObjectDisposedException or InvalidOperationException) { }
        try
        {
            if (child.HasExited) return;
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(9));
            try { await child.WaitForExitAsync(timeout.Token); }
            catch (OperationCanceledException)
            {
                try { if (!child.HasExited) child.Kill(true); }
                catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception) { }
                using var killWait = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                try { await child.WaitForExitAsync(killWait.Token); } catch (OperationCanceledException) { }
            }
        }
        catch (InvalidOperationException) { }
    }

    public Task<ProbeResult> CheckDetailed(Node node, bool online, CancellationToken ct = default) =>
        CheckDetailed(node, secondary: null, online, ct);

    public async Task<ProbeResult> CheckDetailed(Node node, Node? secondary, bool online, CancellationToken ct = default)
    {
        Validation.Check(node);
        if (secondary != null)
            Validation.CheckSecondary(Guid.Empty, node, Guid.NewGuid(), secondary);
        Adapter? adapter = null;
        if (online)
        {
            RequireSafeNetwork();
            adapter = Adapter.Pick(node.InterfaceId, Adapter.List());
        }
        return await ProbeInternalAsync(node, online, adapter, ct, secondary);
    }

    internal Task<ProbeResult> ProbeOnUplink(Node node, Adapter adapter, CancellationToken ct)
    {
        Validation.Check(node);
        return ProbeInternalAsync(node, true, adapter, ct);
    }

    async Task<ProbeResult> ProbeInternalAsync(Node n, bool online, Adapter? adapter, CancellationToken stop, Node? secondary = null)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
        timeout.CancelAfter(TimeSpan.FromSeconds(online ? 22 : 13));
        using var proc = Launch(n.Mode, online ? "probe" : "check");
        try
        {
            var errors = proc.StandardError.BaseStream.CopyToAsync(Stream.Null);
            var output = proc.StandardOutput.ReadToEndAsync(timeout.Token);
            await SendAsync(proc, n, adapter, timeout.Token, secondary);
            proc.StandardInput.Close();
            await proc.WaitForExitAsync(timeout.Token);
            await errors;
            string line = (await output).Trim();
            if (!online)
            {
                if (proc.ExitCode != 0 || line != "CHECKED " + n.Mode)
                    throw new InputError("内核拒绝此配置，请核对协议、密钥与主机公钥。");
                return new ProbeResult("CHECKED", -1, SummarizeProbe("CHECKED", -1, n));
            }
            if (proc.ExitCode == 0 && TryParseHealthLine(line, n.Mode, out var state, out var ms))
                return new ProbeResult(state, ms, SummarizeProbe(state, ms, n));
            throw new InputError("未验证出口，请核对服务端、密钥、路由与端口。");
        }
        finally { await Finish(proc); }
    }

    public Task Check(Node n, bool online = false, CancellationToken stop = default) =>
        Check(n, secondary: null, online, stop);

    public async Task Check(Node n, Node? secondary, bool online = false, CancellationToken stop = default)
    {
        var result = await CheckDetailed(n, secondary, online, stop);
        if (!online || result.Verified) return;
        throw new InputError(SummarizeProbe(result.State, result.LatencyMs, n));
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

    static string? StaticSiteVia(Node node, string host) =>
        node.Sites
            .Where(r =>
                string.Equals(r.Match, host, StringComparison.OrdinalIgnoreCase) ||
                (r.Suffix && host.EndsWith("." + r.Match, StringComparison.OrdinalIgnoreCase)))
            .MaxBy(r => r.Match.Length)?.Via;

    // Single-node legacy broker runner preserved for direct callers.
    internal async Task Run(Node n, StreamWriter output, Stream commands, CancellationToken stop, Node? secondary = null)
    {
        Validation.Check(n);
        if (secondary != null)
            Validation.CheckSecondary(Guid.Empty, n, Guid.NewGuid(), secondary);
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
        LabGuard.Stage = "LAUNCH";
#endif
        using var child = Launch(n.Mode, "run");
        using var channel = CancellationTokenSource.CreateLinkedTokenSource(stop);
        Task? receiver = null;
        try
        {
            var errors = child.StandardError.BaseStream.CopyToAsync(Stream.Null);
#if XZ_LAB
            LabGuard.Stage = "FRAME";
#endif
            await SendAsync(child, n, adapter, stop, secondary);
#if XZ_LAB
            LabGuard.Stage = "FIRST_REPLY";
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
                    if (child.HasExited) LabGuard.Stage = "CHILD_" + child.ExitCode;
#endif
                    break;
                }
#if XZ_LAN_LAB
                if (line.StartsWith("APPLIED ", StringComparison.Ordinal))
                    await output.WriteLineAsync("DNS_WFP " + await DnsEvidence.Read());
#endif
                if (line == "STARTED " + n.Mode || AppliedLineRx.IsMatch(line) || RejectedLineRx.IsMatch(line))
                    await output.WriteLineAsync(line.AsMemory(), stop);
                else if (TryParseHealthLine(line, n.Mode, out var state, out var ms))
                    await output.WriteLineAsync(new SessionSnapshot(state, SessionSnapshot.FormatDisplay(state, "primary"), "primary", n.Mode, ms, true, false, false, FormatDiagnosticDetail(state, n)).ToWireLine().AsMemory(), stop);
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

    // Managed broker runtime supporting dual-lane failover, dual-exit AnyTLS split routing,
    // locked session policy (R10), verified rollback (R1), deadlock-free generation lifecycle (R6a/R6b),
    // per-generation SITE receipt tracking (R8), DNS notes (R11), and decoupled TelemetryClient (R12).
    internal Task RunManaged(
        Node primary,
        Node? backup,
        Storage storage,
        StreamWriter output,
        Stream commands,
        CancellationToken stop,
        Guid? primaryId = null,
        Guid? backupId = null,
        Guid? secondaryId = null,
        Node? secondary = null) =>
        RunManagedCore(primary, backup, storage, output, commands, stop, hooks: null, primaryId, backupId, secondaryId, secondary);

    internal async Task RunManagedCore(
        Node primary,
        Node? backup,
        Storage storage,
        StreamWriter output,
        Stream commands,
        CancellationToken stop,
        EngineRuntimeHooks? hooks,
        Guid? primaryId = null,
        Guid? backupId = null,
        Guid? secondaryId = null,
        Node? secondary = null)
    {
        Validation.Check(primary);
        if (backup != null) Validation.CheckBackup(primaryId ?? Guid.Empty, primary, backupId ?? primary.BackupNodeId, backup);
        if (secondary != null)
        {
            Guid pId = primaryId ?? Guid.Empty;
            Guid sId = secondaryId ?? primary.SecondaryNodeId ?? Guid.NewGuid();
            Validation.CheckSecondary(pId, primary, sId, secondary);
        }

        // R10: Lock a single effective routing policy (Default, Apps, Sites, AskBrowser)
        // from primary and project it onto backup for preflight, switch, failback, rollback,
        // and zero-UAC hot policy reload.
        Node primaryTransport = primary;
        Node? backupTransport = backup;
        Node sessionPolicy = primary;
        Node effectivePrimary = primary;
        Node? effectiveBackup = backup?.WithPolicyFrom(sessionPolicy);
        if (effectiveBackup != null) Validation.Check(effectiveBackup);

#if XZ_LAB
        if (hooks == null && LabGuard.CheckTarget(primary) != "") throw new InputError("测试网卡或环境已变化。");
#endif
        if (hooks?.RequireSafeNetworkCheck != null) hooks.RequireSafeNetworkCheck();
        else RequireSafeNetwork();

        Adapter primaryAdapter;
        Adapter? backupAdapter;
        if (hooks?.PickAdapters != null)
        {
            (primaryAdapter, backupAdapter) = hooks.PickAdapters(primary, effectiveBackup);
        }
        else
        {
#if XZ_LAN_LAB
            primaryAdapter = LabGuard.OnLink(primary);
            backupAdapter = null;
#else
            var adapters = Adapter.List();
            primaryAdapter = Adapter.Pick(primary.InterfaceId, adapters);
            backupAdapter = effectiveBackup != null ? Adapter.Pick(effectiveBackup.InterfaceId, adapters) : null;
#endif
        }
        stop.ThrowIfCancellationRequested();

        TimeSpan startTimeout = hooks?.StartTimeout ?? TimeSpan.FromSeconds(15);
        TimeSpan receiptTimeout = hooks?.ReceiptTimeout ?? TimeSpan.FromSeconds(15);
        TimeSpan siteWriteTimeout = hooks?.SiteWriteTimeout ?? TimeSpan.FromSeconds(4);
        bool enableTelemetry = hooks?.EnableTelemetry ?? true;
        Func<long> clockFn = hooks?.Clock ?? (() => Environment.TickCount64);
        Func<string, string, string?, IEngineProcess> spawnFn = hooks?.Spawn ??
            ((mode, action, telemPipe) => new RealEngineProcess(Launch(mode, action, telemPipe)));
        Func<Node, Adapter, CancellationToken, Task<ProbeResult>> probeFn = hooks?.Probe ?? ProbeOnUplink;

        var journal = new HealthJournal(storage);
        var pipeWriteLock = new SemaphoreSlim(1, 1);
        var childLock = new SemaphoreSlim(1, 1);
        var siteLock = new object();

        // R8: Separate confirmed runtime sites from pending per-generation tickets.
        var confirmedSites = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var confirmedOrder = new List<string>();
        var pendingSites = new Dictionary<string, (long Gen, string Host, string Via)>(StringComparer.Ordinal);
        long confirmedGen = 0;

        using var sessionCts = CancellationTokenSource.CreateLinkedTokenSource(stop);
        int parentExited = 0;

        IEngineProcess? activeChild = null;
        CancellationTokenSource? childCts = null;
        Task? childMonitor = null;
        TelemetryClient? activeTelem = null;
        long generationSeq = 0;
        long currentGen = 0;
        var currentMonitorGen = new AsyncLocal<long>();
        string activeLane = "primary";
        Node activeNode = primary;
        bool hasBackup = effectiveBackup != null;

        Node CurrentPolicy() => Volatile.Read(ref sessionPolicy);
        Node NodeFor(string lane) => lane == "backup" && Volatile.Read(ref effectiveBackup) is { } b ? b : Volatile.Read(ref effectivePrimary);
        Adapter AdapterFor(string lane) => lane == "backup" && backupAdapter != null ? backupAdapter : primaryAdapter;
        Node? SecondaryForLane(string lane, Node laneNode)
        {
            if (secondary == null || laneNode.Protocol != Protocol.AnyTls)
                return null;
            Guid? activeLaneId = lane == "backup" ? backupId : primaryId;
            if (secondaryId.HasValue && activeLaneId.HasValue && secondaryId.Value == activeLaneId.Value)
                return null;
            if (laneNode.Host == secondary.Host &&
                laneNode.Port == secondary.Port &&
                laneNode.TlsSni.Equals(secondary.TlsSni, StringComparison.OrdinalIgnoreCase) &&
                laneNode.TlsCertSha256 == secondary.TlsCertSha256 &&
                laneNode.TlsRealityPublicKey == secondary.TlsRealityPublicKey &&
                laneNode.TlsRealityShortId.Equals(secondary.TlsRealityShortId, StringComparison.OrdinalIgnoreCase) &&
                laneNode.TlsPskHex.Equals(secondary.TlsPskHex, StringComparison.OrdinalIgnoreCase))
                return null;
            return secondary;
        }

        async Task EmitPipeAsync(string line, CancellationToken ct = default)
        {
            var token = ct.CanBeCanceled ? ct : sessionCts.Token;
            await pipeWriteLock.WaitAsync(token);
            try { await output.WriteLineAsync(line.AsMemory(), token); }
            finally { pipeWriteLock.Release(); }
        }

        async Task EmitPipeBestEffortAsync(string line)
        {
            if (stop.IsCancellationRequested) return;
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            try
            {
                await pipeWriteLock.WaitAsync(limit.Token);
                try { await output.WriteLineAsync(line.AsMemory(), limit.Token); }
                finally { pipeWriteLock.Release(); }
            }
            catch { }
        }

        async Task EmitSnapshotAsync(string state, string lane, string mode, int ms, bool unexpected)
        {
            var targetNode = NodeFor(lane);
            var snap = new SessionSnapshot(
                state,
                SessionSnapshot.FormatDisplay(state, lane),
                lane,
                mode,
                ms,
                !unexpected && state != "DISCONNECTED",
                hasBackup,
                unexpected,
                FormatDiagnosticDetail(state, targetNode),
                LatestTelemetry);
            if (unexpected)
                await EmitPipeBestEffortAsync(snap.ToWireLine());
            else
                await EmitPipeAsync(snap.ToWireLine());
        }

        async Task FailPendingSitesForGenAsync(long gen, string reason)
        {
            List<string> toReject = [];
            lock (siteLock)
            {
                foreach (var kv in pendingSites)
                {
                    if (gen == 0 || kv.Value.Gen == gen)
                        toReject.Add(kv.Key);
                }
                foreach (string ticket in toReject)
                    pendingSites.Remove(ticket);
            }
            foreach (string ticket in toReject)
                await EmitPipeBestEffortAsync($"REJECTED {ticket} {reason}");
        }

        async Task<bool> WriteChildLineAsync(string line, long expectedGen, TimeSpan timeout, CancellationToken ct)
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(timeout);
            await childLock.WaitAsync(limit.Token);
            try
            {
                if (activeChild == null || activeChild.HasExited ||
                    (expectedGen > 0 && Volatile.Read(ref currentGen) != expectedGen))
                    return false;
                byte[] payload = Encoding.ASCII.GetBytes(line + "\n");
                await activeChild.StdinStream.WriteAsync(payload, limit.Token);
                await activeChild.StdinStream.FlushAsync(limit.Token);
                return true;
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or InvalidOperationException or OperationCanceledException)
            {
                return false;
            }
            finally { childLock.Release(); }
        }

        async Task StopActiveChildAsync()
        {
            IEngineProcess? oldChild;
            CancellationTokenSource? oldCts;
            Task? oldMonitor;
            TelemetryClient? oldTelem;
            long oldGen;

            await childLock.WaitAsync();
            try
            {
                oldChild = activeChild;
                oldCts = childCts;
                oldMonitor = childMonitor;
                oldTelem = activeTelem;
                oldGen = Volatile.Read(ref currentGen);
                activeChild = null;
                childCts = null;
                childMonitor = null;
                activeTelem = null;
                Volatile.Write(ref currentGen, 0);
            }
            finally { childLock.Release(); }

            // R6b: Cancel old generation CTS BEFORE stopping child or awaiting old monitor so
            // any monitor blocked on FailoverSupervisor.gate aborts immediately without deadlock.
            if (oldCts != null)
            {
                try { await oldCts.CancelAsync(); } catch (ObjectDisposedException) { }
            }
            if (oldGen > 0)
            {
                await FailPendingSitesForGenAsync(oldGen, "no_engine");
            }
            if (oldTelem != null)
            {
                try { await oldTelem.DisposeAsync(); } catch { }
            }
            if (oldChild != null)
            {
                try { await oldChild.FinishAsync(); } catch { }
                try { oldChild.Dispose(); } catch { }
            }
            if (oldMonitor != null && oldGen != currentMonitorGen.Value)
            {
                try { await oldMonitor.WaitAsync(TimeSpan.FromSeconds(5)); } catch { }
            }
            oldCts?.Dispose();
        }

        FailoverSupervisor? supervisor = null;

        // R1 + R6a + R6b + R8 + R12:
        // Never calls supervisor.OnHealthAsync while gate could be held.
        // Returns any buffered health result out so callers handle it outside supervisor.gate.
        async Task<(bool Started, ProbeResult? BufferedHealth, long Gen)> StartLaneAsync(
            string lane,
            bool waitForReceipt,
            bool emitSwitching,
            CancellationToken ct,
            Node? nodeOverride = null,
            bool pruneSupersededSites = false)
        {
            var node = nodeOverride ?? NodeFor(lane);
            var adapter = AdapterFor(lane);
            if (emitSwitching)
            {
                try { await EmitSnapshotAsync("SWITCHING", lane, node.Mode, -1, false); } catch { }
            }
            await StopActiveChildAsync();

            long gen = Interlocked.Increment(ref generationSeq);

            // R12: Strictly optional, decoupled per-generation TelemetryClient.
            TelemetryClient? telem = null;
            if (enableTelemetry)
            {
                try
                {
                    telem = new TelemetryClient(
                        minServerRev: string.IsNullOrWhiteSpace(node.TlsMinServerRev) ? XingzhouContract.DefaultMinServerRev : node.TlsMinServerRev,
                        onUpdated: view =>
                        {
                            if (Volatile.Read(ref currentGen) != gen) return;
                            Volatile.Write(ref latestTelemetry, view);
                            _ = EmitPipeBestEffortAsync("TELEM " + TelemetryClient.SerializeView(view));
                        });
                    telem.Start();
                }
                catch
                {
                    if (telem != null) { try { await telem.DisposeAsync(); } catch { } }
                    telem = null;
                }
            }

#if XZ_LAB
            LabGuard.Stage = "LAUNCH";
#endif
            IEngineProcess child;
            try
            {
                child = spawnFn(node.Mode, "run", telem?.PipeName);
                if (telem != null && child.ProcessId > 0)
                    telem.AttachChild(child.ProcessId);
            }
            catch
            {
                if (telem != null) { try { await telem.DisposeAsync(); } catch { } }
                return (false, null, 0);
            }

            var localCts = CancellationTokenSource.CreateLinkedTokenSource(sessionCts.Token);
            var errors = child.DrainStderrAsync();
            try
            {
#if XZ_LAB
                LabGuard.Stage = "FRAME";
#endif
                using var startLimit = CancellationTokenSource.CreateLinkedTokenSource(ct, localCts.Token);
                startLimit.CancelAfter(startTimeout);
                await SendAsync(child.StdinStream, node, adapter, startLimit.Token, SecondaryForLane(lane, node));
#if XZ_LAB
                LabGuard.Stage = "FIRST_REPLY";
#endif
                string? startedLine = await child.StdoutReader.ReadLineAsync(startLimit.Token);
                if (startedLine != "STARTED " + node.Mode)
                {
#if XZ_LAB
                    if (startedLine == null && child.HasExited) LabGuard.Stage = "CHILD_" + child.ExitCode;
#endif
                    throw new IOException("Engine did not emit STARTED.");
                }

                // R8: Replay only previously confirmed runtime SITE rules and track actual confirmations.
                // During hot policy reload, runtime overrides superseded by the new saved policy are pruned cleanly.
                List<(string Host, string Via)> replay;
                bool hasWebApp = node.Apps.Any(a => a.Via == "web");
                if (pruneSupersededSites && !hasWebApp)
                {
                    replay = [];
                }
                else
                {
                    lock (siteLock)
                    {
                        replay = confirmedOrder
                            .Where(h => confirmedSites.ContainsKey(h))
                            .Select(h => (h, confirmedSites[h]))
                            .ToList();
                    }
                }

                var replayedConfirmed = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                var replayedOrder = new List<string>();
                int replayRejected = 0;
                ProbeResult? bufferedHealth = null;

                foreach (var (host, via) in replay)
                {
                    string? staticVia = StaticSiteVia(node, host);
                    if (staticVia != null)
                    {
                        if (!pruneSupersededSites && !string.Equals(staticVia, via, StringComparison.Ordinal))
                        {
                            replayRejected++;
                            try { journal.Record("site", lane, node.Mode, "REJECTED", -1, "site_rejected_conflict"); } catch { }
                        }
                        continue;
                    }
                    if (node.Sites.Length + replayedConfirmed.Count >= 512)
                    {
                        replayRejected++;
                        try { journal.Record("site", lane, node.Mode, "REJECTED", -1, "site_rejected_full"); } catch { }
                        continue;
                    }

                    string ticket = Guid.NewGuid().ToString("N");
                    byte[] cmd = Encoding.ASCII.GetBytes($"SITE {ticket} {via} {host}\n");
                    await child.StdinStream.WriteAsync(cmd, startLimit.Token);
                    await child.StdinStream.FlushAsync(startLimit.Token);

                    while (true)
                    {
                        string? reply = await child.StdoutReader.ReadLineAsync(startLimit.Token);
                        if (reply == null) throw new IOException("Engine exited during rule replay.");
                        if (reply == "APPLIED " + ticket)
                        {
                            replayedConfirmed[host] = via;
                            replayedOrder.Add(host);
                            break;
                        }
                        var rej = RejectedLineRx.Match(reply);
                        if (rej.Success && rej.Groups[1].Value == ticket)
                        {
                            replayRejected++;
                            string rejReason = rej.Groups[2].Value;
                            string note = rejReason == "full" ? "site_rejected_full" : "site_rejected_conflict";
                            try { journal.Record("site", lane, node.Mode, "REJECTED", -1, note); } catch { }
                            break;
                        }
                        if (TryParseHealthLine(reply, node.Mode, out var hs, out var hms))
                        {
                            bufferedHealth = new ProbeResult(hs, hms, SummarizeProbe(hs, hms, node));
                            continue;
                        }
                        throw new IOException("Unexpected engine reply during rule replay.");
                    }
                }

                if (replayRejected > 0)
                {
                    try { journal.Record("site", lane, node.Mode, "REJECTED", -1, "site_replay_partial"); } catch { }
                }

                // R1: Switching and rollback BOTH verify live health receipt before declaring ready.
                if (waitForReceipt)
                {
                    if (bufferedHealth == null)
                    {
                        using var receiptLimit = CancellationTokenSource.CreateLinkedTokenSource(ct, localCts.Token);
                        receiptLimit.CancelAfter(receiptTimeout);
                        while (bufferedHealth == null)
                        {
                            string? line = await child.StdoutReader.ReadLineAsync(receiptLimit.Token);
                            if (line == null) break;
                            if (TryParseHealthLine(line, node.Mode, out var hs, out var hms))
                                bufferedHealth = new ProbeResult(hs, hms, SummarizeProbe(hs, hms, node));
                        }
                    }
                    if (bufferedHealth is not { Verified: true } || child.HasExited)
                        throw new IOException("Engine did not verify health receipt.");
                }

                await childLock.WaitAsync(ct);
                try
                {
                    if (child.HasExited)
                        throw new IOException("Engine exited before activation.");
                    lock (siteLock)
                    {
                        confirmedSites = replayedConfirmed;
                        confirmedOrder = replayedOrder;
                        confirmedGen = gen;
                    }
                    activeChild = child;
                    childCts = localCts;
                    activeTelem = telem;
                    activeLane = lane;
                    activeNode = node;
                    Volatile.Write(ref currentGen, gen);
                    childMonitor = Task.Run(() =>
                    {
                        currentMonitorGen.Value = gen;
                        return MonitorChildAsync(child, node, lane, gen, localCts, errors);
                    });
                }
                finally { childLock.Release(); }

                return (true, bufferedHealth, gen);
            }
            catch
            {
                if (telem != null) { try { await telem.DisposeAsync(); } catch { } }
                try { await child.FinishAsync(); } catch { }
                try { child.Dispose(); } catch { }
                localCts.Dispose();
                return (false, null, 0);
            }
        }

        async Task HandleDecisionOutcomeAsync(FailoverDecision decision, long sourceGen, CancellationTokenSource sourceCts)
        {
            if (decision.UnexpectedDrop)
            {
                await StopActiveChildAsync();
                await FailPendingSitesForGenAsync(0, "no_engine");
                var targetNode = NodeFor(decision.ActiveLane);
                await EmitSnapshotAsync("FAULT", decision.ActiveLane, targetNode.Mode, -1, unexpected: true);
                await sessionCts.CancelAsync();
                return;
            }

            bool isTransition = decision.Action is "SWITCHED" or "RETURNED" or "RESTARTED" or "ROLLED_BACK";
            if (!isTransition && (Volatile.Read(ref currentGen) != sourceGen || sourceCts.IsCancellationRequested))
                return;

            var activeTargetNode = NodeFor(decision.ActiveLane);
            await EmitSnapshotAsync(decision.State, decision.ActiveLane, activeTargetNode.Mode, decision.LatencyMs, false);
        }

        async Task MonitorChildAsync(IEngineProcess child, Node node, string lane, long gen, CancellationTokenSource localCts, Task errors)
        {
            try
            {
                while (!localCts.IsCancellationRequested && Volatile.Read(ref currentGen) == gen)
                {
                    string? line = await child.StdoutReader.ReadLineAsync(localCts.Token);
                    if (line == null)
                    {
#if XZ_LAB
                        if (child.HasExited) LabGuard.Stage = "CHILD_" + child.ExitCode;
#endif
                        break;
                    }
                    if (localCts.IsCancellationRequested || Volatile.Read(ref currentGen) != gen)
                        return;
#if XZ_LAN_LAB
                    if (line.StartsWith("APPLIED ", StringComparison.Ordinal))
                        await EmitPipeAsync("DNS_WFP " + await DnsEvidence.Read());
#endif
                    // R8: Generation-checked SITE APPLIED receipt.
                    var appliedMatch = AppliedLineRx.Match(line);
                    if (appliedMatch.Success)
                    {
                        string ticket = appliedMatch.Groups[1].Value;
                        bool validForGen = false;
                        lock (siteLock)
                        {
                            if (Volatile.Read(ref currentGen) == gen &&
                                pendingSites.TryGetValue(ticket, out var pending) &&
                                pending.Gen == gen)
                            {
                                pendingSites.Remove(ticket);
                                if (!confirmedSites.ContainsKey(pending.Host))
                                    confirmedOrder.Add(pending.Host);
                                confirmedSites[pending.Host] = pending.Via;
                                confirmedGen = gen;
                                validForGen = true;
                            }
                        }
                        if (validForGen)
                        {
                            try { journal.Record("site", lane, node.Mode, "APPLIED", -1, "site_applied"); } catch { }
                            await EmitPipeAsync(line);
                        }
                        continue;
                    }

                    // R8: Generation-checked SITE REJECTED receipt.
                    var rejectedMatch = RejectedLineRx.Match(line);
                    if (rejectedMatch.Success)
                    {
                        string ticket = rejectedMatch.Groups[1].Value;
                        string reason = rejectedMatch.Groups[2].Value;
                        bool validForGen = false;
                        lock (siteLock)
                        {
                            if (pendingSites.TryGetValue(ticket, out var pending) && pending.Gen == gen)
                            {
                                pendingSites.Remove(ticket);
                                validForGen = true;
                            }
                        }
                        if (validForGen)
                        {
                            string note = reason == "full" ? "site_rejected_full" : "site_rejected_conflict";
                            try { journal.Record("site", lane, node.Mode, "REJECTED", -1, note); } catch { }
                            await EmitPipeAsync(line);
                        }
                        continue;
                    }

                    if (TryParseHealthLine(line, node.Mode, out var state, out var ms))
                    {
                        if (state == "DNS_FAILED" && Validation.IsPrivateV4(node.DNS))
                        {
                            try { journal.Record("health", lane, node.Mode, "DNS_FAILED", ms, "dns_private_gateway_warn"); } catch { }
                        }
                        // R6b: acquire gate using localCts.Token (generation-scoped), execute with sessionCts.Token!
                        var decision = await supervisor!.OnHealthAsync(
                            new ProbeResult(state, ms, SummarizeProbe(state, ms, node)),
                            acquireCt: localCts.Token,
                            executionCt: sessionCts.Token);
                        await HandleDecisionOutcomeAsync(decision, gen, localCts);
                        if (decision.Action == "RECHECK" && !localCts.IsCancellationRequested && Volatile.Read(ref currentGen) == gen)
                        {
                            var recheckCt = localCts.Token;
                            _ = Task.Run(async () =>
                            {
                                try
                                {
                                    await Task.Delay(3000, recheckCt);
                                    await WriteChildLineAsync("PROBE", gen, siteWriteTimeout, recheckCt);
                                }
                                catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException) { }
                            });
                        }
                        if (Volatile.Read(ref currentGen) != gen || localCts.IsCancellationRequested) return;
                        continue;
                    }
                    throw new InputError("内核通信异常。");
                }

                if (stop.IsCancellationRequested || localCts.IsCancellationRequested ||
                    sessionCts.IsCancellationRequested || Volatile.Read(ref parentExited) != 0 ||
                    Volatile.Read(ref currentGen) != gen)
                {
                    try { await errors.WaitAsync(TimeSpan.FromSeconds(2)); } catch { }
                }
                else
                {
                    await FailPendingSitesForGenAsync(gen, "no_engine");
#if XZ_LAB
                    // In lab runs without backup, propagate immediate unexpected exit.
                    if (!hasBackup)
                    {
                        await sessionCts.CancelAsync();
                        return;
                    }
#endif
                    var decision = await supervisor!.OnUnexpectedExit(
                        acquireCt: localCts.Token,
                        executionCt: sessionCts.Token);
                    await HandleDecisionOutcomeAsync(decision, gen, localCts);
                }
            }
            catch (OperationCanceledException) when (localCts.IsCancellationRequested || sessionCts.IsCancellationRequested) { }
            catch
            {
                if (!stop.IsCancellationRequested && !localCts.IsCancellationRequested &&
                    !sessionCts.IsCancellationRequested && Volatile.Read(ref parentExited) == 0 &&
                    Volatile.Read(ref currentGen) == gen)
                {
                    await StopActiveChildAsync();
                    await FailPendingSitesForGenAsync(0, "no_engine");
                    await EmitSnapshotAsync("FAULT", lane, node.Mode, -1, unexpected: true);
                    await sessionCts.CancelAsync();
                }
            }
        }

        // Dual-exit mode (secondary != null) NEVER silently auto-switches away from the primary exit;
        // explicit manual SWITCH remains available when a backup lane is configured.
        bool effectiveAutoFailover = primary.AutoFailover && hasBackup && secondary == null;
        supervisor = new FailoverSupervisor(
            hasBackup,
            effectiveAutoFailover,
            clockFn,
            (lane, ct) => probeFn(NodeFor(lane), AdapterFor(lane), ct),
            async (lane, ct) => (await StartLaneAsync(lane, waitForReceipt: true, emitSwitching: true, ct)).Started,
            (kind, lane, state, ms, note) =>
            {
                try { journal.Record(kind, lane, NodeFor(lane).Mode, state, ms, note); } catch { }
            },
            // R1: Rollback MUST verify live health receipt before claiming ROLLED_BACK.
            rollbackLane: async (lane, ct) => (await StartLaneAsync(lane, waitForReceipt: true, emitSwitching: true, ct)).Started);

        try
        {
            journal.Record("session", "primary", primary.Mode, "STARTING");
            var (started, initialHealth, initialGen) = await StartLaneAsync("primary", waitForReceipt: false, emitSwitching: false, sessionCts.Token);
            if (!started) throw new InputError("内核未能启动。");

            await EmitSnapshotAsync("STARTED", "primary", primary.Mode, -1, false);
            if (initialHealth != null && Volatile.Read(ref currentGen) == initialGen)
            {
                // R6a: Processed cleanly OUTSIDE supervisor.gate.
                var d = await supervisor.OnHealthAsync(initialHealth, sessionCts.Token);
                if (d.UnexpectedDrop)
                {
                    await StopActiveChildAsync();
                    await EmitSnapshotAsync("FAULT", d.ActiveLane, NodeFor(d.ActiveLane).Mode, -1, unexpected: true);
                    await sessionCts.CancelAsync();
                }
                else
                {
                    await EmitSnapshotAsync(d.State, d.ActiveLane, NodeFor(d.ActiveLane).Mode, d.LatencyMs, false);
                }
            }

            using var pipeReader = new StreamReader(commands, Encoding.UTF8, false, 1024, leaveOpen: true);
            while (!sessionCts.IsCancellationRequested)
            {
                string? cmd;
                try { cmd = await pipeReader.ReadLineAsync(sessionCts.Token); }
                catch (IOException) { cmd = null; }
                catch (ObjectDisposedException) { cmd = null; }
                if (cmd == null)
                {
                    Interlocked.Exchange(ref parentExited, 1);
                    await sessionCts.CancelAsync();
                    break;
                }
                if (cmd == "PROBE")
                {
                    long g = Volatile.Read(ref currentGen);
                    if (g > 0) await WriteChildLineAsync("PROBE", g, siteWriteTimeout, sessionCts.Token);
                    continue;
                }
                if (cmd is "SWITCH primary" or "SWITCH backup")
                {
                    string target = cmd[7..];
                    try
                    {
                        var decision = await supervisor.ManualSwitch(target, sessionCts.Token);
                        if (decision.UnexpectedDrop)
                        {
                            await StopActiveChildAsync();
                            await FailPendingSitesForGenAsync(0, "no_engine");
                            await EmitSnapshotAsync("FAULT", decision.ActiveLane, NodeFor(decision.ActiveLane).Mode, -1, unexpected: true);
                            await sessionCts.CancelAsync();
                            break;
                        }
                        await EmitSnapshotAsync(decision.State, decision.ActiveLane, NodeFor(decision.ActiveLane).Mode, decision.LatencyMs, false);
                    }
                    catch (InputError)
                    {
                        await EmitSnapshotAsync(supervisor.LastState, supervisor.ActiveLane, NodeFor(supervisor.ActiveLane).Mode, supervisor.LastLatencyMs, false);
                    }
                    continue;
                }
                if (cmd.StartsWith("RELOAD ", StringComparison.Ordinal))
                {
                    string[] reloadParts = cmd.Split(' ', 3);
                    string rawTicket = reloadParts.Length >= 2 && Regex.IsMatch(reloadParts[1], @"\A[0-9a-f]{32}\z")
                        ? reloadParts[1]
                        : "";
                    if (!TryDecodePolicyReload(cmd, out var parsedTicket, out var patch) || patch == null)
                    {
                        try { journal.Record("policy", activeLane, activeNode.Mode, "REJECTED", -1, "policy_reload_failed"); } catch { }
                        if (rawTicket != "")
                            await EmitPipeAsync($"RELOAD_FAILED {rawTicket} invalid_policy");
                        continue;
                    }

                    Node nextPolicy = primaryTransport.WithPolicyFrom(patch);
                    Node nextPrimary = primaryTransport.WithPolicyFrom(nextPolicy);
                    Node? nextBackup = backupTransport?.WithPolicyFrom(nextPolicy);
                    try
                    {
                        Validation.Check(nextPrimary);
                        if (nextBackup != null) Validation.Check(nextBackup);
                    }
                    catch (InputError)
                    {
                        try { journal.Record("policy", activeLane, activeNode.Mode, "REJECTED", -1, "policy_reload_failed"); } catch { }
                        await EmitPipeAsync($"RELOAD_FAILED {parsedTicket} invalid_policy");
                        continue;
                    }

                    int reloadLatencyMs = -1;
                    int rollbackLatencyMs = -1;

                    var decision = await supervisor.ReloadPolicyAsync(
                        applyOnLane: async (lane, ct) =>
                        {
                            Node targetNode = lane == "backup" && nextBackup != null ? nextBackup : nextPrimary;
                            var (ok, health, _) = await StartLaneAsync(
                                lane,
                                waitForReceipt: true,
                                emitSwitching: false,
                                ct,
                                nodeOverride: targetNode,
                                pruneSupersededSites: true);
                            if (!ok) return false;
                            Volatile.Write(ref sessionPolicy, nextPolicy);
                            Volatile.Write(ref effectivePrimary, nextPrimary);
                            Volatile.Write(ref effectiveBackup, nextBackup);
                            reloadLatencyMs = health?.LatencyMs ?? -1;
                            return true;
                        },
                        rollbackOnLane: async (lane, ct) =>
                        {
                            var (ok, health, _) = await StartLaneAsync(
                                lane,
                                waitForReceipt: true,
                                emitSwitching: false,
                                ct);
                            if (!ok) return false;
                            rollbackLatencyMs = health?.LatencyMs ?? -1;
                            return true;
                        },
                        ct: sessionCts.Token);

                    if (decision.UnexpectedDrop)
                    {
                        await StopActiveChildAsync();
                        await FailPendingSitesForGenAsync(0, "no_engine");
                        await EmitPipeBestEffortAsync($"RELOAD_FAILED {parsedTicket} double_fault");
                        await EmitSnapshotAsync("FAULT", decision.ActiveLane, NodeFor(decision.ActiveLane).Mode, -1, unexpected: true);
                        await sessionCts.CancelAsync();
                        break;
                    }

                    if (decision.Action == "RELOADED")
                    {
                        await EmitPipeAsync($"RELOADED {parsedTicket}");
                        await EmitSnapshotAsync("VERIFIED", decision.ActiveLane, NodeFor(decision.ActiveLane).Mode, reloadLatencyMs, false);
                    }
                    else
                    {
                        await EmitPipeAsync($"RELOAD_FAILED {parsedTicket} start_failed");
                        await EmitSnapshotAsync("VERIFIED", decision.ActiveLane, NodeFor(decision.ActiveLane).Mode, rollbackLatencyMs, false);
                    }
                    continue;
                }
                string[] parts = cmd.Split(' ');
                if (parts.Length == 4 && parts[0] == "SITE" &&
                    Regex.IsMatch(parts[1], @"\A[0-9a-f]{32}\z") &&
                    parts[2] is "proxy" or "secondary" or "direct" &&
                    Validation.Domain(parts[3]) == parts[3])
                {
                    string ticket = parts[1], via = parts[2], host = parts[3];

                    // R8: Verify live engine generation before deciding; never pre-record unconfirmed rules.
                    IEngineProcess? liveChild;
                    long liveGen;
                    Node liveNode;
                    await childLock.WaitAsync(sessionCts.Token);
                    try
                    {
                        liveChild = activeChild;
                        liveGen = Volatile.Read(ref currentGen);
                        liveNode = activeNode;
                    }
                    finally { childLock.Release(); }

                    if (liveChild == null || liveChild.HasExited || liveGen <= 0)
                    {
                        try { journal.Record("site", activeLane, liveNode.Mode, "REJECTED", -1, "site_rejected_no_engine"); } catch { }
                        await EmitPipeAsync($"REJECTED {ticket} no_engine");
                        continue;
                    }

                    Node curPolicy = CurrentPolicy();
                    string? staticVia = StaticSiteVia(curPolicy, host);
                    if (staticVia != null)
                    {
                        if (string.Equals(staticVia, via, StringComparison.Ordinal))
                        {
                            await EmitPipeAsync("APPLIED " + ticket);
                        }
                        else
                        {
                            try { journal.Record("site", activeLane, liveNode.Mode, "REJECTED", -1, "site_rejected_conflict"); } catch { }
                            await EmitPipeAsync($"REJECTED {ticket} conflict");
                        }
                        continue;
                    }

                    string? immediateReply = null;
                    lock (siteLock)
                    {
                        if (confirmedGen == liveGen && confirmedSites.TryGetValue(host, out var existingVia))
                        {
                            immediateReply = string.Equals(existingVia, via, StringComparison.Ordinal)
                                ? "APPLIED " + ticket
                                : $"REJECTED {ticket} conflict";
                        }
                        else if (pendingSites.Values.Any(p => p.Gen == liveGen && string.Equals(p.Host, host, StringComparison.OrdinalIgnoreCase)))
                        {
                            immediateReply = $"REJECTED {ticket} conflict";
                        }
                        else
                        {
                            int pendingForGen = pendingSites.Values.Count(p => p.Gen == liveGen);
                            int confirmedCount = confirmedGen == liveGen ? confirmedSites.Count : 0;
                            if (curPolicy.Sites.Length + confirmedCount + pendingForGen >= 512)
                            {
                                immediateReply = $"REJECTED {ticket} full";
                            }
                            else
                            {
                                pendingSites[ticket] = (liveGen, host, via);
                            }
                        }
                    }

                    if (immediateReply != null)
                    {
                        if (immediateReply.StartsWith("REJECTED ", StringComparison.Ordinal))
                        {
                            string note = immediateReply.EndsWith(" full", StringComparison.Ordinal)
                                ? "site_rejected_full"
                                : "site_rejected_conflict";
                            try { journal.Record("site", activeLane, liveNode.Mode, "REJECTED", -1, note); } catch { }
                        }
                        await EmitPipeAsync(immediateReply);
                        continue;
                    }

                    bool written = await WriteChildLineAsync(cmd, liveGen, siteWriteTimeout, sessionCts.Token);
                    if (!written)
                    {
                        bool removed;
                        lock (siteLock) removed = pendingSites.Remove(ticket);
                        if (removed)
                        {
                            try { journal.Record("site", activeLane, liveNode.Mode, "REJECTED", -1, "site_rejected_timeout"); } catch { }
                            await EmitPipeAsync($"REJECTED {ticket} timeout");
                        }
                    }
                }
            }
        }
        catch (OperationCanceledException) when (sessionCts.IsCancellationRequested) { }
        finally
        {
            await sessionCts.CancelAsync();
            await StopActiveChildAsync();
            await FailPendingSitesForGenAsync(0, "no_engine");
            Volatile.Write(ref latestTelemetry, new TelemetryView(false, "TelemetryUnavailable: 会话已结束", null, "", ServerCompatState.Unverified));
            try { journal.Record("session", activeLane, activeNode.Mode, "DISCONNECTED"); } catch { }
            supervisor.Dispose();
            pipeWriteLock.Dispose();
            childLock.Dispose();
        }
    }
}

public sealed class Session : IAsyncDisposable
{
    [DllImport("kernel32.dll")] static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);
    [DllImport("kernel32.dll")] static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetConsoleCtrlHandler(ConsoleCtrlHandler? handler, bool add);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);

    delegate bool ConsoleCtrlHandler(uint ctrlType);
    const uint CTRL_CLOSE_EVENT = 2;
    const uint CTRL_LOGOFF_EVENT = 5;
    const uint CTRL_SHUTDOWN_EVENT = 6;

    internal static bool IsShutdownCtrlEvent(uint ctrlType) =>
        ctrlType is CTRL_CLOSE_EVENT or CTRL_LOGOFF_EVENT or CTRL_SHUTDOWN_EVENT;

    static readonly Regex RejectedWireRx = new(@"\AREJECTED ([0-9a-f]{32}) ([a-z_]{1,24})\z", RegexOptions.Compiled);
    static readonly Regex ReloadedWireRx = new(@"\ARELOADED ([0-9a-f]{32})\z", RegexOptions.Compiled);
    static readonly Regex ReloadFailedWireRx = new(@"\ARELOAD_FAILED ([0-9a-f]{32}) ([a-z_]{1,24})\z", RegexOptions.Compiled);

    // CurrentUserOnly on the client compares the token's default *owner*
    // (often Administrators after UAC). Bind the authenticated pipe to
    // the user SID and token owner of the exact desktop process, even when
    // either or both sides run elevated (e.g., Run as Administrator or CI).
    public static bool MatchesDesktop(NamedPipeClientStream pipe, Process parent)
    {
        using var self = Process.GetCurrentProcess();
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint pid) || pid != parent.Id || parent.HasExited ||
            !string.Equals(parent.MainModule?.FileName, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase) ||
            parent.SessionId != self.SessionId) return false;
        using var me = WindowsIdentity.GetCurrent();
        if (me.User is not { } sid) return false;
        if (pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier pipeOwner) return false;
        if (!OpenProcessToken(parent.SafeHandle, 0x0008 /* TOKEN_QUERY */, out var token)) return false;
        using (token)
        using (var peer = new WindowsIdentity(token.DangerousGetHandle()))
        {
            if (peer.User is not { } peerSid || !sid.Equals(peerSid) || parent.HasExited) return false;
            return sid.Equals(pipeOwner) || (peer.Owner is { } peerOwner && peerOwner.Equals(pipeOwner));
        }
    }

    static string Channel(Guid id) => "Xingzhou.Connect." + id.ToString("N");
    readonly Guid token = Guid.NewGuid();
    readonly CancellationTokenSource shutdown = new();
    NamedPipeServerStream? server;
    Process? broker;
    readonly ConcurrentDictionary<string, TaskCompletionSource<(bool Applied, string Reason)>> changes = new();
    readonly ConcurrentDictionary<string, TaskCompletionSource<(bool Reloaded, string Reason)>> reloads = new();
    readonly SemaphoreSlim sending = new(1, 1);
    readonly SemaphoreSlim reloading = new(1, 1);
    TelemetryView currentTelemetry = new(false, "TelemetryUnavailable: 等待遥测连接", null, "", ServerCompatState.Unverified);
    int disposed;

    public TelemetryView CurrentTelemetry => Volatile.Read(ref currentTelemetry);
    public ServerCompatState ServerCompat => CurrentTelemetry.CompatState;
    public event Action<TelemetryView>? TelemetryUpdated;

    static string FormatSiteRejection(string reason) => reason switch
    {
        "conflict" => "该域名已存在不同出口规则，未能应用。",
        "full" => "网站规则已达 512 条上限，无法继续添加。",
        "no_engine" => "当前没有存活的代理内核，规则未应用。",
        "timeout" => "等待内核确认规则超时，规则未应用。",
        _ => "内核拒绝了该网站规则，未能应用。"
    };

    public async Task ApplySite(string host, string via)
    {
        if (Volatile.Read(ref disposed) != 0 || server is not { IsConnected: true } || via is not ("proxy" or "secondary" or "direct") || Validation.Domain(host) != host)
            throw new InputError("浏览器请求或当前会话不可用。");
        CancellationTokenSource timeout;
        try { timeout = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token); }
        catch (ObjectDisposedException) { throw new InputError("当前会话已结束。"); }
        using (timeout)
        {
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            try { await sending.WaitAsync(timeout.Token); }
            catch (ObjectDisposedException) { throw new InputError("当前会话已结束。"); }
            string id = Guid.NewGuid().ToString("N");
            try
            {
                var ack = new TaskCompletionSource<(bool Applied, string Reason)>(TaskCreationOptions.RunContinuationsAsynchronously);
                changes[id] = ack;
                await server.WriteAsync(Encoding.ASCII.GetBytes($"SITE {id} {via} {host}\n"), timeout.Token);
                await server.FlushAsync(timeout.Token);
                var (applied, reason) = await ack.Task.WaitAsync(timeout.Token);
                if (!applied)
                    throw new InputError(FormatSiteRejection(reason));
            }
            catch (OperationCanceledException) when (!shutdown.IsCancellationRequested)
            {
                throw new InputError(FormatSiteRejection("timeout"));
            }
            finally
            {
                changes.TryRemove(id, out _);
                try { sending.Release(); } catch (ObjectDisposedException) { }
            }
        }
    }

    public async Task RequestProbe(CancellationToken ct = default)
    {
        await SendCommandAsync("PROBE", ct);
    }

    public async Task SwitchLane(string targetLane, CancellationToken ct = default)
    {
        if (targetLane is not ("primary" or "backup"))
            throw new InputError("无效的切换目标。");
        await SendCommandAsync("SWITCH " + targetLane, ct);
    }

    static string FormatReloadFailure(string reason) => reason switch
    {
        "invalid_policy" => "规则策略格式无效，未应用变更。",
        "start_failed" => "新规则内核校验未通过，已自动回滚至原规则并保持连接。",
        "double_fault" => "新规则与回滚校验均未通过，连接已安全断开。",
        "timeout" => "等待规则热更新响应超时。",
        _ => "当前会话不可用，规则热更新未完成。"
    };

    public async Task ReloadPolicyAsync(Node updatedPolicy, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(updatedPolicy);
        Validation.Rules(updatedPolicy);
        if (Volatile.Read(ref disposed) != 0 || server is not { IsConnected: true })
            throw new InputError("当前未连接，无法热更新规则。");

        string ticket = Guid.NewGuid().ToString("N");
        string wireLine = Engine.EncodePolicyReloadCommand(ticket, updatedPolicy);

        CancellationTokenSource timeout;
        try { timeout = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token, ct); }
        catch (ObjectDisposedException) { throw new InputError("当前会话已结束。"); }
        using (timeout)
        {
            timeout.CancelAfter(TimeSpan.FromSeconds(45));
            try { await reloading.WaitAsync(timeout.Token); }
            catch (ObjectDisposedException) { throw new InputError("当前会话已结束。"); }
            try
            {
                var ack = new TaskCompletionSource<(bool Reloaded, string Reason)>(TaskCreationOptions.RunContinuationsAsynchronously);
                reloads[ticket] = ack;
                try { await sending.WaitAsync(timeout.Token); }
                catch (ObjectDisposedException) { throw new InputError("当前会话已结束。"); }
                try
                {
                    if (Volatile.Read(ref disposed) != 0 || server is not { IsConnected: true })
                        throw new InputError("当前会话不可用。");
                    await server.WriteAsync(Encoding.ASCII.GetBytes(wireLine + "\n"), timeout.Token);
                    await server.FlushAsync(timeout.Token);
                }
                finally
                {
                    try { sending.Release(); } catch (ObjectDisposedException) { }
                }

                var (reloaded, reason) = await ack.Task.WaitAsync(timeout.Token);
                if (!reloaded)
                    throw new InputError(FormatReloadFailure(reason));
            }
            catch (OperationCanceledException) when (!shutdown.IsCancellationRequested && !ct.IsCancellationRequested)
            {
                throw new InputError(FormatReloadFailure("timeout"));
            }
            finally
            {
                reloads.TryRemove(ticket, out _);
                try { reloading.Release(); } catch (ObjectDisposedException) { }
            }
        }
    }

    async Task SendCommandAsync(string command, CancellationToken ct)
    {
        if (Volatile.Read(ref disposed) != 0 || server is not { IsConnected: true })
            throw new InputError("当前会话不可用。");
        CancellationTokenSource timeout;
        try { timeout = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token, ct); }
        catch (ObjectDisposedException) { throw new InputError("当前会话已结束。"); }
        using (timeout)
        {
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            try { await sending.WaitAsync(timeout.Token); }
            catch (ObjectDisposedException) { throw new InputError("当前会话已结束。"); }
            try
            {
                await server.WriteAsync(Encoding.ASCII.GetBytes(command + "\n"), timeout.Token);
                await server.FlushAsync(timeout.Token);
            }
            finally
            {
                try { sending.Release(); } catch (ObjectDisposedException) { }
            }
        }
    }

    static readonly bool IsCurrentProcessAdmin = ResolveAdmin();
    static bool ResolveAdmin()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }
    public static bool Admin => IsCurrentProcessAdmin;

    public Task Connect(Guid nodeId, Node shown, IProgress<string> updates) =>
        ConnectCoreAsync(nodeId, shown, null, null, null, null, snap => updates.Report(LegacyStatusLine(snap)), null, default);

    public Task Connect(Guid nodeId, Node shown, Action<string> onStatus, CancellationToken ct = default) =>
        ConnectCoreAsync(nodeId, shown, null, null, null, null, snap => onStatus(LegacyStatusLine(snap)), null, ct);

    public Task Connect(Guid nodeId, Node shown, Node? backup, Action<SessionSnapshot> onSnapshot, CancellationToken ct = default) =>
        ConnectCoreAsync(nodeId, shown, backup != null ? shown.BackupNodeId : null, backup, null, null, onSnapshot, null, ct);

    public Task Connect(Guid nodeId, Node shown, Guid? backupId, Node? backup, Action<SessionSnapshot> onSnapshot, CancellationToken ct = default) =>
        ConnectCoreAsync(nodeId, shown, backupId, backup, null, null, onSnapshot, null, ct);

    public Task Connect(
        Guid nodeId,
        Node shown,
        Guid? backupId,
        Node? backup,
        Action<SessionSnapshot> onSnapshot,
        Action<TelemetryView>? onTelemetry,
        CancellationToken ct = default) =>
        ConnectCoreAsync(nodeId, shown, backupId, backup, null, null, onSnapshot, onTelemetry, ct);

    public Task Connect(
        Guid nodeId,
        Node shown,
        Guid? backupId,
        Node? backup,
        Guid? secondaryId,
        Node? secondary,
        Action<SessionSnapshot> onSnapshot,
        Action<TelemetryView>? onTelemetry,
        CancellationToken ct = default) =>
        ConnectCoreAsync(nodeId, shown, backupId, backup, secondaryId, secondary, onSnapshot, onTelemetry, ct);

    static string LegacyStatusLine(SessionSnapshot snap)
    {
        string code = snap.State switch
        {
            "VERIFIED" => "VERIFIED",
            "STARTED" or "STARTING" or "RECHECKING" or "SWITCHING" => "STARTED",
            "PORT_BLOCKED" => "PORT_BLOCKED",
            "DNS_FAILED" => "DNS_FAILED",
            _ => "TLS_FAILED"
        };
        return code + " " + snap.Mode;
    }

    void FailAllPendingChanges(string reason)
    {
        foreach (var kv in changes)
            kv.Value.TrySetResult((false, reason));
        foreach (var kv in reloads)
            kv.Value.TrySetResult((false, reason));
    }

    async Task ConnectCoreAsync(
        Guid nodeId,
        Node shown,
        Guid? backupId,
        Node? backup,
        Guid? secondaryId,
        Node? secondary,
        Action<SessionSnapshot> onSnapshot,
        Action<TelemetryView>? onTelemetry,
        CancellationToken ct)
    {
        if (server != null) throw new InvalidOperationException();
        if (Admin) throw new InputError("请用普通用户打开行舟，连接时再按需要授权。");
        Validation.Check(shown);
        if (backup != null)
        {
            if (backupId is not Guid bid || bid == Guid.Empty || bid == nodeId)
                throw new InputError("备用节点标识无效。");
            Validation.CheckBackup(nodeId, shown, bid, backup);
        }
        if (secondary != null)
        {
            if (secondaryId is not Guid sid || sid == Guid.Empty || sid == nodeId)
                throw new InputError("副出口节点标识无效。");
            Validation.CheckSecondary(nodeId, shown, sid, secondary);
        }

        server = new NamedPipeServerStream(Channel(token), PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly | PipeOptions.FirstPipeInstance);
        string program = Environment.ProcessPath ?? throw new InvalidOperationException();
        var info = new ProcessStartInfo(program) { Verb = "runas", UseShellExecute = true, WindowStyle = ProcessWindowStyle.Hidden, WorkingDirectory = AppContext.BaseDirectory };
        foreach (string arg in BuildBrokerArgs(token, Environment.ProcessId, nodeId, shown, backupId, backup, secondaryId, secondary))
            info.ArgumentList.Add(arg);
#if XZ_LAB
        LabGuard.Stage = "ELEVATE";
#endif
        broker = Process.Start(info) ?? throw new InputError("未启动受权进程。");
#if XZ_LAB
        LabGuard.Stage = "WAIT_PIPE";
#endif
        using var linkedStop = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token, ct);
        using var startTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using var start = CancellationTokenSource.CreateLinkedTokenSource(linkedStop.Token, startTimeout.Token);
        try
        {
            var link = server.WaitForConnectionAsync(start.Token);
            if (await Task.WhenAny(link, broker.WaitForExitAsync(start.Token)) != link)
                throw new InputError("受权进程未能建立会话。");
            await link;
        }
        catch (OperationCanceledException) when (startTimeout.IsCancellationRequested && !linkedStop.IsCancellationRequested)
        {
            throw new InputError("启动超时，请检查内核与安全软件拦截。");
        }
#if XZ_LAB
        LabGuard.Stage = "PIPE_CLIENT";
#endif
        if (!GetNamedPipeClientProcessId(server.SafePipeHandle, out var pid) || pid != broker.Id || broker.HasExited)
            throw new SecurityException();
#if XZ_LAB
        LabGuard.Stage = "READ_PIPE";
#endif
        try
        {
            using var reader = new StreamReader(server, Encoding.UTF8, false, 1024, true);
            bool started = false;
            while (!linkedStop.IsCancellationRequested)
            {
                string? line;
                try
                {
                    line = await reader.ReadLineAsync(started ? linkedStop.Token : start.Token);
                }
                catch (OperationCanceledException) when (!started && startTimeout.IsCancellationRequested && !linkedStop.IsCancellationRequested)
                {
                    throw new InputError("启动超时，请检查内核与安全软件拦截。");
                }
                if (line == null) break;
#if XZ_LAN_LAB
                if (Regex.IsMatch(line, @"\ADNS_WFP [A-Z_0-9]{1,60}\z")) { DnsEvidence.Status = line[8..]; continue; }
#endif
                if (line.StartsWith("APPLIED ", StringComparison.Ordinal))
                {
                    if (changes.TryGetValue(line[8..], out var ack)) ack.TrySetResult((true, ""));
                    continue;
                }
                var rejMatch = RejectedWireRx.Match(line);
                if (rejMatch.Success)
                {
                    if (changes.TryGetValue(rejMatch.Groups[1].Value, out var ack))
                        ack.TrySetResult((false, rejMatch.Groups[2].Value));
                    continue;
                }
                var reloadedMatch = ReloadedWireRx.Match(line);
                if (reloadedMatch.Success)
                {
                    if (reloads.TryGetValue(reloadedMatch.Groups[1].Value, out var ack))
                        ack.TrySetResult((true, ""));
                    continue;
                }
                var reloadFailedMatch = ReloadFailedWireRx.Match(line);
                if (reloadFailedMatch.Success)
                {
                    if (reloads.TryGetValue(reloadFailedMatch.Groups[1].Value, out var ack))
                        ack.TrySetResult((false, reloadFailedMatch.Groups[2].Value));
                    continue;
                }
                // R12: Strictly decoupled telemetry frames over broker pipe.
                if (line.StartsWith("TELEM ", StringComparison.Ordinal))
                {
                    if (TelemetryClient.TryDeserializeView(line[6..], out var view) && view != null)
                    {
                        Volatile.Write(ref currentTelemetry, view);
                        try { onTelemetry?.Invoke(view); } catch { }
                        try { TelemetryUpdated?.Invoke(view); } catch { }
                    }
                    continue;
                }
#if XZ_LAB
                if (Regex.IsMatch(line, @"\ALAB_ERROR [A-Za-z0-9_ ]{1,96}\z")) { LabGuard.Stage = line; throw new InputError("启动失败。"); }
#endif
                if (line == "CONFLICT") throw new InputError("检测到其他已连接的隧道，未切换。");
                if (line == "CHANGED") throw new InputError("节点已变更，请重载后再试。");
                if (line == "ERROR") throw new InputError("启动失败，请检查上网网卡、内核和系统权限。");

                if (SessionSnapshot.TryParseWireLine(line, out var snap) && snap != null)
                {
                    if (snap.State is "STARTED" or "VERIFIED") started = true;
                    if (!started && !snap.UnexpectedDrop)
                        throw new InputError("通信异常，已结束本次会话。");
                    string? detail = snap.State switch
                    {
                        "PORT_BLOCKED" => "服务器端口无响应或疑似被阻断（请检查安全组、端口或启用 REALITY 伪装）",
                        "DNS_FAILED" => Validation.IsPrivateV4(shown.DNS)
                            ? "所选私网 DNS 的 TCP 53 无响应（内置服务端仅转发公网目标）"
                            : "所选 DNS 的 TCP 53 无响应",
                        _ => snap.Detail
                    };
                    onSnapshot(snap with { Detail = detail, Telemetry = CurrentTelemetry });
                    continue;
                }

                if (line == "STARTED " + shown.Mode) started = true;
                if (!started)
                    throw new InputError("通信异常，已结束本次会话。");
                if (line == "STARTED " + shown.Mode)
                {
                    onSnapshot(new SessionSnapshot("STARTED", SessionSnapshot.FormatDisplay("STARTED", "primary"), "primary", shown.Mode, -1, true, backup != null, false, null, CurrentTelemetry));
                    continue;
                }
                if (Engine.TryParseHealthLine(line, shown.Mode, out var state, out var ms))
                {
                    onSnapshot(new SessionSnapshot(state, SessionSnapshot.FormatDisplay(state, "primary"), "primary", shown.Mode, ms, true, backup != null, false, null, CurrentTelemetry));
                    continue;
                }
                throw new InputError("通信异常，已结束本次会话。");
            }
            if (!linkedStop.IsCancellationRequested) throw new InputError("本次会话已结束。");
            if (ct.IsCancellationRequested) ct.ThrowIfCancellationRequested();
        }
        finally
        {
            FailAllPendingChanges("no_engine");
        }
    }

    public void Stop()
    {
        try { shutdown.Cancel(); }
        catch (ObjectDisposedException) { }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0) return;
        try
        {
            Stop();
            FailAllPendingChanges("no_engine");
            if (server != null)
            {
                await server.DisposeAsync();
                server = null;
            }
            if (broker != null)
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
                try
                {
                    await broker.WaitForExitAsync(timeout.Token);
#if XZ_LAB
                    try { LabGuard.Stage += "_" + broker.ExitCode; } catch (System.ComponentModel.Win32Exception) { LabGuard.Stage += "_UNKNOWN"; }
#endif
                }
                catch (OperationCanceledException) { throw new InputError("退出状态待确认，请核对本次网卡。"); }
                finally
                {
                    broker.Dispose();
                    broker = null;
                }
            }
        }
        finally
        {
            sending.Dispose();
            reloading.Dispose();
            shutdown.Dispose();
        }
    }

    internal sealed record BrokerArgs(
        Guid Token,
        int ParentId,
        Guid NodeId,
        string PrimaryDigest,
        Guid? BackupId,
        string? BackupDigest,
        Guid? SecondaryId,
        string? SecondaryDigest);

    internal static string Digest(Node n) => Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(n)));

    internal static string[] BuildBrokerArgs(
        Guid token,
        int parentId,
        Guid nodeId,
        Node primary,
        Guid? backupId = null,
        Node? backup = null,
        Guid? secondaryId = null,
        Node? secondary = null)
    {
        var list = new List<string>(10)
        {
            "--broker",
            token.ToString("N"),
            parentId.ToString(CultureInfo.InvariantCulture),
            nodeId.ToString("N"),
            Digest(primary)
        };
        if (backup != null && backupId is Guid bId)
        {
            list.Add(bId.ToString("N"));
            list.Add(Digest(backup));
        }
        if (secondary != null && secondaryId is Guid sId)
        {
            list.Add("--secondary");
            list.Add(sId.ToString("N"));
            list.Add(Digest(secondary));
        }
        return [.. list];
    }

    internal static bool TryParseBrokerArgs(string[] args, out BrokerArgs? parsed)
    {
        parsed = null;
        if (args == null || args.Length is not (5 or 7 or 8 or 10) ||
            args[0] != "--broker" ||
            !Guid.TryParseExact(args[1], "N", out var token) ||
            !int.TryParse(args[2], NumberStyles.None, CultureInfo.InvariantCulture, out int parentId) || parentId <= 0 ||
            !Guid.TryParseExact(args[3], "N", out var nodeId) ||
            string.IsNullOrEmpty(args[4]))
            return false;

        Guid? backupId = null;
        string? backupDigest = null;
        Guid? secondaryId = null;
        string? secondaryDigest = null;

        int pos = 5;
        if (args.Length is 7 or 10)
        {
            if (!Guid.TryParseExact(args[pos], "N", out var bid) || bid == Guid.Empty || bid == nodeId ||
                string.IsNullOrEmpty(args[pos + 1]))
                return false;
            backupId = bid;
            backupDigest = args[pos + 1];
            pos += 2;
        }
        if (args.Length is 8 or 10)
        {
            if (args[pos] != "--secondary" ||
                !Guid.TryParseExact(args[pos + 1], "N", out var sid) || sid == Guid.Empty || sid == nodeId ||
                string.IsNullOrEmpty(args[pos + 2]))
                return false;
            secondaryId = sid;
            secondaryDigest = args[pos + 2];
        }

        parsed = new BrokerArgs(token, parentId, nodeId, args[4], backupId, backupDigest, secondaryId, secondaryDigest);
        return true;
    }

    internal static bool TryLoadVerifiedBrokerNodes(
        BrokerArgs parsed,
        Storage storage,
        out Node? primary,
        out Node? backup,
        out Node? secondary,
        out string failureCode)
    {
        primary = null;
        backup = null;
        secondary = null;
        failureCode = "";

        Node loadedPrimary = storage.Load(parsed.NodeId);
        if (Digest(loadedPrimary) != parsed.PrimaryDigest)
        {
            failureCode = "CHANGED";
            return false;
        }

        Node? loadedBackup = null;
        if (parsed.BackupId is Guid bid)
        {
            loadedBackup = storage.Load(bid);
            if (Digest(loadedBackup) != parsed.BackupDigest)
            {
                failureCode = "CHANGED";
                return false;
            }
            Validation.CheckBackup(parsed.NodeId, loadedPrimary, bid, loadedBackup);
        }

        Node? loadedSecondary = null;
        if (parsed.SecondaryId is Guid sid)
        {
            loadedSecondary = storage.Load(sid);
            if (Digest(loadedSecondary) != parsed.SecondaryDigest)
            {
                failureCode = "CHANGED";
                return false;
            }
            Validation.CheckSecondary(parsed.NodeId, loadedPrimary, sid, loadedSecondary);
        }

        primary = loadedPrimary;
        backup = loadedBackup;
        secondary = loadedSecondary;
        return true;
    }

    public static Task<int> Broker(string[] args, Storage storage, Engine engine) =>
        BrokerInternalAsync(args, storage, engine, requireAdmin: true);

    internal static async Task<int> BrokerInternalAsync(string[] args, Storage storage, Engine engine, bool requireAdmin)
    {
        if ((requireAdmin && !Admin) || !TryParseBrokerArgs(args, out var parsed) || parsed == null) return 4;

        using var parent = Process.GetProcessById(parsed.ParentId);
        using var pipe = new NamedPipeClientStream(".", Channel(parsed.Token), PipeDirection.InOut, PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification);
        await pipe.ConnectAsync(5000);
        if (!MatchesDesktop(pipe, parent)) return 4;
        using var writer = new StreamWriter(pipe, new UTF8Encoding(false), 1024, true) { AutoFlush = true };
        using var stop = new CancellationTokenSource();
        ConsoleCtrlHandler ctrlHandler = ctrlType =>
        {
            if (IsShutdownCtrlEvent(ctrlType))
            {
                try { stop.Cancel(); } catch (ObjectDisposedException) { }
                return true;
            }
            return false;
        };
        EventHandler processExitHandler = (_, _) =>
        {
            try { stop.Cancel(); } catch (ObjectDisposedException) { }
        };
        EventHandler parentExitHandler = (_, _) =>
        {
            try { stop.Cancel(); } catch (ObjectDisposedException) { }
        };
        bool ctrlRegistered = false;
        bool parentExitSubscribed = false;
        try { ctrlRegistered = SetConsoleCtrlHandler(ctrlHandler, true); }
        catch { }
        AppDomain.CurrentDomain.ProcessExit += processExitHandler;
        try
        {
            parent.EnableRaisingEvents = true;
            parent.Exited += parentExitHandler;
            parentExitSubscribed = true;
            if (parent.HasExited) stop.Cancel();
        }
        catch { }
        try
        {
#if XZ_LAB
            LabGuard.Stage = "DECRYPT";
#endif
            if (!TryLoadVerifiedBrokerNodes(parsed, storage, out var primary, out var backup, out var secondary, out var failCode) || primary == null)
            {
                await writer.WriteLineAsync(failCode);
                return 4;
            }
            if (Engine.ActiveConflict() != "") { await writer.WriteLineAsync("CONFLICT"); return 4; }
#if XZ_LAB
            LabGuard.Stage = "VALIDATE";
#endif
            await engine.RunManaged(primary, backup, storage, writer, pipe, stop.Token, parsed.NodeId, parsed.BackupId, parsed.SecondaryId, secondary);
            return 0;
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { return 0; }
#if XZ_LAB
        catch (Exception ex) { try { await writer.WriteLineAsync("LAB_ERROR " + LabGuard.Stage + " " + LabGuard.Cause(ex)); } catch { } return 4; }
#else
        catch { try { await writer.WriteLineAsync("ERROR"); } catch { } return 4; }
#endif
        finally
        {
            if (parentExitSubscribed)
            {
                try { parent.Exited -= parentExitHandler; } catch { }
            }
            AppDomain.CurrentDomain.ProcessExit -= processExitHandler;
            if (ctrlRegistered)
            {
                try { SetConsoleCtrlHandler(ctrlHandler, false); } catch { }
            }
            GC.KeepAlive(ctrlHandler);
        }
    }
}
