using System.IO.Pipes;
using System.Security;
using Microsoft.Win32.SafeHandles;
namespace Xingzhou;

public sealed record ProbeResult(string State, int LatencyMs, string Summary)
{
    public bool Verified => State == "VERIFIED";
}

public sealed class Engine(Components components)
{
    static readonly HashSet<string> HealthStates = new(StringComparer.Ordinal)
    {
        "VERIFIED", "DNS_FAILED", "TCP_FAILED", "TLS_FAILED", "CERT_FAILED"
    };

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

    public static string SummarizeProbe(string state, int latencyMs)
    {
        string lat = latencyMs >= 0 ? $"（{latencyMs} ms）" : "";
        return state switch
        {
            "CHECKED" => "内核已接受配置，尚未测试实际网络。",
            "VERIFIED" => "出口检查通过" + lat + "，系统路由未更改。",
            "DNS_FAILED" => "节点内未取得可用的公网 DNS 应答，请核对隧道和解析器。",
            "TCP_FAILED" => "节点内已取得 DNS 应答，未能建立公网 TCP 连接。",
            "CERT_FAILED" => "节点内已建立连接，但远端 TLS 证书校验未通过。",
            "TLS_FAILED" => "节点内已取得 DNS 应答，两个目标都未通过 TLS 校验。",
            _ => "未验证出口，请核对服务端、密钥、路由与端口。"
        };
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

    public async Task<ProbeResult> CheckDetailed(Node node, bool online, CancellationToken ct = default)
    {
        Validation.Check(node);
        Adapter? adapter = null;
        if (online)
        {
            RequireSafeNetwork();
            adapter = Adapter.Pick(node.InterfaceId, Adapter.List());
        }
        return await ProbeInternalAsync(node, online, adapter, ct);
    }

    internal Task<ProbeResult> ProbeOnUplink(Node node, Adapter adapter, CancellationToken ct)
    {
        Validation.Check(node);
        return ProbeInternalAsync(node, true, adapter, ct);
    }

    async Task<ProbeResult> ProbeInternalAsync(Node n, bool online, Adapter? adapter, CancellationToken stop)
    {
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
            if (!online)
            {
                if (proc.ExitCode != 0 || line != "CHECKED " + n.Mode)
                    throw new InputError("内核拒绝此配置，请核对协议、密钥与主机公钥。");
                return new ProbeResult("CHECKED", -1, SummarizeProbe("CHECKED", -1));
            }
            if (proc.ExitCode == 0 && TryParseHealthLine(line, n.Mode, out var state, out var ms))
                return new ProbeResult(state, ms, SummarizeProbe(state, ms));
            throw new InputError("未验证出口，请核对服务端、密钥、路由与端口。");
        }
        finally { await Finish(proc); }
    }

    public async Task Check(Node n, bool online = false, CancellationToken stop = default)
    {
        var result = await CheckDetailed(n, online, stop);
        if (!online || result.Verified) return;
        throw new InputError(SummarizeProbe(result.State, result.LatencyMs));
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

    static bool SiteCovered(Node node, string host) =>
        node.Sites.Any(r =>
            string.Equals(r.Match, host, StringComparison.OrdinalIgnoreCase) ||
            (r.Suffix && host.EndsWith("." + r.Match, StringComparison.OrdinalIgnoreCase)));

    // Single-node legacy broker runner preserved for direct callers.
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
            await SendAsync(child, n, adapter, stop);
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
                if (line == "STARTED " + n.Mode || Regex.IsMatch(line, @"\AAPPLIED [a-f0-9]{32}\z"))
                    await output.WriteLineAsync(line.AsMemory(), stop);
                else if (TryParseHealthLine(line, n.Mode, out var state, out var ms))
                    await output.WriteLineAsync(new SessionSnapshot(state, SessionSnapshot.FormatDisplay(state, "primary"), "primary", n.Mode, ms, true, false, false).ToWireLine().AsMemory(), stop);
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

    // Managed broker runtime supporting dual-lane failover, runtime SITE replay,
    // on-demand PROBE, manual SWITCH, and sanitized HealthJournal recording.
    internal async Task RunManaged(Node primary, Node? backup, Storage storage, StreamWriter output, Stream commands, CancellationToken stop)
    {
        Validation.Check(primary);
        if (backup != null) Validation.CheckBackup(primary, backup);
#if XZ_LAB
        if (LabGuard.CheckTarget(primary) != "") throw new InputError("测试网卡或环境已变化。");
#endif
        RequireSafeNetwork();
#if XZ_LAN_LAB
        var primaryAdapter = LabGuard.OnLink(primary);
        Adapter? backupAdapter = null;
#else
        var adapters = Adapter.List();
        var primaryAdapter = Adapter.Pick(primary.InterfaceId, adapters);
        Adapter? backupAdapter = backup != null ? Adapter.Pick(backup.InterfaceId, adapters) : null;
#endif
        stop.ThrowIfCancellationRequested();

        var journal = new HealthJournal(storage);
        var pipeWriteLock = new SemaphoreSlim(1, 1);
        var childLock = new SemaphoreSlim(1, 1);
        var siteLock = new object();
        var runtimeSites = new List<(string Host, string Via)>();
        var runtimeSiteIndex = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        using var sessionCts = CancellationTokenSource.CreateLinkedTokenSource(stop);

        Process? activeChild = null;
        CancellationTokenSource? childCts = null;
        Task? childMonitor = null;
        Guid activeMonitorId = Guid.Empty;
        var currentMonitor = new AsyncLocal<Guid>();
        string activeLane = "primary";
        Node activeNode = primary;
        bool hasBackup = backup != null;

        Node NodeFor(string lane) => lane == "backup" && backup != null ? backup : primary;
        Adapter AdapterFor(string lane) => lane == "backup" && backupAdapter != null ? backupAdapter : primaryAdapter;

        async Task EmitPipeAsync(string line)
        {
            await pipeWriteLock.WaitAsync(sessionCts.Token);
            try { await output.WriteLineAsync(line.AsMemory(), sessionCts.Token); }
            finally { pipeWriteLock.Release(); }
        }

        async Task EmitSnapshotAsync(string state, string lane, string mode, int ms, bool unexpected)
        {
            var snap = new SessionSnapshot(
                state,
                SessionSnapshot.FormatDisplay(state, lane),
                lane,
                mode,
                ms,
                !unexpected && state != "DISCONNECTED",
                hasBackup,
                unexpected);
            await EmitPipeAsync(snap.ToWireLine());
        }

        async Task WriteChildLineAsync(string line, CancellationToken ct)
        {
            await childLock.WaitAsync(ct);
            try
            {
                if (activeChild == null || activeChild.HasExited) return;
                byte[] payload = Encoding.ASCII.GetBytes(line + "\n");
                await activeChild.StandardInput.BaseStream.WriteAsync(payload, ct);
                await activeChild.StandardInput.BaseStream.FlushAsync(ct);
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or InvalidOperationException) { }
            finally { childLock.Release(); }
        }

        async Task StopActiveChildAsync()
        {
            Process? oldChild;
            CancellationTokenSource? oldCts;
            Task? oldMonitor;
            Guid oldMonitorId;
            await childLock.WaitAsync();
            try
            {
                oldChild = activeChild;
                oldCts = childCts;
                oldMonitor = childMonitor;
                oldMonitorId = activeMonitorId;
                activeChild = null;
                childCts = null;
                childMonitor = null;
                activeMonitorId = Guid.Empty;
            }
            finally { childLock.Release(); }

            if (oldCts != null)
            {
                try { await oldCts.CancelAsync(); } catch (ObjectDisposedException) { }
            }
            if (oldChild != null)
            {
                await Finish(oldChild);
                oldChild.Dispose();
            }
            if (oldMonitor != null && oldMonitorId != currentMonitor.Value)
            {
                try { await oldMonitor; } catch { }
            }
            oldCts?.Dispose();
        }

        FailoverSupervisor? supervisor = null;

        async Task<bool> StartLaneAsync(string lane, bool waitForReceipt, bool emitSwitching, CancellationToken ct)
        {
            var node = NodeFor(lane);
            var adapter = AdapterFor(lane);
            if (emitSwitching)
            {
                try { await EmitSnapshotAsync("SWITCHING", lane, node.Mode, -1, false); } catch { }
            }
            await StopActiveChildAsync();
#if XZ_LAB
            LabGuard.Stage = "LAUNCH";
#endif
            Process child;
            try { child = Launch(node.Mode, "run"); }
            catch { return false; }

            var localCts = CancellationTokenSource.CreateLinkedTokenSource(sessionCts.Token);
            var errors = child.StandardError.BaseStream.CopyToAsync(Stream.Null);
            try
            {
#if XZ_LAB
                LabGuard.Stage = "FRAME";
#endif
                using var startLimit = CancellationTokenSource.CreateLinkedTokenSource(ct, localCts.Token);
                startLimit.CancelAfter(TimeSpan.FromSeconds(15));
                await SendAsync(child, node, adapter, startLimit.Token);
#if XZ_LAB
                LabGuard.Stage = "FIRST_REPLY";
#endif
                string? startedLine = await child.StandardOutput.ReadLineAsync(startLimit.Token);
                if (startedLine != "STARTED " + node.Mode)
                {
#if XZ_LAB
                    if (startedLine == null && child.HasExited) LabGuard.Stage = "CHILD_" + child.ExitCode;
#endif
                    await Finish(child);
                    child.Dispose();
                    localCts.Dispose();
                    return false;
                }

                // Replay runtime SITE rules before declaring the lane ready.
                List<(string Host, string Via)> replay;
                lock (siteLock) replay = [.. runtimeSites];
                int replayed = 0;
                ProbeResult? bufferedHealth = null;
                foreach (var (host, via) in replay)
                {
                    if (SiteCovered(node, host) || node.Sites.Length + replayed >= 512) continue;
                    string ticket = Guid.NewGuid().ToString("N");
                    byte[] cmd = Encoding.ASCII.GetBytes($"SITE {ticket} {via} {host}\n");
                    await child.StandardInput.BaseStream.WriteAsync(cmd, startLimit.Token);
                    await child.StandardInput.BaseStream.FlushAsync(startLimit.Token);
                    replayed++;
                    while (true)
                    {
                        string? reply = await child.StandardOutput.ReadLineAsync(startLimit.Token);
                        if (reply == null) throw new IOException("Engine exited during rule replay.");
                        if (reply == "APPLIED " + ticket) break;
                        if (TryParseHealthLine(reply, node.Mode, out var hs, out var hms))
                            bufferedHealth = new ProbeResult(hs, hms, SummarizeProbe(hs, hms));
                    }
                }

                if (waitForReceipt)
                {
                    if (bufferedHealth == null)
                    {
                        using var receiptLimit = CancellationTokenSource.CreateLinkedTokenSource(ct, localCts.Token);
                        receiptLimit.CancelAfter(TimeSpan.FromSeconds(15));
                        while (bufferedHealth == null)
                        {
                            string? line = await child.StandardOutput.ReadLineAsync(receiptLimit.Token);
                            if (line == null) break;
                            if (TryParseHealthLine(line, node.Mode, out var hs, out var hms))
                                bufferedHealth = new ProbeResult(hs, hms, SummarizeProbe(hs, hms));
                        }
                    }
                    if (bufferedHealth is not { Verified: true })
                    {
                        await Finish(child);
                        child.Dispose();
                        localCts.Dispose();
                        return false;
                    }
                }

                await childLock.WaitAsync(ct);
                try
                {
                    Guid monitorId = Guid.NewGuid();
                    activeChild = child;
                    childCts = localCts;
                    activeLane = lane;
                    activeNode = node;
                    activeMonitorId = monitorId;
                    childMonitor = Task.Run(() =>
                    {
                        currentMonitor.Value = monitorId;
                        return MonitorChildAsync(child, node, lane, localCts, errors);
                    });
                }
                finally { childLock.Release(); }

                if (!waitForReceipt)
                {
                    await EmitSnapshotAsync("STARTED", lane, node.Mode, -1, false);
                    if (bufferedHealth != null && supervisor != null)
                    {
                        var d = await supervisor.OnHealthAsync(bufferedHealth, sessionCts.Token);
                        await EmitSnapshotAsync(d.State, d.ActiveLane, NodeFor(d.ActiveLane).Mode, d.LatencyMs, d.UnexpectedDrop);
                    }
                }
                return true;
            }
            catch
            {
                await Finish(child);
                child.Dispose();
                localCts.Dispose();
                return false;
            }
        }

        async Task MonitorChildAsync(Process child, Node node, string lane, CancellationTokenSource localCts, Task errors)
        {
            try
            {
                while (!localCts.IsCancellationRequested)
                {
                    string? line = await child.StandardOutput.ReadLineAsync(localCts.Token);
                    if (line == null)
                    {
#if XZ_LAB
                        if (child.HasExited) LabGuard.Stage = "CHILD_" + child.ExitCode;
#endif
                        break;
                    }
#if XZ_LAN_LAB
                    if (line.StartsWith("APPLIED ", StringComparison.Ordinal))
                        await EmitPipeAsync("DNS_WFP " + await DnsEvidence.Read());
#endif
                    if (Regex.IsMatch(line, @"\AAPPLIED [a-f0-9]{32}\z"))
                    {
                        await EmitPipeAsync(line);
                        continue;
                    }
                    if (TryParseHealthLine(line, node.Mode, out var state, out var ms))
                    {
                        var decision = await supervisor!.OnHealthAsync(new ProbeResult(state, ms, SummarizeProbe(state, ms)), sessionCts.Token);
                        var targetNode = NodeFor(decision.ActiveLane);
                        await EmitSnapshotAsync(decision.State, decision.ActiveLane, targetNode.Mode, decision.LatencyMs, decision.UnexpectedDrop);
                        if (decision.Action == "RECHECK" && !localCts.IsCancellationRequested)
                        {
                            _ = Task.Run(async () =>
                            {
                                try
                                {
                                    await Task.Delay(3000, localCts.Token);
                                    await WriteChildLineAsync("PROBE", localCts.Token);
                                }
                                catch (OperationCanceledException) { }
                            });
                        }
                        if (!ReferenceEquals(activeChild, child) || localCts.IsCancellationRequested) return;
                        continue;
                    }
                    throw new InputError("内核通信异常。");
                }

                if (!localCts.IsCancellationRequested && !sessionCts.IsCancellationRequested)
                {
#if XZ_LAB
                    // In lab runs without backup, propagate immediate unexpected exit.
                    if (!hasBackup)
                    {
                        await sessionCts.CancelAsync();
                        return;
                    }
#endif
                    var decision = await supervisor!.OnUnexpectedExit(sessionCts.Token);
                    var targetNode = NodeFor(decision.ActiveLane);
                    await EmitSnapshotAsync(decision.State, decision.ActiveLane, targetNode.Mode, decision.LatencyMs, decision.UnexpectedDrop);
                    if (decision.UnexpectedDrop)
                    {
                        await sessionCts.CancelAsync();
                    }
                }
                else
                {
                    try { await errors.WaitAsync(TimeSpan.FromSeconds(2)); } catch { }
                }
            }
            catch (OperationCanceledException) when (localCts.IsCancellationRequested || sessionCts.IsCancellationRequested) { }
            catch
            {
                if (!localCts.IsCancellationRequested && !sessionCts.IsCancellationRequested)
                {
                    try { await EmitSnapshotAsync("FAULT", lane, node.Mode, -1, true); } catch { }
                    await sessionCts.CancelAsync();
                }
            }
        }

        supervisor = new FailoverSupervisor(
            hasBackup,
            primary.AutoFailover && hasBackup,
            () => Environment.TickCount64,
            (lane, ct) => ProbeOnUplink(NodeFor(lane), AdapterFor(lane), ct),
            (lane, ct) => StartLaneAsync(lane, waitForReceipt: true, emitSwitching: true, ct),
            (kind, lane, state, ms, note) =>
            {
                try { journal.Record(kind, lane, NodeFor(lane).Mode, state, ms, note); } catch { }
            },
            rollbackLane: (lane, ct) => StartLaneAsync(lane, waitForReceipt: false, emitSwitching: true, ct));

        try
        {
            journal.Record("session", "primary", primary.Mode, "STARTING");
            bool started = await StartLaneAsync("primary", waitForReceipt: false, emitSwitching: false, sessionCts.Token);
            if (!started) throw new InputError("内核未能启动。");

            using var pipeReader = new StreamReader(commands, Encoding.UTF8, false, 1024, leaveOpen: true);
            while (!sessionCts.IsCancellationRequested)
            {
                string? cmd = await pipeReader.ReadLineAsync(sessionCts.Token);
                if (cmd == null) break;
                if (cmd == "PROBE")
                {
                    await WriteChildLineAsync("PROBE", sessionCts.Token);
                    continue;
                }
                if (cmd is "SWITCH primary" or "SWITCH backup")
                {
                    string target = cmd[7..];
                    try
                    {
                        var decision = await supervisor.ManualSwitch(target, sessionCts.Token);
                        await EmitSnapshotAsync(decision.State, decision.ActiveLane, NodeFor(decision.ActiveLane).Mode, decision.LatencyMs, decision.UnexpectedDrop);
                    }
                    catch (InputError)
                    {
                        await EmitSnapshotAsync(supervisor.LastState, supervisor.ActiveLane, NodeFor(supervisor.ActiveLane).Mode, supervisor.LastLatencyMs, false);
                    }
                    continue;
                }
                string[] parts = cmd.Split(' ');
                if (parts.Length == 4 && parts[0] == "SITE" &&
                    Regex.IsMatch(parts[1], @"\A[0-9a-f]{32}\z") &&
                    parts[2] is "proxy" or "direct" &&
                    Validation.Domain(parts[3]) == parts[3])
                {
                    string ticket = parts[1], via = parts[2], host = parts[3];
                    bool alreadyInRuntime;
                    lock (siteLock)
                    {
                        alreadyInRuntime = !runtimeSiteIndex.Add(host);
                        if (!alreadyInRuntime) runtimeSites.Add((host, via));
                    }
                    if (alreadyInRuntime || SiteCovered(activeNode, host))
                    {
                        await EmitPipeAsync("APPLIED " + ticket);
                    }
                    else
                    {
                        await WriteChildLineAsync(cmd, sessionCts.Token);
                    }
                }
            }
        }
        catch (OperationCanceledException) when (sessionCts.IsCancellationRequested) { }
        finally
        {
            await sessionCts.CancelAsync();
            await StopActiveChildAsync();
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
    int disposed;

    public async Task ApplySite(string host, string via)
    {
        if (Volatile.Read(ref disposed) != 0 || server is not { IsConnected: true } || via is not ("proxy" or "direct") || Validation.Domain(host) != host)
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
                var ack = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                changes[id] = ack;
                await server.WriteAsync(Encoding.ASCII.GetBytes($"SITE {id} {via} {host}\n"), timeout.Token);
                await server.FlushAsync(timeout.Token);
                await ack.Task.WaitAsync(timeout.Token);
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

    public static bool Admin => new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);

    public Task Connect(Guid nodeId, Node shown, IProgress<string> updates) =>
        ConnectCoreAsync(nodeId, shown, null, null, snap => updates.Report(LegacyStatusLine(snap)), default);

    public Task Connect(Guid nodeId, Node shown, Action<string> onStatus, CancellationToken ct = default) =>
        ConnectCoreAsync(nodeId, shown, null, null, snap => onStatus(LegacyStatusLine(snap)), ct);

    public Task Connect(Guid nodeId, Node shown, Node? backup, Action<SessionSnapshot> onSnapshot, CancellationToken ct = default) =>
        ConnectCoreAsync(nodeId, shown, backup != null ? shown.BackupNodeId : null, backup, onSnapshot, ct);

    public Task Connect(Guid nodeId, Node shown, Guid? backupId, Node? backup, Action<SessionSnapshot> onSnapshot, CancellationToken ct = default) =>
        ConnectCoreAsync(nodeId, shown, backupId, backup, onSnapshot, ct);

    static string LegacyStatusLine(SessionSnapshot snap)
    {
        string code = snap.State switch
        {
            "VERIFIED" => "VERIFIED",
            "STARTED" or "STARTING" or "RECHECKING" or "SWITCHING" => "STARTED",
            "DNS_FAILED" => "DNS_FAILED",
            _ => "TLS_FAILED"
        };
        return code + " " + snap.Mode;
    }

    async Task ConnectCoreAsync(Guid nodeId, Node shown, Guid? backupId, Node? backup, Action<SessionSnapshot> onSnapshot, CancellationToken ct)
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

        server = new NamedPipeServerStream(Channel(token), PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly | PipeOptions.FirstPipeInstance);
        string program = Environment.ProcessPath ?? throw new InvalidOperationException();
        var info = new ProcessStartInfo(program) { Verb = "runas", UseShellExecute = true, WindowStyle = ProcessWindowStyle.Hidden, WorkingDirectory = AppContext.BaseDirectory };
        info.ArgumentList.Add("--broker");
        info.ArgumentList.Add(token.ToString("N"));
        info.ArgumentList.Add(Environment.ProcessId.ToString(CultureInfo.InvariantCulture));
        info.ArgumentList.Add(nodeId.ToString("N"));
        info.ArgumentList.Add(Digest(shown));
        if (backup != null && backupId is Guid bId)
        {
            info.ArgumentList.Add(bId.ToString("N"));
            info.ArgumentList.Add(Digest(backup));
        }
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
                if (changes.TryGetValue(line[8..], out var ack)) ack.TrySetResult(true);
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
                onSnapshot(snap);
                continue;
            }

            if (line == "STARTED " + shown.Mode) started = true;
            if (!started)
                throw new InputError("通信异常，已结束本次会话。");
            if (line == "STARTED " + shown.Mode)
            {
                onSnapshot(new SessionSnapshot("STARTED", SessionSnapshot.FormatDisplay("STARTED", "primary"), "primary", shown.Mode, -1, true, backup != null, false));
                continue;
            }
            if (Engine.TryParseHealthLine(line, shown.Mode, out var state, out var ms))
            {
                onSnapshot(new SessionSnapshot(state, SessionSnapshot.FormatDisplay(state, "primary"), "primary", shown.Mode, ms, true, backup != null, false));
                continue;
            }
            throw new InputError("通信异常，已结束本次会话。");
        }
        if (!linkedStop.IsCancellationRequested) throw new InputError("本次会话已结束。");
        if (ct.IsCancellationRequested) ct.ThrowIfCancellationRequested();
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
            shutdown.Dispose();
        }
    }

    static string Digest(Node n) => Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(n)));

    public static async Task<int> Broker(string[] args, Storage storage, Engine engine)
    {
        if (!Admin || args.Length is not (5 or 7) || args[0] != "--broker" || !Guid.TryParseExact(args[1], "N", out var token)
            || !int.TryParse(args[2], out int parentId) || parentId <= 0 || !Guid.TryParseExact(args[3], "N", out var nodeId)) return 4;
        Guid? backupId = null;
        string? backupDigest = null;
        if (args.Length == 7)
        {
            if (!Guid.TryParseExact(args[5], "N", out var bid) || bid == Guid.Empty || bid == nodeId) return 4;
            backupId = bid;
            backupDigest = args[6];
        }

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
            LabGuard.Stage = "DECRYPT";
#endif
            Node primary = storage.Load(nodeId);
            if (Digest(primary) != args[4]) { await writer.WriteLineAsync("CHANGED"); return 4; }
            Node? backup = null;
            if (backupId is Guid bid)
            {
                backup = storage.Load(bid);
                if (Digest(backup) != backupDigest) { await writer.WriteLineAsync("CHANGED"); return 4; }
                Validation.CheckBackup(nodeId, primary, bid, backup);
            }
            if (Engine.ActiveConflict() != "") { await writer.WriteLineAsync("CONFLICT"); return 4; }
#if XZ_LAB
            LabGuard.Stage = "VALIDATE";
#endif
            await engine.RunManaged(primary, backup, storage, writer, pipe, stop.Token);
            return 0;
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { return 0; }
#if XZ_LAB
        catch (Exception ex) { try { await writer.WriteLineAsync("LAB_ERROR " + LabGuard.Stage + " " + LabGuard.Cause(ex)); } catch { } return 4; }
#else
        catch { try { await writer.WriteLineAsync("ERROR"); } catch { } return 4; }
#endif
    }
}
