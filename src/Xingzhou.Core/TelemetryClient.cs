using System.IO.Pipes;
using Microsoft.Win32.SafeHandles;

namespace Xingzhou;

// 3-state server version check (AmneziaVPN lesson):
// Unverified MUST NEVER trigger reinstall or uninstall.
public enum ServerCompatState
{
    Unverified,
    Matched,
    Mismatch
}

public static class XingzhouContract
{
    public const string Schema = "xingzhou-contract/v1";
    public const string ClientVersion = "0.9.7";
    public const string DefaultMinServerRev = "1.8.0-M1";

    internal readonly record struct SemRev(int Major, int Minor, int Patch, string Pre) : IComparable<SemRev>
    {
        public int CompareTo(SemRev other)
        {
            int c = Major.CompareTo(other.Major);
            if (c != 0) return c;
            c = Minor.CompareTo(other.Minor);
            if (c != 0) return c;
            c = Patch.CompareTo(other.Patch);
            if (c != 0) return c;
            bool aNone = string.IsNullOrEmpty(Pre), bNone = string.IsNullOrEmpty(other.Pre);
            if (aNone && bNone) return 0;
            if (aNone) return 1;
            if (bNone) return -1;
            var aParts = Pre.Split('.');
            var bParts = other.Pre.Split('.');
            int count = Math.Min(aParts.Length, bParts.Length);
            for (int i = 0; i < count; i++)
            {
                c = ComparePrePart(aParts[i], bParts[i]);
                if (c != 0) return c;
            }
            return aParts.Length.CompareTo(bParts.Length);
        }

        static int ComparePrePart(string a, string b)
        {
            bool aNum = int.TryParse(a, NumberStyles.None, CultureInfo.InvariantCulture, out int an);
            bool bNum = int.TryParse(b, NumberStyles.None, CultureInfo.InvariantCulture, out int bn);
            if (aNum && bNum) return an.CompareTo(bn);
            if (aNum != bNum) return aNum ? -1 : 1;
            var am = Regex.Match(a, @"^([A-Za-z]+)(\d+)$");
            var bm = Regex.Match(b, @"^([A-Za-z]+)(\d+)$");
            if (am.Success && bm.Success)
            {
                int p = StringComparer.OrdinalIgnoreCase.Compare(am.Groups[1].Value, bm.Groups[1].Value);
                if (p != 0) return p;
                if (int.TryParse(am.Groups[2].Value, NumberStyles.None, CultureInfo.InvariantCulture, out int av) &&
                    int.TryParse(bm.Groups[2].Value, NumberStyles.None, CultureInfo.InvariantCulture, out int bv))
                    return av.CompareTo(bv);
            }
            return StringComparer.OrdinalIgnoreCase.Compare(a, b);
        }
    }

    internal static bool TryParseRev(string? text, out SemRev rev)
    {
        rev = default;
        if (string.IsNullOrWhiteSpace(text)) return false;
        var m = Regex.Match(text.Trim(), @"^v?(\d+)\.(\d+)\.(\d+)(?:-([A-Za-z0-9.-]+))?$");
        if (!m.Success) return false;
        if (!int.TryParse(m.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out int maj) ||
            !int.TryParse(m.Groups[2].Value, NumberStyles.None, CultureInfo.InvariantCulture, out int min) ||
            !int.TryParse(m.Groups[3].Value, NumberStyles.None, CultureInfo.InvariantCulture, out int pat))
            return false;
        rev = new(maj, min, pat, m.Groups[4].Success ? m.Groups[4].Value : "");
        return true;
    }

    public static bool IsValidServerRev(string? text) => TryParseRev(text, out _);

    public static ServerCompatState EvaluateServerCompat(string? serverRev, string minServerRev = DefaultMinServerRev)
    {
        if (!TryParseRev(minServerRev, out var required))
            throw new ArgumentException("Invalid minimum server revision.", nameof(minServerRev));
        if (string.IsNullOrWhiteSpace(serverRev) || !TryParseRev(serverRev, out var actual))
            return ServerCompatState.Unverified;
        return actual.CompareTo(required) >= 0 ? ServerCompatState.Matched : ServerCompatState.Mismatch;
    }

    public static string CompatLabel(ServerCompatState state) => state switch
    {
        ServerCompatState.Matched => "已匹配",
        ServerCompatState.Mismatch => "版本不匹配",
        _ => "未核实"
    };
}

// Dedicated read-only named pipe IPC for xingzhou-telemetry/v1.
// Strictly decoupled from engine control and failover supervisors: any failure,
// timeout, or malformed line ONLY marks TelemetryView.Available = false and
// NEVER throws into Session, Engine, or FailoverSupervisor.
public sealed record TelemetryConnection(
    [property: JsonPropertyName("id")] string Id = "",
    [property: JsonPropertyName("state")] string State = "",
    [property: JsonPropertyName("net")] string Net = "",
    [property: JsonPropertyName("outbound")] string Outbound = "",
    [property: JsonPropertyName("outbound_type")] string OutboundType = "",
    [property: JsonPropertyName("proc")] string Proc = "",
    [property: JsonPropertyName("dst_host")] string DstHost = "",
    [property: JsonPropertyName("dst_port")] int DstPort = 0,
    [property: JsonPropertyName("up")] long Up = 0,
    [property: JsonPropertyName("down")] long Down = 0,
    [property: JsonPropertyName("age_ms")] long AgeMs = 0);

public sealed record TelemetryTls(
    [property: JsonPropertyName("configured")] bool Configured = false,
    [property: JsonPropertyName("ready")] bool Ready = false,
    [property: JsonPropertyName("server_rev")] string ServerRev = "",
    [property: JsonPropertyName("port")] int Port = 0,
    [property: JsonPropertyName("active_streams")] long ActiveStreams = 0,
    [property: JsonPropertyName("idle_sessions")] int IdleSessions = 0,
    [property: JsonPropertyName("pool_hits")] ulong PoolHits = 0,
    [property: JsonPropertyName("pool_opens")] ulong PoolOpens = 0,
    [property: JsonPropertyName("last_rtt_ms")] double LastRttMs = 0,
    [property: JsonPropertyName("server_telem_ok")] bool ServerTelemOk = false,
    [property: JsonPropertyName("srv_cc")] string SrvCc = "",
    [property: JsonPropertyName("srv_rtt_ms")] double SrvRttMs = 0,
    [property: JsonPropertyName("srv_minrtt_ms")] double SrvMinRttMs = 0,
    [property: JsonPropertyName("srv_cwnd")] long SrvCwnd = 0,
    [property: JsonPropertyName("srv_retrans_pct")] double SrvRetransPct = 0,
    [property: JsonPropertyName("srv_cpu_busy")] double SrvCpuBusy = 0,
    [property: JsonPropertyName("srv_cpu_steal")] double SrvCpuSteal = 0,
    [property: JsonPropertyName("srv_fq_dropped")] ulong SrvFqDropped = 0,
    [property: JsonPropertyName("srv_rmem_max")] long SrvRmemMax = 0,
    [property: JsonPropertyName("srv_wmem_max")] long SrvWmemMax = 0);

public sealed record TelemetryAwg(
    [property: JsonPropertyName("active")] bool Active = false,
    [property: JsonPropertyName("port")] int Port = 0,
    [property: JsonPropertyName("fec_mode")] string FecMode = "",
    [property: JsonPropertyName("cur_m")] int CurM = 0,
    [property: JsonPropertyName("local_loss_tenths")] int LocalLossTenths = 0,
    [property: JsonPropertyName("remote_loss_tenths")] int RemoteLossTenths = 0,
    [property: JsonPropertyName("recovered")] ulong Recovered = 0,
    [property: JsonPropertyName("out_ch_drops")] ulong OutChDrops = 0,
    [property: JsonPropertyName("udp_batch_mode")] string UdpBatchMode = "",
    [property: JsonPropertyName("actual_rcv_buf")] int ActualRcvBuf = 0,
    [property: JsonPropertyName("actual_snd_buf")] int ActualSndBuf = 0);

public sealed record TelemetrySnapshot(
    [property: JsonPropertyName("schema")] string Schema = "",
    [property: JsonPropertyName("ts_ms")] long TsMs = 0,
    [property: JsonPropertyName("uptime_s")] long UptimeS = 0,
    [property: JsonPropertyName("mode")] string Mode = "",
    [property: JsonPropertyName("active_conns")] int ActiveConns = 0,
    [property: JsonPropertyName("closed_conns")] long ClosedConns = 0,
    [property: JsonPropertyName("total_up_bytes")] long TotalUpBytes = 0,
    [property: JsonPropertyName("total_down_bytes")] long TotalDownBytes = 0,
    [property: JsonPropertyName("connections"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] TelemetryConnection[]? Connections = null,
    [property: JsonPropertyName("tls"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] TelemetryTls? Tls = null,
    [property: JsonPropertyName("awg"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] TelemetryAwg? Awg = null,
    [property: JsonPropertyName("secondary_tls"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] TelemetryTls? SecondaryTls = null,
    [property: JsonPropertyName("secondary_health"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? SecondaryHealth = null,
    [property: JsonPropertyName("secondary_latency_ms"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] long? SecondaryLatencyMs = null);

public sealed record TelemetryView(
    bool Available,
    string UnavailableReason = "",
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] TelemetrySnapshot? Snapshot = null,
    string LastSuccessAt = "",
    ServerCompatState CompatState = ServerCompatState.Unverified);

public sealed class TelemetryClient : IAsyncDisposable
{
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint pid);

    public const string EnvVarName = "XINGZHOU_TELEM_PIPE";
    public const string SchemaVersion = "xingzhou-telemetry/v1";
    public const int MinPollIntervalMs = 1000;
    public const int ReadTimeoutMs = 1500;
    public const int MaxLineBytes = 65536;

    static readonly Regex PipeNameRegex = new(@"^XingzhouConnect-Telem-[a-zA-Z0-9_-]{8,48}$", RegexOptions.Compiled);

    static readonly JsonSerializerOptions WireJson = new()
    {
        MaxDepth = 16,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Skip,
        PropertyNameCaseInsensitive = false
    };

    static readonly byte[] SnapshotCmd = "SNAPSHOT\n"u8.ToArray();

    readonly CancellationTokenSource shutdown = new();
    readonly SemaphoreSlim ioLock = new(1, 1);
    readonly Func<long> clock;
    readonly Action<TelemetryView>? onUpdated;
    readonly string minServerRev;
    readonly int readTimeoutMs;
    readonly int minPollIntervalMs;
    readonly int backgroundPollIntervalMs;
    readonly byte[] readBuf = new byte[8192];

    NamedPipeServerStream? pipe;
    Task? backgroundTask;
    int expectedPid, readPos, readLen;
    long lastPollAt;
    bool connected, broken, disposed, resyncPending;

    TelemetryView current = new(false, "TelemetryUnavailable: 等待遥测连接", null, "", ServerCompatState.Unverified);
    TelemetrySnapshot? rawSnapshot;

    public string PipeName { get; }
    public TelemetryView View => Volatile.Read(ref current);
    public TelemetrySnapshot? RawSnapshot => Volatile.Read(ref rawSnapshot);
    public ServerCompatState CompatState => View.CompatState;

    public TelemetryClient(
        string? pipeName = null,
        Func<long>? clock = null,
        string minServerRev = XingzhouContract.DefaultMinServerRev,
        Action<TelemetryView>? onUpdated = null,
        int readTimeoutMs = ReadTimeoutMs,
        int minPollIntervalMs = MinPollIntervalMs,
        int backgroundPollIntervalMs = 2500)
    {
        PipeName = pipeName ?? ("XingzhouConnect-Telem-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8)));
        if (!PipeNameRegex.IsMatch(PipeName))
            throw new ArgumentException("Invalid telemetry pipe name.", nameof(pipeName));
        if (!XingzhouContract.IsValidServerRev(minServerRev))
            throw new ArgumentException("Invalid minimum server revision.", nameof(minServerRev));
        this.clock = clock ?? (() => Environment.TickCount64);
        this.minServerRev = minServerRev;
        this.onUpdated = onUpdated;
        this.readTimeoutMs = Math.Clamp(readTimeoutMs, 50, 30_000);
        this.minPollIntervalMs = Math.Clamp(minPollIntervalMs, 0, 60_000);
        this.backgroundPollIntervalMs = Math.Clamp(backgroundPollIntervalMs, 50, 60_000);
        lastPollAt = -this.minPollIntervalMs;
    }

    public static ServerCompatState EvaluateServerCompat(string? serverRev, string minServerRev = XingzhouContract.DefaultMinServerRev) =>
        XingzhouContract.EvaluateServerCompat(serverRev, minServerRev);

    public static string SerializeView(TelemetryView view)
    {
        var safe = view.Snapshot is { Connections: not null }
            ? view with { Snapshot = view.Snapshot with { Connections = null } }
            : view;
        return JsonSerializer.Serialize(safe, WireJson);
    }

    public static bool TryDeserializeView(string? json, out TelemetryView? view)
    {
        view = null;
        if (string.IsNullOrWhiteSpace(json) || Encoding.UTF8.GetByteCount(json) > MaxLineBytes)
            return false;
        try
        {
            var parsed = JsonSerializer.Deserialize<TelemetryView>(json, WireJson);
            if (parsed == null) return false;
            if (parsed.Snapshot is { Connections: not null })
                parsed = parsed with { Snapshot = parsed.Snapshot with { Connections = null } };
            view = parsed;
            return true;
        }
        catch
        {
            return false;
        }
    }

    public void AttachChild(int childPid) => Volatile.Write(ref expectedPid, childPid);

    public void Start()
    {
        if (disposed || pipe != null) return;
        try
        {
            pipe = new NamedPipeServerStream(
                PipeName,
                PipeDirection.InOut,
                1,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly | PipeOptions.FirstPipeInstance,
                inBufferSize: MaxLineBytes,
                outBufferSize: 4096);
            backgroundTask = Task.Run(AcceptAndPollLoop);
        }
        catch
        {
            broken = true;
            SetUnavailable("TelemetryUnavailable: 无法创建遥测管道");
        }
    }

    void Publish(TelemetryView next)
    {
        Volatile.Write(ref current, next);
        try { onUpdated?.Invoke(next); }
        catch { /* strict fault decoupling */ }
    }

    void SetUnavailable(string reason)
    {
        var prev = View;
        Publish(new TelemetryView(false, reason, prev.Snapshot, prev.LastSuccessAt, prev.CompatState));
    }

    async Task AcceptAndPollLoop()
    {
        var ct = shutdown.Token;
        try
        {
            if (pipe == null) return;
            await pipe.WaitForConnectionAsync(ct).ConfigureAwait(false);
            int pid = Volatile.Read(ref expectedPid);
            if (pid > 0 && (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint clientPid) || clientPid != (uint)pid))
            {
                broken = true;
                SetUnavailable("TelemetryUnavailable: 遥测客户端进程不匹配");
                return;
            }
            connected = true;
            while (!ct.IsCancellationRequested && !broken)
            {
                await PollAsync(ct).ConfigureAwait(false);
                await Task.Delay(backgroundPollIntervalMs, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch
        {
            broken = true;
            SetUnavailable("TelemetryUnavailable: 遥测管道未连接或已中断");
        }
    }

    public async Task<TelemetryView> PollAsync(CancellationToken ct = default)
    {
        bool acquired = false;
        try
        {
            if (disposed || broken || !connected || pipe is not { IsConnected: true })
            {
                if (!View.Available) return View;
                SetUnavailable("TelemetryUnavailable: 遥测管道未就绪");
                return View;
            }

            long now = clock();
            if (now - Volatile.Read(ref lastPollAt) < minPollIntervalMs)
                return View;

            acquired = await ioLock.WaitAsync(0, ct).ConfigureAwait(false);
            if (!acquired)
                return View;

            now = clock();
            if (now - Volatile.Read(ref lastPollAt) < minPollIntervalMs)
                return View;
            Volatile.Write(ref lastPollAt, now);

            if (disposed || broken || !connected || pipe is not { IsConnected: true })
            {
                SetUnavailable("TelemetryUnavailable: 遥测管道已断开");
                return View;
            }

            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct, shutdown.Token);
            limit.CancelAfter(readTimeoutMs);

            // NamedPipeServerStream is unbuffered; calling FlushAsync() invokes Win32
            // FlushFileBuffers and can deadlock if the peer is writing a delayed reply.
            await pipe.WriteAsync(SnapshotCmd, limit.Token).ConfigureAwait(false);

            var line = await ReadLineBufferedAsync(pipe, limit.Token).ConfigureAwait(false);
            var parsed = ParseSnapshot(line);
            if (parsed == null && resyncPending)
            {
                // Previous timed-out read may have left a partial tail before our fresh frame.
                line = await ReadLineBufferedAsync(pipe, limit.Token).ConfigureAwait(false);
                parsed = ParseSnapshot(line);
            }
            if (parsed == null)
            {
                resyncPending = true;
                SetUnavailable("TelemetryUnavailable: 遥测报文格式无效");
                return View;
            }
            // If a delayed previous response preceded our fresh reply in the same buffer, advance to latest.
            if (resyncPending && readPos < readLen && Array.IndexOf(readBuf, (byte)'\n', readPos, readLen - readPos) >= 0)
            {
                var newer = await ReadLineBufferedAsync(pipe, limit.Token).ConfigureAwait(false);
                var newerParsed = ParseSnapshot(newer);
                if (newerParsed != null) parsed = newerParsed;
            }
            resyncPending = false;

            Volatile.Write(ref rawSnapshot, parsed);
            // Strip per-connection raw hostnames/process names before publishing over Broker IPC.
            var redacted = parsed with { Connections = null };
            var compat = EvaluateServerCompat(redacted.Tls?.ServerRev, minServerRev);
            string stamp = DateTime.Now.ToString("HH:mm:ss", CultureInfo.InvariantCulture);
            Publish(new TelemetryView(true, "", redacted, stamp, compat));
            return View;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested || shutdown.IsCancellationRequested)
        {
            return View;
        }
        catch (TimeoutException)
        {
            readPos = 0;
            readLen = 0;
            resyncPending = true;
            SetUnavailable("TelemetryUnavailable: 遥测读取超时");
            return View;
        }
        catch (OperationCanceledException)
        {
            readPos = 0;
            readLen = 0;
            resyncPending = true;
            SetUnavailable("TelemetryUnavailable: 遥测读取超时");
            return View;
        }
        catch
        {
            broken = true;
            SetUnavailable("TelemetryUnavailable: 遥测读取异常");
            return View;
        }
        finally
        {
            if (acquired)
            {
                try { ioLock.Release(); } catch { }
            }
        }
    }

    async Task<byte[]> ReadLineBufferedAsync(Stream stream, CancellationToken ct)
    {
        using var ms = new MemoryStream(4096);
        while (true)
        {
            if (readPos >= readLen)
            {
                readPos = 0;
                readLen = await stream.ReadAsync(readBuf.AsMemory(), ct).ConfigureAwait(false);
                if (readLen <= 0) throw new EndOfStreamException();
            }
            int nl = Array.IndexOf(readBuf, (byte)'\n', readPos, readLen - readPos);
            if (nl >= 0)
            {
                int chunkLen = nl - readPos;
                if (chunkLen > 0 && readBuf[nl - 1] == (byte)'\r')
                    chunkLen--;
                if (ms.Length + chunkLen > MaxLineBytes)
                    throw new InvalidDataException("Telemetry line exceeded 64 KiB limit.");
                if (chunkLen > 0)
                    ms.Write(readBuf, readPos, chunkLen);
                readPos = nl + 1;
                byte[] result = ms.ToArray();
                int end = result.Length;
                while (end > 0 && result[end - 1] == (byte)'\r') end--;
                return end == result.Length ? result : result[..end];
            }
            int avail = readLen - readPos;
            if (ms.Length + avail > MaxLineBytes)
                throw new InvalidDataException("Telemetry line exceeded 64 KiB limit.");
            ms.Write(readBuf, readPos, avail);
            readPos = readLen;
        }
    }

    public static TelemetrySnapshot? ParseSnapshot(ReadOnlySpan<byte> utf8Json)
    {
        if (utf8Json.IsEmpty || utf8Json.Length > MaxLineBytes) return null;
        try
        {
            var snap = JsonSerializer.Deserialize<TelemetrySnapshot>(utf8Json, WireJson);
            if (snap == null || snap.Schema != SchemaVersion) return null;
            return snap;
        }
        catch
        {
            return null;
        }
    }

    public async ValueTask DisposeAsync()
    {
        disposed = true;
        try { await shutdown.CancelAsync().ConfigureAwait(false); } catch { }
        try { pipe?.Dispose(); } catch { }
        pipe = null;
        if (backgroundTask != null)
        {
            try { await backgroundTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
        }
        try { shutdown.Dispose(); } catch { }
        try { ioLock.Dispose(); } catch { }
    }
}
