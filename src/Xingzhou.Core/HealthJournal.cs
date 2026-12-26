using System.Reflection;

namespace Xingzhou;

public sealed record SessionSnapshot(
    string State,
    string DisplayText,
    string Lane,
    string Mode,
    int LatencyMs,
    bool Connected,
    bool CanSwitchLane,
    bool UnexpectedDrop,
    string? Detail = null,
    TelemetryView? Telemetry = null)
{
    [JsonIgnore]
    public ServerCompatState ServerCompat => Telemetry?.CompatState ?? ServerCompatState.Unverified;

    public static string FormatDisplay(string state, string lane)
    {
        bool onBackup = lane == "backup";
        return state switch
        {
            "STARTING" or "STARTED" => onBackup ? "正在验证备用节点" : "正在验证",
            "VERIFIED" => onBackup ? "已连接（备用节点）" : "已连接",
            "RECHECKING" => onBackup ? "备用复检中" : "正在复检",
            "SWITCHING" => onBackup ? "正在切换至备用节点" : "正在切回主节点",
            "DNS_FAILED" => onBackup ? "备用 DNS 待核实" : "DNS 待核实",
            "TCP_FAILED" => onBackup ? "备用 TCP 待核实" : "TCP 待核实",
            "TLS_FAILED" => onBackup ? "备用 TLS 待核实" : "TLS 待核实",
            "CERT_FAILED" => onBackup ? "备用证书待核实" : "证书待核实",
            "HELD" => "备用未通过，保持当前通道",
            "FAULT" => "连接异常",
            "DISCONNECTED" => "未连接",
            _ => "状态待核实"
        };
    }

    public string ToWireLine() =>
        $"SNAP {State} {Lane} {Mode} {LatencyMs} {(CanSwitchLane ? 1 : 0)} {(UnexpectedDrop ? 1 : 0)}";

    static readonly HashSet<string> WireStates = new(StringComparer.Ordinal)
    {
        "STARTING", "STARTED", "VERIFIED", "RECHECKING", "SWITCHING",
        "DNS_FAILED", "TCP_FAILED", "TLS_FAILED", "CERT_FAILED",
        "HELD", "FAULT", "DISCONNECTED"
    };

    public static bool TryParseWireLine(string line, out SessionSnapshot? snapshot)
    {
        snapshot = null;
        if (string.IsNullOrEmpty(line)) return false;
        string[] parts = line.Split(' ');
        if (parts.Length != 7 || parts[0] != "SNAP") return false;
        string state = parts[1], lane = parts[2], mode = parts[3];
        if (!WireStates.Contains(state) ||
            lane is not ("primary" or "backup") ||
            mode is not ("wg" or "awg" or "tcp" or "tls"))
            return false;
        if (!int.TryParse(parts[4], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out int ms) ||
            ms < -1 || ms > 600_000)
            return false;
        if (parts[5] is not ("0" or "1") || parts[6] is not ("0" or "1"))
            return false;
        bool canSwitch = parts[5] == "1";
        bool unexpected = parts[6] == "1";
        bool connected = !unexpected && state != "DISCONNECTED";
        snapshot = new SessionSnapshot(
            state,
            FormatDisplay(state, lane),
            lane,
            mode,
            ms,
            connected,
            canSwitch,
            unexpected);
        return true;
    }
}

public struct TrayAlertState
{
    public long FaultSinceMs;
    public long LastDegradedWarningMs;
    public long LastDropWarningMs;

    public TrayAlertState()
    {
        FaultSinceMs = long.MinValue;
        LastDegradedWarningMs = long.MinValue;
        LastDropWarningMs = long.MinValue;
    }

    public static TrayAlertState Initial => new();
}

public static class TrayAlertGate
{
    public const long PersistMs = 8000;
    public const long CooldownMs = 300_000;

    public static bool IsAlerting(SessionSnapshot? s) =>
        s is { Connected: true } &&
        s.State is "DNS_FAILED" or "TCP_FAILED" or "TLS_FAILED" or "CERT_FAILED" or "HELD" or "FAULT";

    public static bool IsImmediateDrop(SessionSnapshot? s) =>
        s != null && (s.UnexpectedDrop || (!s.Connected && s.State == "FAULT"));

    static bool IsCooledDown(long nowMs, long lastWarningMs) =>
        lastWarningMs == long.MinValue ||
        (nowMs >= lastWarningMs && (ulong)(nowMs - lastWarningMs) >= CooldownMs);

    public static bool ShouldShow(SessionSnapshot? s, long nowMs, ref TrayAlertState state) =>
        ShouldShow(s, nowMs, ref state.FaultSinceMs, ref state.LastDegradedWarningMs, ref state.LastDropWarningMs);

    // R7: Separate immediate UnexpectedDrop/Fault alerts from normal degraded-health cooldown
    // so an unexpected crash immediately after a normal warning is never suppressed.
    public static bool ShouldShow(
        SessionSnapshot? s,
        long nowMs,
        ref long faultSinceMs,
        ref long lastDegradedWarningMs,
        ref long lastDropWarningMs)
    {
        if (IsImmediateDrop(s))
        {
            faultSinceMs = long.MinValue;
            if (!IsCooledDown(nowMs, lastDropWarningMs)) return false;
            lastDropWarningMs = nowMs;
            return true;
        }

        if (!IsAlerting(s))
        {
            faultSinceMs = long.MinValue;
            return false;
        }

        if (faultSinceMs == long.MinValue)
        {
            faultSinceMs = nowMs;
            return false;
        }

        if (nowMs < faultSinceMs || (ulong)(nowMs - faultSinceMs) < PersistMs)
            return false;

        if (!IsCooledDown(nowMs, lastDegradedWarningMs))
            return false;

        lastDegradedWarningMs = nowMs;
        return true;
    }

    // Legacy 4-argument overload retained for existing callers; still guarantees an
    // immediate drop right after a normal degraded warning bypasses the degraded cooldown.
    public static bool ShouldShow(SessionSnapshot? s, long nowMs, ref long faultSinceMs, ref long lastWarningMs)
    {
        bool cooledDown = IsCooledDown(nowMs, lastWarningMs);

        if (IsImmediateDrop(s))
        {
            bool wasInDegradedAlert = faultSinceMs != long.MinValue;
            faultSinceMs = long.MinValue;
            if (!wasInDegradedAlert && !cooledDown) return false;
            lastWarningMs = nowMs;
            return true;
        }

        if (!IsAlerting(s))
        {
            faultSinceMs = long.MinValue;
            return false;
        }

        if (faultSinceMs == long.MinValue)
        {
            faultSinceMs = nowMs;
            return false;
        }

        if (nowMs < faultSinceMs || (ulong)(nowMs - faultSinceMs) < PersistMs)
            return false;

        if (!cooledDown)
            return false;

        lastWarningMs = nowMs;
        return true;
    }
}

public sealed record HealthJournalEntry(
    string Ts,
    string Kind,
    string Lane,
    string Mode,
    string State,
    int Ms,
    string? Note);

public sealed class HealthJournal
{
    public const int MaxFileBytes = 128 * 1024;
    const int MaxReadBytes = 256 * 1024;

    static readonly Regex SafeTokenRegex = new(@"\A[a-zA-Z0-9._-]{1,32}\z", RegexOptions.Compiled);
    static readonly Regex SemVerRegex = new(@"\Av?[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(?:-[a-z0-9]{1,12}(?:\.[0-9]{1,4})?)?\z", RegexOptions.Compiled | RegexOptions.IgnoreCase);
    static readonly Regex HexRunRegex = new(@"[0-9a-fA-F]{16,}", RegexOptions.Compiled);

    // R7: Strict closed allowlists for every field written to or read from HealthJournal.
    static readonly HashSet<string> AllowedKinds = new(StringComparer.Ordinal)
    {
        "session", "connect", "probe", "health", "failover", "manual_switch",
        "rollback", "exit", "alert", "site", "telemetry", "unknown"
    };

    static readonly HashSet<string> AllowedLanes = new(StringComparer.Ordinal)
    {
        "primary", "backup", "none", "unknown"
    };

    static readonly HashSet<string> AllowedModes = new(StringComparer.Ordinal)
    {
        "wg", "awg", "tcp", "tls", "none", "unknown"
    };

    static readonly HashSet<string> AllowedStates = new(StringComparer.Ordinal)
    {
        "STARTING", "STARTED", "VERIFIED", "RECHECKING", "SWITCHING",
        "DNS_FAILED", "TCP_FAILED", "TLS_FAILED", "CERT_FAILED",
        "HELD", "FAULT", "DISCONNECTED", "SWITCHED", "RETURNED",
        "RESTARTED", "ROLLED_BACK", "DROPPED", "START_FAILED",
        "APPLIED", "REJECTED", "CHECKED", "UNHEALTHY", "unknown"
    };

    static readonly HashSet<string> AllowedNotes = new(StringComparer.Ordinal)
    {
        "preflight_ok", "rot_check", "egress_ok", "egress_fail",
        "already_active", "manual_switch", "manual_switch_failed", "rollback_failed",
        "recovery_exhausted", "exit_takeover", "exit_return", "single_restart", "restart_failed",
        "no_auto_failover", "fast_recheck", "cooldown_active",
        "preflight_cd_60s", "preflight_cd_120s", "preflight_cd_300s",
        "auto_failover", "rollback_cd_120s", "rollback_cd_300s",
        "expedited_return", "expedited_return_failed", "both_unhealthy", "expedited_exhausted",
        "emergency_cd_60s", "emergency_cd_120s", "emergency_cd_300s", "emergency_backoff_return",
        "backup_unhealthy_manual", "backup_hold", "return_cooldown", "return_preflight_fail",
        "primary_not_ready", "return_pass_1_of_2", "return_spacing_wait", "return_sample_stale",
        "clock_jump_reset", "verified_return", "return_rollback_cd_120s", "return_rollback_cd_300s",
        "site_applied", "site_rejected_conflict", "site_rejected_full", "site_rejected_no_engine",
        "site_rejected_timeout", "site_rejected_no_web_policy", "site_replay_partial",
        "dns_private_gateway_warn", "dns_tcp53_no_response", "telemetry_unavailable",
        "note_redacted"
    };

    static readonly JsonSerializerOptions JsonOpts = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = false
    };

    readonly Storage storage;
    readonly object sync = new();
    readonly string mutexName;

    public HealthJournal(Storage storage)
    {
        this.storage = storage ?? throw new ArgumentNullException(nameof(storage));
        string hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(storage.Root.ToLowerInvariant())));
        mutexName = @"Local\Xingzhou.HealthJournal." + hash[..16];
    }

    public static string SanitizeKind(string? raw) =>
        raw != null && AllowedKinds.Contains(raw) ? raw : "unknown";

    public static string SanitizeLane(string? raw) =>
        raw != null && AllowedLanes.Contains(raw) ? raw : "unknown";

    public static string SanitizeMode(string? raw) =>
        raw != null && AllowedModes.Contains(raw) ? raw : "unknown";

    public static string SanitizeState(string? raw) =>
        raw != null && AllowedStates.Contains(raw) ? raw : "unknown";

    public static string? SanitizeNote(string? raw) =>
        string.IsNullOrEmpty(raw) ? null : (AllowedNotes.Contains(raw) ? raw : "note_redacted");

    public static string SanitizeToken(string? raw)
    {
        if (string.IsNullOrEmpty(raw)) return "unknown";
        if (!SafeTokenRegex.IsMatch(raw)) return "unknown";
        if (SemVerRegex.IsMatch(raw)) return raw;
        if (IPAddress.TryParse(raw, out _)) return "unknown";
        if (raw.Contains('.')) return "unknown";
        if (HexRunRegex.IsMatch(raw)) return "unknown";
        foreach (var part in raw.Split(['_', '-'], StringSplitOptions.RemoveEmptyEntries))
        {
            if (part.Length >= 20 && !SemVerRegex.IsMatch(raw)) return "unknown";
            if (part.Length >= 10)
            {
                bool hasUpper = false, hasLower = false, hasDigit = false;
                foreach (char c in part)
                {
                    if (char.IsAsciiLetterUpper(c)) hasUpper = true;
                    else if (char.IsAsciiLetterLower(c)) hasLower = true;
                    else if (char.IsAsciiDigit(c)) hasDigit = true;
                }
                if (hasUpper && hasLower && (hasDigit || part.Length >= 14))
                    return "unknown";
            }
        }
        return raw;
    }

    public void Record(string kind, string lane, string mode, string state, int ms = -1, string? note = null)
    {
        var entry = new HealthJournalEntry(
            DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
            SanitizeKind(kind),
            SanitizeLane(lane),
            SanitizeMode(mode),
            SanitizeState(state),
            ms is >= 0 and <= 600_000 ? ms : -1,
            SanitizeNote(note));

        byte[] lineBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(entry, JsonOpts) + "\n");

        WithLock(() =>
        {
            string dir = storage.LogsFolder;
            string current = Path.Combine(dir, "health.jsonl");
            string prev = Path.Combine(dir, "health.prev.jsonl");

            if (File.Exists(current))
            {
                Storage.Protect(current);
                if (new FileInfo(current).Length >= MaxFileBytes)
                {
                    if (File.Exists(prev)) Storage.Protect(prev);
                    File.Move(current, prev, true);
                    Storage.Protect(prev);
                }
            }

            using (var fs = new FileStream(current, FileMode.Append, FileAccess.Write, FileShare.Read))
            {
                fs.Write(lineBytes);
                fs.Flush(true);
            }
            Storage.Protect(current);
        });
    }

    public HealthJournalEntry[] ReadRecentEntries(int maxCount = 60)
    {
        int cap = Math.Clamp(maxCount, 1, 200);
        var events = new List<HealthJournalEntry>();
        WithLock(() =>
        {
            string dir = storage.LogsFolder;
            ReadFile(Path.Combine(dir, "health.prev.jsonl"), events);
            ReadFile(Path.Combine(dir, "health.jsonl"), events);
        });
        int start = Math.Max(0, events.Count - cap);
        return events.GetRange(start, events.Count - start).ToArray();
    }

    public string ExportSummary(string? directory = null)
    {
        var events = new List<HealthJournalEntry>();
        WithLock(() =>
        {
            string dir = storage.LogsFolder;
            ReadFile(Path.Combine(dir, "health.prev.jsonl"), events);
            ReadFile(Path.Combine(dir, "health.jsonl"), events);
        });

        var byKind = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var byState = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var byLane = new SortedDictionary<string, int>(StringComparer.Ordinal);

        foreach (var e in events)
        {
            byKind[e.Kind] = byKind.GetValueOrDefault(e.Kind) + 1;
            byState[e.State] = byState.GetValueOrDefault(e.State) + 1;
            byLane[e.Lane] = byLane.GetValueOrDefault(e.Lane) + 1;
        }

        string version = typeof(HealthJournal).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? XingzhouContract.ClientVersion;
        int plus = version.IndexOf('+');
        if (plus > 0) version = version[..plus];
        version = SanitizeToken(version);

        var sb = new StringBuilder();
        sb.AppendLine("Xingzhou Connect Diagnostic Summary");
        sb.AppendLine("Version: " + version);
        sb.AppendLine("GeneratedAtUtc: " + DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture));
        sb.AppendLine("TotalEvents: " + events.Count.ToString(CultureInfo.InvariantCulture));
        sb.AppendLine();

        AppendCounts(sb, "CountsByKind", byKind);
        AppendCounts(sb, "CountsByState", byState);
        AppendCounts(sb, "CountsByLane", byLane);

        sb.AppendLine("RecentEvents (last 60):");
        int start = Math.Max(0, events.Count - 60);
        for (int i = start; i < events.Count; i++)
        {
            var e = events[i];
            sb.Append("  ").Append(e.Ts)
              .Append(" | ").Append(SanitizeKind(e.Kind))
              .Append(" | ").Append(SanitizeLane(e.Lane))
              .Append(" | ").Append(SanitizeMode(e.Mode))
              .Append(" | ").Append(SanitizeState(e.State))
              .Append(" | ").Append(e.Ms >= 0 ? e.Ms.ToString(CultureInfo.InvariantCulture) + "ms" : "-");
            string? note = SanitizeNote(e.Note);
            if (!string.IsNullOrEmpty(note))
                sb.Append(" | ").Append(note);
            sb.AppendLine();
        }

        byte[] body = new UTF8Encoding(false).GetBytes(sb.ToString());
        string stamp = DateTime.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
        string baseName = $"diagnostic-summary-{stamp}";

        if (directory == null)
        {
            string dir = storage.LogsFolder;
            string dest = UniquePath(dir, baseName);
            Storage.Atomic(dest, body);
            return dest;
        }

        string fullDir = Path.GetFullPath(directory);
        if (!Regex.IsMatch(fullDir, @"^[A-Za-z]:\\") || fullDir[2..].Contains(':') || new DriveInfo(fullDir[..3]).DriveType == DriveType.Network)
            throw new InputError("请将诊断摘要导出到本机磁盘。");
        for (var p = fullDir; p != null; p = Path.GetDirectoryName(p))
            if (Path.Exists(p)) Storage.NoLink(p);
        Directory.CreateDirectory(fullDir);
        Storage.NoLink(fullDir);

        string outPath = UniquePath(fullDir, baseName);
        if (Path.Exists(outPath)) Storage.NoLink(outPath);
        File.WriteAllBytes(outPath, body);
        return outPath;
    }

    static string UniquePath(string dir, string baseName)
    {
        string path = Path.Combine(dir, baseName + ".txt");
        int n = 1;
        while (Path.Exists(path))
        {
            n++;
            path = Path.Combine(dir, $"{baseName}-{n}.txt");
        }
        return path;
    }

    static void AppendCounts(StringBuilder sb, string heading, SortedDictionary<string, int> map)
    {
        sb.Append(heading).AppendLine(":");
        if (map.Count == 0) sb.AppendLine("  (none)");
        else foreach (var (k, v) in map) sb.Append("  ").Append(k).Append(": ").AppendLine(v.ToString(CultureInfo.InvariantCulture));
        sb.AppendLine();
    }

    static void ReadFile(string path, List<HealthJournalEntry> output)
    {
        if (!File.Exists(path)) return;
        Storage.Protect(path);
        var info = new FileInfo(path);
        if (info.Length == 0 || info.Length > MaxReadBytes) return;
        foreach (string line in File.ReadLines(path, Encoding.UTF8))
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            try
            {
                var raw = JsonSerializer.Deserialize<HealthJournalEntry>(line, JsonOpts);
                if (raw == null) continue;
                string ts = Regex.IsMatch(raw.Ts ?? "", @"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\z")
                    ? raw.Ts!
                    : "1970-01-01T00:00:00Z";
                output.Add(new HealthJournalEntry(
                    ts,
                    SanitizeKind(raw.Kind),
                    SanitizeLane(raw.Lane),
                    SanitizeMode(raw.Mode),
                    SanitizeState(raw.State),
                    raw.Ms is >= 0 and <= 600_000 ? raw.Ms : -1,
                    SanitizeNote(raw.Note)));
            }
            catch (JsonException) { }
        }
    }

    void WithLock(Action action)
    {
        lock (sync)
        {
            using var mutex = new Mutex(false, mutexName);
            bool acquired = false;
            try
            {
                try { acquired = mutex.WaitOne(TimeSpan.FromSeconds(2)); }
                catch (AbandonedMutexException) { acquired = true; }
                action();
            }
            finally
            {
                if (acquired)
                {
                    try { mutex.ReleaseMutex(); } catch (ApplicationException) { }
                }
            }
        }
    }
}
