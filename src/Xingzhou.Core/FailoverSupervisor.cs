namespace Xingzhou;

public sealed record FailoverDecision(
    string Action,
    string ActiveLane,
    string State,
    int LatencyMs,
    bool CanSwitchLane,
    bool UnexpectedDrop,
    string? Note = null);

public sealed class FailoverSupervisor : IDisposable
{
    public const long HoldOnBackupMs = 120_000;
    public static readonly long[] PreflightCooldownsMs = [60_000, 120_000, 300_000];
    public static readonly long[] RollbackCooldownsMs = [120_000, 300_000];

    readonly bool hasBackup;
    readonly bool autoFailover;
    readonly Func<long> nowMs;
    readonly Func<string, CancellationToken, Task<ProbeResult>> probe;
    readonly Func<string, CancellationToken, Task<bool>> switchLane;
    readonly Func<string, CancellationToken, Task<bool>>? verifyReceipt;
    readonly Func<string, CancellationToken, Task<bool>>? rollbackLane;
    readonly Action<string, string, string, int, string?>? recordEvent;
    readonly SemaphoreSlim gate = new(1, 1);

    int preflightFailCount;
    int rollbackFailCount;
    bool expeditedReturnUsed;
    bool manualPinnedOnBackup;
    bool unexpectedExitHandled;

    public string ActiveLane { get; private set; } = "primary";
    public string LastState { get; private set; } = "STARTING";
    public int LastLatencyMs { get; private set; } = -1;
    public bool NeedsFastRecheck { get; private set; }
    public bool CanSwitchLane => hasBackup;
    public long CooldownUntilMs { get; private set; } = long.MinValue;
    public long BackupSinceMs { get; private set; } = long.MinValue;
    public int ConsecutivePrimaryFailures { get; private set; }
    public int ConsecutivePrimaryReturns { get; private set; }

    public FailoverSupervisor(
        bool hasBackup,
        bool autoFailover,
        Func<long> nowMs,
        Func<string, CancellationToken, Task<ProbeResult>> probe,
        Func<string, CancellationToken, Task<bool>> switchLane,
        Action<string, string, string, int, string?>? recordEvent = null,
        Func<string, CancellationToken, Task<bool>>? verifyReceipt = null,
        Func<string, CancellationToken, Task<bool>>? rollbackLane = null)
    {
        this.hasBackup = hasBackup;
        this.autoFailover = autoFailover;
        this.nowMs = nowMs ?? throw new ArgumentNullException(nameof(nowMs));
        this.probe = probe ?? throw new ArgumentNullException(nameof(probe));
        this.switchLane = switchLane ?? throw new ArgumentNullException(nameof(switchLane));
        this.recordEvent = recordEvent;
        this.verifyReceipt = verifyReceipt;
        this.rollbackLane = rollbackLane;
    }

    public async Task<FailoverDecision> OnHealthAsync(ProbeResult result, CancellationToken ct = default)
    {
        await gate.WaitAsync(ct);
        try
        {
            return ActiveLane == "primary"
                ? await HandlePrimaryHealthAsync(result, ct)
                : await HandleBackupHealthAsync(result, ct);
        }
        finally { gate.Release(); }
    }

    public async Task<FailoverDecision> ManualSwitch(string targetLane, CancellationToken ct = default)
    {
        if (targetLane is not ("primary" or "backup"))
            throw new InputError("无效的切换目标。");
        if (targetLane == "backup" && !hasBackup)
            throw new InputError("未配置备用节点，无法切换。");

        await gate.WaitAsync(ct);
        try
        {
            if (targetLane == ActiveLane)
                return new FailoverDecision("STAY", ActiveLane, LastState, LastLatencyMs, hasBackup, false, "already_active");

            string previous = ActiveLane;
            bool ok = await SwitchWithReceiptAsync(targetLane, ct);
            if (ok)
            {
                ActiveLane = targetLane;
                LastState = "VERIFIED";
                LastLatencyMs = -1;
                NeedsFastRecheck = false;
                ConsecutivePrimaryFailures = 0;
                ConsecutivePrimaryReturns = 0;
                preflightFailCount = 0;
                rollbackFailCount = 0;
                CooldownUntilMs = long.MinValue;
                unexpectedExitHandled = false;
                if (targetLane == "backup")
                {
                    BackupSinceMs = nowMs();
                    manualPinnedOnBackup = true;
                    expeditedReturnUsed = false;
                }
                else
                {
                    BackupSinceMs = long.MinValue;
                    manualPinnedOnBackup = false;
                    expeditedReturnUsed = false;
                }
                Emit("manual_switch", targetLane, "SWITCHED", -1, "manual_switch");
                return new FailoverDecision("SWITCHED", targetLane, "VERIFIED", -1, hasBackup, false, "manual_switch");
            }

            await SafeRollbackAsync(previous, ct);
            LastState = "HELD";
            Emit("rollback", previous, "ROLLED_BACK", -1, "manual_switch_failed");
            return new FailoverDecision("ROLLED_BACK", previous, "HELD", -1, hasBackup, false, "manual_switch_failed");
        }
        finally { gate.Release(); }
    }

    public async Task<FailoverDecision> OnUnexpectedExit(CancellationToken ct = default)
    {
        await gate.WaitAsync(ct);
        try
        {
            if (unexpectedExitHandled)
            {
                LastState = "FAULT";
                LastLatencyMs = -1;
                Emit("exit", ActiveLane, "DROPPED", -1, "recovery_exhausted");
                return new FailoverDecision("DROPPED", ActiveLane, "FAULT", -1, hasBackup, true, "recovery_exhausted");
            }
            unexpectedExitHandled = true;

            if (ActiveLane == "primary" && hasBackup && autoFailover)
            {
                var backupProbe = await SafeProbeAsync("backup", ct);
                if (backupProbe.Verified && await SwitchWithReceiptAsync("backup", ct))
                {
                    ActiveLane = "backup";
                    BackupSinceMs = nowMs();
                    ConsecutivePrimaryFailures = 0;
                    ConsecutivePrimaryReturns = 0;
                    manualPinnedOnBackup = false;
                    expeditedReturnUsed = false;
                    NeedsFastRecheck = false;
                    LastState = "VERIFIED";
                    LastLatencyMs = backupProbe.LatencyMs;
                    Emit("exit", "backup", "SWITCHED", backupProbe.LatencyMs, "exit_takeover");
                    return new FailoverDecision("SWITCHED", "backup", "VERIFIED", backupProbe.LatencyMs, hasBackup, false, "exit_takeover");
                }
            }
            else if (ActiveLane == "backup" && hasBackup && autoFailover)
            {
                var primaryProbe = await SafeProbeAsync("primary", ct);
                if (primaryProbe.Verified && await SwitchWithReceiptAsync("primary", ct))
                {
                    ActiveLane = "primary";
                    BackupSinceMs = long.MinValue;
                    ConsecutivePrimaryFailures = 0;
                    ConsecutivePrimaryReturns = 0;
                    manualPinnedOnBackup = false;
                    NeedsFastRecheck = false;
                    LastState = "VERIFIED";
                    LastLatencyMs = primaryProbe.LatencyMs;
                    Emit("exit", "primary", "RETURNED", primaryProbe.LatencyMs, "exit_return");
                    return new FailoverDecision("RETURNED", "primary", "VERIFIED", primaryProbe.LatencyMs, hasBackup, false, "exit_return");
                }
            }

            if (await SwitchWithReceiptAsync(ActiveLane, ct))
            {
                NeedsFastRecheck = false;
                LastState = "VERIFIED";
                LastLatencyMs = -1;
                Emit("exit", ActiveLane, "RESTARTED", -1, "single_restart");
                return new FailoverDecision("RESTARTED", ActiveLane, "VERIFIED", -1, hasBackup, false, "single_restart");
            }

            LastState = "FAULT";
            LastLatencyMs = -1;
            Emit("exit", ActiveLane, "DROPPED", -1, "restart_failed");
            return new FailoverDecision("DROPPED", ActiveLane, "FAULT", -1, hasBackup, true, "restart_failed");
        }
        finally { gate.Release(); }
    }

    async Task<FailoverDecision> HandlePrimaryHealthAsync(ProbeResult result, CancellationToken ct)
    {
        LastState = result.State;
        LastLatencyMs = result.LatencyMs;
        Emit("health", "primary", result.State, result.LatencyMs, null);

        if (result.Verified)
        {
            ConsecutivePrimaryFailures = 0;
            NeedsFastRecheck = false;
            preflightFailCount = 0;
            rollbackFailCount = 0;
            CooldownUntilMs = long.MinValue;
            expeditedReturnUsed = false;
            unexpectedExitHandled = false;
            return new FailoverDecision("STAY", "primary", "VERIFIED", result.LatencyMs, hasBackup, false);
        }

        ConsecutivePrimaryFailures++;

        if (!hasBackup || !autoFailover)
        {
            NeedsFastRecheck = ConsecutivePrimaryFailures == 1;
            return new FailoverDecision("STAY", "primary", result.State, result.LatencyMs, hasBackup, false, "no_auto_failover");
        }

        if (ConsecutivePrimaryFailures == 1)
        {
            NeedsFastRecheck = true;
            Emit("probe", "primary", "RECHECKING", result.LatencyMs, "fast_recheck");
            return new FailoverDecision("RECHECK", "primary", result.State, result.LatencyMs, hasBackup, false, "fast_recheck");
        }

        NeedsFastRecheck = false;
        long now = nowMs();
        if (CooldownUntilMs != long.MinValue && now < CooldownUntilMs)
        {
            LastState = "HELD";
            Emit("failover", "primary", "HELD", result.LatencyMs, "cooldown_active");
            return new FailoverDecision("HELD", "primary", "HELD", result.LatencyMs, hasBackup, false, "cooldown_active");
        }

        var backupProbe = await SafeProbeAsync("backup", ct);
        if (!backupProbe.Verified)
        {
            long cd = PreflightCooldownsMs[Math.Min(preflightFailCount, PreflightCooldownsMs.Length - 1)];
            preflightFailCount++;
            CooldownUntilMs = now + cd;
            LastState = "HELD";
            string note = $"preflight_cd_{cd / 1000}s";
            Emit("failover", "primary", "HELD", backupProbe.LatencyMs, note);
            return new FailoverDecision("HELD", "primary", "HELD", backupProbe.LatencyMs, hasBackup, false, note);
        }

        if (await SwitchWithReceiptAsync("backup", ct))
        {
            ActiveLane = "backup";
            BackupSinceMs = nowMs();
            ConsecutivePrimaryFailures = 0;
            ConsecutivePrimaryReturns = 0;
            preflightFailCount = 0;
            rollbackFailCount = 0;
            CooldownUntilMs = long.MinValue;
            manualPinnedOnBackup = false;
            unexpectedExitHandled = false;
            LastState = "VERIFIED";
            LastLatencyMs = backupProbe.LatencyMs;
            Emit("failover", "backup", "SWITCHED", backupProbe.LatencyMs, "auto_failover");
            return new FailoverDecision("SWITCHED", "backup", "VERIFIED", backupProbe.LatencyMs, hasBackup, false, "auto_failover");
        }

        // Post-switch receipt failed -> automatic rollback to primary + stepped cooldown.
        await SafeRollbackAsync("primary", ct);
        long rollbackCd = RollbackCooldownsMs[Math.Min(rollbackFailCount, RollbackCooldownsMs.Length - 1)];
        rollbackFailCount++;
        CooldownUntilMs = nowMs() + rollbackCd;
        LastState = "HELD";
        string rbNote = $"rollback_cd_{rollbackCd / 1000}s";
        Emit("rollback", "primary", "ROLLED_BACK", backupProbe.LatencyMs, rbNote);
        return new FailoverDecision("ROLLED_BACK", "primary", "HELD", backupProbe.LatencyMs, hasBackup, false, rbNote);
    }

    async Task<FailoverDecision> HandleBackupHealthAsync(ProbeResult result, CancellationToken ct)
    {
        long now = nowMs();
        LastState = result.State;
        LastLatencyMs = result.LatencyMs;
        Emit("health", "backup", result.State, result.LatencyMs, null);

        if (!result.Verified)
        {
            ConsecutivePrimaryReturns = 0;
            if (!expeditedReturnUsed)
            {
                var primaryProbe = await SafeProbeAsync("primary", ct);
                if (primaryProbe.Verified)
                {
                    expeditedReturnUsed = true;
                    if (await SwitchWithReceiptAsync("primary", ct))
                    {
                        ActiveLane = "primary";
                        BackupSinceMs = long.MinValue;
                        ConsecutivePrimaryFailures = 0;
                        ConsecutivePrimaryReturns = 0;
                        manualPinnedOnBackup = false;
                        unexpectedExitHandled = false;
                        LastState = "VERIFIED";
                        LastLatencyMs = primaryProbe.LatencyMs;
                        Emit("failover", "primary", "RETURNED", primaryProbe.LatencyMs, "expedited_return");
                        return new FailoverDecision("RETURNED", "primary", "VERIFIED", primaryProbe.LatencyMs, hasBackup, false, "expedited_return");
                    }

                    await SafeRollbackAsync("backup", ct);
                    LastState = result.State;
                    Emit("rollback", "backup", "ROLLED_BACK", primaryProbe.LatencyMs, "expedited_return_failed");
                    return new FailoverDecision("ROLLED_BACK", "backup", result.State, primaryProbe.LatencyMs, hasBackup, false, "expedited_return_failed");
                }
                return new FailoverDecision("STAY", "backup", result.State, result.LatencyMs, hasBackup, false, "both_unhealthy");
            }
            return new FailoverDecision("STAY", "backup", result.State, result.LatencyMs, hasBackup, false, "expedited_exhausted");
        }

        unexpectedExitHandled = false;

        if (!autoFailover || manualPinnedOnBackup)
            return new FailoverDecision("STAY", "backup", "VERIFIED", result.LatencyMs, hasBackup, false);

        if (BackupSinceMs == long.MinValue) BackupSinceMs = now;
        if (now - BackupSinceMs < HoldOnBackupMs)
        {
            ConsecutivePrimaryReturns = 0;
            return new FailoverDecision("STAY", "backup", "VERIFIED", result.LatencyMs, hasBackup, false, "backup_hold");
        }

        if (CooldownUntilMs != long.MinValue && now < CooldownUntilMs)
            return new FailoverDecision("STAY", "backup", "VERIFIED", result.LatencyMs, hasBackup, false, "return_cooldown");

        var returnProbe = await SafeProbeAsync("primary", ct);
        if (!returnProbe.Verified)
        {
            ConsecutivePrimaryReturns = 0;
            Emit("probe", "primary", returnProbe.State, returnProbe.LatencyMs, "return_preflight_fail");
            return new FailoverDecision("STAY", "backup", "VERIFIED", result.LatencyMs, hasBackup, false, "primary_not_ready");
        }

        ConsecutivePrimaryReturns++;
        if (ConsecutivePrimaryReturns < 2)
        {
            Emit("probe", "primary", "VERIFIED", returnProbe.LatencyMs, "return_pass_1_of_2");
            return new FailoverDecision("STAY", "backup", "VERIFIED", result.LatencyMs, hasBackup, false, "return_pass_1_of_2");
        }

        if (await SwitchWithReceiptAsync("primary", ct))
        {
            ActiveLane = "primary";
            BackupSinceMs = long.MinValue;
            ConsecutivePrimaryFailures = 0;
            ConsecutivePrimaryReturns = 0;
            preflightFailCount = 0;
            rollbackFailCount = 0;
            CooldownUntilMs = long.MinValue;
            expeditedReturnUsed = false;
            manualPinnedOnBackup = false;
            unexpectedExitHandled = false;
            LastState = "VERIFIED";
            LastLatencyMs = returnProbe.LatencyMs;
            Emit("failover", "primary", "RETURNED", returnProbe.LatencyMs, "verified_return");
            return new FailoverDecision("RETURNED", "primary", "VERIFIED", returnProbe.LatencyMs, hasBackup, false, "verified_return");
        }

        await SafeRollbackAsync("backup", ct);
        ConsecutivePrimaryReturns = 0;
        long cd = RollbackCooldownsMs[Math.Min(rollbackFailCount, RollbackCooldownsMs.Length - 1)];
        rollbackFailCount++;
        CooldownUntilMs = nowMs() + cd;
        LastState = "VERIFIED";
        string note = $"return_rollback_cd_{cd / 1000}s";
        Emit("rollback", "backup", "ROLLED_BACK", returnProbe.LatencyMs, note);
        return new FailoverDecision("ROLLED_BACK", "backup", "VERIFIED", returnProbe.LatencyMs, hasBackup, false, note);
    }

    async Task<ProbeResult> SafeProbeAsync(string lane, CancellationToken ct)
    {
        try { return await probe(lane, ct); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { return new ProbeResult("FAULT", -1, "预检失败。"); }
    }

    async Task<bool> SafeSwitchAsync(string lane, CancellationToken ct)
    {
        try { return await switchLane(lane, ct); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { return false; }
    }

    async Task<bool> SafeRollbackAsync(string lane, CancellationToken ct)
    {
        var fn = rollbackLane ?? switchLane;
        try { return await fn(lane, ct); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { return false; }
    }

    async Task<bool> SwitchWithReceiptAsync(string lane, CancellationToken ct)
    {
        if (!await SafeSwitchAsync(lane, ct)) return false;
        if (verifyReceipt == null) return true;
        try { return await verifyReceipt(lane, ct); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { return false; }
    }

    void Emit(string kind, string lane, string state, int ms, string? note) =>
        recordEvent?.Invoke(kind, lane, state, ms, note);

    public void Dispose() => gate.Dispose();
}
