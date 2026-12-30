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
    public const long MinReturnSampleSpacingMs = 15_000;
    public const long ReturnSampleStaleMs = 120_000;
    public const long SleepJumpThresholdMs = 60_000;
    public static readonly long[] PreflightCooldownsMs = [60_000, 120_000, 300_000];
    public static readonly long[] RollbackCooldownsMs = [120_000, 300_000];
    public static readonly long[] EmergencyCooldownsMs = [60_000, 120_000, 300_000];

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
    int emergencyBackoffCount;
    bool expeditedReturnUsed;
    bool manualPinnedOnBackup;
    bool unexpectedExitHandled;
    long lastHealthAtMs = long.MinValue;
    long lastReturnSampleAtMs = long.MinValue;

    public string ActiveLane { get; private set; } = "primary";
    public string LastState { get; private set; } = "STARTING";
    public int LastLatencyMs { get; private set; } = -1;
    public bool NeedsFastRecheck { get; private set; }
    public bool CanSwitchLane => hasBackup;
    public long CooldownUntilMs { get; private set; } = long.MinValue;
    public long EmergencyCooldownUntilMs { get; private set; } = long.MinValue;
    public long BackupSinceMs { get; private set; } = long.MinValue;
    public long LastReturnSampleAtMs => lastReturnSampleAtMs;
    public bool ExpeditedReturnUsed => expeditedReturnUsed;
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

    public Task<FailoverDecision> OnHealthAsync(ProbeResult result, CancellationToken ct = default) =>
        OnHealthAsync(result, ct, ct);

    // R6b: acquireCt is generation-scoped so a superseded monitor waiting on gate aborts immediately,
    // while executionCt is session-scoped so a self-triggered failover can stop its own generation.
    public async Task<FailoverDecision> OnHealthAsync(
        ProbeResult result,
        CancellationToken acquireCt,
        CancellationToken executionCt)
    {
        await gate.WaitAsync(acquireCt);
        try
        {
            acquireCt.ThrowIfCancellationRequested();
            return ActiveLane == "primary"
                ? await HandlePrimaryHealthAsync(result, executionCt)
                : await HandleBackupHealthAsync(result, executionCt);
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
                long now = nowMs();
                ActiveLane = targetLane;
                LastState = "VERIFIED";
                LastLatencyMs = -1;
                NeedsFastRecheck = false;
                ConsecutivePrimaryFailures = 0;
                ConsecutivePrimaryReturns = 0;
                lastReturnSampleAtMs = long.MinValue;
                lastHealthAtMs = now;
                preflightFailCount = 0;
                rollbackFailCount = 0;
                emergencyBackoffCount = 0;
                CooldownUntilMs = long.MinValue;
                EmergencyCooldownUntilMs = long.MinValue;
                unexpectedExitHandled = false;
                expeditedReturnUsed = false;
                if (targetLane == "backup")
                {
                    BackupSinceMs = now;
                    manualPinnedOnBackup = true;
                }
                else
                {
                    BackupSinceMs = long.MinValue;
                    manualPinnedOnBackup = false;
                }
                Emit("manual_switch", targetLane, "SWITCHED", -1, "manual_switch");
                return new FailoverDecision("SWITCHED", targetLane, "VERIFIED", -1, hasBackup, false, "manual_switch");
            }

            // R1: Rollback MUST succeed and verify before claiming HELD/ROLLED_BACK.
            if (!await SafeRollbackAsync(previous, ct))
                return FailRollback(previous);

            LastState = "HELD";
            Emit("rollback", previous, "ROLLED_BACK", -1, "manual_switch_failed");
            return new FailoverDecision("ROLLED_BACK", previous, "HELD", -1, hasBackup, false, "manual_switch_failed");
        }
        finally { gate.Release(); }
    }

    public async Task<FailoverDecision> ReloadPolicyAsync(
        Func<string, CancellationToken, Task<bool>> applyOnLane,
        Func<string, CancellationToken, Task<bool>> rollbackOnLane,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(applyOnLane);
        ArgumentNullException.ThrowIfNull(rollbackOnLane);

        await gate.WaitAsync(ct);
        try
        {
            string lane = ActiveLane;
            bool applied = false;
            try
            {
                applied = await applyOnLane(lane, ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch { applied = false; }

            if (applied)
            {
                long now = nowMs();
                LastState = "VERIFIED";
                LastLatencyMs = -1;
                NeedsFastRecheck = false;
                lastHealthAtMs = now;
                unexpectedExitHandled = false;
                Emit("policy", lane, "VERIFIED", -1, "policy_reloaded");
                return new FailoverDecision("RELOADED", lane, "VERIFIED", -1, hasBackup, false, "policy_reloaded");
            }

            // R1: Hot policy reload failed -> MUST roll back to prior policy and verify live receipt!
            bool rolledBack = false;
            try
            {
                rolledBack = await rollbackOnLane(lane, ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch { rolledBack = false; }

            if (rolledBack)
            {
                long now = nowMs();
                LastState = "VERIFIED";
                LastLatencyMs = -1;
                NeedsFastRecheck = false;
                lastHealthAtMs = now;
                Emit("rollback", lane, "ROLLED_BACK", -1, "policy_reload_failed");
                return new FailoverDecision("ROLLED_BACK", lane, "VERIFIED", -1, hasBackup, false, "policy_reload_failed");
            }

            Emit("policy", lane, "FAULT", -1, "policy_reload_failed");
            return FailRollback(lane);
        }
        finally { gate.Release(); }
    }

    public Task<FailoverDecision> OnUnexpectedExit(CancellationToken ct = default) =>
        OnUnexpectedExit(ct, ct);

    public async Task<FailoverDecision> OnUnexpectedExit(CancellationToken acquireCt, CancellationToken executionCt)
    {
        await gate.WaitAsync(acquireCt);
        try
        {
            acquireCt.ThrowIfCancellationRequested();
            var ct = executionCt;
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
                    long now = nowMs();
                    ActiveLane = "backup";
                    BackupSinceMs = now;
                    lastHealthAtMs = now;
                    ConsecutivePrimaryFailures = 0;
                    ConsecutivePrimaryReturns = 0;
                    lastReturnSampleAtMs = long.MinValue;
                    manualPinnedOnBackup = false;
                    expeditedReturnUsed = false;
                    emergencyBackoffCount = 0;
                    EmergencyCooldownUntilMs = long.MinValue;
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
                    lastHealthAtMs = nowMs();
                    ConsecutivePrimaryFailures = 0;
                    ConsecutivePrimaryReturns = 0;
                    lastReturnSampleAtMs = long.MinValue;
                    manualPinnedOnBackup = false;
                    emergencyBackoffCount = 0;
                    EmergencyCooldownUntilMs = long.MinValue;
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
                lastHealthAtMs = nowMs();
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

    void CheckClockJump(long now)
    {
        bool jumped = lastHealthAtMs != long.MinValue &&
                      (now < lastHealthAtMs || now - lastHealthAtMs > SleepJumpThresholdMs);
        lastHealthAtMs = now;
        if (jumped)
        {
            ConsecutivePrimaryFailures = 0;
            ConsecutivePrimaryReturns = 0;
            lastReturnSampleAtMs = long.MinValue;
            NeedsFastRecheck = false;
            Emit("health", ActiveLane, LastState, -1, "clock_jump_reset");
        }
    }

    FailoverDecision FailRollback(string previousLane)
    {
        ActiveLane = previousLane;
        LastState = "FAULT";
        LastLatencyMs = -1;
        NeedsFastRecheck = false;
        ConsecutivePrimaryFailures = 0;
        ConsecutivePrimaryReturns = 0;
        lastReturnSampleAtMs = long.MinValue;
        Emit("rollback", previousLane, "FAULT", -1, "rollback_failed");
        return new FailoverDecision("DROPPED", previousLane, "FAULT", -1, hasBackup, true, "rollback_failed");
    }

    async Task<FailoverDecision> HandlePrimaryHealthAsync(ProbeResult result, CancellationToken ct)
    {
        long now = nowMs();
        CheckClockJump(now);

        LastState = result.State;
        LastLatencyMs = result.LatencyMs;
        Emit("health", "primary", result.State, result.LatencyMs, null);

        if (result.Verified)
        {
            ConsecutivePrimaryFailures = 0;
            NeedsFastRecheck = false;
            preflightFailCount = 0;
            rollbackFailCount = 0;
            emergencyBackoffCount = 0;
            CooldownUntilMs = long.MinValue;
            EmergencyCooldownUntilMs = long.MinValue;
            // R4: Primary cleanly recovered and verified -> reset per-incident expedited budget.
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
            long switchedAt = nowMs();
            ActiveLane = "backup";
            BackupSinceMs = switchedAt;
            lastHealthAtMs = switchedAt;
            ConsecutivePrimaryFailures = 0;
            ConsecutivePrimaryReturns = 0;
            lastReturnSampleAtMs = long.MinValue;
            preflightFailCount = 0;
            rollbackFailCount = 0;
            emergencyBackoffCount = 0;
            CooldownUntilMs = long.MinValue;
            EmergencyCooldownUntilMs = long.MinValue;
            manualPinnedOnBackup = false;
            unexpectedExitHandled = false;
            LastState = "VERIFIED";
            LastLatencyMs = backupProbe.LatencyMs;
            Emit("failover", "backup", "SWITCHED", backupProbe.LatencyMs, "auto_failover");
            return new FailoverDecision("SWITCHED", "backup", "VERIFIED", backupProbe.LatencyMs, hasBackup, false, "auto_failover");
        }

        // R1: Post-switch receipt failed -> rollback to primary MUST verify before reporting ROLLED_BACK/HELD.
        if (!await SafeRollbackAsync("primary", ct))
            return FailRollback("primary");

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
        CheckClockJump(now);

        LastState = result.State;
        LastLatencyMs = result.LatencyMs;
        Emit("health", "backup", result.State, result.LatencyMs, null);

        if (!result.Verified)
        {
            ConsecutivePrimaryReturns = 0;
            lastReturnSampleAtMs = long.MinValue;

            // R3: When AutoFailover is off, never silently failback on backup degradation;
            // report degraded state clearly so the user decides whether to switch manually.
            if (!autoFailover)
            {
                Emit("health", "backup", result.State, result.LatencyMs, "backup_unhealthy_manual");
                return new FailoverDecision("STAY", "backup", result.State, result.LatencyMs, hasBackup, false, "backup_unhealthy_manual");
            }

            // R2 & R4: 1 immediate expedited failback attempt per independent incident.
            if (!expeditedReturnUsed)
            {
                var primaryProbe = await SafeProbeAsync("primary", ct);
                if (!primaryProbe.Verified)
                    return new FailoverDecision("STAY", "backup", result.State, result.LatencyMs, hasBackup, false, "both_unhealthy");

                expeditedReturnUsed = true;
                if (await SwitchWithReceiptAsync("primary", ct))
                {
                    ActiveLane = "primary";
                    BackupSinceMs = long.MinValue;
                    lastHealthAtMs = nowMs();
                    ConsecutivePrimaryFailures = 0;
                    ConsecutivePrimaryReturns = 0;
                    lastReturnSampleAtMs = long.MinValue;
                    manualPinnedOnBackup = false;
                    unexpectedExitHandled = false;
                    emergencyBackoffCount = 0;
                    EmergencyCooldownUntilMs = long.MinValue;
                    LastState = "VERIFIED";
                    LastLatencyMs = primaryProbe.LatencyMs;
                    Emit("failover", "primary", "RETURNED", primaryProbe.LatencyMs, "expedited_return");
                    return new FailoverDecision("RETURNED", "primary", "VERIFIED", primaryProbe.LatencyMs, hasBackup, false, "expedited_return");
                }

                // R1: Rollback to backup MUST verify before reporting ROLLED_BACK.
                if (!await SafeRollbackAsync("backup", ct))
                    return FailRollback("backup");

                long emCd = EmergencyCooldownsMs[Math.Min(emergencyBackoffCount, EmergencyCooldownsMs.Length - 1)];
                emergencyBackoffCount++;
                EmergencyCooldownUntilMs = nowMs() + emCd;
                LastState = result.State;
                Emit("rollback", "backup", "ROLLED_BACK", primaryProbe.LatencyMs, "expedited_return_failed");
                return new FailoverDecision("ROLLED_BACK", "backup", result.State, primaryProbe.LatencyMs, hasBackup, false, "expedited_return_failed");
            }

            // R2: After the 1 fast attempt is consumed, use bounded backoff (60s -> 120s -> 300s)
            // so primary recovery IS re-probed instead of freezing permanently.
            if (EmergencyCooldownUntilMs == long.MinValue)
            {
                long initialCd = EmergencyCooldownsMs[Math.Min(emergencyBackoffCount, EmergencyCooldownsMs.Length - 1)];
                emergencyBackoffCount++;
                EmergencyCooldownUntilMs = now + initialCd;
                return new FailoverDecision("STAY", "backup", result.State, result.LatencyMs, hasBackup, false, "expedited_exhausted");
            }

            if (now < EmergencyCooldownUntilMs)
                return new FailoverDecision("STAY", "backup", result.State, result.LatencyMs, hasBackup, false, "expedited_exhausted");

            var retryProbe = await SafeProbeAsync("primary", ct);
            if (!retryProbe.Verified)
            {
                long nextCd = EmergencyCooldownsMs[Math.Min(emergencyBackoffCount, EmergencyCooldownsMs.Length - 1)];
                emergencyBackoffCount++;
                EmergencyCooldownUntilMs = now + nextCd;
                string cdNote = $"emergency_cd_{nextCd / 1000}s";
                Emit("probe", "primary", retryProbe.State, retryProbe.LatencyMs, cdNote);
                return new FailoverDecision("STAY", "backup", result.State, result.LatencyMs, hasBackup, false, cdNote);
            }

            if (await SwitchWithReceiptAsync("primary", ct))
            {
                ActiveLane = "primary";
                BackupSinceMs = long.MinValue;
                lastHealthAtMs = nowMs();
                ConsecutivePrimaryFailures = 0;
                ConsecutivePrimaryReturns = 0;
                lastReturnSampleAtMs = long.MinValue;
                manualPinnedOnBackup = false;
                unexpectedExitHandled = false;
                emergencyBackoffCount = 0;
                EmergencyCooldownUntilMs = long.MinValue;
                LastState = "VERIFIED";
                LastLatencyMs = retryProbe.LatencyMs;
                Emit("failover", "primary", "RETURNED", retryProbe.LatencyMs, "emergency_backoff_return");
                return new FailoverDecision("RETURNED", "primary", "VERIFIED", retryProbe.LatencyMs, hasBackup, false, "emergency_backoff_return");
            }

            // R1: Rollback to backup MUST verify before reporting ROLLED_BACK.
            if (!await SafeRollbackAsync("backup", ct))
                return FailRollback("backup");

            long rbCd = EmergencyCooldownsMs[Math.Min(emergencyBackoffCount, EmergencyCooldownsMs.Length - 1)];
            emergencyBackoffCount++;
            EmergencyCooldownUntilMs = nowMs() + rbCd;
            LastState = result.State;
            string emRbNote = $"emergency_cd_{rbCd / 1000}s";
            Emit("rollback", "backup", "ROLLED_BACK", retryProbe.LatencyMs, emRbNote);
            return new FailoverDecision("ROLLED_BACK", "backup", result.State, retryProbe.LatencyMs, hasBackup, false, emRbNote);
        }

        unexpectedExitHandled = false;

        if (!autoFailover || manualPinnedOnBackup)
            return new FailoverDecision("STAY", "backup", "VERIFIED", result.LatencyMs, hasBackup, false);

        if (BackupSinceMs == long.MinValue) BackupSinceMs = now;
        if (now - BackupSinceMs < HoldOnBackupMs)
        {
            ConsecutivePrimaryReturns = 0;
            lastReturnSampleAtMs = long.MinValue;
            return new FailoverDecision("STAY", "backup", "VERIFIED", result.LatencyMs, hasBackup, false, "backup_hold");
        }

        if (CooldownUntilMs != long.MinValue && now < CooldownUntilMs)
            return new FailoverDecision("STAY", "backup", "VERIFIED", result.LatencyMs, hasBackup, false, "return_cooldown");

        // R5: Enforce minimum 15s spacing between primary return samples and expire samples older than 120s.
        if (ConsecutivePrimaryReturns > 0 && lastReturnSampleAtMs != long.MinValue)
        {
            long elapsed = now - lastReturnSampleAtMs;
            if (elapsed < MinReturnSampleSpacingMs)
                return new FailoverDecision("STAY", "backup", "VERIFIED", result.LatencyMs, hasBackup, false, "return_spacing_wait");
            if (elapsed > ReturnSampleStaleMs)
            {
                ConsecutivePrimaryReturns = 0;
                lastReturnSampleAtMs = long.MinValue;
                Emit("probe", "primary", "VERIFIED", result.LatencyMs, "return_sample_stale");
            }
        }

        var returnProbe = await SafeProbeAsync("primary", ct);
        if (!returnProbe.Verified)
        {
            ConsecutivePrimaryReturns = 0;
            lastReturnSampleAtMs = long.MinValue;
            Emit("probe", "primary", returnProbe.State, returnProbe.LatencyMs, "return_preflight_fail");
            return new FailoverDecision("STAY", "backup", "VERIFIED", result.LatencyMs, hasBackup, false, "primary_not_ready");
        }

        ConsecutivePrimaryReturns++;
        if (ConsecutivePrimaryReturns < 2)
        {
            lastReturnSampleAtMs = now;
            Emit("probe", "primary", "VERIFIED", returnProbe.LatencyMs, "return_pass_1_of_2");
            return new FailoverDecision("STAY", "backup", "VERIFIED", returnProbe.LatencyMs, hasBackup, false, "return_pass_1_of_2");
        }

        if (await SwitchWithReceiptAsync("primary", ct))
        {
            ActiveLane = "primary";
            BackupSinceMs = long.MinValue;
            lastHealthAtMs = nowMs();
            ConsecutivePrimaryFailures = 0;
            ConsecutivePrimaryReturns = 0;
            lastReturnSampleAtMs = long.MinValue;
            preflightFailCount = 0;
            rollbackFailCount = 0;
            emergencyBackoffCount = 0;
            CooldownUntilMs = long.MinValue;
            EmergencyCooldownUntilMs = long.MinValue;
            expeditedReturnUsed = false;
            manualPinnedOnBackup = false;
            unexpectedExitHandled = false;
            LastState = "VERIFIED";
            LastLatencyMs = returnProbe.LatencyMs;
            Emit("failover", "primary", "RETURNED", returnProbe.LatencyMs, "verified_return");
            return new FailoverDecision("RETURNED", "primary", "VERIFIED", returnProbe.LatencyMs, hasBackup, false, "verified_return");
        }

        // R1: Rollback to backup MUST verify before reporting ROLLED_BACK/VERIFIED.
        if (!await SafeRollbackAsync("backup", ct))
            return FailRollback("backup");

        ConsecutivePrimaryReturns = 0;
        lastReturnSampleAtMs = long.MinValue;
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
        try
        {
            if (!await fn(lane, ct)) return false;
            if (verifyReceipt == null) return true;
            return await verifyReceipt(lane, ct);
        }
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

// Deterministic, one-shot-per-outage alert gate for dual-exit sessions.
// Fires once when a dual-exit session's primary exit stays persistently non-VERIFIED
// for >= persistMs (default 18s, after the engine's 10s self-heal reset has had a chance
// to recover), so UI can ask the user whether to manually switch — NEVER auto-switching.
public sealed class PrimaryExitAlertGate(int persistMs = PrimaryExitAlertGate.DefaultPersistMs)
{
    public const int DefaultPersistMs = 18_000;

    readonly long persistMs = persistMs >= 0
        ? persistMs
        : throw new ArgumentOutOfRangeException(nameof(persistMs), "Persist duration must be non-negative.");
    long unhealthySinceMs = long.MinValue;
    bool alerted;

    public long PersistMs => persistMs;
    public bool Alerted => alerted;

    public void Reset()
    {
        unhealthySinceMs = long.MinValue;
        alerted = false;
    }

    public bool Observe(string primaryState, long nowMs, bool hasSecondaryExit)
    {
        if (string.IsNullOrEmpty(primaryState) ||
            primaryState == "VERIFIED" ||
            primaryState == "DISCONNECTED")
        {
            Reset();
            return false;
        }

        if (!hasSecondaryExit)
        {
            unhealthySinceMs = long.MinValue;
            return false;
        }

        if (primaryState is "STARTED" or "STARTING" or "RECHECKING")
            return false;

        if (alerted)
            return false;

        if (unhealthySinceMs == long.MinValue || nowMs < unhealthySinceMs)
            unhealthySinceMs = nowMs;

        if ((ulong)(nowMs - unhealthySinceMs) < (ulong)persistMs)
            return false;

        alerted = true;
        return true;
    }
}
