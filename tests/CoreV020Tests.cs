using System.Buffers.Binary;
using System.Text;
using Xingzhou;

static class CoreV020Tests
{
    static string Secret() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    static string BuildOpenSshKey(string cipherName, string kdfName)
    {
        using var ms = new MemoryStream();
        ms.Write("openssh-key-v1\0"u8);
        WriteSshString(ms, cipherName);
        WriteSshString(ms, kdfName);
        WriteSshString(ms, "");
        Span<byte> count = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(count, 1);
        ms.Write(count);
        ms.Write(RandomNumberGenerator.GetBytes(64));
        string b64 = Convert.ToBase64String(ms.ToArray());
        return "-----BEGIN " + "OPENSSH PRIVATE KEY-----\n" + b64 + "\n-----END " + "OPENSSH PRIVATE KEY-----\n";
    }

    static void WriteSshString(Stream s, string value)
    {
        byte[] bytes = Encoding.ASCII.GetBytes(value);
        Span<byte> len = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(len, (uint)bytes.Length);
        s.Write(len);
        s.Write(bytes);
    }

    public static async Task Verify(Action<bool, string> check, Action<Action, string> refuse)
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "xingzhou-v020-" + Guid.NewGuid().ToString("N"));
        string vaultDir = Path.Combine(tempDir, "vault");
        string scratchDir = Path.Combine(tempDir, "scratch");
        Directory.CreateDirectory(scratchDir);
        var testStorage = new Storage(vaultDir);
        try
        {
            VerifyImport(scratchDir, check, refuse);
            VerifyModelStorageAdapterAndEngine(testStorage, check, refuse);
            await VerifyFailoverSupervisor(check, refuse);
            VerifyTrayAlertGate(check);
            VerifyHealthJournal(testStorage, scratchDir, check);
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, true);
        }
    }

    static void VerifyImport(string tempDir, Action<bool, string> check, Action<Action, string> refuse)
    {
        string BaseConf(string address = "10.73.219.2/32", string dns = "1.1.1.1", string allowed = "0.0.0.0/0", string extraInterface = "", string extraPeer = "") =>
            $"""
            [Interface]
            Address = {address}
            DNS = {dns}
            PrivateKey = {Secret()}
            MTU = 1380
            {extraInterface}
            [Peer]
            PublicKey = {Secret()}
            AllowedIPs = {allowed}
            Endpoint = 192.0.2.20:51820
            {extraPeer}
            """;

        // 1. AllowedIPs dual-stack both orders + whitespace; narrow subnets still rejected.
        var (n1, notice1) = Import.ParseWithNotice(BaseConf(allowed: "0.0.0.0/0, ::/0"), "dual1");
        check(n1.Host == "192.0.2.20" && notice1 != null && notice1.Contains("::/0"), "v020 dual-stack AllowedIPs v4+v6");

        var (n2, notice2) = Import.ParseWithNotice(BaseConf(allowed: "  ::/0 ,  0.0.0.0/0  "), "dual2");
        check(n2.Host == "192.0.2.20" && notice2 != null && notice2.Contains("::/0"), "v020 dual-stack AllowedIPs v6+v4");

        foreach (string badAllowed in new[] { "10.0.0.0/8", "192.168.0.0/16", "::/0", "0.0.0.0/0, 10.0.0.0/8", "0.0.0.0/0, 0.0.0.0/0", "0.0.0.0/0," })
            refuse(() => Import.Parse(BaseConf(allowed: badAllowed), "bad"), "v020 reject AllowedIPs " + badAllowed);

        // 2. Dual-stack Address with notice; invalid / 0 / >1 IPv4 rejected.
        var (a1, aNotice1) = Import.ParseWithNotice(BaseConf(address: "10.73.219.2/32, fd00::2/128"), "addr1");
        check(a1.Address == "10.73.219.2" && aNotice1 != null && aNotice1.Contains("IPv6"), "v020 dual-stack Address v4+v6");

        var (a2, aNotice2) = Import.ParseWithNotice(BaseConf(address: "fd00::2/128, 10.73.219.2/32"), "addr2");
        check(a2.Address == "10.73.219.2" && aNotice2 != null, "v020 dual-stack Address v6+v4");

        foreach (string badAddr in new[] { "fd00::2/128", "10.73.219.2/32, 10.73.219.3/32", "10.73.219.2/32, invalid", "10.73.219.2/32, fd00::2/129", "10.73.219.2/32," })
            refuse(() => Import.Parse(BaseConf(address: badAddr), "bad"), "v020 reject Address " + badAddr);

        // 3. Dual-stack DNS with notice; 0 IPv4 or invalid token rejected.
        var (d1, dNotice1) = Import.ParseWithNotice(BaseConf(dns: "1.1.1.1, 2606:4700:4700::1111"), "dns1");
        check(d1.DNS == "1.1.1.1" && d1.SecondaryDNS == "" && dNotice1 != null && dNotice1.Contains("IPv6"), "v020 dual-stack DNS 1v4+1v6");

        var (d2, dNotice2) = Import.ParseWithNotice(BaseConf(dns: "2606:4700:4700::1111, 1.1.1.1, 1.0.0.1, 2606:4700:4700::1001"), "dns2");
        check(d2.DNS == "1.1.1.1" && d2.SecondaryDNS == "1.0.0.1" && dNotice2 != null, "v020 dual-stack DNS 2v4+2v6");

        foreach (string badDns in new[] { "2606:4700:4700::1111", "1.1.1.1, not-an-ip", "1.1.1.1," })
            refuse(() => Import.Parse(BaseConf(dns: badDns), "bad"), "v020 reject DNS " + badDns);

        // 4. PersistentKeepalive: omitted -> 25, off -> 0.
        var omitKeep = Import.Parse(BaseConf(), "omit-keep");
        check(omitKeep.Keepalive == 25, "v020 omitted PersistentKeepalive defaults to 25");
        var offKeep = Import.Parse(BaseConf(extraPeer: "PersistentKeepalive = off"), "off-keep");
        check(offKeep.Keepalive == 0, "v020 PersistentKeepalive = off -> 0");
        var offKeepUpper = Import.Parse(BaseConf(extraPeer: "PersistentKeepalive = OFF"), "off-keep-upper");
        check(offKeepUpper.Keepalive == 0, "v020 PersistentKeepalive = OFF -> 0");

        // 5. Unsupported field names offending key.
        string unsupportedErr = "";
        try { Import.Parse(BaseConf(extraInterface: "Table = off"), "bad-field"); }
        catch (InputError ex) { unsupportedErr = ex.Message; }
        check(unsupportedErr.Contains("「Table」") && unsupportedErr.Contains("暂不支持"), "v020 unsupported field includes key name");

        // 6. Filename > 40 chars clamped cleanly.
        string longName = new string('A', 30) + "测试长文件名超过四十字符上限会被截断";
        var (clamped, clampNotice) = Import.ParseWithNotice(BaseConf(), longName);
        check(clamped.Name.Length == 40 && clampNotice != null, "v020 >40-char filename clamped cleanly");
        Validation.Check(clamped);

        // 7. Non-UTF-8 (GBK) file throws InputError in Import.ReadText.
        Directory.CreateDirectory(tempDir);
        string gbkPath = Path.Combine(tempDir, "gbk.conf");
        File.WriteAllBytes(gbkPath, [0x5B, 0x49, 0x6E, 0x74, 0x65, 0x72, 0x66, 0x61, 0x63, 0x65, 0x5D, 0x0A, 0xB2, 0xE2, 0xCA, 0xD4]);
        string gbkErr = "";
        try { Import.ReadText(gbkPath); }
        catch (InputError ex) { gbkErr = ex.Message; }
        check(gbkErr.Contains("UTF-8"), "v020 GBK file caught as UTF-8 InputError");

        // 8. AWG 1.5/2.0 CPS keys I1-I5 validated (printable ASCII <= 1024 chars, no control chars).
        var awgCps = Import.Parse(BaseConf(extraInterface: "Jc = 4\nI1 = <b 0xc700000001><r 16><c><t>\nI5 = <r 8>"), "awg-cps");
        check(awgCps.Protocol == Protocol.AmneziaWG && awgCps.Parameters["i1"] == "<b 0xc700000001><r 16><c><t>" && awgCps.Parameters["i5"] == "<r 8>", "v020 AWG CPS I1-I5 accepted");
        refuse(() => Validation.Check(awgCps with { Parameters = new() { ["i1"] = new string('x', 1025) } }), "v020 AWG CPS >1024 rejected");
        refuse(() => Validation.Check(awgCps with { Parameters = new() { ["i2"] = "bad\u0007ctrl" } }), "v020 AWG CPS control char rejected");
        refuse(() => Validation.Check(awgCps with { Parameters = new() { ["i2"] = "bad\nline" } }), "v020 AWG CPS newline rejected");
        refuse(() => Validation.Check(awgCps with { Parameters = new() { ["i3"] = "非ASCII" } }), "v020 AWG CPS non-ASCII rejected");

        // 9. Relaxed HostPublicKey: [host]:22 and comma-separated multi-host entries.
        string fakePub = Convert.ToBase64String(RandomNumberGenerator.GetBytes(51));
        string expected = "ssh-ed25519 " + fakePub;
        check(Import.HostPublicKey($"[192.0.2.12]:22 ssh-ed25519 {fakePub}", "192.0.2.12", 22) == expected, "v020 known_hosts [host]:22");
        check(Import.HostPublicKey($"srv.example.org,192.0.2.12 ssh-ed25519 {fakePub}", "192.0.2.12", 22) == expected, "v020 known_hosts multi-host port 22");
        check(Import.HostPublicKey($"[srv.example.org]:2222,[192.0.2.12]:2222 ssh-ed25519 {fakePub}", "192.0.2.12", 2222) == expected, "v020 known_hosts multi-host custom port");
        refuse(() => Import.HostPublicKey($"192.0.2.12 ssh-ed25519 {fakePub}", "192.0.2.12", 2222), "v020 known_hosts bare host rejected on custom port");
        refuse(() => Import.HostPublicKey($"!192.0.2.12,192.0.2.12 ssh-ed25519 {fakePub}", "192.0.2.12", 22), "v020 known_hosts negated host rejected");

        // 10. CheckSshKeyWarning detects passphrase-encrypted vs unencrypted OpenSSH keys.
        string plainKey = BuildOpenSshKey("none", "none");
        string encKey = BuildOpenSshKey("aes256-ctr", "bcrypt");
        string encGcmKey = BuildOpenSshKey("aes256-gcm@openssh.com", "bcrypt");
        check(Import.CheckSshKeyWarning(plainKey) == null, "v020 unencrypted OpenSSH key -> null");
        check(Import.CheckSshKeyWarning(encKey) is string w1 && w1.Contains("密码短语"), "v020 encrypted OpenSSH key (aes256-ctr) warning");
        check(Import.CheckSshKeyWarning(encGcmKey) is string w2 && w2.Contains("密码短语"), "v020 encrypted OpenSSH key (aes256-gcm) warning");
        check(Import.CheckSshKeyWarning("not a key") == null, "v020 unparseable SSH key -> null");
    }

    static void VerifyModelStorageAdapterAndEngine(Storage testStorage, Action<bool, string> check, Action<Action, string> refuse)
    {
        var primaryId = Guid.NewGuid();
        var backupId = Guid.NewGuid();
        var wg = new Node
        {
            Name = "主节点",
            Protocol = Protocol.WireGuard,
            Host = "192.0.2.10",
            Port = 51820,
            Address = "10.99.0.2",
            DNS = "1.1.1.1",
            PrivateKey = Secret(),
            PublicKey = Secret(),
            BackupNodeId = backupId,
            AutoFailover = true
        };
        var awg = wg with
        {
            Name = "备用节点",
            Protocol = Protocol.AmneziaWG,
            Port = 51821,
            Parameters = new() { ["jc"] = "3", ["s1"] = "8", ["h1"] = "101", ["h2"] = "102", ["h3"] = "103", ["h4"] = "104" },
            BackupNodeId = null,
            AutoFailover = false
        };

        // Node.Request() MUST NOT emit BackupNodeId or AutoFailover (Go DisallowUnknownFields).
        string requestJson = Encoding.UTF8.GetString(wg.Request());
        check(!requestJson.Contains("BackupNodeId") && !requestJson.Contains("AutoFailover"), "v020 Node.Request excludes backup fields");

        // Validation.CheckBackup rules.
        Validation.CheckBackup(wg, awg);
        Validation.CheckBackup(primaryId, wg, backupId, awg);
        check(true, "v020 CheckBackup accepts cross-protocol pair");
        refuse(() => Validation.CheckBackup(wg, wg), "v020 CheckBackup rejects self");
        refuse(() => Validation.CheckBackup(wg, wg with { Name = "同协议备用", Port = 51822 }), "v020 CheckBackup rejects same protocol");
        refuse(() => Validation.CheckBackup(primaryId, wg with { BackupNodeId = primaryId }, primaryId, awg), "v020 CheckBackup rejects self ID");
        refuse(() => Validation.Check(wg with { BackupNodeId = Guid.Empty }), "v020 Check rejects Guid.Empty BackupNodeId");
        refuse(() => testStorage.Save(primaryId, wg with { BackupNodeId = primaryId }), "v020 Storage.Save rejects self BackupNodeId");

        // Storage.Delete & LogsFolder & ProfilesFolder.
        testStorage.Save(primaryId, wg);
        check(testStorage.Load(primaryId).BackupNodeId == backupId && testStorage.Load(primaryId).AutoFailover, "v020 BackupNodeId & AutoFailover persisted");
        check(Directory.Exists(testStorage.ProfilesFolder), "v020 ProfilesFolder exists");
        check(Directory.Exists(testStorage.LogsFolder), "v020 LogsFolder exists");
        Storage.Protect(testStorage.LogsFolder);
        check(testStorage.Delete(primaryId), "v020 Storage.Delete returns true when present");
        check(!File.Exists(testStorage.FileOf(primaryId)), "v020 Storage.Delete removes vault");
        check(!testStorage.Delete(primaryId), "v020 Storage.Delete returns false when absent");
        check(!testStorage.Delete(Guid.Empty), "v020 Storage.Delete returns false for Guid.Empty");

        // Adapter virtual-NIC filter.
        foreach (var (name, desc) in new[]
        {
            ("XingzhouConnect", "sing-tun Tunnel"),
            ("wg0", "WireGuard Tunnel"),
            ("Ethernet 5", "Wintun Userspace Tunnel"),
            ("awg0", "AmneziaWG Tunnel"),
            ("TokyoDesk", "Virtual Ethernet Adapter"),
            ("Ethernet 9", "TokyoDesk Virtual Adapter")
        })
            check(Adapter.IsVirtualTunnel(name, desc), "v020 virtual NIC filtered: " + name);
        check(!Adapter.IsVirtualTunnel("Ethernet", "Intel(R) Ethernet Controller"), "v020 physical Ethernet kept");
        check(!Adapter.IsVirtualTunnel("WLAN", "Intel(R) Wi-Fi 6E AX211"), "v020 physical Wi-Fi kept");
        check(Adapter.List().All(a => !Adapter.IsVirtualTunnel(a.Name, "")), "v020 Adapter.List excludes virtual tunnels");

        // Engine.FormatConflict & TryParseHealthLine & SessionSnapshot wire round-trip.
        string selfConflict = Engine.FormatConflict("XingzhouConnect");
        string tokyoConflict = Engine.FormatConflict("TokyoDesk");
        string otherConflict = Engine.FormatConflict("wg-home");
        check(selfConflict.Contains("XingzhouConnect") && selfConflict.Contains("上次行舟"), "v020 FormatConflict distinguishes XingzhouConnect");
        check(tokyoConflict.Contains("TokyoDesk") && tokyoConflict.Contains("远程"), "v020 FormatConflict distinguishes TokyoDesk");
        check(otherConflict.Contains("wg-home") && otherConflict.Contains("其他"), "v020 FormatConflict distinguishes external tunnel");

        check(Engine.TryParseHealthLine("VERIFIED wg", "wg", out var s1, out var m1) && s1 == "VERIFIED" && m1 == -1, "v020 parse 2-token probe");
        check(Engine.TryParseHealthLine("VERIFIED wg 42", "wg", out var s2, out var m2) && s2 == "VERIFIED" && m2 == 42, "v020 parse 3-token probe");
        check(Engine.TryParseHealthLine("HEALTH awg DNS_FAILED 125", "awg", out var s3, out var m3) && s3 == "DNS_FAILED" && m3 == 125, "v020 parse 4-token HEALTH");
        check(Engine.TryParseHealthLine("HEALTH tcp CERT_FAILED", "tcp", out var s4, out var m4) && s4 == "CERT_FAILED" && m4 == -1, "v020 parse 3-token HEALTH");
        check(!Engine.TryParseHealthLine("HEALTH wg VERIFIED 10", "awg", out _, out _), "v020 reject mismatched mode HEALTH");

        var snap = new SessionSnapshot("VERIFIED", SessionSnapshot.FormatDisplay("VERIFIED", "backup"), "backup", "awg", 55, true, true, false);
        check(SessionSnapshot.TryParseWireLine(snap.ToWireLine(), out var parsedSnap) && parsedSnap != null &&
              parsedSnap.State == "VERIFIED" && parsedSnap.Lane == "backup" && parsedSnap.Mode == "awg" &&
              parsedSnap.LatencyMs == 55 && parsedSnap.CanSwitchLane && !parsedSnap.UnexpectedDrop, "v020 SNAP wire round-trip");
    }

    static async Task VerifyFailoverSupervisor(Action<bool, string> check, Action<Action, string> refuse)
    {
        static ProbeResult Ok(int ms = 30) => new("VERIFIED", ms, "ok");
        static ProbeResult Fail(string state = "DNS_FAILED") => new(state, -1, "fail");

        // 1. Single miss holds (fast recheck), recovery resets.
        {
            long clock = 10_000;
            int probes = 0, switches = 0;
            using var sup = new FailoverSupervisor(
                hasBackup: true, autoFailover: true,
                nowMs: () => clock,
                probe: (_, _) => { probes++; return Task.FromResult(Ok()); },
                switchLane: (_, _) => { switches++; return Task.FromResult(true); });

            var d1 = await sup.OnHealthAsync(Fail());
            check(d1.Action == "RECHECK" && sup.NeedsFastRecheck && sup.ActiveLane == "primary" && probes == 0 && switches == 0, "v020 single miss holds for fast recheck");

            var d2 = await sup.OnHealthAsync(Ok(25));
            check(d2.Action == "STAY" && !sup.NeedsFastRecheck && sup.ConsecutivePrimaryFailures == 0, "v020 recovery resets primary miss counter");
        }

        // 2. 2 consecutive misses + passing preflight -> switches to backup;
        //    120s hold + 2 consecutive primary passes -> verified return.
        {
            long clock = 0;
            var probedLanes = new List<string>();
            var switchedLanes = new List<string>();
            bool primaryHealthy = false;
            using var sup = new FailoverSupervisor(
                hasBackup: true, autoFailover: true,
                nowMs: () => clock,
                probe: (lane, _) =>
                {
                    probedLanes.Add(lane);
                    return Task.FromResult(lane == "backup" ? Ok(45) : (primaryHealthy ? Ok(22) : Fail("TLS_FAILED")));
                },
                switchLane: (lane, _) => { switchedLanes.Add(lane); return Task.FromResult(true); });

            var f1 = await sup.OnHealthAsync(Fail());
            clock += 3_000;
            var f2 = await sup.OnHealthAsync(Fail());
            check(f1.Action == "RECHECK" && f2.Action == "SWITCHED" && sup.ActiveLane == "backup" &&
                  probedLanes.SequenceEqual(["backup"]) && switchedLanes.SequenceEqual(["backup"]), "v020 2 misses + preflight switches to backup");

            // Hold for < 120s: must NOT probe primary.
            primaryHealthy = true;
            clock += 60_000;
            var h1 = await sup.OnHealthAsync(Ok(40));
            clock += 59_999;
            var h2 = await sup.OnHealthAsync(Ok(40));
            check(h1.Action == "STAY" && h2.Action == "STAY" && sup.ActiveLane == "backup" && probedLanes.Count == 1, "v020 120s hold suppresses primary return probes");

            // At exactly 120s: 1st pass holds, failure resets, then 2 consecutive passes return!
            clock += 1;
            var r1 = await sup.OnHealthAsync(Ok(40));
            check(r1.Action == "STAY" && sup.ActiveLane == "backup" && sup.ConsecutivePrimaryReturns == 1, "v020 return requires 2 consecutive passes (1/2)");

            primaryHealthy = false;
            clock += 15_000;
            var rFail = await sup.OnHealthAsync(Ok(40));
            check(rFail.Action == "STAY" && sup.ConsecutivePrimaryReturns == 0, "v020 primary probe fail resets return count");

            primaryHealthy = true;
            clock += 15_000;
            var r2a = await sup.OnHealthAsync(Ok(40));
            clock += 15_000;
            var r2b = await sup.OnHealthAsync(Ok(40));
            check(r2a.Action == "STAY" && r2b.Action == "RETURNED" && sup.ActiveLane == "primary" &&
                  switchedLanes.SequenceEqual(["backup", "primary"]), "v020 2 consecutive primary passes trigger verified return");
        }

        // 3. Failed preflight -> HELD + stepped cooldown 60s -> 120s -> 300s.
        {
            long clock = 1_000;
            int backupProbes = 0;
            using var sup = new FailoverSupervisor(
                hasBackup: true, autoFailover: true,
                nowMs: () => clock,
                probe: (_, _) => { backupProbes++; return Task.FromResult(Fail("TLS_FAILED")); },
                switchLane: (_, _) => Task.FromResult(true));

            await sup.OnHealthAsync(Fail());
            clock += 3_000; // t = 4_000
            var d1 = await sup.OnHealthAsync(Fail());
            check(d1.Action == "HELD" && d1.State == "HELD" && backupProbes == 1 && sup.CooldownUntilMs == 4_000 + 60_000, "v020 failed preflight cooldown 60s");

            // During cooldown: no preflight spam!
            clock += 30_000; // t = 34_000
            var dMid = await sup.OnHealthAsync(Fail());
            check(dMid.Action == "HELD" && backupProbes == 1, "v020 cooldown suppresses repeat preflight");

            clock = 4_000 + 60_000; // t = 64_000
            var d2 = await sup.OnHealthAsync(Fail());
            check(d2.Action == "HELD" && backupProbes == 2 && sup.CooldownUntilMs == 64_000 + 120_000, "v020 failed preflight cooldown escalates to 120s");

            // Advance without triggering >60s sleep-jump reset (realistic periodic retry cadence).
            for (int step = 0; step < 3; step++) { clock += 30_000; await sup.OnHealthAsync(Fail()); }
            clock = 64_000 + 120_000; // t = 184_000
            var d3 = await sup.OnHealthAsync(Fail());
            check(d3.Action == "HELD" && backupProbes == 3 && sup.CooldownUntilMs == 184_000 + 300_000, "v020 failed preflight cooldown escalates to 300s");

            for (int step = 0; step < 9; step++) { clock += 30_000; await sup.OnHealthAsync(Fail()); }
            clock = 184_000 + 300_000; // t = 484_000
            var d4 = await sup.OnHealthAsync(Fail());
            check(d4.Action == "HELD" && backupProbes == 4 && sup.CooldownUntilMs == 484_000 + 300_000, "v020 failed preflight cooldown caps at 300s");
        }

        // 4. Failed post-switch receipt -> automatic rollback + stepped cooldown 120s -> 300s.
        {
            long clock = 5_000;
            var calls = new List<string>();
            using var sup = new FailoverSupervisor(
                hasBackup: true, autoFailover: true,
                nowMs: () => clock,
                probe: (_, _) => Task.FromResult(Ok(50)),
                switchLane: (lane, _) =>
                {
                    calls.Add(lane);
                    return Task.FromResult(lane == "primary"); // backup receipt fails, rollback to primary succeeds
                });

            await sup.OnHealthAsync(Fail());
            clock += 3_000; // t = 8_000
            var rb1 = await sup.OnHealthAsync(Fail());
            check(rb1.Action == "ROLLED_BACK" && sup.ActiveLane == "primary" &&
                  calls.SequenceEqual(["backup", "primary"]) && sup.CooldownUntilMs == 8_000 + 120_000, "v020 failed receipt rolls back + 120s cooldown");

            for (int step = 0; step < 3; step++) { clock += 30_000; await sup.OnHealthAsync(Fail()); }
            clock = 8_000 + 120_000; // t = 128_000
            var rb2 = await sup.OnHealthAsync(Fail());
            check(rb2.Action == "ROLLED_BACK" && sup.ActiveLane == "primary" &&
                  sup.CooldownUntilMs == 128_000 + 300_000, "v020 second rollback escalates cooldown to 300s");
        }

        // 5. Expedited verified return when backup fails (once per incident).
        {
            long clock = 0;
            bool allowPrimaryReceipt = false;
            using var sup = new FailoverSupervisor(
                hasBackup: true, autoFailover: true,
                nowMs: () => clock,
                probe: (_, _) => Task.FromResult(Ok(20)),
                switchLane: (lane, _) => Task.FromResult(lane == "backup" || allowPrimaryReceipt));

            await sup.OnHealthAsync(Fail());
            await sup.OnHealthAsync(Fail());
            check(sup.ActiveLane == "backup", "v020 entered backup for expedited test");

            // Backup fails early (t = 10s < 120s), primary return receipt fails -> rolls back and consumes expedited budget.
            clock = 10_000;
            var expFail = await sup.OnHealthAsync(Fail("TLS_FAILED"));
            check(expFail.Action == "ROLLED_BACK" && sup.ActiveLane == "backup", "v020 failed expedited return rolls back to backup");

            allowPrimaryReceipt = true;
            clock = 20_000;
            var expExhausted = await sup.OnHealthAsync(Fail("TLS_FAILED"));
            check(expExhausted.Action == "STAY" && expExhausted.Note == "expedited_exhausted", "v020 expedited return limited to once per incident");
        }

        // 6. ManualSwitch (success + rollback on failure) and invalid target rejection.
        {
            long clock = 0;
            bool allowBackup = true;
            using var sup = new FailoverSupervisor(
                hasBackup: true, autoFailover: false,
                nowMs: () => clock,
                probe: (_, _) => Task.FromResult(Ok()),
                switchLane: (lane, _) => Task.FromResult(lane == "primary" || allowBackup));

            var m1 = await sup.ManualSwitch("backup");
            check(m1.Action == "SWITCHED" && sup.ActiveLane == "backup", "v020 ManualSwitch to backup");
            var m2 = await sup.ManualSwitch("primary");
            check(m2.Action == "SWITCHED" && sup.ActiveLane == "primary", "v020 ManualSwitch back to primary");

            allowBackup = false;
            var mFail = await sup.ManualSwitch("backup");
            check(mFail.Action == "ROLLED_BACK" && sup.ActiveLane == "primary", "v020 failed ManualSwitch rolls back");
            refuse(() => sup.ManualSwitch("invalid").GetAwaiter().GetResult(), "v020 ManualSwitch rejects invalid lane");
        }

        // 7. OnUnexpectedExit: single safe restart (single node) & backup takeover (dual node).
        {
            long clock = 0;
            int restarts = 0;
            using var singleSup = new FailoverSupervisor(
                hasBackup: false, autoFailover: false,
                nowMs: () => clock,
                probe: (_, _) => Task.FromResult(Ok()),
                switchLane: (_, _) => { restarts++; return Task.FromResult(true); });

            var e1 = await singleSup.OnUnexpectedExit();
            check(e1.Action == "RESTARTED" && !e1.UnexpectedDrop && restarts == 1, "v020 single-node unexpected exit triggers single restart");
            var e2 = await singleSup.OnUnexpectedExit();
            check(e2.Action == "DROPPED" && e2.UnexpectedDrop && restarts == 1, "v020 second unexpected exit drops without infinite loop");

            using var dualSup = new FailoverSupervisor(
                hasBackup: true, autoFailover: true,
                nowMs: () => clock,
                probe: (lane, _) => Task.FromResult(lane == "backup" ? Ok(35) : Fail()),
                switchLane: (_, _) => Task.FromResult(true));

            var dTakeover = await dualSup.OnUnexpectedExit();
            check(dTakeover.Action == "SWITCHED" && dTakeover.ActiveLane == "backup" && !dTakeover.UnexpectedDrop, "v020 dual-node unexpected exit takes over on backup");
        }
    }

    static void VerifyTrayAlertGate(Action<bool, string> check)
    {
        var healthy = new SessionSnapshot("VERIFIED", "已连接", "primary", "wg", 30, true, true, false);
        var dnsFail = new SessionSnapshot("DNS_FAILED", "DNS 待核实", "primary", "wg", -1, true, true, false);
        var drop = new SessionSnapshot("FAULT", "连接异常", "primary", "wg", -1, false, true, true);

        long faultSince = long.MinValue, lastWarn = long.MinValue;
        check(!TrayAlertGate.IsAlerting(healthy) && TrayAlertGate.IsAlerting(dnsFail), "v020 TrayAlertGate.IsAlerting");

        // < PersistMs suppressed
        long fireAt = 1_000 + TrayAlertGate.PersistMs;
        check(!TrayAlertGate.ShouldShow(dnsFail, 1_000, ref faultSince, ref lastWarn), "v020 alert start suppressed (0ms)");
        check(!TrayAlertGate.ShouldShow(dnsFail, fireAt - 1, ref faultSince, ref lastWarn), "v020 alert <PersistMs suppressed");

        // >= PersistMs fires once
        check(TrayAlertGate.ShouldShow(dnsFail, fireAt, ref faultSince, ref lastWarn), "v020 alert >=PersistMs fires");
        check(!TrayAlertGate.ShouldShow(dnsFail, fireAt + 1, ref faultSince, ref lastWarn), "v020 alert fires only once");
        check(!TrayAlertGate.ShouldShow(dnsFail, fireAt + TrayAlertGate.CooldownMs - 1, ref faultSince, ref lastWarn), "v020 alert suppressed during 300s cooldown");
        check(TrayAlertGate.ShouldShow(dnsFail, fireAt + TrayAlertGate.CooldownMs, ref faultSince, ref lastWarn), "v020 alert re-fires after 300s cooldown");

        // Recovery resets persistence timer
        long t = fireAt + TrayAlertGate.CooldownMs + TrayAlertGate.CooldownMs;
        check(!TrayAlertGate.ShouldShow(healthy, t, ref faultSince, ref lastWarn) && faultSince == long.MinValue, "v020 recovery resets faultSinceMs");
        check(!TrayAlertGate.ShouldShow(dnsFail, t + 1_000, ref faultSince, ref lastWarn), "v020 fresh fault after recovery starts new PersistMs window");
        check(!TrayAlertGate.ShouldShow(dnsFail, t + fireAt - 1, ref faultSince, ref lastWarn), "v020 fresh fault <PersistMs suppressed");
        check(TrayAlertGate.ShouldShow(dnsFail, t + fireAt, ref faultSince, ref lastWarn), "v020 fresh fault >=PersistMs fires");

        // Immediate alert on UnexpectedDrop (respecting cooldown)
        long fs2 = long.MinValue, lw2 = long.MinValue;
        check(TrayAlertGate.ShouldShow(drop, 5_000, ref fs2, ref lw2), "v020 UnexpectedDrop alerts immediately");
        check(!TrayAlertGate.ShouldShow(drop, 6_000, ref fs2, ref lw2), "v020 UnexpectedDrop respects 300s cooldown");
        check(TrayAlertGate.ShouldShow(drop, 5_000 + TrayAlertGate.CooldownMs, ref fs2, ref lw2), "v020 UnexpectedDrop re-alerts after cooldown");
    }

    static void VerifyHealthJournal(Storage testStorage, string tempDir, Action<bool, string> check)
    {
        var journal = new HealthJournal(testStorage);
        string fakeKey = Secret();
        string fakeGuidD = Guid.NewGuid().ToString("D");
        string fakeGuidN = Guid.NewGuid().ToString("N");
        string fakeToken = "AbCdEfGh1234567890XyZ";
        string fakePath = "C:\\" + "Us" + "ers\\alice\\secret.key";
        string[] forbidden =
        [
            "192.0.2.99", "10.73.219.2", "1.1.1.1", "2606:4700:4700::1111", "fd00::2",
            "secret.example.org", "internal.corp.net", fakeKey, fakeGuidD, fakeGuidN, fakeToken, fakePath
        ];

        // Inject secrets across every string parameter.
        journal.Record("probe", "primary", "wg", "VERIFIED", 38, "preflight_ok");
        journal.Record("192.0.2.99", "10.73.219.2", "1.1.1.1", "secret.example.org", 12, "internal.corp.net");
        journal.Record("failover", "backup", "awg", fakeKey, 50, fakeGuidD);
        journal.Record("health", "primary", "tcp", fakeGuidN, -1, fakeToken);
        journal.Record("alert", "primary", "wg", "2606:4700:4700::1111", -1, fakePath);
        journal.Record("exit", "backup", "awg", "fd00::2", -1, "192.0.2.99");

        string jsonlPath = Path.Combine(testStorage.LogsFolder, "health.jsonl");
        string rawJsonl = File.ReadAllText(jsonlPath, Encoding.UTF8);
        check(rawJsonl.Contains("\"preflight_ok\"") && rawJsonl.Contains("\"VERIFIED\""), "v020 HealthJournal preserves safe tokens");
        foreach (string secret in forbidden)
            check(!rawJsonl.Contains(secret, StringComparison.OrdinalIgnoreCase), "v020 HealthJournal zero-secret in health.jsonl");

        string exportDir = Path.Combine(tempDir, "export");
        string summaryPath = journal.ExportSummary(exportDir);
        string summaryText = File.ReadAllText(summaryPath, Encoding.UTF8);
        check(Regex.IsMatch(Path.GetFileName(summaryPath), @"\Adiagnostic-summary-[0-9]{8}-[0-9]{6}(?:-[0-9]+)?\.txt\z"), "v020 diagnostic summary filename format");
        check(summaryText.Contains("Version: " + XingzhouContract.ClientVersion) && summaryText.Contains("CountsByKind:") &&
              summaryText.Contains("CountsByState:") && summaryText.Contains("CountsByLane:") &&
              summaryText.Contains("RecentEvents (last 60):"), "v020 diagnostic summary sections");
        foreach (string secret in forbidden)
            check(!summaryText.Contains(secret, StringComparison.OrdinalIgnoreCase), "v020 HealthJournal zero-secret in summary");

        // Trigger 128 KB rotation and verify bounded recent-60 export.
        for (int i = 0; i < 1600; i++)
            journal.Record("probe", i % 2 == 0 ? "primary" : "backup", "wg", "VERIFIED", 25, "rot_check");
        string prevPath = Path.Combine(testStorage.LogsFolder, "health.prev.jsonl");
        check(File.Exists(prevPath), "v020 HealthJournal rotates at 128 KB");

        string summaryDefault = journal.ExportSummary();
        check(Path.GetDirectoryName(summaryDefault) == testStorage.LogsFolder, "v020 default ExportSummary writes into LogsFolder");
        string[] recentLines = File.ReadAllLines(summaryDefault, Encoding.UTF8)
            .SkipWhile(l => !l.StartsWith("RecentEvents", StringComparison.Ordinal))
            .Skip(1)
            .Where(l => !string.IsNullOrWhiteSpace(l))
            .ToArray();
        check(recentLines.Length == 60, "v020 ExportSummary caps recent events at 60");
    }
}
