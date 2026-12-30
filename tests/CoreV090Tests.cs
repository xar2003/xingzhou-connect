using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Xingzhou;

static class CoreV090Tests
{
    static string HexUpper32() => Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    static string HexLower32() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
    static string HexLower16() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));

    static byte[] MakeSyntheticElf(string arch, byte tag)
    {
        byte[] elf = new byte[1 << 20];
        new byte[] { 127, 69, 76, 70, 2, 1 }.CopyTo(elf, 0);
        elf[18] = arch == "arm64" ? (byte)183 : (byte)62;
        elf[64] = tag;
        elf[65] = (byte)(tag ^ 0x90);
        return elf;
    }

    static Components MakeDummyComponents(Storage store, string pkgDir)
    {
        Directory.CreateDirectory(pkgDir);
        var infos = new[] { "awg", "tcp", "tls", "wg" }
            .Select(m => new EngineInfo(
                m,
                1024,
                Convert.ToHexString(RandomNumberGenerator.GetBytes(32)),
                Convert.ToHexString(RandomNumberGenerator.GetBytes(32))))
            .ToArray();
        File.WriteAllText(Path.Combine(pkgDir, "catalog.json"), JsonSerializer.Serialize(infos));
        return new Components(store, n => File.OpenRead(Path.Combine(pkgDir, n)));
    }

    static X509Certificate2 CreateSelfSignedServerCert(string sni)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest($"CN={sni}", ecdsa, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(sni);
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, false));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        using var ephemeral = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        // Re-export via PKCS#12 so Windows SChannel SslStream can use the private key cleanly.
        byte[] pfx = ephemeral.Export(X509ContentType.Pfx);
        return X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.Exportable);
    }

    static int GetUnusedLoopbackPort()
    {
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        int port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        return port;
    }

    public static async Task Verify(Action<bool, string> check, Action<Action, string> refuse)
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "xingzhou-v090-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            VerifyVersionContract(check);
            VerifySshFolderAndCleanerProtection(tempDir, check, refuse);
            await VerifyPortReachabilityProbeAsync(check);
            await VerifyAskpassPipeAndLiveOpenSshAsync(tempDir, check);
            await VerifyHostFingerprintAndBannerAsync(tempDir, check, refuse);
            await VerifySshBootstrapStateMachineAsync(tempDir, check);
            await VerifyDeploymentPolicyDonorInheritanceAsync(tempDir, check);
        }
        finally
        {
            for (int attempt = 0; attempt < 5 && Directory.Exists(tempDir); attempt++)
            {
                try { Directory.Delete(tempDir, true); break; }
                catch (IOException) when (attempt < 4) { await Task.Delay(50); }
                catch (UnauthorizedAccessException) when (attempt < 4) { await Task.Delay(50); }
            }
        }
    }

    static void VerifyVersionContract(Action<bool, string> check)
    {
        check(XingzhouContract.ClientVersion == "0.9.6", "v090 XingzhouContract.ClientVersion == 0.9.6");
        check(DiagnosticReport.ClientVersion == "0.9.6", "v090 DiagnosticReport.ClientVersion == 0.9.6");
        check(XingzhouContract.DefaultMinServerRev == "1.8.0-M1", "v090 DefaultMinServerRev stays compatible with 1.8.0-M1");
        check(XingzhouContract.EvaluateServerCompat("1.8.0-M1") == ServerCompatState.Matched, "v090 server 1.8.0-M1 Matched");
        check(Deployment.SupportsTlsSubscriptions(new ServerState { Mode = "tls", Version = "0.8.0" }), "v090 server 0.8.0 subscriptions compatible");
        check(Deployment.SupportsTlsSubscriptions(new ServerState { Mode = "tls", Version = "0.9.0" }), "v090 server 0.9.0 subscriptions compatible");
    }

    static void VerifySshFolderAndCleanerProtection(string tempDir, Action<bool, string> check, Action<Action, string> refuse)
    {
        var store = new Storage(Path.Combine(tempDir, "ssh-store"));
        var parts = MakeDummyComponents(store, Path.Combine(tempDir, "ssh-pkg"));

        string sshDir = store.SshFolder;
        check(Directory.Exists(sshDir) && string.Equals(sshDir, store.Folder("ssh"), StringComparison.OrdinalIgnoreCase),
              "v090 Storage.SshFolder creates and returns private ssh directory");
        Storage.Protect(sshDir);
        refuse(() => store.Folder("ssh2"), "v090 Storage.Folder rejects unknown folder names");

        var acl = new DirectoryInfo(sshDir).GetAccessControl();
        check(acl.AreAccessRulesProtected, "v090 ssh folder disables inherited ACLs");
        using var me = WindowsIdentity.GetCurrent();
        string mySid = me.User!.Value;
        bool onlyTrustedSids = true;
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType == AccessControlType.Allow &&
                rule.IdentityReference.Value != mySid &&
                rule.IdentityReference.Value is not ("S-1-5-18" or "S-1-5-32-544"))
                onlyTrustedSids = false;
        }
        check(onlyTrustedSids, "v090 ssh folder ACL permits only current user, SYSTEM, and Administrators");

        // Populate ssh/ with real-looking credentials plus deceptive temp/staging/pending names.
        string keyFile = Path.Combine(sshDir, "key-203-0-113-50-22");
        string pubFile = Path.Combine(sshDir, "key-203-0-113-50-22.pub");
        string khFile = Path.Combine(sshDir, "host-203-0-113-50-22.known_hosts");
        string decoyTmp = Path.Combine(sshDir, "partial.tmp");
        string decoyPending = Path.Combine(sshDir, ".pending-" + new string('b', 32));
        string decoyStaging = Path.Combine(sshDir, "staging-old");
        string decoyStagingFile = Path.Combine(decoyStaging, "keep.dat");

        Storage.Atomic(keyFile, "dummy-private-key"u8);
        Storage.Atomic(pubFile, "ssh-ed25519 AAAA dummy"u8);
        Storage.Atomic(khFile, "203.0.113.50 ssh-ed25519 AAAA\n"u8);
        File.WriteAllText(decoyTmp, "do-not-delete");
        File.WriteAllText(decoyPending, "do-not-delete");
        Directory.CreateDirectory(decoyStaging);
        File.WriteAllText(decoyStagingFile, "do-not-delete");

        DateTime oldUtc = DateTime.UtcNow.AddDays(-3);
        foreach (string f in new[] { keyFile, pubFile, khFile, decoyTmp, decoyPending, decoyStagingFile })
            File.SetLastWriteTimeUtc(f, oldUtc);
        Directory.SetLastWriteTimeUtc(decoyStaging, oldUtc);

        // Also drop one cleanable artifact in updates/ so Clean actually executes work.
        string updatesDir = store.UpdatesFolder;
        string cleanableTmp = Path.Combine(updatesDir, "stale.tmp");
        File.WriteAllBytes(cleanableTmp, new byte[64]);
        File.SetLastWriteTimeUtc(cleanableTmp, oldUtc);

        var scan = StorageCleaner.Scan(store, parts, installDir: null, minStagingAge: TimeSpan.Zero);
        check(scan.Count == 1 && scan.Items[0].Category == "updates" && scan.Items[0].Name == "stale.tmp",
              "v090 StorageCleaner.Scan never reports any file or folder inside ssh/");

        var cleaned = StorageCleaner.Clean(store, parts, installDir: null, minStagingAge: TimeSpan.Zero);
        check(cleaned.DeletedFiles == 1 && cleaned.DeletedDirectories == 0 && !File.Exists(cleanableTmp),
              "v090 StorageCleaner.Clean cleans updates/ normally");
        check(File.Exists(keyFile) && File.Exists(pubFile) && File.Exists(khFile) &&
              File.Exists(decoyTmp) && File.Exists(decoyPending) && File.Exists(decoyStagingFile),
              "v090 StorageCleaner.Clean NEVER touches any file or subdirectory in ssh/");
    }

    static async Task VerifyPortReachabilityProbeAsync(Action<bool, string> check)
    {
        // Virtual interface exclusion checks.
        check(PortReachabilityProbe.IsExcludedVirtualInterface("XingzhouConnect", "Wintun Userspace Tunnel"), "v090 excludes XingzhouConnect/Wintun");
        check(PortReachabilityProbe.IsExcludedVirtualInterface("Tailscale", "Tailscale Tunnel"), "v090 excludes Tailscale");
        check(PortReachabilityProbe.IsExcludedVirtualInterface("ZeroTier One [abc]", "ZeroTier Virtual Port"), "v090 excludes ZeroTier");
        check(PortReachabilityProbe.IsExcludedVirtualInterface("wg0", "WireGuard Tunnel"), "v090 excludes WireGuard");
        check(PortReachabilityProbe.IsExcludedVirtualInterface("sing-tun", "TUN"), "v090 excludes sing-tun");
        check(!PortReachabilityProbe.IsExcludedVirtualInterface("WLAN", "Intel(R) Wi-Fi 6E AX211 160MHz"), "v090 keeps physical Wi-Fi");
        check(!PortReachabilityProbe.IsExcludedVirtualInterface("以太网", "Realtek PCIe GbE Family Controller"), "v090 keeps physical Ethernet");

        // Verify IP_UNICAST_IF socket option works on real physical NIC if present.
        if (PortReachabilityProbe.TryFindPhysicalUplink(out var physIp, out int physIfIndex))
        {
            using var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            s.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31, IPAddress.HostToNetworkOrder(physIfIndex));
            s.Bind(new IPEndPoint(physIp, 0));
            check(physIfIndex > 0 && Validation.IsV4(physIp.ToString()), "v090 Win32 IP_UNICAST_IF + Bind succeeded on physical NIC");
        }

        // Public API rejects loopback / invalid host / invalid port / invalid SNI / invalid cert hash cleanly.
        var badHost = await PortReachabilityProbe.ProbePreDeployAsync("127.0.0.1", 443, 500);
        check(badHost.Status == PortProbeStatus.Error, "v090 public ProbePreDeployAsync rejects loopback");
        var badPort = await PortReachabilityProbe.ProbePreDeployAsync("203.0.113.10", 0, 500);
        check(badPort.Status == PortProbeStatus.Error, "v090 ProbePreDeployAsync rejects port 0");
        var badSni = await PortReachabilityProbe.ProbePostDeployTlsAsync("127.0.0.1", 443, "not-a-domain", HexUpper32(), 500, usePhysicalUplink: false);
        check(badSni.Status == PortProbeStatus.Error, "v090 ProbePostDeployTlsAsync rejects invalid SNI");
        var badHash = await PortReachabilityProbe.ProbePostDeployTlsAsync("127.0.0.1", 443, "node-01.xingzhou.internal", "deadbeef", 500, usePhysicalUplink: false);
        check(badHash.Status == PortProbeStatus.Error, "v090 ProbePostDeployTlsAsync rejects invalid SHA-256 fingerprint");

        // 1. Loopback PortClosedRefused (pre-deploy GOOD signal).
        int closedPort = GetUnusedLoopbackPort();
        var preRefused = await PortReachabilityProbe.ProbePreDeployAsync("127.0.0.1", closedPort, 5000, usePhysicalUplink: false);
        check(preRefused.Status == PortProbeStatus.PortClosedRefused &&
              preRefused.Summary == "国内直连畅通（端口暂未监听，部署后即可连接）" &&
              !preRefused.UsedPhysicalUplink &&
              preRefused.TcpMs >= 0,
              "v090 ProbePreDeployAsync maps ConnectionRefused to PortClosedRefused");

        // 2. Loopback TcpOpenOnly (pre-deploy open port).
        var tcpListener = new TcpListener(IPAddress.Loopback, 0);
        tcpListener.Start();
        int openPort = ((IPEndPoint)tcpListener.LocalEndpoint).Port;
        using var tcpAcceptCts = new CancellationTokenSource();
        var tcpAcceptTask = Task.Run(async () =>
        {
            try
            {
                using var accepted = await tcpListener.AcceptTcpClientAsync(tcpAcceptCts.Token);
                await Task.Delay(500, tcpAcceptCts.Token);
            }
            catch { }
        });
        try
        {
            var preOpen = await PortReachabilityProbe.ProbePreDeployAsync("127.0.0.1", openPort, 3000, usePhysicalUplink: false);
            check(preOpen.Status == PortProbeStatus.TcpOpenOnly &&
                  preOpen.Summary == "端口当前已有服务响应" &&
                  preOpen.TcpMs >= 0 && preOpen.TlsMs == -1,
                  "v090 ProbePreDeployAsync maps open TCP port to TcpOpenOnly");
        }
        finally
        {
            tcpAcceptCts.Cancel();
            tcpListener.Stop();
            await tcpAcceptTask;
        }

        // 3. Deterministic Pre-deploy TimeoutBlocked.
        var preTimeout = await PortReachabilityProbe.ProbePreDeployCoreAsync(
            "127.0.0.1",
            443,
            250,
            usePhysicalUplink: false,
            connectorOverride: async (_, _, ct) =>
            {
                await Task.Delay(Timeout.Infinite, ct);
                throw new InvalidOperationException("unreachable");
            });
        check(preTimeout.Status == PortProbeStatus.TimeoutBlocked &&
              preTimeout.Summary == "本机直连该端口超时（可能未放行防火墙/安全组，或存在国内单端口阻断）",
              "v090 ProbePreDeployAsync maps connect timeout to TimeoutBlocked");

        // 4 & 5. Loopback TLS server: TlsMatched (including normalized lowercase+colon input) & TlsFingerprintMismatch.
        const string testSni = "node-01.xingzhou.internal";
        using var cert = CreateSelfSignedServerCert(testSni);
        string expectedHex = Convert.ToHexString(SHA256.HashData(cert.RawData));
        string expectedColonLower = string.Join(':', Enumerable.Range(0, 32).Select(i => expectedHex.Substring(i * 2, 2).ToLowerInvariant()));
        string wrongHex = HexUpper32();
        if (wrongHex == expectedHex) wrongHex = new string('F', 64);

        var tlsListener = new TcpListener(IPAddress.Loopback, 0);
        tlsListener.Start();
        int tlsPort = ((IPEndPoint)tlsListener.LocalEndpoint).Port;
        using var tlsServerCts = new CancellationTokenSource();
        var tlsServerTask = Task.Run(async () =>
        {
            try
            {
                while (!tlsServerCts.IsCancellationRequested)
                {
                    var client = await tlsListener.AcceptTcpClientAsync(tlsServerCts.Token);
                    _ = Task.Run(async () =>
                    {
                        using (client)
                        using (var ssl = new SslStream(client.GetStream(), false))
                        {
                            try
                            {
                                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                                {
                                    ServerCertificate = cert,
                                    ClientCertificateRequired = false,
                                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                                }, tlsServerCts.Token);
                                await Task.Delay(100, tlsServerCts.Token);
                            }
                            catch { }
                        }
                    });
                }
            }
            catch { }
        });

        try
        {
            var matched = await PortReachabilityProbe.ProbePostDeployTlsAsync(
                "127.0.0.1", tlsPort, testSni, expectedHex, 5000, usePhysicalUplink: false);
            check(matched.Status == PortProbeStatus.TlsMatched &&
                  matched.CertMatched &&
                  matched.ServerCertPrefix == expectedHex[..16] &&
                  matched.TcpMs >= 0 && matched.TlsMs >= 0,
                  "v090 ProbePostDeployTlsAsync returns TlsMatched on exact self-signed cert SHA-256");

            var matchedNorm = await PortReachabilityProbe.ProbePostDeployTlsAsync(
                "127.0.0.1", tlsPort, "  NODE-01.XINGZHOU.INTERNAL ", expectedColonLower, 5000, usePhysicalUplink: false);
            check(matchedNorm.Status == PortProbeStatus.TlsMatched && matchedNorm.CertMatched,
                  "v090 ProbePostDeployTlsAsync normalizes SNI and colon-separated lowercase SHA-256");

            var mismatch = await PortReachabilityProbe.ProbePostDeployTlsAsync(
                "127.0.0.1", tlsPort, testSni, wrongHex, 5000, usePhysicalUplink: false);
            check(mismatch.Status == PortProbeStatus.TlsFingerprintMismatch &&
                  !mismatch.CertMatched &&
                  mismatch.ServerCertPrefix == expectedHex[..16] &&
                  mismatch.TcpMs >= 0 && mismatch.TlsMs >= 0,
                  "v090 ProbePostDeployTlsAsync returns TlsFingerprintMismatch on wrong cert SHA-256");
        }
        finally
        {
            tlsServerCts.Cancel();
            tlsListener.Stop();
            await tlsServerTask;
        }

        // 6. Loopback Post-deploy PortClosedRefused.
        var postRefused = await PortReachabilityProbe.ProbePostDeployTlsAsync(
            "127.0.0.1", closedPort, testSni, expectedHex, 5000, usePhysicalUplink: false);
        check(postRefused.Status == PortProbeStatus.PortClosedRefused && !postRefused.CertMatched,
              "v090 ProbePostDeployTlsAsync returns PortClosedRefused when server port is closed");

        // 7. Loopback Post-deploy TimeoutBlocked (accepts TCP, stalls TLS handshake).
        var stallListener = new TcpListener(IPAddress.Loopback, 0);
        stallListener.Start();
        int stallPort = ((IPEndPoint)stallListener.LocalEndpoint).Port;
        using var stallCts = new CancellationTokenSource();
        var stallTask = Task.Run(async () =>
        {
            try
            {
                using var c = await stallListener.AcceptTcpClientAsync(stallCts.Token);
                await Task.Delay(5000, stallCts.Token);
            }
            catch { }
        });
        try
        {
            var tlsTimeout = await PortReachabilityProbe.ProbePostDeployTlsAsync(
                "127.0.0.1", stallPort, testSni, expectedHex, 350, usePhysicalUplink: false);
            check(tlsTimeout.Status == PortProbeStatus.TimeoutBlocked &&
                  !tlsTimeout.CertMatched &&
                  tlsTimeout.Detail.Contains("安全组") &&
                  tlsTimeout.Detail.Contains("8443") &&
                  tlsTimeout.Detail.Contains("24 小时"),
                  "v090 ProbePostDeployTlsAsync returns actionable TimeoutBlocked on stalled TLS handshake");
        }
        finally
        {
            stallCts.Cancel();
            stallListener.Stop();
            await stallTask;
        }

        // 8. Loopback Post-deploy Error on plaintext non-TLS service.
        var httpListener = new TcpListener(IPAddress.Loopback, 0);
        httpListener.Start();
        int httpPort = ((IPEndPoint)httpListener.LocalEndpoint).Port;
        using var httpCts = new CancellationTokenSource();
        var httpTask = Task.Run(async () =>
        {
            try
            {
                using var c = await httpListener.AcceptTcpClientAsync(httpCts.Token);
                await c.GetStream().WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"u8.ToArray(), httpCts.Token);
            }
            catch { }
        });
        try
        {
            var tlsErr = await PortReachabilityProbe.ProbePostDeployTlsAsync(
                "127.0.0.1", httpPort, testSni, expectedHex, 3000, usePhysicalUplink: false);
            check(tlsErr.Status == PortProbeStatus.Error && !tlsErr.CertMatched,
                  "v090 ProbePostDeployTlsAsync returns Error when port speaks plaintext HTTP");
        }
        finally
        {
            httpCts.Cancel();
            httpListener.Stop();
            await httpTask;
        }
    }

    static async Task VerifyAskpassPipeAndLiveOpenSshAsync(string tempDir, Action<bool, string> check)
    {
        // Pipe name validation.
        check(SshBootstrap.IsValidAskpassPipeName("xz-askpass-0123456789abcdef0123456789abcdef"), "v090 valid askpass pipe name accepted");
        foreach (string badPipe in new[]
        {
            "",
            "xz-askpass-0123456789ABCDEF0123456789abcdef",
            "xz-askpass-0123456789abcdef",
            "../xz-askpass-0123456789abcdef0123456789abcdef",
            "other-0123456789abcdef0123456789abcdef"
        })
        {
            check(!SshBootstrap.IsValidAskpassPipeName(badPipe), "v090 invalid askpass pipe name rejected");
            check(SshBootstrap.RunAskpassClient(badPipe) != 0, "v090 RunAskpassClient returns non-zero for invalid pipe name");
        }

        // Single-shot Named Pipe: exact UTF-8 + special chars read ONCE, second client rejected!
        string secretText = "P@ss'w\"d$!中文#99";
        byte[] secretBytes = Encoding.UTF8.GetBytes(secretText);
        var (pipeName, serverTask, cleanup) = SshBootstrap.StartOneShotAskpassServer(secretBytes);
        try
        {
            check(SshBootstrap.IsValidAskpassPipeName(pipeName), "v090 generated askpass pipe name matches strict regex");

            byte[] readBuf = new byte[512];
            int total = 0;
            using (var client1 = new NamedPipeClientStream(".", pipeName, PipeDirection.In, PipeOptions.None))
            {
                client1.Connect(3000);
                int n;
                while ((n = client1.Read(readBuf, total, readBuf.Length - total)) > 0)
                    total += n;
            }
            string received = Encoding.UTF8.GetString(readBuf, 0, total);
            check(received == secretText, "v090 one-shot askpass pipe delivers exact UTF-8 secret on first read");

            await serverTask.WaitAsync(TimeSpan.FromSeconds(3));

            // Second client MUST fail (pipe is closed/destroyed after single read).
            bool secondRejected = false;
            try
            {
                using var client2 = new NamedPipeClientStream(".", pipeName, PipeDirection.In, PipeOptions.None);
                client2.Connect(300);
            }
            catch (Exception ex) when (ex is TimeoutException or IOException)
            {
                secondRejected = true;
            }
            check(secondRejected, "v090 one-shot askpass pipe strictly rejects second connection");
        }
        finally
        {
            cleanup.Dispose();
            CryptographicOperations.ZeroMemory(secretBytes);
        }

        // Unread askpass server cleans up immediately on Dispose without leaking or hanging.
        byte[] unusedSecret = Encoding.UTF8.GetBytes("unused-secret");
        var (_, unusedTask, unusedCleanup) = SshBootstrap.StartOneShotAskpassServer(unusedSecret);
        unusedCleanup.Dispose();
        await unusedTask.WaitAsync(TimeSpan.FromSeconds(2));
        check(unusedTask.IsCompleted, "v090 unread askpass pipe server exits cleanly on Dispose");

        // Live end-to-end Windows OpenSSH SSH_ASKPASS verification when running from compiled apphost (.exe).
        string keygenExe = Path.Combine(Environment.SystemDirectory, "OpenSSH", "ssh-keygen.exe");
        string? selfExe = Environment.ProcessPath;
        if (File.Exists(keygenExe) &&
            !string.IsNullOrWhiteSpace(selfExe) &&
            Path.GetFileName(selfExe).Equals("Xingzhou.Tests.exe", StringComparison.OrdinalIgnoreCase))
        {
            string keyPath = Path.Combine(tempDir, "live-askpass-key");
            string livePass = "Live!Pass#2026$XZ";
            var genPsi = new ProcessStartInfo(keygenExe)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            foreach (string arg in new[] { "-t", "ed25519", "-N", livePass, "-f", keyPath, "-q" })
                genPsi.ArgumentList.Add(arg);
            using (var genProc = Process.Start(genPsi)!)
            {
                await genProc.WaitForExitAsync();
                check(genProc.ExitCode == 0 && File.Exists(keyPath), "v090 generated passphrase-protected Ed25519 test key");
            }

            byte[] livePassBytes = Encoding.UTF8.GetBytes(livePass);
            var liveServer = SshBootstrap.StartOneShotAskpassServer(livePassBytes);
            CryptographicOperations.ZeroMemory(livePassBytes);
            try
            {
                var unlockPsi = new ProcessStartInfo(keygenExe)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardInput = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                unlockPsi.ArgumentList.Add("-y");
                unlockPsi.ArgumentList.Add("-f");
                unlockPsi.ArgumentList.Add(keyPath);
                unlockPsi.Environment[SshBootstrap.AskpassPipeEnv] = liveServer.PipeName;
                unlockPsi.Environment["SSH_ASKPASS"] = selfExe;
                unlockPsi.Environment["SSH_ASKPASS_REQUIRE"] = "force";
                unlockPsi.Environment["DISPLAY"] = "xingzhou:0";

                using var unlockProc = Process.Start(unlockPsi)!;
                unlockProc.StandardInput.Close();
                string unlockedPub = (await unlockProc.StandardOutput.ReadToEndAsync()).Trim();
                await unlockProc.WaitForExitAsync();
                check(unlockProc.ExitCode == 0 && unlockedPub.StartsWith("ssh-ed25519 AAAA", StringComparison.Ordinal),
                      "v090 LIVE Windows OpenSSH SSH_ASKPASS unlocked key via RunAskpassClient + one-shot named pipe");
            }
            finally
            {
                liveServer.Cleanup.Dispose();
                try { await liveServer.ServerTask.WaitAsync(TimeSpan.FromSeconds(2)); } catch { }
            }
        }
    }

    static async Task VerifyHostFingerprintAndBannerAsync(string tempDir, Action<bool, string> check, Action<Action, string> refuse)
    {
        // Generate real Ed25519 key with ssh-keygen and verify our SHA256 fingerprint matches `ssh-keygen -lf` identically!
        string keygenExe = Path.Combine(Environment.SystemDirectory, "OpenSSH", "ssh-keygen.exe");
        string hostKeyFile = Path.Combine(tempDir, "host-ed25519");
        var genPsi = new ProcessStartInfo(keygenExe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        foreach (string arg in new[] { "-t", "ed25519", "-N", "", "-f", hostKeyFile, "-q" })
            genPsi.ArgumentList.Add(arg);
        using (var genProc = Process.Start(genPsi)!)
            await genProc.WaitForExitAsync();

        string[] pubTokens = (await File.ReadAllTextAsync(hostKeyFile + ".pub")).Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        string keyType = pubTokens[0];
        string keyB64 = pubTokens[1];

        var lfPsi = new ProcessStartInfo(keygenExe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        lfPsi.ArgumentList.Add("-lf");
        lfPsi.ArgumentList.Add(hostKeyFile + ".pub");
        string expectedOpenSshFp;
        using (var lfProc = Process.Start(lfPsi)!)
        {
            string lfOut = (await lfProc.StandardOutput.ReadToEndAsync()).Trim();
            await lfProc.WaitForExitAsync();
            expectedOpenSshFp = lfOut.Split(' ', StringSplitOptions.RemoveEmptyEntries)[1];
        }

        var fp22 = SshBootstrap.ParseKnownHostsLine($"203.0.113.50 {keyType} {keyB64} comment\n", "203.0.113.50", 22);
        check(fp22.Host == "203.0.113.50" &&
              fp22.SshPort == 22 &&
              fp22.KeyType == "ssh-ed25519" &&
              fp22.Sha256Fingerprint == expectedOpenSshFp &&
              fp22.PublicKeyLine == $"203.0.113.50 {keyType} {keyB64}",
              "v090 ParseKnownHostsLine computes exact OpenSSH SHA256 fingerprint for port 22");

        var fpAlt22 = SshBootstrap.ParseKnownHostsLine($"[203.0.113.50]:22 {keyType} {keyB64}\n", "203.0.113.50", 22);
        check(fpAlt22.PublicKeyLine == $"203.0.113.50 {keyType} {keyB64}" && fpAlt22.Sha256Fingerprint == expectedOpenSshFp,
              "v090 ParseKnownHostsLine canonicalizes [host]:22 to host");

        var fp2222 = SshBootstrap.ParseKnownHostsLine($"[203.0.113.50]:2222 {keyType} {keyB64}\n", "203.0.113.50", 2222);
        check(fp2222.SshPort == 2222 &&
              fp2222.PublicKeyLine == $"[203.0.113.50]:2222 {keyType} {keyB64}" &&
              fp2222.Sha256Fingerprint == expectedOpenSshFp,
              "v090 ParseKnownHostsLine handles custom SSH port [host]:2222");

        // Reject spoofed / invalid host key lines.
        refuse(() => SshBootstrap.ParseKnownHostsLine($"198.51.100.1 {keyType} {keyB64}", "203.0.113.50", 22), "v090 rejects mismatched host");
        refuse(() => SshBootstrap.ParseKnownHostsLine($"203.0.113.50 {keyType} {keyB64}", "203.0.113.50", 2222), "v090 rejects port-22 line for port 2222");
        refuse(() => SshBootstrap.ParseKnownHostsLine($"* {keyType} {keyB64}", "203.0.113.50", 22), "v090 rejects wildcard hostspec");
        refuse(() => SshBootstrap.ParseKnownHostsLine($"203.0.113.50,evil.com {keyType} {keyB64}", "203.0.113.50", 22), "v090 rejects multi-host hostspec");
        refuse(() => SshBootstrap.ParseKnownHostsLine($"203.0.113.50 ssh-dss {keyB64}", "203.0.113.50", 22), "v090 rejects legacy ssh-dss");
        refuse(() => SshBootstrap.ParseKnownHostsLine($"203.0.113.50 ssh-rsa {keyB64}", "203.0.113.50", 22), "v090 rejects wire-type mismatch");
        refuse(() => SshBootstrap.ParseKnownHostsLine($"203.0.113.50 ssh-ed25519 not-valid-base64!!!", "203.0.113.50", 22), "v090 rejects invalid base64");

        // Loopback VerifySshBannerAsync: closed port, non-SSH banner, and valid SSH-2.0 banner (with pre-banner line).
        // Windows loopback TCP SYN retries take ~2s before returning WSAECONNREFUSED, so allow 5000ms.
        int closedPort = GetUnusedLoopbackPort();
        bool refusedClosed = false;
        try { await SshBootstrap.VerifySshBannerAsync("127.0.0.1", closedPort, 5000, CancellationToken.None); }
        catch (InputError ex) { refusedClosed = ex.Message.Contains("连接被拒绝"); }
        check(refusedClosed, "v090 VerifySshBannerAsync fails fast on closed port");

        var nonSshListener = new TcpListener(IPAddress.Loopback, 0);
        nonSshListener.Start();
        int nonSshPort = ((IPEndPoint)nonSshListener.LocalEndpoint).Port;
        var nonSshTask = Task.Run(async () =>
        {
            using var c = await nonSshListener.AcceptTcpClientAsync();
            await c.GetStream().WriteAsync("HTTP/1.1 200 OK\r\n\r\n"u8.ToArray());
        });
        bool refusedNonSsh = false;
        try { await SshBootstrap.VerifySshBannerAsync("127.0.0.1", nonSshPort, 2000, CancellationToken.None); }
        catch (InputError ex) { refusedNonSsh = ex.Message.Contains("SSH-2.0"); }
        finally { nonSshListener.Stop(); await nonSshTask; }
        check(refusedNonSsh, "v090 VerifySshBannerAsync rejects non-SSH service");

        var sshBannerListener = new TcpListener(IPAddress.Loopback, 0);
        sshBannerListener.Start();
        int sshBannerPort = ((IPEndPoint)sshBannerListener.LocalEndpoint).Port;
        var sshBannerTask = Task.Run(async () =>
        {
            using var c = await sshBannerListener.AcceptTcpClientAsync();
            await c.GetStream().WriteAsync("Authorized users only\r\nSSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"u8.ToArray());
        });
        try
        {
            await SshBootstrap.VerifySshBannerAsync("127.0.0.1", sshBannerPort, 2000, CancellationToken.None);
            check(true, "v090 VerifySshBannerAsync accepts valid SSH-2.0 banner after pre-banner line");
        }
        finally { sshBannerListener.Stop(); await sshBannerTask; }
    }

    static async Task VerifySshBootstrapStateMachineAsync(string tempDir, Action<bool, string> check)
    {
        // Script generation invariants (zero CRLF, root vs non-root PermitRootLogin, Base64 wrapper).
        string dummyPubB64 = Convert.ToBase64String("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest xingzhou-deploy"u8);
        string rootInstall = SshBootstrap.BuildInstallKeyScript(dummyPubB64, isRoot: true);
        string userInstall = SshBootstrap.BuildInstallKeyScript(dummyPubB64, isRoot: false);
        check(!rootInstall.Contains('\r') && rootInstall.Contains("00-xingzhou-pubkey.conf") &&
              rootInstall.Contains("PubkeyAuthentication yes") && rootInstall.Contains("PermitRootLogin yes") &&
              rootInstall.Contains("authorized_keys"),
              "v090 BuildInstallKeyScript(root) is LF-only and supports PubkeyAuthentication + PermitRootLogin fix");
        check(!userInstall.Contains('\r') && userInstall.Contains("IS_ROOT=0"),
              "v090 BuildInstallKeyScript(non-root) sets IS_ROOT=0");

        string rootLock = SshBootstrap.BuildLockPasswordScript(isRoot: true);
        string userLock = SshBootstrap.BuildLockPasswordScript(isRoot: false);
        check(!rootLock.Contains('\r') &&
              rootLock.Contains("PasswordAuthentication no") &&
              rootLock.Contains("KbdInteractiveAuthentication no") &&
              rootLock.Contains("ChallengeResponseAuthentication no") &&
              rootLock.Contains("PermitRootLogin prohibit-password") &&
              rootLock.Contains("restore_conf") &&
              rootLock.Contains("XZ_LOCK_OK"),
              "v090 BuildLockPasswordScript(root) enforces full lock-down + sshd -t + rollback");
        check(!userLock.Contains('\r') &&
              userLock.Contains("PasswordAuthentication no") &&
              !userLock.Contains("PermitRootLogin prohibit-password"),
              "v090 BuildLockPasswordScript(non-root) omits PermitRootLogin line");

        string wrapped = SshBootstrap.WrapBase64PosixShell(rootLock);
        check(wrapped.StartsWith("printf '%s' '", StringComparison.Ordinal) &&
              wrapped.EndsWith("' | base64 -d | /bin/sh", StringComparison.Ordinal),
              "v090 WrapBase64PosixShell wraps script cleanly");
        string innerB64 = wrapped["printf '%s' '".Length..^"' | base64 -d | /bin/sh".Length];
        check(Encoding.UTF8.GetString(Convert.FromBase64String(innerB64)) == rootLock,
              "v090 WrapBase64PosixShell Base64 round-trips exactly with zero CRLF");

        // Build a valid SshHostFingerprint from a real generated key.
        string keygenExe = Path.Combine(Environment.SystemDirectory, "OpenSSH", "ssh-keygen.exe");
        string fakeHostKey = Path.Combine(tempDir, "mock-server-hostkey");
        var genPsi = new ProcessStartInfo(keygenExe) { UseShellExecute = false, CreateNoWindow = true };
        foreach (string arg in new[] { "-t", "ed25519", "-N", "", "-f", fakeHostKey, "-q" }) genPsi.ArgumentList.Add(arg);
        using (var p = Process.Start(genPsi)!) await p.WaitForExitAsync();
        string[] tok = (await File.ReadAllTextAsync(fakeHostKey + ".pub")).Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        const string host = "203.0.113.90";
        var trustedHost = SshBootstrap.ParseKnownHostsLine($"{host} {tok[0]} {tok[1]}", host, 22);

        // Case A: Happy path without password lock-down + PUBKEY_FIXED=1 + FindManagedSshCredentials + DeployTarget.Check.
        var storeA = new Storage(Path.Combine(tempDir, "boot-a"));
        check(SshBootstrap.FindManagedSshCredentials(storeA, host, 22) == null, "v090 FindManagedSshCredentials returns null before bootstrap");
        check(SshBootstrap.FindManagedSshCredentials(storeA, "127.0.0.1", 22) == null, "v090 FindManagedSshCredentials returns null for loopback");

        var callsA = new List<SshExecRequest>();
        byte[] pwA = Encoding.UTF8.GetBytes("SecretPassword!A");
        var resA = await SshBootstrap.BootstrapWithPasswordInternalAsync(
            storeA, host, 22, "root", trustedHost, pwA, lockPasswordAuth: false, progress: null,
            runner: (req, _) =>
            {
                callsA.Add(req);
                if (req.PasswordMode)
                    return Task.FromResult(new SshExecResponse(0, "XZ_BOOT_OK PUBKEY_FIXED=1\n", ""));
                return Task.FromResult(new SshExecResponse(0, "XZ_KEY_OK\n", ""));
            });
        check(pwA.All(b => b == 0), "v090 BootstrapWithPassword zeroes passwordUtf8 buffer on success");
        check(callsA.Count == 2 &&
              callsA[0].PasswordMode && SshBootstrap.IsValidAskpassPipeName(callsA[0].AskpassPipeName) && callsA[0].IdentityPath == null &&
              !callsA[1].PasswordMode && callsA[1].AskpassPipeName == null && callsA[1].IdentityPath == resA.IdentityPath && callsA[1].RemoteCommand == "echo XZ_KEY_OK",
              "v090 Case A executes exact Step 1 (password pipe) -> Step 2 (pure-key verify) sequence");
        check(resA.KeyVerified && resA.PubkeyAuthFixed && !resA.PasswordAuthLocked &&
              resA.HostFingerprint == trustedHost.Sha256Fingerprint,
              "v090 Case A returns accurate SshBootstrapResult");
        var foundA = SshBootstrap.FindManagedSshCredentials(storeA, host, 22);
        check(foundA.HasValue && foundA.Value.IdentityPath == resA.IdentityPath && foundA.Value.KnownHostsPath == resA.KnownHostsPath,
              "v090 FindManagedSshCredentials locates managed Ed25519 key & known_hosts after bootstrap");
        check(SshBootstrap.FindManagedSshCredentials(storeA, host, 2222) == null,
              "v090 FindManagedSshCredentials scopes credentials by port");
        new DeployTarget(host, 22, "root", resA.IdentityPath, resA.KnownHostsPath, "tls", 443).Check();
        check(true, "v090 bootstrapped IdentityPath + KnownHostsPath pass DeployTarget.Check()");

        // Case B: Happy path WITH lockPasswordAuth=true (4-step order: Step1 pw -> Step2 key verify -> Step3 lock -> Step4 second key verify).
        var storeB = new Storage(Path.Combine(tempDir, "boot-b"));
        var callsB = new List<SshExecRequest>();
        byte[] pwB = Encoding.UTF8.GetBytes("SecretPassword!B");
        var resB = await SshBootstrap.BootstrapWithPasswordInternalAsync(
            storeB, host, 22, "root", trustedHost, pwB, lockPasswordAuth: true, progress: null,
            runner: (req, _) =>
            {
                callsB.Add(req);
                return callsB.Count switch
                {
                    1 => Task.FromResult(new SshExecResponse(0, "XZ_BOOT_OK PUBKEY_FIXED=0\n", "")),
                    2 => Task.FromResult(new SshExecResponse(0, "XZ_KEY_OK\n", "")),
                    3 => Task.FromResult(new SshExecResponse(0, "XZ_LOCK_OK\n", "")),
                    4 => Task.FromResult(new SshExecResponse(0, "XZ_KEY_OK\n", "")),
                    _ => throw new InvalidOperationException("unexpected extra ssh call")
                };
            });
        check(pwB.All(b => b == 0), "v090 Case B zeroes passwordUtf8 buffer");
        check(callsB.Count == 4 &&
              callsB[0].PasswordMode &&
              !callsB[1].PasswordMode && callsB[1].RemoteCommand == "echo XZ_KEY_OK" &&
              !callsB[2].PasswordMode && callsB[2].RemoteCommand.Contains("base64 -d | /bin/sh") &&
              !callsB[3].PasswordMode && callsB[3].RemoteCommand == "echo XZ_KEY_OK",
              "v090 Case B enforces strict 4-step ordering with SECOND post-reload key verify");
        check(resB.KeyVerified && resB.PasswordAuthLocked && !resB.PubkeyAuthFixed,
              "v090 Case B marks PasswordAuthLocked=true after second verification");

        // Case C: ANTI-LOCKOUT GATE — Step 2 pure-key verification fails -> Step 3 MUST NEVER RUN, password STILL zeroed!
        var storeC = new Storage(Path.Combine(tempDir, "boot-c"));
        var callsC = new List<SshExecRequest>();
        byte[] pwC = Encoding.UTF8.GetBytes("SecretPassword!C");
        bool antiLockoutTriggered = false;
        try
        {
            await SshBootstrap.BootstrapWithPasswordInternalAsync(
                storeC, host, 22, "root", trustedHost, pwC, lockPasswordAuth: true, progress: null,
                runner: (req, _) =>
                {
                    callsC.Add(req);
                    if (req.PasswordMode)
                        return Task.FromResult(new SshExecResponse(0, "XZ_BOOT_OK PUBKEY_FIXED=0\n", ""));
                    return Task.FromResult(new SshExecResponse(255, "", "Permission denied (publickey)."));
                });
        }
        catch (InputError ex)
        {
            antiLockoutTriggered = ex.Message.Contains("防止锁死") && ex.Message.Contains("保留原密码登录");
        }
        check(antiLockoutTriggered, "v090 Anti-Lockout Gate throws clear InputError when pure-key verify fails");
        check(callsC.Count == 2, "v090 Anti-Lockout Gate NEVER invokes Step 3 PasswordAuthentication lock when Step 2 fails");
        check(pwC.All(b => b == 0), "v090 Anti-Lockout Gate still zeroes passwordUtf8 buffer unconditionally");

        // Case D: Post-lock second key re-verification fails -> rollback attempted + throws InputError!
        var storeD = new Storage(Path.Combine(tempDir, "boot-d"));
        var callsD = new List<SshExecRequest>();
        byte[] pwD = Encoding.UTF8.GetBytes("SecretPassword!D");
        bool rollbackTriggered = false;
        try
        {
            await SshBootstrap.BootstrapWithPasswordInternalAsync(
                storeD, host, 22, "root", trustedHost, pwD, lockPasswordAuth: true, progress: null,
                runner: (req, _) =>
                {
                    callsD.Add(req);
                    return callsD.Count switch
                    {
                        1 => Task.FromResult(new SshExecResponse(0, "XZ_BOOT_OK PUBKEY_FIXED=0\n", "")),
                        2 => Task.FromResult(new SshExecResponse(0, "XZ_KEY_OK\n", "")),
                        3 => Task.FromResult(new SshExecResponse(0, "XZ_LOCK_OK\n", "")),
                        4 => Task.FromResult(new SshExecResponse(255, "", "Permission denied")),
                        5 => Task.FromResult(new SshExecResponse(0, "XZ_ROLLBACK_OK\n", "")),
                        _ => throw new InvalidOperationException("unexpected")
                    };
                });
        }
        catch (InputError ex)
        {
            rollbackTriggered = ex.Message.Contains("回滚");
        }
        check(rollbackTriggered && callsD.Count == 5 && pwD.All(b => b == 0),
              "v090 post-lock re-verify failure triggers best-effort rollback and zeroes password");

        // Case E: Early validation failure STILL zeroes passwordUtf8 unconditionally!
        byte[] pwE = Encoding.UTF8.GetBytes("SecretPassword!E");
        bool earlyFail = false;
        try
        {
            await SshBootstrap.BootstrapWithPasswordInternalAsync(
                storeA, "198.51.100.1", 22, "root", trustedHost, pwE, lockPasswordAuth: false, progress: null,
                runner: (_, _) => throw new InvalidOperationException("should not run"));
        }
        catch (InputError) { earlyFail = true; }
        check(earlyFail && pwE.All(b => b == 0), "v090 early validation failure unconditionally zeroes passwordUtf8");

        // Case F: LockSshPasswordAuthAsync for Advanced/Key users enforces pre-verify -> lock -> post-verify!
        var advTarget = new DeployTarget(host, 22, "root", resA.IdentityPath, resA.KnownHostsPath, "tls", 443);
        int advRejectCalls = 0;
        bool advBlocked = false;
        try
        {
            await SshBootstrap.LockSshPasswordAuthAsync(advTarget, null, (req, _) =>
            {
                advRejectCalls++;
                return Task.FromResult(new SshExecResponse(255, "", "Permission denied"));
            });
        }
        catch (InputError ex) { advBlocked = ex.Message.Contains("防止锁死"); }
        check(advBlocked && advRejectCalls == 1, "v090 LockSshPasswordAuthAsync aborts before locking if key verify fails");

        int advOkCalls = 0;
        bool advLocked = await SshBootstrap.LockSshPasswordAuthAsync(advTarget, null, (req, _) =>
        {
            advOkCalls++;
            return advOkCalls switch
            {
                1 => Task.FromResult(new SshExecResponse(0, "XZ_KEY_OK\n", "")),
                2 => Task.FromResult(new SshExecResponse(0, "XZ_LOCK_OK\n", "")),
                3 => Task.FromResult(new SshExecResponse(0, "XZ_KEY_OK\n", "")),
                _ => throw new InvalidOperationException("unexpected")
            };
        });
        check(advLocked && advOkCalls == 3, "v090 LockSshPasswordAuthAsync runs pre-verify -> lock -> post-verify");
    }

    sealed class FakePolicyDeployLink : IRemoteServerLink
    {
        public string Local => "";
        public DeployTarget Target { get; }
        readonly string certSha256;
        readonly string pskHex;
        readonly string serverId;
        readonly string stamp;
        byte[]? claimBytes;

        public FakePolicyDeployLink(DeployTarget target, string serverId, string stamp, string certSha256, string pskHex)
        {
            Target = target;
            this.serverId = serverId;
            this.stamp = stamp;
            this.certSha256 = certSha256;
            this.pskHex = pskHex;
        }

        public Task<(string Hostname, string Arch)> Identify(CancellationToken ct) =>
            Task.FromResult(("policy-host-090", "amd64"));

        public Task<byte[]> Invoke(byte[] image, string[] args, CancellationToken ct)
        {
            ServerLink.ValidateInvokeArgs(args);
            string hash = Convert.ToHexStringLower(SHA256.HashData(image));
            switch (args[0])
            {
                case "status-tls":
                    return Task.FromResult(JsonSerializer.SerializeToUtf8Bytes(new ServerState { State = "absent" }));
                case "plan-tls":
                    return Task.FromResult(JsonSerializer.SerializeToUtf8Bytes(new ServerState
                    {
                        State = "planned", Mode = "tls", Host = Target.Host, Port = Target.Port,
                        SNI = Target.EffectiveSni, WanDev = "eth0", Version = "0.9.0", BbrEnabled = true,
                        SupportsMembers = true, MaxMembers = 16, SupportsSubscriptions = true
                    }));
                case "install-tls":
                {
                    string claimJson = JsonSerializer.Serialize(new
                    {
                        schema = XingzhouContract.Schema,
                        active_node = "node-01",
                        nodes = new[]
                        {
                            new
                            {
                                id = "node-01",
                                label = "new-node",
                                server = Target.Host,
                                port = Target.Port,
                                sni = Target.EffectiveSni,
                                cert_sha256 = certSha256,
                                psk_hex = pskHex,
                                min_idle = 3,
                                max_idle = 8,
                                idle_timeout_sec = 90,
                                padding_min = 16,
                                padding_max = 256,
                                min_server_rev = XingzhouContract.DefaultMinServerRev
                            }
                        }
                    });
                    claimBytes = new UTF8Encoding(false).GetBytes(claimJson);
                    return Task.FromResult(JsonSerializer.SerializeToUtf8Bytes(new ServerState
                    {
                        State = "ready", ID = serverId, Stamp = stamp, Mode = "tls",
                        Host = Target.Host, Port = Target.Port, Version = "0.9.0", SHA256 = hash,
                        Active = true, Enabled = true, PID = 9001, CanClaim = true,
                        SNI = Target.EffectiveSni, CertSHA256 = certSha256, WanDev = "eth0", BbrEnabled = true,
                        SupportsMembers = true, MaxMembers = 16, SupportsSubscriptions = true
                    }));
                }
                case "claim-tls":
                    return Task.FromResult(claimBytes!.ToArray());
                case "ack-tls":
                    return Task.FromResult(JsonSerializer.SerializeToUtf8Bytes(new ServerState
                    {
                        State = "ready", ID = serverId, Stamp = HexLower16(), Mode = "tls",
                        Host = Target.Host, Port = Target.Port, Version = "0.9.0", SHA256 = hash,
                        Active = true, Enabled = true, PID = 9001, CanClaim = false,
                        SNI = Target.EffectiveSni, CertSHA256 = certSha256, WanDev = "eth0", BbrEnabled = true,
                        SupportsMembers = true, MaxMembers = 16, SupportsSubscriptions = true
                    }));
                default:
                    throw new InputError("unexpected " + args[0]);
            }
        }
    }

    static async Task VerifyDeploymentPolicyDonorInheritanceAsync(string tempDir, Action<bool, string> check)
    {
        string idPath = Path.Combine(tempDir, "donor_id");
        string khPath = Path.Combine(tempDir, "donor_kh");
        File.WriteAllText(idPath, "key");
        File.WriteAllText(khPath, "kh");
        byte[] img = MakeSyntheticElf("amd64", 0x90);

        // Build a rich donor node with 39 app rules + 40 site rules + non-default Default/AskBrowser!
        Rule[] donorApps = Enumerable.Range(1, 39)
            .Select(i => new Rule($"custom-app-{i:D2}.exe", i % 3 == 0 ? "web" : (i % 2 == 0 ? "direct" : "proxy")))
            .ToArray();
        Rule[] donorSites = RulePresets.DomesticDirectSites; // 40 site rules
        check(donorApps.Length == 39 && donorSites.Length == 40, "v090 policyDonor has 39 app + 40 site rules");

        var donor = new Node
        {
            Name = "旧主力节点",
            Protocol = Protocol.AnyTls,
            Host = "198.51.100.1",
            Port = 8443,
            TlsSni = "old.example.org",
            TlsCertSha256 = HexUpper32(),
            TlsPskHex = HexLower32(),
            Default = "direct",
            AskBrowser = false,
            Apps = donorApps,
            Sites = donorSites
        };
        Validation.Check(donor);

        // 1. Apply with policyDonor inherits all 39+40 rules + Default + AskBrowser while keeping new transport identity!
        var store1 = new Storage(Path.Combine(tempDir, "donor-inherit"));
        var parts1 = MakeDummyComponents(store1, Path.Combine(tempDir, "donor-pkg1"));
        var target1 = new DeployTarget("203.0.113.91", 22, "root", idPath, khPath, "tls", 443, "edge-new.example.org");
        string id1 = HexLower16(), cert1 = HexUpper32(), psk1 = HexLower32();
        var link1 = new FakePolicyDeployLink(target1, id1, HexLower16(), cert1, psk1);
        var deploy1 = new Deployment(store1, parts1, _ => new MemoryStream(img, false), _ => link1, (n, _) => { Validation.Check(n); return Task.CompletedTask; });

        var plan1 = await deploy1.Inspect(target1);
        var after1 = await deploy1.Apply(plan1, "install", policyDonor: donor);
        check(after1.Running && !after1.CanClaim, "v090 Apply(..., policyDonor) completes deploy cleanly");
        var saved1 = store1.Load(Guid.ParseExact(id1, "N"));
        check(saved1.Host == "203.0.113.91" &&
              saved1.Port == 443 &&
              saved1.TlsSni == "edge-new.example.org" &&
              saved1.TlsCertSha256 == cert1 &&
              saved1.TlsPskHex == psk1,
              "v090 inherited node preserves new server transport credentials");
        check(saved1.Default == "direct" &&
              !saved1.AskBrowser &&
              saved1.Apps.Length == 39 &&
              saved1.Sites.Length == 40 &&
              saved1.Apps.SequenceEqual(donorApps) &&
              saved1.Sites.SequenceEqual(donorSites),
              "v090 Apply(..., policyDonor) inherits all 39+40 rules, Default, and AskBrowser");

        // 2. Apply with policyDonor == null (via 4-arg binary-compatible overload) falls back to starter preset!
        var store2 = new Storage(Path.Combine(tempDir, "donor-null"));
        var parts2 = MakeDummyComponents(store2, Path.Combine(tempDir, "donor-pkg2"));
        var target2 = new DeployTarget("203.0.113.92", 22, "root", idPath, khPath, "tls", 443, "edge-starter.example.org");
        string id2 = HexLower16(), cert2 = HexUpper32(), psk2 = HexLower32();
        var link2 = new FakePolicyDeployLink(target2, id2, HexLower16(), cert2, psk2);
        var deploy2 = new Deployment(store2, parts2, _ => new MemoryStream(img, false), _ => link2, (n, _) => { Validation.Check(n); return Task.CompletedTask; });

        var plan2 = await deploy2.Inspect(target2);
        var after2 = await deploy2.Apply(plan2, "install", null, CancellationToken.None);
        check(after2.Running && !after2.CanClaim, "v090 4-arg Apply overload remains compatible");
        var saved2 = store2.Load(Guid.ParseExact(id2, "N"));
        check(saved2.Apps.Length == RulePresets.StarterApps.Length &&
              saved2.Sites.Length == RulePresets.StarterSites.Length &&
              saved2.Default == "proxy" &&
              saved2.AskBrowser,
              "v090 Apply without policyDonor falls back to starter rule preset");

        // 3. Apply with an empty-rules donor ALSO falls back to starter preset!
        var store3 = new Storage(Path.Combine(tempDir, "donor-empty"));
        var parts3 = MakeDummyComponents(store3, Path.Combine(tempDir, "donor-pkg3"));
        var target3 = new DeployTarget("203.0.113.93", 22, "root", idPath, khPath, "tls", 443, "edge-empty.example.org");
        string id3 = HexLower16(), cert3 = HexUpper32(), psk3 = HexLower32();
        var link3 = new FakePolicyDeployLink(target3, id3, HexLower16(), cert3, psk3);
        var deploy3 = new Deployment(store3, parts3, _ => new MemoryStream(img, false), _ => link3, (n, _) => { Validation.Check(n); return Task.CompletedTask; });

        var emptyDonor = donor with { Apps = [], Sites = [] };
        var plan3 = await deploy3.Inspect(target3);
        _ = await deploy3.Apply(plan3, "install", null, CancellationToken.None, emptyDonor);
        var saved3 = store3.Load(Guid.ParseExact(id3, "N"));
        check(saved3.Apps.Length == RulePresets.StarterApps.Length &&
              saved3.Sites.Length == RulePresets.StarterSites.Length,
              "v090 Apply with empty-rules donor falls back to starter rule preset");
    }
}
