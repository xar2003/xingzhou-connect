using System.Buffers.Binary;
using System.IO.Pipes;
using System.Security.AccessControl;

namespace Xingzhou;

public sealed record SshHostFingerprint(
    string Host,
    int SshPort,
    string KeyType,
    string PublicKeyLine,
    string Sha256Fingerprint);

public sealed record SshBootstrapResult(
    string IdentityPath,
    string KnownHostsPath,
    string HostFingerprint,
    bool PubkeyAuthFixed,
    bool PasswordAuthLocked,
    bool KeyVerified,
    string Summary);

internal sealed record SshExecRequest(
    string Host,
    int SshPort,
    string User,
    string KnownHostsPath,
    string? IdentityPath,
    bool PasswordMode,
    string? AskpassPipeName,
    string RemoteCommand,
    int TimeoutSeconds = 45);

internal sealed record SshExecResponse(int ExitCode, string Stdout, string Stderr);

public static class SshBootstrap
{
    public const string AskpassPipeEnv = "XINGZHOU_ASKPASS_PIPE";

    const int MaxAskpassBytes = 4096;
    const int MaxPasswordBytes = 1024;
    const int AskpassClientConnectTimeoutMs = 3000;
    const int MaxSshOutputBytes = 65536;

    static readonly Regex AskpassPipeNameRx = new(@"\Axz-askpass-[0-9a-f]{32}\z", RegexOptions.Compiled);
    static readonly Regex LinuxUserRx = new(@"\A[a-z_][a-z0-9_-]{0,31}\z", RegexOptions.Compiled);
    static readonly Regex Ed25519PubKeyLineRx = new(@"\Assh-ed25519 [A-Za-z0-9+/=]{40,256}(?: [^\r\n\0]{1,128})?\z", RegexOptions.Compiled);

    static readonly HashSet<string> AllowedHostKeyTypes = new(StringComparer.Ordinal)
    {
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "ssh-rsa"
    };

    static string OpenSshBinary(string exeName)
    {
        string path = Path.Combine(Environment.SystemDirectory, "OpenSSH", exeName);
        if (!File.Exists(path))
            throw new InputError("未找到 Windows OpenSSH 客户端，请先在 Windows 可选功能中安装 OpenSSH 客户端。");
        return path;
    }

    internal static bool IsValidAskpassPipeName(string? pipeName) =>
        !string.IsNullOrEmpty(pipeName) && AskpassPipeNameRx.IsMatch(pipeName);

    public static int RunAskpassClient(string pipeName)
    {
        if (!IsValidAskpassPipeName(pipeName))
            return 2;

        byte[] buffer = new byte[MaxAskpassBytes + 1];
        try
        {
            using var client = new NamedPipeClientStream(".", pipeName, PipeDirection.In, PipeOptions.None);
            client.Connect(AskpassClientConnectTimeoutMs);

            int total = 0;
            while (true)
            {
                int space = buffer.Length - total;
                if (space <= 0)
                    return 3;
                int n = client.Read(buffer, total, space);
                if (n == 0) break;
                total += n;
                if (total > MaxAskpassBytes)
                    return 3;
            }

            if (total == 0)
                return 4;

            using var stdout = Console.OpenStandardOutput();
            stdout.Write(buffer, 0, total);
            stdout.WriteByte((byte)'\n');
            stdout.Flush();
            return 0;
        }
        catch
        {
            return 1;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    sealed class OneShotAskpassLease : IDisposable
    {
        readonly CancellationTokenSource cts;
        readonly NamedPipeServerStream server;
        readonly byte[] secretCopy;
        int disposed;

        public OneShotAskpassLease(CancellationTokenSource cts, NamedPipeServerStream server, byte[] secretCopy)
        {
            this.cts = cts;
            this.server = server;
            this.secretCopy = secretCopy;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) != 0) return;
            try { cts.Cancel(); } catch { }
            try { server.Dispose(); } catch { }
            CryptographicOperations.ZeroMemory(secretCopy);
            try { cts.Dispose(); } catch { }
        }
    }

    internal static (string PipeName, Task ServerTask, IDisposable Cleanup) StartOneShotAskpassServer(
        byte[] passwordUtf8,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(passwordUtf8);
        if (passwordUtf8.Length is < 1 or > MaxAskpassBytes)
            throw new InputError("密码长度无效。");

        string pipeName = "xz-askpass-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        byte[] secretCopy = new byte[passwordUtf8.Length];
        Buffer.BlockCopy(passwordUtf8, 0, secretCopy, 0, passwordUtf8.Length);

        NamedPipeServerStream? server = null;
        CancellationTokenSource? linked = null;
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var userSid = identity.User ?? throw new InputError("无法获取当前 Windows 用户身份。");
            var pipeSecurity = new PipeSecurity();
            pipeSecurity.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            pipeSecurity.AddAccessRule(new PipeAccessRule(userSid, PipeAccessRights.ReadWrite, AccessControlType.Allow));

            server = NamedPipeServerStreamAcl.Create(
                pipeName,
                PipeDirection.Out,
                maxNumberOfServerInstances: 1,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance,
                inBufferSize: 0,
                outBufferSize: MaxAskpassBytes,
                pipeSecurity);

            linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var activeServer = server;
            var activeCts = linked;
            var cleanup = new OneShotAskpassLease(activeCts, activeServer, secretCopy);

            var serverTask = Task.Run(async () =>
            {
                try
                {
                    await activeServer.WaitForConnectionAsync(activeCts.Token).ConfigureAwait(false);
                    await activeServer.WriteAsync(secretCopy.AsMemory(), activeCts.Token).ConfigureAwait(false);

                    // NamedPipeServerStream is unbuffered; WaitForPipeDrain waits for the single
                    // client to read all written bytes before disconnecting/closing the handle.
                    var drain = Task.Run(() =>
                    {
                        try { activeServer.WaitForPipeDrain(); }
                        catch { }
                    });
                    await Task.WhenAny(drain, Task.Delay(1500, activeCts.Token)).ConfigureAwait(false);
                    try { activeServer.Disconnect(); } catch { }
                }
                catch (OperationCanceledException) { }
                catch (IOException) { }
                catch (ObjectDisposedException) { }
                finally
                {
                    CryptographicOperations.ZeroMemory(secretCopy);
                    try { activeServer.Dispose(); } catch { }
                }
            });

            return (pipeName, serverTask, cleanup);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(secretCopy);
            try { server?.Dispose(); } catch { }
            try { linked?.Dispose(); } catch { }
            throw;
        }
    }

    static void ValidateHostAndPort(string host, int sshPort, bool allowLoopback = false)
    {
        if (string.IsNullOrWhiteSpace(host) ||
            !IPAddress.TryParse(host, out var ip) ||
            ip.AddressFamily != AddressFamily.InterNetwork ||
            ip.ToString() != host ||
            (!allowLoopback && (!Validation.IsV4(host) || host is "1.1.1.1" or "10.99.0.2")))
            throw new InputError("请填写有效的服务器 IPv4 地址。");

        if (sshPort is < 1 or > 65535)
            throw new InputError("SSH 端口须在 1 到 65535 之间。");
    }

    static void ValidateUser(string user)
    {
        if (string.IsNullOrEmpty(user) || !LinuxUserRx.IsMatch(user))
            throw new InputError("Linux 用户名格式无效（应为小写字母/数字/下划线/连字符，1–32 位）。");
    }

    static void ValidatePasswordBytes(byte[] passwordUtf8)
    {
        if (passwordUtf8.Length is < 1 or > MaxPasswordBytes)
            throw new InputError("SSH 登录密码长度应在 1–1024 字节之间。");
        foreach (byte b in passwordUtf8)
        {
            if (b is 0 or (byte)'\r' or (byte)'\n')
                throw new InputError("SSH 登录密码不能包含换行或空字符。");
        }
        try
        {
            _ = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(passwordUtf8);
        }
        catch (DecoderFallbackException)
        {
            throw new InputError("SSH 登录密码编码无效。");
        }
    }

    internal static (string KeyPath, string KnownHostsPath) ManagedPaths(Storage storage, string host, int sshPort)
    {
        ArgumentNullException.ThrowIfNull(storage);
        ValidateHostAndPort(host, sshPort);
        string slug = host.Replace('.', '-') + "-" + sshPort.ToString(CultureInfo.InvariantCulture);
        string dir = storage.SshFolder;
        return (
            Path.Combine(dir, "key-" + slug),
            Path.Combine(dir, "host-" + slug + ".known_hosts"));
    }

    public static (string IdentityPath, string KnownHostsPath)? FindManagedSshCredentials(
        Storage storage,
        string host,
        int sshPort)
    {
        if (storage == null || string.IsNullOrWhiteSpace(host)) return null;
        string trimmedHost = host.Trim();
        if (!Validation.IsV4(trimmedHost) || trimmedHost is "1.1.1.1" or "10.99.0.2" || sshPort is < 1 or > 65535)
            return null;

        string sshDir = Path.Combine(storage.Root, "ssh");
        if (!Directory.Exists(sshDir)) return null;

        string slug = trimmedHost.Replace('.', '-') + "-" + sshPort.ToString(CultureInfo.InvariantCulture);
        string keyPath = Path.GetFullPath(Path.Combine(sshDir, "key-" + slug));
        string knownHostsPath = Path.GetFullPath(Path.Combine(sshDir, "host-" + slug + ".known_hosts"));
        if (!File.Exists(keyPath) || !File.Exists(knownHostsPath)) return null;

        try
        {
            Storage.Protect(sshDir);
            Storage.Protect(keyPath);
            Storage.Protect(knownHostsPath);
            if (new FileInfo(keyPath).Length == 0 || new FileInfo(knownHostsPath).Length == 0)
                return null;
            return (keyPath, knownHostsPath);
        }
        catch (Exception ex) when (ex is InputError or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    internal static SshHostFingerprint ParseKnownHostsLine(string content, string host, int sshPort)
    {
        if (string.IsNullOrWhiteSpace(content))
            throw new InputError("未能获取服务器 SSH 主机公钥记录。");

        string canonicalHostSpec = sshPort == 22 ? host : $"[{host}]:{sshPort}";
        string altPort22Spec = $"[{host}]:22";

        foreach (string rawLine in content.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            if (line.Any(char.IsControl))
                throw new InputError("服务器 SSH 主机公钥记录包含无效控制字符。");

            string[] parts = line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 3) continue;

            string hostSpec = parts[0];
            string keyType = parts[1];
            string keyBase64 = parts[2];

            // Reject hashed, wildcard, negated, or multi-host entries.
            if (hostSpec.Contains(',') || hostSpec.Contains('*') || hostSpec.Contains('?') ||
                hostSpec.StartsWith('|') || hostSpec.StartsWith('!'))
                continue;

            bool hostMatch = string.Equals(hostSpec, canonicalHostSpec, StringComparison.Ordinal) ||
                             (sshPort == 22 && string.Equals(hostSpec, altPort22Spec, StringComparison.Ordinal));
            if (!hostMatch) continue;

            if (!AllowedHostKeyTypes.Contains(keyType))
                continue;

            byte[] keyBlob;
            try { keyBlob = Convert.FromBase64String(keyBase64); }
            catch (FormatException) { throw new InputError("服务器 SSH 主机公钥 Base64 格式无效。"); }

            if (keyBlob.Length is < 32 or > 8192)
                throw new InputError("服务器 SSH 主机公钥长度异常。");

            // RFC 4253 wire format check: 4-byte big-endian length prefix + ASCII keyType string.
            int wireTypeLen = BinaryPrimitives.ReadInt32BigEndian(keyBlob.AsSpan(0, 4));
            if (wireTypeLen <= 0 || wireTypeLen > 64 || 4 + wireTypeLen > keyBlob.Length)
                throw new InputError("服务器 SSH 主机公钥格式无效。");
            string wireType = Encoding.ASCII.GetString(keyBlob, 4, wireTypeLen);
            if (!string.Equals(wireType, keyType, StringComparison.Ordinal))
                throw new InputError("服务器 SSH 主机公钥类型与密钥内容不匹配。");

            string canonicalB64 = Convert.ToBase64String(keyBlob);
            string sha256Fp = "SHA256:" + Convert.ToBase64String(SHA256.HashData(keyBlob)).TrimEnd('=');
            string publicKeyLine = $"{canonicalHostSpec} {keyType} {canonicalB64}";
            return new SshHostFingerprint(host, sshPort, keyType, publicKeyLine, sha256Fp);
        }

        throw new InputError("服务器未返回受支持的 SSH 主机公钥（需要 Ed25519 / ECDSA / RSA）。");
    }

    internal static async Task VerifySshBannerAsync(string host, int sshPort, int timeoutMs, CancellationToken ct)
    {
        var ip = IPAddress.Parse(host);
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(Math.Clamp(timeoutMs, 500, 15_000));

        using var sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)
        {
            NoDelay = true
        };
        try
        {
            await sock.ConnectAsync(new IPEndPoint(ip, sshPort), limit.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            throw new InputError($"连接 {host}:{sshPort} 超时。请检查服务器 IP、SSH 端口及安全组是否放行 TCP {sshPort}。");
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionRefused)
        {
            throw new InputError($"无法连接 {host}:{sshPort}（连接被拒绝）。请确认 SSH 端口号正确且 sshd 服务正在运行。");
        }
        catch (SocketException ex)
        {
            throw new InputError($"无法连接 {host}:{sshPort}（{ex.SocketErrorCode}）。请检查网络与服务器状态。");
        }

        try
        {
            using var stream = new NetworkStream(sock, ownsSocket: false);
            byte[] buf = new byte[1024];
            int total = 0;
            bool foundSsh2 = false;
            while (total < buf.Length)
            {
                int n = await stream.ReadAsync(buf.AsMemory(total, buf.Length - total), limit.Token).ConfigureAwait(false);
                if (n == 0) break;
                total += n;
                string chunk = Encoding.ASCII.GetString(buf, 0, total);
                foreach (string line in chunk.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
                {
                    if (line.StartsWith("SSH-2.0-", StringComparison.Ordinal))
                    {
                        foundSsh2 = true;
                        break;
                    }
                }
                if (foundSsh2) break;
            }
            if (!foundSsh2)
                throw new InputError($"端口 {host}:{sshPort} 未返回有效的 SSH-2.0 协议横幅，请确认填写的是 SSH 管理端口。");
        }
        catch (InputError)
        {
            throw;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            throw new InputError($"等待 {host}:{sshPort} 返回 SSH 协议横幅超时，请确认该端口运行的是 SSH 服务。");
        }
    }

    public static Task<SshHostFingerprint> FetchHostFingerprintAsync(
        string host,
        int sshPort,
        CancellationToken ct = default) =>
        FetchHostFingerprintInternalAsync(host, sshPort, allowLoopback: false, ct);

    internal static async Task<SshHostFingerprint> FetchHostFingerprintInternalAsync(
        string host,
        int sshPort,
        bool allowLoopback,
        CancellationToken ct = default)
    {
        string trimmedHost = (host ?? "").Trim();
        ValidateHostAndPort(trimmedHost, sshPort, allowLoopback);

        // Fail fast if port is closed, firewalled, or running a non-SSH protocol.
        await VerifySshBannerAsync(trimmedHost, sshPort, timeoutMs: 6000, ct).ConfigureAwait(false);

        string sshExe = OpenSshBinary("ssh.exe");
        string tempKh = Path.Combine(Path.GetTempPath(), "xz-hostfp-" + Guid.NewGuid().ToString("N"));
        try
        {
            var start = new ProcessStartInfo(sshExe)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                WorkingDirectory = Environment.SystemDirectory
            };
            start.Environment.Remove("SSH_AUTH_SOCK");
            start.Environment.Remove("SSH_ASKPASS");
            start.Environment.Remove("SSH_ASKPASS_REQUIRE");
            start.Environment.Remove(AskpassPipeEnv);

            foreach (string arg in new[]
            {
                "-T", "-4", "-F", "none",
                "-o", "StrictHostKeyChecking=accept-new",
                "-o", "BatchMode=yes",
                "-o", "PreferredAuthentications=none",
                "-o", "PubkeyAuthentication=no",
                "-o", "PasswordAuthentication=no",
                "-o", "KbdInteractiveAuthentication=no",
                "-o", "IdentityAgent=none",
                "-o", "GlobalKnownHostsFile=none",
                "-o", "UpdateHostKeys=no",
                "-o", "CheckHostIP=no",
                "-o", "HashKnownHosts=no",
                "-o", "HostKeyAlgorithms=ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256,ssh-rsa",
                "-o", "UserKnownHostsFile=\"" + tempKh.Replace('\\', '/') + "\"",
                "-o", "ClearAllForwardings=yes",
                "-o", "ForwardAgent=no",
                "-o", "ForwardX11=no",
                "-o", "ConnectTimeout=10",
                "-p", sshPort.ToString(CultureInfo.InvariantCulture),
                "probe@" + trimmedHost
            })
            {
                start.ArgumentList.Add(arg);
            }

            using var bound = CancellationTokenSource.CreateLinkedTokenSource(ct);
            bound.CancelAfter(TimeSpan.FromSeconds(25));
            using var child = Process.Start(start) ?? throw new InputError("无法启动 Windows OpenSSH 客户端。");
            try
            {
                child.StandardInput.Close();
                var outTask = ReadBoundedTextAsync(child.StandardOutput.BaseStream, 16384, bound.Token);
                var errTask = ReadBoundedTextAsync(child.StandardError.BaseStream, 16384, bound.Token);
                await child.WaitForExitAsync(bound.Token).ConfigureAwait(false);
                _ = await outTask.ConfigureAwait(false);
                string stderr = await errTask.ConfigureAwait(false);

                if (File.Exists(tempKh))
                {
                    var fi = new FileInfo(tempKh);
                    if (fi.Length is > 0 and <= 16384)
                    {
                        string content = await File.ReadAllTextAsync(tempKh, Encoding.UTF8, bound.Token).ConfigureAwait(false);
                        return ParseKnownHostsLine(content, trimmedHost, sshPort);
                    }
                }

                if (stderr.Contains("Connection timed out", StringComparison.OrdinalIgnoreCase) ||
                    stderr.Contains("Operation timed out", StringComparison.OrdinalIgnoreCase))
                    throw new InputError($"获取 {trimmedHost}:{sshPort} SSH 主机指纹超时，请检查网络连接。");
                if (stderr.Contains("Connection refused", StringComparison.OrdinalIgnoreCase))
                    throw new InputError($"无法连接 {trimmedHost}:{sshPort}（连接被拒绝）。");
                throw new InputError("未能通过 OpenSSH 协商获取服务器主机指纹，请检查服务器 SSH 配置与网络。");
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                throw new InputError($"获取 {trimmedHost}:{sshPort} SSH 主机指纹超时，请稍后重试。");
            }
            finally
            {
                if (!child.HasExited)
                {
                    try { child.Kill(); } catch { }
                }
            }
        }
        finally
        {
            if (File.Exists(tempKh))
            {
                try { File.Delete(tempKh); } catch { }
            }
        }
    }

    internal static string BuildInstallKeyScript(string pubKeyBase64, bool isRoot)
    {
        if (string.IsNullOrEmpty(pubKeyBase64) || !Regex.IsMatch(pubKeyBase64, @"\A[A-Za-z0-9+/=]+\z"))
            throw new InputError("公钥编码无效。");

        string rootFlag = isRoot ? "1" : "0";
        return """
            set -eu
            umask 077
            PUBKEY=$(printf '%s' '__PUBKEY_B64__' | base64 -d)
            if [ -z "$PUBKEY" ]; then echo "XZ_BOOT_ERR: EMPTY_PUBKEY" >&2; exit 11; fi
            mkdir -p "$HOME/.ssh"
            chmod 700 "$HOME/.ssh"
            AUTH="$HOME/.ssh/authorized_keys"
            touch "$AUTH"
            chmod 600 "$AUTH"
            if ! grep -qxF -- "$PUBKEY" "$AUTH"; then
              if [ -s "$AUTH" ] && [ "$(tail -c 1 "$AUTH" | wc -l)" -eq 0 ]; then
                printf '\n' >> "$AUTH"
              fi
              printf '%s\n' "$PUBKEY" >> "$AUTH"
            fi
            chmod 600 "$AUTH"
            if command -v restorecon >/dev/null 2>&1; then
              restorecon -R "$HOME/.ssh" 2>/dev/null || true
            fi

            SUDO=""
            if [ "$(id -u)" -ne 0 ]; then
              if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
                SUDO="sudo -n"
              fi
            fi

            SSHD_BIN=""
            for p in /usr/sbin/sshd /sbin/sshd /usr/bin/sshd; do
              if [ -x "$p" ]; then SSHD_BIN="$p"; break; fi
            done
            if [ -z "$SSHD_BIN" ] && command -v sshd >/dev/null 2>&1; then
              SSHD_BIN=$(command -v sshd)
            fi

            PUBKEY_FIXED=0
            NEED_FIX=0
            IS_ROOT=__IS_ROOT__
            if [ -n "$SSHD_BIN" ] && { [ "$(id -u)" -eq 0 ] || [ -n "$SUDO" ]; }; then
              CFG=$($SUDO "$SSHD_BIN" -T 2>/dev/null || true)
              if printf '%s\n' "$CFG" | grep -qiE '^pubkeyauthentication[[:space:]]+no$'; then
                NEED_FIX=1
              fi
              if [ "$IS_ROOT" -eq 1 ] && printf '%s\n' "$CFG" | grep -qiE '^permitrootlogin[[:space:]]+no$'; then
                NEED_FIX=1
              fi
            fi

            if [ "$NEED_FIX" -eq 1 ]; then
              CONF_DIR="/etc/ssh/sshd_config.d"
              CONF_FILE="$CONF_DIR/00-xingzhou-pubkey.conf"
              if [ -d "$CONF_DIR" ]; then
                if [ "$IS_ROOT" -eq 1 ]; then
                  printf 'PubkeyAuthentication yes\nPermitRootLogin yes\n' | $SUDO tee "$CONF_FILE" >/dev/null
                else
                  printf 'PubkeyAuthentication yes\n' | $SUDO tee "$CONF_FILE" >/dev/null
                fi
                $SUDO chmod 644 "$CONF_FILE"
                if $SUDO "$SSHD_BIN" -t >/dev/null 2>&1; then
                  if command -v systemctl >/dev/null 2>&1; then
                    $SUDO systemctl reload ssh 2>/dev/null || $SUDO systemctl reload sshd 2>/dev/null || $SUDO systemctl restart ssh 2>/dev/null || $SUDO systemctl restart sshd 2>/dev/null || true
                  elif command -v service >/dev/null 2>&1; then
                    $SUDO service ssh reload 2>/dev/null || $SUDO service sshd reload 2>/dev/null || true
                  fi
                  PUBKEY_FIXED=1
                else
                  $SUDO rm -f "$CONF_FILE"
                  echo "XZ_BOOT_ERR: SSHD_TEST_FAILED" >&2
                  exit 12
                fi
              fi
            fi
            printf 'XZ_BOOT_OK PUBKEY_FIXED=%s\n' "$PUBKEY_FIXED"
            """
            .Replace("__PUBKEY_B64__", pubKeyBase64, StringComparison.Ordinal)
            .Replace("__IS_ROOT__", rootFlag, StringComparison.Ordinal)
            .Replace("\r", "", StringComparison.Ordinal);
    }

    internal static string BuildLockPasswordScript(bool isRoot)
    {
        string rootLine = isRoot ? "PermitRootLogin prohibit-password\\n" : "";
        return """
            set -eu
            umask 077
            SUDO=""
            if [ "$(id -u)" -ne 0 ]; then
              if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
                SUDO="sudo -n"
              else
                echo "XZ_LOCK_ERR: SUDO_REQUIRED" >&2
                exit 21
              fi
            fi

            SSHD_BIN=""
            for p in /usr/sbin/sshd /sbin/sshd /usr/bin/sshd; do
              if [ -x "$p" ]; then SSHD_BIN="$p"; break; fi
            done
            if [ -z "$SSHD_BIN" ] && command -v sshd >/dev/null 2>&1; then
              SSHD_BIN=$(command -v sshd)
            fi
            if [ -z "$SSHD_BIN" ]; then
              echo "XZ_LOCK_ERR: NO_SSHD" >&2
              exit 22
            fi

            CONF_DIR="/etc/ssh/sshd_config.d"
            CONF_FILE="$CONF_DIR/00-xingzhou-pubkey.conf"
            if [ ! -d "$CONF_DIR" ]; then
              echo "XZ_LOCK_ERR: NO_SSHD_CONFIG_D" >&2
              exit 23
            fi

            BACKUP=""
            HAD_OLD=0
            if $SUDO test -f "$CONF_FILE"; then
              HAD_OLD=1
              BACKUP=$(mktemp /tmp/xz-sshd-bak.XXXXXXXX)
              $SUDO cat "$CONF_FILE" > "$BACKUP"
            fi
            cleanup() {
              if [ -n "$BACKUP" ] && [ -f "$BACKUP" ]; then rm -f "$BACKUP"; fi
            }
            trap cleanup EXIT

            restore_conf() {
              if [ "$HAD_OLD" -eq 1 ] && [ -n "$BACKUP" ] && [ -f "$BACKUP" ]; then
                $SUDO cp "$BACKUP" "$CONF_FILE"
                $SUDO chmod 644 "$CONF_FILE"
              else
                $SUDO rm -f "$CONF_FILE"
              fi
            }

            reload_sshd() {
              if command -v systemctl >/dev/null 2>&1; then
                $SUDO systemctl reload ssh 2>/dev/null || $SUDO systemctl reload sshd 2>/dev/null || $SUDO systemctl restart ssh 2>/dev/null || $SUDO systemctl restart sshd 2>/dev/null
              elif command -v service >/dev/null 2>&1; then
                $SUDO service ssh reload 2>/dev/null || $SUDO service sshd reload 2>/dev/null
              else
                return 1
              fi
            }

            printf 'PubkeyAuthentication yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nChallengeResponseAuthentication no\n__ROOT_LINE__' | $SUDO tee "$CONF_FILE" >/dev/null
            $SUDO chmod 644 "$CONF_FILE"

            if ! $SUDO "$SSHD_BIN" -t >/dev/null 2>&1; then
              printf 'PubkeyAuthentication yes\nPasswordAuthentication no\nChallengeResponseAuthentication no\n__ROOT_LINE__' | $SUDO tee "$CONF_FILE" >/dev/null
              $SUDO chmod 644 "$CONF_FILE"
              if ! $SUDO "$SSHD_BIN" -t >/dev/null 2>&1; then
                restore_conf
                echo "XZ_LOCK_ERR: SSHD_TEST_FAILED" >&2
                exit 24
              fi
            fi

            CFG=$($SUDO "$SSHD_BIN" -T 2>/dev/null || true)
            if ! printf '%s\n' "$CFG" | grep -qiE '^pubkeyauthentication[[:space:]]+yes$'; then
              restore_conf
              echo "XZ_LOCK_ERR: PUBKEY_NOT_EFFECTIVE" >&2
              exit 25
            fi

            if ! reload_sshd; then
              restore_conf
              reload_sshd || true
              echo "XZ_LOCK_ERR: RELOAD_FAILED" >&2
              exit 26
            fi
            printf 'XZ_LOCK_OK\n'
            """
            .Replace("__ROOT_LINE__", rootLine, StringComparison.Ordinal)
            .Replace("\r", "", StringComparison.Ordinal);
    }

    internal static string BuildRollbackLockScript() => """
        set -eu
        SUDO=""
        if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
          SUDO="sudo -n"
        fi
        CONF_FILE="/etc/ssh/sshd_config.d/00-xingzhou-pubkey.conf"
        $SUDO rm -f "$CONF_FILE"
        if command -v systemctl >/dev/null 2>&1; then
          $SUDO systemctl reload ssh 2>/dev/null || $SUDO systemctl reload sshd 2>/dev/null || true
        elif command -v service >/dev/null 2>&1; then
          $SUDO service ssh reload 2>/dev/null || $SUDO service sshd reload 2>/dev/null || true
        fi
        printf 'XZ_ROLLBACK_OK\n'
        """.Replace("\r", "", StringComparison.Ordinal);

    internal static string WrapBase64PosixShell(string script)
    {
        string normalized = script.Replace("\r", "", StringComparison.Ordinal);
        string b64 = Convert.ToBase64String(new UTF8Encoding(false).GetBytes(normalized));
        return $"printf '%s' '{b64}' | base64 -d | /bin/sh";
    }

    static async Task<string> ReadBoundedTextAsync(Stream stream, int maxBytes, CancellationToken ct)
    {
        byte[] buf = new byte[Math.Min(maxBytes, 4096)];
        using var ms = new MemoryStream();
        try
        {
            while (true)
            {
                int n = await stream.ReadAsync(buf.AsMemory(), ct).ConfigureAwait(false);
                if (n == 0) break;
                int remain = maxBytes - (int)ms.Length;
                if (remain <= 0) break;
                ms.Write(buf, 0, Math.Min(n, remain));
            }
            return Encoding.UTF8.GetString(ms.ToArray());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buf);
        }
    }

    static string ResolveAskpassExecutable()
    {
        string? exe = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exe))
            throw new InputError("无法解析当前可执行文件路径，无法启用内存管道认证。");
        string full = Path.GetFullPath(exe);
        if (!File.Exists(full) || full.IndexOfAny(['"', '\r', '\n', '\0']) >= 0)
            throw new InputError("当前可执行文件路径无效。");
        Storage.NoLink(full);
        return full;
    }

    static async Task<SshExecResponse> RunRealSshAsync(SshExecRequest req, CancellationToken ct)
    {
        string sshExe = OpenSshBinary("ssh.exe");
        var start = new ProcessStartInfo(sshExe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = Environment.SystemDirectory
        };
        start.Environment.Remove("SSH_AUTH_SOCK");
        start.Environment.Remove("SSH_ASKPASS");
        start.Environment.Remove("SSH_ASKPASS_REQUIRE");
        start.Environment.Remove(AskpassPipeEnv);

        if (req.PasswordMode)
        {
            if (!IsValidAskpassPipeName(req.AskpassPipeName))
                throw new InputError("内部认证管道标识无效。");
            start.Environment[AskpassPipeEnv] = req.AskpassPipeName!;
            start.Environment["SSH_ASKPASS"] = ResolveAskpassExecutable();
            start.Environment["SSH_ASKPASS_REQUIRE"] = "force";
            start.Environment["DISPLAY"] = "xingzhou:0";
        }

        string knownHostsArg = "UserKnownHostsFile=\"" + req.KnownHostsPath.Replace('\\', '/') + "\"";
        foreach (string arg in new[]
        {
            "-T", "-4", "-F", "none",
            "-o", req.PasswordMode ? "BatchMode=no" : "BatchMode=yes",
            "-o", "IdentitiesOnly=yes",
            "-o", "IdentityAgent=none",
            "-o", "StrictHostKeyChecking=yes",
            "-o", "GlobalKnownHostsFile=none",
            "-o", "UpdateHostKeys=no",
            "-o", "CheckHostIP=no",
            "-o", knownHostsArg,
            "-o", req.PasswordMode ? "PreferredAuthentications=password,keyboard-interactive" : "PreferredAuthentications=publickey",
            "-o", req.PasswordMode ? "PubkeyAuthentication=no" : "PasswordAuthentication=no",
            "-o", "ClearAllForwardings=yes",
            "-o", "ForwardAgent=no",
            "-o", "ForwardX11=no",
            "-o", "ConnectTimeout=15",
            "-o", "ServerAliveInterval=10",
            "-o", "ServerAliveCountMax=3",
            "-p", req.SshPort.ToString(CultureInfo.InvariantCulture)
        })
        {
            start.ArgumentList.Add(arg);
        }

        if (req.PasswordMode)
        {
            start.ArgumentList.Add("-o");
            start.ArgumentList.Add("NumberOfPasswordPrompts=1");
        }
        else
        {
            start.ArgumentList.Add("-o");
            start.ArgumentList.Add("KbdInteractiveAuthentication=no");
            if (string.IsNullOrWhiteSpace(req.IdentityPath))
                throw new InputError("缺少 SSH 私钥路径。");
            start.ArgumentList.Add("-i");
            start.ArgumentList.Add(req.IdentityPath);
        }

        start.ArgumentList.Add(req.User + "@" + req.Host);
        start.ArgumentList.Add(req.RemoteCommand);

        using var bound = CancellationTokenSource.CreateLinkedTokenSource(ct);
        bound.CancelAfter(TimeSpan.FromSeconds(req.TimeoutSeconds));
        using var child = Process.Start(start) ?? throw new InputError("无法启动 Windows OpenSSH 客户端。");
        try
        {
            child.StandardInput.Close();
            var outTask = ReadBoundedTextAsync(child.StandardOutput.BaseStream, MaxSshOutputBytes, bound.Token);
            var errTask = ReadBoundedTextAsync(child.StandardError.BaseStream, MaxSshOutputBytes, bound.Token);
            await child.WaitForExitAsync(bound.Token).ConfigureAwait(false);
            string stdout = await outTask.ConfigureAwait(false);
            string stderr = await errTask.ConfigureAwait(false);
            return new SshExecResponse(child.ExitCode, stdout, stderr);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new InputError("SSH 执行超时，请检查网络连接与服务器状态。");
        }
        finally
        {
            if (!child.HasExited)
            {
                try { child.Kill(); } catch { }
            }
        }
    }

    internal static async Task<string> EnsureManagedEd25519KeypairAsync(
        Storage storage,
        string keyPath,
        IProgress<string>? progress,
        CancellationToken ct)
    {
        string pubPath = keyPath + ".pub";
        if (File.Exists(keyPath) && File.Exists(pubPath))
        {
            Storage.Protect(keyPath);
            Storage.Protect(pubPath);
            string existingPub = (await File.ReadAllTextAsync(pubPath, Encoding.UTF8, ct).ConfigureAwait(false)).Trim();
            if (Ed25519PubKeyLineRx.IsMatch(existingPub))
                return existingPub;
        }

        // Remove any incomplete or malformed leftover files before generating a fresh Ed25519 pair.
        if (File.Exists(keyPath))
        {
            Storage.Protect(keyPath);
            File.Delete(keyPath);
        }
        if (File.Exists(pubPath))
        {
            Storage.Protect(pubPath);
            File.Delete(pubPath);
        }

        progress?.Report("正在本机生成专用 Ed25519 SSH 密钥对…");
        string keygenExe = OpenSshBinary("ssh-keygen.exe");
        var start = new ProcessStartInfo(keygenExe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = storage.SshFolder
        };
        foreach (string arg in new[] { "-t", "ed25519", "-N", "", "-C", "xingzhou-deploy", "-f", keyPath, "-q" })
            start.ArgumentList.Add(arg);

        using var bound = CancellationTokenSource.CreateLinkedTokenSource(ct);
        bound.CancelAfter(TimeSpan.FromSeconds(20));
        using var child = Process.Start(start) ?? throw new InputError("无法启动 Windows ssh-keygen。");
        try
        {
            child.StandardInput.Close();
            var outTask = ReadBoundedTextAsync(child.StandardOutput.BaseStream, 8192, bound.Token);
            var errTask = ReadBoundedTextAsync(child.StandardError.BaseStream, 8192, bound.Token);
            await child.WaitForExitAsync(bound.Token).ConfigureAwait(false);
            _ = await outTask.ConfigureAwait(false);
            string err = await errTask.ConfigureAwait(false);
            if (child.ExitCode != 0 || !File.Exists(keyPath) || !File.Exists(pubPath))
                throw new InputError("生成专用 Ed25519 密钥对失败：" + (string.IsNullOrWhiteSpace(err) ? "未知错误" : err.Trim()));
        }
        finally
        {
            if (!child.HasExited)
            {
                try { child.Kill(); } catch { }
            }
        }

        LockPrivateFileAcl(keyPath);
        LockPrivateFileAcl(pubPath);
        string pubLine = (await File.ReadAllTextAsync(pubPath, Encoding.UTF8, ct).ConfigureAwait(false)).Trim();
        if (!Ed25519PubKeyLineRx.IsMatch(pubLine))
            throw new InputError("生成的 Ed25519 公钥文件格式异常。");
        return pubLine;
    }

    static void LockPrivateFileAcl(string path)
    {
        Storage.NoLink(path);
        using var identity = WindowsIdentity.GetCurrent();
        var userSid = identity.User ?? throw new InputError("请以当前 Windows 用户启动。");
        var fileSecurity = new FileSecurity();
        fileSecurity.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (string sid in new[] { userSid.Value, "S-1-5-32-544", "S-1-5-18" })
        {
            fileSecurity.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(sid),
                FileSystemRights.FullControl,
                AccessControlType.Allow));
        }
        new FileInfo(path).SetAccessControl(fileSecurity);
        Storage.Protect(path);
    }

    static InputError MapPasswordAuthFailure(string stderr)
    {
        if (stderr.Contains("Host key verification failed", StringComparison.OrdinalIgnoreCase) ||
            stderr.Contains("HOST IDENTIFICATION HAS CHANGED", StringComparison.Ordinal))
            return new InputError("SSH 主机指纹与已核验记录不一致，已中止登录。");
        if (stderr.Contains("Permission denied", StringComparison.OrdinalIgnoreCase))
            return new InputError("SSH 密码验证失败，请核对登录用户名与密码（或确认服务器允许密码登录）。");
        if (stderr.Contains("Connection timed out", StringComparison.OrdinalIgnoreCase) ||
            stderr.Contains("Operation timed out", StringComparison.OrdinalIgnoreCase))
            return new InputError("SSH 连接超时，请检查服务器网络与防火墙。");
        if (stderr.Contains("Connection refused", StringComparison.OrdinalIgnoreCase))
            return new InputError("SSH 连接被拒绝，请检查 SSH 端口。");
        if (stderr.Contains("XZ_BOOT_ERR: SSHD_TEST_FAILED", StringComparison.Ordinal))
            return new InputError("远端 sshd 配置校验失败，已自动回滚修改，未开启公钥配置覆写。");
        return new InputError("密码引导写入公钥失败，请核对服务器账号权限与网络状态。");
    }

    static InputError MapLockFailure(string stderr)
    {
        if (stderr.Contains("XZ_LOCK_ERR: SUDO_REQUIRED", StringComparison.Ordinal))
            return new InputError("当前账号无法无交互使用 sudo，无法修改 /etc/ssh/sshd_config.d。已保留原 SSH 配置（密钥登录正常）。");
        if (stderr.Contains("XZ_LOCK_ERR: NO_SSHD_CONFIG_D", StringComparison.Ordinal))
            return new InputError("服务器缺少 /etc/ssh/sshd_config.d 目录，暂不支持自动写入独立加固文件。密钥登录已就绪，可手动关闭密码登录。");
        if (stderr.Contains("XZ_LOCK_ERR: SSHD_TEST_FAILED", StringComparison.Ordinal) ||
            stderr.Contains("XZ_LOCK_ERR: PUBKEY_NOT_EFFECTIVE", StringComparison.Ordinal) ||
            stderr.Contains("XZ_LOCK_ERR: RELOAD_FAILED", StringComparison.Ordinal))
            return new InputError("SSH 加固配置校验或重载未通过，已自动回滚原有配置，密钥登录不受影响。");
        return new InputError("关闭 SSH 密码登录未确认，已停止进一步写入。请核查服务器 sshd 状态。");
    }

    static async Task<bool> VerifyPureKeyLoginAsync(
        string host,
        int sshPort,
        string user,
        string identityPath,
        string knownHostsPath,
        Func<SshExecRequest, CancellationToken, Task<SshExecResponse>> runner,
        CancellationToken ct)
    {
        var resp = await runner(new SshExecRequest(
            Host: host,
            SshPort: sshPort,
            User: user,
            KnownHostsPath: knownHostsPath,
            IdentityPath: identityPath,
            PasswordMode: false,
            AskpassPipeName: null,
            RemoteCommand: "echo XZ_KEY_OK",
            TimeoutSeconds: 25), ct).ConfigureAwait(false);

        return resp.ExitCode == 0 &&
               resp.Stdout.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
                   .Any(line => string.Equals(line.Trim(), "XZ_KEY_OK", StringComparison.Ordinal));
    }

    internal static async Task<bool> LockSshPasswordAuthInternalAsync(
        string host,
        int sshPort,
        string user,
        string identityPath,
        string knownHostsPath,
        IProgress<string>? progress,
        Func<SshExecRequest, CancellationToken, Task<SshExecResponse>> runner,
        CancellationToken ct)
    {
        bool isRoot = string.Equals(user, "root", StringComparison.Ordinal);
        string lockCommand = WrapBase64PosixShell(BuildLockPasswordScript(isRoot));

        progress?.Report("正在写入 SSH 密码登录禁用规则并执行 sshd -t 校验…");
        var lockResp = await runner(new SshExecRequest(
            Host: host,
            SshPort: sshPort,
            User: user,
            KnownHostsPath: knownHostsPath,
            IdentityPath: identityPath,
            PasswordMode: false,
            AskpassPipeName: null,
            RemoteCommand: lockCommand,
            TimeoutSeconds: 45), ct).ConfigureAwait(false);

        bool lockOk = lockResp.ExitCode == 0 &&
                      lockResp.Stdout.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
                          .Any(line => string.Equals(line.Trim(), "XZ_LOCK_OK", StringComparison.Ordinal));
        if (!lockOk)
            throw MapLockFailure(lockResp.Stderr);

        // Mandatory SECOND pure-key verification immediately after sshd reload!
        progress?.Report("正在二次复核纯密钥登录可用性…");
        bool reVerified = await VerifyPureKeyLoginAsync(host, sshPort, user, identityPath, knownHostsPath, runner, ct).ConfigureAwait(false);
        if (!reVerified)
        {
            // Best-effort rollback if reload left key login degraded.
            try
            {
                await runner(new SshExecRequest(
                    Host: host,
                    SshPort: sshPort,
                    User: user,
                    KnownHostsPath: knownHostsPath,
                    IdentityPath: identityPath,
                    PasswordMode: false,
                    AskpassPipeName: null,
                    RemoteCommand: WrapBase64PosixShell(BuildRollbackLockScript()),
                    TimeoutSeconds: 20), ct).ConfigureAwait(false);
            }
            catch { }
            throw new InputError("关闭密码登录重载 sshd 后，二次纯密钥登录复核未通过，已尝试自动回滚 00-xingzhou-pubkey.conf。请立即通过云控制台核对 SSH 状态。");
        }

        return true;
    }

    public static Task<SshBootstrapResult> BootstrapWithPasswordAsync(
        Storage storage,
        string host,
        int sshPort,
        string user,
        SshHostFingerprint trustedHost,
        byte[] passwordUtf8,
        bool lockPasswordAuth,
        IProgress<string>? progress = null,
        CancellationToken ct = default) =>
        BootstrapWithPasswordInternalAsync(
            storage, host, sshPort, user, trustedHost, passwordUtf8, lockPasswordAuth, progress, RunRealSshAsync, ct);

    internal static async Task<SshBootstrapResult> BootstrapWithPasswordInternalAsync(
        Storage storage,
        string host,
        int sshPort,
        string user,
        SshHostFingerprint trustedHost,
        byte[] passwordUtf8,
        bool lockPasswordAuth,
        IProgress<string>? progress,
        Func<SshExecRequest, CancellationToken, Task<SshExecResponse>> runner,
        CancellationToken ct = default)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(storage);
            ArgumentNullException.ThrowIfNull(trustedHost);
            ArgumentNullException.ThrowIfNull(passwordUtf8);
            ArgumentNullException.ThrowIfNull(runner);

            string trimmedHost = (host ?? "").Trim();
            string trimmedUser = (user ?? "").Trim();
            ValidateHostAndPort(trimmedHost, sshPort);
            ValidateUser(trimmedUser);
            ValidatePasswordBytes(passwordUtf8);

            if (!string.Equals(trustedHost.Host, trimmedHost, StringComparison.Ordinal) ||
                trustedHost.SshPort != sshPort)
                throw new InputError("已核验的 SSH 主机指纹与当前目标地址或端口不一致，请重新获取指纹。");

            // Re-validate and canonicalize trustedHost.PublicKeyLine to prevent injection.
            var verifiedHost = ParseKnownHostsLine(trustedHost.PublicKeyLine, trimmedHost, sshPort);
            if (!string.Equals(verifiedHost.Sha256Fingerprint, trustedHost.Sha256Fingerprint, StringComparison.Ordinal))
                throw new InputError("SSH 主机公钥与指纹摘要不一致，已中止。");

            string sshDir = storage.SshFolder;
            Storage.Protect(sshDir);
            var (keyPath, knownHostsPath) = ManagedPaths(storage, trimmedHost, sshPort);

            // Pin trusted host key atomically inside private ssh/ directory.
            byte[] khBytes = new UTF8Encoding(false).GetBytes(verifiedHost.PublicKeyLine + "\n");
            Storage.Atomic(knownHostsPath, khBytes);
            Storage.Protect(knownHostsPath);

            // Generate (or reuse verified) dedicated passphraseless Ed25519 keypair.
            string pubKeyLine = await EnsureManagedEd25519KeypairAsync(storage, keyPath, progress, ct).ConfigureAwait(false);
            string pubKeyB64 = Convert.ToBase64String(new UTF8Encoding(false).GetBytes(pubKeyLine));

            bool isRoot = string.Equals(trimmedUser, "root", StringComparison.Ordinal);
            string installCommand = WrapBase64PosixShell(BuildInstallKeyScript(pubKeyB64, isRoot));

            // Step 1: Single password auth via one-shot ACL-protected Named Pipe SSH_ASKPASS.
            progress?.Report("正在通过一次性内存管道完成密码认证并安装公钥…");
            bool pubkeyFixed = false;
            var (pipeName, serverTask, cleanup) = StartOneShotAskpassServer(passwordUtf8, ct);
            // Zero caller's password buffer as soon as the one-shot server owns its isolated copy.
            CryptographicOperations.ZeroMemory(passwordUtf8);
            try
            {
                var step1 = await runner(new SshExecRequest(
                    Host: trimmedHost,
                    SshPort: sshPort,
                    User: trimmedUser,
                    KnownHostsPath: knownHostsPath,
                    IdentityPath: null,
                    PasswordMode: true,
                    AskpassPipeName: pipeName,
                    RemoteCommand: installCommand,
                    TimeoutSeconds: 45), ct).ConfigureAwait(false);

                string[] step1Lines = step1.Stdout.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
                bool bootOk = step1.ExitCode == 0 &&
                              step1Lines.Any(l => l.Trim() is "XZ_BOOT_OK PUBKEY_FIXED=0" or "XZ_BOOT_OK PUBKEY_FIXED=1");
                if (!bootOk)
                    throw MapPasswordAuthFailure(step1.Stderr);

                pubkeyFixed = step1Lines.Any(l => string.Equals(l.Trim(), "XZ_BOOT_OK PUBKEY_FIXED=1", StringComparison.Ordinal));
            }
            finally
            {
                cleanup.Dispose();
                try { await serverTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
            }

            // Step 2: Mandatory Pure-Key Login Verification Gate (Anti-Lockout!).
            progress?.Report("正在验证纯密钥免密登录（防锁死验证闸门）…");
            bool keyVerified = await VerifyPureKeyLoginAsync(
                trimmedHost, sshPort, trimmedUser, keyPath, knownHostsPath, runner, ct).ConfigureAwait(false);
            if (!keyVerified)
            {
                throw new InputError("公钥已写入服务器，但纯密钥免密登录验证未通过。为防止锁死服务器，已保留原密码登录设置，请检查服务器 sshd 配置与 ~/.ssh 权限。");
            }

            // Step 3: Optional SSH password lock-down ONLY after Step 2 verified pure-key login!
            bool passwordLocked = false;
            if (lockPasswordAuth)
            {
                passwordLocked = await LockSshPasswordAuthInternalAsync(
                    trimmedHost, sshPort, trimmedUser, keyPath, knownHostsPath, progress, runner, ct).ConfigureAwait(false);
            }

            string summary = passwordLocked
                ? "已完成免密 Ed25519 密钥部署、纯密钥登录验通，并安全关闭 SSH 密码登录（原始密码全程未落盘）。"
                : pubkeyFixed
                    ? "已完成免密 Ed25519 密钥部署（已自动修复 sshd PubkeyAuthentication）并通过纯密钥验通（原始密码全程未落盘）。"
                    : "已完成免密 Ed25519 密钥部署并通过纯密钥免密验通（原始密码全程未落盘）。";

            return new SshBootstrapResult(
                IdentityPath: keyPath,
                KnownHostsPath: knownHostsPath,
                HostFingerprint: verifiedHost.Sha256Fingerprint,
                PubkeyAuthFixed: pubkeyFixed,
                PasswordAuthLocked: passwordLocked,
                KeyVerified: true,
                Summary: summary);
        }
        finally
        {
            if (passwordUtf8 != null)
                CryptographicOperations.ZeroMemory(passwordUtf8);
        }
    }

    public static Task<bool> LockSshPasswordAuthAsync(
        DeployTarget target,
        IProgress<string>? progress = null,
        CancellationToken ct = default) =>
        LockSshPasswordAuthAsync(target, progress, RunRealSshAsync, ct);

    internal static async Task<bool> LockSshPasswordAuthAsync(
        DeployTarget target,
        IProgress<string>? progress,
        Func<SshExecRequest, CancellationToken, Task<SshExecResponse>> runner,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(runner);
        target.Check();

        // Mandatory anti-lockout gate: verify pure-key login BEFORE locking out passwords.
        progress?.Report("正在复核当前私钥免密登录可用性…");
        bool verified = await VerifyPureKeyLoginAsync(
            target.Host, target.SshPort, target.User, target.Identity, target.KnownHosts, runner, ct).ConfigureAwait(false);
        if (!verified)
            throw new InputError("当前 SSH 私钥免密登录验证未通过。为防止锁死服务器，已中止关闭密码登录操作。");

        return await LockSshPasswordAuthInternalAsync(
            target.Host, target.SshPort, target.User, target.Identity, target.KnownHosts, progress, runner, ct).ConfigureAwait(false);
    }
}
