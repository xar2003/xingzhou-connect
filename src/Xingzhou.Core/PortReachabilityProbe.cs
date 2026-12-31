using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace Xingzhou;

public enum PortProbeStatus
{
    TlsMatched,
    TlsFingerprintMismatch,
    TcpOpenOnly,
    PortClosedRefused,
    TimeoutBlocked,
    Error
}

public sealed record PortProbeResult(
    PortProbeStatus Status,
    string Host,
    int Port,
    int TcpMs,
    int TlsMs,
    bool UsedPhysicalUplink,
    string ServerCertPrefix,
    bool CertMatched,
    string Summary,
    string Detail);

public static class PortReachabilityProbe
{
    const SocketOptionName IpUnicastIf = (SocketOptionName)31;

    static readonly Regex ExcludedUplinkPattern = new(
        @"(?i)(xingzhou|wintun|sing-tun|wireguard|amneziawg|tokyodesk|tailscale|zerotier|openvpn|tap-windows|vpn|tunnel|\btun\d*)",
        RegexOptions.Compiled);

    static readonly Regex VirtualSwitchPattern = new(
        @"(?i)(vethernet|hyper-v|vmware|virtualbox|vbox|wsl|bluetooth)",
        RegexOptions.Compiled);

    internal static bool IsExcludedVirtualInterface(string name, string description) =>
        Adapter.IsVirtualTunnel(name, description) ||
        ExcludedUplinkPattern.IsMatch(name) ||
        ExcludedUplinkPattern.IsMatch(description);

    internal static bool TryFindPhysicalUplink(out IPAddress localIp, out int ifIndex)
    {
        localIp = IPAddress.None;
        ifIndex = 0;

        NetworkInterface[] nics;
        try { nics = NetworkInterface.GetAllNetworkInterfaces(); }
        catch (NetworkInformationException) { return false; }

        var candidates = new List<(bool IsVirtualSwitch, int Index, IPAddress Ip)>();
        foreach (var nic in nics)
        {
            if (nic.OperationalStatus != OperationalStatus.Up) continue;
            if (nic.NetworkInterfaceType is not (NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211)) continue;
            if (IsExcludedVirtualInterface(nic.Name, nic.Description)) continue;

            try
            {
                var props = nic.GetIPProperties();
                bool hasV4Gateway = props.GatewayAddresses.Any(g =>
                    g.Address.AddressFamily == AddressFamily.InterNetwork &&
                    !g.Address.Equals(IPAddress.Any));
                if (!hasV4Gateway) continue;

                int idx = props.GetIPv4Properties().Index;
                if (idx <= 0) continue;

                IPAddress? chosenIp = null;
                foreach (var uni in props.UnicastAddresses)
                {
                    var ip = uni.Address;
                    if (ip.AddressFamily != AddressFamily.InterNetwork) continue;
                    string ipStr = ip.ToString();
                    if (!Validation.IsV4(ipStr)) continue;
                    var b = ip.GetAddressBytes();
                    // Skip Xingzhou internal tunnel subnets.
                    if (b[0] == 172 && b[1] == 31 && b[2] == 254 && b[3] <= 3) continue;
                    if (b[0] == 172 && b[1] == 30 && b[2] == 255 && b[3] is >= 4 and <= 7) continue;
                    chosenIp = ip;
                    break;
                }
                if (chosenIp == null) continue;

                bool isVirtualSwitch = VirtualSwitchPattern.IsMatch(nic.Name) || VirtualSwitchPattern.IsMatch(nic.Description);
                candidates.Add((isVirtualSwitch, idx, chosenIp));
            }
            catch (NetworkInformationException) { }
            catch (PlatformNotSupportedException) { }
        }

        if (candidates.Count == 0) return false;
        var best = candidates
            .OrderBy(c => c.IsVirtualSwitch ? 1 : 0)
            .ThenBy(c => c.Index)
            .First();
        localIp = best.Ip;
        ifIndex = best.Index;
        return true;
    }

    static bool TryParseTargetV4(string? host, bool allowLoopback, out IPAddress ip, out string normalizedHost)
    {
        ip = IPAddress.None;
        normalizedHost = (host ?? "").Trim();
        if (string.IsNullOrEmpty(normalizedHost)) return false;
        if (!IPAddress.TryParse(normalizedHost, out var parsed) ||
            parsed.AddressFamily != AddressFamily.InterNetwork ||
            parsed.ToString() != normalizedHost)
            return false;

        if (!allowLoopback && !Validation.IsV4(normalizedHost))
            return false;

        ip = parsed;
        return true;
    }

    internal static bool TryNormalizeSha256Hex(string? raw, out string upperHex64)
    {
        upperHex64 = "";
        if (string.IsNullOrWhiteSpace(raw)) return false;
        var sb = new StringBuilder(64);
        foreach (char ch in raw)
        {
            if (ch is ':' or '-' or ' ' or '\t' or '\r' or '\n') continue;
            if (!char.IsAsciiHexDigit(ch)) return false;
            sb.Append(char.ToUpperInvariant(ch));
            if (sb.Length > 64) return false;
        }
        if (sb.Length != 64) return false;
        upperHex64 = sb.ToString();
        return true;
    }

    sealed class PhysicalUplinkFlag
    {
        public bool Used;
    }

    static async Task<Socket> ConnectTcpAsync(
        IPAddress targetIp,
        int port,
        bool requestPhysicalUplink,
        PhysicalUplinkFlag physicalFlag,
        CancellationToken ct)
    {
        bool shouldBindPhysical = requestPhysicalUplink && !IPAddress.IsLoopback(targetIp);
        if (shouldBindPhysical && TryFindPhysicalUplink(out var localIp, out int ifIndex))
        {
            var boundSocket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)
            {
                NoDelay = true
            };
            bool bindOk = false;
            try
            {
                boundSocket.SetSocketOption(SocketOptionLevel.IP, IpUnicastIf, IPAddress.HostToNetworkOrder(ifIndex));
                boundSocket.Bind(new IPEndPoint(localIp, 0));
                bindOk = true;
            }
            catch (SocketException)
            {
                boundSocket.Dispose();
            }

            if (bindOk)
            {
                physicalFlag.Used = true;
                try
                {
                    await boundSocket.ConnectAsync(new IPEndPoint(targetIp, port), ct).ConfigureAwait(false);
                    return boundSocket;
                }
                catch
                {
                    boundSocket.Dispose();
                    throw;
                }
            }
        }

        physicalFlag.Used = false;
        var fallbackSocket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)
        {
            NoDelay = true
        };
        try
        {
            await fallbackSocket.ConnectAsync(new IPEndPoint(targetIp, port), ct).ConfigureAwait(false);
            return fallbackSocket;
        }
        catch
        {
            fallbackSocket.Dispose();
            throw;
        }
    }

    public static Task<PortProbeResult> ProbePreDeployAsync(
        string host,
        int port,
        int timeoutMs = 4000,
        CancellationToken ct = default) =>
        ProbePreDeployAsync(host, port, timeoutMs, usePhysicalUplink: true, ct);

    internal static Task<PortProbeResult> ProbePreDeployAsync(
        string host,
        int port,
        int timeoutMs,
        bool usePhysicalUplink,
        CancellationToken ct = default) =>
        ProbePreDeployCoreAsync(host, port, timeoutMs, usePhysicalUplink, connectorOverride: null, ct);

    internal static async Task<PortProbeResult> ProbePreDeployCoreAsync(
        string host,
        int port,
        int timeoutMs,
        bool usePhysicalUplink,
        Func<IPAddress, int, CancellationToken, Task<Socket>>? connectorOverride,
        CancellationToken ct = default)
    {
        if (!TryParseTargetV4(host, allowLoopback: !usePhysicalUplink, out var targetIp, out string normalizedHost))
        {
            return new PortProbeResult(
                PortProbeStatus.Error,
                (host ?? "").Trim(),
                port,
                -1,
                -1,
                false,
                "",
                false,
                "服务器 IPv4 地址无效",
                "请填写有效的 IPv4 地址后再执行直连探测。");
        }
        if (port is < 1 or > 65535)
        {
            return new PortProbeResult(
                PortProbeStatus.Error,
                normalizedHost,
                port,
                -1,
                -1,
                false,
                "",
                false,
                "端口号无效（须在 1–65535 之间）",
                $"探测端口 {port} 超出有效范围。");
        }

        int effectiveTimeout = Math.Clamp(timeoutMs, 200, 30_000);
        var physicalFlag = new PhysicalUplinkFlag();
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(effectiveTimeout);
        var sw = Stopwatch.StartNew();

        try
        {
            using var sock = connectorOverride != null
                ? await connectorOverride(targetIp, port, limit.Token).ConfigureAwait(false)
                : await ConnectTcpAsync(targetIp, port, usePhysicalUplink, physicalFlag, limit.Token).ConfigureAwait(false);
            int tcpMs = Math.Max(0, (int)sw.ElapsedMilliseconds);
            string routeLabel = physicalFlag.Used ? "物理网卡直连" : "默认路由";
            return new PortProbeResult(
                PortProbeStatus.TcpOpenOnly,
                normalizedHost,
                port,
                tcpMs,
                -1,
                physicalFlag.Used,
                "",
                false,
                "端口当前已有服务响应",
                $"经{routeLabel}连接 {normalizedHost}:{port} 已建立（TCP {tcpMs} ms）。若尚未部署行舟，请确认该端口未被其他程序占用。");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            int elapsed = Math.Max(0, (int)sw.ElapsedMilliseconds);
            string routeLabel = physicalFlag.Used ? "物理网卡直连" : "默认路由";
            return new PortProbeResult(
                PortProbeStatus.TimeoutBlocked,
                normalizedHost,
                port,
                elapsed,
                -1,
                physicalFlag.Used,
                "",
                false,
                "本机直连该端口超时（可能未放行防火墙/安全组，或存在国内单端口阻断）",
                $"经{routeLabel}探测 {normalizedHost}:{port} 超过 {effectiveTimeout} ms 无响应。请确认云厂商安全组/防火墙已放行 TCP {port}；若已放行仍超时，可能存在国内单端口阻断，建议尝试 8443 端口或在 24 小时内更换公网 IP。");
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionRefused)
        {
            int tcpMs = Math.Max(0, (int)sw.ElapsedMilliseconds);
            string routeLabel = physicalFlag.Used ? "物理网卡直连" : "默认路由";
            return new PortProbeResult(
                PortProbeStatus.PortClosedRefused,
                normalizedHost,
                port,
                tcpMs,
                -1,
                physicalFlag.Used,
                "",
                false,
                "国内直连畅通（端口暂未监听，部署后即可连接）",
                $"经{routeLabel}探测 {normalizedHost}:{port} 收到明确 RST 响应（耗时 {tcpMs} ms），说明公网连通且安全组已放行，部署完成后即可正常使用。");
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.TimedOut)
        {
            int elapsed = Math.Max(0, (int)sw.ElapsedMilliseconds);
            string routeLabel = physicalFlag.Used ? "物理网卡直连" : "默认路由";
            return new PortProbeResult(
                PortProbeStatus.TimeoutBlocked,
                normalizedHost,
                port,
                elapsed,
                -1,
                physicalFlag.Used,
                "",
                false,
                "本机直连该端口超时（可能未放行防火墙/安全组，或存在国内单端口阻断）",
                $"经{routeLabel}探测 {normalizedHost}:{port} 超时（耗时 {elapsed} ms）。请确认云厂商安全组/防火墙已放行 TCP {port}；若已放行仍超时，建议尝试 8443 端口或在 24 小时内更换公网 IP。");
        }
        catch (SocketException ex)
        {
            int elapsed = Math.Max(0, (int)sw.ElapsedMilliseconds);
            return new PortProbeResult(
                PortProbeStatus.Error,
                normalizedHost,
                port,
                elapsed,
                -1,
                physicalFlag.Used,
                "",
                false,
                $"直连探测失败（{ex.SocketErrorCode}）",
                ex.Message);
        }
    }

    public static Task<PortProbeResult> ProbePostDeployTlsAsync(
        string host,
        int port,
        string sni,
        string expectedCertSha256,
        int timeoutMs = 5000,
        CancellationToken ct = default) =>
        ProbePostDeployTlsAsync(host, port, sni, expectedCertSha256, timeoutMs, usePhysicalUplink: true, ct);

    internal static async Task<PortProbeResult> ProbePostDeployTlsAsync(
        string host,
        int port,
        string sni,
        string expectedCertSha256,
        int timeoutMs,
        bool usePhysicalUplink,
        CancellationToken ct = default)
    {
        if (!TryParseTargetV4(host, allowLoopback: !usePhysicalUplink, out var targetIp, out string normalizedHost))
        {
            return new PortProbeResult(
                PortProbeStatus.Error,
                (host ?? "").Trim(),
                port,
                -1,
                -1,
                false,
                "",
                false,
                "服务器 IPv4 地址无效",
                "请填写有效的 IPv4 地址后再执行 TLS 实测。");
        }
        if (port is < 1 or > 65535)
        {
            return new PortProbeResult(
                PortProbeStatus.Error,
                normalizedHost,
                port,
                -1,
                -1,
                false,
                "",
                false,
                "端口号无效（须在 1–65535 之间）",
                $"探测端口 {port} 超出有效范围。");
        }

        string normalizedSni;
        try
        {
            normalizedSni = Validation.Domain(sni ?? "");
        }
        catch (InputError)
        {
            return new PortProbeResult(
                PortProbeStatus.Error,
                normalizedHost,
                port,
                -1,
                -1,
                false,
                "",
                false,
                "TLS SNI 域名格式无效",
                "请提供有效的伪装域名（SNI）用于 TLS 握手探测。");
        }

        if (!TryNormalizeSha256Hex(expectedCertSha256, out string normalizedExpectedHex))
        {
            return new PortProbeResult(
                PortProbeStatus.Error,
                normalizedHost,
                port,
                -1,
                -1,
                false,
                "",
                false,
                "预期证书 SHA-256 指纹格式无效",
                "预期证书指纹须为 64 位十六进制 SHA-256 摘要。");
        }

        int effectiveTimeout = Math.Clamp(timeoutMs, 200, 30_000);
        var physicalFlag = new PhysicalUplinkFlag();
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(effectiveTimeout);
        var sw = Stopwatch.StartNew();

        Socket? sock = null;
        int tcpMs = -1;
        try
        {
            sock = await ConnectTcpAsync(targetIp, port, usePhysicalUplink, physicalFlag, limit.Token).ConfigureAwait(false);
            tcpMs = Math.Max(0, (int)sw.ElapsedMilliseconds);

            var tlsSw = Stopwatch.StartNew();
            byte[]? leafCertRaw = null;
            using var netStream = new NetworkStream(sock, ownsSocket: false);
            using var ssl = new SslStream(netStream, leaveInnerStreamOpen: false);

            var authOptions = new SslClientAuthenticationOptions
            {
                TargetHost = normalizedSni,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                RemoteCertificateValidationCallback = (_, cert, _, _) =>
                {
                    if (cert != null)
                        leafCertRaw = cert.GetRawCertData();
                    return true;
                }
            };

            await ssl.AuthenticateAsClientAsync(authOptions, limit.Token).ConfigureAwait(false);
            int tlsMs = Math.Max(0, (int)tlsSw.ElapsedMilliseconds);

            if (leafCertRaw == null && ssl.RemoteCertificate != null)
                leafCertRaw = ssl.RemoteCertificate.GetRawCertData();

            if (leafCertRaw == null || leafCertRaw.Length == 0)
            {
                return new PortProbeResult(
                    PortProbeStatus.Error,
                    normalizedHost,
                    port,
                    tcpMs,
                    tlsMs,
                    physicalFlag.Used,
                    "",
                    false,
                    "TLS 握手完成但未收到服务端证书",
                    "远端未提供可供指纹核验的 X.509 叶子证书。");
            }

            byte[] actualHash = SHA256.HashData(leafCertRaw);
            byte[] expectedHash = Convert.FromHexString(normalizedExpectedHex);
            bool matched = CryptographicOperations.FixedTimeEquals(actualHash, expectedHash);
            string actualHex = Convert.ToHexString(actualHash);
            string certPrefix = actualHex[..16];
            string expectedPrefix = normalizedExpectedHex[..16];
            string routeLabel = physicalFlag.Used ? "物理网卡直连" : "默认路由";

            if (matched)
            {
                return new PortProbeResult(
                    PortProbeStatus.TlsMatched,
                    normalizedHost,
                    port,
                    tcpMs,
                    tlsMs,
                    physicalFlag.Used,
                    certPrefix,
                    true,
                    $"国内直连 TLS 畅通，证书指纹完全匹配（TCP {tcpMs} ms · TLS {tlsMs} ms）",
                    $"经{routeLabel}完成 {normalizedHost}:{port}（SNI: {normalizedSni}）TLS 握手，服务端证书指纹前缀 {certPrefix} 与部署记录一致。");
            }

            return new PortProbeResult(
                PortProbeStatus.TlsFingerprintMismatch,
                normalizedHost,
                port,
                tcpMs,
                tlsMs,
                physicalFlag.Used,
                certPrefix,
                false,
                $"端口可连通但证书指纹不匹配（收到 {certPrefix}…）",
                $"经{routeLabel}完成了 {normalizedHost}:{port} 的 TLS 握手（TCP {tcpMs} ms · TLS {tlsMs} ms），但服务端证书指纹前缀为 {certPrefix}，与预期 {expectedPrefix} 不一致。请检查该端口是否被其他服务占用或存在中间人劫持。");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            int elapsed = Math.Max(0, (int)sw.ElapsedMilliseconds);
            string routeLabel = physicalFlag.Used ? "物理网卡直连" : "默认路由";
            string stage = tcpMs >= 0
                ? $"TCP 已连通（{tcpMs} ms），但 TLS 握手在 {effectiveTimeout} ms 内超时"
                : $"TCP 建连在 {effectiveTimeout} ms 内超时";
            return new PortProbeResult(
                PortProbeStatus.TimeoutBlocked,
                normalizedHost,
                port,
                tcpMs >= 0 ? tcpMs : elapsed,
                -1,
                physicalFlag.Used,
                "",
                false,
                "服务端已运行，但本机直连超时（请检查安全组或排查国内 443 阻断）",
                $"经{routeLabel}实测 {normalizedHost}:{port}：{stage}。若服务端确认正在运行，请先检查云厂商安全组/防火墙是否放行 TCP {port}；若已放行仍超时，可能存在国内 443 单端口阻断，建议改用 8443 端口或在 24 小时内更换服务器公网 IP。");
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionRefused)
        {
            int elapsed = Math.Max(0, (int)sw.ElapsedMilliseconds);
            return new PortProbeResult(
                PortProbeStatus.PortClosedRefused,
                normalizedHost,
                port,
                elapsed,
                -1,
                physicalFlag.Used,
                "",
                false,
                "服务器端口未监听（连接被拒绝）",
                $"连接 {normalizedHost}:{port} 收到明确 RST 拒绝（耗时 {elapsed} ms），请确认 AnyTLS 服务已运行且监听端口配置一致。");
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.TimedOut)
        {
            int elapsed = Math.Max(0, (int)sw.ElapsedMilliseconds);
            string routeLabel = physicalFlag.Used ? "物理网卡直连" : "默认路由";
            return new PortProbeResult(
                PortProbeStatus.TimeoutBlocked,
                normalizedHost,
                port,
                elapsed,
                -1,
                physicalFlag.Used,
                "",
                false,
                "服务端已运行，但本机直连超时（请检查安全组或排查国内 443 阻断）",
                $"经{routeLabel}实测 {normalizedHost}:{port} 超时（耗时 {elapsed} ms）。请先检查云厂商安全组/防火墙是否放行 TCP {port}；若已放行仍超时，可能存在国内 443 单端口阻断，建议改用 8443 端口或在 24 小时内更换服务器公网 IP。");
        }
        catch (Exception ex) when (ex is IOException or AuthenticationException or SocketException)
        {
            int elapsed = Math.Max(0, (int)sw.ElapsedMilliseconds);
            if (ex is IOException ioEx && ioEx.InnerException is SocketException { SocketErrorCode: SocketError.TimedOut })
            {
                string routeLabel = physicalFlag.Used ? "物理网卡直连" : "默认路由";
                return new PortProbeResult(
                    PortProbeStatus.TimeoutBlocked,
                    normalizedHost,
                    port,
                    tcpMs >= 0 ? tcpMs : elapsed,
                    -1,
                    physicalFlag.Used,
                    "",
                    false,
                    "服务端已运行，但本机直连超时（请检查安全组或排查国内 443 阻断）",
                    $"经{routeLabel}实测 {normalizedHost}:{port} TLS 阶段超时。请检查云厂商安全组/防火墙放行状态，或改用 8443 端口 / 24 小时内更换公网 IP。");
            }
            return new PortProbeResult(
                PortProbeStatus.Error,
                normalizedHost,
                port,
                tcpMs >= 0 ? tcpMs : elapsed,
                -1,
                physicalFlag.Used,
                "",
                false,
                "TLS 握手失败（远端中断或该端口非 TLS 服务）",
                ex.Message);
        }
        finally
        {
            sock?.Dispose();
        }
    }

    public static Task<PortProbeResult> ProbeRealityDecoyAsync(
        string host,
        int port,
        string sni,
        int timeoutMs = 5000,
        bool preferPhysicalUplink = true,
        bool allowLoopback = false,
        CancellationToken ct = default) =>
        ProbeRealityDecoyCoreAsync(host, port, sni, timeoutMs, preferPhysicalUplink, allowLoopback, certValidatorOverride: null, ct);

    internal static async Task<PortProbeResult> ProbeRealityDecoyCoreAsync(
        string host,
        int port,
        string sni,
        int timeoutMs,
        bool preferPhysicalUplink,
        bool allowLoopback,
        Func<X509Certificate?, X509Chain?, SslPolicyErrors, bool>? certValidatorOverride,
        CancellationToken ct = default)
    {
        if (!TryParseTargetV4(host, allowLoopback: allowLoopback, out var targetIp, out string normalizedHost))
        {
            return new PortProbeResult(
                PortProbeStatus.Error,
                (host ?? "").Trim(),
                port,
                -1,
                -1,
                false,
                "",
                false,
                "服务器 IPv4 地址无效",
                "请填写有效的 IPv4 地址后再执行 REALITY 伪装实测。");
        }
        if (port is < 1 or > 65535)
        {
            return new PortProbeResult(
                PortProbeStatus.Error,
                normalizedHost,
                port,
                -1,
                -1,
                false,
                "",
                false,
                "端口号无效（须在 1–65535 之间）",
                $"探测端口 {port} 超出有效范围。");
        }

        string normalizedSni = (sni ?? "").Trim().ToLowerInvariant();
        if (!Validation.IsPublicRealitySni(normalizedSni))
        {
            return new PortProbeResult(
                PortProbeStatus.Error,
                normalizedHost,
                port,
                -1,
                -1,
                false,
                "",
                false,
                "REALITY 伪装域名无效（必须为可公开访问的真实域名，如 www.apple.com）",
                "REALITY 伪装模式不支持 .internal/.local/.localhost 等内网域名或 IPv4，请使用公开的真实 TLS 1.3 站点域名。");
        }

        int effectiveTimeout = Math.Clamp(timeoutMs, 200, 30_000);
        var physicalFlag = new PhysicalUplinkFlag();
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(effectiveTimeout);
        var sw = Stopwatch.StartNew();

        Socket? sock = null;
        int tcpMs = -1;
        try
        {
            sock = await ConnectTcpAsync(targetIp, port, preferPhysicalUplink, physicalFlag, limit.Token).ConfigureAwait(false);
            tcpMs = Math.Max(0, (int)sw.ElapsedMilliseconds);

            var tlsSw = Stopwatch.StartNew();
            byte[]? leafCertRaw = null;
            SslPolicyErrors observedErrors = SslPolicyErrors.RemoteCertificateNotAvailable;
            bool policyPassed = false;

            using var netStream = new NetworkStream(sock, ownsSocket: false);
            using var ssl = new SslStream(netStream, leaveInnerStreamOpen: false);

            var authOptions = new SslClientAuthenticationOptions
            {
                TargetHost = normalizedSni,
                EnabledSslProtocols = SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                RemoteCertificateValidationCallback = (_, cert, chain, sslErrors) =>
                {
                    if (cert != null)
                        leafCertRaw = cert.GetRawCertData();
                    observedErrors = sslErrors;
                    policyPassed = certValidatorOverride != null
                        ? certValidatorOverride(cert, chain, sslErrors)
                        : (cert != null && sslErrors == SslPolicyErrors.None);
                    return true;
                }
            };

            await ssl.AuthenticateAsClientAsync(authOptions, limit.Token).ConfigureAwait(false);
            int tlsMs = Math.Max(0, (int)tlsSw.ElapsedMilliseconds);

            if (leafCertRaw == null && ssl.RemoteCertificate != null)
                leafCertRaw = ssl.RemoteCertificate.GetRawCertData();

            if (leafCertRaw == null || leafCertRaw.Length == 0)
            {
                return new PortProbeResult(
                    PortProbeStatus.Error,
                    normalizedHost,
                    port,
                    tcpMs,
                    tlsMs,
                    physicalFlag.Used,
                    "",
                    false,
                    "TLS 1.3 握手完成但未收到服务端证书",
                    $"远端 {normalizedHost}:{port} 未返回可供校验的 X.509 叶子证书。");
            }

            string actualHex = Convert.ToHexString(SHA256.HashData(leafCertRaw));
            string certPrefix = actualHex[..16];
            string routeLabel = physicalFlag.Used ? "物理网卡直连" : "默认路由";

            if (policyPassed)
            {
                return new PortProbeResult(
                    PortProbeStatus.TlsMatched,
                    normalizedHost,
                    port,
                    tcpMs,
                    tlsMs,
                    physicalFlag.Used,
                    certPrefix,
                    true,
                    $"国内物理直连畅通 · REALITY 伪装验证通过（真实 CA 证书匹配 {normalizedSni}，TCP {tcpMs}ms · TLS {tlsMs}ms）",
                    $"经{routeLabel}对 {normalizedHost}:{port}（SNI: {normalizedSni}）发起标准 TLS 1.3 握手，服务端回落并返回受信任的真实站点 CA 证书（前缀 {certPrefix}），伪装生效。");
            }

            return new PortProbeResult(
                PortProbeStatus.TlsFingerprintMismatch,
                normalizedHost,
                port,
                tcpMs,
                tlsMs,
                physicalFlag.Used,
                certPrefix,
                false,
                $"端口可连通但 REALITY 伪装证书校验未通过（未匹配真实站点 {normalizedSni}）",
                $"经{routeLabel}完成了 {normalizedHost}:{port} 的 TLS 1.3 握手（TCP {tcpMs}ms · TLS {tlsMs}ms），但回落目标返回的证书（前缀 {certPrefix}）未通过 {normalizedSni} 的受信任公共 CA 链校验（{observedErrors}）。请确认服务端已启用 REALITY 且能正常连接 {normalizedSni}:443。");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            int elapsed = Math.Max(0, (int)sw.ElapsedMilliseconds);
            string routeLabel = physicalFlag.Used ? "物理网卡直连" : "默认路由";
            string stage = tcpMs >= 0
                ? $"TCP 已连通（{tcpMs} ms），但 TLS 1.3 握手在 {effectiveTimeout} ms 内超时"
                : $"TCP 建连在 {effectiveTimeout} ms 内超时";
            return new PortProbeResult(
                PortProbeStatus.TimeoutBlocked,
                normalizedHost,
                port,
                tcpMs >= 0 ? tcpMs : elapsed,
                -1,
                physicalFlag.Used,
                "",
                false,
                "服务端已运行，但本机直连超时（请检查安全组或排查国内 443 阻断）",
                $"经{routeLabel}实测 {normalizedHost}:{port}（REALITY 伪装 {normalizedSni}）：{stage}。请确认云厂商安全组/防火墙已放行 TCP {port}；若已放行仍超时，可能存在国内单端口阻断，建议改用 8443 端口或在 24 小时内更换公网 IP。");
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionRefused)
        {
            int elapsed = Math.Max(0, (int)sw.ElapsedMilliseconds);
            return new PortProbeResult(
                PortProbeStatus.PortClosedRefused,
                normalizedHost,
                port,
                elapsed,
                -1,
                physicalFlag.Used,
                "",
                false,
                "服务器端口未监听（连接被拒绝）",
                $"连接 {normalizedHost}:{port} 收到明确 RST 拒绝（耗时 {elapsed} ms），请确认 AnyTLS REALITY 服务已运行且监听端口一致。");
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.TimedOut)
        {
            int elapsed = Math.Max(0, (int)sw.ElapsedMilliseconds);
            string routeLabel = physicalFlag.Used ? "物理网卡直连" : "默认路由";
            return new PortProbeResult(
                PortProbeStatus.TimeoutBlocked,
                normalizedHost,
                port,
                elapsed,
                -1,
                physicalFlag.Used,
                "",
                false,
                "服务端已运行，但本机直连超时（请检查安全组或排查国内 443 阻断）",
                $"经{routeLabel}实测 {normalizedHost}:{port} 超时（耗时 {elapsed} ms）。请确认云厂商安全组/防火墙已放行 TCP {port}；若已放行仍超时，建议改用 8443 端口或在 24 小时内更换公网 IP。");
        }
        catch (Exception ex) when (ex is IOException or AuthenticationException or SocketException)
        {
            int elapsed = Math.Max(0, (int)sw.ElapsedMilliseconds);
            if (ex is IOException ioEx && ioEx.InnerException is SocketException { SocketErrorCode: SocketError.TimedOut })
            {
                string routeLabel = physicalFlag.Used ? "物理网卡直连" : "默认路由";
                return new PortProbeResult(
                    PortProbeStatus.TimeoutBlocked,
                    normalizedHost,
                    port,
                    tcpMs >= 0 ? tcpMs : elapsed,
                    -1,
                    physicalFlag.Used,
                    "",
                    false,
                    "服务端已运行，但本机直连超时（请检查安全组或排查国内 443 阻断）",
                    $"经{routeLabel}实测 {normalizedHost}:{port} REALITY TLS 1.3 阶段超时。请检查云厂商安全组/防火墙放行状态，或改用 8443 端口 / 24 小时内更换公网 IP。");
            }
            return new PortProbeResult(
                PortProbeStatus.Error,
                normalizedHost,
                port,
                tcpMs >= 0 ? tcpMs : elapsed,
                -1,
                physicalFlag.Used,
                "",
                false,
                "REALITY TLS 1.3 握手失败（远端中断或不支持 TLS 1.3）",
                ex.Message);
        }
        finally
        {
            sock?.Dispose();
        }
    }
}
