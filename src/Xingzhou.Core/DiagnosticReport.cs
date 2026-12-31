namespace Xingzhou;

// Mullvad-style local-preview redacted diagnostic report.
// Contains client version (0.9.7), 3-state server compat, transport/failover/dual-exit state,
// rule COUNTS ONLY, layered telemetry (BBR/RTT/cwnd/retrans%/AWG/secondary TLS), and sanitized
// HealthJournal entries.
// ZERO domains, ZERO exe paths, ZERO IPs, ZERO keys/64-hex secrets, ZERO usernames.
public static class DiagnosticReport
{
    public const string ClientVersion = XingzhouContract.ClientVersion;

    static readonly Regex UserPathRx = new(@"[A-Za-z]:[\\/]Users[\\/][^\s""'<>|]+", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly Regex AnyWinPathRx = new(@"[A-Za-z]:\\[^\s""'<>|]{2,}", RegexOptions.Compiled);
    static readonly Regex PemKeyRx = new(@"-----BEGIN[\s\S]*?(?:-----END[^\r\n]*-----|$)", RegexOptions.Compiled);
    static readonly Regex Hex64Rx = new(@"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])", RegexOptions.Compiled);
    static readonly Regex Base64KeyRx = new(@"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])", RegexOptions.Compiled);
    static readonly Regex UrlRx = new(@"https?://\S+", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly Regex XingzhouUriRx = new(@"xingzhou://\S+", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly Regex Ipv4Rx = new(@"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b", RegexOptions.Compiled);
    static readonly Regex ExeNameRx = new(@"\b[A-Za-z0-9._-]{1,120}\.exe\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static string Sanitize(string? input)
    {
        if (string.IsNullOrEmpty(input)) return "";
        string s = input;
        s = PemKeyRx.Replace(s, "[REDACTED_KEY]");
        s = UserPathRx.Replace(s, "[REDACTED_PATH]");
        s = AnyWinPathRx.Replace(s, "[REDACTED_PATH]");
        s = UrlRx.Replace(s, "[REDACTED_URL]");
        s = XingzhouUriRx.Replace(s, "[REDACTED_URL]");
        s = Hex64Rx.Replace(s, "[REDACTED_HEX64]");
        s = Base64KeyRx.Replace(s, "[REDACTED_KEY]");
        s = Ipv4Rx.Replace(s, "[REDACTED_IP]");
        s = ExeNameRx.Replace(s, "[REDACTED_EXE]");
        string user = Environment.UserName;
        if (!string.IsNullOrWhiteSpace(user) && user.Length >= 4)
            s = Regex.Replace(s, Regex.Escape(user), "[REDACTED_USER]", RegexOptions.IgnoreCase);
        return s.Replace("\r", "").Trim();
    }

    public static void AssertRedacted(
        string report,
        Node? primary = null,
        Node? backup = null,
        IEnumerable<string>? extraForbidden = null,
        Node? secondary = null)
    {
        ArgumentNullException.ThrowIfNull(report);
        if (UserPathRx.IsMatch(report) || AnyWinPathRx.IsMatch(report))
            throw new InvalidOperationException("Diagnostic report contains an unredacted path.");
        if (report.Contains("-----BEGIN", StringComparison.Ordinal))
            throw new InvalidOperationException("Diagnostic report contains a private key marker.");
        if (Hex64Rx.IsMatch(report))
            throw new InvalidOperationException("Diagnostic report contains a 64-hex secret or digest.");
        if (Base64KeyRx.IsMatch(report))
            throw new InvalidOperationException("Diagnostic report contains a base64 key.");
        if (Ipv4Rx.IsMatch(report))
            throw new InvalidOperationException("Diagnostic report contains an IPv4 address.");
        if (ExeNameRx.IsMatch(report))
            throw new InvalidOperationException("Diagnostic report contains an executable name.");
        if (UrlRx.IsMatch(report) || XingzhouUriRx.IsMatch(report))
            throw new InvalidOperationException("Diagnostic report contains a URL.");
        if (report.Contains("psk_hex", StringComparison.OrdinalIgnoreCase) ||
            report.Contains("private_key", StringComparison.OrdinalIgnoreCase) ||
            report.Contains("PrivateKey", StringComparison.OrdinalIgnoreCase) ||
            report.Contains("TlsPskHex", StringComparison.OrdinalIgnoreCase) ||
            report.Contains("reality_public_key", StringComparison.OrdinalIgnoreCase) ||
            report.Contains("reality_private_key", StringComparison.OrdinalIgnoreCase) ||
            report.Contains("reality_short_id", StringComparison.OrdinalIgnoreCase) ||
            report.Contains("TlsRealityPublicKey", StringComparison.OrdinalIgnoreCase) ||
            report.Contains("TlsRealityShortId", StringComparison.OrdinalIgnoreCase) ||
            report.Contains("SSHKey", StringComparison.OrdinalIgnoreCase) ||
            report.Contains("SubscriptionUri", StringComparison.OrdinalIgnoreCase) ||
            report.Contains("sub_uri", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Diagnostic report contains a secret field name.");

        string user = Environment.UserName;
        if (!string.IsNullOrWhiteSpace(user) && user.Length >= 4 &&
            report.Contains(user, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Diagnostic report contains current username.");

        foreach (var node in new[] { primary, backup, secondary })
        {
            if (node == null) continue;
            CheckNoLeak(report, node.Host, "node host");
            CheckNoLeak(report, node.Address, "node tunnel address");
            CheckNoLeak(report, node.DNS, "node DNS");
            CheckNoLeak(report, node.SecondaryDNS, "node secondary DNS");
            CheckNoLeak(report, node.PrivateKey, "private key");
            CheckNoLeak(report, node.PublicKey, "public key");
            CheckNoLeak(report, node.PresharedKey, "preshared key");
            CheckNoLeak(report, node.SSHKey, "SSH key");
            CheckNoLeak(report, node.HostKey, "SSH host key");
            CheckNoLeak(report, node.TlsSni, "TLS SNI");
            CheckNoLeak(report, node.TlsCertSha256, "TLS cert digest");
            CheckNoLeak(report, node.TlsPskHex, "TLS PSK");
            CheckNoLeak(report, node.TlsRealityPublicKey, "REALITY public key");
            CheckNoLeakRealityShortId(report, node.TlsRealityShortId);
            CheckNoLeak(report, node.SubscriptionUri, "subscription URI");
            CheckNoLeak(report, node.SubscriptionMemberId, "subscription member ID");
            if (!string.IsNullOrWhiteSpace(node.User) && node.User.Length >= 3)
                CheckNoLeak(report, node.User, "SSH username");
            foreach (var app in node.Apps)
                CheckNoLeak(report, app.Match, "app rule");
            foreach (var site in node.Sites)
                CheckNoLeak(report, site.Match, "site rule domain");
        }

        if (extraForbidden != null)
        {
            foreach (string token in extraForbidden)
                CheckNoLeak(report, token, "forbidden token");
        }
    }

    static void CheckNoLeak(string report, string? secret, string label)
    {
        if (!string.IsNullOrWhiteSpace(secret) && report.Contains(secret, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"Diagnostic report leaked {label}.");
    }

    static void CheckNoLeakRealityShortId(string report, string? shortId)
    {
        if (string.IsNullOrWhiteSpace(shortId)) return;
        string trimmed = shortId.Trim();
        if (trimmed.Length >= 8)
        {
            if (report.Contains(trimmed, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Diagnostic report leaked REALITY short ID.");
            return;
        }
        if (trimmed.Length >= 4 && trimmed.Any(static c => c is (>= 'a' and <= 'f') or (>= 'A' and <= 'F')))
        {
            if (Regex.IsMatch(report, @"(?<![0-9a-fA-F])" + Regex.Escape(trimmed) + @"(?![0-9a-fA-F])", RegexOptions.IgnoreCase))
                throw new InvalidOperationException("Diagnostic report leaked REALITY short ID.");
        }
    }

    static string FormatTransportLabel(Node node) => node.Protocol switch
    {
        Protocol.AnyTls => node.IsReality ? "AnyTLS · REALITY" : "AnyTLS · Pin-TLS",
        _ => node.Protocol.ToString()
    };

    static string FormatBytes(long bytes)
    {
        if (bytes < 0) return "0 B";
        string[] units = ["B", "KiB", "MiB", "GiB", "TiB"];
        double value = bytes;
        int idx = 0;
        while (value >= 1024.0 && idx < units.Length - 1)
        {
            value /= 1024.0;
            idx++;
        }
        return idx == 0
            ? FormattableString.Invariant($"{bytes} B")
            : FormattableString.Invariant($"{value:F1} {units[idx]}");
    }

    static string SanitizeRoleLabel(string label, params Node?[] nodes)
    {
        string s = Sanitize(label);
        foreach (var n in nodes)
        {
            if (n == null) continue;
            if (!string.IsNullOrWhiteSpace(n.TlsSni) && s.Contains(n.TlsSni, StringComparison.OrdinalIgnoreCase))
                return "[REDACTED_LABEL]";
            if (!string.IsNullOrWhiteSpace(n.Host) && s.Contains(n.Host, StringComparison.OrdinalIgnoreCase))
                return "[REDACTED_LABEL]";
            if (!string.IsNullOrWhiteSpace(n.TlsRealityPublicKey) && s.Contains(n.TlsRealityPublicKey, StringComparison.OrdinalIgnoreCase))
                return "[REDACTED_LABEL]";
            if (!string.IsNullOrWhiteSpace(n.TlsRealityShortId) && n.TlsRealityShortId.Length >= 4 &&
                s.Contains(n.TlsRealityShortId, StringComparison.OrdinalIgnoreCase))
                return "[REDACTED_LABEL]";
        }
        return s;
    }

    public static string BuildRedactedReport(
        Node? primary,
        Node? backup = null,
        SessionSnapshot? snapshot = null,
        TelemetryView? telemetry = null,
        HealthJournal? journal = null,
        Node? secondary = null)
    {
        var effectiveTelem = telemetry ?? snapshot?.Telemetry;
        var snap = effectiveTelem?.Snapshot;
        string minServerRev = !string.IsNullOrWhiteSpace(primary?.TlsMinServerRev)
            ? primary.TlsMinServerRev
            : XingzhouContract.DefaultMinServerRev;
        ServerCompatState compat = effectiveTelem?.CompatState is { } c && c != ServerCompatState.Unverified
            ? c
            : XingzhouContract.EvaluateServerCompat(snap?.Tls?.ServerRev, minServerRev);

        var sb = new StringBuilder(2048);
        sb.AppendLine("# 行舟 Connect 脱敏诊断报告");
        sb.AppendLine();
        sb.AppendLine($"- 生成时间：{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz}");
        sb.AppendLine($"- 客户端版本：{ClientVersion}");
        sb.AppendLine($"- 契约架构：{XingzhouContract.Schema}");
        sb.AppendLine($"- 最低服务端版本要求：{Sanitize(minServerRev)}");
        sb.AppendLine();

        sb.AppendLine("## 1. 服务端版本核对（三态）");
        sb.AppendLine($"- 核对状态：{compat}（{XingzhouContract.CompatLabel(compat)}；Unverified 绝不触发卸载或重装）");
        sb.AppendLine($"- 服务端上报版本：{(string.IsNullOrWhiteSpace(snap?.Tls?.ServerRev) ? "未上报" : Sanitize(snap.Tls.ServerRev))}");
        sb.AppendLine();

        sb.AppendLine("## 2. 传输协议与容灾状态（不含节点地址或密钥）");
        if (primary == null)
        {
            sb.AppendLine("- 主节点：未选择");
        }
        else
        {
            string primaryRole = SanitizeRoleLabel(primary.PrimaryExitLabel, primary, backup, secondary);
            string tlsPool = primary.Protocol == Protocol.AnyTls
                ? FormattableString.Invariant($"，空闲池 {primary.TlsMinIdle}-{primary.TlsMaxIdle}，超时 {primary.TlsIdleTimeoutSec}s，填充 {primary.TlsPaddingMin}-{primary.TlsPaddingMax}B")
                : "";
            sb.AppendLine($"- 主节点协议：{FormatTransportLabel(primary)}（mode={primary.Mode}，角色={primaryRole}{tlsPool}）");
            sb.AppendLine(backup == null
                ? "- 备用节点：未配置"
                : $"- 备用节点协议：{FormatTransportLabel(backup)}（mode={backup.Mode}，自动容灾={(primary.AutoFailover ? "开启" : "关闭")}）");
        }
        if (secondary != null || snap?.SecondaryTls?.Configured == true)
        {
            string secRole = SanitizeRoleLabel(Node.SecondaryExitLabelOf(secondary), primary, backup, secondary);
            string secTransport = secondary != null ? FormatTransportLabel(secondary) : Protocol.AnyTls.ToString();
            string secMode = secondary?.Mode ?? "tls";
            string secPool = secondary?.Protocol == Protocol.AnyTls
                ? FormattableString.Invariant($"，空闲池 {secondary.TlsMinIdle}-{secondary.TlsMaxIdle}，超时 {secondary.TlsIdleTimeoutSec}s，填充 {secondary.TlsPaddingMin}-{secondary.TlsPaddingMax}B")
                : "";
            string secRuntime = snap?.SecondaryTls is { Configured: true } st2Sec
                ? FormattableString.Invariant($"，状态={(string.IsNullOrWhiteSpace(snap.SecondaryHealth) ? (st2Sec.Ready ? "READY" : "UNREADY") : Sanitize(snap.SecondaryHealth))}，RTT={(snap.SecondaryLatencyMs is >= 0 ? snap.SecondaryLatencyMs.Value.ToString(CultureInfo.InvariantCulture) + "ms" : FormattableString.Invariant($"{st2Sec.LastRttMs:F1}ms"))}")
                : "";
            sb.AppendLine($"- 副出口协议（双出口并行）：{secTransport}（mode={secMode}，角色={secRole}{secPool}{secRuntime}）");
        }
        else if (primary != null)
        {
            sb.AppendLine(primary.SecondaryNodeId.HasValue
                ? "- 副出口（双出口并行）：已配置"
                : "- 副出口（双出口并行）：未配置");
        }
        if (snapshot == null)
        {
            sb.AppendLine("- 会话状态：未连接");
        }
        else
        {
            sb.AppendLine($"- 当前状态：{Sanitize(snapshot.State)}    已连接：{snapshot.Connected}    通道：{Sanitize(snapshot.Lane)}    模式：{Sanitize(snapshot.Mode)}");
            sb.AppendLine($"- 探测延迟：{(snapshot.LatencyMs >= 0 ? snapshot.LatencyMs.ToString(CultureInfo.InvariantCulture) + " ms" : "-")}    可切换通道：{snapshot.CanSwitchLane}    意外中断：{snapshot.UnexpectedDrop}");
        }
        sb.AppendLine();

        sb.AppendLine("## 3. 分流规则计数（已脱敏，不含域名或程序路径）");
        if (primary == null)
        {
            sb.AppendLine("- 规则状态：无活动配置");
        }
        else
        {
            int appProxy = primary.Apps.Count(a => a.Via == "proxy");
            int appSecondary = primary.Apps.Count(a => a.Via == "secondary");
            int appDirect = primary.Apps.Count(a => a.Via == "direct");
            int appDeny = primary.Apps.Count(a => a.Via == "deny");
            int appWeb = primary.Apps.Count(a => a.Via == "web");
            int siteProxy = primary.Sites.Count(s => s.Via == "proxy");
            int siteSecondary = primary.Sites.Count(s => s.Via == "secondary");
            int siteDirect = primary.Sites.Count(s => s.Via == "direct");
            int siteDeny = primary.Sites.Count(s => s.Via == "deny");
            sb.AppendLine($"- 会话默认出口：{Sanitize(primary.Default)}    浏览器新网站询问：{(primary.AskBrowser ? "开启" : "关闭")}");
            sb.AppendLine($"- 应用规则总数：{primary.Apps.Length}（proxy={appProxy}, secondary={appSecondary}, direct={appDirect}, deny={appDeny}, web={appWeb}）");
            sb.AppendLine($"- 网站规则总数：{primary.Sites.Length}（proxy={siteProxy}, secondary={siteSecondary}, direct={siteDirect}, deny={siteDeny}）");
        }
        sb.AppendLine();

        sb.AppendLine("## 4. 端云分层遥测（不含连接域名 / SNI / IP / 进程名）");
        if (effectiveTelem is { Available: true } && snap != null)
        {
            sb.AppendLine($"- 遥测状态：可用（最近采样：{Sanitize(effectiveTelem.LastSuccessAt)}，内核运行：{snap.UptimeS}s）");
            sb.AppendLine($"- 连接统计：活跃 {snap.ActiveConns}    已关闭 {snap.ClosedConns}    累计上行 {FormatBytes(snap.TotalUpBytes)}    累计下行 {FormatBytes(snap.TotalDownBytes)}");
            if (snap.Tls is { } st)
            {
                sb.AppendLine(FormattableString.Invariant($"- 端侧 TLS 会话池：Configured={st.Configured}，Ready={st.Ready}，ActiveStreams={st.ActiveStreams}，IdleSessions={st.IdleSessions}，PoolHits={st.PoolHits}，PoolOpens={st.PoolOpens}，LastRTT={st.LastRttMs:F1}ms"));
                sb.AppendLine(FormattableString.Invariant($"- 云侧内核 BBR/TCP：ServerTelemOk={st.ServerTelemOk}，CC={(string.IsNullOrEmpty(st.SrvCc) ? "—" : Sanitize(st.SrvCc))}，RTT={st.SrvRttMs:F1}ms，minRTT={st.SrvMinRttMs:F1}ms，cwnd={st.SrvCwnd}，Retrans={st.SrvRetransPct:F1}%"));
                sb.AppendLine(FormattableString.Invariant($"- 云侧主机与队列：CPU={st.SrvCpuBusy:F1}%（steal {st.SrvCpuSteal:F1}%），fq_dropped={st.SrvFqDropped}，rmem_max={st.SrvRmemMax}，wmem_max={st.SrvWmemMax}"));
            }
            if (snap.SecondaryTls is { Configured: true } st2)
            {
                string secRole = SanitizeRoleLabel(Node.SecondaryExitLabelOf(secondary), primary, backup, secondary);
                string secHealth = string.IsNullOrWhiteSpace(snap.SecondaryHealth)
                    ? (st2.Ready ? "READY" : "UNREADY")
                    : Sanitize(snap.SecondaryHealth);
                string secLat = snap.SecondaryLatencyMs is >= 0
                    ? FormattableString.Invariant($"{snap.SecondaryLatencyMs.Value}ms")
                    : "—";
                sb.AppendLine(FormattableString.Invariant($"- 副出口 TLS 会话池（角色={secRole}，状态={secHealth}，探测延迟={secLat}）：Configured={st2.Configured}，Ready={st2.Ready}，ActiveStreams={st2.ActiveStreams}，IdleSessions={st2.IdleSessions}，PoolHits={st2.PoolHits}，PoolOpens={st2.PoolOpens}，LastRTT={st2.LastRttMs:F1}ms"));
                sb.AppendLine(FormattableString.Invariant($"- 副出口云侧 BBR/TCP：ServerTelemOk={st2.ServerTelemOk}，CC={(string.IsNullOrEmpty(st2.SrvCc) ? "—" : Sanitize(st2.SrvCc))}，RTT={st2.SrvRttMs:F1}ms，minRTT={st2.SrvMinRttMs:F1}ms，cwnd={st2.SrvCwnd}，Retrans={st2.SrvRetransPct:F1}%"));
                sb.AppendLine(FormattableString.Invariant($"- 副出口云侧主机与队列：CPU={st2.SrvCpuBusy:F1}%（steal {st2.SrvCpuSteal:F1}%），fq_dropped={st2.SrvFqDropped}，rmem_max={st2.SrvRmemMax}，wmem_max={st2.SrvWmemMax}"));
            }
            if (snap.Awg is { } sa)
            {
                sb.AppendLine(FormattableString.Invariant($"- AWG / FEC / Batch：Active={sa.Active}，FecMode={(string.IsNullOrEmpty(sa.FecMode) ? "—" : Sanitize(sa.FecMode))}，curM={sa.CurM}，Loss(local/remote)={sa.LocalLossTenths / 10.0:F1}%/{sa.RemoteLossTenths / 10.0:F1}%，Recovered={sa.Recovered}，outChDrops={sa.OutChDrops}，UdpBatch={(string.IsNullOrEmpty(sa.UdpBatchMode) ? "—" : Sanitize(sa.UdpBatchMode))}，Buf(rcv/snd)={sa.ActualRcvBuf}/{sa.ActualSndBuf}"));
            }
        }
        else
        {
            string reason = string.IsNullOrWhiteSpace(effectiveTelem?.UnavailableReason)
                ? "当前未处于活动会话或遥测通道未连接"
                : Sanitize(effectiveTelem.UnavailableReason);
            sb.AppendLine($"- 遥测状态：遥测暂不可用（不影响代理与容灾）— {reason}");
        }
        sb.AppendLine();

        sb.AppendLine("## 5. 最近脱敏健康日志（封闭白名单）");
        var entries = journal?.ReadRecentEntries(40) ?? [];
        if (entries.Length == 0)
        {
            sb.AppendLine("- 暂无健康日志记录");
        }
        else
        {
            foreach (var e in entries)
            {
                string ms = e.Ms >= 0 ? e.Ms.ToString(CultureInfo.InvariantCulture) + "ms" : "-";
                string note = string.IsNullOrEmpty(e.Note) ? "" : " | " + e.Note;
                sb.AppendLine($"- {e.Ts} | {e.Kind} | {e.Lane} | {e.Mode} | {e.State} | {ms}{note}");
            }
        }

        string report = sb.ToString();
        AssertRedacted(report, primary, backup, secondary: secondary);
        return report;
    }
}
