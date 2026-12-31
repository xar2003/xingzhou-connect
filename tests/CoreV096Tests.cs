using Xingzhou;

static class CoreV096Tests
{
    public static Task Verify(Action<bool, string> check, Action<Action, string> refuse)
    {
        check(XingzhouContract.ClientVersion == "0.9.7", "v096 XingzhouContract.ClientVersion == 0.9.7");
        check(DiagnosticReport.ClientVersion == "0.9.7", "v096 DiagnosticReport.ClientVersion == 0.9.7");

        var primaryId = Guid.NewGuid();
        var secondaryId = Guid.NewGuid();
        var standbyId = Guid.NewGuid();

        var primary = new Node
        {
            Name = "洛杉矶 9929",
            Protocol = Protocol.AnyTls,
            ExitRoleLabel = "住宅纯净",
            Host = "192.0.2.45",
            Port = 443,
            TlsSni = "us.example.org",
            TlsCertSha256 = new string('A', 64),
            TlsPskHex = new string('b', 64),
            TlsMinIdle = 3,
            TlsMaxIdle = 8,
            TlsIdleTimeoutSec = 90,
            TlsPaddingMin = 16,
            TlsPaddingMax = 256,
            SecondaryNodeId = secondaryId
        };
        var secondary = new Node
        {
            Name = "东京高速",
            Protocol = Protocol.AnyTls,
            ExitRoleLabel = "高速常规",
            Host = "198.51.100.88",
            Port = 443,
            TlsSni = "jp.example.org",
            TlsCertSha256 = new string('C', 64),
            TlsPskHex = new string('d', 64)
        };
        var standby = new Node
        {
            Name = "新加坡备用",
            Protocol = Protocol.AnyTls,
            Host = "203.0.113.19",
            Port = 8443,
            TlsSni = "sg.example.org",
            TlsCertSha256 = new string('E', 64),
            TlsPskHex = new string('f', 64)
        };
        var wgNode = new Node
        {
            Name = "家宽 WG",
            Protocol = Protocol.WireGuard,
            Host = "198.51.100.22",
            Port = 51820,
            Address = "10.99.0.2",
            DNS = "1.1.1.1"
        };

        // 1. Disconnected session never requires reconnect.
        check(
            NodeSwitchPolicy.ClassifyEditImpact(primaryId, primary, primary with { Port = 8443 }, Guid.Empty, null) == NodeEditImpact.None,
            "v096 disconnected edit returns None");

        // 2. Adding a new node or editing a standby node while connected never requires reconnect.
        check(
            NodeSwitchPolicy.ClassifyEditImpact(Guid.Empty, null, standby, primaryId, secondaryId) == NodeEditImpact.None,
            "v096 new node while connected returns None");
        check(
            NodeSwitchPolicy.ClassifyEditImpact(standbyId, standby, standby with { Port = 443, Host = "203.0.113.99" }, primaryId, secondaryId) == NodeEditImpact.None,
            "v096 standby node edit while connected returns None");

        // 3. Unchanged active primary/secondary returns None.
        check(
            NodeSwitchPolicy.ClassifyEditImpact(primaryId, primary, primary with { }, primaryId, secondaryId) == NodeEditImpact.None,
            "v096 unchanged primary returns None");
        check(
            NodeSwitchPolicy.ClassifyEditImpact(secondaryId, secondary, secondary with { }, primaryId, secondaryId) == NodeEditImpact.None,
            "v096 unchanged secondary returns None");

        // 4. Metadata-only edits (Name / ExitRoleLabel) on active primary or secondary are zero-drop hot updates.
        check(
            NodeSwitchPolicy.ClassifyEditImpact(primaryId, primary, primary with { Name = "洛杉矶 9929 · 双ISP" }, primaryId, secondaryId) == NodeEditImpact.MetadataOnly,
            "v096 primary rename is MetadataOnly");
        check(
            NodeSwitchPolicy.ClassifyEditImpact(primaryId, primary, primary with { ExitRoleLabel = "美西住宅" }, primaryId, secondaryId) == NodeEditImpact.MetadataOnly,
            "v096 primary role label edit is MetadataOnly");
        check(
            NodeSwitchPolicy.ClassifyEditImpact(secondaryId, secondary, secondary with { Name = "东京机房", ExitRoleLabel = "高速常规" }, primaryId, secondaryId) == NodeEditImpact.MetadataOnly,
            "v096 secondary metadata edit is MetadataOnly");
        check(
            NodeSwitchPolicy.ClassifyEditImpact(primaryId, primary, primary with { SubscriptionSyncedUtc = "2026-12-30T03:00:00Z" }, primaryId, secondaryId) == NodeEditImpact.MetadataOnly,
            "v096 subscription sync timestamp is MetadataOnly");

        // 5. Tunnel-affecting changes on active primary or active secondary require seamless reconnect.
        check(
            NodeSwitchPolicy.ClassifyEditImpact(primaryId, primary, primary with { SecondaryNodeId = standbyId }, primaryId, secondaryId) == NodeEditImpact.ReconnectRequired,
            "v096 swapping secondary exit requires reconnect");
        check(
            NodeSwitchPolicy.ClassifyEditImpact(primaryId, primary, primary with { SecondaryNodeId = null }, primaryId, secondaryId) == NodeEditImpact.ReconnectRequired,
            "v096 disabling dual-exit requires reconnect");
        check(
            NodeSwitchPolicy.ClassifyEditImpact(primaryId, primary, primary with { Port = 8443 }, primaryId, secondaryId) == NodeEditImpact.ReconnectRequired,
            "v096 primary port change requires reconnect");
        check(
            NodeSwitchPolicy.ClassifyEditImpact(primaryId, primary, primary with { TlsMinIdle = 4 }, primaryId, secondaryId) == NodeEditImpact.ReconnectRequired,
            "v096 primary pool tuning change requires reconnect");
        check(
            NodeSwitchPolicy.ClassifyEditImpact(primaryId, primary, primary with { InterfaceId = "nic-2" }, primaryId, secondaryId) == NodeEditImpact.ReconnectRequired,
            "v096 primary uplink change requires reconnect");
        check(
            NodeSwitchPolicy.ClassifyEditImpact(primaryId, primary, primary with { BackupNodeId = standbyId, AutoFailover = true }, primaryId, secondaryId) == NodeEditImpact.ReconnectRequired,
            "v096 primary backup change requires reconnect");
        check(
            NodeSwitchPolicy.ClassifyEditImpact(secondaryId, secondary, secondary with { Host = "198.51.100.99" }, primaryId, secondaryId) == NodeEditImpact.ReconnectRequired,
            "v096 active secondary host change requires reconnect");
        check(
            NodeSwitchPolicy.ClassifyEditImpact(secondaryId, secondary, secondary with { TlsPskHex = new string('1', 64) }, primaryId, secondaryId) == NodeEditImpact.ReconnectRequired,
            "v096 active secondary PSK change requires reconnect");
        check(
            NodeSwitchPolicy.ClassifyEditImpact(primaryId, null, primary, primaryId, secondaryId) == NodeEditImpact.ReconnectRequired,
            "v096 null existing on active primary conservatively requires reconnect");

        // 6. AWG Parameters dictionary diff detection.
        var awgA = wgNode with { Protocol = Protocol.AmneziaWG, Parameters = new Dictionary<string, string> { ["jc"] = "4", ["jmin"] = "40" } };
        var awgSame = wgNode with { Protocol = Protocol.AmneziaWG, Parameters = new Dictionary<string, string> { ["jmin"] = "40", ["jc"] = "4" } };
        var awgDiff = wgNode with { Protocol = Protocol.AmneziaWG, Parameters = new Dictionary<string, string> { ["jc"] = "5", ["jmin"] = "40" } };
        check(!NodeSwitchPolicy.TunnelConfigDiffers(awgA, awgSame), "v096 AWG equal parameters in different key order do not differ");
        check(NodeSwitchPolicy.TunnelConfigDiffers(awgA, awgDiff), "v096 AWG modified parameter triggers diff");

        // 7. IsHostUsedBySession cleanly separates Server #2 from active primary/secondary hosts.
        check(NodeSwitchPolicy.IsHostUsedBySession("192.0.2.45", primary, secondary), "v096 matches active primary host");
        check(NodeSwitchPolicy.IsHostUsedBySession("  198.51.100.88 ", primary, secondary), "v096 matches active secondary host with whitespace");
        check(!NodeSwitchPolicy.IsHostUsedBySession("203.0.113.19", primary, secondary), "v096 Server #2 host is NOT used by active session");
        check(!NodeSwitchPolicy.IsHostUsedBySession("", primary, secondary), "v096 empty host is not used");
        check(!NodeSwitchPolicy.IsHostUsedBySession("192.0.2.45", null, null), "v096 disconnected session uses no host");

        // 8. CanBindAsSecondary and ApplySecondaryRoleDefault.
        check(NodeSwitchPolicy.CanBindAsSecondary(primaryId, primary, standbyId, standby), "v096 distinct AnyTLS nodes can bind as secondary");
        check(!NodeSwitchPolicy.CanBindAsSecondary(primaryId, primary, primaryId, primary), "v096 self-bind rejected");
        check(!NodeSwitchPolicy.CanBindAsSecondary(primaryId, primary, standbyId, wgNode), "v096 WG candidate rejected as AnyTLS secondary");
        check(!NodeSwitchPolicy.CanBindAsSecondary(primaryId, wgNode, standbyId, standby), "v096 WG primary rejected for AnyTLS dual-exit");

        var defaulted = NodeSwitchPolicy.ApplySecondaryRoleDefault(standby);
        check(defaulted.ExitRoleLabel == NodeSwitchPolicy.DefaultSecondaryRoleLabel, "v096 blank secondary role gets 高速常规 default");
        var preserved = NodeSwitchPolicy.ApplySecondaryRoleDefault(standby with { ExitRoleLabel = "东京直连" });
        check(preserved.ExitRoleLabel == "东京直连", "v096 existing secondary role preserved");

        return Task.CompletedTask;
    }
}
