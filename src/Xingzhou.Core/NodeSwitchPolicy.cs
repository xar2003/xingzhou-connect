namespace Xingzhou;

public enum NodeEditImpact
{
    None,
    MetadataOnly,
    ReconnectRequired
}

// Pure session-aware decision helpers for hot node/secondary switching and
// multi-server deployment while a tunnel is active.
public static class NodeSwitchPolicy
{
    public const string DefaultSecondaryRoleLabel = "高速常规";

    public static NodeEditImpact ClassifyEditImpact(
        Guid editedId,
        Node? existing,
        Node updated,
        Guid activePrimaryId,
        Guid? activeSecondaryId)
    {
        ArgumentNullException.ThrowIfNull(updated);
        if (activePrimaryId == Guid.Empty)
            return NodeEditImpact.None;

        bool isActive =
            editedId != Guid.Empty &&
            (editedId == activePrimaryId || (activeSecondaryId is Guid sid && sid == editedId));
        if (!isActive)
            return NodeEditImpact.None;

        if (existing == null)
            return NodeEditImpact.ReconnectRequired;

        if (TunnelConfigDiffers(existing, updated))
            return NodeEditImpact.ReconnectRequired;

        if (!string.Equals(existing.Name, updated.Name, StringComparison.Ordinal) ||
            !string.Equals(existing.ExitRoleLabel, updated.ExitRoleLabel, StringComparison.Ordinal) ||
            !string.Equals(existing.SubscriptionUri, updated.SubscriptionUri, StringComparison.Ordinal) ||
            !string.Equals(existing.SubscriptionMemberId, updated.SubscriptionMemberId, StringComparison.Ordinal) ||
            !string.Equals(existing.SubscriptionSyncedUtc, updated.SubscriptionSyncedUtc, StringComparison.Ordinal))
        {
            return NodeEditImpact.MetadataOnly;
        }

        return NodeEditImpact.None;
    }

    public static bool TunnelConfigDiffers(Node a, Node b)
    {
        ArgumentNullException.ThrowIfNull(a);
        ArgumentNullException.ThrowIfNull(b);

        if (a.Protocol != b.Protocol ||
            !string.Equals(a.Host, b.Host, StringComparison.OrdinalIgnoreCase) ||
            a.Port != b.Port ||
            !string.Equals(a.InterfaceId, b.InterfaceId, StringComparison.Ordinal) ||
            !string.Equals(a.Address, b.Address, StringComparison.Ordinal) ||
            !string.Equals(a.DNS, b.DNS, StringComparison.Ordinal) ||
            !string.Equals(a.SecondaryDNS, b.SecondaryDNS, StringComparison.Ordinal) ||
            a.MTU != b.MTU ||
            a.Keepalive != b.Keepalive ||
            !string.Equals(a.PrivateKey, b.PrivateKey, StringComparison.Ordinal) ||
            !string.Equals(a.PublicKey, b.PublicKey, StringComparison.Ordinal) ||
            !string.Equals(a.PresharedKey, b.PresharedKey, StringComparison.Ordinal) ||
            !string.Equals(a.User, b.User, StringComparison.Ordinal) ||
            !string.Equals(a.HostKey, b.HostKey, StringComparison.Ordinal) ||
            !string.Equals(a.SSHKey, b.SSHKey, StringComparison.Ordinal) ||
            a.TcpConfirmed != b.TcpConfirmed ||
            !string.Equals(a.TlsSni, b.TlsSni, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(a.TlsCertSha256, b.TlsCertSha256, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(a.TlsPskHex, b.TlsPskHex, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(a.TlsRealityPublicKey, b.TlsRealityPublicKey, StringComparison.Ordinal) ||
            !string.Equals(a.TlsRealityShortId, b.TlsRealityShortId, StringComparison.OrdinalIgnoreCase) ||
            a.TlsMinIdle != b.TlsMinIdle ||
            a.TlsMaxIdle != b.TlsMaxIdle ||
            a.TlsIdleTimeoutSec != b.TlsIdleTimeoutSec ||
            a.TlsPaddingMin != b.TlsPaddingMin ||
            a.TlsPaddingMax != b.TlsPaddingMax ||
            !string.Equals(a.TlsMinServerRev, b.TlsMinServerRev, StringComparison.Ordinal) ||
            a.SecondaryNodeId != b.SecondaryNodeId ||
            a.BackupNodeId != b.BackupNodeId ||
            a.AutoFailover != b.AutoFailover)
        {
            return true;
        }

        if (a.Parameters.Count != b.Parameters.Count)
            return true;
        foreach (var kv in a.Parameters)
        {
            if (!b.Parameters.TryGetValue(kv.Key, out var other) ||
                !string.Equals(kv.Value, other, StringComparison.Ordinal))
            {
                return true;
            }
        }
        return false;
    }

    public static bool IsHostUsedBySession(string? targetHost, Node? activePrimary, Node? activeSecondary)
    {
        string normalized = (targetHost ?? "").Trim();
        if (string.IsNullOrEmpty(normalized))
            return false;
        if (activePrimary != null &&
            string.Equals(activePrimary.Host.Trim(), normalized, StringComparison.OrdinalIgnoreCase))
            return true;
        if (activeSecondary != null &&
            string.Equals(activeSecondary.Host.Trim(), normalized, StringComparison.OrdinalIgnoreCase))
            return true;
        return false;
    }

    public static bool CanBindAsSecondary(Guid primaryId, Node? primary, Guid candidateId, Node? candidate) =>
        primaryId != Guid.Empty &&
        candidateId != Guid.Empty &&
        primaryId != candidateId &&
        primary is { Protocol: Protocol.AnyTls } &&
        candidate is { Protocol: Protocol.AnyTls };

    public static Node ApplySecondaryRoleDefault(Node secondaryNode)
    {
        ArgumentNullException.ThrowIfNull(secondaryNode);
        return string.IsNullOrWhiteSpace(secondaryNode.ExitRoleLabel)
            ? secondaryNode with { ExitRoleLabel = DefaultSecondaryRoleLabel }
            : secondaryNode;
    }
}
