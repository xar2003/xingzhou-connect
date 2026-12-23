using System.Buffers.Binary;
namespace Xingzhou;

// Linked exclusively into the two lab projects. All table operations are reads.
public static class LabGuard
{
    public static string Stage {get;set;} = "OPEN";
    public static string ClientFailure {get;set;} = "";
    public static string Cause(Exception e)=>e.GetType().Name+"_"+e.HResult.ToString("X8")+
        (e is System.ComponentModel.Win32Exception we ? "_"+we.NativeErrorCode : "");
#if XZ_LAN_LAB
    public const string Scope = "lan", Tun = "XZ-Lab-Only", Source = "192.0.2.249", Resolver = "192.0.2.250";
#else
    public const string Scope = "offline", Tun = "XingzhouConnect", Source = "172.31.254.1", Resolver = "172.31.254.2";
#endif
    [DllImport("iphlpapi.dll")] static extern uint GetBestInterface(uint dest, out uint index);
    [DllImport("user32.dll")] static extern int GetSystemMetrics(int index);
    [DllImport("cfgmgr32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern uint CM_Locate_DevNodeW(out uint node,string instance,uint flags);
    public static string LastRemoval {get; private set;} ="";
    public static bool Removed(out bool history)
    {
        history=false;
        LastRemoval="no_interface";
        foreach(var nic in NetworkInterface.GetAllNetworkInterfaces().Where(n=>n.Name.Equals(Tun,StringComparison.OrdinalIgnoreCase)))
        {
            LastRemoval=nic.OperationalStatus.ToString();
            if(!nic.Description.StartsWith("sing-tun Tunnel",StringComparison.OrdinalIgnoreCase) || !Guid.TryParse(nic.Id,out var id))return false;
            var p=nic.GetIPProperties();
            uint cm=CM_Locate_DevNodeW(out _,@"SWD\Wintun\"+id.ToString("B"),0);
            LastRemoval+=$"_PNP{cm}_IP{p.UnicastAddresses.Count}_GW{p.GatewayAddresses.Count}_DNS{p.DnsAddresses.Count}";
            if(nic.OperationalStatus is not (OperationalStatus.Unknown or OperationalStatus.Down or OperationalStatus.NotPresent)
                ||p.UnicastAddresses.Count!=0||p.GatewayAddresses.Count!=0||p.DnsAddresses.Count!=0||cm!=0x0d)return false;
            history=true;
        }
        return true;
    }
    [DllImport("iphlpapi.dll")] static extern uint GetIpForwardTable(IntPtr table, ref int size, bool order);
    static uint Host(string ip) => BinaryPrimitives.ReadUInt32BigEndian(IPAddress.Parse(ip).GetAddressBytes());
    static uint Raw(string ip) => BitConverter.ToUInt32(IPAddress.Parse(ip).GetAddressBytes());
    public static int Route(string dest) => GetBestInterface(Raw(dest), out uint i) == 0 ? (int)i : -1;
    public static NetworkInterface[] Up() => NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up).ToArray();
    public static NetworkInterface? Lab() => Up().SingleOrDefault(n => n.Name.Equals(Tun, StringComparison.OrdinalIgnoreCase));
    public static int Index(NetworkInterface n) => n.GetIPProperties().GetIPv4Properties().Index;
    public static string? NIC(int i) => Up().FirstOrDefault(n => n.Supports(NetworkInterfaceComponent.IPv4) && Index(n)==i)?.Id;
    static bool Private(string ip)
    {
        var b = IPAddress.Parse(ip).GetAddressBytes();
        return b.Length == 4 && (b[0] == 10 || b[0] == 192 && b[1] == 168 || b[0] == 172 && b[1] is >= 16 and <= 31);
    }
    public static Adapter OnLink(Node n)
    {
        if (!Private(n.Host) || n.Port < 1024 || n.Address != "10.99.0.2" || n.DNS != "1.1.1.1" || n.Mode == "tcp")
            throw new InputError("需要本轮专用的局域网测试配置。");
        var picks = (from nic in Up()
            where nic.NetworkInterfaceType == NetworkInterfaceType.Ethernet && !nic.Name.Equals(Tun,StringComparison.OrdinalIgnoreCase)
            let props=nic.GetIPProperties()
            where !props.GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork)
            from a in props.UnicastAddresses
            let ip=a.Address.ToString()
            where a.Address.AddressFamily == AddressFamily.InterNetwork && Private(ip) && ip!=n.Host && a.PrefixLength is >= 8 and <= 30
            let mask=Host(a.IPv4Mask.ToString())
            where (Host(n.Host) & mask) == (Host(ip) & mask) && Index(nic) == Route(n.Host)
            select new Adapter(nic.Name,ip,Index(nic),nic.Id)).ToArray();
        if (picks.Length!=1 || n.InterfaceId!="" && n.InterfaceId!=picks[0].Id+"|"+picks[0].Source)
            throw new InputError("测试网卡或局域网路径已变化。");
        return picks[0];
    }
    public static Adapter Outgoing()
    {
        var choices = Adapter.List();
        int best = Route("1.1.1.1");
        return Adapter.Pick("", choices.Where(a=>a.Index==best).ToArray());
    }
    // Windows MIB_IPFORWARDROW has 14 DWORD fields. Never serialize the
    // addresses, adapter identifiers or DNS server list to a report.
    public readonly record struct Row(uint Dest, uint Mask, uint Via, int Adapter, int Metric);
    public static Row[] Routes()
    {
        int size = 0;
        if (GetIpForwardTable(IntPtr.Zero,ref size,false)!=122 || size<4 || size>16*1024*1024) throw new IOException("Route table size");
        for (int retry=0;retry<3;++retry)
        {
            int len=size;
            if (len<4 || len>16*1024*1024) break;
            var mem=Marshal.AllocHGlobal(len);
            try {
                uint rc = GetIpForwardTable(mem,ref size,false);
                if (rc==122) continue;
                if (rc!=0) break;
                int count=Marshal.ReadInt32(mem);
                if(count<0 || count>(len-4)/56) break;
                var rows=new Row[count];
                for(int i=0;i<count;i++)
                {
                    int offset=4+56*i;
                    uint Ip(int j)=>BinaryPrimitives.ReverseEndianness((uint)Marshal.ReadInt32(mem,offset+4*j));
                    rows[i]=new Row(Ip(0),Ip(1),Ip(3),Marshal.ReadInt32(mem,offset+16),Marshal.ReadInt32(mem,offset+36));
                }
                return rows;
            } finally {Marshal.FreeHGlobal(mem);}
        }
        throw new IOException("Route table read");
    }
    public static string Conflict()
    {
        if(!Removed(out _))return "已有同名测试网卡。";
        foreach(var row in Routes())
        {
            if (row.Mask >= 0xffffff00 && (row.Dest & 0xffffff00) == (Host("192.0.2.254") & 0xffffff00)) return "测试地址已被占用。";
#if !XZ_LAN_LAB
            if (row.Mask >= 0xffffff00 && (row.Dest & 0xffffff00)==(Host(Source)&0xffffff00)) return "测试网段冲突。";
#endif
        }
#if !XZ_LAN_LAB
        if(Up().Any(n=>Regex.IsMatch(n.Name+" "+n.Description,@"(?i)TokyoDesk|tun[0-9]+|XZ-Lab|Xingzhou|WireGuard|Wintun|sing-tun|Amnezia|OpenVPN|TAP-Windows|Tailscale|ZeroTier|AnyConnect|FortiClient|GlobalProtect|VPN") || n.NetworkInterfaceType is NetworkInterfaceType.Ppp or NetworkInterfaceType.Tunnel)) return "检测到已有 VPN 或隧道，未切换。";
        if (GetSystemMetrics(0x1000)!=0) return "请在测试机本地桌面运行，远程桌面可能中断。";
#endif
        return "";
    }
    public static string CheckTarget(Node n)
    {
        if (n.Mode is not ("wg" or "awg") || n.Default!="proxy" || n.AskBrowser || n.Apps.Any(a=>a.Via=="direct") || n.Sites.Any(s=>s.Via=="direct")) return "测试配置不符合限制。";
#if XZ_LAN_LAB
        _=OnLink(n);
#else
        if(n.Host!="192.0.2.245"||n.Port!=49793||n.Address!="10.99.0.2"||n.DNS!="1.1.1.1"||Outgoing().Id!=n.InterfaceId) return "测试主机网卡或内置对端已变化。";
#endif
        return Conflict();
    }
}
