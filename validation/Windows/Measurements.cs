using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Buffers.Binary;
namespace Xingzhou.Desktop;

// Reports contain status codes and counts. Raw addresses, identities, DNS
// answers, application paths and traffic contents never leave the process.
internal sealed class Results
{
    public string Folder { get; }
    public string TextPath => Path.Combine(Folder,"summary.txt");
    readonly List<object> events = new();
    public ReturnSummary Summary {get;}=new(LabGuard.Scope);
    public bool Passed { get; private set; } = true;
    public bool Incomplete {get;private set;}
    public string Current {get;set;} = "pre";
    public Action<string>? Update { get; set; }
    public Results(string folder)
    {
        Folder=folder;
        Directory.CreateDirectory(folder);
        Storage.NoLink(folder);
        using var stream=new FileStream(TextPath,FileMode.CreateNew,FileAccess.Write,FileShare.Read);
    }
    public void Record(string check, bool ok, string info="",bool pending=false)
    {
        if(check=="END"){
            Current="end";
            if(ok && !Summary.AllMeasured){ok=false;info="INCOMPLETE";}
        }
        var at=DateTimeOffset.Now;
        if(pending) Incomplete=true;
        else if(!ok) Passed=false;
        string state=pending?"REVIEW":!ok?"FAIL":check=="END"&&Incomplete?"PARTIAL":"PASS";
        string line=$"{at:HH:mm:ss.fff}  {Current,-4}  {state}  {check} {info}".TrimEnd();
        File.AppendAllText(TextPath,line+Environment.NewLine,new UTF8Encoding(false));
        Summary.Note(Current,check,state);
        events.Add(new {at,mode=Current,check,state,info});
        string path=Path.Combine(Folder,"results.json");
        File.WriteAllBytes(path+".tmp",JsonSerializer.SerializeToUtf8Bytes(new { schema=1,scope=LabGuard.Scope,finished=check=="END",passed=check=="END"&&Passed&&!Incomplete,events },new JsonSerializerOptions {WriteIndented=true}));
        File.Move(path+".tmp",path,true);
        if(check=="END")File.WriteAllText(Path.Combine(Folder,"result.txt"),Summary.Text()+Environment.NewLine,new UTF8Encoding(true));
        string prefix=state=="PASS"?"通过":state=="FAIL"?"失败":"复核";
        Update?.Invoke($"{at:HH:mm:ss}   {prefix}    {ReturnSummary.Explain(check)}");
    }
}
internal sealed class Snapshot
{
    static readonly string[] sentinels=["1.1.1.1","8.8.8.8","203.0.113.37","192.0.2.254"];
    public readonly string[] Adapters, Routes;
    public readonly int[] Best;
    public readonly string[] Sessions;
    static string[] ActivePids()=>new[]{"TokyoDesk","sing-box"}.SelectMany(label=>Process.GetProcessesByName(label)
        .Select(p=>{using (p){return label+"-"+p.Id;}})).Order().ToArray();
    readonly string extra;
    public Snapshot(string peer)
    {
        extra=peer;
        Adapters=LabGuard.Up().Where(n=>n.Name!=LabGuard.Tun).Select(n=>{
            var ip=n.GetIPProperties();
            return n.Id+"|"+string.Join(",",ip.UnicastAddresses.Where(a=>a.Address.AddressFamily == AddressFamily.InterNetwork).Select(a=>a.Address+"/"+a.PrefixLength).Order())+"|"+
                string.Join(",",ip.GatewayAddresses.Select(a=>a.Address.ToString()).Order())+"|"+string.Join(",",ip.DnsAddresses.Select(a=>a.ToString()));
        }).Order().ToArray();
        int ignore=LabGuard.Lab() is {} nic ? LabGuard.Index(nic) : -1;
        Routes=LabGuard.Routes().Where(r=>r.Adapter!=ignore && r.Dest<0xe0000000).Select(r=>r.ToString()).Order().ToArray();
        Best=sentinels.Append(peer).Select(LabGuard.Route).ToArray();
        Sessions=ActivePids();
    }
    public bool Steady(bool running)
    {
        var after=new Snapshot(extra);
        if(!Adapters.SequenceEqual(after.Adapters)||!Routes.SequenceEqual(after.Routes))return false;
        for(int i=0;i<Best.Length;i++) if((!running||i!=3)&&Best[i]!=after.Best[i])return false;
        return true;
    }
    public bool ProcessesStable() => Sessions.Where(p=>p.StartsWith("sing-box-",StringComparison.Ordinal)).All(ActivePids().Contains);
    public async Task<bool> Restored(Results log)
    {
        bool gone=false,adapters=false,table=false,examples=false,history=false;
        var states=new List<string>();
        for(int i=0;i<67;i++)
        {
            try{
                gone=LabGuard.Removed(out history);
                if(states.Count<6&&!states.Contains(LabGuard.LastRemoval))states.Add(LabGuard.LastRemoval);
                var now=new Snapshot(extra);
                adapters=Adapters.SequenceEqual(now.Adapters);
                table=Routes.SequenceEqual(now.Routes);
                examples=Best.SequenceEqual(now.Best);
                if(gone&&adapters&&table&&examples)break;
            }catch(Exception ex){gone=false;if(states.Count<6&&!states.Contains(ex.GetType().Name))states.Add(ex.GetType().Name);}
            await Task.Delay(300);
        }
        log.Record("ADAPTER_REMOVED",gone,string.Join(" > ",states));
        log.Record("DNS_ADDRESS_GATEWAY_RESTORED",adapters);
        log.Record("IPV4_ROUTE_TABLE_RESTORED",table);
        log.Record("BEST_ROUTES_RESTORED",examples);
        log.Record("PRIOR_CORE_RETAINED",ProcessesStable());
        return gone&&adapters&&table&&examples&&ProcessesStable();
    }
}
internal static class Traffic
{
    public static int CheckPath(string destination)
    {
        var n=LabGuard.Lab() ?? throw new IOException("No adapter");
        int index=LabGuard.Index(n);
        if (!n.GetIPProperties().UnicastAddresses.Any(a=>a.Address.ToString()==LabGuard.Source)||LabGuard.Route(destination)!=index)
            throw new IOException("Unexpected path");
        return index;
    }
    public static async Task<TcpClient> Dial(string dst,int port,CancellationToken ct)
    {
        CheckPath(dst);
        var t=new TcpClient(AddressFamily.InterNetwork){NoDelay=true};
        try {
            await t.ConnectAsync(IPAddress.Parse(dst),port,ct);
            if((t.Client.LocalEndPoint as IPEndPoint)?.Address.ToString()!=LabGuard.Source)throw new InvalidDataException();
            return t;
        }catch{t.Dispose();throw;}
    }
    static UdpClient Datagram(string dst,int port)
    {
        CheckPath(dst);
        var u=new UdpClient(AddressFamily.InterNetwork);
        try {
            u.Connect(IPAddress.Parse(dst),port);
            if((u.Client.LocalEndPoint as IPEndPoint)?.Address.ToString()!=LabGuard.Source)throw new InvalidDataException();
            return u;
        }catch{u.Dispose();throw;}
    }
    static byte[] Msg()
    {
        var q=RandomNumberGenerator.GetBytes(32);
        "XZQ1"u8.CopyTo(q);
        return q;
    }
    public static async Task Echo(TcpClient tcp,int count,CancellationToken ct)
    {
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(4000);
        var t=timeout.Token;
        using var udp=Datagram("192.0.2.254",49793);
        var stream=tcp.GetStream();
        for(int i=0;i<count;i++)
        {
            var q=Msg();
            await stream.WriteAsync(q,t);
            var got=new byte[32];
            await stream.ReadExactlyAsync(got,t);
            q[2]=(byte)'R';
            if(!q.SequenceEqual(got))throw new InvalidDataException();
            q=Msg();
            await udp.SendAsync(q,t);
            var packet=await udp.ReceiveAsync(t);
            q[2]=(byte)'R';
            if(!q.SequenceEqual(packet.Buffer))throw new InvalidDataException();
        }
    }
    public static async Task<bool> Web(string name,bool deny,CancellationToken ct)
    {
        CheckPath("192.0.2.253");
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(2800);
        var t=timeout.Token;
        string nonce=Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        try
        {
            using var client=await Dial("192.0.2.253",8080,t);
            var stream=client.GetStream();
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"GET /{nonce} HTTP/1.1\r\nHost: {name}.xz.test\r\nConnection: close\r\n\r\n"),t);
            var answer=Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: 32\r\nConnection: close\r\n\r\n{nonce}");
            var got=new byte[answer.Length];
            await stream.ReadExactlyAsync(got,t);
            return !deny&&answer.SequenceEqual(got);
        }
        catch(EndOfStreamException) when(deny){return true;}
        catch(SocketException e) when(deny && e.SocketErrorCode is SocketError.ConnectionRefused or SocketError.ConnectionReset or SocketError.ConnectionAborted){return true;}
        catch(IOException e) when(deny && e.InnerException is SocketException { SocketErrorCode: SocketError.ConnectionAborted or SocketError.ConnectionReset }){return true;}
        catch(OperationCanceledException) when(deny && !ct.IsCancellationRequested){return true;}
    }
    static int SkipName(byte[] b,int k)
    {
        int limit=k+255;
        while(k<b.Length&&k<limit){
            byte n=b[k++];
            if(n==0)return k;
            if((n&192)==192&&k<b.Length&&(((n&63)<<8)|b[k])<k-1)return k+1;
            if(n>63)break;
            k+=n;
        }
        throw new InvalidDataException();
    }
    public static async Task Dns(CancellationToken ct,int port=53)
    {
#if XZ_LAN_LAB
        string host="www.apple.com";
#else
        string host="probe.xz.test";
#endif
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(4200);
        using var u=Datagram(LabGuard.Resolver,port);
        var q=new List<byte>(RandomNumberGenerator.GetBytes(2)){1,0,0,1,0,0,0,0,0,0};
        foreach(string label in host.Split('.')) {q.Add((byte)label.Length);q.AddRange(Encoding.ASCII.GetBytes(label));}
        q.AddRange([0,0,1,0,1]);
        await u.SendAsync(q.ToArray(),timeout.Token);
        var b=(await u.ReceiveAsync(timeout.Token)).Buffer;
        int U(int off)=>BinaryPrimitives.ReadUInt16BigEndian(b.AsSpan(off,2));
        if(b.Length<q.Count ||b[0]!=q[0]||b[1]!=q[1]||(b[2]&0x82)!=0x80||(b[3]&15)!=0||U(4)!=1||U(6)>128||!b[12..q.Count].SequenceEqual(q.Skip(12)))throw new InvalidDataException();
        int pos=q.Count;
        for(int i=0;i<U(6);i++){
            pos=SkipName(b,pos);
            int typ=U(pos),cl=U(pos+2),len=U(pos+8);
            pos+=10;
            if(pos+len>b.Length)throw new InvalidDataException();
            if(typ==1 && cl==1 && len==4){
#if XZ_LAN_LAB
                if(b[pos] is >0 and <224 and not 127 and not 10 && !(b[pos]==192&&b[pos+1]==168) && !(b[pos]==172 && b[pos+1] is >=16 and <=31))return;
#else
                if(b.AsSpan(pos,4).SequenceEqual(new byte[]{192,0,2,254}))return;
#endif
            }
            pos+=len;
        }
        throw new InvalidDataException();
    }
    public static async Task<string> Child(Components parts,Node node,string action,Adapter? nic,CancellationToken ct)
    {
        using var binary=parts.OpenVerified(node.Mode);
        var start=new ProcessStartInfo(binary.Name){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true};
        start.ArgumentList.Add(action);
        using var child=Process.Start(start)??throw new IOException();
        try{
            if(action=="dry"){
                var data=node.Request(nic);
                try{await child.StandardInput.BaseStream.WriteAsync(data,ct);await child.StandardInput.BaseStream.WriteAsync(new byte[]{10},ct);}
                finally{CryptographicOperations.ZeroMemory(data);}
            }
            child.StandardInput.Close();
            var err=child.StandardError.BaseStream.CopyToAsync(Stream.Null);
            var output=child.StandardOutput.ReadToEndAsync(ct);
            await child.WaitForExitAsync(ct);
            await err;
            if(child.ExitCode!=0)throw new InvalidOperationException("Lab process");
            return (await output).Trim();
        }finally{if(!child.HasExited)child.Kill();}
    }
}
