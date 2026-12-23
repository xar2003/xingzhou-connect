using System.Net;
using System.Net.Sockets;
using System.Net.NetworkInformation;
namespace Xingzhou.Desktop;

public partial class App : Application { }

internal static class LabEntry
{
    static bool dryRun;
    static string Home(Guid id)=>Path.Combine(dryRun?Path.GetTempPath():Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"XingzhouVerification-"+id.ToString("N"));
    static Storage Vault(Guid id)=>new(Home(id));
    static Components Parts(Storage storage)=>Components.BuiltIn(storage,typeof(LabEntry).Assembly);
    static Node Automatic(string mode)
    {
        static string Key()=>Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        // Profile validation exercises the same format. The isolated peer in
        // the portable build creates its own real temporary session keys.
        return new Node{Name="离线验收 · "+mode.ToUpperInvariant(),Protocol=mode=="wg"?Protocol.WireGuard:Protocol.AmneziaWG,
           Host="192.0.2.245",Port=49793,Address="10.99.0.2",DNS="1.1.1.1",PrivateKey=Key(),PublicKey=Key(),PresharedKey=Key(),
           Parameters=mode=="awg"?new(){{"s1","16"},{"s2","16"},{"s3","16"},{"s4","16"},{"h1","2101"},{"h2","2102"},{"h3","2103"},{"h4","2104"}}:new()};
    }
    static Node BuildNode(Node n,Adapter nic,Components parts)
    {
        var info=parts.Describe(n.Mode);
        return n with{
#if XZ_LAN_LAB
          InterfaceId=nic.Id+"|"+nic.Source,
#else
          InterfaceId=nic.Id,
#endif
          AskBrowser=false,Default="proxy",
          Apps=[new(Path.GetFileName(Environment.ProcessPath!),"web"),new(Path.GetFileName(parts.Location(info)),"deny")],
          Sites=[new("allow.xz.test","proxy"),new("deny.xz.test","deny")]
        };
    }
    static void Clean(Storage storage,Guid id,Components parts)
    {
        var home=Home(id);
        if(!StringComparer.OrdinalIgnoreCase.Equals(home,storage.Root)||!Directory.Exists(home)) return;
        Storage.Protect(home);
        foreach(var path in new[]{storage.FileOf(id),parts.Location(parts.Describe("wg")),parts.Location(parts.Describe("awg"))}){
            if(!File.Exists(path))continue;
            Storage.Protect(path);
            File.Delete(path);
        }
        foreach(var sub in new[]{"profiles","engines"}){
            var path=Path.Combine(home,sub);
            Storage.Protect(path);
            Directory.Delete(path,false);
        }
        Directory.Delete(home,false);
    }
    static async Task Verify(Results log)
    {
        foreach(string mode in new[]{"wg","awg"}){
            Guid id=Guid.NewGuid();
            var storage=Vault(id);
            var parts=Parts(storage);
            log.Current=mode;
            try{
                parts.Prepare(mode);
                var nic=Adapter.List().First(a=>a.Source.StartsWith("192.168.")||a.Source.StartsWith("10.")||Regex.IsMatch(a.Source,@"^172\.(1[6-9]|2[0-9]|3[01])\."));
                var n=Automatic(mode);
#if XZ_LAN_LAB
                // Select the actual NIC in --lan. This offline check also
                // works in a build environment without a lab cable.
                string[] octets=nic.Source.Split('.');
                octets[3]=octets[3]=="202"?"201":"202";
                n=n with{Host=string.Join(".",octets)};
#endif
                var node=BuildNode(n,nic,parts);
                storage.Save(id,node);
                using var stop=new CancellationTokenSource(TimeSpan.FromSeconds(22));
                var msg=await Traffic.Child(parts,storage.Load(id),"dry",nic,stop.Token);
                log.Record("DRY_NO_TUN",msg=="DRY "+LabGuard.Scope+" "+mode);
            }finally{Clean(storage,id,parts);}
        }
    }
    [STAThread]
    public static int Main(string[] args)
    {
        if(args.Length==5 && args[0]=="--broker" && Guid.TryParseExact(args[3],"N",out var id)){
            try{
                var vault=Vault(id);
                return Session.Broker(args,vault,new Engine(Parts(vault))).GetAwaiter().GetResult();
            }catch(Exception ex){return ex is UnauthorizedAccessException?32:ex is TimeoutException?33:ex is IOException?34:35;}
        }
        bool verify=args.SequenceEqual(new[]{"--selfcheck"});
#if XZ_LAN_LAB
        if(!verify && (args.Length!=2||args[0]!="--lan"||args[1] is not ("wg" or "awg")))return 2;
#else
        if(!verify&&args.Length!=0)return 2;
#endif
        if(Session.Admin){
            if(!verify)MessageBox.Show("请从本机普通用户桌面打开，连接时会单独请求管理员授权。","行舟 · 验收");
            return 3;
        }
        using var guard=new Mutex(true,@"Local\Xingzhou.Takeover.Lab",out bool owner);
        if(!owner)return 5;
        Results? log=null;
        try{
            string folder=Path.Combine(AppContext.BaseDirectory,verify?"selfcheck":"reports",DateTime.Now.ToString("yyyyMMdd-HHmmss-fff")+"-"+Guid.NewGuid().ToString("N")[..6]);
            log=new Results(folder);
            log.Record("BEGIN",true,LabGuard.Scope);
            if(verify){
                dryRun=true;
                _=LabGuard.Routes();
                _=new Snapshot("192.0.2.245");
                Verify(log).GetAwaiter().GetResult();
#if !XZ_LAN_LAB
                var previewApp=new App();
                previewApp.InitializeComponent();
                var inspection=new Results(Path.Combine(log.Folder,"interface"));
                var panel=new ControlPanel(inspection);
                panel.Capture();
                previewApp.Shutdown();
#endif
                log.Record("END",log.Passed);
                return log.Passed ? 0:6;
            }
            var app=new App();
            app.InitializeComponent();
            app.ShutdownMode=ShutdownMode.OnExplicitShutdown;
#if XZ_LAN_LAB
            var chars=new char[Import.MaxText+1];
            int size=Console.In.ReadBlock(chars,0,chars.Length);
            var node=Import.Parse(new string(chars,0,size),"本地隔离 · "+args[1].ToUpperInvariant());
            Array.Clear(chars);
            if(node.Mode!=args[1])return 7;
            app.Startup+=async (_,_)=>{
                try{await Execute(node,log,CancellationToken.None);}
                catch(Exception ex){log.Record("RUN_EXCEPTION",false,ex.GetType().Name);}
                finally{log.Record("END",log.Passed); app.Shutdown(log.Passed?0:8);}
            };
            return app.Run();
#else
            var window=new ControlPanel(log);
            app.MainWindow=window;
            window.Show();
            return app.Run();
#endif
        }catch(Exception ex){
            log?.Record("START_EXCEPTION",false,ex.GetType().Name+" "+ex.TargetSite?.Name);
            if(!verify)MessageBox.Show("无法启动验收。请确认已完整解压到本机可写目录。","行舟 · 验收");
            return 9;
        }
    }
    public static Task Portable(string mode,Results log,CancellationToken stop)=>Execute(Automatic(mode),log,stop);
    static async Task Execute(Node input,Results log,CancellationToken stop)
    {
        log.Current=input.Mode;
        string conflict=LabGuard.Conflict();
        if(conflict!=""||Engine.ActiveConflict()!=""){log.Record("EXISTING_TUN_OR_CONFLICT",false);return;}
#if XZ_LAN_LAB
        var adapter=LabGuard.OnLink(input);
#else
        Adapter adapter;
        try{adapter=LabGuard.Outgoing();}
        catch(InputError){log.Record("FAILED_PRECHECK",false);return;}
#endif
        var baseline=new Snapshot(input.Host);
        log.Record("BASELINE",true,"v4="+baseline.Routes.Length);
        var id=Guid.NewGuid();
        var storage=Vault(id);
        var parts=Parts(storage);
        Shell? shell=null;
        try
        {
            var node=BuildNode(input,adapter,parts);
            if(LabGuard.CheckTarget(node)!=""){log.Record("GUARD",false);return;}
            parts.Prepare(node.Mode);
            storage.Save(id,node);
            log.Record("PROFILE_DPAPI",storage.Load(id).Mode==node.Mode);
            using var limit=CancellationTokenSource.CreateLinkedTokenSource(stop);
            limit.CancelAfter(TimeSpan.FromSeconds(90));
            stop.ThrowIfCancellationRequested();
            shell=new Shell(storage,parts);
            await shell.Exercise(node,log,baseline,limit.Token);
        }
        finally
        {
            if(shell!=null)shell.FinishWindow();
            await baseline.Restored(log);
            try{Clean(storage,id,parts);log.Record("TEMPORARY_PROFILE_REMOVED",!Directory.Exists(storage.Root));}
            catch(Exception e){log.Record("PROFILE_CLEANUP",false,e.GetType().Name);}
        }
    }
}

public partial class Shell
{
    public void FinishWindow(){if(session==null){exit=true;Close();}}
    internal async Task Exercise(Node n,Results log,Snapshot baseline,CancellationToken ct)
    {
        Title="行舟 · "+n.Name+"  |  自动验收";
        Version.Text="验收专版";
        Surface.IsEnabled=false;
        Show();
        await Dispatcher.InvokeAsync(()=>{},DispatcherPriority.ApplicationIdle);
        log.Record("TRAY_READY",tray?.Visible==true);
        string stage="START";
        var lifetime=Connect(n);
        try
        {
            using var window=CancellationTokenSource.CreateLinkedTokenSource(ct);
            window.CancelAfter(44000);
            while(!lifetime.IsCompleted && (session==null||status is "等待授权" or "正在验证")){
                await Task.Delay(150,window.Token);
            }
            if(session==null||lifetime.IsCompleted){
                string why=Feedback.Text.Contains("取消")?"CANCEL":Feedback.Text.Contains("建立会话")?"BROKER_PIPE":Feedback.Text.Contains("启动失败")?"ENGINE":Feedback.Text.Contains("变更")?"CHANGED":"EXIT";
                log.Record("BROKER_"+why,false,LabGuard.ClientFailure+" "+LabGuard.Stage);
                return;
            }
            var net=LabGuard.Lab();
            if(net==null){log.Record("TUN_MISSING",false);return;}
            log.Record("BROKER_UAC_TUN",true);
#if XZ_LAN_LAB
            log.Record("NODE_DNS_TLS",status=="已连接",status.Contains("DNS")?"dns":status.Contains("TLS")?"tls":"");
            bool isolated=baseline.Steady(true)&&net.GetIPProperties().GatewayAddresses.Count==0
              &&!net.GetIPProperties().DnsAddresses.Any(a=>a.AddressFamily==AddressFamily.InterNetwork)
              && LabGuard.Route(n.Host)==LabGuard.OnLink(n).Index;
            log.Record("ORIGINAL_ROUTES_DNS_UNCHANGED",isolated);
            if(!isolated)return;
#else
            log.Record("LOCAL_ENCRYPTED_PEER",status=="已连接");
            var index=LabGuard.Index(net);
            bool full=LabGuard.Route("203.0.113.37")==index&&LabGuard.Route("8.8.8.8")==index&&
                net.GetIPProperties().DnsAddresses.Any(a=>a.ToString()==LabGuard.Resolver);
            log.Record("PUBLIC_ROUTES_AND_TUN_DNS",full);
            if(!full)return;
#endif
            stage="WINDOWS_TCP_DIAL";
            using var shortTime=CancellationTokenSource.CreateLinkedTokenSource(ct);
            shortTime.CancelAfter(TimeSpan.FromSeconds(5));
            using var tcp=await Traffic.Dial("192.0.2.254",49793,shortTime.Token);
            stage="WINDOWS_TCP_UDP";
            await Traffic.Echo(tcp,4,ct);
            log.Record(stage,true,"4+4");
            stage="TRAY";
            Close();
            await Task.Delay(2300,ct);
            log.Record("TRAY_HIDDEN",!IsVisible&&session!=null&&tray?.Visible==true);
            await Traffic.Echo(tcp,2,ct);
            ShowWindow();
            await Task.Delay(350,ct);
            await Traffic.Echo(tcp,2,ct);
            log.Record("SAME_TCP_ACROSS_TRAY",IsVisible&&session!=null,"8+8");
            async Task Check(string label,Func<Task<bool>> fn){
                ct.ThrowIfCancellationRequested();
                try{log.Record(label,await fn());}
                catch(Exception e){log.Record(label,false,e.GetType().Name);}
            }
#if XZ_LAN_LAB
            static long Tx()=>LabGuard.Lab()!.GetIPStatistics().BytesSent;
            long dnsStart=Tx();
            string dnsDiag="";
            try{
                await Traffic.Dns(ct);
                log.Record("TUN_DNS_53",true);
            }catch(Exception e) when(!ct.IsCancellationRequested){
                long delta=Tx()-dnsStart;
                dnsDiag=e.GetType().Name+" tx_delta="+delta;
            }
            await Check("TUN_DNS_ISOLATED_CONTROL",async ()=>{await Traffic.Dns(ct,49553);return true;});
            if(dnsDiag!=""){
                try{await Traffic.Dns(ct);log.Record("TUN_DNS_53",true,"retry "+dnsDiag);}
                catch(Exception e) when(!ct.IsCancellationRequested){log.Record("TUN_DNS_53",false,dnsDiag+" retry="+e.GetType().Name,true);}
            }
#else
            await Check("TUN_DNS",async ()=>{await Traffic.Dns(ct);return true;});
            await Check("WINDOWS_RESOLVER",async ()=>{
                using var dnsWait=CancellationTokenSource.CreateLinkedTokenSource(ct);
                dnsWait.CancelAfter(4800);
                var ips=await Dns.GetHostAddressesAsync("probe.xz.test.",AddressFamily.InterNetwork,dnsWait.Token);
                return ips.Any(ip=>ip.ToString()=="192.0.2.254");
            });
#endif
            await Check("PROCESS_DENY",async ()=>{
                Traffic.CheckPath("192.0.2.254");
                using var limit=CancellationTokenSource.CreateLinkedTokenSource(ct);
                limit.CancelAfter(TimeSpan.FromSeconds(7));
                return await Traffic.Child(parts,n,"sample",null,limit.Token)=="BLOCKED";
            });
            await Check("SITE_ALLOW",()=>Traffic.Web("allow",false,ct));
            await Check("SITE_DENY",()=>Traffic.Web("deny",true,ct));
            await Check("RUNTIME_SITE_ACK",async ()=>{await session!.ApplySite("pick.xz.test","proxy");return true;});
#if XZ_LAN_LAB
            if(dnsDiag!="")log.Record("DNS_FILTER_OBSERVATION",true,DnsEvidence.Status);
#endif
            await Check("RUNTIME_SITE_OPEN",()=>Traffic.Web("pick",false,ct));
            await Check("ALLOW_AFTER_DENY",()=>Traffic.Web("allow",false,ct));
            stage="AFTER_RULES";
            using var next=CancellationTokenSource.CreateLinkedTokenSource(ct);
            next.CancelAfter(4300);
            using var after=await Traffic.Dial("192.0.2.254",49793,next.Token);
            await Traffic.Echo(after,2,next.Token);
            log.Record(stage,true,"2+2");
            log.Record("CORE_STILL_RUNNING",baseline.ProcessesStable()&&session!=null&&!lifetime.IsCompleted);
        }
        catch(Exception e){log.Record(stage,false,e.GetType().Name);}
        finally
        {
            bool own=session!=null;
            session?.Stop();
            try{await lifetime.WaitAsync(TimeSpan.FromSeconds(19));}
            catch(Exception e){log.Record("STOP_TIMEOUT",false,e.GetType().Name);}
            log.Record("NORMAL_DISCONNECT",own&&session==null&&lifetime.IsCompletedSuccessfully&&!Feedback.Text.Contains("待确认"));
        }
    }
}
