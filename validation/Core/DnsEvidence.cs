#if XZ_LAN_LAB
namespace Xingzhou;

// This diagnostic is built only into the LAN qualification tool. Read at
// most the recent events for the fixed lab socket and this program. Never
// enable event collection, change a filter, or persist native event text.
public static class DnsEvidence
{
    public static string Status {get;set;}="NOT_READ";
    [DllImport("fwpuclnt.dll")] static extern uint FwpmEngineOpen0(IntPtr server,uint auth,IntPtr identity,IntPtr session,out IntPtr engine);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterGetById0(IntPtr engine,ulong id,out IntPtr filter);
    [DllImport("fwpuclnt.dll")] static extern void FwpmFreeMemory0(ref IntPtr p);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmEngineClose0(IntPtr engine);
    static bool Match(ulong id)
    {
        if(FwpmEngineOpen0(IntPtr.Zero,10,IntPtr.Zero,IntPtr.Zero,out IntPtr engine)!=0)return false;
        try{
            if(FwpmFilterGetById0(engine,id,out IntPtr data)!=0 || data==IntPtr.Zero)return false;
            try{
                // FWPM_FILTER0 starts with GUID followed by FWPM_DISPLAY_DATA0.
                string? title=Marshal.PtrToStringUni(Marshal.ReadIntPtr(data,16));
                string? details=Marshal.PtrToStringUni(Marshal.ReadIntPtr(data,16+IntPtr.Size));
                return title=="sing-tun" && details=="block ipv4 dns";
            }finally{FwpmFreeMemory0(ref data);}
        }finally{FwpmEngineClose0(engine);}
    }
    public static async Task<string> Read()
    {
        try{
            string sys=Environment.SystemDirectory;
            var info=new ProcessStartInfo(Path.Combine(sys,"netsh.exe")){
                WorkingDirectory=sys,UseShellExecute=false,CreateNoWindow=true,
                RedirectStandardOutput=true,RedirectStandardError=true,
                ArgumentList={"wfp","show","netevents","file=-","protocol=17","localaddr=192.0.2.249","remoteaddr=192.0.2.250","remoteport=53","appid="+Environment.ProcessPath,"timewindow=35"}
            };
            info.Environment.Clear();
            info.Environment["SystemRoot"]=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            info.Environment["WINDIR"]=info.Environment["SystemRoot"];
            info.Environment["PATH"]=sys;
            using var proc=Process.Start(info)!;
            using var timeout=new CancellationTokenSource(3000);
            try{
                var errors=proc.StandardError.BaseStream.CopyToAsync(Stream.Null);
                var data=proc.StandardOutput.ReadToEndAsync(timeout.Token);
                await proc.WaitForExitAsync(timeout.Token);
                await errors;
                string result=(await data).Replace("\0","");
                if(proc.ExitCode!=0)return "UNAVAILABLE_"+proc.ExitCode.ToString("X8");
                int drops=Regex.Matches(result,"CLASSIFY_DROP").Count;
                if(drops==0)return "NO_DROP_EVENT";
                var ids=Regex.Matches(result,@"<filterId>\s*(\d+)\s*</filterId>");
                foreach(Match m in ids)
                    if(ulong.TryParse(m.Groups[1].Value,out var id)&&Match(id))return "SING_TUN_BLOCK_IPV4_DNS_"+id;
                return "UNATTRIBUTED_DROP_"+drops;
            }finally{if(!proc.HasExited)proc.Kill();}
        }catch{return "UNAVAILABLE";}
    }
}
#endif
