namespace Xingzhou.Desktop;

internal sealed class ReturnSummary(string scope)
{
    readonly Dictionary<string,Dictionary<string,string>> steps=new();
    string? globalFailure;
    public void Note(string mode,string key,string state)
    {
        // A run can end while the last protocol is still selected. END
        // closes the report, never the protocol's list of measurements.
        if(key=="END")return;
        if(mode is not ("wg" or "awg")){
            if(state=="FAIL")globalFailure??=key;
            return;
        }
        if(!steps.TryGetValue(mode,out var checks))steps[mode]=checks=new();
        checks[key]=state;
    }
    static readonly string[] Recovery=["ADAPTER_REMOVED","DNS_ADDRESS_GATEWAY_RESTORED","IPV4_ROUTE_TABLE_RESTORED","BEST_ROUTES_RESTORED","PRIOR_CORE_RETAINED","TEMPORARY_PROFILE_REMOVED"];
    static readonly string[] Core=["BASELINE","PROFILE_DPAPI","TRAY_READY","BROKER_UAC_TUN","WINDOWS_TCP_UDP","TRAY_HIDDEN","SAME_TCP_ACROSS_TRAY","PROCESS_DENY","SITE_ALLOW","SITE_DENY","RUNTIME_SITE_ACK","RUNTIME_SITE_OPEN","ALLOW_AFTER_DENY","AFTER_RULES","CORE_STILL_RUNNING","NORMAL_DISCONNECT"];
    static readonly string[] Offline=["LOCAL_ENCRYPTED_PEER","PUBLIC_ROUTES_AND_TUN_DNS","TUN_DNS","WINDOWS_RESOLVER"];
    static readonly string[] Lan=["NODE_DNS_TLS","ORIGINAL_ROUTES_DNS_UNCHANGED","TUN_DNS_ISOLATED_CONTROL","TUN_DNS_53"];
    bool Complete(Dictionary<string,string> data)
    {
        bool Ok(string key)=>data.GetValueOrDefault(key)=="PASS";
        if(data.Count==1 && Ok("DRY_NO_TUN"))return true;
        bool Measured(string key)=>Ok(key) || (scope=="lan" && key=="TUN_DNS_53" && data.GetValueOrDefault(key)=="REVIEW");
        return Core.All(Ok) && Recovery.All(Ok) && (scope=="lan"?Lan:Offline).All(Measured);
    }
    public bool AllMeasured=>globalFailure==null && steps.Count>0 && steps.Values.All(Complete);
    string Mode(string name)
    {
        if(!steps.TryGetValue(name,out var data))return "未执行";
        bool Ok(string key)=>data.GetValueOrDefault(key)=="PASS";
        if(data.Count==1&&Ok("DRY_NO_TUN"))return "仅自检";
        var failed=data.FirstOrDefault(x=>x.Value=="FAIL").Key;
        string result=failed!=null?"失败 "+failed:!Complete(data)?"未完成":data.Values.Contains("REVIEW")?"部分通过":"通过";
        string recovery=!data.ContainsKey("PROFILE_DPAPI")?"未建卡":Recovery.All(Ok)?"恢复正常":"恢复待核实";
        return result+" / "+recovery;
    }
    public string Text()
    {
        string label=scope=="lan"?"局域网隔离":"本机离线";
        return $"XZ2 {label} · WG {Mode("wg")} · AWG {Mode("awg")}"+(string.IsNullOrEmpty(globalFailure)?"":" · "+globalFailure);
    }
    public static string Explain(string key)=>key switch{
        "BEGIN"=>"开始本机验收","BASELINE"=>"记录原始网络","PROFILE_DPAPI"=>"加密临时配置","TRAY_READY"=>"托盘图标准备",
        "BROKER_UAC_TUN"=>"管理员会话和网卡","LOCAL_ENCRYPTED_PEER"=>"内置对端加密通信","PUBLIC_ROUTES_AND_TUN_DNS"=>"接管两条抽样公网路由与 DNS",
        "WINDOWS_TCP_UDP"=>"系统 TCP 和 UDP 收发","TRAY_HIDDEN"=>"窗口收进托盘","SAME_TCP_ACROSS_TRAY"=>"恢复窗口后复用同一连接",
        "TUN_DNS"=>"虚拟网卡 DNS 应答","WINDOWS_RESOLVER"=>"Windows 系统域名解析","PROCESS_DENY"=>"按应用阻止",
        "SITE_ALLOW"=>"网站允许","SITE_DENY"=>"网站阻止","RUNTIME_SITE_ACK"=>"运行中添加网站","RUNTIME_SITE_OPEN"=>"新网站应答",
        "ALLOW_AFTER_DENY"=>"阻止后允许项复测","AFTER_RULES"=>"规则更新后复测","CORE_STILL_RUNNING"=>"会话仍在运行",
        "NORMAL_DISCONNECT"=>"正常断开","ADAPTER_REMOVED"=>"检查测试设备移除","DNS_ADDRESS_GATEWAY_RESTORED"=>"地址、网关及 DNS 恢复",
        "IPV4_ROUTE_TABLE_RESTORED"=>"IPv4 路由恢复","BEST_ROUTES_RESTORED"=>"抽样路径恢复","PRIOR_CORE_RETAINED"=>"原有进程检查",
        "TEMPORARY_PROFILE_REMOVED"=>"临时配置清理","END"=>"本轮结束","PRECHECK_CONFLICT"=>"检测到其他隧道或网段冲突",
        "EXISTING_TUN_OR_CONFLICT"=>"网络发生变化，已停止","USER_STOP"=>"用户停止","FAILED_PRECHECK"=>"请检查主网卡和默认网关",
        "BROKER_CANCEL"=>"未完成管理员授权","BROKER_ENGINE"=>"内核启动失败","BROKER_PIPE"=>"启动通信失败",
        "CANCELLED_BEFORE_TEST"=>"未开始测试","TUN_MISSING"=>"未找到测试网卡","TEST_ERROR"=>"测试未完成",_=>key
    };
}
