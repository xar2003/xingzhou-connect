#if !XZ_LAN_LAB
namespace Xingzhou.Desktop;

internal sealed class ControlPanel:Window
{
    readonly Results log;
    readonly CancellationTokenSource abort=new();
    readonly Button start,stop,view,copy;
    readonly ComboBox mode;
    readonly TextBlock current=Label("等待开始",20,Ink,true);
    readonly TextBlock detail=Label("仅在这台测试机上运行，完成后自动断开。",14,Muted);
    readonly ProgressBar meter=new(){Height=5,Minimum=0,Maximum=100,Value=0,Foreground=BrushOf(Green),Background=BrushOf("#E4EEEF"),BorderThickness=new Thickness(0)};
    readonly TextBox events=new(){IsReadOnly=true,BorderThickness=new Thickness(0),Background=BrushOf("#F3F7F8"),Foreground=BrushOf(Ink),VerticalContentAlignment=VerticalAlignment.Top,FontFamily=new FontFamily("Microsoft YaHei UI"),FontSize=13,Padding=new Thickness(14,9,14,9),Height=134,VerticalScrollBarVisibility=ScrollBarVisibility.Auto};
    bool running,finished;
    int count,total=44;
    public ControlPanel(Results report)
    {
        log=report;
        Title="行舟 Connect   ·   Windows 接管验收";
        Width=735;Height=668;MinWidth=570;MinHeight=540;
        WindowStartupLocation=WindowStartupLocation.CenterScreen;
        Background=BrushOf("#F4F7F8");
        FontFamily=new FontFamily("Microsoft YaHei UI");
        Icon=BitmapFrame.Create(new Uri("pack://application:,,,/sail.ico"));
        start=Btn("开始接管测试",()=>_=Run(),true);
        stop=Btn("停止并恢复",()=>{abort.Cancel();stop!.IsEnabled=false;});
        view=Btn("查看结果",OpenReport);
        copy=Btn("复制摘要",CopyResult);
        mode=Dropdown(new[]{"两种协议  ·  依次测试","仅 WireGuard","仅 AmneziaWG"},0);
        mode.Width=260;
        stop.IsEnabled=false; view.IsEnabled=false;copy.IsEnabled=false;
        var instructions=Stack(Apart(Label("离线接管测试",26,Ink,true),new Image { Source=Icon,Width=36,Height=36 }),Gap(0,5),
            Label("内置加密对端，无需连接树莓派。",14,Muted),Gap(0,14),
            Label("测试期间会短暂断网，请先结束会议、下载和远程控制。\n每种协议会单独请求一次管理员授权。",14,"#88511E"));
        var area=Stack(Apart(current,mode),Gap(0,8),detail,Gap(0,18),meter,Gap(0,18),events,Gap(0,14),
            Label("报告只保存在程序旁的 reports 文件夹。测完可复制一行摘要。",13,Muted));
        var body=Stack(PanelCard(instructions,23,"#E5F4F0",14),PanelCard(area,23),
          Apart(Row(view,Gap(10),copy),Row(stop,Gap(10),start)));
        body.Margin=new Thickness(26,20,26,20);
        Content=new ScrollViewer{Content=body,VerticalScrollBarVisibility=ScrollBarVisibility.Auto};
        log.Update=OnEvent;
        Closing+=(_,e)=>{if(running){e.Cancel=true;abort.Cancel();}};
        Closed+=(_,_)=>{if(!finished)log.Record("CANCELLED_BEFORE_TEST",false);Application.Current.Shutdown(finished&&log.Passed?0:1);};
        var conflict=LabGuard.Conflict();
        if(conflict!=""||Engine.ActiveConflict()!="")
        {
            start.IsEnabled=false; mode.IsEnabled=false;
            current.Text="暂不接管";detail.Text=conflict==""?"检测到已有隧道，保留原连接。":conflict;
            log.Record("PRECHECK_CONFLICT",false);
            log.Record("END",false);
            finished=true;
            meter.Value=0;
            view.IsEnabled=copy.IsEnabled=true;
        }
    }
    void CopyResult()
    {
        try{Clipboard.SetText(log.Summary.Text());copy.Content="已复制";}
        catch{MessageBox.Show(log.Summary.Text(),"本轮摘要");}
    }
    public void Capture()
    {
        var surface=(ScrollViewer)Content;
        surface.Background=Background;
        surface.Measure(new Size(716,624));
        surface.Arrange(new Rect(0,0,716,624));
        surface.UpdateLayout();
        var bitmap=new RenderTargetBitmap(716,624,96,96,PixelFormats.Pbgra32);
        bitmap.Render(surface);
        var encoder=new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        using var file=File.Create(Path.Combine(log.Folder,"preflight.png"));
        encoder.Save(file);
    }
    void OpenReport()
    {
        try{Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"explorer.exe")){UseShellExecute=false,ArgumentList={log.Folder}});}
        catch{MessageBox.Show(log.Folder,"报告位置");}
    }
    void OnEvent(string line)
    {
        events.AppendText(line+Environment.NewLine);events.ScrollToEnd();
        meter.Value=Math.Min(97,100.0*++count/total);
    }
    async Task Run()
    {
        if(finished){Close();return;}
        if(running)return;
        mode.IsEnabled=start.IsEnabled=false;
        stop.IsEnabled=true;
        running=true;
        var protocols=mode.SelectedIndex switch{1=>new[]{"wg"},2=>new[]{"awg"},_=>new[]{"wg","awg"}};
        total=protocols.Length*22;
        try
        {
            foreach(string p in protocols){
                abort.Token.ThrowIfCancellationRequested();
                if(!log.Passed)break;
                current.Text=p=="wg"?"WireGuard":"AmneziaWG";
                detail.Text="请确认管理员授权。测试会自动检查托盘、分流和退出恢复。";
                await LabEntry.Portable(p,log,abort.Token);
                if(!log.Passed)break;
            }
        }
        catch(OperationCanceledException){log.Record("USER_STOP",false);}
        catch(Exception e){log.Record("TEST_ERROR",false,e.GetType().Name);}
        finally
        {
            log.Current="end";
            if(abort.IsCancellationRequested&&log.Passed)log.Record("USER_STOP",false);
            log.Record("END",log.Passed);
            current.Text=log.Passed?"接管及恢复通过":"请查看报告";
            detail.Text=log.Summary.Text();
            meter.Value=100;stop.IsEnabled=false;view.IsEnabled=copy.IsEnabled=true;start.IsEnabled=true;
            start.Content="完成";running=false;finished=true;
            Activate();
        }
    }
}
#endif
