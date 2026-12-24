global using System.Diagnostics;
global using System.IO;
global using System.IO.Pipes;
global using System.Security.Cryptography;
global using System.Text.Json;
global using System.Text.RegularExpressions;
global using System.Windows.Threading;
global using Microsoft.Win32;
using Xingzhou;
using Xingzhou.Desktop;

static class BrowserTests
{
    public static async Task Verify(Node source, Action<bool, string> check)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var ct = timeout.Token;
        Node? active = source with { Apps = [new("chrome.exe", "web"), new("msedge.exe", "direct")] };
        var name = "Xingzhou.Test." + Guid.NewGuid().ToString("N");
        var peers = new Queue<string>(["chrome.exe", "msedge.exe"]);
        var prompts = new List<string>();
        using var listener = new BrowserLink(() => active, (peer, host) =>
        {
            prompts.Add(peer.Image);
            return Task.FromResult(host == "new.example.com");
        }, () => { }, name, pid => pid == Environment.ProcessId && peers.Count != 0 ? new BrowserPeer(peers.Dequeue()) : null);
        var server = Task.Run(listener.Run);
        NamedPipeClientStream Open() => new(".", name, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        async Task<JsonElement> Receive(Stream s, string op)
        {
            var msg = await Framing.Receive<JsonElement>(s, ct);
            check(msg.GetProperty("op").GetString() == op, "browser op " + op);
            return msg;
        }
        using var chrome = Open();
        await chrome.ConnectAsync(ct);
        var c = await Receive(chrome, "state");
        check(c.GetProperty("active").GetBoolean() && c.GetProperty("sites").GetArrayLength() == 2, "active sites");
        check(!c.ToString().Contains(source.PrivateKey) && !c.ToString().Contains(source.Host), "no node identity");
        using var edge = Open();
        await edge.ConnectAsync(ct);
        var e = await Receive(edge, "state");
        check(!e.GetProperty("active").GetBoolean() && e.GetProperty("sites").GetArrayLength() == 0, "inactive no domains");
        var request = new { op = "ask", host = "new.example.com", qid = new string('a', 24) };
        await Framing.Send(chrome, request, ct);
        var choice = await Receive(chrome, "decision");
        check(choice.GetProperty("allow").GetBoolean(), "active decision");
        await Framing.Send(edge, request with { qid = new string('b', 24) }, ct);
        var denied = await Receive(edge, "decision");
        check(!denied.GetProperty("allow").GetBoolean() && denied.GetProperty("qid").GetString() == new string('b', 24), "per-client reply");
        check(prompts.SequenceEqual(["chrome.exe"]), "only matched process prompts");
        active = null;
        await listener.Sync();
        foreach (var s in new[] { chrome, edge })
            check(!(await Receive(s, "state")).GetProperty("active").GetBoolean(), "disable rules");
        foreach (string value in new[] { "example.local", "foo.home.arpa", "test.lan", "http://test.org", "foo.example/a", "127.0.0.1" })
            check(!BrowserBridge.ValidAsk(value, request.qid), "host restriction");
        check(!BrowserBridge.ValidAsk(request.host, "bad"), "request id");
        await edge.WriteAsync(BitConverter.GetBytes(5000), ct);
        var one = new byte[1];
        bool disconnected;
        try { disconnected = await edge.ReadAsync(one, ct) == 0; }
        catch (IOException) { disconnected = true; }
        check(disconnected, "big frames disconnect");
        await Framing.Send(chrome, request, ct);
        check(!(await Receive(chrome, "decision")).GetProperty("allow").GetBoolean(), "healthy pipe remains open");
        listener.Dispose();
        await server.WaitAsync(ct);

        const string manifest = @"C:\ProgramData\XingzhouTest\browser-host.json";
        check(!BrowserBridge.HasConflict(null, manifest), "empty leftover key allows re-register");
        check(!BrowserBridge.HasConflict("", manifest), "blank default value allows re-register");
        check(!BrowserBridge.HasConflict(manifest, manifest), "matching manifest allowed");
        check(!BrowserBridge.HasConflict(manifest.ToUpperInvariant(), manifest), "case-insensitive manifest allowed");
        check(BrowserBridge.HasConflict(@"C:\ProgramData\OtherVendor\host.json", manifest), "foreign manifest blocks overwrite");
        check(BrowserBridge.ShouldDeleteSubKey(0, 0), "unlink deletes empty subkey");
        check(!BrowserBridge.ShouldDeleteSubKey(1, 0), "unlink keeps non-empty value subkey");
        check(!BrowserBridge.ShouldDeleteSubKey(0, 1), "unlink keeps subkey with child keys");
    }
}
