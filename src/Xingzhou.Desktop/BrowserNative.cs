using System.Collections.Concurrent;
using System.Security.Principal;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
namespace Xingzhou.Desktop;

public static class Framing
{
    [DllImport("kernel32.dll")] public static extern bool GetNamedPipeClientProcessId(SafePipeHandle h, out uint pid);
    [DllImport("kernel32.dll")] public static extern bool GetNamedPipeServerProcessId(SafePipeHandle h, out uint pid);
    public static async Task Send(Stream dest, object value, CancellationToken ct = default)
    {
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(value);
        if (bytes.Length > 148000) throw new InvalidDataException();
        await dest.WriteAsync(BitConverter.GetBytes(bytes.Length), ct);
        await dest.WriteAsync(bytes, ct);
        await dest.FlushAsync(ct);
    }
    public static async Task<T> Receive<T>(Stream src, CancellationToken ct = default, int cap = 148000)
    {
        byte[] b = new byte[4]; await src.ReadExactlyAsync(b, ct);
        int n = BitConverter.ToInt32(b);
        if (n < 2 || n > cap) throw new InvalidDataException();
        byte[] data = new byte[n]; await src.ReadExactlyAsync(data, ct);
        return JsonSerializer.Deserialize<T>(data) ?? throw new InvalidDataException();
    }
}


internal sealed partial record BrowserPeer(string Image)
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct Entry
    {
        public uint Size, Usage, Pid;
        public UIntPtr Heap;
        public uint Module, Threads, Parent;
        public int Priority;
        public uint Flags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Exe;
    }
    [DllImport("kernel32.dll", SetLastError = true)] static extern SafeFileHandle CreateToolhelp32Snapshot(uint flags, uint pid);
    [DllImport("kernel32.dll", EntryPoint = "Process32FirstW", ExactSpelling = true)]
    static extern bool First(SafeFileHandle list, ref Entry item);
    [DllImport("kernel32.dll", EntryPoint = "Process32NextW", ExactSpelling = true)]
    static extern bool Next(SafeFileHandle list, ref Entry item);
    static Process? Parent(Process child)
    {
        using var list = CreateToolhelp32Snapshot(2, 0);
        var e = new Entry { Size = (uint)Marshal.SizeOf<Entry>(), Exe = "" };
        if (list.IsInvalid || !First(list, ref e)) return null;
        do
        {
            if (e.Pid != child.Id) continue;
            if (e.Parent == 0 || e.Parent == e.Pid) return null;
            var p = Process.GetProcessById(checked((int)e.Parent));
            try
            {
                if (!p.HasExited && !child.HasExited && p.SessionId == child.SessionId &&
                   p.StartTime.ToUniversalTime() <= child.StartTime.ToUniversalTime()) return p;
            }
            catch { }
            p.Dispose(); return null;
        } while (Next(list, ref e));
        return null;
    }
    internal static string? Launcher(Process host)
    {
        using var first = Parent(host);
        string? image = first?.MainModule?.FileName;
        if (first == null || image == null) return null;
        // Older Chromium versions may launch the native host through Windows cmd.
        if (Same.Equals(image, Path.Combine(Environment.SystemDirectory, "cmd.exe")) ||
           Same.Equals(image, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "SysWOW64", "cmd.exe")))
        {
            using var second = Parent(first);
            image = second?.MainModule?.FileName;
        }
        return image;
    }

}
internal sealed partial class BrowserBridge
{
    internal static bool ValidVia(string? via) =>
        string.IsNullOrEmpty(via) || via is "proxy" or "secondary" or "direct" or "once";
    static string? ReadOptionalVia(JsonElement msg) =>
        msg.TryGetProperty("via", out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
    static async Task Forward(Stream src, Stream dest, bool incoming, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var msg = await Framing.Receive<JsonElement>(src, ct, incoming ? 1300 : 148000);
            if (incoming)
            {
                if (msg.GetProperty("op").GetString() != "ask") return;
                string host = msg.GetProperty("host").GetString() ?? "", qid = msg.GetProperty("qid").GetString() ?? "";
                string? via = ReadOptionalVia(msg);
                if (!ValidAsk(host, qid) || !ValidVia(via)) return;
                if (string.IsNullOrEmpty(via))
                    await Framing.Send(dest, new { op = "ask", host, qid }, ct);
                else
                    await Framing.Send(dest, new { op = "ask", host, qid, via }, ct);
            }
            else await Framing.Send(dest, msg, ct);
        }
    }
    public static bool ValidAsk(string host, string qid)
    {
        try { return Regex.IsMatch(qid, @"\A[0-9a-f]{24}\z") && host.Length <= 253 && Validation.Domain(host) == host && !LocalName(host); }
        catch { return false; }
    }
    public static async Task<int> Native(string origin)
    {
        if (origin != Origin || Session.Admin || !Registered()) return 4;
        using var pipe = new NamedPipeClientStream(".", Pipe, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly, TokenImpersonationLevel.Identification);
        await pipe.ConnectAsync(1400);
        if (!Framing.GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var id)) return 4;
        using var parent = Process.GetProcessById((int)id);
        if (!Environment.ProcessPath!.Equals(parent.MainModule?.FileName, StringComparison.OrdinalIgnoreCase)) return 4;
        using var stop = new CancellationTokenSource();
        using var input = Console.OpenStandardInput();
        using var output = Console.OpenStandardOutput();
        var first = Task.Run(() => Forward(input, pipe, true, stop.Token));
        var second = Task.Run(() => Forward(pipe, output, false, stop.Token));
        await Task.WhenAny(first, second);
        stop.Cancel();
        return 0;
    }
}

// Each native host has its own state and reply channel. One slow window must
// not occupy the listener. Only the on-screen choice dialog is serialized.
internal sealed class BrowserLink : IDisposable
{
    sealed class Connection(NamedPipeServerStream stream, BrowserPeer browser) : IDisposable
    {
        public readonly NamedPipeServerStream Pipe = stream;
        public readonly BrowserPeer Peer = browser;
        readonly SemaphoreSlim send = new(1, 1);
        int disposed;
        public bool IsAlive => Volatile.Read(ref disposed) == 0 && Pipe.IsConnected;
        public async Task Write(object state, CancellationToken token)
        {
            if (Volatile.Read(ref disposed) != 0) return;
            bool entered = false;
            try
            {
                await send.WaitAsync(token);
                entered = true;
                if (Volatile.Read(ref disposed) != 0 || !Pipe.IsConnected) return;
                using var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
                stop.CancelAfter(4000);
                await Framing.Send(Pipe, state, stop.Token);
            }
            catch (ObjectDisposedException) { }
            catch (Exception e) { Debug.WriteLine(e.GetType().Name); Pipe.Dispose(); }
            finally
            {
                if (entered)
                {
                    try { send.Release(); }
                    catch (ObjectDisposedException) { }
                }
            }
        }
        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) != 0) return;
            Pipe.Dispose();
            send.Dispose();
        }
    }

    readonly CancellationTokenSource shutdown = new();
    readonly SemaphoreSlim prompts = new(1, 1);
    readonly ConcurrentDictionary<Connection, byte> clients = new();
    readonly Func<Node?> applied;
    readonly Func<Node?> secondaryApplied;
    readonly Func<BrowserPeer, string, string?, Task<bool>> onAsk;
    readonly Action refresh;
    readonly string name;
    readonly Func<uint, BrowserPeer?> identify;
    public BrowserPeer[] Peers => clients.Keys.Where(c => c.IsAlive).Select(c => c.Peer).ToArray();
    public BrowserLink(Func<Node?> applied, Func<BrowserPeer, string, Task<bool>> onAsk, Action refresh)
        : this(applied, () => null, (peer, host, _) => onAsk(peer, host), refresh, BrowserBridge.Pipe, BrowserPeer.FromHost) { }
    public BrowserLink(Func<Node?> applied, Func<Node?> secondaryApplied, Func<BrowserPeer, string, string?, Task<bool>> onAsk, Action refresh)
        : this(applied, secondaryApplied, onAsk, refresh, BrowserBridge.Pipe, BrowserPeer.FromHost) { }
    internal BrowserLink(Func<Node?> applied, Func<BrowserPeer, string, Task<bool>> onAsk, Action refresh,
                         string name, Func<uint, BrowserPeer?> identify)
        : this(applied, () => null, (peer, host, _) => onAsk(peer, host), refresh, name, identify) { }
    internal BrowserLink(Func<Node?> applied, Func<Node?> secondaryApplied, Func<BrowserPeer, string, string?, Task<bool>> onAsk, Action refresh,
                         string name, Func<uint, BrowserPeer?> identify)
    {
        this.applied = applied; this.secondaryApplied = secondaryApplied; this.onAsk = onAsk; this.refresh = refresh; this.name = name; this.identify = identify;
    }
    public async Task Sync()
    {
        var plan = applied();
        var sec = secondaryApplied();
        await Task.WhenAll(clients.Keys.Select(c => c.Write(c.Peer.State(plan, sec), shutdown.Token)));
        if (!shutdown.IsCancellationRequested) refresh();
    }
    async Task Serve(NamedPipeServerStream pipe)
    {
        Connection? c = null;
        try
        {
            if (!Framing.GetNamedPipeClientProcessId(pipe.SafePipeHandle, out var id) ||
                identify(id) is not BrowserPeer peer || shutdown.IsCancellationRequested) return;
            c = new Connection(pipe, peer);
            clients.TryAdd(c, 0); refresh();
            await c.Write(peer.State(applied(), secondaryApplied()), shutdown.Token);
            while (!shutdown.IsCancellationRequested && pipe.IsConnected)
            {
                var msg = await Framing.Receive<JsonElement>(pipe, shutdown.Token, 1300);
                string host = msg.GetProperty("host").GetString() ?? "", qid = msg.GetProperty("qid").GetString() ?? "";
                string? via = msg.TryGetProperty("via", out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
                if (msg.GetProperty("op").GetString() != "ask" || !BrowserBridge.ValidAsk(host, qid) || !BrowserBridge.ValidVia(via)) break;
                bool allow = false;
                if (peer.Enabled(applied()))
                {
                    await prompts.WaitAsync(shutdown.Token);
                    try
                    {
                        if (pipe.IsConnected && peer.Enabled(applied()))
                            allow = await onAsk(peer, host, via) && peer.Enabled(applied());
                    }
                    finally { prompts.Release(); }
                }
                // Never broadcast a request ID, hostname or one-time decision.
                await c.Write(new { op = "decision", host, qid, allow }, shutdown.Token);
            }
        }
        catch { /* Invalid/closed clients affect only this connection. */ }
        finally
        {
            if (c != null)
            {
                bool removed = clients.TryRemove(c, out _);
                c.Dispose();
                if (removed && !shutdown.IsCancellationRequested) refresh();
            }
            else
            {
                pipe.Dispose();
            }
        }
    }
    public async Task Run()
    {
        while (!shutdown.IsCancellationRequested)
        {
            NamedPipeServerStream? s = null;
            try
            {
                s = new NamedPipeServerStream(name, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly, 4096, 16384);
                await s.WaitForConnectionAsync(shutdown.Token);
                if (clients.Count >= 32) continue;
                _ = Serve(s); s = null;
            }
            catch { if (!shutdown.IsCancellationRequested) await Task.Delay(500); }
            finally { s?.Dispose(); }
        }
    }
    public void Disconnect() { foreach (var c in clients.Keys) c.Pipe.Dispose(); }
    public void Dispose() { shutdown.Cancel(); Disconnect(); }
}
