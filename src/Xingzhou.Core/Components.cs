using System.Collections.Concurrent;
using System.IO.Compression;
using System.Reflection;

namespace Xingzhou;

public sealed record EngineInfo(string Mode, long Size, string Hash, string ZipHash)
{
    public string Name => $"xz-{Mode}.exe";
    public string Archive => $"xz-{Mode}.zip";
}
public sealed class Components
{
    static readonly ConcurrentDictionary<string, object> DestLocks = new(StringComparer.OrdinalIgnoreCase);

    readonly Storage storage;
    readonly Func<string, Stream> getBundled;
    readonly EngineInfo[] catalog;
    public Components(Storage storage, Func<string, Stream> open)
    {
        this.storage = storage;
        getBundled = open;
        using var input = getBundled("catalog.json");
        catalog = JsonSerializer.Deserialize<EngineInfo[]>(input) ?? throw new InputError("缺少内核索引。");
#if XZ_LAB
        string[] modes = ["awg", "wg"];
#else
        string[] modes = ["awg", "tcp", "tls", "wg"];
#endif
        if (!catalog.Select(e => e.Mode).Order().SequenceEqual(modes) ||
            catalog.Any(e => e.Size is < 1 or > 60000000 || e.Hash.Length != 64 || e.ZipHash.Length != 64))
            throw new InputError("内核索引无效。");
    }
    public static Components BuiltIn(Storage storage, Assembly asm) =>
        new(storage, name => asm.GetManifestResourceStream("engines." + name) ?? throw new InputError("当前构建缺少协议组件，请使用完整发行包。"));
    public EngineInfo Describe(string mode) => catalog.SingleOrDefault(x => x.Mode == mode) ?? throw new InputError("没有对应协议的内核。");
    public string Location(EngineInfo e) => Path.Combine(storage.Folder("engines"), $"{e.Mode}-{e.Hash[..16]}.exe");
    public bool Installed(string mode)
    {
        var e = Describe(mode);
        string path = Location(e);
        lock (DestLocks.GetOrAdd(path, static _ => new object()))
        {
            if (!File.Exists(path)) return false;
            using var f = OpenVerified(mode);
            return true;
        }
    }
    public FileStream OpenVerified(string mode)
    {
        var e = Describe(mode);
        var path = Location(e);
        Storage.Protect(path);
        var f = Storage.ReadLocal(path, 60000000);
        try
        {
            Verify(f, e);
            return f;
        }
        catch { f.Dispose(); throw; }
    }
    static void Verify(Stream input, EngineInfo e)
    {
        if (input.Length != e.Size || Convert.ToHexString(SHA256.HashData(input)) != e.Hash)
            throw new InputError("内核与此版本不匹配，未执行。请使用自动准备或同版组件。");
        input.Position = 0;
    }
    public void VerifyBundled(string mode)
    {
        using var image = VerifiedBytes(Describe(mode), null);
    }
    public string IdentifyPackage(string path)
    {
        string ext = Path.GetExtension(path).ToLowerInvariant();
        if (ext is not (".exe" or ".zip")) throw new InputError("需要同版行舟组件 ZIP 或内核 EXE。");
        using var file = Storage.ReadLocal(path, 60000000);
        string actual = Convert.ToHexString(SHA256.HashData(file));
        return catalog.SingleOrDefault(e => (ext == ".exe" ? e.Hash : e.ZipHash) == actual)?.Mode
            ?? throw new InputError("没有匹配的本版组件。可以在「协议组件」中自动准备。");
    }
    static MemoryStream CheckedCopy(MemoryStream copy, EngineInfo e)
    {
        copy.Position = 0;
        Verify(copy, e);
        return copy;
    }
    MemoryStream VerifiedBytes(EngineInfo e, string? manual)
    {
        using Stream src = manual == null ? getBundled(e.Archive) : Storage.ReadLocal(manual, 60000000);
        string ext = manual == null ? ".zip" : Path.GetExtension(manual).ToLowerInvariant();
        var copy = new MemoryStream(checked((int)e.Size));
        if (ext == ".exe")
        {
            Verify(src, e);
            src.CopyTo(copy);
        }
        else if (ext == ".zip")
        {
            if (Convert.ToHexString(SHA256.HashData(src)) != e.ZipHash) throw new InputError("组件包校验失败，请确认协议和行舟版本。");
            src.Position = 0;
            using var zip = new ZipArchive(src, ZipArchiveMode.Read, true);
            if (zip.Entries.Count != 1 || zip.Entries[0].FullName != e.Name || zip.Entries[0].Length != e.Size)
                throw new InputError("组件包内容不符。");
            using var payload = zip.Entries[0].Open();
            payload.CopyTo(copy);
        }
        else throw new InputError("请选择行舟组件 ZIP 或对应内核 EXE。");
        return CheckedCopy(copy, e);
    }
    public string Prepare(string mode, string? manual = null)
    {
        var e = Describe(mode);
        string dest = Location(e);
        lock (DestLocks.GetOrAdd(dest, static _ => new object()))
        {
            if (manual == null)
            {
                // Never load a damaged image. Replacing it is safe only if the
                // existing path itself still has our private ownership and ACL.
                try { if (Installed(mode)) return dest; }
                catch (InputError) { Storage.Protect(dest); }
            }
            using var copy = VerifiedBytes(e, manual);
            Storage.Atomic(dest, copy.GetBuffer().AsSpan(0, checked((int)copy.Length)));
            using var check = OpenVerified(mode);
            return check.Name;
        }
    }
    public static Protocol? VendorHint(string path)
    {
        // Never start a vendor installer/executable or treat its name as trust.
        var n = Path.GetFileName(path).ToLowerInvariant();
        if (Regex.IsMatch(n, @"^wireguard(?:-installer|-amd64-[0-9.]+)?\.(exe|msi)$")) return Protocol.WireGuard;
        if (Regex.IsMatch(n, @"^(?:amneziawg|amneziawg-windows|amneziawg-installer)(?:[-_][a-z0-9.-]+)?\.(exe|msi)$")) return Protocol.AmneziaWG;
        return null;
    }
    public static IEnumerable<(Protocol Type, string Path)> Detect()
    {
        foreach (var root in new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.LocalApplicationData })
        {
            string folder = Environment.GetFolderPath(root);
            if (folder == "") continue;
            foreach (var rel in new[] { @"WireGuard\wireguard.exe", @"AmneziaWG\amneziawg.exe", @"Programs\WireGuard\wireguard.exe", @"Programs\AmneziaWG\amneziawg.exe" })
            {
                var path = Path.Combine(folder, rel);
                if (File.Exists(path) && VendorHint(path) is Protocol p) yield return (p, path);
            }
        }
    }
}
