using System.Security.AccessControl;
namespace Xingzhou;

public sealed class Storage
{
    public string Root { get; }
    public string Folder(string name)
    {
        if (name is not ("engines" or "profiles" or "inbox" or "logs" or "updates" or "ssh")) throw new InputError("未知数据目录。");
        return PrivateDirectory(Path.Combine(PrivateDirectory(Root), name));
    }
    public string LogsFolder => Folder("logs");
    public string ProfilesFolder => Folder("profiles");
    public string UpdatesFolder => Folder("updates");
    public string SshFolder => Folder("ssh");
    public static string DefaultRoot => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "XingzhouConnect");
    public Storage(string? root = null) => Root = Path.GetFullPath(root ?? DefaultRoot);

    static readonly SecurityIdentifier CurrentUserSid = ResolveCurrentUserSid();
    static SecurityIdentifier ResolveCurrentUserSid()
    {
        using var id = WindowsIdentity.GetCurrent();
        return id.User ?? throw new InputError("请以当前 Windows 用户启动。");
    }
    static SecurityIdentifier Current => CurrentUserSid;
    static bool Owner(string sid) => sid == Current.Value || sid is "S-1-5-18" or "S-1-5-32-544";
    public static void NoLink(string path)
    {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw new InputError("不接受快捷链接或重定向目录。");
    }
    public static void Protect(string path)
    {
        NoLink(path);
        FileSystemSecurity sec = Directory.Exists(path) ? new DirectoryInfo(path).GetAccessControl() : new FileInfo(path).GetAccessControl();
        if (sec.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !Owner(owner.Value))
            throw new InputError("本地文件的所有者异常。");
        foreach (FileSystemAccessRule a in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            if (a.AccessControlType == AccessControlType.Allow && !Owner(a.IdentityReference.Value) &&
              !a.PropagationFlags.HasFlag(PropagationFlags.InheritOnly)) throw new InputError("数据目录不应允许其他账户访问。");
    }
    static string PrivateDirectory(string path)
    {
        if (!Directory.Exists(path))
        {
            var acl = new DirectorySecurity();
            acl.SetAccessRuleProtection(true, false);
            foreach (var id in new[] { Current.Value, "S-1-5-32-544", "S-1-5-18" })
                acl.AddAccessRule(new(new SecurityIdentifier(id), FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            new DirectoryInfo(path).Create(acl);
        }
        Protect(path);
        return path;
    }
    public static FileStream ReadLocal(string path, int limit)
    {
        var full = Path.GetFullPath(path);
        if (!Regex.IsMatch(full, @"^[A-Za-z]:\\") || full[2..].Contains(':') || new DriveInfo(full[..3]).DriveType == DriveType.Network)
            throw new InputError("请将文件放在本机磁盘。");
        for (var d = Path.GetDirectoryName(full); d != null; d = Path.GetDirectoryName(d)) NoLink(d);
        NoLink(full);
        var stream = new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            if (stream.Length is > 0 && stream.Length <= limit) return stream;
        }
        catch
        {
            stream.Dispose();
            throw;
        }
        stream.Dispose();
        throw new InputError("文件为空或超过大小限制。");
    }
    const int ErrorSharingViolation = unchecked((int)0x80070020);
    const int ErrorLockViolation = unchecked((int)0x80070021);
    const int AtomicMaxAttempts = 5;
    const int AtomicRetryDelayMs = 40;

    internal static bool IsTransientSharingViolation(IOException ex) =>
        ex.HResult is ErrorSharingViolation or ErrorLockViolation;

    public static void Atomic(string path, ReadOnlySpan<byte> body)
    {
        var dir = Path.GetDirectoryName(path)!; Protect(dir);
        string temp = Path.Combine(dir, ".pending-" + Guid.NewGuid().ToString("N"));
        try
        {
            using (var stream = File.Open(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None)) { stream.Write(body); stream.Flush(true); }
            for (int attempt = 1; ; attempt++)
            {
                if (File.Exists(path)) Protect(path);
                try
                {
                    if (File.Exists(path))
                    {
                        // MoveFileExW reports ERROR_ACCESS_DENIED when target is held open;
                        // probing exclusive share first surfaces genuine ERROR_SHARING_VIOLATION (0x80070020)
                        // without ever catching or retrying UnauthorizedAccessException.
                        using var exclusiveProbe = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None);
                    }
                    File.Move(temp, path, true);
                    break;
                }
                catch (IOException ex) when (IsTransientSharingViolation(ex) && attempt < AtomicMaxAttempts)
                {
                    Thread.Sleep(AtomicRetryDelayMs);
                }
            }
            Protect(path);
        }
        finally
        {
            if (File.Exists(temp))
            {
                try { File.Delete(temp); } catch { }
            }
        }
    }
    static byte[] Context(Guid id) => Encoding.UTF8.GetBytes("Xingzhou.Connect/v1/" + id.ToString("N"));
    public string FileOf(Guid id) => Path.Combine(Folder("profiles"), id.ToString("N") + ".vault");
    public void Save(Guid id, Node node)
    {
        Validation.Check(node);
        if (node.BackupNodeId == id) throw new InputError("备用节点不能指向当前节点本身。");
        if (node.SecondaryNodeId == id) throw new InputError("副出口节点不能指向当前节点本身。");
        var data = JsonSerializer.SerializeToUtf8Bytes(node);
        try
        {
            if (data.Length > 350_000) throw new InputError("配置过大，请精简规则。");
            var sealedData = ProtectedData.Protect(data, Context(id), DataProtectionScope.CurrentUser);
            Atomic(FileOf(id), sealedData);
        }
        finally { CryptographicOperations.ZeroMemory(data); }
    }
    public Node? TryLoad(Guid id) =>
        id != Guid.Empty && File.Exists(FileOf(id)) ? Load(id) : null;
    public Node Load(Guid id)
    {
        string path = FileOf(id); Protect(path);
        if (new FileInfo(path).Length > 400_000) throw new InputError("节点文件大小异常。");
        byte[] raw = ProtectedData.Unprotect(File.ReadAllBytes(path), Context(id), DataProtectionScope.CurrentUser);
        try
        {
            var n = JsonSerializer.Deserialize<Node>(raw) ?? throw new InputError("节点为空。");
            Validation.Check(n);
            if (n.BackupNodeId == id) throw new InputError("备用节点不能指向当前节点本身。");
            if (n.SecondaryNodeId == id) throw new InputError("副出口节点不能指向当前节点本身。");
            return n;
        }
        finally { CryptographicOperations.ZeroMemory(raw); }
    }
    public bool Delete(Guid id)
    {
        if (id == Guid.Empty) return false;
        string dir = ProfilesFolder;
        string path = Path.GetFullPath(Path.Combine(dir, id.ToString("N") + ".vault"));
        string prefix = dir.EndsWith(Path.DirectorySeparatorChar) ? dir : dir + Path.DirectorySeparatorChar;
        if (!path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            throw new InputError("节点路径无效。");
        if (!Path.Exists(path)) return false;
        Protect(path);
        File.Delete(path);
        return true;
    }
    public IEnumerable<Guid> NodeIds() => Directory.EnumerateFiles(Folder("profiles"), "*.vault")
        .OrderByDescending(File.GetLastWriteTimeUtc).Select(p => Guid.TryParseExact(Path.GetFileNameWithoutExtension(p), "N", out var id) ? id : Guid.Empty)
        .Where(id => id != Guid.Empty).ToArray();
}
