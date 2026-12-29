namespace Xingzhou;

public sealed record CleanupItem(string Category, string Name, long SizeBytes);

public sealed record CleanupScanResult(CleanupItem[] Items, long TotalBytes)
{
    public int Count => Items.Length;
}

public sealed record CleanupResult(int DeletedFiles, int DeletedDirectories, int SkippedLocked, long FreedBytes);

public static class StorageCleaner
{
    public static readonly TimeSpan DefaultMinStagingAge = TimeSpan.FromHours(6);

    static readonly Regex OldEngineFileRx = new(@"\A(?:tls|wg|awg|tcp)-[0-9A-Fa-f]{8,64}\.exe\z", RegexOptions.Compiled);
    static readonly Regex PendingEngineFileRx = new(@"\A\.pending-[0-9A-Fa-f]{16,64}\z", RegexOptions.Compiled);
    static readonly Regex StagingDirRx = new(@"\Astaging-.+\z", RegexOptions.Compiled);
    static readonly Regex UpdateBackupDirRx = new(@"\A\.update-backup-.+\z", RegexOptions.Compiled);
    static readonly Regex PendingAnyFileRx = new(@"\A\.pending-.+\z", RegexOptions.Compiled);

#if XZ_LAB
    static readonly string[] CatalogModes = ["awg", "wg"];
#else
    static readonly string[] CatalogModes = ["awg", "tcp", "tls", "wg"];
#endif

    sealed record Candidate(string Category, string Name, string RootDir, string FullPath, bool IsDirectory, long SizeBytes);

    static bool IsReparsePoint(string path)
    {
        try
        {
            return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    static bool IsStrictChild(string rootDir, string candidatePath)
    {
        string fullRoot = Path.GetFullPath(rootDir);
        string fullCandidate = Path.GetFullPath(candidatePath);
        string prefix = fullRoot.EndsWith(Path.DirectorySeparatorChar)
            ? fullRoot
            : fullRoot + Path.DirectorySeparatorChar;
        return fullCandidate.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) &&
               !string.Equals(fullCandidate, fullRoot, StringComparison.OrdinalIgnoreCase);
    }

    static HashSet<string> BuildActiveEngineWhitelist(Components components)
    {
        var active = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string mode in CatalogModes)
        {
            var info = components.Describe(mode);
            string fileName = Path.GetFileName(components.Location(info));
            if (!string.IsNullOrEmpty(fileName))
                active.Add(fileName);
        }
        return active;
    }

    static bool MeetsAge(DateTime lastWriteUtc, DateTime nowUtc, TimeSpan minAge)
    {
        if (minAge <= TimeSpan.Zero) return true;
        return (nowUtc - lastWriteUtc) >= minAge;
    }

    static long ComputeDirectorySizeSafe(string rootDir)
    {
        long total = 0;
        if (IsReparsePoint(rootDir)) return 0;
        try
        {
            foreach (string file in Directory.EnumerateFiles(rootDir))
            {
                if (IsReparsePoint(file)) continue;
                try { total += new FileInfo(file).Length; }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            }
            foreach (string sub in Directory.EnumerateDirectories(rootDir))
            {
                if (IsReparsePoint(sub)) continue;
                total += ComputeDirectorySizeSafe(sub);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return total;
    }

    static List<Candidate> CollectCandidates(
        Storage storage,
        Components components,
        string? installDir,
        TimeSpan? minStagingAge)
    {
        ArgumentNullException.ThrowIfNull(storage);
        ArgumentNullException.ThrowIfNull(components);

        TimeSpan effectiveAge = minStagingAge ?? DefaultMinStagingAge;
        if (effectiveAge < TimeSpan.Zero) effectiveAge = TimeSpan.Zero;
        DateTime nowUtc = DateTime.UtcNow;
        var candidates = new List<Candidate>();

        if (!Directory.Exists(storage.Root) || IsReparsePoint(storage.Root))
            return candidates;

        // 1. Old/orphaned engine binaries and interrupted atomic pending files in engines/.
        string enginesDir = Path.Combine(storage.Root, "engines");
        if (Directory.Exists(enginesDir) && !IsReparsePoint(enginesDir))
        {
            var whitelist = BuildActiveEngineWhitelist(components);
            try
            {
                foreach (string file in Directory.EnumerateFiles(enginesDir))
                {
                    if (!IsStrictChild(enginesDir, file) || IsReparsePoint(file)) continue;
                    string name = Path.GetFileName(file);
                    if (whitelist.Contains(name)) continue;
                    if (!OldEngineFileRx.IsMatch(name) && !PendingEngineFileRx.IsMatch(name)) continue;
                    long size = 0;
                    try { size = new FileInfo(file).Length; }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { continue; }
                    candidates.Add(new Candidate("engines", name, enginesDir, Path.GetFullPath(file), IsDirectory: false, size));
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }

        // 2. Stale staging-* directories and .tmp/.pending-* files in updates/.
        string updatesDir = Path.Combine(storage.Root, "updates");
        if (Directory.Exists(updatesDir) && !IsReparsePoint(updatesDir))
        {
            try
            {
                foreach (string sub in Directory.EnumerateDirectories(updatesDir))
                {
                    if (!IsStrictChild(updatesDir, sub) || IsReparsePoint(sub)) continue;
                    string name = Path.GetFileName(sub);
                    if (!StagingDirRx.IsMatch(name)) continue;
                    DateTime lastWrite;
                    try { lastWrite = Directory.GetLastWriteTimeUtc(sub); }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { continue; }
                    if (!MeetsAge(lastWrite, nowUtc, effectiveAge)) continue;
                    long size = ComputeDirectorySizeSafe(sub);
                    candidates.Add(new Candidate("updates", name, updatesDir, Path.GetFullPath(sub), IsDirectory: true, size));
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }

            try
            {
                foreach (string file in Directory.EnumerateFiles(updatesDir))
                {
                    if (!IsStrictChild(updatesDir, file) || IsReparsePoint(file)) continue;
                    string name = Path.GetFileName(file);
                    bool isTemp = name.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase) || PendingAnyFileRx.IsMatch(name);
                    if (!isTemp) continue;
                    FileInfo fi;
                    try { fi = new FileInfo(file); }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { continue; }
                    if (!MeetsAge(fi.LastWriteTimeUtc, nowUtc, effectiveAge)) continue;
                    candidates.Add(new Candidate("updates", name, updatesDir, Path.GetFullPath(file), IsDirectory: false, fi.Length));
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }

        // 3. Stale .update-backup-* directories inside installDir (when explicitly provided).
        if (!string.IsNullOrWhiteSpace(installDir))
        {
            string fullInstall = Path.GetFullPath(installDir);
            if (Directory.Exists(fullInstall) && !IsReparsePoint(fullInstall))
            {
                try
                {
                    foreach (string sub in Directory.EnumerateDirectories(fullInstall))
                    {
                        if (!IsStrictChild(fullInstall, sub) || IsReparsePoint(sub)) continue;
                        string name = Path.GetFileName(sub);
                        if (!UpdateBackupDirRx.IsMatch(name)) continue;
                        DateTime lastWrite;
                        try { lastWrite = Directory.GetLastWriteTimeUtc(sub); }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { continue; }
                        if (!MeetsAge(lastWrite, nowUtc, effectiveAge)) continue;
                        long size = ComputeDirectorySizeSafe(sub);
                        candidates.Add(new Candidate("backup", name, fullInstall, Path.GetFullPath(sub), IsDirectory: true, size));
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            }
        }

        return candidates;
    }

    public static CleanupScanResult Scan(
        Storage storage,
        Components components,
        string? installDir = null,
        TimeSpan? minStagingAge = null)
    {
        var candidates = CollectCandidates(storage, components, installDir, minStagingAge);
        var items = candidates
            .OrderBy(c => c.Category, StringComparer.Ordinal)
            .ThenBy(c => c.Name, StringComparer.OrdinalIgnoreCase)
            .Select(c => new CleanupItem(c.Category, c.Name, c.SizeBytes))
            .ToArray();
        long total = items.Sum(i => i.SizeBytes);
        return new CleanupScanResult(items, total);
    }

    static bool DeleteDirectorySafe(string rootDir, string dir, ref long freedBytes, ref int skippedLocked)
    {
        if (!IsStrictChild(rootDir, dir) || IsReparsePoint(dir))
        {
            skippedLocked++;
            return false;
        }

        bool allClean = true;
        try
        {
            foreach (string file in Directory.EnumerateFiles(dir))
            {
                if (!IsStrictChild(dir, file) || IsReparsePoint(file))
                {
                    skippedLocked++;
                    allClean = false;
                    continue;
                }
                try
                {
                    long len = new FileInfo(file).Length;
                    File.Delete(file);
                    freedBytes += len;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    skippedLocked++;
                    allClean = false;
                }
            }

            foreach (string sub in Directory.EnumerateDirectories(dir))
            {
                if (!DeleteDirectorySafe(dir, sub, ref freedBytes, ref skippedLocked))
                    allClean = false;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            skippedLocked++;
            return false;
        }

        if (!allClean) return false;
        try
        {
            Directory.Delete(dir, recursive: false);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            skippedLocked++;
            return false;
        }
    }

    public static CleanupResult Clean(
        Storage storage,
        Components components,
        string? installDir = null,
        TimeSpan? minStagingAge = null)
    {
        var candidates = CollectCandidates(storage, components, installDir, minStagingAge);
        int deletedFiles = 0;
        int deletedDirectories = 0;
        int skippedLocked = 0;
        long freedBytes = 0;

        foreach (var item in candidates)
        {
            if (!IsStrictChild(item.RootDir, item.FullPath) || IsReparsePoint(item.FullPath))
            {
                skippedLocked++;
                continue;
            }

            if (item.IsDirectory)
            {
                if (Directory.Exists(item.FullPath) &&
                    DeleteDirectorySafe(item.RootDir, item.FullPath, ref freedBytes, ref skippedLocked))
                {
                    deletedDirectories++;
                }
            }
            else
            {
                if (!File.Exists(item.FullPath)) continue;
                try
                {
                    long len = new FileInfo(item.FullPath).Length;
                    File.Delete(item.FullPath);
                    deletedFiles++;
                    freedBytes += len;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    skippedLocked++;
                }
            }
        }

        return new CleanupResult(deletedFiles, deletedDirectories, skippedLocked, freedBytes);
    }
}
