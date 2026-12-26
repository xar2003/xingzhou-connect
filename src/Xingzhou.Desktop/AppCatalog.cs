using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Windows.Interop;
using DrawingIcon = System.Drawing.Icon;

namespace Xingzhou.Desktop;

internal sealed record DiscoveredApp(
    string ExeName,
    string DisplayName,
    string? FullPath,
    bool Running,
    bool Visible,
    int ProcessCount);

internal static class AppCatalog
{
    const uint ProcessQueryLimitedInformation = 0x1000;
    const int MaxDisplayNameLength = 42;
    const int MaxIconCacheEntries = 512;

    static readonly string WindowsDirPrefix = ResolveWindowsDirPrefix();
    static readonly (string Token, string Value)[] SafeKnownFolders = BuildSafeKnownFolders();
    static readonly Regex IconIndexSuffixRx = new(@",\s*-?\d+\s*$", RegexOptions.Compiled);

    static readonly SemaphoreSlim IconGate = new(4, 4);
    static readonly ConcurrentDictionary<string, ImageSource?> IconCache = new(StringComparer.OrdinalIgnoreCase);

    static readonly HashSet<string> IgnoredExeNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Idle.exe", "System.exe", "Registry.exe", "smss.exe", "csrss.exe", "wininit.exe",
        "winlogon.exe", "services.exe", "lsass.exe", "fontdrvhost.exe", "dwm.exe",
        "Memory Compression.exe", "Secure System.exe", "svchost.exe", "conhost.exe",
        "RuntimeBroker.exe", "sihost.exe", "ctfmon.exe", "taskhostw.exe", "dllhost.exe",
        "SearchIndexer.exe", "StartMenuExperienceHost.exe", "ShellExperienceHost.exe",
        "TextInputHost.exe", "WmiPrvSE.exe", "spoolsv.exe", "msedgewebview2.exe",
        "crashpad_handler.exe", "crashreporter.exe", "squirrel.exe", "update.exe",
        "werfault.exe", "cefsharp.browsersubprocess.exe",
        "Xingzhou.Connect.exe", "sing-box.exe"
    };

    static readonly string[] OwnBinaryPrefixes =
    [
        "xz-", "tls-", "wg-", "awg-", "tcp-"
    ];

    static readonly string[] InstalledNoisePrefixes =
    [
        "unins", "uninstall", "updater", "setup"
    ];

    delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll")]
    static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
        int dwProcessId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool QueryFullProcessImageNameW(
        IntPtr hProcess,
        uint dwFlags,
        [Out] char[] lpExeName,
        ref int lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool CloseHandle(IntPtr hObject);

    static string ResolveWindowsDirPrefix()
    {
        try
        {
            string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (!string.IsNullOrWhiteSpace(win))
                return win.TrimEnd('\\') + "\\";
        }
        catch { }
        return @"C:\Windows\";
    }

    static (string Token, string Value)[] BuildSafeKnownFolders()
    {
        var specs = new (string Token, Environment.SpecialFolder Folder)[]
        {
            ("%LocalAppData%", Environment.SpecialFolder.LocalApplicationData),
            ("%AppData%", Environment.SpecialFolder.ApplicationData),
            ("%ProgramFiles(x86)%", Environment.SpecialFolder.ProgramFilesX86),
            ("%ProgramFiles%", Environment.SpecialFolder.ProgramFiles),
            ("%UserProfile%", Environment.SpecialFolder.UserProfile)
        };
        var result = new List<(string, string)>(specs.Length);
        foreach (var (token, folder) in specs)
        {
            try
            {
                string val = Environment.GetFolderPath(folder);
                if (!string.IsNullOrWhiteSpace(val))
                    result.Add((token, val.TrimEnd('\\')));
            }
            catch { }
        }
        return [.. result];
    }

    static bool HasDisallowedChars(string text)
    {
        foreach (char c in text)
        {
            if (char.IsControl(c) || CharUnicodeInfo.GetUnicodeCategory(c) == UnicodeCategory.Format)
                return true;
        }
        return false;
    }

    internal static bool IsValidExeName(string? exe) =>
        !string.IsNullOrEmpty(exe) &&
        exe == exe.Trim() &&
        exe.Length is >= 5 and <= 164 &&
        exe.IndexOfAny(Path.GetInvalidFileNameChars()) < 0 &&
        exe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
        !HasDisallowedChars(exe);

    internal static bool IsSafeLocalExe(string? path)
    {
        if (string.IsNullOrEmpty(path) || path.Length is < 8 or > 320)
            return false;
        if (!char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\')
            return false;
        if (!path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            return false;
        if (HasDisallowedChars(path) || path.IndexOfAny(Path.GetInvalidPathChars()) >= 0)
            return false;
        if (!IsValidExeName(Path.GetFileName(path)))
            return false;

        string canonical;
        try { canonical = Path.GetFullPath(path); }
        catch { return false; }
        if (!string.Equals(canonical, path, StringComparison.Ordinal))
            return false;

        try
        {
            if (new DriveInfo(path[..3]).DriveType != DriveType.Fixed)
                return false;
        }
        catch
        {
            return false;
        }

        try
        {
            if (!File.Exists(path))
                return false;
            var fileAttrs = File.GetAttributes(path);
            if ((int)fileAttrs == -1 ||
                fileAttrs.HasFlag(FileAttributes.ReparsePoint) ||
                fileAttrs.HasFlag(FileAttributes.Directory) ||
                fileAttrs.HasFlag(FileAttributes.Offline))
                return false;

            string? dir = Path.GetDirectoryName(path);
            while (!string.IsNullOrEmpty(dir))
            {
                var dirAttrs = File.GetAttributes(dir);
                if ((int)dirAttrs == -1 ||
                    dirAttrs.HasFlag(FileAttributes.ReparsePoint) ||
                    dirAttrs.HasFlag(FileAttributes.Offline) ||
                    !dirAttrs.HasFlag(FileAttributes.Directory))
                    return false;

                string? parent = Path.GetDirectoryName(dir);
                if (string.Equals(parent, dir, StringComparison.OrdinalIgnoreCase))
                    break;
                dir = parent;
            }
            return true;
        }
        catch
        {
            return false;
        }
    }

    internal static bool IsExcludedPath(string? fullPath)
    {
        if (string.IsNullOrWhiteSpace(fullPath))
            return false;
        if (fullPath.StartsWith(WindowsDirPrefix, StringComparison.OrdinalIgnoreCase))
            return true;
        if (fullPath.Length >= 11 && fullPath.AsSpan(2).StartsWith(@"\Windows\", StringComparison.OrdinalIgnoreCase))
            return true;
        if (fullPath.Contains(@"\Windows Defender\", StringComparison.OrdinalIgnoreCase) ||
            fullPath.Contains(@"\Windows Defender Advanced Threat Protection\", StringComparison.OrdinalIgnoreCase))
            return true;
        if (fullPath.Contains("windows.immersivecontrolpanel", StringComparison.OrdinalIgnoreCase))
            return true;

        int waIdx = fullPath.IndexOf(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase);
        if (waIdx >= 0)
        {
            ReadOnlySpan<char> tail = fullPath.AsSpan(waIdx + @"\WindowsApps\".Length);
            if (tail.StartsWith("Microsoft.Windows.", StringComparison.OrdinalIgnoreCase) ||
                tail.StartsWith("MicrosoftWindows.", StringComparison.OrdinalIgnoreCase) ||
                tail.Contains("SecHealth", StringComparison.OrdinalIgnoreCase) ||
                tail.Contains("StorePurchase", StringComparison.OrdinalIgnoreCase) ||
                tail.Contains("DesktopAppInstaller", StringComparison.OrdinalIgnoreCase) ||
                tail.Contains("windows.immersivecontrolpanel", StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    internal static bool IsExcludedExeName(string? exe, bool installedOnly)
    {
        if (string.IsNullOrWhiteSpace(exe))
            return true;
        if (IgnoredExeNames.Contains(exe))
            return true;
        foreach (string prefix in OwnBinaryPrefixes)
        {
            if (exe.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        if (installedOnly)
        {
            foreach (string prefix in InstalledNoisePrefixes)
            {
                if (exe.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
        }
        return false;
    }

    static string SanitizeDisplayName(string? raw, string fallback)
    {
        if (!string.IsNullOrWhiteSpace(raw))
        {
            var sb = new StringBuilder(Math.Min(raw.Length, MaxDisplayNameLength + 4));
            bool prevSpace = false;
            foreach (char c in raw.Trim())
            {
                if (char.IsControl(c) || CharUnicodeInfo.GetUnicodeCategory(c) == UnicodeCategory.Format)
                    continue;
                if (char.IsWhiteSpace(c))
                {
                    if (!prevSpace && sb.Length > 0)
                    {
                        sb.Append(' ');
                        prevSpace = true;
                    }
                    continue;
                }
                sb.Append(c);
                prevSpace = false;
            }
            string cleaned = sb.ToString().Trim();
            if (cleaned.Length > 0)
                return ClampDisplayName(cleaned);
        }
        return ClampDisplayName(fallback);
    }

    static string ClampDisplayName(string value)
    {
        if (value.Length <= MaxDisplayNameLength)
            return value;
        int cut = MaxDisplayNameLength - 1;
        if (cut > 0 && char.IsHighSurrogate(value[cut - 1]))
            cut--;
        return value[..cut].TrimEnd() + "…";
    }

    static string FallbackDisplayName(string exeName)
    {
        string bare = Path.GetFileNameWithoutExtension(exeName);
        return SanitizeDisplayName(bare, exeName);
    }

    static string ReadFriendlyDisplayName(string? safeFullPath, string exeName)
    {
        string fallback = FallbackDisplayName(exeName);
        if (string.IsNullOrEmpty(safeFullPath))
            return fallback;
        try
        {
            var info = FileVersionInfo.GetVersionInfo(safeFullPath);
            string? candidate = !string.IsNullOrWhiteSpace(info.FileDescription)
                ? info.FileDescription
                : info.ProductName;
            return SanitizeDisplayName(candidate, fallback);
        }
        catch
        {
            return fallback;
        }
    }

    internal static (string ExeName, string DisplayName, string? SafeFullPath)? TryDescribeLocalExe(string? rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
            return null;
        string trimmed = rawPath.Trim();
        if (IsSafeLocalExe(trimmed))
        {
            string exe = Path.GetFileName(trimmed);
            string display = ReadFriendlyDisplayName(trimmed, exe);
            return (exe, display, trimmed);
        }
        string fallbackName = Path.GetFileName(trimmed);
        if (IsValidExeName(fallbackName))
            return (fallbackName, FallbackDisplayName(fallbackName), null);
        return null;
    }

    static HashSet<int> GetVisibleWindowPids()
    {
        var pids = new HashSet<int>();
        try
        {
            EnumWindows((hWnd, lParam) =>
            {
                if (IsWindowVisible(hWnd))
                {
                    _ = GetWindowThreadProcessId(hWnd, out uint pid);
                    if (pid != 0 && pid <= int.MaxValue)
                        pids.Add((int)pid);
                }
                return true;
            }, IntPtr.Zero);
        }
        catch { }
        return pids;
    }

    static string? TryQueryProcessPath(int pid)
    {
        IntPtr handle = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (handle == IntPtr.Zero)
            return null;
        try
        {
            char[] buffer = new char[1024];
            int size = buffer.Length;
            if (QueryFullProcessImageNameW(handle, 0, buffer, ref size) && size > 0)
                return new string(buffer, 0, size);
            return null;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    static bool IsRichDisplayName(string displayName, string exeName)
    {
        string bare = FallbackDisplayName(exeName);
        return !string.IsNullOrWhiteSpace(displayName) &&
               !string.Equals(displayName, bare, StringComparison.OrdinalIgnoreCase) &&
               !string.Equals(displayName, exeName, StringComparison.OrdinalIgnoreCase);
    }

    public static List<DiscoveredApp> ScanRunning()
    {
        var visiblePids = GetVisibleWindowPids();
        var map = new Dictionary<string, DiscoveredApp>(StringComparer.OrdinalIgnoreCase);
        using var self = Process.GetCurrentProcess();
        int currentSession = self.SessionId;
        int selfId = self.Id;
        string selfExe = self.ProcessName + ".exe";

        Process[] procs;
        try { procs = Process.GetProcesses(); }
        catch { return []; }

        foreach (var proc in procs)
        {
            using (proc)
            {
                try
                {
                    if (proc.Id == selfId || proc.SessionId != currentSession || proc.SessionId == 0)
                        continue;

                    string? queriedPath = TryQueryProcessPath(proc.Id);
                    string exe;
                    string? safePath = null;
                    string displayName;

                    if (!string.IsNullOrEmpty(queriedPath))
                    {
                        if (IsExcludedPath(queriedPath))
                            continue;
                        exe = Path.GetFileName(queriedPath);
                        if (!IsValidExeName(exe) ||
                            exe.Equals(selfExe, StringComparison.OrdinalIgnoreCase) ||
                            IsExcludedExeName(exe, installedOnly: false))
                            continue;

                        if (IsSafeLocalExe(queriedPath))
                            safePath = queriedPath;

                        displayName = ReadFriendlyDisplayName(safePath, exe);
                    }
                    else
                    {
                        string rawName = proc.ProcessName;
                        if (string.IsNullOrWhiteSpace(rawName))
                            continue;
                        exe = rawName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? rawName : rawName + ".exe";
                        if (!IsValidExeName(exe) ||
                            exe.Equals(selfExe, StringComparison.OrdinalIgnoreCase) ||
                            IsExcludedExeName(exe, installedOnly: false))
                            continue;

                        displayName = FallbackDisplayName(exe);
                    }

                    bool isVisible = visiblePids.Contains(proc.Id);
                    if (map.TryGetValue(exe, out var existing))
                    {
                        string? bestPath = existing.FullPath ?? safePath;
                        string bestDisplay = existing.DisplayName;
                        if (!IsRichDisplayName(bestDisplay, existing.ExeName) && IsRichDisplayName(displayName, exe))
                            bestDisplay = displayName;
                        else if (!existing.Visible && isVisible && IsRichDisplayName(displayName, exe))
                            bestDisplay = displayName;

                        map[exe] = existing with
                        {
                            DisplayName = bestDisplay,
                            FullPath = bestPath,
                            Visible = existing.Visible || isVisible,
                            ProcessCount = existing.ProcessCount + 1
                        };
                    }
                    else
                    {
                        map[exe] = new DiscoveredApp(exe, displayName, safePath, Running: true, Visible: isVisible, ProcessCount: 1);
                    }
                }
                catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or UnauthorizedAccessException) { }
            }
        }

        return map.Values
            .OrderByDescending(static a => a.Visible)
            .ThenBy(static a => a.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static a => a.ExeName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    static string? ExtractRegistryExePath(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return null;

        string s = raw.Trim();
        if (s.StartsWith('"'))
        {
            int endQuote = s.IndexOf('"', 1);
            if (endQuote > 1)
                s = s[1..endQuote].Trim();
            else
                s = s.Trim('"').Trim();
            s = IconIndexSuffixRx.Replace(s, "").Trim();
        }
        else
        {
            s = IconIndexSuffixRx.Replace(s, "").Trim().Trim('"').Trim();
        }

        if (s.Length == 0 || HasDisallowedChars(s))
            return null;

        foreach (var (token, value) in SafeKnownFolders)
        {
            if (s.Contains(token, StringComparison.OrdinalIgnoreCase))
                s = s.Replace(token, value, StringComparison.OrdinalIgnoreCase);
        }

        if (s.StartsWith('%'))
            return null;

        if (s.Length >= 8 && char.IsAsciiLetter(s[0]) && s[1] == ':' && s[2] == '\\' && !s.Contains("..", StringComparison.Ordinal))
        {
            while (s.Contains(@"\\", StringComparison.Ordinal))
                s = s.Replace(@"\\", @"\", StringComparison.Ordinal);
        }

        return IsSafeLocalExe(s) ? s : null;
    }

    static void ScanUninstallKey(RegistryKey root, Dictionary<string, (DiscoveredApp App, bool FromUninstall)> map)
    {
        string[] subNames;
        try { subNames = root.GetSubKeyNames(); }
        catch { return; }

        foreach (string subName in subNames)
        {
            try
            {
                using var sub = root.OpenSubKey(subName, writable: false);
                if (sub == null) continue;

                object? sysComp = sub.GetValue("SystemComponent");
                if (sysComp is int scInt && scInt == 1) continue;
                if (sysComp is string scStr && scStr.Trim() == "1") continue;

                object? parentKey = sub.GetValue("ParentKeyName");
                if (parentKey != null && parentKey is not "") continue;

                string? rawIcon = sub.GetValue("DisplayIcon", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                string? safePath = ExtractRegistryExePath(rawIcon);
                if (safePath == null || IsExcludedPath(safePath)) continue;

                string exe = Path.GetFileName(safePath);
                if (!IsValidExeName(exe) || IsExcludedExeName(exe, installedOnly: true)) continue;

                string? regName = sub.GetValue("DisplayName", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                string displayName = !string.IsNullOrWhiteSpace(regName)
                    ? SanitizeDisplayName(regName, FallbackDisplayName(exe))
                    : ReadFriendlyDisplayName(safePath, exe);

                var candidate = new DiscoveredApp(exe, displayName, safePath, Running: false, Visible: false, ProcessCount: 0);
                if (map.TryGetValue(exe, out var existing))
                {
                    if (!existing.FromUninstall ||
                        (!IsRichDisplayName(existing.App.DisplayName, existing.App.ExeName) && IsRichDisplayName(displayName, exe)))
                    {
                        map[exe] = (candidate, true);
                    }
                }
                else
                {
                    map[exe] = (candidate, true);
                }
            }
            catch { }
        }
    }

    static void ScanAppPathsKey(RegistryKey root, Dictionary<string, (DiscoveredApp App, bool FromUninstall)> map)
    {
        string[] subNames;
        try { subNames = root.GetSubKeyNames(); }
        catch { return; }

        foreach (string subName in subNames)
        {
            try
            {
                using var sub = root.OpenSubKey(subName, writable: false);
                if (sub == null) continue;

                string? rawDefault = sub.GetValue("", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                string? safePath = ExtractRegistryExePath(rawDefault);
                if (safePath == null || IsExcludedPath(safePath)) continue;

                string exe = Path.GetFileName(safePath);
                if (!IsValidExeName(exe) || IsExcludedExeName(exe, installedOnly: true)) continue;

                string displayName = ReadFriendlyDisplayName(safePath, exe);
                var candidate = new DiscoveredApp(exe, displayName, safePath, Running: false, Visible: false, ProcessCount: 0);
                if (!map.ContainsKey(exe))
                    map[exe] = (candidate, false);
            }
            catch { }
        }
    }

    public static List<DiscoveredApp> ScanInstalled()
    {
        var map = new Dictionary<string, (DiscoveredApp App, bool FromUninstall)>(StringComparer.OrdinalIgnoreCase);
        RegistryHive[] hives = [RegistryHive.CurrentUser, RegistryHive.LocalMachine];
        RegistryView[] views = [RegistryView.Registry64, RegistryView.Registry32];

        foreach (var hive in hives)
        {
            foreach (var view in views)
            {
                try
                {
                    using var baseKey = RegistryKey.OpenBaseKey(hive, view);
                    using (var uninstall = baseKey.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Uninstall", writable: false))
                    {
                        if (uninstall != null) ScanUninstallKey(uninstall, map);
                    }
                    using (var appPaths = baseKey.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\App Paths", writable: false))
                    {
                        if (appPaths != null) ScanAppPathsKey(appPaths, map);
                    }
                }
                catch { }
            }
        }

        return map.Values
            .Select(static v => v.App)
            .OrderBy(static a => a.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static a => a.ExeName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static List<DiscoveredApp> MergeRunningAndInstalled(
        IReadOnlyList<DiscoveredApp> running,
        IReadOnlyList<DiscoveredApp> installed)
    {
        var installedByExe = new Dictionary<string, DiscoveredApp>(StringComparer.OrdinalIgnoreCase);
        foreach (var inst in installed)
            installedByExe.TryAdd(inst.ExeName, inst);

        var result = new List<DiscoveredApp>(running.Count + installed.Count);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var run in running)
        {
            if (!seen.Add(run.ExeName))
                continue;
            if (installedByExe.TryGetValue(run.ExeName, out var inst))
            {
                string? bestPath = run.FullPath ?? inst.FullPath;
                string bestDisplay = IsRichDisplayName(run.DisplayName, run.ExeName)
                    ? run.DisplayName
                    : (IsRichDisplayName(inst.DisplayName, inst.ExeName) ? inst.DisplayName : run.DisplayName);
                result.Add(run with { FullPath = bestPath, DisplayName = bestDisplay });
            }
            else
            {
                result.Add(run);
            }
        }

        var installedOnly = installed
            .Where(inst => seen.Add(inst.ExeName))
            .OrderBy(static a => a.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static a => a.ExeName, StringComparer.OrdinalIgnoreCase);

        result.AddRange(installedOnly);
        return result;
    }

    public static Dictionary<string, (string DisplayName, string? FullPath)> BuildMetadataIndex(
        IReadOnlyList<DiscoveredApp>? running,
        IReadOnlyList<DiscoveredApp>? installed,
        IReadOnlyDictionary<string, string>? knownExePaths = null,
        IReadOnlyDictionary<string, string>? knownExeNames = null)
    {
        var index = new Dictionary<string, (string DisplayName, string? FullPath)>(StringComparer.OrdinalIgnoreCase);

        void Upsert(string exe, string displayName, string? fullPath)
        {
            if (string.IsNullOrWhiteSpace(exe)) return;
            if (index.TryGetValue(exe, out var prev))
            {
                string bestName = IsRichDisplayName(prev.DisplayName, exe)
                    ? prev.DisplayName
                    : (IsRichDisplayName(displayName, exe) ? displayName : prev.DisplayName);
                string? bestPath = prev.FullPath ?? fullPath;
                index[exe] = (bestName, bestPath);
            }
            else
            {
                index[exe] = (displayName, fullPath);
            }
        }

        if (installed != null)
        {
            foreach (var app in installed)
                Upsert(app.ExeName, app.DisplayName, app.FullPath);
        }
        if (running != null)
        {
            foreach (var app in running)
                Upsert(app.ExeName, app.DisplayName, app.FullPath);
        }
        if (knownExePaths != null)
        {
            foreach (var (exe, path) in knownExePaths)
            {
                string display = knownExeNames != null && knownExeNames.TryGetValue(exe, out var named) && !string.IsNullOrWhiteSpace(named)
                    ? named
                    : FallbackDisplayName(exe);
                Upsert(exe, display, path);
            }
        }
        return index;
    }

    public static bool TryGetCachedIcon(string? fullPath, out ImageSource? icon)
    {
        if (string.IsNullOrWhiteSpace(fullPath))
        {
            icon = null;
            return false;
        }
        return IconCache.TryGetValue(fullPath, out icon);
    }

    public static void ClearIconCache() => IconCache.Clear();

    public static async Task<ImageSource?> TryLoadIconAsync(string? fullPath, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(fullPath))
            return null;
        if (IconCache.TryGetValue(fullPath, out var cached))
            return cached;

        bool entered = false;
        try
        {
            await IconGate.WaitAsync(ct).ConfigureAwait(false);
            entered = true;

            if (IconCache.TryGetValue(fullPath, out cached))
                return cached;

            return await Task.Run(() =>
            {
                if (ct.IsCancellationRequested || !IsSafeLocalExe(fullPath))
                    return null;

                ImageSource? image = ExtractFrozenIcon(fullPath);
                if (IconCache.Count >= MaxIconCacheEntries)
                    IconCache.Clear();
                IconCache[fullPath] = image;
                return image;
            }, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return null;
        }
        catch
        {
            return null;
        }
        finally
        {
            if (entered)
                IconGate.Release();
        }
    }

    static ImageSource? ExtractFrozenIcon(string fullPath)
    {
        DrawingIcon? icon = null;
        try
        {
            try { icon = DrawingIcon.ExtractIcon(fullPath, 0, 32); }
            catch { icon = null; }

            if (icon == null)
            {
                try { icon = DrawingIcon.ExtractAssociatedIcon(fullPath); }
                catch { icon = null; }
            }

            if (icon == null)
                return null;

            var src = Imaging.CreateBitmapSourceFromHIcon(
                icon.Handle,
                Int32Rect.Empty,
                BitmapSizeOptions.FromWidthAndHeight(32, 32));
            if (!src.CanFreeze)
                return null;
            src.Freeze();
            return src;
        }
        catch
        {
            return null;
        }
        finally
        {
            icon?.Dispose();
        }
    }

    public static List<DiscoveredApp> PreviewRunningApps() =>
    [
        new("WeChat.exe", "微信", null, Running: true, Visible: true, ProcessCount: 2),
        new("msedge.exe", "Microsoft Edge", null, Running: true, Visible: true, ProcessCount: 11),
        new("chrome.exe", "Google Chrome", null, Running: true, Visible: true, ProcessCount: 8),
        new("Code.exe", "Visual Studio Code", null, Running: true, Visible: true, ProcessCount: 5),
        new("DingTalk.exe", "钉钉", null, Running: true, Visible: true, ProcessCount: 3),
        new("WeMeetApp.exe", "腾讯会议", null, Running: true, Visible: true, ProcessCount: 2),
        new("QQ.exe", "QQ", null, Running: true, Visible: true, ProcessCount: 4),
        new("WindowsTerminal.exe", "Windows Terminal", null, Running: true, Visible: true, ProcessCount: 1)
    ];

    public static List<DiscoveredApp> PreviewInstalledApps() =>
    [
        new("cloudmusic.exe", "网易云音乐", null, Running: false, Visible: false, ProcessCount: 0),
        new("wps.exe", "WPS Office", null, Running: false, Visible: false, ProcessCount: 0),
        new("steam.exe", "Steam", null, Running: false, Visible: false, ProcessCount: 0)
    ];
}
