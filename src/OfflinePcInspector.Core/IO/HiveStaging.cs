using System.Security.AccessControl;
using System.Security.Principal;

namespace OfflinePcInspector.Core;

internal sealed record StagedHive(string Directory, string SystemPath, string TargetVolumeId, HostDirectory? Host = null);

internal interface IHiveStaging
{
    /// <summary>Copies SYSTEM (+ existing SYSTEM.LOG/.LOG1/.LOG2) to a new admin-only session directory on a
    /// trusted host volume different from <paramref name="targetVolumeId"/>. Throws <see cref="StageException"/>.</summary>
    StagedHive Stage(ITargetFiles files, string targetVolumeId, List<Issue> cleanupIssues, CancellationToken ct);

    void Cleanup(StagedHive hive, List<Issue> issues);

    /// <summary>Removes app-owned leftover session directories (only after a successful/unneeded pre-unload).</summary>
    void CleanupStale(string targetVolumeId, List<Issue> issues);
}

/// <summary>
/// ARCH_CONTRACT §2: the original offline hive is never mounted directly (RegLoadKeyW has no read-only
/// option and may create files). Source files are only read from the target; copies go to
/// %ProgramData%\OfflinePcInspector\HiveStaging\session-* (Administrators + SYSTEM only, inheritance off).
/// Incomplete copy, change during copy, low space or no safe storage aborts the registry stage.
/// </summary>
internal sealed class HiveStaging : IHiveStaging
{
    private const string ConfigDir = @"Windows\System32\config";
    private const string SessionPrefix = "session-";
    private static readonly string[] OptionalLogs = { "SYSTEM.LOG", "SYSTEM.LOG1", "SYSTEM.LOG2" };
    private static readonly SecurityIdentifier Administrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier SystemAccount = new(WellKnownSidType.LocalSystemSid, null);

    private readonly string _baseDir;
    private readonly IVolumeResolver _resolver;

    internal HiveStaging(IVolumeResolver resolver, string? baseDir = null)
    {
        _resolver = resolver;
        _baseDir = baseDir ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "OfflinePcInspector", "HiveStaging");
    }

    public StagedHive Stage(ITargetFiles files, string targetVolumeId, List<Issue> cleanupIssues, CancellationToken ct)
    {
        HostDirectory host = HostDirectory.Open(_baseDir, targetVolumeId, _resolver, CreateSecureDirectory);
        try
        {
            VerifySecureDirectory(host.Path);
            string session = Path.Combine(host.Path, SessionPrefix + Guid.NewGuid().ToString("N"));
            if (Directory.Exists(session)) throw new TargetBoundaryException("staging session exists");
            CreateSecureDirectory(session);
            try
            {
                VerifySecureDirectory(session);
                CopyHiveSet(files, session, ct);
                return new StagedHive(session, Path.Combine(session, "SYSTEM"), targetVolumeId, host);
            }
            catch
            {
                TryDeleteSession(session, cleanupIssues);
                throw;
            }
        }
        catch
        {
            host.Dispose();
            throw;
        }
    }

    private static void CopyHiveSet(ITargetFiles files, string session, CancellationToken ct)
    {
        var sources = new List<(string Name, Stream Stream, long Length, long Timestamp)>();
        try
        {
            foreach (string name in OptionalLogs.Prepend("SYSTEM"))
            {
                ct.ThrowIfCancellationRequested();
                Stream? source = OpenSource(files, name);
                if (source == null) continue;
                try { sources.Add((name, source, source.Length, ModificationTime(source))); }
                catch { source.Dispose(); throw; }
            }

            if (!NativeMethods.GetDiskFreeSpaceExW(session, out ulong available, out _, out _))
                throw new StageException("Offline:StagingSpace", Status.IoError,
                    System.Runtime.InteropServices.Marshal.GetLastPInvokeError());
            if (available < (ulong)sources.Sum(source => source.Length) + 64UL * 1024 * 1024)
                throw new StageException("Offline:StagingSpace", Status.IoError, 112);

            byte[] buffer = new byte[128 * 1024];
            foreach (var source in sources)
            {
                ct.ThrowIfCancellationRequested();
                using var copy = new FileStream(Path.Combine(session, source.Name), FileMode.CreateNew, FileAccess.Write, FileShare.None);
                int count;
                while ((count = source.Stream.Read(buffer)) != 0)
                {
                    ct.ThrowIfCancellationRequested();
                    if (copy.Length + count > source.Length) throw StagingChanged();
                    copy.Write(buffer.AsSpan(0, count));
                }
                copy.Flush(flushToDisk: true);
                if (copy.Length != source.Length) throw StagingChanged();
            }

            foreach (string name in OptionalLogs.Prepend("SYSTEM"))
            {
                ct.ThrowIfCancellationRequested();
                using Stream? current = OpenSource(files, name);
                var original = sources.Find(source => source.Name == name);
                if (current == null && original.Stream == null) continue;
                if (current == null || original.Stream == null || original.Stream.Length != original.Length ||
                    current.Length != original.Length || ModificationTime(original.Stream) != original.Timestamp ||
                    ModificationTime(current) != original.Timestamp || !SameFile(original.Stream, current))
                    throw StagingChanged();
            }
        }
        finally
        {
            foreach (var source in sources) source.Stream.Dispose();
        }
    }

    private static Stream? OpenSource(ITargetFiles files, string name)
    {
        try { return files.OpenRead(Path.Combine(ConfigDir, name)); }
        catch (Exception ex) when (name != "SYSTEM" && ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
    }

    private static long ModificationTime(Stream stream) => stream is FileStream file
        ? File.GetLastWriteTimeUtc(file.SafeFileHandle).Ticks : 0;

    private static bool SameFile(Stream original, Stream current)
    {
        if (original is not FileStream first || current is not FileStream second) return true;
        return NativeMethods.GetFileInformationByHandle(first.SafeFileHandle, out var a) &&
               NativeMethods.GetFileInformationByHandle(second.SafeFileHandle, out var b) &&
               a.VolumeSerialNumber == b.VolumeSerialNumber && a.FileIndexHigh == b.FileIndexHigh &&
               a.FileIndexLow == b.FileIndexLow;
    }

    private static StageException StagingChanged() => new("Offline:StagingChanged", Status.Changed, null);

    private static void CreateSecureDirectory(string path)
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.SetOwner(Administrators);
        foreach (SecurityIdentifier sid in new[] { Administrators, SystemAccount })
        {
            security.AddAccessRule(new FileSystemAccessRule(sid,
                FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
        }
        new DirectoryInfo(path).Create(security);
    }

    private static void VerifySecureDirectory(string path)
    {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new TargetBoundaryException("staging directory is a reparse point");
        DirectorySecurity security = new DirectoryInfo(path).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
        if (!security.AreAccessRulesProtected || !IsTrusted(security.GetOwner(typeof(SecurityIdentifier))) ||
            security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
                .Any(rule => rule.AccessControlType == AccessControlType.Allow && !IsTrusted(rule.IdentityReference)))
            throw new TargetBoundaryException("staging directory is not administrator-only");
    }

    private static bool IsTrusted(IdentityReference? sid) => Administrators.Equals(sid) || SystemAccount.Equals(sid);

    public void Cleanup(StagedHive hive, List<Issue> issues)
    {
        using HostDirectory? reopened = hive.Host == null ? HostDirectory.Open(_baseDir, hive.TargetVolumeId, _resolver) : null;
        HostDirectory host = hive.Host ?? reopened!;
        VerifySecureDirectory(host.Path);
        string expected = Path.Combine(host.Path, Path.GetFileName(hive.Directory));
        if (!string.Equals(expected, hive.Directory, StringComparison.OrdinalIgnoreCase))
            throw new TargetBoundaryException("staging host volume changed");
        TryDeleteSession(expected, issues);
    }

    public void CleanupStale(string targetVolumeId, List<Issue> issues)
    {
        try
        {
            using HostDirectory host = HostDirectory.Open(_baseDir, targetVolumeId, _resolver);
            VerifySecureDirectory(host.Path);
            foreach (string dir in Directory.EnumerateDirectories(host.Path, SessionPrefix + "*"))
                TryDeleteSession(dir, issues);
        }
        catch (IOException ex) when (ErrorMap.Classify(ex).Status == Status.Missing) { }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            issues.Add(new Issue("Offline:StaleCleanup", ErrorMap.Classify(ex).Status, ErrorMap.Classify(ex).Code));
        }
    }

    private static void TryDeleteSession(string dir, List<Issue> issues)
    {
        try
        {
            string name = Path.GetFileName(dir);
            if (!name.StartsWith(SessionPrefix, StringComparison.Ordinal) ||
                !Guid.TryParseExact(name[SessionPrefix.Length..], "N", out _)) return;
            VerifySecureDirectory(dir);
            foreach (string file in Directory.EnumerateFiles(dir))
            {
                using (HostDirectory.OpenExisting(file, NativeMethods.FILE_READ_ATTRIBUTES, FileShare.ReadWrite, directory: false)) { }
                File.Delete(file);
            }
            Directory.Delete(dir);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            issues.Add(new Issue("Offline:StagingCleanup", ErrorMap.Classify(ex).Status, ErrorMap.Classify(ex).Code));
        }
    }
}
