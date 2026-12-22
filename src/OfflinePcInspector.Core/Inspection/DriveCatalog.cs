namespace OfflinePcInspector.Core;

/// <summary>
/// "DriveScanner": enumerates lettered drives and letterless volumes, probes Windows\System32\config\SYSTEM read-only
/// and decides Live vs Offline by comparing volume GUIDs with the running SystemDrive (ARCH_CONTRACT §2).
/// A false File.Exists is never used as proof of absence: not-ready / locked / denied are distinct statuses.
/// Each Scan() starts a new generation.
/// </summary>
public sealed class DriveCatalog : IDriveCatalog
{
    internal const string SystemHiveRelative = @"Windows\System32\config\SYSTEM";
    private static long s_generation;
    private readonly IVolumeResolver _resolver;
    private readonly Func<IEnumerable<DriveInfo>> _drives;
    private readonly Func<IEnumerable<string>> _volumeRoots;

    public DriveCatalog() : this(Win32VolumeResolver.Instance, DriveInfo.GetDrives, WindowsStorage.EnumerateVolumeRoots) { }

    internal DriveCatalog(IVolumeResolver resolver, Func<IEnumerable<DriveInfo>> drives,
        Func<IEnumerable<string>>? volumeRoots = null)
    {
        _resolver = resolver;
        _drives = drives;
        _volumeRoots = volumeRoots ?? (() => Array.Empty<string>());
    }

    /// <summary>Generation of the latest scan (targets from older scans are stale).</summary>
    public static long CurrentGeneration => Interlocked.Read(ref s_generation);

    public (IReadOnlyList<Field<Target>> Targets, int? OfflineDiskCount) ScanWithDiskStatus(CancellationToken ct)
    {
        var targets = Scan(ct);
        ct.ThrowIfCancellationRequested();
        return (targets, WindowsStorage.CountOfflineDisks());
    }

    public IReadOnlyList<Field<Target>> Scan(CancellationToken ct)
    {
        long generation = Interlocked.Increment(ref s_generation);
        string systemRoot = SystemRoot;
        string? systemVolume = _resolver.GetVolumeId(systemRoot);
        var results = new List<Field<Target>>();

        foreach (DriveInfo drive in _drives())
        {
            ct.ThrowIfCancellationRequested();
            string root;
            try
            {
                if (drive.DriveType is not (DriveType.Fixed or DriveType.Removable)) continue;
                root = PathText.NormalizeRoot(drive.Name);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
            {
                continue;
            }
            results.Add(Probe(root, generation, systemRoot, systemVolume));
        }

        var listed = results.Select(entry => entry.Value!.VolumeId).ToHashSet(StringComparer.OrdinalIgnoreCase);
        IReadOnlyDictionary<string, WindowsStorage.PartitionInfo>? partitions = null;
        try
        {
            foreach (string root in _volumeRoots())
            {
                ct.ThrowIfCancellationRequested();
                if (listed.Contains(root) ||
                    WindowsStorage.GetMountPaths(root)?.Any(path => path is [_, ':', '\\']) == true)
                    continue;

                var (fileSystem, size, volumeError) = WindowsStorage.GetVolumeInfo(root);
                if (fileSystem is not null && !fileSystem.Equals("NTFS", StringComparison.OrdinalIgnoreCase))
                    continue;

                Field<Target> entry = Probe(root, generation, systemRoot, systemVolume);
                if (entry.Value is not { Mode: Mode.Offline } target ||
                    (entry.Status == Status.Missing && volumeError == null))
                    continue;

                partitions ??= WindowsStorage.GetPartitions();
                partitions.TryGetValue(root, out var partition);
                if (partition?.IsEfiOrRecovery == true && entry.Status != Status.Ok)
                    continue;

                if (volumeError is int code && entry.Status != Status.Ok)
                {
                    Status status = entry.Status == Status.Missing ? Status.Unknown : entry.Status;
                    entry = entry with
                    {
                        Status = status,
                        Issues = entry.Issues.Append(new Issue("Drive:VolumeInformation", status, code)).ToArray(),
                    };
                }

                if (listed.Add(root))
                    results.Add(entry with
                    {
                        Value = target with
                        {
                            IsLetterless = true,
                            LetterlessVolumeSizeBytes = size ?? partition?.Size,
                            DiskNumber = partition?.DiskNumber,
                            IsPartitionOffline = partition?.IsOffline == true,
                            CanTemporarilyActivate = systemVolume != null && target.VolumeId.Length != 0 &&
                                partition is { IsOffline: true, IsBootOrSystem: false, IsEfiOrRecovery: false } &&
                                volumeError == NativeMethods.ERROR_NOT_READY,
                        },
                    });
            }
        }
        catch (System.ComponentModel.Win32Exception)
        {
            // Keep the lettered and previously discovered targets if volume enumeration is interrupted.
        }
        return results;
    }

    internal Field<Target> Probe(string root, long generation, string systemRoot, string? systemVolume)
    {
        var issues = new List<Issue>();
        string? volume = _resolver.GetVolumeId(root);
        bool sameLetter = string.Equals(root, systemRoot, StringComparison.OrdinalIgnoreCase);
        bool live;
        bool distinguishable = true;
        if (volume != null && systemVolume != null)
            live = string.Equals(volume, systemVolume, StringComparison.OrdinalIgnoreCase) || sameLetter;
        else
        {
            live = sameLetter;
            distinguishable = sameLetter;   // cannot tell it apart from the system volume → offline load forbidden
            issues.Add(new Issue("Drive:VolumeId", Status.Unknown, null));
        }

        var target = new Target(root, volume ?? string.Empty, generation, live ? Mode.Live : Mode.Offline);

        // Readiness / BitLocker lock / ACL on the drive root.
        try
        {
            _ = File.GetAttributes(root);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            var (status, code) = ErrorMap.Classify(ex);
            if (code == NativeMethods.ERROR_NOT_READY) status = Status.Unknown;
            issues.Add(new Issue("Drive:Root", status, code));
            return Fields.Of(status, target, issues);
        }

        Status hive;
        try
        {
            var files = new TargetFiles(root, target.VolumeId);
            files.CheckFile(SystemHiveRelative);
            hive = Status.Ok;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            var (status, code) = ErrorMap.Classify(ex);
            hive = status;
            issues.Add(new Issue("Drive:SystemHive", status, code));
        }

        if (hive == Status.Ok && !distinguishable)
        {
            issues.Add(new Issue("Drive:Indistinguishable", Status.Invalid, null));
            return Fields.Of(Status.Invalid, target, issues);
        }
        return Fields.Of(hive, target, issues);
    }

    internal static string SystemRoot => PathText.NormalizeRoot(Path.GetPathRoot(Environment.SystemDirectory)
        ?? throw new InvalidOperationException("Windows system root is unavailable."));
}
