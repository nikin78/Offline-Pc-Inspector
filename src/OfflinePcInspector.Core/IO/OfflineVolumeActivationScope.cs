using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace OfflinePcInspector.Core;

/// <summary>Temporarily mounts a letterless volume with kernel-enforced media write protection.</summary>
internal sealed class OfflineVolumeActivationScope(List<Issue> issues) : IDisposable
{
    private const FileShare DeviceShare = FileShare.ReadWrite;
    private SafeFileHandle? _disk;
    private string? _devicePath;
    private uint _diskNumber;
    private bool _ownsWriteProtection;
    private bool _ownsOnlineState;
    private bool _disposed;

    internal VolumeReleaseState Release { get; private set; } = VolumeReleaseState.NotActivated;

    internal void Activate(Target target, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!target.CanTemporarilyActivate || target.Mode != Mode.Offline || !target.IsLetterless ||
            !string.Equals(PathText.GetGuidRoot(target.Root), target.Root, StringComparison.Ordinal) ||
            !string.Equals(target.Root, target.VolumeId, StringComparison.OrdinalIgnoreCase) ||
            target.DiskNumber is not uint diskNumber)
            throw new StageException("Volume:Target", Status.Invalid, null);

        var partitions = WindowsStorage.GetPartitions();
        if (!partitions.TryGetValue(target.VolumeId, out var partition) ||
            partition is not { IsOffline: true, IsBootOrSystem: false, IsEfiOrRecovery: false } ||
            partition.DiskNumber != diskNumber || WindowsStorage.GetMountPaths(target.VolumeId) is not { Length: 0 })
            throw new StageException("Volume:StateChanged", Status.Changed, null);

        ct.ThrowIfCancellationRequested();
        string device = target.Root.TrimEnd('\\');
        using (SafeFileHandle probe = Open(device, 0, "Volume:Open"))
            CheckExtent(probe, diskNumber);
        _disk = Open(FormattableString.Invariant($@"\\.\PhysicalDrive{diskNumber}"),
            NativeMethods.GENERIC_READ | NativeMethods.GENERIC_WRITE, "Volume:OpenDisk");
        int writable = Control(_disk, NativeMethods.IOCTL_DISK_IS_WRITABLE);
        if (writable == NativeMethods.ERROR_SUCCESS)
        {
            if (partitions.Any(entry => entry.Value.DiskNumber == diskNumber && !entry.Value.IsOffline))
                throw new StageException("Volume:OtherPartitionsOnline", Status.Busy, null);

            RequireSuccess(SetWriteProtection(_disk, enabled: true), "Volume:WriteProtect");
            _ownsWriteProtection = true;
            writable = Control(_disk, NativeMethods.IOCTL_DISK_IS_WRITABLE);
        }
        if (writable != NativeMethods.ERROR_WRITE_PROTECT)
            throw new StageException("Volume:VerifyWriteProtect", Status.Denied, writable == 0 ? null : writable);

        _devicePath = device;
        _diskNumber = diskNumber;
        using (SafeFileHandle volume = Open(device, NativeMethods.GENERIC_READ | NativeMethods.GENERIC_WRITE, "Volume:Open"))
        {
            CheckExtent(volume, diskNumber);
            ct.ThrowIfCancellationRequested();
            RequireSuccess(Control(volume, NativeMethods.IOCTL_VOLUME_ONLINE), "Volume:Online");
            _ownsOnlineState = true;
        }
        // An outstanding raw handle opened while offline can prevent NTFS from mounting.
        WaitForSystemHive(target, ct);
    }

    private static void WaitForSystemHive(Target target, CancellationToken ct)
    {
        var files = new TargetFiles(target.Root, target.VolumeId);
        var watch = Stopwatch.StartNew();
        TimeSpan timeout = TimeSpan.FromSeconds(2);
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            var (fileSystem, _, error) = WindowsStorage.GetVolumeInfo(target.Root);
            Issue failure;
            if (fileSystem != null)
            {
                if (!string.Equals(fileSystem, "NTFS", StringComparison.OrdinalIgnoreCase))
                    throw new StageException("Volume:FileSystem", Status.Invalid, null);
                try
                {
                    files.CheckFile(DriveCatalog.SystemHiveRelative);
                    return;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    failure = ErrorMap.ToIssue("Volume:SystemHive", ex);
                    if (failure.Status is Status.Denied or Status.Locked or Status.Invalid)
                        throw new StageException(failure.Stage, failure.Status, failure.ErrorCode, ex);
                }
            }
            else
            {
                failure = new Issue("Volume:Mount", Status.IoError, error);
            }

            TimeSpan remaining = timeout - watch.Elapsed;
            if (remaining <= TimeSpan.Zero)
                throw new StageException(failure.Stage, failure.Status, failure.ErrorCode);
            ct.WaitHandle.WaitOne(remaining < TimeSpan.FromMilliseconds(200) ? remaining : TimeSpan.FromMilliseconds(200));
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try
        {
            if (_ownsOnlineState)
            {
                if (!RestoreOffline())
                {
                    Release = VolumeReleaseState.Warning;
                    return;
                }

                _ownsOnlineState = false;
                Release = VolumeReleaseState.Restored;
            }
        }
        catch (StageException ex)
        {
            issues.Add(ex.ToIssue());
            Release = VolumeReleaseState.Warning;
        }
        finally
        {
            try
            {
                // Keep the disk protected if we could not take the filesystem offline.
                if (_ownsWriteProtection && !_ownsOnlineState)
                {
                    int error = SetWriteProtection(_disk!, enabled: false);
                    if (error != NativeMethods.ERROR_SUCCESS)
                    {
                        issues.Add(new Issue("Volume:RestoreWriteProtect", Status.Failed, error));
                        Release = VolumeReleaseState.Warning;
                    }
                }
            }
            finally
            {
                _disk?.Dispose();
            }
        }
    }

    private bool RestoreOffline()
    {
        int writable = Control(_disk!, NativeMethods.IOCTL_DISK_IS_WRITABLE);
        if (writable != NativeMethods.ERROR_WRITE_PROTECT)
            throw new StageException("Volume:RestoreVerifyWriteProtect", Status.Denied, writable == 0 ? null : writable);

        using SafeFileHandle volume = Open(_devicePath!, NativeMethods.GENERIC_READ | NativeMethods.GENERIC_WRITE,
            "Volume:RestoreOpen");
        CheckExtent(volume, _diskNumber);
        // All inspection reads have closed and device-level protection is still active.
        // A lock can fail because Windows has a read handle. The requested dismount is still safe from writes.
        int lockError = Control(volume, NativeMethods.FSCTL_LOCK_VOLUME);
        for (int attempt = 0; lockError != NativeMethods.ERROR_SUCCESS && attempt < 3; attempt++)
        {
            Thread.Sleep(200);
            lockError = Control(volume, NativeMethods.FSCTL_LOCK_VOLUME);
        }
        if (!TryCleanup(volume, NativeMethods.FSCTL_DISMOUNT_VOLUME, "Volume:Dismount"))
        {
            if (lockError != NativeMethods.ERROR_SUCCESS)
                issues.Add(new Issue("Volume:Lock", Status.Failed, lockError));
            return false;
        }
        return TryCleanup(volume, NativeMethods.IOCTL_VOLUME_OFFLINE, "Volume:Offline");
    }

    private bool TryCleanup(SafeFileHandle device, uint code, string stage)
    {
        int error = Control(device, code);
        if (error == NativeMethods.ERROR_SUCCESS) return true;
        issues.Add(new Issue(stage, Status.Failed, error));
        return false;
    }

    private static SafeFileHandle Open(string path, uint access, string stage)
    {
        SafeFileHandle handle = NativeMethods.CreateFileW(path, access, DeviceShare, 0, NativeMethods.OPEN_EXISTING, 0, 0);
        if (!handle.IsInvalid) return handle;
        int error = Marshal.GetLastPInvokeError();
        handle.Dispose();
        throw Failure(stage, error);
    }

    private static void CheckExtent(SafeFileHandle volume, uint expectedDisk)
    {
        // x64 VOLUME_DISK_EXTENTS holding one DISK_EXTENT.
        var extents = new byte[32];
        RequireSuccess(Control(volume, NativeMethods.IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, output: extents), "Volume:DiskExtent");
        if (BitConverter.ToUInt32(extents, 0) != 1 || BitConverter.ToUInt32(extents, 8) != expectedDisk)
            throw new StageException("Volume:DiskExtent", Status.Changed, null);
    }

    private static int SetWriteProtection(SafeFileHandle disk, bool enabled)
    {
        // SET_DISK_ATTRIBUTES. Persist remains zero. Only the read-only bit is changed.
        var attributes = new byte[40];
        BitConverter.TryWriteBytes(attributes.AsSpan(0), (uint)attributes.Length);
        BitConverter.TryWriteBytes(attributes.AsSpan(8), enabled ? 2UL : 0UL);
        BitConverter.TryWriteBytes(attributes.AsSpan(16), 2UL);
        return Control(disk, NativeMethods.IOCTL_DISK_SET_DISK_ATTRIBUTES, input: attributes);
    }

    private static int Control(SafeFileHandle device, uint code, byte[]? input = null, byte[]? output = null) =>
        NativeMethods.DeviceIoControl(device, code, input, (uint)(input?.Length ?? 0),
            output, (uint)(output?.Length ?? 0), out _, 0)
            ? NativeMethods.ERROR_SUCCESS : Marshal.GetLastPInvokeError();

    private static StageException Failure(string stage, int error) => new(stage,
        error == NativeMethods.ERROR_ACCESS_DENIED ? Status.Denied : Status.IoError, error);

    private static void RequireSuccess(int error, string stage)
    {
        if (error != NativeMethods.ERROR_SUCCESS) throw Failure(stage, error);
    }
}
