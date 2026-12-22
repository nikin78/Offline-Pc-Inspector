using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace OfflinePcInspector.Core;

/// <summary>
/// Read-only file access pinned to a target root and volume (ARCH_CONTRACT §2, §4.2).
/// Opens existing items with read-only access and FileShare.ReadWrite|Delete. A volume-relative
/// open rejects reparses during name resolution, including when retrying with backup intent.
/// Never changes Environment.CurrentDirectory, never writes, never changes ACLs.
/// </summary>
internal sealed class TargetFiles : ITargetFiles
{
    private const FileShare ReadShare = FileShare.ReadWrite | FileShare.Delete;
    private readonly string _root;              // "X:\..." with trailing '\'
    private readonly string _rootBelowVolume;   // root path without the drive prefix, trailing '\'
    private readonly string _volumeId;
    private readonly Func<bool> _backupAvailable;
    private readonly Action? _validate;

    internal TargetFiles(string root, string volumeId, Func<bool>? backupAvailable = null, Action? validate = null)
    {
        _root = PathText.NormalizeRoot(root);
        string driveRoot = PathText.GetGuidRoot(_root) ?? Path.GetPathRoot(_root)
            ?? throw new TargetBoundaryException("no volume root");
        _rootBelowVolume = _root.Substring(PathText.WithTrailingSeparator(driveRoot).Length);
        _volumeId = volumeId ?? string.Empty;
        _backupAvailable = backupAvailable ?? (() => TokenPrivilegeScope.Current?.BackupRestoreEnabled == true);
        _validate = validate;
    }

    internal string Root => _root;

    public Status ProbeDirectory(string relativePath)
    {
        try
        {
            using SafeFileHandle directory = OpenPinned(relativePath, directory: true, NativeMethods.FILE_READ_ATTRIBUTES);
            return Status.Ok;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return ErrorMap.Classify(ex).Status;
        }
    }

    internal void CheckFile(string relativePath)
    {
        using SafeFileHandle handle = OpenPinned(relativePath, directory: false, NativeMethods.FILE_READ_ATTRIBUTES);
    }

    public Stream OpenRead(string relativePath)
    {
        SafeFileHandle handle = OpenPinned(relativePath, directory: false, NativeMethods.GENERIC_READ);
        try
        {
            return new FileStream(handle, FileAccess.Read);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    /// <summary>Validate a target-relative path and express it relative to the pinned volume root.</summary>
    internal string Resolve(string relativePath)
    {
        _validate?.Invoke();
        if (string.IsNullOrWhiteSpace(relativePath))
            throw new TargetBoundaryException("empty relative path");
        if (relativePath.StartsWith(@"\\", StringComparison.Ordinal) || relativePath.StartsWith("//", StringComparison.Ordinal))
            throw new TargetBoundaryException("UNC/device path");
        if (Path.IsPathRooted(relativePath) || relativePath.Contains(':'))
            throw new TargetBoundaryException("rooted path or alternate data stream");

        string[] parts = relativePath.Split('\\', '/');
        foreach (string part in parts)
        {
            if (part.Length == 0 || part == "." || part == "..")
                throw new TargetBoundaryException("empty, current or parent segment");
        }

        string full = Path.GetFullPath(Path.Combine(_root, relativePath));
        if (!full.StartsWith(_root, StringComparison.OrdinalIgnoreCase))
            throw new TargetBoundaryException("escapes target root");

        return _rootBelowVolume + relativePath.Replace('/', '\\');
    }

    private SafeFileHandle OpenPinned(string relativePath, bool directory, uint access)
    {
        string name = Resolve(relativePath);
        if (_volumeId.Length == 0) throw new TargetBoundaryException("target volume unavailable");

        using SafeFileHandle root = NativeMethods.CreateFileW(_volumeId, NativeMethods.FILE_READ_ATTRIBUTES,
            ReadShare, 0, NativeMethods.OPEN_EXISTING,
            NativeMethods.FILE_FLAG_BACKUP_SEMANTICS | NativeMethods.FILE_FLAG_OPEN_REPARSE_POINT, 0);
        if (root.IsInvalid) throw OpenError(Marshal.GetLastPInvokeError());

        SafeFileHandle handle;
        try
        {
            handle = OpenRelative(root, name, access, backup: false);
        }
        catch (IOException ex) when (ErrorMap.Win32Code(ex) == NativeMethods.ERROR_ACCESS_DENIED && _backupAvailable())
        {
            handle = OpenRelative(root, name, access, backup: true);
        }

        try
        {
            if (!NativeMethods.GetFileInformationByHandle(handle, out var info))
                throw OpenError(Marshal.GetLastPInvokeError());
            if ((info.Attributes & FileAttributes.ReparsePoint) != 0 ||
                ((info.Attributes & FileAttributes.Directory) != 0) != directory)
                throw new TargetBoundaryException("unexpected file attributes");
            if (!string.Equals(GetFinalPath(handle), _volumeId + name, StringComparison.OrdinalIgnoreCase))
                throw new TargetBoundaryException("final handle is outside the target root");

            _validate?.Invoke();
            return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    private static SafeFileHandle OpenRelative(SafeFileHandle root, string name, uint access, bool backup)
    {
        if (name.Length >= ushort.MaxValue / sizeof(char))
            throw new TargetBoundaryException("path is too long");

        GCHandle characters = GCHandle.Alloc(name, GCHandleType.Pinned);
        try
        {
            var unicodeName = new UNICODE_STRING
            {
                Length = (ushort)(name.Length * sizeof(char)),
                MaximumLength = (ushort)((name.Length + 1) * sizeof(char)),
                Buffer = characters.AddrOfPinnedObject(),
            };
            GCHandle descriptor = GCHandle.Alloc(unicodeName, GCHandleType.Pinned);
            try
            {
                var attributes = new OBJECT_ATTRIBUTES
                {
                    Length = (uint)Marshal.SizeOf<OBJECT_ATTRIBUTES>(),
                    RootDirectory = root.DangerousGetHandle(),
                    ObjectName = descriptor.AddrOfPinnedObject(),
                    Attributes = NativeMethods.OBJ_CASE_INSENSITIVE | NativeMethods.OBJ_DONT_REPARSE,
                };
                uint options = 0;
                if (access == NativeMethods.GENERIC_READ)
                {
                    access |= NativeMethods.SYNCHRONIZE;
                    options = NativeMethods.FILE_SYNCHRONOUS_IO_NONALERT;
                }
                if (backup) options |= NativeMethods.FILE_OPEN_FOR_BACKUP_INTENT;
                int status = NativeMethods.NtOpenFile(out SafeFileHandle handle, access,
                    in attributes, out _, ReadShare, options);
                if (status >= 0 && !handle.IsInvalid) return handle;
                handle.Dispose();
                if (status == NativeMethods.STATUS_REPARSE_POINT_ENCOUNTERED)
                    throw new TargetBoundaryException("reparse point in path");
                throw OpenError(NativeMethods.RtlNtStatusToDosError(status));
            }
            finally { descriptor.Free(); }
        }
        finally { characters.Free(); }
    }

    private static IOException OpenError(int code) => code switch
    {
        NativeMethods.ERROR_FILE_NOT_FOUND => new FileNotFoundException("Target file was not found."),
        NativeMethods.ERROR_PATH_NOT_FOUND => new DirectoryNotFoundException("Target directory was not found."),
        _ => new IOException($"Read-only file open failed (Win32 {code}).", unchecked((int)0x80070000) | (code & 0xFFFF)),
    };

    internal static string GetFinalPath(SafeFileHandle handle)
    {
        uint capacity = 512;
        for (int attempt = 0; attempt < 4; attempt++)
        {
            var buffer = new StringBuilder((int)capacity);
            uint length = NativeMethods.GetFinalPathNameByHandleW(handle, buffer, capacity,
                NativeMethods.VOLUME_NAME_GUID | NativeMethods.FILE_NAME_NORMALIZED);
            if (length == 0)
            {
                int error = Marshal.GetLastPInvokeError();
                throw new IOException("GetFinalPathNameByHandleW failed.", unchecked((int)0x80070000) | (error & 0xFFFF));
            }
            if (length < capacity) return buffer.ToString();
            capacity = length + 1;
        }
        throw new IOException("GetFinalPathNameByHandleW buffer growth failed.");
    }
}
