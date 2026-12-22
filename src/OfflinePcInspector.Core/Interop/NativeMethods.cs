using System.Runtime.InteropServices;
using System.Text;
using System.Runtime.InteropServices.ComTypes;
using Microsoft.Win32.SafeHandles;

namespace OfflinePcInspector.Core;

// ARCH_CONTRACT §4 — P/Invoke declarations. UTF-16 "W" entry points, DWORD=uint, LSTATUS=int,
// HKEY/HANDLE pointer-sized. Registry functions return LSTATUS directly (no GetLastError).

[StructLayout(LayoutKind.Sequential)]
internal struct LUID { internal uint LowPart; internal int HighPart; }

[StructLayout(LayoutKind.Sequential)]
internal struct LUID_AND_ATTRIBUTES { internal LUID Luid; internal uint Attributes; }

[StructLayout(LayoutKind.Sequential)]
internal struct TOKEN_PRIVILEGES_ONE
{
    internal uint PrivilegeCount;
    internal LUID_AND_ATTRIBUTES Privileges;
}

[StructLayout(LayoutKind.Sequential)]
internal struct BY_HANDLE_FILE_INFORMATION
{
    internal FileAttributes Attributes;
    internal FILETIME CreationTime, LastAccessTime, LastWriteTime;
    internal uint VolumeSerialNumber, FileSizeHigh, FileSizeLow, NumberOfLinks, FileIndexHigh, FileIndexLow;
}

[StructLayout(LayoutKind.Sequential)]
internal struct UNICODE_STRING
{
    internal ushort Length, MaximumLength;
    internal nint Buffer;
}

[StructLayout(LayoutKind.Sequential)]
internal struct OBJECT_ATTRIBUTES
{
    internal uint Length;
    internal nint RootDirectory, ObjectName;
    internal uint Attributes;
    internal nint SecurityDescriptor, SecurityQualityOfService;
}

[StructLayout(LayoutKind.Sequential)]
internal struct IO_STATUS_BLOCK
{
    internal nint Status;
    internal nuint Information;
}

internal static class NativeMethods
{
    internal static readonly nint HKLM = (nint)unchecked((int)0x80000002);
    internal const uint TOKEN_QUERY = 0x0008, TOKEN_ADJUST_PRIVILEGES = 0x0020;
    internal const uint SE_PRIVILEGE_ENABLED = 0x00000002;
    internal const uint GENERIC_READ = 0x80000000, GENERIC_WRITE = 0x40000000, OPEN_EXISTING = 3;
    internal const uint FILE_READ_ATTRIBUTES = 0x80, FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
    internal const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
    internal const uint SYNCHRONIZE = 0x00100000, FILE_SYNCHRONOUS_IO_NONALERT = 0x20, FILE_OPEN_FOR_BACKUP_INTENT = 0x4000;
    internal const uint OBJ_CASE_INSENSITIVE = 0x40, OBJ_DONT_REPARSE = 0x1000;
    internal const int STATUS_REPARSE_POINT_ENCOUNTERED = unchecked((int)0xC000050B);
    internal const uint VOLUME_NAME_GUID = 0x1, FILE_NAME_NORMALIZED = 0x0;
    internal const uint KEY_READ_64 = 0x00020119 | 0x0100;
    internal const int ERROR_SUCCESS = 0, ERROR_FILE_NOT_FOUND = 2, ERROR_PATH_NOT_FOUND = 3,
        ERROR_ACCESS_DENIED = 5, ERROR_NOT_READY = 21, ERROR_SHARING_VIOLATION = 32,
        ERROR_LOCK_VIOLATION = 33, ERROR_MORE_DATA = 234, ERROR_INVALID_DATA = 13, ERROR_NOT_ALL_ASSIGNED = 1300;
    internal const int ERROR_NO_MORE_FILES = 18;
    internal const int ERROR_WRITE_PROTECT = 19;
    internal const int ERROR_INVALID_PARAMETER = 87, ERROR_INVALID_NAME = 123, ERROR_BAD_PATHNAME = 161;
    internal const uint IOCTL_DISK_IS_WRITABLE = 0x00070024, IOCTL_DISK_SET_DISK_ATTRIBUTES = 0x0007C0F4;
    internal const uint IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS = 0x00560000,
        IOCTL_VOLUME_ONLINE = 0x0056C008, IOCTL_VOLUME_OFFLINE = 0x0056C00C;
    internal const uint FSCTL_LOCK_VOLUME = 0x00090018, FSCTL_DISMOUNT_VOLUME = 0x00090020;
    internal const string SE_BACKUP_NAME = "SeBackupPrivilege";
    internal const string SE_RESTORE_NAME = "SeRestorePrivilege";

    [DllImport("kernel32.dll", ExactSpelling = true)]
    internal static extern nint GetCurrentProcess();

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool OpenProcessToken(nint process, uint access,
        out SafeAccessTokenHandle token);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool LookupPrivilegeValueW(string? systemName, string name, out LUID luid);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool AdjustTokenPrivileges(SafeAccessTokenHandle token,
        [MarshalAs(UnmanagedType.Bool)] bool disableAllPrivileges,
        ref TOKEN_PRIVILEGES_ONE newState, uint bufferLength,
        out TOKEN_PRIVILEGES_ONE previousState, out uint returnLength);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    internal static extern SafeFileHandle CreateFileW(string fileName, uint desiredAccess,
        FileShare shareMode, nint securityAttributes, uint creationDisposition,
        uint flagsAndAttributes, nint templateFile);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool DeviceIoControl(SafeFileHandle device, uint controlCode,
        [In] byte[]? input, uint inputSize, [Out] byte[]? output, uint outputSize,
        out uint bytesReturned, nint overlapped);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    internal static extern uint GetLogicalDrives();

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    internal static extern uint QueryDosDeviceW(string deviceName, [Out] StringBuilder target, uint capacity);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool DefineDosDeviceW(uint flags, string deviceName, string target);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool GetVolumeNameForVolumeMountPointW(string mountPoint,
        [Out] StringBuilder volumeName, uint bufferChars);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    internal static extern nint FindFirstVolumeW([Out] StringBuilder volumeName, uint bufferChars);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool FindNextVolumeW(nint search, [Out] StringBuilder volumeName, uint bufferChars);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool FindVolumeClose(nint search);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool GetVolumePathNamesForVolumeNameW(string volumeName,
        [Out] char[] paths, uint bufferChars, out uint requiredChars);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool GetVolumeInformationW(string root, nint volumeLabel, uint labelChars,
        nint serialNumber, nint maxComponentLength, nint fileSystemFlags,
        [Out] StringBuilder fileSystemName, uint fileSystemChars);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    internal static extern uint GetFinalPathNameByHandleW(SafeFileHandle file,
        [Out] StringBuilder path, uint bufferChars, uint flags);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool GetDiskFreeSpaceExW(string directory, out ulong available, out ulong total, out ulong free);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool GetFileInformationByHandle(SafeFileHandle file, out BY_HANDLE_FILE_INFORMATION information);

    [DllImport("ntdll.dll", ExactSpelling = true)]
    internal static extern int NtOpenFile(out SafeFileHandle file, uint access, in OBJECT_ATTRIBUTES attributes,
        out IO_STATUS_BLOCK status, FileShare share, uint options);

    [DllImport("ntdll.dll", ExactSpelling = true)]
    internal static extern int RtlNtStatusToDosError(int status);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern int RegOpenKeyExW(SafeRegistryHandle key, string subKey, uint options,
        uint access, out SafeRegistryHandle result);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern int RegQueryValueExW(SafeRegistryHandle key, string valueName, nint reserved,
        out uint type, [Out] byte[]? data, ref uint size);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern int RegLoadKeyW(nint hKey, string subKey, string file);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern int RegUnLoadKeyW(nint hKey, string subKey);
}
