using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace OfflinePcInspector.Core;

/// <summary>Provides a session-local DOS path to a verified host staging file if RegLoadKeyW rejects its GUID path.</summary>
internal sealed class StagedHiveDriveAlias(string deviceName, string targetDevice, List<Issue> cleanupIssues) : IDisposable
{
    private const uint RawTarget = 0x1, RemoveDefinition = 0x2, ExactMatch = 0x4, NoBroadcast = 0x8;
    private bool _disposed;

    internal static StagedHiveDriveAlias Create(string volumeRoot, List<Issue> cleanupIssues)
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        if (identity.IsSystem)
            throw new StageException("Offline:HiveAliasScope", Status.Denied, null);

        var buffer = new StringBuilder(4096);
        string volume = volumeRoot[4..^1];  // Volume{GUID}
        if (NativeMethods.QueryDosDeviceW(volume, buffer, (uint)buffer.Capacity) == 0)
            throw new StageException("Offline:HiveAliasQuery", Status.Failed, Marshal.GetLastPInvokeError());
        string device = buffer.ToString().Split('\0')[0];
        const string prefix = @"\Device\HarddiskVolume";
        if (!device.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ||
            !uint.TryParse(device.AsSpan(prefix.Length), out _))
            throw new StageException("Offline:HiveAliasDevice", Status.Invalid, null);

        uint drives = NativeMethods.GetLogicalDrives();
        for (char letter = 'Z'; letter >= 'D'; letter--)
        {
            if ((drives & (1u << (letter - 'A'))) != 0) continue;
            string name = $"{letter}:";
            if (NativeMethods.QueryDosDeviceW(name, buffer, (uint)buffer.Capacity) != 0 ||
                Marshal.GetLastPInvokeError() != NativeMethods.ERROR_FILE_NOT_FOUND)
                continue;
            if (!NativeMethods.DefineDosDeviceW(RawTarget | NoBroadcast, name, device))
                throw new StageException("Offline:HiveAliasDefine", Status.Failed, Marshal.GetLastPInvokeError());
            return new StagedHiveDriveAlias(name, device, cleanupIssues);
        }
        throw new StageException("Offline:HiveAliasLetter", Status.Busy, null);
    }

    internal string GetVerifiedPath(string volumeRoot, string stagedPath)
    {
        string path = deviceName + @"\" + stagedPath[volumeRoot.Length..];
        using SafeFileHandle file = NativeMethods.CreateFileW(path, NativeMethods.FILE_READ_ATTRIBUTES,
            FileShare.ReadWrite | FileShare.Delete, 0, NativeMethods.OPEN_EXISTING, NativeMethods.FILE_FLAG_OPEN_REPARSE_POINT, 0);
        if (file.IsInvalid)
            throw new StageException("Offline:HiveAliasOpen", Status.Failed, Marshal.GetLastPInvokeError());
        if (!string.Equals(TargetFiles.GetFinalPath(file), stagedPath, StringComparison.OrdinalIgnoreCase))
            throw new TargetBoundaryException("hive alias points outside the verified staging path");
        return path;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        if (!NativeMethods.DefineDosDeviceW(RawTarget | RemoveDefinition | ExactMatch | NoBroadcast, deviceName, targetDevice))
            cleanupIssues.Add(new Issue("Offline:HiveAliasRemove", Status.Failed, Marshal.GetLastPInvokeError()));
    }
}
