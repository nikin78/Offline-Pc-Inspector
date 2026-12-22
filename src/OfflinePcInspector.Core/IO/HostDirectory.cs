using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace OfflinePcInspector.Core;

/// <summary>Pins every directory on an output path. Existing reparse points and the target volume are rejected.</summary>
internal sealed class HostDirectory : IDisposable
{
    private readonly Stack<SafeFileHandle> _handles = new();

    private HostDirectory(string path) => Path = path;

    internal string Path { get; }

    internal static HostDirectory Open(string directory, string targetVolume, IVolumeResolver resolver,
        Action<string>? createMissing = null)
    {
        string full = PathText.NormalizeRoot(directory);
        string root = PathText.GetGuidRoot(full) ?? System.IO.Path.GetPathRoot(full)!;
        string? volume = resolver.GetVolumeId(root);
        if (string.IsNullOrEmpty(targetVolume) || string.IsNullOrEmpty(volume) ||
            string.Equals(targetVolume, volume, StringComparison.OrdinalIgnoreCase))
            throw new TargetBoundaryException("output volume is the target or unavailable");

        var pinned = new HostDirectory(volume + full[root.Length..].TrimEnd('\\'));
        try
        {
            string current = volume;
            pinned.Pin(current);
            foreach (string component in full[root.Length..].Split('\\', StringSplitOptions.RemoveEmptyEntries))
            {
                current = System.IO.Path.Combine(current, component);
                try { pinned.Pin(current); }
                catch (IOException ex) when (createMissing != null && ErrorMap.Classify(ex).Status == Status.Missing)
                {
                    createMissing(current);
                    pinned.Pin(current);
                }
            }
            return pinned;
        }
        catch
        {
            pinned.Dispose();
            throw;
        }
    }

    private void Pin(string path)
    {
        SafeFileHandle handle = OpenExisting(path, NativeMethods.FILE_READ_ATTRIBUTES, FileShare.ReadWrite, directory: true);
        _handles.Push(handle);
    }

    internal static SafeFileHandle OpenExisting(string path, uint access, FileShare share, bool directory)
    {
        SafeFileHandle handle = NativeMethods.CreateFileW(path, access, share, 0, NativeMethods.OPEN_EXISTING,
            NativeMethods.FILE_FLAG_OPEN_REPARSE_POINT | NativeMethods.FILE_FLAG_BACKUP_SEMANTICS, 0);
        if (handle.IsInvalid)
        {
            int error = Marshal.GetLastPInvokeError();
            handle.Dispose();
            throw IoError(error);
        }
        try
        {
            if (!NativeMethods.GetFileInformationByHandle(handle, out var information))
                throw IoError(Marshal.GetLastPInvokeError());
            if (information.Attributes.HasFlag(FileAttributes.ReparsePoint) ||
                information.Attributes.HasFlag(FileAttributes.Directory) != directory ||
                !directory && information.NumberOfLinks != 1 ||
                !string.Equals(TargetFiles.GetFinalPath(handle).TrimEnd('\\'), path.TrimEnd('\\'),
                    StringComparison.OrdinalIgnoreCase))
                throw new TargetBoundaryException("unexpected output handle");
            return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    private static IOException IoError(int error) => new("Output path access failed.", unchecked((int)0x80070000) | error);

    public void Dispose()
    {
        while (_handles.TryPop(out SafeFileHandle? handle)) handle.Dispose();
    }
}
