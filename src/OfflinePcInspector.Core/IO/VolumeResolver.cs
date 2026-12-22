using System.Text;
using Microsoft.Win32.SafeHandles;

namespace OfflinePcInspector.Core;

/// <summary>Resolves "\\?\Volume{GUID}\" for a path's drive root via GetVolumeNameForVolumeMountPointW.</summary>
internal sealed class Win32VolumeResolver : IVolumeResolver
{
    internal static readonly Win32VolumeResolver Instance = new();

    internal static string? GetOpenedVolumeId(string? path)
    {
        if (string.IsNullOrEmpty(path)) return null;
        using SafeFileHandle handle = NativeMethods.CreateFileW(path, NativeMethods.FILE_READ_ATTRIBUTES,
            FileShare.ReadWrite | FileShare.Delete, 0, NativeMethods.OPEN_EXISTING,
            NativeMethods.FILE_FLAG_BACKUP_SEMANTICS, 0);
        if (handle.IsInvalid) return null;
        try
        {
            string finalPath = TargetFiles.GetFinalPath(handle);
            return PathText.GetGuidRoot(finalPath);
        }
        catch (IOException)
        {
            return null;
        }
    }

    public string? GetVolumeId(string path)
    {
        try
        {
            string fullPath = Path.GetFullPath(path);
            string? root = PathText.GetGuidRoot(fullPath);
            if (root == null && !fullPath.StartsWith(@"\\", StringComparison.Ordinal))
                root = Path.GetPathRoot(fullPath);
            if (string.IsNullOrEmpty(root)) return null;
            root = PathText.WithTrailingSeparator(root);
            var buffer = new StringBuilder(64);
            if (!NativeMethods.GetVolumeNameForVolumeMountPointW(root, buffer, (uint)buffer.Capacity))
                return null;
            string id = buffer.ToString();
            return PathText.GetGuidRoot(id);
        }
        catch (Exception ex) when (ex is IOException or ArgumentException or NotSupportedException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}

internal static class PathText
{
    internal static string? GetGuidRoot(string path)
    {
        const string prefix = @"\\?\Volume";
        const int guidLength = 38; // includes braces
        int separator = prefix.Length + guidLength;
        return path.Length > separator && path[separator] == '\\' &&
            path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) &&
            Guid.TryParseExact(path.AsSpan(prefix.Length, guidLength), "B", out _)
            ? path[..(separator + 1)] : null;
    }

    internal static string WithTrailingSeparator(string path) =>
        path.EndsWith('\\') ? path : path + "\\";

    /// <summary>Absolute, normalized, trailing-backslash root (ARCH_CONTRACT §2).</summary>
    internal static string NormalizeRoot(string root)
    {
        if (string.IsNullOrWhiteSpace(root)) throw new ArgumentException("Empty root.", nameof(root));
        if (root.StartsWith(@"\\", StringComparison.Ordinal) && GetGuidRoot(root) == null)
            throw new TargetBoundaryException("UNC/device roots are not allowed");
        if (!Path.IsPathFullyQualified(root))
            throw new TargetBoundaryException("root must be an absolute path");
        return WithTrailingSeparator(Path.GetFullPath(root));
    }
}
