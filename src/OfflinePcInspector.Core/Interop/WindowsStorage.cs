using System.Collections;
using System.ComponentModel;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.CSharp.RuntimeBinder;

namespace OfflinePcInspector.Core;

internal static class WindowsStorage
{
    internal sealed record PartitionInfo(uint DiskNumber, ulong Size, bool IsOffline, bool IsBootOrSystem, string? GptType)
    {
        // MSFT_Partition GPT types for EFI and Microsoft Recovery partitions.
        internal bool IsEfiOrRecovery =>
            string.Equals(GptType, "{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(GptType, "{de94bba4-06d1-4d40-a16a-bfd50179d6ac}", StringComparison.OrdinalIgnoreCase);
    }

    internal static IEnumerable<string> EnumerateVolumeRoots()
    {
        var name = new StringBuilder(64);
        nint search = NativeMethods.FindFirstVolumeW(name, (uint)name.Capacity);
        if (search == -1)
        {
            int error = Marshal.GetLastPInvokeError();
            if (error == NativeMethods.ERROR_NO_MORE_FILES) yield break;
            throw new Win32Exception(error);
        }

        try
        {
            do
            {
                yield return name.ToString();
            } while (NativeMethods.FindNextVolumeW(search, name, (uint)name.Capacity));

            int error = Marshal.GetLastPInvokeError();
            if (error != NativeMethods.ERROR_NO_MORE_FILES) throw new Win32Exception(error);
        }
        finally
        {
            NativeMethods.FindVolumeClose(search);
        }
    }

    internal static string[]? GetMountPaths(string volume)
    {
        var paths = new char[256];
        if (!NativeMethods.GetVolumePathNamesForVolumeNameW(volume, paths, (uint)paths.Length, out uint required))
        {
            if (Marshal.GetLastPInvokeError() != NativeMethods.ERROR_MORE_DATA || required <= paths.Length)
                return null;
            paths = new char[checked((int)required)];
            if (!NativeMethods.GetVolumePathNamesForVolumeNameW(volume, paths, (uint)paths.Length, out _))
                return null;
        }
        return new string(paths).Split('\0', StringSplitOptions.RemoveEmptyEntries);
    }

    internal static (string? FileSystem, ulong? Size, int? ErrorCode) GetVolumeInfo(string volume)
    {
        var fileSystem = new StringBuilder(32);
        if (!NativeMethods.GetVolumeInformationW(volume, 0, 0, 0, 0, 0, fileSystem, (uint)fileSystem.Capacity))
            return (null, null, Marshal.GetLastPInvokeError());
        ulong? size = NativeMethods.GetDiskFreeSpaceExW(volume, out _, out ulong total, out _) ? total : null;
        return (fileSystem.ToString(), size, null);
    }

    internal static IReadOnlyDictionary<string, PartitionInfo> GetPartitions()
    {
        var partitions = new Dictionary<string, PartitionInfo>(StringComparer.OrdinalIgnoreCase);
        return ReadStorageQuery<IReadOnlyDictionary<string, PartitionInfo>>(
            "SELECT DiskNumber, Size, IsOffline, IsBoot, IsSystem, GptType, AccessPaths FROM MSFT_Partition", rows =>
        {
            foreach (object item in (IEnumerable)rows)
            {
                object? properties = null;
                try
                {
                    properties = ((dynamic)item).Properties_;
                    if (ReadWmiProperty(properties!, "AccessPaths") is not Array paths) continue;
                    var partition = new PartitionInfo(
                        Convert.ToUInt32(ReadWmiProperty(properties!, "DiskNumber"), CultureInfo.InvariantCulture),
                        Convert.ToUInt64(ReadWmiProperty(properties!, "Size"), CultureInfo.InvariantCulture),
                        ReadWmiProperty(properties!, "IsOffline") is true,
                        ReadWmiProperty(properties!, "IsBoot") is true || ReadWmiProperty(properties!, "IsSystem") is true,
                        ReadWmiProperty(properties!, "GptType") as string);
                    foreach (string path in paths.OfType<string>())
                        if (PathText.GetGuidRoot(path) is string root)
                            partitions[root] = partition;
                }
                finally
                {
                    if (properties != null) Marshal.ReleaseComObject(properties);
                    Marshal.ReleaseComObject(item);
                }
            }
            return partitions;
        }, partitions);
    }

    private static object? ReadWmiProperty(object properties, string name)
    {
        object property = ((dynamic)properties).Item(name);
        try { return ((dynamic)property).Value; }
        finally { Marshal.ReleaseComObject(property); }
    }

    internal static int? CountOfflineDisks() =>
        ReadStorageQuery<int?>("SELECT IsOffline FROM MSFT_Disk WHERE IsOffline = TRUE",
            rows => (int)((dynamic)rows).Count, null);

    // WMI Automation is built into Windows and needs no System.Management package.
    private static T ReadStorageQuery<T>(string query, Func<object, T> read, T unavailable)
    {
        object? locator = null, services = null, rows = null;
        try
        {
            Type? locatorType = Type.GetTypeFromProgID("WbemScripting.SWbemLocator");
            if (locatorType == null) return unavailable;
            locator = Activator.CreateInstance(locatorType);
            services = ((dynamic)locator!).ConnectServer(".", @"root\Microsoft\Windows\Storage");
            rows = ((dynamic)services!).ExecQuery(query);
            return read(rows!);
        }
        catch (Exception ex) when (ex is COMException or RuntimeBinderException or InvalidCastException
            or UnauthorizedAccessException or FormatException or OverflowException)
        {
            return unavailable;
        }
        finally
        {
            if (rows != null) Marshal.ReleaseComObject(rows);
            if (services != null) Marshal.ReleaseComObject(services);
            if (locator != null) Marshal.ReleaseComObject(locator);
        }
    }
}
