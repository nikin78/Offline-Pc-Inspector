using Microsoft.Win32;

namespace OfflinePcInspector.Core;

// ARCH_CONTRACT §3 — public and internal boundaries (signatures fixed by contract).

public interface IDriveCatalog
{
    IReadOnlyList<Field<Target>> Scan(CancellationToken ct);

    (IReadOnlyList<Field<Target>> Targets, int? OfflineDiskCount) ScanWithDiskStatus(CancellationToken ct) =>
        (Scan(ct), null);
}

public interface IInspectionService
{
    Task<InspectionReport> InspectAsync(Target target, CancellationToken ct);
}

public interface IInventoryCsv
{
    void AppendBesideExecutable(InspectionReport report);
}

internal interface ITargetFiles
{
    Status ProbeDirectory(string relativePath);
    Stream OpenRead(string relativePath);
}

internal interface IControlSetView
{
    IReadOnlyList<string> SubKeys(string relativeKey);
    object? Read(string relativeKey, string valueName, out RegistryValueKind kind);
}

internal interface ISystemSource : IDisposable
{
    IControlSetView OpenActiveControlSet();
    ReleaseReport Release { get; }
}

internal interface ISystemSourceFactory
{
    ISystemSource Create(Target target);
}

internal interface IAssetReader
{
    Field<AssetHit> Read(ITargetFiles files, CancellationToken ct);
}

internal interface IJoinReader
{
    Field<string> Read(ITargetFiles files, CancellationToken ct);
}

internal interface IIdentityReader
{
    Identity Read(IControlSetView view, CancellationToken ct);
}

internal interface INetworkReader
{
    Field<IReadOnlyList<Adapter>> Read(IControlSetView view, CancellationToken ct);
}

// ---- Testable Win32 / registry seams (implementation detail, not part of the public surface) ----

/// <summary>Read-only registry key handle. Dispose closes the native handle.</summary>
internal interface IRegKey : IDisposable
{
    string Name { get; }
    IRegKey? OpenSubKey(string relativePath);
    string[] GetSubKeyNames();
    object? GetValue(string valueName, out RegistryValueKind kind);
}

/// <summary>HKLM access plus RegLoadKeyW / RegUnLoadKeyW (LSTATUS return codes).</summary>
internal interface IRegistryApi
{
    IRegKey OpenLocalMachine();
    int LoadHive(string subKey, string hiveFile);
    int UnloadHive(string subKey);
}

internal interface IVolumeResolver
{
    /// <summary>Returns the "\\?\Volume{GUID}\" name of the volume containing <paramref name="path"/>, or null.</summary>
    string? GetVolumeId(string path);
}
