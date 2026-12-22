namespace OfflinePcInspector.Core;

// ARCH_CONTRACT §3 — public result model. Values only; no RegistryKey, JsonElement,
// open streams or lazy enumerators are ever stored in these records.

public enum Mode { Live, Offline, Sample }

public enum Status
{
    Ok, Partial, NotInstalled, NoLog, Unknown, Missing, Denied,
    Locked, Invalid, IoError, Busy, Changed, Cancelled, Failed
}

public enum Evidence { AssetNo }

public enum AddressMode { Static, Dhcp, Unknown }

public enum ReleaseState { NotApplicable, NotLoaded, Unloaded, Warning }
public enum VolumeReleaseState { NotApplicable, NotActivated, Restored, Warning }

public sealed record Target(string Root, string VolumeId, long Generation, Mode Mode)
{
    public ulong? LetterlessVolumeSizeBytes { get; init; }
    public bool IsLetterless { get; init; }
    public uint? DiskNumber { get; init; }
    public bool IsPartitionOffline { get; init; }
    public bool CanTemporarilyActivate { get; init; }
}

/// <summary>Diagnostic entry: stage, status and error code only (never raw log text or personal data).</summary>
public sealed record Issue(string Stage, Status Status, int? ErrorCode)
{
    public override string ToString() =>
        ErrorCode is int code ? $"{Stage}:{Status}:{code}" : $"{Stage}:{Status}";
}

public sealed record Field<T>(Status Status, T? Value, IReadOnlyList<Issue> Issues)
    where T : class;

public sealed record AssetHit(string Value, Evidence Evidence, string LogFile, string Pattern)
{
    /// <summary>PARSING_RULES §1.2 source tag, e.g. "n6clientui.exe.log (AssetNo 확정)".</summary>
    public string SourceTag => $"{LogFile} (AssetNo 확정)";

    public const string NotDetected = "미검출";

    public static string MissingReason(Status status) => status switch
    {
        Status.NotInstalled => "NetClient6 미설치",
        Status.NoLog => "n6clientui.exe.log 및 회전 로그가 디스크에 없음",
        Status.Unknown => "UI 로그에 유효한 AssetNo 없음",
        Status.Denied => "UI 로그 접근 거부",
        Status.Locked => "볼륨 잠김",
        Status.Busy => "UI 로그 사용 중",
        Status.IoError => "UI 로그 읽기 I/O 오류",
        Status.Changed => "대상 볼륨 변경됨",
        Status.Cancelled => "조회 취소됨",
        Status.Invalid => "대상 또는 로그 경로 유효하지 않음",
        _ => "관리번호 조회 실패",
    };
}

public sealed record Identity(Field<string> NetBios, Field<string> HostName, Field<string> Domain);

public sealed record AddressPair(string? IPv4, string? Mask);

public sealed record Adapter(Guid Id, string Name, AddressMode Mode,
    IReadOnlyList<AddressPair> Addresses, IReadOnlyList<string> Gateways,
    IReadOnlyList<string> Dns, IReadOnlyList<Issue> Issues);

public sealed record ReleaseReport(ReleaseState State, int Attempts, int? ErrorCode);

public sealed record InspectionReport(Target Target, DateTimeOffset ObservedAt,
    Field<AssetHit> Asset, Identity Names, Field<string> JoinFromLog,
    Field<IReadOnlyList<Adapter>> Network, ReleaseReport Release, IReadOnlyList<Issue> Issues)
{
    public VolumeReleaseState VolumeRelease { get; init; }
}

/// <summary>
/// PARSING_RULES §1.3 / §3.3 auxiliary identifiers. Returned ONLY through the separate
/// opt-in <c>NetClientAssetReader.ReadAuxiliary</c> call and never copied into <see cref="AssetHit"/>.
/// </summary>
public sealed record AuxHit(string Value, string Source, string Key);

public sealed record AuxiliaryIds(Field<AuxHit> EquipCode, Field<AuxHit> EmpNo);

internal static class Fields
{
    internal static readonly IReadOnlyList<Issue> None = Array.Empty<Issue>();

    internal static Field<T> Ok<T>(T value, IReadOnlyList<Issue>? issues = null) where T : class =>
        new(Status.Ok, value, issues ?? None);

    internal static Field<T> Of<T>(Status status, T? value, IReadOnlyList<Issue>? issues = null) where T : class =>
        new(status, value, issues ?? None);

    internal static Field<T> Fail<T>(Status status, IReadOnlyList<Issue>? issues = null) where T : class =>
        new(status, null, issues ?? None);

    internal static Field<T> Fail<T>(Issue issue) where T : class =>
        new(issue.Status, null, new[] { issue });

    internal static Identity IdentityOf(Status status, IReadOnlyList<Issue> issues) =>
        new(Fail<string>(status, issues), Fail<string>(status, issues), Fail<string>(status, issues));
}
