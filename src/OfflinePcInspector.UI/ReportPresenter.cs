using System.ComponentModel;
using System.Globalization;
using System.Text;
using OfflinePcInspector.Core;

namespace OfflinePcInspector.UI;

/// <summary>
/// Pure presentation helpers that map Core records into Korean UI labels, sorted/filtered
/// adapter rows, warning banners, safe-removal indicators, and clipboard summaries.
/// </summary>
internal static class ReportPresenter
{
    internal sealed record DriveOption(Field<Target> Entry, string DisplayText)
    {
        public Target Target => Entry.Value!;
        public bool CanInspect => Target.CanTemporarilyActivate || !Target.IsLetterless || Entry.Status == Status.Ok ||
            (!Target.IsPartitionOffline && Entry.Status != Status.Locked && GetDriveError(Entry) != 21);
        public override string ToString() => DisplayText;
    }

    internal sealed record AdapterRow(
        string Name,
        string ModeText,
        bool IsStatic,
        bool HasIp,
        string IPv4,
        string SubnetMask,
        string Gateway,
        string Dns,
        string Note);

    internal sealed record ReleaseBadge(string Text, ReleaseTone Tone);

    internal enum ReleaseTone { Safe, Warning, Live, Neutral }

    internal static (List<DriveOption> Options, int HiddenNonOsCount) BuildDriveOptions(IReadOnlyList<Field<Target>> scanned)
    {
        var options = new List<DriveOption>();
        int hiddenNonOs = 0;

        foreach (Field<Target> item in scanned)
        {
            if (item.Value is null)
                continue;

            Target target = item.Value;
            if (target.Mode == Mode.Offline && item.Status == Status.Missing)
            {
                hiddenNonOs++;
                continue;
            }

            options.Add(new DriveOption(item, FormatDriveOption(item)));
        }

        // Prefer inspectable offline Windows drives first, then Live OS, then warning drives.
        options.Sort((a, b) => GetDriveSortOrder(a.Entry).CompareTo(GetDriveSortOrder(b.Entry)));
        return (options, hiddenNonOs);
    }

    private static int GetDriveSortOrder(Field<Target> item)
    {
        Target t = item.Value!;
        if (t.Mode == Mode.Offline && item.Status == Status.Ok) return 0;
        if (t.Mode == Mode.Live) return 1;
        return 2;
    }

    internal static string FormatDriveOption(Field<Target> item)
    {
        Target t = item.Value!;
        if (t.Mode == Mode.Live)
            return $"{t.Root}  [현재 실행 중인 OS · Live Test]";

        if (t.IsLetterless)
        {
            int guidStart = t.Root.IndexOf('{') + 1;
            string volume = $"Volume{{{t.Root.Substring(guidStart, 8)}…}}";
            string device = t.DiskNumber is uint disk ? $"Disk {disk}" : volume;
            string capacity = t.LetterlessVolumeSizeBytes is ulong size ? $"{size / 1_073_741_824d:0.0} GB" : "용량 미확인";
            if (item.Status == Status.Ok)
                return $"[문자 없음 · {device} · {capacity} (NTFS) - 오프라인 Windows OS 감지]";
            if (t.CanTemporarilyActivate)
                return $"[문자 없음 · {device} · {capacity} · 볼륨 오프라인 (임시 온라인 조회 가능)]";

            string reason = GetDriveError(item) switch
            {
                21 => $"ERROR_NOT_READY (21) · {new Win32Exception(21).Message}",
                int code => $"Win32 {code} · {new Win32Exception(code).Message}",
                _ => FormatStatus(item.Status),
            };
            return $"[문자 없음 · {device} · {capacity} · 접근 불가: {reason}]";
        }

        return item.Status switch
        {
            Status.Ok => $"{t.Root}  [오프라인 Windows OS 감지]",
            Status.Locked => $"{t.Root}  [BitLocker 잠김 · 조회 불가]",
            Status.Denied => $"{t.Root}  [접근 거부 · 권한/ACL 확인 필요]",
            Status.Invalid => $"{t.Root}  [볼륨 식별 불가 · 오프라인 로드 금지]",
            Status.IoError => $"{t.Root}  [I/O 오류 · 장치 상태 확인 필요]",
            _ => $"{t.Root}  [준비 안 됨 / 상태 미확인]",
        };
    }

    private static int? GetDriveError(Field<Target> item) =>
        item.Issues.FirstOrDefault(issue => issue.Status != Status.Missing && issue.ErrorCode != null)?.ErrorCode;

    internal static string FormatAssetValue(Field<AssetHit> asset) =>
        asset.Value?.Value ?? AssetHit.NotDetected;

    internal static string FormatAssetSource(Field<AssetHit> asset)
    {
        if (asset.Value is { } hit)
            return hit.Pattern.EndsWith(":RegexFallback", StringComparison.Ordinal)
                ? $"{hit.SourceTag} · 손상 로그 폴백" : hit.SourceTag;

        return AssetHit.MissingReason(asset.Status);
    }

    internal static string FormatTargetAndControlSet(Target target) =>
        target.Mode switch
        {
            Mode.Live => $"{target.Root} (Live Test · CurrentControlSet)",
            Mode.Offline => $"{target.Root} (오프라인 · Active ControlSet [Select\\Current])",
            _ => $"{target.Root} ({target.Mode})",
        };

    internal static string FormatFieldValue(Field<string> field, string emptyFallback = "미확인")
    {
        if (!string.IsNullOrWhiteSpace(field.Value))
            return field.Value;

        return field.Status switch
        {
            Status.Ok or Status.Missing or Status.Unknown => emptyFallback,
            _ => $"{emptyFallback} ({FormatStatus(field.Status)})",
        };
    }

    internal static string FormatDomainOrWorkgroup(Field<string> domain, Field<string> joinFromLog)
    {
        bool hasDomain = !string.IsNullOrWhiteSpace(domain.Value);
        bool hasJoin = !string.IsNullOrWhiteSpace(joinFromLog.Value);

        if (hasDomain && hasJoin)
            return $"도메인: {domain.Value}  (NetSetup.log 이력: {joinFromLog.Value})";
        if (hasDomain)
            return $"도메인: {domain.Value}";
        if (hasJoin)
            return $"작업 그룹: {joinFromLog.Value}  (NetSetup.log)";

        if (joinFromLog.Status is Status.Missing or Status.NoLog)
            return "미확인 (도메인 없음 · NetSetup.log 없음)";
        if (joinFromLog.Status is not (Status.Ok or Status.Unknown))
            return $"미확인 ({FormatStatus(joinFromLog.Status)})";
        return "미확인 (작업 그룹/도메인 정보 없음)";
    }

    internal static ReleaseBadge FormatReleaseBadge(InspectionReport report)
    {
        ReleaseBadge hive = FormatHiveReleaseBadge(report);
        return report.VolumeRelease switch
        {
            VolumeReleaseState.Restored => hive with { Text = hive.Text + " · 볼륨 오프라인 복원 완료" },
            VolumeReleaseState.Warning => new ReleaseBadge(hive.Text + " · 볼륨 원복 경고", ReleaseTone.Warning),
            VolumeReleaseState.NotActivated => new ReleaseBadge(hive.Text + " · 볼륨 임시 온라인 미완료", ReleaseTone.Warning),
            _ => hive,
        };
    }

    private static ReleaseBadge FormatHiveReleaseBadge(InspectionReport report)
    {
        ReleaseReport rel = report.Release;
        bool hasChanged = report.Issues.Any(i => i.Status == Status.Changed);
        if (hasChanged)
            return new ReleaseBadge("대상 드라이브 교체/변경 감지 — 새로고침 필요", ReleaseTone.Warning);

        if (rel.State == ReleaseState.Unloaded && report.Issues.Any(i => i.Stage == "Offline:ProcessVolume"))
            return new ReleaseBadge("SYSTEM 하이브 언로드 완료 · 실행 위치 또는 작업 폴더의 볼륨 확인 필요 — 호스트 드라이브에서 다시 실행하세요.",
                ReleaseTone.Warning);

        return rel.State switch
        {
            ReleaseState.Unloaded => new ReleaseBadge(
                $"안전 제거 가능 (앱 기준 · SYSTEM 하이브 언로드 완료, 시도 {rel.Attempts}회)",
                ReleaseTone.Safe),
            ReleaseState.Warning => new ReleaseBadge(FormatUnloadWarning(rel), ReleaseTone.Warning),
            ReleaseState.NotApplicable => new ReleaseBadge(
                "Live OS 자가 테스트 (오프라인 하이브 미마운트)",
                ReleaseTone.Live),
            _ => new ReleaseBadge(
                "오프라인 하이브 미로드 상태",
                ReleaseTone.Neutral),
        };
    }

    internal static string FormatUnloadWarning(ReleaseReport release) =>
        $"언로드 경고 (시도 {release.Attempts}회{(release.ErrorCode is int code ? $", 코드 {code}" : string.Empty)}) — 안전 제거 보류";

    internal static List<string> BuildWarnings(InspectionReport report)
    {
        var warnings = new List<string>();

        if (report.Release.State == ReleaseState.Warning)
        {
            string codeText = report.Release.ErrorCode is int c ? $" (오류 코드: {c})" : string.Empty;
            warnings.Add($"SYSTEM 하이브 언로드 경고: 시도 {report.Release.Attempts}회{codeText}. 다른 프로세스 점유 여부를 확인한 뒤 분리하세요.");
        }
        if (report.VolumeRelease == VolumeReleaseState.Warning)
            warnings.Add("볼륨 상태 또는 디스크 쓰기 차단을 원복하지 못했습니다. 진단 코드와 디스크 관리 상태를 확인하세요.");
        if (report.Issues.FirstOrDefault(issue => issue.Stage == "Volume:Mount") is { ErrorCode: int mountError })
            warnings.Add($"NTFS 탑재 실패 (Win32 {mountError}) · {new Win32Exception(mountError).Message}");

        if (report.Asset.Value is null)
        {
            warnings.Add($"관리번호 {FormatAssetValue(report.Asset)} ({FormatAssetSource(report.Asset)})");
        }

        if (report.Asset.Status == Status.Partial)
            warnings.Add("관리번호 탐색 중 일부 상위 로그 접근 오류 또는 경고가 발생했습니다.");

        if (report.JoinFromLog.Value is null && string.IsNullOrWhiteSpace(report.Names.Domain.Value))
        {
            string reason = report.JoinFromLog.Status == Status.Missing
                ? "NetSetup.log 파일 없음"
                : FormatStatus(report.JoinFromLog.Status);
            warnings.Add($"작업 그룹 미확인 ({reason})");
        }

        if (report.Names.NetBios.Value is null && report.Names.HostName.Value is null)
            warnings.Add($"PC 이름/호스트명 조회 실패 ({FormatStatus(report.Names.NetBios.Status)})");

        if (report.Network.Value is null)
            warnings.Add($"네트워크 어댑터 조회 실패 ({FormatStatus(report.Network.Status)})");

        var allIssues = report.Issues
            .Concat(report.Asset.Issues)
            .Concat(report.Names.NetBios.Issues)
            .Concat(report.Names.HostName.Issues)
            .Concat(report.Names.Domain.Issues)
            .Concat(report.JoinFromLog.Issues)
            .Concat(report.Network.Issues)
            .Distinct()
            .ToList();

        if (allIssues.Count > 0)
            warnings.Add("진단 코드: " + string.Join(", ", allIssues.Select(i => i.ToString())));

        return warnings;
    }

    internal static List<AdapterRow> BuildAdapterRows(InspectionReport report, bool hideWithoutIp, out int totalCount, out int hiddenCount)
    {
        IReadOnlyList<Adapter> adapters = report.Network.Value ?? Array.Empty<Adapter>();
        totalCount = adapters.Count;

        var rows = adapters
            .Select((a, idx) =>
            {
                bool hasIp = a.Addresses.Any(p => !string.IsNullOrWhiteSpace(p.IPv4));
                string modeText = a.Mode switch
                {
                    AddressMode.Static => "고정 IP",
                    AddressMode.Dhcp => "DHCP (마지막 저장)",
                    _ => "미확인",
                };
                string ipv4 = string.Join(" | ", a.Addresses.Select(p => string.IsNullOrWhiteSpace(p.IPv4) ? "-" : p.IPv4));
                string mask = string.Join(" | ", a.Addresses.Select(p => string.IsNullOrWhiteSpace(p.Mask) ? "-" : p.Mask));
                string gw = a.Gateways.Count > 0 ? string.Join(" | ", a.Gateways) : "-";
                string dns = a.Dns.Count > 0 ? string.Join(" | ", a.Dns) : "-";
                string note = a.Issues.Count > 0 ? string.Join("; ", a.Issues.Select(i => i.ToString())) : string.Empty;

                var row = new AdapterRow(a.Name, modeText, a.Mode == AddressMode.Static, hasIp,
                    a.Addresses.Count > 0 ? ipv4 : "-",
                    a.Addresses.Count > 0 ? mask : "-",
                    gw, dns, note);

                int rank = (a.Mode == AddressMode.Static, hasIp) switch
                {
                    (true, true) => 0,
                    (true, false) => 1,
                    (false, true) => 2,
                    _ => 3,
                };
                return (Row: row, Rank: rank, Index: idx);
            })
            .OrderBy(x => x.Rank)
            .ThenBy(x => x.Index)
            .Select(x => x.Row)
            .ToList();

        if (hideWithoutIp)
        {
            var filtered = rows.Where(r => r.HasIp).ToList();
            hiddenCount = rows.Count - filtered.Count;
            return filtered;
        }

        hiddenCount = 0;
        return rows;
    }

    internal static string BuildClipboardSummary(InspectionReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine("[Offline PC Inspector 조회 요약]");
        sb.AppendLine($"조회 시각: {report.ObservedAt.ToString("yyyy-MM-dd HH:mm:ss zzz", CultureInfo.InvariantCulture)}");
        sb.AppendLine($"대상 드라이브: {FormatTargetAndControlSet(report.Target)}");
        sb.AppendLine($"NetClient6 관리번호: {FormatAssetValue(report.Asset)}");
        sb.AppendLine($"관리번호 출처: {FormatAssetSource(report.Asset)}");
        sb.AppendLine($"PC 이름 (NetBIOS): {FormatFieldValue(report.Names.NetBios)}");
        sb.AppendLine($"호스트명 (TCP/IP): {FormatFieldValue(report.Names.HostName)}");
        sb.AppendLine($"작업 그룹 / 도메인: {FormatDomainOrWorkgroup(report.Names.Domain, report.JoinFromLog)}");
        sb.AppendLine("보조 식별자 (EquipCode / EmpNo): 기본 미수집 (관리번호와 별도)");
        sb.AppendLine($"하이브 해제 상태: {FormatReleaseBadge(report).Text}");

        List<AdapterRow> adapters = BuildAdapterRows(report, hideWithoutIp: false, out _, out _);
        sb.AppendLine($"네트워크 어댑터 ({adapters.Count}개):");
        if (adapters.Count == 0)
        {
            sb.AppendLine("  - (조회된 어댑터 없음)");
        }
        else
        {
            foreach (AdapterRow a in adapters)
            {
                sb.AppendLine($"  - [{a.ModeText}] {a.Name} | IP: {a.IPv4} | 마스크: {a.SubnetMask} | 게이트웨이: {a.Gateway} | DNS: {a.Dns}");
            }
        }

        List<string> warnings = BuildWarnings(report);
        if (warnings.Count > 0)
        {
            sb.AppendLine("주의/진단:");
            foreach (string w in warnings)
                sb.AppendLine($"  * {w}");
        }

        return sb.ToString().TrimEnd();
    }

    internal static string FormatStatus(Status status) =>
        status switch
        {
            Status.Ok => "정상",
            Status.Partial => "일부 성공",
            Status.NotInstalled => "미설치",
            Status.NoLog => "로그 없음",
            Status.Unknown => "미확인",
            Status.Missing => "없음",
            Status.Denied => "접근 거부",
            Status.Locked => "볼륨 잠김",
            Status.Invalid => "유효하지 않음",
            Status.IoError => "I/O 오류",
            Status.Busy => "사용 중",
            Status.Changed => "대상 변경됨",
            Status.Cancelled => "취소됨",
            Status.Failed => "실패",
            _ => status.ToString(),
        };
}
