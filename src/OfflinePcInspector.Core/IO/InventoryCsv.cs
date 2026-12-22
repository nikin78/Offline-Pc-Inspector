using System.Globalization;
using System.Text;

namespace OfflinePcInspector.Core;

/// <summary>
/// Appends results to offline_pc_inventory.csv beside the executable (ARCH_CONTRACT §8, AGENTS.md §3):
/// UTF-8 with BOM written once, single header, RFC 4180 quoting, CRLF records, one row per adapter
/// (one PC row even without adapters). Refuses to write when the executable sits on the target volume.
/// Values only — the original sources are never reopened.
/// </summary>
public sealed class InventoryCsv : IInventoryCsv
{
    internal const string FileName = "offline_pc_inventory.csv";
    internal static readonly string[] Columns =
    {
        "조회시각", "모드", "대상", "관리번호", "관리번호상태", "출처파일", "근거", "PC이름", "호스트명", "도메인",
        "가입로그값", "어댑터GUID", "연결명", "방식", "IPv4", "마스크", "게이트웨이", "DNS", "해제상태", "진단",
    };

    private static readonly byte[] Bom = { 0xEF, 0xBB, 0xBF };
    private static readonly UTF8Encoding Utf8NoBom = new(false, true);
    private readonly IVolumeResolver _resolver;
    private readonly string _directory;

    public InventoryCsv() : this(Win32VolumeResolver.Instance, AppContext.BaseDirectory) { }

    internal InventoryCsv(IVolumeResolver resolver, string directory)
    {
        _resolver = resolver;
        _directory = directory;
    }

    public void AppendBesideExecutable(InspectionReport report)
    {
        CheckTarget(report);
        using HostDirectory output = HostDirectory.Open(_directory, report.Target.VolumeId, _resolver);
        string path = Path.Combine(output.Path, FileName);
        CheckTarget(report);
        Microsoft.Win32.SafeHandles.SafeFileHandle handle;
        try
        {
            handle = HostDirectory.OpenExisting(path, NativeMethods.GENERIC_READ | NativeMethods.GENERIC_WRITE,
                FileShare.None, directory: false);
        }
        catch (IOException ex) when (ErrorMap.Classify(ex).Status == Status.Missing)
        {
            using var newFile = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
            Append(newFile, report);
            return;
        }

        using (handle)
        using (var stream = new FileStream(handle, FileAccess.ReadWrite))
        {
            CheckTarget(report);
            Append(stream, report);
        }
    }

    private void CheckTarget(InspectionReport report)
    {
        Target target = report.Target;
        if (target.Mode == Mode.Sample || target.Generation != DriveCatalog.CurrentGeneration ||
            report.Issues.Any(issue => issue.Status is Status.Changed or Status.Cancelled) ||
            string.IsNullOrEmpty(target.VolumeId) ||
            !string.Equals(_resolver.GetVolumeId(target.Root), target.VolumeId, StringComparison.OrdinalIgnoreCase))
            throw new StageException("Csv:Target", Status.Invalid, null);
    }

    internal static void Append(Stream stream, InspectionReport report)
    {
        byte[] header = Utf8NoBom.GetBytes(string.Join(",", Columns) + "\r\n");
        if (stream.Length == 0)
        {
            stream.Write(Bom);
            stream.Write(header);
        }
        else
        {
            stream.Position = 0;
            byte[] prefix = new byte[Bom.Length + header.Length];
            int read = 0;
            while (read < prefix.Length)
            {
                int n = stream.Read(prefix, read, prefix.Length - read);
                if (n == 0) break;
                read += n;
            }
            if (read != prefix.Length || !prefix.AsSpan(0, Bom.Length).SequenceEqual(Bom) ||
                !prefix.AsSpan(Bom.Length).SequenceEqual(header))
                throw new StageException("Csv:HeaderMismatch", Status.Invalid, null);
            stream.Seek(0, SeekOrigin.End);
        }

        foreach (string[] row in Rows(report))
            stream.Write(Utf8NoBom.GetBytes(string.Join(",", row.Select(Escape)) + "\r\n"));
        stream.Flush();
    }

    internal static IEnumerable<string[]> Rows(InspectionReport r)
    {
        string observed = r.ObservedAt.ToString("yyyy-MM-dd HH:mm:ss zzz", CultureInfo.InvariantCulture);
        var diagnostics = r.Issues.Concat(r.Asset.Issues).Concat(r.Names.NetBios.Issues)
            .Concat(r.Names.HostName.Issues).Concat(r.Names.Domain.Issues).Concat(r.JoinFromLog.Issues)
            .Concat(r.Network.Issues);
        string release = r.Release.State + (r.Release.Attempts > 0 ? $"({r.Release.Attempts})" : string.Empty) +
                         (r.Release.ErrorCode is int c ? $":{c}" : string.Empty);
        if (r.VolumeRelease != VolumeReleaseState.NotApplicable)
            release += $" | Volume {r.VolumeRelease}";
        string[] pc =
        {
            observed, r.Target.Mode.ToString(), r.Target.Root,
            r.Asset.Value?.Value ?? AssetHit.NotDetected, r.Asset.Status.ToString(),
            r.Asset.Value?.LogFile ?? string.Empty, r.Asset.Value?.Evidence.ToString() ?? AssetHit.MissingReason(r.Asset.Status),
            r.Names.NetBios.Value ?? string.Empty, r.Names.HostName.Value ?? string.Empty, r.Names.Domain.Value ?? string.Empty,
            r.JoinFromLog.Value ?? string.Empty,
        };

        IReadOnlyList<Adapter> adapters = r.Network.Value ?? Array.Empty<Adapter>();
        if (adapters.Count == 0)
        {
            yield return pc.Concat(new[] { "", "", "", "", "", "", "", release, string.Join("; ", diagnostics) }).ToArray();
            yield break;
        }
        foreach (Adapter a in adapters)
        {
            yield return pc.Concat(new[]
            {
                a.Id.ToString("B"), a.Name, a.Mode.ToString(),
                string.Join(" | ", a.Addresses.Select(p => p.IPv4 ?? string.Empty)),
                string.Join(" | ", a.Addresses.Select(p => p.Mask ?? string.Empty)),
                string.Join(" | ", a.Gateways), string.Join(" | ", a.Dns), release,
                string.Join("; ", diagnostics.Concat(a.Issues)),
            }).ToArray();
        }
    }

    /// <summary>RFC 4180: quote fields containing comma, quote, CR or LF; double inner quotes.</summary>
    internal static string Escape(string field)
    {
        if (field.IndexOfAny(new[] { ',', '"', '\r', '\n' }) < 0) return field;
        return "\"" + field.Replace("\"", "\"\"") + "\"";
    }
}
