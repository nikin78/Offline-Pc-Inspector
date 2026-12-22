using System.Security;
using System.Text;
using System.Text.RegularExpressions;

namespace OfflinePcInspector.Core;

/// <summary>
/// Workgroup / join history from Windows\Debug\NetSetup.log (HANDOFF_SPEC §3.B, ARCH_CONTRACT §6.2).
/// UTF-8 BOM → strict UTF-8; no BOM → whole file strict-UTF-8 validation, otherwise CP949 from the start.
/// Lines undecodable in both encodings are excluded with a diagnostic (no replacement characters).
/// Reads first → last; "to workgroup '...'", "lpDomain:" and "lpWorkgroup:" values update the candidate only when
/// valid (outer quotes/whitespace stripped, empty/NULL/(NULL) skipped), so the last valid value wins.
/// </summary>
internal sealed class NetSetupLogParser : IJoinReader
{
    internal const string RelativePath = @"Windows\Debug\NetSetup.log";
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);

    private static readonly Regex JoinWorkgroup = new(
        @"NetpJoinWorkgroup:.*?\bto workgroup\s+'(?<v>[^']*)'", RegexOptions.CultureInvariant, RegexTimeout);
    private static readonly Regex LpValue = new(
        @"\blp(?:Domain|Workgroup)\s*:\s*(?<v>.*?)\s*$", RegexOptions.CultureInvariant, RegexTimeout);

    public Field<string> Read(ITargetFiles files, CancellationToken ct)
    {
        try
        {
            using Stream stream = files.OpenRead(RelativePath);
            return ReadLog(stream, ct);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
        {
            Issue issue = ErrorMap.ToIssue("Join:Open", ex);
            return Fields.Fail<string>(issue);
        }
    }

    private static Field<string> ReadLog(Stream stream, CancellationToken ct)
    {
        var issues = new List<Issue>();
        string? candidate = null;
        bool timeoutReported = false;
        foreach (string? line in Decode(stream, issues, ct))
        {
            ct.ThrowIfCancellationRequested();
            if (line == null) continue;
            string? raw = null;
            try
            {
                Match m = JoinWorkgroup.Match(line);
                if (m.Success) raw = m.Groups["v"].Value;
                else
                {
                    Match lp = LpValue.Match(line);
                    if (lp.Success) raw = lp.Groups["v"].Value;
                }
            }
            catch (RegexMatchTimeoutException)
            {
                if (!timeoutReported) issues.Add(new Issue("Join:RegexTimeout", Status.Partial, null));
                timeoutReported = true;
                continue;
            }

            if (raw != null && TryClean(raw, out string value))
                candidate = value;
        }

        return candidate != null
            ? Fields.Of(issues.Count == 0 ? Status.Ok : Status.Partial, candidate, issues)
            : Fields.Fail<string>(Status.Unknown, issues);
    }

    internal static bool TryClean(string raw, out string value)
    {
        string t = raw.Trim();
        while (t.Length >= 2 && (t[0] == '\'' || t[0] == '"') && t[^1] == t[0])
            t = t[1..^1].Trim();
        return TextDecoding.TryValid(t, out value);
    }

    /// <summary>Returns decoded lines in file order; null entries are excluded (undecodable) lines.</summary>
    private static IEnumerable<string?> Decode(Stream stream, List<Issue> issues, CancellationToken ct)
    {
        var bytes = new byte[16 * 1024];
        int prefix = stream.ReadAtLeast(bytes.AsSpan(0, 3), 3, throwOnEndOfStream: false);
        bool bom = TextDecoding.HasUtf8Bom(bytes.AsSpan(0, prefix));
        stream.Position = 0;
        bool utf8 = bom || IsStrictUtf8(stream, ct);
        stream.Position = bom ? 3 : 0;
        Encoding primary = utf8 ? TextDecoding.StrictUtf8 : TextDecoding.StrictCp949;
        Encoding? secondary = utf8 ? null : TextDecoding.StrictUtf8;

        using var line = new MemoryStream();
        bool excluded = false;
        int count;
        while ((count = stream.Read(bytes)) != 0)
        {
            ct.ThrowIfCancellationRequested();
            int start = 0;
            int lf;
            while ((lf = Array.IndexOf(bytes, (byte)'\n', start, count - start)) >= 0)
            {
                line.Write(bytes, start, lf - start);
                yield return TryDecode(line.GetBuffer().AsSpan(0, (int)line.Length), primary, secondary, ref excluded);
                line.SetLength(0);
                start = lf + 1;
            }
            line.Write(bytes, start, count - start);
        }
        if (line.Length > 0)
            yield return TryDecode(line.GetBuffer().AsSpan(0, (int)line.Length), primary, secondary, ref excluded);
        if (excluded)
            issues.Add(new Issue("Join:UndecodableLines", Status.Partial, null));
    }

    private static bool IsStrictUtf8(Stream stream, CancellationToken ct)
    {
        using var reader = new StreamReader(stream, TextDecoding.StrictUtf8, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
        var buffer = new char[8192];
        try
        {
            while (reader.Read(buffer) > 0) ct.ThrowIfCancellationRequested();
            return true;
        }
        catch (DecoderFallbackException) { return false; }
    }

    private static string? TryDecode(ReadOnlySpan<byte> span, Encoding primary, Encoding? secondary, ref bool excluded)
    {
        try
        {
            return primary.GetString(span).TrimEnd('\r');
        }
        catch (DecoderFallbackException) { }
        if (secondary != null)
        {
            try { return secondary.GetString(span).TrimEnd('\r'); }
            catch (DecoderFallbackException) { }
        }
        excluded = true;
        return null;
    }
}
