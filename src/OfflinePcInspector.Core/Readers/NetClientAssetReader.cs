using System.Security;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace OfflinePcInspector.Core;

/// <summary>Verifier-only trace of one asset scan (file attempt/open order, hit line and pattern).</summary>
internal sealed class AssetScanTrace
{
    internal List<string> Attempted { get; } = new();
    internal List<string> Opened { get; } = new();
    internal string? HitFile { get; set; }
    internal int HitLine { get; set; }
    internal string? HitPattern { get; set; }
}

/// <summary>
/// NetClient6 management-number reader. Implements PARSING_RULES §1–§5:
/// <list type="number">
/// <item>Install probe: Program Files (x86)\NetClient6 → Program Files\NetClient6 → ProgramData\Dr.Soft\NetClient6.</item>
/// <item>Log dir ProgramData\Dr.Soft\NetClient6 (or the target-relative #n6agent.properties path when missing).</item>
/// <item>Order: n6clientui.exe.log and rotations .1 through .3 (AssetNo).</item>
/// <item>CP949, FileShare.ReadWrite|Delete, each file last line → first line, stop at the first valid value.</item>
/// <item>JSON first; regex fallback only when the closing bracket is missing or JsonException is thrown.</item>
/// </list>
/// EquipCode/UID/EmpNo/LoginAccount/latest_empno never fill the AssetNo result; they are exposed only through
/// <see cref="ReadAuxiliary"/>. n6cfg.db / SOFTWARE hive are never touched.
/// </summary>
internal sealed class NetClientAssetReader : IAssetReader
{
    internal const string DefaultLogDir = @"ProgramData\Dr.Soft\NetClient6";
    internal const string UiLogBase = "n6clientui.exe.log";
    internal const string AgentLogBase = "n6agent.exe.log";

    private static readonly string[] InstallDirs =
    {
        @"Program Files (x86)\NetClient6",
        @"Program Files\NetClient6",
        DefaultLogDir,
    };

    private static readonly string[] PropertiesFiles =
    {
        @"Program Files (x86)\NetClient6\#n6agent.properties",
        @"Program Files\NetClient6\#n6agent.properties",
    };

    internal static readonly IReadOnlyList<string> SearchOrder = new[] { UiLogBase, UiLogBase + ".1", UiLogBase + ".2", UiLogBase + ".3" };

    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);
    private const RegexOptions Opts = RegexOptions.CultureInvariant;

    // ---- PARSING_RULES §3.1 / ARCH_CONTRACT §6.1 (UI log) ----
    private static readonly Regex UiArray = new(@"NDbQuery::QueryData\s*:\s*ParseData\(\)\s*\((\[.*\])\)\s*$", Opts, RegexTimeout);
    private static readonly Regex UiArrayStart = new(@"NDbQuery::QueryData\s*:\s*ParseData\(\)\s*\(\[", Opts, RegexTimeout);

    // PARSING_RULES §3.1 and §5: only complete AssetNo values within the observed payload.
    private static readonly Regex DamagedJsonToken = new(
        @"\G\s*(?:(?<literal>""(?:\\[^\r\n]|[^""\\\r\n])*(?:(?<closed>"")|\\?\z))|[{}\[\]:,]|[^{}\[\]:,""\s]+)",
        Opts, RegexTimeout);
    private static readonly Regex DamagedJsonEscape = new(@"\\([""\\])", Opts, RegexTimeout);

    // ---- PARSING_RULES §3.3 (auxiliary, separate fields only) ----
    private static readonly Regex EquipCodeRegex = new(@"""EquipCode""\s*:\s*""([^""]+)""", Opts, RegexTimeout);
    private static readonly Regex PropertiesPath = new(@"^\s*path\s*=\s*(.+?)\s*$", Opts | RegexOptions.IgnoreCase, RegexTimeout);

    public Field<AssetHit> Read(ITargetFiles files, CancellationToken ct) => ReadCore(files, ct, null);

    internal Field<AssetHit> ReadCore(ITargetFiles files, CancellationToken ct, AssetScanTrace? trace)
    {
        var issues = new List<Issue>();
        Status? firstAccessProblem = null;

        // 1) Install probe (absence is only concluded when all three are confirmed Missing).
        var probes = new Status[InstallDirs.Length];
        for (int i = 0; i < InstallDirs.Length; i++)
        {
            probes[i] = files.ProbeDirectory(InstallDirs[i]);
            if (probes[i] is not (Status.Ok or Status.Missing))
            {
                issues.Add(new Issue($"Asset:Probe:{i + 1}", probes[i], null));
                firstAccessProblem ??= probes[i];
            }
        }
        if (probes.All(p => p == Status.Missing))
            return Fields.Fail<AssetHit>(Status.NotInstalled, issues);

        // 2) Log directory.
        string? logDir = ResolveLogDir(files, probes[2], issues, ref firstAccessProblem);
        if (logDir == null)
            return Fields.Fail<AssetHit>(firstAccessProblem ?? Status.NoLog, issues);

        // 3) UI log and three rotations, fixed order, early exit.
        Encoding cp949 = TextDecoding.Cp949;
        int opened = 0;
        foreach (string fileName in SearchOrder)
        {
            ct.ThrowIfCancellationRequested();
            trace?.Attempted.Add(fileName);
            Stream stream;
            try
            {
                stream = files.OpenRead(Path.Combine(logDir, fileName));
            }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
            {
                continue;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
            {
                Issue issue = ErrorMap.ToIssue($"Asset:Open:{fileName}", ex);
                issues.Add(issue);
                firstAccessProblem ??= issue.Status;
                continue;
            }

            opened++;
            trace?.Opened.Add(fileName);
            AssetHit? hit;
            try
            {
                using (stream)
                    hit = ScanFile(stream, fileName, cp949, issues, trace, ct);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                Issue issue = ErrorMap.ToIssue($"Asset:Read:{fileName}", ex);
                issues.Add(issue);
                firstAccessProblem ??= issue.Status;
                continue;
            }

            if (hit != null)
                return Fields.Of(issues.Count == 0 ? Status.Ok : Status.Partial, hit, issues);
        }

        if (firstAccessProblem != null)
            return Fields.Fail<AssetHit>(firstAccessProblem.Value, issues);
        return Fields.Fail<AssetHit>(opened == 0 ? Status.NoLog : Status.Unknown, issues);
    }

    private static string? ResolveLogDir(ITargetFiles files, Status defaultProbe, List<Issue> issues, ref Status? firstAccessProblem)
    {
        if (defaultProbe == Status.Ok) return DefaultLogDir;
        if (defaultProbe == Status.Denied) return DefaultLogDir; // The file open can retry with backup semantics.
        if (defaultProbe != Status.Missing) return null;

        // PARSING_RULES §1.2 경로 폴백: "#n6agent.properties" path = C:\ProgramData → same drive-relative path on the target.
        foreach (string props in PropertiesFiles)
        {
            string? relative = ReadPropertiesPath(files, props, issues, ref firstAccessProblem);
            if (relative == null) continue;
            string candidate = Path.Combine(relative, "Dr.Soft", "NetClient6");
            Status probe = files.ProbeDirectory(candidate);
            if (probe == Status.Ok) return candidate;
            if (probe != Status.Missing)
            {
                issues.Add(new Issue("Asset:Probe:PropertiesPath", probe, null));
                firstAccessProblem ??= probe;
            }
        }
        return null;
    }

    private static string? ReadPropertiesPath(ITargetFiles files, string props, List<Issue> issues, ref Status? firstAccessProblem)
    {
        string text;
        try
        {
            using Stream s = files.OpenRead(props);
            using var reader = new StreamReader(s, TextDecoding.Cp949, detectEncodingFromByteOrderMarks: false);
            text = reader.ReadToEnd();
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
        {
            Issue issue = ErrorMap.ToIssue("Asset:Properties", ex);
            issues.Add(issue);
            firstAccessProblem ??= issue.Status;
            return null;
        }

        foreach (string raw in text.Split('\n'))
        {
            Match m;
            try { m = PropertiesPath.Match(raw.TrimEnd('\r')); }
            catch (RegexMatchTimeoutException) { continue; }
            if (!m.Success) continue;
            string value = m.Groups[1].Value.Trim().Trim('"');
            // Only "<drive>:\relative" is accepted; the drive letter is replaced by the target root.
            if (value.Length < 3 || !char.IsAsciiLetter(value[0]) || value[1] != ':' || value[2] != '\\') return null;
            string relative = value.Substring(3).TrimEnd('\\');
            if (relative.Length == 0 || relative.Contains(':') || relative.Split('\\').Any(p => p is "" or "." or ".."))
                return null;
            return relative;
        }
        return null;
    }

    private static AssetHit? ScanFile(Stream stream, string fileName, Encoding encoding,
        List<Issue> issues, AssetScanTrace? trace, CancellationToken ct)
    {
        string stage = "Asset:" + fileName;
        bool timeoutReported = false;
        foreach (LogLine line in ReverseLogLines.Read(stream, encoding, issues.Add, stage, ct))
        {
            (string? value, string pattern) result;
            try
            {
                result = MatchUi(line.Text);
            }
            catch (RegexMatchTimeoutException)
            {
                if (!timeoutReported) issues.Add(new Issue(stage + ":RegexTimeout", Status.Partial, null));
                timeoutReported = true;
                continue;
            }
            catch (InvalidOperationException)
            {
                if (!issues.Any(issue => issue.Stage == stage + ":InvalidJsonString"))
                    issues.Add(new Issue(stage + ":InvalidJsonString", Status.Partial, null));
                continue;
            }

            if (result.value != null)
            {
                if (result.pattern.EndsWith(":RegexFallback", StringComparison.Ordinal))
                    issues.Add(new Issue(stage + ":" + result.pattern, Status.Partial, null));
                if (trace != null)
                {
                    trace.HitFile = fileName;
                    trace.HitLine = line.Number;
                    trace.HitPattern = result.pattern;
                }
                return new AssetHit(result.value, Evidence.AssetNo, fileName, result.pattern);
            }
        }
        return null;
    }

    /// <summary>UI log line (PARSING_RULES §3.1). Returns (value, pattern) or (null, "").</summary>
    internal static (string? Value, string Pattern) MatchUi(string line)
    {
        if (!line.Contains("NDbQuery::QueryData", StringComparison.Ordinal) ||
            !line.Contains("ParseData()", StringComparison.Ordinal))
            return (null, string.Empty);

        Match m = UiArray.Match(line);
        if (m.Success)
        {
            try
            {
                using JsonDocument doc = JsonDocument.Parse(m.Groups[1].Value);
                if (doc.RootElement.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement element in doc.RootElement.EnumerateArray())
                    {
                        if (TryDirectString(element, "AssetNo", out string value))
                            return (value, "UI:ParseData:Json");
                    }
                }
                return (null, string.Empty);   // valid JSON without a valid AssetNo: no regex fallback
            }
            catch (JsonException)
            {
                // fall through to the regex fallback (non-standard escape / damaged JSON)
            }
        }

        // Closing "])" missing (truncated line) or JsonException. Search within the documented payload only.
        Match start = UiArrayStart.Match(line);
        if (!start.Success) return (null, string.Empty);
        string? fallback = FindDamagedString(line[(start.Index + start.Length - 1)..]);
        if (fallback != null)
            return (fallback, "UI:ParseData:RegexFallback");
        return (null, string.Empty);
    }

    private static string? FindDamagedString(string payload)
    {
        var containers = new Stack<char>();
        char previous = '\0';
        for (Match token = DamagedJsonToken.Match(payload); token.Success; token = token.NextMatch())
        {
            char current = token.ValueSpan.TrimStart()[0];
            if (current is '{' or '[')
            {
                containers.Push(current);
            }
            else if (current is '}' or ']')
            {
                if (!containers.TryPop(out char opened) || (opened == '{' ? '}' : ']') != current ||
                    containers.Count == 0)
                    break;
            }
            else if (current == '"' && (previous is '{' or ',') &&
                     containers.Count == 2 && containers.Peek() == '{' &&
                     token.Groups["literal"].ValueSpan.SequenceEqual("\"AssetNo\""))
            {
                Match colon = token.NextMatch();
                if (colon.Success && colon.Value.AsSpan().Trim().SequenceEqual(":"))
                {
                    Match valueToken = colon.NextMatch();
                    Group literal = valueToken.Groups["literal"];
                    if (literal.Success)
                    {
                        ReadOnlySpan<char> rest = payload.AsSpan(valueToken.Index + valueToken.Length).TrimStart();
                        if ((rest.IsEmpty || rest[0] is ',' or '}') &&
                            TryDecodeDamagedLiteral(literal.Value, valueToken.Groups["closed"].Success, out string value))
                            return value;
                    }
                }
            }
            previous = current;
        }
        return null;
    }

    private static bool TryDecodeDamagedLiteral(string literal, bool closed, out string value)
    {
        if (!closed)
        {
            value = string.Empty;
            return false;
        }

        try { return TextDecoding.TryValid(JsonSerializer.Deserialize<string>(literal), out value); }
        catch (JsonException)
        {
            return TextDecoding.TryValid(DamagedJsonEscape.Replace(literal[1..^1], "$1"), out value);
        }
    }

    private static bool TryDirectString(JsonElement element, string name, out string value)
    {
        value = string.Empty;
        if (element.ValueKind != JsonValueKind.Object) return false;
        foreach (JsonProperty property in element.EnumerateObject())
        {
            if (!string.Equals(property.Name, name, StringComparison.Ordinal)) continue;
            if (property.Value.ValueKind == JsonValueKind.String &&
                TextDecoding.TryValid(property.Value.GetString(), out value))
                return true;
        }
        return false;
    }

    // ------------------------------------------------------------------------------------------
    // Auxiliary identifiers (PARSING_RULES §1.3, §3.3). Separate opt-in call; never fills AssetNo.
    // ------------------------------------------------------------------------------------------

    internal AuxiliaryIds ReadAuxiliary(ITargetFiles files, CancellationToken ct)
    {
        return new AuxiliaryIds(ReadEquipCode(files, ct), ReadEmpNo(files, ct));
    }

    private static Field<AuxHit> ReadEquipCode(ITargetFiles files, CancellationToken ct)
    {
        var issues = new List<Issue>();
        foreach (string suffix in new[] { "", ".1", ".2", ".3" })
        {
            string name = AgentLogBase + suffix;
            AuxHit? hit = ScanAux(files, Path.Combine(DefaultLogDir, name), name, issues, ct, line =>
            {
                foreach (Match match in EquipCodeRegex.Matches(line))
                    if (TextDecoding.TryValid(match.Groups[1].Value, out string value))
                        return ("EquipCode", value);
                return null;
            });
            if (hit != null) return Fields.Ok(hit, issues);
        }
        return Fields.Fail<AuxHit>(issues.Count > 0 ? issues[0].Status : Status.Unknown, issues);
    }

    private static Field<AuxHit> ReadEmpNo(ITargetFiles files, CancellationToken ct)
    {
        var issues = new List<Issue>();
        // 1) n6clientui.exe.log ParseData JSON "EmpNo" / "LoginAccount"
        foreach (string suffix in new[] { "", ".1", ".2", ".3" })
        {
            string name = UiLogBase + suffix;
            AuxHit? hit = ScanAux(files, Path.Combine(DefaultLogDir, name), name, issues, ct, line =>
            {
                if (!line.Contains("NDbQuery::QueryData", StringComparison.Ordinal)) return null;
                Match m = UiArray.Match(line);
                if (!m.Success) return null;
                try
                {
                    using JsonDocument doc = JsonDocument.Parse(m.Groups[1].Value);
                    if (doc.RootElement.ValueKind != JsonValueKind.Array) return null;
                    foreach (JsonElement e in doc.RootElement.EnumerateArray())
                    {
                        if (TryDirectString(e, "EmpNo", out string emp)) return ("EmpNo", emp);
                        if (TryDirectString(e, "LoginAccount", out string login)) return ("LoginAccount", login);
                    }
                }
                catch (JsonException) { }
                return null;
            });
            if (hit != null) return Fields.Ok(hit, issues);
        }

        // 2) common.ini [userinfo] latest_empno, 3) N6UI_mirror.ini [n6bas] LoginAccount
        var iniSources = new (string Path, string Section, string Key)[]
        {
            (Path.Combine(DefaultLogDir, "common.ini"), "userinfo", "latest_empno"),
            (@"Program Files (x86)\NetClient6\N6UI_mirror.ini", "n6bas", "LoginAccount"),
            (@"Program Files\NetClient6\N6UI_mirror.ini", "n6bas", "LoginAccount"),
        };
        foreach (var (path, section, key) in iniSources)
        {
            ct.ThrowIfCancellationRequested();
            string? value = ReadIni(files, path, section, key, issues);
            if (value != null) return Fields.Ok(new AuxHit(value, System.IO.Path.GetFileName(path), key), issues);
        }
        return Fields.Fail<AuxHit>(Status.Unknown, issues);
    }

    private static AuxHit? ScanAux(ITargetFiles files, string relative, string name, List<Issue> issues,
        CancellationToken ct, Func<string, (string Key, string Value)?> match)
    {
        try
        {
            using Stream s = files.OpenRead(relative);
            foreach (LogLine line in ReverseLogLines.Read(s, TextDecoding.Cp949, issues.Add, "Aux:" + name, ct))
            {
                (string Key, string Value)? r;
                try { r = match(line.Text); }
                catch (RegexMatchTimeoutException) { continue; }
                if (r != null) return new AuxHit(r.Value.Value, name, r.Value.Key);
            }
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
        {
            issues.Add(ErrorMap.ToIssue("Aux:" + name, ex));
        }
        return null;
    }

    private static string? ReadIni(ITargetFiles files, string relative, string section, string key, List<Issue> issues)
    {
        try
        {
            using Stream s = files.OpenRead(relative);
            using var reader = new StreamReader(s, TextDecoding.Cp949, detectEncodingFromByteOrderMarks: true);
            string? current = null;
            string? line;
            while ((line = reader.ReadLine()) != null)
            {
                string t = line.Trim();
                if (t.StartsWith('[') && t.EndsWith(']')) { current = t[1..^1].Trim(); continue; }
                if (!string.Equals(current, section, StringComparison.OrdinalIgnoreCase)) continue;
                int eq = t.IndexOf('=');
                if (eq <= 0) continue;
                if (!string.Equals(t[..eq].Trim(), key, StringComparison.OrdinalIgnoreCase)) continue;
                if (TextDecoding.TryValid(t[(eq + 1)..], out string v)) return v;
            }
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
        {
            issues.Add(ErrorMap.ToIssue("Aux:" + System.IO.Path.GetFileName(relative), ex));
        }
        return null;
    }
}
