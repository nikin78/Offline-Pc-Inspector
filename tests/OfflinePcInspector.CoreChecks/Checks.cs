using System.Text;
using Microsoft.Win32;
using OfflinePcInspector.Core;

namespace OfflinePcInspector.CoreChecks;

internal sealed class CheckFailure(string name) : Exception(name);

internal static class Checks
{
    internal static void Require(bool passed, string name)
    {
        if (!passed) throw new CheckFailure(name);
    }

    internal static void Run(string samples)
    {
        SampleLogs(samples);
        Console.WriteLine("PASS samples: UI L500, agent-only logs ignored, UI rotation fallback, NetSetup (NULL)/NULL");
        AssetRules();
        JoinRules();
        NetworkRules();
        Console.WriteLine("PASS memory: asset ordering and isolation, CP949/UTF-8, network and identity");
        LifecycleChecks.Run();
        Console.WriteLine("PASS lifecycle: privilege rollback, residual mount, dispose order, load failure, cancel, unload retry and generation");
        CsvAndPaths(samples);
        Console.WriteLine("PASS output and paths: same-volume refusal, UTF-8 BOM, RFC 4180, Unicode and boundary handling");
    }

    private static void SampleLogs(string samples)
    {
        const string ui = NetClientAssetReader.UiLogBase;
        ITargetFiles files = OpenSampleRoot(Path.Combine(samples, "netclient"));
        var reader = new NetClientAssetReader();
        var trace = new AssetScanTrace();
        Field<AssetHit> primary = reader.ReadCore(files, default, trace);
        Require(primary.Value is { Evidence: Evidence.AssetNo, LogFile: ui } && trace.HitLine == 500 &&
                trace.Opened.SequenceEqual(new[] { ui }), "sample direct UI L500");

        var agentOnly = new FileView(files, path => Path.GetFileName(path).StartsWith(ui, StringComparison.Ordinal) ? null : path);
        trace = new AssetScanTrace();
        Field<AssetHit> missing = reader.ReadCore(agentOnly, default, trace);
        Require(missing is { Status: Status.NoLog, Value: null } && trace.Opened.Count == 0 &&
                trace.Attempted.SequenceEqual(NetClientAssetReader.SearchOrder), "sample agent-only ignored");

        var rotated = new FileView(files, path => Path.GetFileName(path) switch
        {
            ui => null,
            ui + ".1" => LogPath(ui),
            _ => path,
        });
        trace = new AssetScanTrace();
        Field<AssetHit> uiFallback = reader.ReadCore(rotated, default, trace);
        Require(uiFallback.Value is { Evidence: Evidence.AssetNo, LogFile: ui + ".1" } &&
                uiFallback.Value.Value == primary.Value?.Value && trace.Attempted.Count == 2, "sample rotated UI fallback");

        ITargetFiles windows = OpenSampleRoot(Path.Combine(samples, "windows"));
        var joinReader = new NetSetupLogParser();
        var join = joinReader.Read(windows, default);
        Require(join.Status == Status.Ok && TextDecoding.TryValid(join.Value, out _), "sample workgroup");
        using var original = windows.OpenRead(NetSetupLogParser.RelativePath);
        using var withNull = new MemoryStream();
        original.CopyTo(withNull);
        withNull.Write(Encoding.ASCII.GetBytes("\r\nlpDomain: (NULL)\r\nlpWorkgroup: 'NULL'\r\n"));
        var copies = new MemoryFiles();
        copies.Bytes(NetSetupLogParser.RelativePath, withNull.ToArray());
        Require(joinReader.Read(copies, default).Value == join.Value, "sample plus trailing NULL records in memory");

        var sampleView = new SampleFiles(files, windows);
        var sampleTarget = new Target(Path.GetFullPath(Path.Combine(samples, "netclient")), "", 0, Mode.Sample);
        var sample = new InspectionService(reader, joinReader, new ComputerIdentityReader(), new OfflineNetworkReader(),
            new SampleSystem(), null, new FixedVolume("sample"), _ => sampleView).Inspect(sampleTarget, default);
        Require(sample.Asset.Value?.Value == primary.Value?.Value && sample.JoinFromLog.Value == join.Value &&
                sample.Release.State == ReleaseState.NotApplicable, "end-to-end sample inspection");
    }

    private static TargetFiles OpenSampleRoot(string path)
    {
        string volume = Win32VolumeResolver.Instance.GetVolumeId(path) ?? throw new CheckFailure("sample root volume");
        return new TargetFiles(path, volume, () => false);
    }

    internal static string LogPath(string name) => Path.Combine(NetClientAssetReader.DefaultLogDir, name);

    private static void AssetRules()
    {
        var files = new MemoryFiles();
        var reader = new NetClientAssetReader();
        files.Directories.Add(NetClientAssetReader.DefaultLogDir);
        var trace = new AssetScanTrace();
        Require(reader.ReadCore(files, default, trace).Status == Status.NoLog &&
                trace.Attempted.SequenceEqual(new[] { "n6clientui.exe.log", "n6clientui.exe.log.1",
                    "n6clientui.exe.log.2", "n6clientui.exe.log.3" }), "four UI logs in order");

        string ui = LogPath(NetClientAssetReader.UiLogBase);
        string agent = LogPath(NetClientAssetReader.AgentLogBase);
        files.Text(ui, "NDbQuery::QueryData : ParseData() ([{\"AssetNo\":\"(NULL)\"},{\"AssetNo\":\"모의관리번호\"}])\n" +
                       "NDbQuery::QueryData : ParseData() ([{\"nested\":{\"AssetNo\":\"ignore\"}}])", TextDecoding.Cp949);
        Require(reader.Read(files, default).Value?.Value == "모의관리번호", "array second object, valid JSON no regex");
        files.Text(ui, "NDbQuery::QueryData : ParseData() ([{\"AssetNo\":\"trimmed\"");
        Require(reader.Read(files, default).Value?.Pattern.EndsWith("RegexFallback", StringComparison.Ordinal) == true,
            "truncated asset JSON");

        const string uiPrefix = "NDbQuery::QueryData : ParseData() (";
        var damaged = NetClientAssetReader.MatchUi(uiPrefix + """[{"AssetNo":"(NULL)","child":{"AssetNo":"nested"}},{"AssetNo":"test\"asset","path":"x\3""");
        Require(damaged.Value == "test\"asset" && damaged.Pattern.EndsWith(":RegexFallback", StringComparison.Ordinal),
            "damaged UI JSON skips invalid and nested values, keeps escaped quotes");
        Require(NetClientAssetReader.MatchUi(uiPrefix + """[{"child":{"AssetNo":"nested"}}""").Value == null,
            "truncated UI JSON never selects a nested AssetNo");
        files.Text(ui, "NDbQuery::QueryData : ParseData() ([{\"EmpNo\":\"employee\"}])");
        files.Text(agent, "RespondData = {\"EquipCode\":\"equipment\"}");
        var auxiliary = reader.ReadAuxiliary(files, default);
        Require(reader.Read(files, default).Status == Status.Unknown && auxiliary.EquipCode.Value?.Value == "equipment" &&
                auxiliary.EmpNo.Value?.Value == "employee", "auxiliary ID isolation");
        files.Denied.Add(ui);
        files.Text(agent + ".3", "NAgentInitConn::InitConnRequest: InitConn Req Data: {\"ComputerName\":\"test-pc\"}");
        Require(reader.Read(files, default) is { Status: Status.Denied, Value: null },
            "UI access error does not fall back to agent");
        files.Text(ui + ".3", "NDbQuery::QueryData : ParseData() ([{\"AssetNo\":\"rotated\"}])");
        var partial = reader.Read(files, default);
        Require(partial is { Status: Status.Partial, Value.Value: "rotated" }, "UI rotation after UI access error");

        files.Denied.Clear();
        files.Text(ui, "NDbQuery::QueryData : ParseData() ([{\"AssetNo\":\"경계검사\"}])\n" +
                       new string('x', ReverseLogLines.MaxLineBytes + 1), TextDecoding.Cp949);
        partial = reader.Read(files, default);
        Require(partial is { Status: Status.Partial, Value.Value: "경계검사" } &&
                partial.Issues.Any(issue => issue.Stage.EndsWith(":LineTooLong", StringComparison.Ordinal)), "large reverse scan");
    }

    private static void JoinRules()
    {
        const string log = "lpWorkgroup: OLD\nlpDomain: '신규그룹'\nlpDomain: \"(null)\"\nlpWorkgroup: NULL\n";
        var files = new MemoryFiles();
        var parser = new NetSetupLogParser();
        foreach (Encoding encoding in new[] { TextDecoding.Cp949, new UTF8Encoding(false), new UTF8Encoding(true) })
        {
            files.Bytes(NetSetupLogParser.RelativePath, encoding.GetPreamble().Concat(encoding.GetBytes(log)).ToArray());
            Require(parser.Read(files, default).Value == "신규그룹", "NetSetup encoding or NULL filtering");
        }
        files.Bytes(NetSetupLogParser.RelativePath, Encoding.ASCII.GetBytes(log[..log.IndexOf('\n')])
            .Concat(new byte[] { 10, 0x81, 10 }).ToArray());
        Require(parser.Read(files, default) is { Status: Status.Partial, Value: "OLD" }, "NetSetup damaged bytes");
    }

    private static void NetworkRules()
    {
        var view = new MemoryView();
        string named = Guid.NewGuid().ToString("B");
        string staticId = Guid.NewGuid().ToString("B");
        string onlyInterface = Guid.NewGuid().ToString("B");
        view.Keys[OfflineNetworkReader.NetClassKey] = new[] { named, staticId, Guid.NewGuid().ToString("B") };
        view.Keys[OfflineNetworkReader.InterfacesKey] = new[] { named.Trim('{', '}'), staticId, onlyInterface };
        view.Set($@"{OfflineNetworkReader.NetClassKey}\{named}\Connection", "Name", "DHCP", RegistryValueKind.String);
        view.Set($@"{OfflineNetworkReader.NetClassKey}\{staticId}\Connection", "Name", "고정", RegistryValueKind.String);
        string dhcp = $@"{OfflineNetworkReader.InterfacesKey}\{named.Trim('{', '}')}";
        string @static = $@"{OfflineNetworkReader.InterfacesKey}\{staticId}";
        view.Set(dhcp, "EnableDHCP", 1, RegistryValueKind.DWord);
        view.Set(dhcp, "DhcpIPAddress", "192.0.2.10", RegistryValueKind.String);
        view.Set(dhcp, "DhcpSubnetMask", "255.255.255.0", RegistryValueKind.String);
        view.Denied.Add((dhcp, "DhcpDefaultGateway"));
        view.Set(dhcp, "NameServer", "192.0.2.51, 192.0.2.51 2001:db8::53 192.0.2.52", RegistryValueKind.String);
        view.Set(dhcp, "DhcpNameServer", "192.0.2.54", RegistryValueKind.String);
        view.Set(@static, "EnableDHCP", 0, RegistryValueKind.DWord);
        view.Set(@static, "IPAddress", new[] { "192.0.2.21", " ", "192.0.2.23" }, RegistryValueKind.MultiString);
        view.Set(@static, "SubnetMask", new[] { "255.255.255.0", "", "255.255.0.0" }, RegistryValueKind.MultiString);
        var result = new OfflineNetworkReader().Read(view, default);
        Require(result is { Status: Status.Partial, Value.Count: 2 } && result.Value[0].Mode == AddressMode.Dhcp &&
                result.Value[0].Dns.SequenceEqual(new[] { "192.0.2.51", "2001:db8::53", "192.0.2.52" }) &&
                result.Value[0].Addresses.Single().IPv4 == "192.0.2.10" && result.Value[1].Mode == AddressMode.Static &&
                result.Value[1].Addresses.SequenceEqual(new[] { new AddressPair("192.0.2.21", "255.255.255.0"),
                    new AddressPair(null, null), new AddressPair("192.0.2.23", "255.255.0.0") }), "network intersection and values");
        view.Denied.Add((ComputerIdentityReader.ComputerNameKey, "ComputerName"));
        view.Set(ComputerIdentityReader.TcpipParametersKey, "NV Hostname", "host space", RegistryValueKind.String);
        Identity names = new ComputerIdentityReader().Read(view, default);
        Require(names.NetBios.Status == Status.Denied && names.HostName.Value == "host space" && names.Domain.Status == Status.Missing,
            "identity value isolation");
    }

    private static void CsvAndPaths(string samples)
    {
        using HostDirectory pinned = HostDirectory.Open(samples, "check-other-volume", Win32VolumeResolver.Instance);
        Require(pinned.Path.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase), "output directory pinning");
        var resolver = Win32VolumeResolver.Instance;
        string volume = resolver.GetVolumeId(samples) ?? throw new CheckFailure("samples volume");
        Require(resolver.GetVolumeId(volume) == volume && resolver.GetVolumeId(pinned.Path) == volume,
            "drive and GUID aliases resolve to the same volume");
        var guidFiles = new TargetFiles(Path.Combine(pinned.Path, "netclient"), volume);
        Require(new NetClientAssetReader().Read(guidFiles, default).Value is { Evidence: Evidence.AssetNo },
            "read-only asset scan through a GUID path");
        ITargetFiles files = OpenSampleRoot(Path.Combine(samples, "netclient"));
        foreach (string path in new[] { @"..\escape", @"C:\rooted", @"\\server\share", @"file:stream" })
            Require(files.ProbeDirectory(path) == Status.Invalid, "target path rejected");
        try { ((TargetFiles)files).Resolve(@"폴더 & (x)!\한글.txt"); }
        catch (Exception) { throw new CheckFailure("Korean and special-character path"); }

        var target = new Target(DriveCatalog.SystemRoot, "target-volume", DriveCatalog.CurrentGeneration, Mode.Live);
        var report = new InspectionReport(target, DateTimeOffset.UnixEpoch, Fields.Fail<AssetHit>(Status.Unknown),
            Fields.IdentityOf(Status.Unknown, Fields.None), Fields.Ok("한글, \"그룹\"\n행"),
            Fields.Fail<IReadOnlyList<Adapter>>(Status.Unknown), new(ReleaseState.NotApplicable, 0, null), Fields.None);
        using var csv = new MemoryStream();
        InventoryCsv.Append(csv, report);
        InventoryCsv.Append(csv, report);
        byte[] bytes = csv.ToArray();
        string output = Encoding.UTF8.GetString(bytes);
        Require(TextDecoding.HasUtf8Bom(bytes) && output.Count(c => c == '\uFEFF') == 1 &&
                output.Split("조회시각", StringSplitOptions.None).Length == 2 &&
                output.Split("\"한글, \"\"그룹\"\"\n행\"", StringSplitOptions.None).Length == 3, "CSV framing");
        var guidReport = report with
        {
            Target = target with { Root = volume, VolumeId = volume, Mode = Mode.Offline },
            Asset = Fields.Fail<AssetHit>(Status.NoLog),
        };
        string[] row = InventoryCsv.Rows(guidReport).Single();
        Require(row[3] == "미검출" && row[6].Contains("n6clientui.exe.log", StringComparison.Ordinal), "CSV asset reason");
        try
        {
            new InventoryCsv(resolver, samples).AppendBesideExecutable(guidReport);
            throw new CheckFailure("CSV GUID alias target volume refusal");
        }
        catch (TargetBoundaryException) { }
        try
        {
            new InventoryCsv(new FixedVolume("target-volume"), target.Root).AppendBesideExecutable(report);
            throw new CheckFailure("CSV target volume refusal");
        }
        catch (TargetBoundaryException) { }
    }
}

internal sealed class SampleFiles(ITargetFiles netClient, ITargetFiles windows) : ITargetFiles
{
    public Status ProbeDirectory(string path) => netClient.ProbeDirectory(path);
    public Stream OpenRead(string path) => path == NetSetupLogParser.RelativePath ? windows.OpenRead(path) : netClient.OpenRead(path);
}

internal sealed class SampleSystem : ISystemSource, ISystemSourceFactory
{
    public ReleaseReport Release { get; } = new(ReleaseState.NotApplicable, 0, null);
    public ISystemSource Create(Target target) => this;
    public IControlSetView OpenActiveControlSet() => new MemoryView();
    public void Dispose() { }
}

internal sealed class FileView(ITargetFiles inner, Func<string, string?> map) : ITargetFiles
{
    public Status ProbeDirectory(string path) => inner.ProbeDirectory(path);
    public Stream OpenRead(string path) => inner.OpenRead(map(path) ?? throw new FileNotFoundException());
}

internal sealed class MemoryFiles : ITargetFiles
{
    private readonly Dictionary<string, byte[]> _files = new(StringComparer.OrdinalIgnoreCase);
    internal HashSet<string> Directories { get; } = new(StringComparer.OrdinalIgnoreCase);
    internal HashSet<string> Denied { get; } = new(StringComparer.OrdinalIgnoreCase);
    internal void Bytes(string path, byte[] bytes) => _files[path] = bytes;
    internal void Text(string path, string text, Encoding? encoding = null) => Bytes(path, (encoding ?? Encoding.ASCII).GetBytes(text));
    public Status ProbeDirectory(string path) => Directories.Contains(path) ? Status.Ok : Status.Missing;
    public Stream OpenRead(string path) => Denied.Contains(path) ? throw new UnauthorizedAccessException() :
        _files.TryGetValue(path, out byte[]? bytes) ? new MemoryStream(bytes, writable: false) : throw new FileNotFoundException();
}

internal sealed class MemoryView : IControlSetView
{
    private readonly Dictionary<(string, string), (object Value, RegistryValueKind Kind)> _values = new();
    internal Dictionary<string, string[]> Keys { get; } = new();
    internal HashSet<(string, string)> Denied { get; } = new();
    internal void Set(string key, string name, object value, RegistryValueKind kind) => _values[(key, name)] = (value, kind);
    public IReadOnlyList<string> SubKeys(string key) => Keys.GetValueOrDefault(key) ?? Array.Empty<string>();
    public object? Read(string key, string name, out RegistryValueKind kind)
    {
        if (Denied.Contains((key, name))) throw new UnauthorizedAccessException();
        if (_values.TryGetValue((key, name), out var value))
        {
            kind = value.Kind;
            return value.Value;
        }
        kind = RegistryValueKind.Unknown;
        return null;
    }
}

internal sealed class FixedVolume(string volume) : IVolumeResolver
{
    public string? GetVolumeId(string path) => volume;
}
