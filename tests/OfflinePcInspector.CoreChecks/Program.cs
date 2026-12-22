using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using OfflinePcInspector.Core;
using OfflinePcInspector.CoreChecks;

Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
Console.OutputEncoding = Encoding.UTF8;

try
{
    if (args is ["--live"])
    {
        var drive = new DriveCatalog().Scan(default).Single(item => item.Value is { Mode: Mode.Live } target &&
            string.Equals(target.Root, DriveCatalog.SystemRoot, StringComparison.OrdinalIgnoreCase));
        Target target = drive.Value!;
        var registry = new CountingRegistryApi(Win32RegistryApi.Instance);
        var staging = new CheckStaging();
        InspectionReport report = await new InspectionService(registry, staging).InspectAsync(target, default);
        Checks.Require(report.Release == new ReleaseReport(ReleaseState.NotApplicable, 0, null) &&
                       registry.LoadCalls == 0 && registry.UnloadCalls == 0 && registry.OpenCalls == 1 &&
                       registry.OpenKeys == 0 && staging.Calls == 0, "Live hive lifecycle");

        string? asset = report.Asset.Value?.Value;
        string? Protect(string? value) => value != null && asset != null &&
            string.Equals(value, asset, StringComparison.OrdinalIgnoreCase) ? Mask(value) : value;
        Console.WriteLine(JsonSerializer.Serialize(new
        {
            report.Target.Root,
            Mode = report.Target.Mode.ToString(),
            DriveStatus = drive.Status.ToString(),
            Asset = new { Value = Mask(asset), Status = report.Asset.Status.ToString(), SourceTag = report.Asset.Value?.SourceTag, Pattern = report.Asset.Value?.Pattern },
            NetBios = Protect(report.Names.NetBios.Value),
            HostName = Protect(report.Names.HostName.Value),
            Domain = report.Names.Domain.Value,
            JoinFromLog = report.JoinFromLog.Value,
            JoinStatus = report.JoinFromLog.Status.ToString(),
            NetworkStatus = report.Network.Status.ToString(),
            Network = report.Network.Value?.Select(adapter => new
            {
                adapter.Name, Mode = adapter.Mode.ToString(), adapter.Addresses, adapter.Gateways, adapter.Dns,
                Issues = adapter.Issues.Select(issue => issue.ToString()),
            }),
            Hive = new { Release = report.Release.State.ToString(), registry.LoadCalls, registry.UnloadCalls, registry.OpenKeys, StagingCalls = staging.Calls },
            Issues = report.Issues.Concat(report.Asset.Issues).Concat(report.Names.NetBios.Issues)
                .Concat(report.Names.HostName.Issues).Concat(report.Names.Domain.Issues).Concat(report.JoinFromLog.Issues)
                .Concat(report.Network.Issues).Select(issue => issue.ToString()),
        }, new JsonSerializerOptions { WriteIndented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }));
        return report.Names.NetBios.Value == null || report.Network.Value == null ? 1 : 0;
    }

    bool scanOnly = args is ["--scan", _] or ["--scan"];
    if (scanOnly || args is ["--offline", _, _] or ["--offline", _] or ["--offline"])
    {
        var resolver = Win32VolumeResolver.Instance;
        foreach (string volume in WindowsStorage.EnumerateVolumeRoots())
        {
            string[]? mounts = WindowsStorage.GetMountPaths(volume);
            string? alias = resolver.GetVolumeId(volume);
            var (fileSystem, size, error) = WindowsStorage.GetVolumeInfo(volume);
            Console.WriteLine($"Volume {volume[11..19]} mounts={mounts?.Length.ToString() ?? "unavailable"}" +
                $" driveLetter={mounts?.Any(path => path is [_, ':', '\\'])} normalized={alias != null}" +
                $" filesystem={fileSystem} bytes={size} error={error}");
        }

        var (targets, offlineDisks) = new DriveCatalog().ScanWithDiskStatus(default);
        Console.WriteLine($"Offline disks={offlineDisks?.ToString() ?? "unavailable"}");
        foreach (var entry in targets)
        {
            Target target = entry.Value!;
            Console.WriteLine($"Drive scan {target.Root} mode={target.Mode} SYSTEM={entry.Status}" +
                $" letterless={target.IsLetterless} disk={target.DiskNumber} partitionOffline={target.IsPartitionOffline}" +
                $" bytes={target.LetterlessVolumeSizeBytes} issues={string.Join(", ", entry.Issues)}");
        }

        if (scanOnly)
        {
            if (args.Length == 2)
            {
                string root = PathText.NormalizeRoot(args[1]);
                Checks.Require(targets.Any(entry => string.Equals(entry.Value?.Root, root, StringComparison.OrdinalIgnoreCase)),
                    "requested root listed by scanner");
            }
            return 0;
        }

        Target[] selected;
        if (args.Length >= 2)
        {
            string root = PathText.NormalizeRoot(args[1]);
            Target? listed = targets.Select(entry => entry.Value!).FirstOrDefault(target =>
                string.Equals(target.Root, root, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(target.VolumeId, root, StringComparison.OrdinalIgnoreCase));
            Checks.Require(listed != null, "offline target enumerated");
            selected = new[] { listed! with { Root = root } };
        }
        else
        {
            selected = targets.Where(entry => entry.Status == Status.Ok && entry.Value?.IsLetterless == true)
                .Select(entry => entry.Value!).ToArray();
        }
        foreach (Target target in selected)
        {
            Checks.Require(target.Mode == Mode.Offline, "offline inspection target");
            var registry = new CountingRegistryApi(Win32RegistryApi.Instance);
            var service = new InspectionService(registry, null);
            InspectionReport report = await service.InspectAsync(target, default);
            if (target.CanTemporarilyActivate)
            {
                if (report.VolumeRelease == VolumeReleaseState.Restored)
                    Console.WriteLine("Disk write protection verified (19), IOCTL_VOLUME_ONLINE=0, FSCTL_DISMOUNT_VOLUME=0, IOCTL_VOLUME_OFFLINE=0");
                Console.WriteLine($"Temporary volume activation release={report.VolumeRelease}" +
                    $" hiveRelease={report.Release.State} loadCalls={registry.LoadCalls}" +
                    $" stagedGuidLoad={registry.LoadedFromGuidPath} unloadCalls={registry.UnloadCalls} openKeys={registry.OpenKeys}");
                Console.WriteLine($"Identity={report.Names.NetBios.Status} NetSetup={report.JoinFromLog.Status}" +
                    $" network={report.Network.Status} adapters={report.Network.Value?.Count}" +
                    $" staticAdapters={report.Network.Value?.Count(adapter => adapter.Mode == AddressMode.Static)}" +
                    $" assetStatus={report.Asset.Status} source={report.Asset.Value?.LogFile}");
                if (report.Asset.Value == null)
                    Console.WriteLine($"Asset={AssetHit.NotDetected} ({AssetHit.MissingReason(report.Asset.Status)})");
                foreach (Issue issue in report.Issues.Distinct())
                    Console.WriteLine($"  {issue}");
                Checks.Require(report.VolumeRelease == VolumeReleaseState.Restored &&
                    report.Release.State == ReleaseState.Unloaded && registry.OpenKeys == 0, "native temporary activation and hive cleanup");
                if (args.Length == 3) VerifyCsv(report, resolver, args[2]);
                continue;
            }
            var trace = new AssetScanTrace();
            var guidFiles = new TargetFiles(target.VolumeId, target.VolumeId);
            var guidAsset = new NetClientAssetReader().ReadCore(guidFiles, default, trace);
            var guidJoin = new NetSetupLogParser().Read(guidFiles, default);
            string[] row = InventoryCsv.Rows(report).First();
            Console.WriteLine($"Asset={Mask(report.Asset.Value?.Value) ?? row[3]} status={report.Asset.Status} evidence={row[6]}");
            Console.WriteLine($"GUID asset={guidAsset.Status} attempts={string.Join(",", trace.Attempted)} opened={string.Join(",", trace.Opened)}");
            Console.WriteLine($"GUID NetSetup={guidJoin.Status} matched={guidJoin.Value == report.JoinFromLog.Value}");
            Console.WriteLine($"Identity={report.Names.NetBios.Status} network={report.Network.Status}" +
                $" release={report.Release.State} loadCalls={registry.LoadCalls} stagedGuidLoad={registry.LoadedFromGuidPath} unloadCalls={registry.UnloadCalls}" +
                $" openKeys={registry.OpenKeys} attempts={report.Release.Attempts} error={report.Release.ErrorCode}");
            foreach (Issue issue in report.Issues.Concat(report.Names.NetBios.Issues).Distinct())
                Console.WriteLine($"  {issue}");
            if (args.Length == 3) VerifyCsv(report, resolver, args[2]);
            Checks.Require(report.Asset.Value?.Value == guidAsset.Value?.Value &&
                !trace.Attempted.Any(name => name.StartsWith("n6agent", StringComparison.Ordinal)), "GUID asset path and source isolation");
            Checks.Require(report.Release.State == ReleaseState.Unloaded && registry.LoadedFromGuidPath &&
                registry.OpenKeys == 0, "native GUID hive load and cleanup");
        }
        Console.WriteLine($"Offline targets inspected={selected.Length}");
        return selected.Length == 0 ? 1 : 0;
    }

    if (args.Length == 0 || args is ["--samples", _])
    {
        string samples = args.Length == 0 ? Path.GetFullPath("samples") : Path.GetFullPath(args[1]);
        Checks.Run(samples);
        return 0;
    }

    Console.Error.WriteLine("Usage: OfflinePcInspector.CoreChecks [--samples <directory> | --live | --scan [root] | --offline [root [csv-directory]]]");
    return 2;
}
catch (CheckFailure ex)
{
    Console.Error.WriteLine($"FAIL {ex.Message}");
    return 1;
}
catch (Exception ex)
{
    Console.Error.WriteLine($"FAIL {ex.GetType().Name} (0x{ex.HResult:X8})");
    return 1;
}

static string? Mask(string? value) => value == null ? null : value.Length < 6 ? "****" : $"{value[..3]}****{value[^2..]}";

static void VerifyCsv(InspectionReport report, IVolumeResolver resolver, string directory)
{
    new InventoryCsv(resolver, directory).AppendBesideExecutable(report);
    byte[] bytes = File.ReadAllBytes(Path.Combine(directory, InventoryCsv.FileName));
    Checks.Require(TextDecoding.HasUtf8Bom(bytes), "physical CSV BOM");
    Console.WriteLine($"Physical CSV was saved with UTF-8 BOM (target GUID root={PathText.GetGuidRoot(report.Target.Root) != null})");
}
