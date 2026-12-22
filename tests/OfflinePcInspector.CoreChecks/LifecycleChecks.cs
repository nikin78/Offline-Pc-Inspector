using Microsoft.Win32;
using OfflinePcInspector.Core;

namespace OfflinePcInspector.CoreChecks;

internal static class LifecycleChecks
{
    internal static void Run()
    {
        using var cancellation = new CancellationTokenSource();
        Exercise(new[] { 5, 5, 5, 0 }, 4, ReleaseState.Unloaded, residual: true);
        Exercise(new[] { 5, 5, 5, 5 }, 4, ReleaseState.Warning);
        Exercise(new[] { 87, 0 }, 1, ReleaseState.Warning);
        Exercise(new[] { 0 }, 1, ReleaseState.Unloaded, cancel: cancellation);
        Exercise(new[] { 0 }, 1, ReleaseState.Unloaded, failAfterLoad: true);

        var events = new List<string>();
        var staging = new CheckStaging();
        var registry = new FakeRegistry(events, [], residual: true);
        var privileges = new FakePrivileges(events) { RestoreUnavailable = true };
        InspectionReport denied = CreateService(registry, staging, privileges).Inspect(OfflineTarget, default);
        Checks.Require(denied.Issues.Any(issue => issue.ErrorCode == 1300) && denied.Names.NetBios.Status == Status.Denied &&
                       denied.JoinFromLog.Value == "check-group" && registry.LoadCalls == 0 && registry.UnloadCalls == 0 &&
                       staging.Calls == 0 && events.SequenceEqual(new[] { "enable-1", "enable-2", "restore-1", "token-close" }),
            "true plus ERROR_NOT_ALL_ASSIGNED rollback");

        int generation = 1;
        registry = new FakeRegistry(events, [0]) { AfterLoad = () => generation++ };
        InspectionReport changed = CreateService(registry, new CheckStaging(), new FakePrivileges(events), () => generation)
            .Inspect(OfflineTarget, default);
        Checks.Require(changed.Asset.Status == Status.Changed && changed.JoinFromLog.Value == null &&
                       changed.Network.Value == null && changed.Release.State == ReleaseState.Unloaded,
            "generation change clears previously read results");

        events.Clear();
        registry = new FakeRegistry(events, [5, 5, 5, 5], residual: true);
        staging = new CheckStaging();
        InspectionReport busy = CreateService(registry, staging, new FakePrivileges(events)).Inspect(OfflineTarget, default);
        Checks.Require(busy.Release == new ReleaseReport(ReleaseState.Warning, 4, 5) && registry.LoadCalls == 0 &&
                       staging.Calls == 0 && busy.JoinFromLog.Value == "check-group", "failed pre-unload blocks staging and load");

        foreach (int code in new[] { 5, 1015 })
        {
            events.Clear();
            registry = new FakeRegistry(events, []) { ProbeError = code };
            staging = new CheckStaging();
            InspectionReport blocked = CreateService(registry, staging, new FakePrivileges(events)).Inspect(OfflineTarget, default);
            Status expected = code == 5 ? Status.Denied : Status.IoError;
            Checks.Require(blocked.Release == new ReleaseReport(ReleaseState.Warning, 0, code) &&
                           blocked.Names.NetBios.Status == expected && registry.LoadCalls == 0 &&
                           registry.UnloadCalls == 0 && registry.OpenKeys == 0 && staging.Calls == 0,
                "failed precheck preserves Win32 code, releases probe handles and blocks staging");
        }
    }

    private static void Exercise(int[] errors, int calls, ReleaseState release, bool residual = false,
        CancellationTokenSource? cancel = null, bool failAfterLoad = false)
    {
        var events = new List<string>();
        var registry = new FakeRegistry(events, residual ? new[] { 0 }.Concat(errors) : errors, residual)
        {
            AfterLoad = cancel == null ? null : cancel.Cancel,
            FailAfterLoad = failAfterLoad,
        };
        var stage = new CheckStaging();
        InspectionReport report = CreateService(registry, stage, new FakePrivileges(events))
            .Inspect(OfflineTarget, cancel?.Token ?? default);

        Checks.Require(registry.LoadCalls == 1 && registry.UnloadCalls == calls + (residual ? 1 : 0) &&
                       report.Release.State == release && report.Release.Attempts == calls &&
                       stage.CleanupCalls == (release == ReleaseState.Unloaded ? 1 : 0) && registry.OpenKeys == 0,
            "offline cleanup and retry counts");
        Checks.Require(events.LastIndexOf("unload") < events.IndexOf("restore-2") &&
                       events.IndexOf("restore-2") < events.IndexOf("restore-1") && events[^1] == "token-close",
            "key disposal, unload and reverse privilege restore ordering");
        if (residual) Checks.Require(events.IndexOf("unload") < events.IndexOf("load"), "residual unload first");
        if (cancel != null) Checks.Require(report.Issues.Any(issue => issue.Status == Status.Cancelled), "cancel after load");
        else if (failAfterLoad) Checks.Require(report.Names.NetBios.Status == Status.Denied, "open failure after load");
        else Checks.Require(report.Names.NetBios.Value == "check-pc" && events.Contains("open:ControlSet007"), "Select Current DWORD");
    }

    private static readonly Target OfflineTarget = new(@"X:\", "check-offline-volume", 1, Mode.Offline);

    private static InspectionService CreateService(IRegistryApi registry, IHiveStaging staging, IPrivilegeApi privilege,
        Func<long>? generation = null)
    {
        var files = new MemoryFiles();
        files.Text(NetSetupLogParser.RelativePath, "lpWorkgroup: check-group");
        return new InspectionService(new NetClientAssetReader(), new NetSetupLogParser(), new ComputerIdentityReader(),
            new OfflineNetworkReader(), new SystemSourceFactory(registry, staging, _ => files), privilege,
            new TestVolumes(), _ => files, generation);
    }

    private sealed class TestVolumes : IVolumeResolver
    {
        public string GetVolumeId(string path) => path == OfflineTarget.Root ? OfflineTarget.VolumeId : "check-host-volume";
    }

    private sealed class FakeRegistry(List<string> events, IEnumerable<int> errors, bool residual = false) : IRegistryApi
    {
        private readonly Queue<int> _errors = new(errors);
        private bool _mounted = residual;
        internal int LoadCalls { get; private set; }
        internal int UnloadCalls { get; private set; }
        internal int OpenKeys { get; private set; }
        internal Action? AfterLoad { get; init; }
        internal bool FailAfterLoad { get; init; }
        internal int? ProbeError { get; init; }

        public IRegKey OpenLocalMachine()
        {
            if (LoadCalls > 0 && FailAfterLoad) throw new UnauthorizedAccessException();
            return Open("HKLM");
        }

        public int LoadHive(string subKey, string path)
        {
            Checks.Require(subKey == OfflineHiveScope.MountName && path == CheckStaging.SystemPath, "load staged SYSTEM only");
            events.Add("load");
            LoadCalls++;
            _mounted = true;
            AfterLoad?.Invoke();
            return 0;
        }

        public int UnloadHive(string subKey)
        {
            Checks.Require(subKey == OfflineHiveScope.MountName && OpenKeys == 0, "all keys disposed before unload");
            events.Add("unload");
            UnloadCalls++;
            int code = _errors.Dequeue();
            if (code == 0) _mounted = false;
            return code;
        }

        private IRegKey Open(string key)
        {
            OpenKeys++;
            events.Add($"open:{key}");
            return new Key(this, key);
        }

        private sealed class Key(FakeRegistry owner, string name) : IRegKey
        {
            public string Name => name;
            public IRegKey? OpenSubKey(string key)
            {
                if (key == OfflineHiveScope.MountName && owner.ProbeError is int code)
                    throw new IOException("Test registry probe failure", unchecked((int)0x80070000) | code);
                return key == OfflineHiveScope.MountName && !owner._mounted ? null : owner.Open(key);
            }
            public string[] GetSubKeyNames() => [];
            public object? GetValue(string value, out RegistryValueKind kind)
            {
                kind = value == "Current" ? RegistryValueKind.DWord : RegistryValueKind.String;
                return value switch { "Current" => 7, "ComputerName" => "check-pc", _ => null };
            }
            public void Dispose() => owner.OpenKeys--;
        }
    }

    private sealed class FakePrivileges(List<string> events) : IPrivilegeApi
    {
        internal bool RestoreUnavailable { get; init; }

        public int OpenProcessToken(out IDisposable? token)
        {
            token = new Token(events);
            return 0;
        }

        public int LookupPrivilegeValue(string name, out LUID luid)
        {
            luid = new LUID { LowPart = name == NativeMethods.SE_BACKUP_NAME ? 1U : 2U };
            return 0;
        }

        public int AdjustTokenPrivileges(IDisposable token, ref TOKEN_PRIVILEGES_ONE next, out TOKEN_PRIVILEGES_ONE previous)
        {
            uint id = next.Privileges.Luid.LowPart;
            bool enable = next.Privileges.Attributes == NativeMethods.SE_PRIVILEGE_ENABLED;
            events.Add(enable ? $"enable-{id}" : $"restore-{id}");
            previous = next;
            previous.Privileges.Attributes = 0;
            return enable && id == 2 && RestoreUnavailable ? NativeMethods.ERROR_NOT_ALL_ASSIGNED : 0;
        }

        private sealed class Token(List<string> events) : IDisposable
        {
            public void Dispose() => events.Add("token-close");
        }
    }
}

internal sealed class CheckStaging : IHiveStaging
{
    internal const string SystemPath = @"Y:\check-session\SYSTEM";
    internal int Calls { get; private set; }
    internal int CleanupCalls { get; private set; }

    public StagedHive Stage(ITargetFiles files, string targetVolumeId, List<Issue> cleanupIssues, CancellationToken ct)
    {
        Calls++;
        return new StagedHive(@"Y:\check-session", SystemPath, targetVolumeId);
    }

    public void Cleanup(StagedHive hive, List<Issue> issues)
    {
        Calls++;
        CleanupCalls++;
    }

    public void CleanupStale(string targetVolumeId, List<Issue> issues) => Calls++;
}
