using System.Globalization;
using System.Security;
using Microsoft.Win32;

namespace OfflinePcInspector.Core;

/// <summary>
/// Offline SYSTEM hive scope mounted at HKLM\OFFLINE_SYS (ARCH_CONTRACT §5.1–5.2).
/// <list type="bullet">
/// <item>Constructor never loads. <see cref="OpenActiveControlSet"/> may be called once.</item>
/// <item>Requires both SeBackupPrivilege and SeRestorePrivilege before any pre-unload or load.</item>
/// <item>Residual OFFLINE_SYS is pre-unloaded (probe key closed first). Only an absent key is "normal".</item>
/// <item>Loads a verified staging copy only — never the original target file.</item>
/// <item>The ownership flag is set immediately after RegLoadKeyW succeeds, before any key is opened.</item>
/// <item>Select\Current must be a positive DWORD and ControlSet{N:D3} must open; no fallback ControlSet.</item>
/// <item>Dispose closes every key (lowest first), then in an inner finally unloads with
/// ERROR_ACCESS_DENIED(5) → GC.Collect + WaitForPendingFinalizers → retry, max 4 calls in total.</item>
/// </list>
/// </summary>
internal sealed class OfflineHiveScope : ISystemSource
{
    internal const string MountName = "OFFLINE_SYS";
    internal const int MaxUnloadCalls = 4;   // first call + 3 retries

    private readonly IRegistryApi _api;
    private readonly IHiveStaging _staging;
    private readonly ITargetFiles _files;
    private readonly Target _target;
    private readonly Func<bool> _privilegesReady;
    private readonly Action<string>? _events;
    private readonly CancellationToken _ct;
    private readonly Stack<IRegKey> _keys = new();
    private readonly List<Issue> _cleanupIssues = new();
    private ControlSetView? _view;
    private StagedHive? _staged;
    private StagedHiveDriveAlias? _hiveAlias;
    private bool _owned;
    private bool _opened;
    private bool _disposed;
    private bool _preUnloadFailed;
    private int _preUnloadAttempts;
    private int? _preUnloadError;

    internal OfflineHiveScope(IRegistryApi api, IHiveStaging staging, ITargetFiles files, Target target,
        Func<bool> privilegesReady, Action<string>? events = null, CancellationToken ct = default)
    {
        _api = api;
        _staging = staging;
        _files = files;
        _target = target;
        _privilegesReady = privilegesReady;
        _events = events;
        _ct = ct;
    }

    public ReleaseReport Release { get; private set; } = new(ReleaseState.NotLoaded, 0, null);

    internal IReadOnlyList<Issue> CleanupIssues => _cleanupIssues;

    internal bool OwnsMount => _owned;

    public IControlSetView OpenActiveControlSet()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_opened) throw new InvalidOperationException("OpenActiveControlSet may be called only once.");
        _opened = true;

        if (!_privilegesReady())
            throw new StageException("Offline:Privilege", Status.Denied, NativeMethods.ERROR_NOT_ALL_ASSIGNED);
        if (string.IsNullOrEmpty(_target.VolumeId))
            throw new StageException("Offline:VolumeId", Status.Invalid, null);

        _ct.ThrowIfCancellationRequested();
        PreUnload();

        _staged = _staging.Stage(_files, _target.VolumeId, _cleanupIssues, _ct);
        _ct.ThrowIfCancellationRequested();

        int rc = _api.LoadHive(MountName, _staged.SystemPath);
        if (rc is NativeMethods.ERROR_FILE_NOT_FOUND or NativeMethods.ERROR_PATH_NOT_FOUND
            or NativeMethods.ERROR_INVALID_NAME or NativeMethods.ERROR_BAD_PATHNAME or NativeMethods.ERROR_INVALID_PARAMETER &&
            _staged.Host != null && PathText.GetGuidRoot(_staged.SystemPath) is string hostVolume)
        {
            _hiveAlias = StagedHiveDriveAlias.Create(hostVolume, _cleanupIssues);
            rc = _api.LoadHive(MountName, _hiveAlias.GetVerifiedPath(hostVolume, _staged.SystemPath));
        }
        if (rc != NativeMethods.ERROR_SUCCESS)
            throw new StageException("Offline:Load", rc == NativeMethods.ERROR_ACCESS_DENIED ? Status.Denied : Status.Failed, rc);
        _owned = true;   // recorded before any other key is opened
        _events?.Invoke("hive.load");
        _ct.ThrowIfCancellationRequested();

        IRegKey hklm = Push(_api.OpenLocalMachine());
        IRegKey root = Push(hklm.OpenSubKey(MountName)
            ?? throw new StageException("Offline:OpenMount", Status.Missing, NativeMethods.ERROR_FILE_NOT_FOUND));

        int current;
        using (IRegKey? select = root.OpenSubKey("Select"))
        {
            if (select == null)
                throw new StageException("Offline:Select", Status.Missing, NativeMethods.ERROR_FILE_NOT_FOUND);
            object? value = select.GetValue("Current", out RegistryValueKind kind);
            if (value == null)
                throw new StageException("Offline:Select:Current", Status.Missing, NativeMethods.ERROR_FILE_NOT_FOUND);
            if (kind != RegistryValueKind.DWord || value is not int dword || dword <= 0)
                throw new StageException("Offline:Select:Current", Status.Invalid, null);
            current = dword;
        }

        string controlSetName = string.Create(CultureInfo.InvariantCulture, $"ControlSet{current:D3}");
        IRegKey controlSet = Push(root.OpenSubKey(controlSetName)
            ?? throw new StageException("Offline:ControlSet", Status.Missing, NativeMethods.ERROR_FILE_NOT_FOUND));
        _view = new ControlSetView(controlSet);
        return _view;
    }

    private IRegKey Push(IRegKey key)
    {
        _keys.Push(key);
        return key;
    }

    private void PreUnload()
    {
        bool present;
        try
        {
            using IRegKey hklm = _api.OpenLocalMachine();
            using IRegKey? probe = hklm.OpenSubKey(MountName);
            present = probe != null;
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
        {
            var (status, code) = ErrorMap.Classify(ex);
            _preUnloadFailed = true;
            _preUnloadError = code;
            throw new StageException("Offline:PreCheck", status, code, ex);
        }

        if (present)
        {
            _events?.Invoke("hive.preunload");
            int rc = UnloadWithRetry(out int attempts);
            _preUnloadAttempts = attempts;
            if (rc is not (NativeMethods.ERROR_SUCCESS or NativeMethods.ERROR_FILE_NOT_FOUND or NativeMethods.ERROR_PATH_NOT_FOUND))
            {
                _preUnloadFailed = true;
                _preUnloadError = rc;
                throw new StageException("Offline:PreUnload",
                    rc == NativeMethods.ERROR_ACCESS_DENIED ? Status.Busy : Status.Failed, rc);
            }
        }

        // Only now (key absent or pre-unload succeeded) may app-owned stale copies be removed.
        _staging.CleanupStale(_target.VolumeId, _cleanupIssues);
    }

    private int UnloadWithRetry(out int attempts)
    {
        attempts = 1;
        int rc = _api.UnloadHive(MountName);
        _events?.Invoke("hive.unload:" + rc.ToString(CultureInfo.InvariantCulture));
        while (rc == NativeMethods.ERROR_ACCESS_DENIED && attempts < MaxUnloadCalls)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            attempts++;
            rc = _api.UnloadHive(MountName);
            _events?.Invoke("hive.unload:" + rc.ToString(CultureInfo.InvariantCulture));
        }
        return rc;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try
        {
            _view?.Invalidate();
            // ControlSet → mount root → HKLM wrapper (Select is already closed by its using block).
            while (_keys.Count > 0)
            {
                IRegKey key = _keys.Pop();
                try
                {
                    key.Dispose();
                }
                catch (Exception)
                {
                    _cleanupIssues.Add(new Issue("Offline:KeyDispose", Status.Failed, null));
                }
            }
        }
        finally
        {
            try
            {
                if (_owned)
                {
                    int rc = UnloadWithRetry(out int attempts);
                    int issuesBeforeCleanup = _cleanupIssues.Count;
                    _hiveAlias?.Dispose();
                    if (rc == NativeMethods.ERROR_SUCCESS)
                    {
                        _owned = false;
                        CleanupStaged();
                        Issue? cleanup = _cleanupIssues.FirstOrDefault(issue => issue.Stage == "Offline:KeyDispose");
                        if (_cleanupIssues.Count > issuesBeforeCleanup) cleanup ??= _cleanupIssues[issuesBeforeCleanup];
                        Release = new ReleaseReport(cleanup == null ? ReleaseState.Unloaded : ReleaseState.Warning,
                            attempts, cleanup?.ErrorCode);
                    }
                    else
                    {
                        Release = new ReleaseReport(ReleaseState.Warning, attempts, rc);
                        _cleanupIssues.Add(new Issue("Offline:Unload", Status.Failed, rc));
                    }
                }
                else
                {
                    Release = _preUnloadFailed
                        ? new ReleaseReport(ReleaseState.Warning, _preUnloadAttempts, _preUnloadError)
                        : new ReleaseReport(ReleaseState.NotLoaded, 0, null);
                    CleanupStaged();
                }
            }
            finally
            {
                _hiveAlias?.Dispose();
                _staged?.Host?.Dispose();
                _staged = null;
            }
        }
    }

    private void CleanupStaged()
    {
        if (_staged == null) return;
        try
        {
            _staging.Cleanup(_staged, _cleanupIssues);
        }
        catch (Exception)
        {
            _cleanupIssues.Add(new Issue("Offline:StagingCleanup", Status.Failed, null));
        }
    }
}
