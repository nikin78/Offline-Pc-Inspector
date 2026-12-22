namespace OfflinePcInspector.Core;

/// <summary>
/// One inspection (ARCH_CONTRACT §5): asset and workgroup readers run independently, then the SYSTEM view is
/// opened once and identity / network run isolated. Runs on a single dedicated worker thread so that the
/// named mutex is acquired and released on the same thread with no await in between.
/// Outer try/finally: privileges + concurrency control. Inner try/finally around the source: Dispose always.
/// </summary>
public sealed class InspectionService : IInspectionService
{
    internal const string OfflineMutexName = @"Global\OfflinePcInspector.OfflineSys";

    private readonly IAssetReader _asset;
    private readonly IJoinReader _join;
    private readonly IIdentityReader _identity;
    private readonly INetworkReader _network;
    private readonly ISystemSourceFactory _factory;
    private readonly IPrivilegeApi? _privilegeApi;
    private readonly IVolumeResolver _resolver;
    private readonly Func<Target, ITargetFiles> _files;
    private readonly Func<long>? _currentGeneration;
    private readonly Action<string>? _events;
    private readonly string? _processVolume;

    public InspectionService(bool checkGeneration = true) : this(Win32RegistryApi.Instance, null, checkGeneration) { }

    internal InspectionService(IRegistryApi registry, IHiveStaging? staging, bool checkGeneration = true)
    {
        _asset = new NetClientAssetReader();
        _join = new NetSetupLogParser();
        _identity = new ComputerIdentityReader();
        _network = new OfflineNetworkReader();
        _resolver = Win32VolumeResolver.Instance;
        _processVolume = Win32VolumeResolver.GetOpenedVolumeId(Environment.ProcessPath);
        _files = t => new TargetFiles(t.Root, t.VolumeId, validate: () => CheckTarget(t));
        _factory = new SystemSourceFactory(registry, staging ?? new HiveStaging(_resolver), _files);
        _privilegeApi = Win32PrivilegeApi.Instance;
        _currentGeneration = checkGeneration ? () => DriveCatalog.CurrentGeneration : null;
    }

    internal InspectionService(IAssetReader asset, IJoinReader join, IIdentityReader identity, INetworkReader network,
        ISystemSourceFactory factory, IPrivilegeApi? privilegeApi, IVolumeResolver resolver,
        Func<Target, ITargetFiles> files, Func<long>? currentGeneration = null, Action<string>? events = null)
    {
        _asset = asset;
        _join = join;
        _identity = identity;
        _network = network;
        _factory = factory;
        _privilegeApi = privilegeApi;
        _resolver = resolver;
        _files = files;
        _currentGeneration = currentGeneration;
        _events = events;
    }

    public Task<InspectionReport> InspectAsync(Target target, CancellationToken ct) =>
        Task.Factory.StartNew(() => Inspect(target, ct), CancellationToken.None,
            TaskCreationOptions.LongRunning, TaskScheduler.Default);

    internal InspectionReport Inspect(Target target, CancellationToken ct)
    {
        var issues = new List<Issue>();
        Field<AssetHit> asset = Fields.Fail<AssetHit>(Status.Cancelled);
        Field<string> join = Fields.Fail<string>(Status.Cancelled);
        Identity names = Fields.IdentityOf(Status.Cancelled, Fields.None);
        Field<IReadOnlyList<Adapter>> network = Fields.Fail<IReadOnlyList<Adapter>>(Status.Cancelled);
        var release = new ReleaseReport(target.Mode == Mode.Offline ? ReleaseState.NotLoaded : ReleaseState.NotApplicable, 0, null);

        Issue? targetProblem = ValidateTarget(target);
        if (targetProblem != null)
        {
            issues.Add(targetProblem);
            IReadOnlyList<Issue> one = new[] { targetProblem };
            return new InspectionReport(target, DateTimeOffset.Now,
                Fields.Fail<AssetHit>(targetProblem.Status, one), Fields.IdentityOf(targetProblem.Status, one),
                Fields.Fail<string>(targetProblem.Status, one), Fields.Fail<IReadOnlyList<Adapter>>(targetProblem.Status, one),
                release, issues);
        }

        TokenPrivilegeScope? privileges = null;
        OfflineVolumeActivationScope? activation = null;
        Mutex? mutex = null;
        bool mutexOwned = false;
        bool systemBusy = false;
        try
        {
            ct.ThrowIfCancellationRequested();
            if (target.Mode != Mode.Sample && _privilegeApi != null)
            {
                try
                {
                    privileges = TokenPrivilegeScope.Acquire(_privilegeApi, _events);
                    issues.AddRange(privileges.Issues);
                }
                catch (StageException se)
                {
                    issues.Add(se.ToIssue());
                    systemBusy = target.Mode == Mode.Offline && se.Status == Status.Busy;
                }
            }

            if (target.Mode == Mode.Offline && !systemBusy)
            {
                try
                {
                    mutex = new Mutex(false, OfflineMutexName);
                    mutexOwned = mutex.WaitOne(0);
                }
                catch (AbandonedMutexException)
                {
                    mutexOwned = true;   // owned now; the residual check in OfflineHiveScope follows
                    issues.Add(new Issue("Offline:MutexAbandoned", Status.Partial, null));
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
                {
                    issues.Add(new Issue("Offline:MutexAccess", Status.Busy, ErrorMap.Classify(ex).Code));
                }
                if (!mutexOwned)
                {
                    systemBusy = true;
                    issues.Add(new Issue("Offline:Mutex", Status.Busy, null));
                }
            }

            if (target.CanTemporarilyActivate)
            {
                if (systemBusy)
                    throw new StageException("Volume:Busy", Status.Busy, null);
                CheckTarget(target);
                activation = new OfflineVolumeActivationScope(issues);
                activation.Activate(target, ct);
            }

            ITargetFiles files = _files(target);

            ct.ThrowIfCancellationRequested();
            asset = Isolate("Asset", () => _asset.Read(files, ct));
            ct.ThrowIfCancellationRequested();
            join = Isolate("Join", () => _join.Read(files, ct));
            ct.ThrowIfCancellationRequested();

            if (systemBusy)
            {
                var busy = new[] { new Issue("System", Status.Busy, null) };
                names = Fields.IdentityOf(Status.Busy, busy);
                network = Fields.Fail<IReadOnlyList<Adapter>>(Status.Busy, busy);
            }
            else
            {
                ISystemSource? source = null;
                try
                {
                    IControlSetView? view = null;
                    try
                    {
                        CheckTarget(target);
                        source = _factory is SystemSourceFactory factory ? factory.Create(target, ct) : _factory.Create(target);
                        view = source.OpenActiveControlSet();
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException && !IsTargetChange(ex))
                    {
                        Issue issue = ErrorMap.ToIssue("System:Open", ex);
                        IReadOnlyList<Issue> one = new[] { issue };
                        names = Fields.IdentityOf(issue.Status, one);
                        network = Fields.Fail<IReadOnlyList<Adapter>>(issue.Status, one);
                    }

                    if (view != null)
                    {
                        ct.ThrowIfCancellationRequested();
                        names = IsolateIdentity(() => _identity.Read(view, ct));
                        ct.ThrowIfCancellationRequested();
                        network = Isolate("Network", () => _network.Read(view, ct));
                    }
                }
                finally
                {
                    // Cleanup ignores the cancellation token.
                    if (source != null)
                    {
                        try { source.Dispose(); }
                        catch (Exception ex) { issues.Add(ErrorMap.ToIssue("System:Dispose", ex)); }
                        release = source.Release;
                        if (source is OfflineHiveScope offline) issues.AddRange(offline.CleanupIssues);
                        if (source is LiveSystemSource live) issues.AddRange(live.CleanupIssues);
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
            issues.Add(new Issue("Inspection", Status.Cancelled, null));
        }
        catch (StageException ex) when (IsTargetChange(ex))
        {
            issues.Add(ex.ToIssue());
        }
        catch (StageException ex) when (ex.Stage.StartsWith("Volume:", StringComparison.Ordinal))
        {
            Issue issue = ex.ToIssue();
            IReadOnlyList<Issue> failure = new[] { issue };
            issues.Add(issue);
            asset = Fields.Fail<AssetHit>(ex.Status, failure);
            join = Fields.Fail<string>(ex.Status, failure);
            names = Fields.IdentityOf(ex.Status, failure);
            network = Fields.Fail<IReadOnlyList<Adapter>>(ex.Status, failure);
        }
        finally
        {
            try
            {
                // All source streams and registry keys are closed before the volume is restored.
                activation?.Dispose();
            }
            finally
            {
                try
                {
                    if (mutex != null)
                    {
                        using (mutex)
                            if (mutexOwned)
                            {
                                try { mutex.ReleaseMutex(); }
                                catch (ApplicationException) { issues.Add(new Issue("Offline:MutexRelease", Status.Failed, null)); }
                            }
                    }
                }
                finally
                {
                    if (privileges != null)
                    {
                        privileges.Dispose();
                        issues.AddRange(privileges.RestoreIssues);
                    }
                }
            }
        }

        // Re-check before publishing: a swapped/removed volume must not publish into the new target.
        Issue? after = ValidateTarget(target);
        if (after != null)
            issues.Add(after with { Stage = "Inspection:Publish" });
        if (target.Mode == Mode.Offline && release.State == ReleaseState.Unloaded && _resolver is Win32VolumeResolver)
        {
            string? workingVolume = Win32VolumeResolver.GetOpenedVolumeId(Environment.CurrentDirectory);
            if (_processVolume == null || workingVolume == null)
                issues.Add(new Issue("Offline:ProcessVolume", Status.Invalid, null));
            else if (string.Equals(_processVolume, target.VolumeId, StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(workingVolume, target.VolumeId, StringComparison.OrdinalIgnoreCase))
                issues.Add(new Issue("Offline:ProcessVolume", Status.Busy, null));
        }
        if (issues.Any(issue => issue.Status == Status.Changed))
        {
            asset = Fields.Fail<AssetHit>(Status.Changed);
            join = Fields.Fail<string>(Status.Changed);
            names = Fields.IdentityOf(Status.Changed, Fields.None);
            network = Fields.Fail<IReadOnlyList<Adapter>>(Status.Changed);
        }

        return new InspectionReport(target, DateTimeOffset.Now, asset, names, join, network, release, issues)
        {
            VolumeRelease = activation?.Release ??
                (target.CanTemporarilyActivate ? VolumeReleaseState.NotActivated : VolumeReleaseState.NotApplicable),
        };
    }

    private Issue? ValidateTarget(Target target)
    {
        string root;
        try
        {
            root = PathText.NormalizeRoot(target.Root);
        }
        catch (Exception)
        {
            return new Issue("Target:Root", Status.Invalid, null);
        }
        if (target.Mode == Mode.Sample) return null;

        if (_currentGeneration != null && target.Generation != _currentGeneration())
            return new Issue("Target:Generation", Status.Changed, null);

        string? volume = _resolver.GetVolumeId(root);
        if (target.Mode == Mode.Offline && string.IsNullOrEmpty(target.VolumeId))
            return new Issue("Target:VolumeId", Status.Invalid, null);
        if (!string.IsNullOrEmpty(target.VolumeId) && !string.Equals(volume, target.VolumeId, StringComparison.OrdinalIgnoreCase))
            return new Issue("Target:Volume", Status.Changed, null);

        string systemRoot = DriveCatalog.SystemRoot;
        string? systemVolume = _resolver.GetVolumeId(systemRoot);
        bool live = string.Equals(root, systemRoot, StringComparison.OrdinalIgnoreCase) ||
                    systemVolume != null && string.Equals(systemVolume, volume, StringComparison.OrdinalIgnoreCase);
        if (target.Mode == Mode.Offline && (live || systemVolume == null) || target.Mode == Mode.Live && !live)
            return new Issue("Target:Mode", Status.Invalid, null);
        return null;
    }

    private void CheckTarget(Target target)
    {
        Issue? issue = ValidateTarget(target);
        if (issue != null) throw new StageException(issue.Stage, Status.Changed, issue.ErrorCode);
    }

    private static bool IsTargetChange(Exception ex) => ex is StageException { Status: Status.Changed } changed &&
        changed.Stage.StartsWith("Target:", StringComparison.Ordinal);

    private static Field<T> Isolate<T>(string stage, Func<Field<T>> read) where T : class
    {
        try
        {
            return read();
        }
        catch (OperationCanceledException) { throw; }
        catch (StageException ex) when (IsTargetChange(ex)) { throw; }
        catch (Exception ex)
        {
            Issue issue = ErrorMap.ToIssue(stage, ex);
            return Fields.Fail<T>(issue.Status == Status.Ok ? Status.Failed : issue.Status, new[] { issue });
        }
    }

    private static Identity IsolateIdentity(Func<Identity> read)
    {
        try
        {
            return read();
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            Issue issue = ErrorMap.ToIssue("Identity", ex);
            return Fields.IdentityOf(issue.Status, new[] { issue });
        }
    }
}
