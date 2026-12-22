namespace OfflinePcInspector.Core;

/// <summary>
/// Creates an unmounted system source (ARCH_CONTRACT §3): Live → <see cref="LiveSystemSource"/>,
/// Offline → <see cref="OfflineHiveScope"/>. Sample targets must inject a fake source (verifier only).
/// </summary>
internal sealed class SystemSourceFactory : ISystemSourceFactory
{
    private readonly IRegistryApi _api;
    private readonly IHiveStaging _staging;
    private readonly Func<Target, ITargetFiles> _files;
    private readonly Action<string>? _events;

    internal SystemSourceFactory(IRegistryApi api, IHiveStaging staging, Func<Target, ITargetFiles> files, Action<string>? events = null)
    {
        _api = api;
        _staging = staging;
        _files = files;
        _events = events;
    }

    public ISystemSource Create(Target target) => Create(target, CancellationToken.None);

    internal ISystemSource Create(Target target, CancellationToken ct) => target.Mode switch
    {
        Mode.Live => new LiveSystemSource(_api),
        Mode.Offline => new OfflineHiveScope(_api, _staging, _files(target), target,
            () => TokenPrivilegeScope.Current?.BackupRestoreEnabled == true, _events, ct),
        _ => throw new StageException("System:SampleRequiresFake", Status.Invalid, null),
    };
}
