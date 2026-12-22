namespace OfflinePcInspector.Core;

/// <summary>
/// Live Test source (ARCH_CONTRACT §5.1): reads HKLM\SYSTEM\CurrentControlSet directly.
/// No Select lookup, no staging copy, no OFFLINE_SYS probe, no pre/post unload and no load.
/// </summary>
internal sealed class LiveSystemSource : ISystemSource
{
    internal const string CurrentControlSetPath = @"SYSTEM\CurrentControlSet";
    private readonly IRegistryApi _api;
    private IRegKey? _hklm;
    private IRegKey? _controlSet;
    private ControlSetView? _view;
    private bool _opened;
    private bool _disposed;
    private readonly List<Issue> _cleanupIssues = new();

    internal LiveSystemSource(IRegistryApi api) => _api = api;

    public ReleaseReport Release { get; } = new(ReleaseState.NotApplicable, 0, null);
    internal IReadOnlyList<Issue> CleanupIssues => _cleanupIssues;

    public IControlSetView OpenActiveControlSet()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_opened) throw new InvalidOperationException("OpenActiveControlSet may be called only once.");
        _opened = true;

        _hklm = _api.OpenLocalMachine();
        _controlSet = _hklm.OpenSubKey(CurrentControlSetPath)
            ?? throw new StageException("Live:CurrentControlSet", Status.Missing, NativeMethods.ERROR_FILE_NOT_FOUND);
        _view = new ControlSetView(_controlSet);
        return _view;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _view?.Invalidate();
        Close(_controlSet);
        Close(_hklm);
        _controlSet = null;
        _hklm = null;
    }

    private void Close(IRegKey? key)
    {
        try { key?.Dispose(); }
        catch (Exception ex) { _cleanupIssues.Add(ErrorMap.ToIssue("Live:KeyDispose", ex)); }
    }
}
