using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace OfflinePcInspector.Core;

/// <summary>Token API seam so the privilege state machine can be verified with a fake Win32 boundary.</summary>
internal interface IPrivilegeApi
{
    /// <returns>0 on success, otherwise the Win32 error.</returns>
    int OpenProcessToken(out IDisposable? token);

    /// <returns>0 on success, otherwise the Win32 error.</returns>
    int LookupPrivilegeValue(string name, out LUID luid);

    /// <returns>0 only when the call returned TRUE and the last error was 0; otherwise the Win32 error
    /// (ERROR_NOT_ALL_ASSIGNED(1300) is returned even though the BOOL result was TRUE).</returns>
    int AdjustTokenPrivileges(IDisposable token, ref TOKEN_PRIVILEGES_ONE newState, out TOKEN_PRIVILEGES_ONE previousState);
}

/// <summary>Real advapi32 implementation (ARCH_CONTRACT §4.1).</summary>
internal sealed class Win32PrivilegeApi : IPrivilegeApi
{
    internal static readonly Win32PrivilegeApi Instance = new();

    public int OpenProcessToken(out IDisposable? token)
    {
        // GetCurrentProcess() is a pseudo handle: never closed.
        bool ok = NativeMethods.OpenProcessToken(NativeMethods.GetCurrentProcess(),
            NativeMethods.TOKEN_ADJUST_PRIVILEGES | NativeMethods.TOKEN_QUERY, out SafeAccessTokenHandle handle);
        int error = Marshal.GetLastPInvokeError();
        if (!ok || handle.IsInvalid)
        {
            handle.Dispose();
            token = null;
            return error == 0 ? -1 : error;
        }
        token = handle;
        return 0;
    }

    public int LookupPrivilegeValue(string name, out LUID luid)
    {
        bool ok = NativeMethods.LookupPrivilegeValueW(null, name, out luid);
        int error = Marshal.GetLastPInvokeError();
        return ok ? 0 : (error == 0 ? -1 : error);
    }

    public int AdjustTokenPrivileges(IDisposable token, ref TOKEN_PRIVILEGES_ONE newState, out TOKEN_PRIVILEGES_ONE previousState)
    {
        var handle = (SafeAccessTokenHandle)token;
        bool ok = NativeMethods.AdjustTokenPrivileges(handle, false, ref newState,
            (uint)Marshal.SizeOf<TOKEN_PRIVILEGES_ONE>(), out previousState, out _);
        // Read the error immediately, even when the BOOL is TRUE (1300 = privilege not held).
        int error = Marshal.GetLastPInvokeError();
        if (!ok) return error == 0 ? -1 : error;
        return error;
    }
}

/// <summary>
/// "PrivilegeHelper": enables SeBackupPrivilege then SeRestorePrivilege for one inspection at a time,
/// stores only the previous states that were actually changed, and restores them in reverse order on Dispose.
/// ARCH_CONTRACT §4.1.
/// </summary>
internal sealed class TokenPrivilegeScope : IDisposable
{
    private static readonly object Gate = new();
    private static TokenPrivilegeScope? s_current;
    private static bool s_blocked;   // set when a restore failed: later privileged work is blocked

    private readonly IPrivilegeApi _api;
    private readonly int _ownerThread = Environment.CurrentManagedThreadId;
    private readonly Action<string>? _events;
    private readonly List<TOKEN_PRIVILEGES_ONE> _saved = new();
    private readonly List<Issue> _issues = new();
    private readonly List<Issue> _restoreIssues = new();
    private IDisposable? _token;
    private bool _disposed;

    private TokenPrivilegeScope(IPrivilegeApi api, Action<string>? events)
    {
        _api = api;
        _events = events;
    }

    internal static TokenPrivilegeScope? Current
    {
        get
        {
            lock (Gate)
                return s_current?._ownerThread == Environment.CurrentManagedThreadId ? s_current : null;
        }
    }

    internal static bool IsBlocked { get { lock (Gate) return s_blocked; } }

    /// <summary>Both SeBackupPrivilege and SeRestorePrivilege are enabled (required before any hive pre-unload/load).</summary>
    public bool BackupRestoreEnabled { get; private set; }

    public IReadOnlyList<Issue> Issues => _issues;

    public IReadOnlyList<Issue> RestoreIssues => _restoreIssues;

    internal static TokenPrivilegeScope Acquire(IPrivilegeApi api, Action<string>? events = null)
    {
        TokenPrivilegeScope scope;
        lock (Gate)
        {
            if (s_current != null)
                throw new StageException("Privilege:Busy", Status.Busy, null);
            scope = new TokenPrivilegeScope(api, events);
            s_current = scope;
        }
        try
        {
            scope.Enable();
            return scope;
        }
        catch
        {
            scope.Dispose();
            throw;
        }
    }

    private void Enable()
    {
        if (IsBlocked)
        {
            _issues.Add(new Issue("Privilege:Blocked", Status.Denied, null));
            return;
        }

        int rc = _api.OpenProcessToken(out _token);
        if (rc != 0 || _token == null)
        {
            _issues.Add(new Issue("Privilege:OpenProcessToken", Status.Denied, rc));
            return;
        }

        bool backup = EnableOne(NativeMethods.SE_BACKUP_NAME);
        bool restore = EnableOne(NativeMethods.SE_RESTORE_NAME);
        if (backup && restore)
        {
            BackupRestoreEnabled = true;
            _events?.Invoke("privilege.enabled");
            return;
        }

        // Partial failure: undo what we changed (reverse order). Normal reads and Live continue.
        RestoreSaved(_issues);
    }

    private bool EnableOne(string name)
    {
        int rc = _api.LookupPrivilegeValue(name, out LUID luid);
        if (rc != 0)
        {
            _issues.Add(new Issue($"Privilege:Lookup:{name}", Status.Denied, rc));
            return false;
        }

        var newState = new TOKEN_PRIVILEGES_ONE
        {
            PrivilegeCount = 1,
            Privileges = new LUID_AND_ATTRIBUTES { Luid = luid, Attributes = NativeMethods.SE_PRIVILEGE_ENABLED },
        };
        rc = _api.AdjustTokenPrivileges(_token!, ref newState, out TOKEN_PRIVILEGES_ONE previous);
        if (rc != 0)
        {
            // 1300 = ERROR_NOT_ALL_ASSIGNED: the token does not hold the privilege. Nothing changed.
            _issues.Add(new Issue($"Privilege:Adjust:{name}", Status.Denied, rc));
            return false;
        }

        // PrivilegeCount == 0 means the privilege was already enabled: nothing to restore later.
        if (previous.PrivilegeCount > 0)
            _saved.Add(previous);
        return true;
    }

    private void RestoreSaved(List<Issue> sink)
    {
        for (int i = _saved.Count - 1; i >= 0; i--)
        {
            var state = _saved[i];
            int rc;
            try
            {
                rc = _api.AdjustTokenPrivileges(_token!, ref state, out _);
            }
            catch (Exception)
            {
                rc = -1;
            }
            _events?.Invoke("privilege.restore");
            if (rc != 0)
            {
                sink.Add(new Issue("Privilege:Restore", Status.Failed, rc));
                lock (Gate) s_blocked = true;
            }
        }
        _saved.Clear();
        BackupRestoreEnabled = false;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try
        {
            if (_token != null)
                RestoreSaved(_restoreIssues);
        }
        finally
        {
            try { _token?.Dispose(); }
            catch (Exception) { _restoreIssues.Add(new Issue("Privilege:TokenDispose", Status.Failed, null)); }
            _token = null;
            lock (Gate)
            {
                if (ReferenceEquals(s_current, this)) s_current = null;
            }
        }
    }

    /// <summary>Test hook: clears the restore-failure block between fake-boundary checks.</summary>
    internal static void ResetBlockForTests()
    {
        lock (Gate) s_blocked = false;
    }
}
