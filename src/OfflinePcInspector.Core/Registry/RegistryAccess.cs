using System.Buffers.Binary;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace OfflinePcInspector.Core;

/// <summary>Read-only RegistryKey wrapper. Values are returned as copies (string, string[], int, long, byte[]).</summary>
internal sealed class Win32RegKey : IRegKey
{
    private RegistryKey? _key;
    private readonly string _name;

    internal Win32RegKey(SafeRegistryHandle handle, string name)
    {
        _key = RegistryKey.FromHandle(handle, RegistryView.Registry64);
        _name = name;
    }

    public string Name => _key != null ? _name : string.Empty;

    private RegistryKey Key => _key ?? throw new ObjectDisposedException(nameof(Win32RegKey));

    public IRegKey? OpenSubKey(string relativePath)
    {
        int result = NativeMethods.RegOpenKeyExW(Key.Handle, relativePath, 0, NativeMethods.KEY_READ_64, out var handle);
        if (result != NativeMethods.ERROR_SUCCESS)
        {
            handle.Dispose();
            if (IsMissing(result)) return null;
            throw RegistryError("RegOpenKeyExW", result);
        }

        try
        {
            return new Win32RegKey(handle, $@"{_name}\{relativePath}");
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    public string[] GetSubKeyNames() => (string[])Key.GetSubKeyNames().Clone();

    public object? GetValue(string valueName, out RegistryValueKind kind)
    {
        var handle = Key.Handle;
        uint size = 0;
        int result = NativeMethods.RegQueryValueExW(handle, valueName, 0, out uint type, null, ref size);
        for (int attempt = 0; attempt < 4 && (result is NativeMethods.ERROR_SUCCESS or NativeMethods.ERROR_MORE_DATA); attempt++)
        {
            byte[] bytes = new byte[size];
            result = NativeMethods.RegQueryValueExW(handle, valueName, 0, out type, bytes, ref size);
            if (result == NativeMethods.ERROR_SUCCESS && size <= bytes.Length)
            {
                kind = type == 0 ? RegistryValueKind.None : (RegistryValueKind)type;
                return DecodeValue(bytes.AsSpan(0, (int)size), kind);
            }
            if (result == NativeMethods.ERROR_SUCCESS) result = NativeMethods.ERROR_MORE_DATA;
        }
        if (!IsMissing(result)) throw RegistryError("RegQueryValueExW", result);
        kind = RegistryValueKind.Unknown;
        return null;
    }

    private static object DecodeValue(ReadOnlySpan<byte> value, RegistryValueKind kind)
    {
        if (kind is RegistryValueKind.String or RegistryValueKind.ExpandString or RegistryValueKind.MultiString)
        {
            if (value.Length % 2 != 0) throw RegistryError("RegQueryValueExW", NativeMethods.ERROR_INVALID_DATA);
            string decoded = Encoding.Unicode.GetString(value);
            if (kind != RegistryValueKind.MultiString) return decoded.TrimEnd('\0');

            // One terminator belongs to the list, and one to its last element.
            if (decoded.EndsWith('\0')) decoded = decoded[..^1];
            if (decoded.EndsWith('\0')) return decoded[..^1].Split('\0');
            return decoded.Length == 0 ? Array.Empty<string>() : decoded.Split('\0');
        }

        return kind switch
        {
            RegistryValueKind.DWord when value.Length == sizeof(int) => BinaryPrimitives.ReadInt32LittleEndian(value),
            RegistryValueKind.QWord when value.Length == sizeof(long) => BinaryPrimitives.ReadInt64LittleEndian(value),
            RegistryValueKind.DWord or RegistryValueKind.QWord => throw RegistryError("RegQueryValueExW", NativeMethods.ERROR_INVALID_DATA),
            _ => value.ToArray(),
        };
    }

    private static bool IsMissing(int result) => result is NativeMethods.ERROR_FILE_NOT_FOUND or NativeMethods.ERROR_PATH_NOT_FOUND;

    private static IOException RegistryError(string operation, int result) =>
        new($"{operation} failed (Win32 {result}).", unchecked((int)0x80070000) | result);

    public void Dispose()
    {
        RegistryKey? key = Interlocked.Exchange(ref _key, null);
        key?.Dispose();
    }
}

/// <summary>Real HKLM (Registry64) + RegLoadKeyW/RegUnLoadKeyW. HKLM itself is never closed by handle.</summary>
internal sealed class Win32RegistryApi : IRegistryApi
{
    internal static readonly Win32RegistryApi Instance = new();

    // RegistryKey.Handle on a managed base key can reopen HKLM with write access.
    public IRegKey OpenLocalMachine() =>
        new Win32RegKey(new SafeRegistryHandle(NativeMethods.HKLM, ownsHandle: false), "HKEY_LOCAL_MACHINE");

    public int LoadHive(string subKey, string hiveFile) => NativeMethods.RegLoadKeyW(NativeMethods.HKLM, subKey, hiveFile);

    public int UnloadHive(string subKey) => NativeMethods.RegUnLoadKeyW(NativeMethods.HKLM, subKey);
}

/// <summary>Counts load/unload calls (used by the Live verification: both must stay 0).</summary>
internal sealed class CountingRegistryApi : IRegistryApi
{
    private readonly IRegistryApi _inner;
    internal CountingRegistryApi(IRegistryApi inner) => _inner = inner;
    internal int LoadCalls { get; private set; }
    internal int UnloadCalls { get; private set; }
    internal int OpenCalls { get; private set; }
    internal int OpenKeys { get; private set; }
    internal bool LoadedFromGuidPath { get; private set; }

    public IRegKey OpenLocalMachine() { OpenCalls++; return Track(_inner.OpenLocalMachine()); }
    public int LoadHive(string subKey, string hiveFile)
    {
        LoadCalls++;
        int result = _inner.LoadHive(subKey, hiveFile);
        LoadedFromGuidPath = result == NativeMethods.ERROR_SUCCESS && PathText.GetGuidRoot(hiveFile) != null;
        return result;
    }
    public int UnloadHive(string subKey) { UnloadCalls++; return _inner.UnloadHive(subKey); }

    private IRegKey Track(IRegKey key)
    {
        OpenKeys++;
        return new TrackedKey(this, key);
    }

    private sealed class TrackedKey(CountingRegistryApi owner, IRegKey inner) : IRegKey
    {
        public string Name => inner.Name;
        public IRegKey? OpenSubKey(string relativePath) => inner.OpenSubKey(relativePath) is { } key ? owner.Track(key) : null;
        public string[] GetSubKeyNames() => inner.GetSubKeyNames();
        public object? GetValue(string valueName, out RegistryValueKind kind) => inner.GetValue(valueName, out kind);
        public void Dispose()
        {
            inner.Dispose();
            owner.OpenKeys--;
        }
    }
}

/// <summary>
/// View pinned to the active ControlSet (ARCH_CONTRACT §3). Every call opens and closes its own sub key,
/// returns only copied values, reports a missing key/value as null + Unknown and lets access failures throw.
/// </summary>
internal sealed class ControlSetView : IControlSetView
{
    private readonly IRegKey _controlSet;
    private volatile bool _valid = true;

    internal ControlSetView(IRegKey controlSet) => _controlSet = controlSet;

    internal void Invalidate() => _valid = false;

    public IReadOnlyList<string> SubKeys(string relativeKey)
    {
        EnsureValid();
        using IRegKey? key = _controlSet.OpenSubKey(relativeKey);
        return key == null ? Array.Empty<string>() : key.GetSubKeyNames();
    }

    public object? Read(string relativeKey, string valueName, out RegistryValueKind kind)
    {
        EnsureValid();
        using IRegKey? key = _controlSet.OpenSubKey(relativeKey);
        if (key == null)
        {
            kind = RegistryValueKind.Unknown;
            return null;
        }
        return key.GetValue(valueName, out kind);
    }

    private void EnsureValid()
    {
        if (!_valid) throw new ObjectDisposedException(nameof(ControlSetView), "The system source scope has been released.");
    }
}
