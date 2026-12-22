using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace OfflinePcInspector.Core;

/// <summary>
/// Network adapters (HANDOFF_SPEC §3.C, ARCH_CONTRACT §6.3).
/// Connection names under Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}\{GUID}\Connection\Name are
/// intersected (Guid.TryParse) with Services\Tcpip\Parameters\Interfaces\{GUID}. EnableDHCP 0 → static values,
/// 1 → DHCP values (manual NameServer first, else DhcpNameServer), anything else → mode unknown.
/// Address/mask are paired by original index before trimming/validation; DNS is split on [\s,]+, validated,
/// de-duplicated preserving first occurrence. One bad value never affects other fields or adapters.
/// </summary>
internal sealed class OfflineNetworkReader : INetworkReader
{
    internal const string NetClassKey = @"Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}";
    internal const string InterfacesKey = @"Services\Tcpip\Parameters\Interfaces";
    private static readonly Regex DnsSplit = new(@"[\s,]+", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));

    public Field<IReadOnlyList<Adapter>> Read(IControlSetView view, CancellationToken ct)
    {
        var issues = new List<Issue>();

        // 1) GUID → connection name
        var names = new Dictionary<Guid, string>();
        foreach (string sub in view.SubKeys(NetClassKey))
        {
            ct.ThrowIfCancellationRequested();
            if (!Guid.TryParse(sub, out Guid id)) continue;
            try
            {
                object? value = view.Read($@"{NetClassKey}\{sub}\Connection", "Name", out RegistryValueKind kind);
                if (value is string name && kind == RegistryValueKind.String && name.Trim().Length > 0)
                    names[id] = name;
            }
            catch (Exception ex) when (ex is not OperationCanceledException and not ObjectDisposedException)
            {
                issues.Add(ErrorMap.ToIssue("Network:ConnectionName", ex));
            }
        }

        // 2) intersection with Tcpip interfaces (enumeration order of the interfaces key)
        var adapters = new List<Adapter>();
        bool partial = issues.Count > 0;
        foreach (string sub in view.SubKeys(InterfacesKey))
        {
            ct.ThrowIfCancellationRequested();
            if (!Guid.TryParse(sub, out Guid id) || !names.TryGetValue(id, out string? name)) continue;
            Adapter adapter;
            try
            {
                adapter = ReadAdapter(view, $@"{InterfacesKey}\{sub}", id, name);
            }
            catch (Exception ex) when (ex is not OperationCanceledException and not ObjectDisposedException)
            {
                adapter = new Adapter(id, name, AddressMode.Unknown, Array.Empty<AddressPair>(),
                    Array.Empty<string>(), Array.Empty<string>(), new[] { ErrorMap.ToIssue("Network:Adapter", ex) });
            }
            if (adapter.Issues.Count > 0) partial = true;
            adapters.Add(adapter);
        }

        return Fields.Of<IReadOnlyList<Adapter>>(partial ? Status.Partial : Status.Ok, adapters, issues);
    }

    private static Adapter ReadAdapter(IControlSetView view, string key, Guid id, string name)
    {
        var issues = new List<Issue>();
        AddressMode mode = AddressMode.Unknown;
        int? enableDhcp = ReadDword(view, key, "EnableDHCP", issues);
        if (enableDhcp == 0) mode = AddressMode.Static;
        else if (enableDhcp == 1) mode = AddressMode.Dhcp;
        else if (enableDhcp != null) issues.Add(new Issue("Network:EnableDHCP", Status.Invalid, null));

        IReadOnlyList<AddressPair> addresses = Array.Empty<AddressPair>();
        IReadOnlyList<string> gateways = Array.Empty<string>();
        IReadOnlyList<string> dns = Array.Empty<string>();

        if (mode == AddressMode.Static)
        {
            addresses = Pair(ReadList(view, key, "IPAddress", issues), ReadList(view, key, "SubnetMask", issues), issues);
            gateways = Validated(ReadList(view, key, "DefaultGateway", issues), "Network:Gateway", issues);
            dns = SplitDns(ReadString(view, key, "NameServer", issues), issues);
        }
        else if (mode == AddressMode.Dhcp)
        {
            addresses = Pair(ReadList(view, key, "DhcpIPAddress", issues), ReadList(view, key, "DhcpSubnetMask", issues), issues);
            gateways = Validated(ReadList(view, key, "DhcpDefaultGateway", issues), "Network:Gateway", issues);
            int issuesBeforeDns = issues.Count;
            string? manual = ReadString(view, key, "NameServer", issues);
            dns = issues.Count == issuesBeforeDns && string.IsNullOrWhiteSpace(manual)
                ? SplitDns(ReadString(view, key, "DhcpNameServer", issues), issues)
                : SplitDns(manual, issues);
        }
        // Unknown mode: no arbitrary branch.

        return new Adapter(id, name, mode, addresses, gateways, dns, issues);
    }

    private static int? ReadDword(IControlSetView view, string key, string valueName, List<Issue> issues)
    {
        try
        {
            object? v = view.Read(key, valueName, out RegistryValueKind kind);
            if (v == null) { issues.Add(new Issue("Network:" + valueName, Status.Missing, NativeMethods.ERROR_FILE_NOT_FOUND)); return null; }
            if (kind == RegistryValueKind.DWord && v is int i) return i;
            issues.Add(new Issue("Network:" + valueName, Status.Invalid, null));
            return null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not ObjectDisposedException)
        {
            issues.Add(ErrorMap.ToIssue("Network:" + valueName, ex));
            return null;
        }
    }

    /// <summary>REG_MULTI_SZ or REG_SZ → raw element list (untrimmed, original indexes kept).</summary>
    private static string[] ReadList(IControlSetView view, string key, string valueName, List<Issue> issues)
    {
        try
        {
            object? v = view.Read(key, valueName, out RegistryValueKind kind);
            switch (v)
            {
                case null: return Array.Empty<string>();
                case string[] multi when kind == RegistryValueKind.MultiString: return multi;
                case string single when kind is RegistryValueKind.String or RegistryValueKind.ExpandString: return new[] { single };
                default:
                    issues.Add(new Issue("Network:" + valueName, Status.Invalid, null));
                    return Array.Empty<string>();
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not ObjectDisposedException)
        {
            issues.Add(ErrorMap.ToIssue("Network:" + valueName, ex));
            return Array.Empty<string>();
        }
    }

    private static string? ReadString(IControlSetView view, string key, string valueName, List<Issue> issues)
    {
        try
        {
            object? v = view.Read(key, valueName, out RegistryValueKind kind);
            switch (v)
            {
                case null: return null;
                case string s when kind is RegistryValueKind.String or RegistryValueKind.ExpandString: return s;
                case string[] multi when kind == RegistryValueKind.MultiString: return string.Join(" ", multi);
                default:
                    issues.Add(new Issue("Network:" + valueName, Status.Invalid, null));
                    return null;
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not ObjectDisposedException)
        {
            issues.Add(ErrorMap.ToIssue("Network:" + valueName, ex));
            return null;
        }
    }

    /// <summary>Pairs by original index first, then trims and validates; count mismatch leaves the missing side empty.</summary>
    internal static IReadOnlyList<AddressPair> Pair(string[] ips, string[] masks, List<Issue> issues)
    {
        if (ips.Length != masks.Length)
            issues.Add(new Issue("Network:AddressMaskCount", Status.Invalid, null));

        int count = Math.Max(ips.Length, masks.Length);
        var pairs = new List<AddressPair>(count);
        for (int i = 0; i < count; i++)
        {
            string? ip = i < ips.Length ? NormalizeIPv4(ips[i], "Network:IPv4", issues) : null;
            string? mask = i < masks.Length ? NormalizeIPv4(masks[i], "Network:Mask", issues) : null;
            pairs.Add(new AddressPair(ip, mask));
        }
        return pairs;
    }

    private static IReadOnlyList<string> Validated(string[] values, string stage, List<Issue> issues)
    {
        var list = new List<string>();
        foreach (string raw in values)
        {
            string? v = NormalizeIPv4(raw, stage, issues);
            if (v != null) list.Add(v);   // order preserved, multiple gateways kept
        }
        return list;
    }

    internal static IReadOnlyList<string> SplitDns(string? raw, List<Issue> issues)
    {
        var list = new List<string>();
        if (string.IsNullOrWhiteSpace(raw)) return list;
        string[] tokens;
        try { tokens = DnsSplit.Split(raw); }
        catch (RegexMatchTimeoutException) { issues.Add(new Issue("Network:Dns", Status.Invalid, null)); return list; }
        foreach (string token in tokens)
        {
            if (token.Length == 0) continue;
            string? v = token.Contains(':') && IPAddress.TryParse(token, out IPAddress? ipv6) &&
                ipv6.AddressFamily == AddressFamily.InterNetworkV6
                ? ipv6.ToString()
                : NormalizeIPv4(token, "Network:Dns", issues);
            if (v != null && !list.Contains(v, StringComparer.Ordinal)) list.Add(v);
        }
        return list;
    }

    /// <summary>Trimmed dotted-quad IPv4 or null (empty is silently null; malformed adds an Invalid issue).</summary>
    internal static string? NormalizeIPv4(string? raw, string stage, List<Issue> issues)
    {
        if (raw == null) return null;
        string t = raw.Trim();
        if (t.Length == 0) return null;
        string[] parts = t.Split('.');
        if (parts.Length == 4 && parts.All(p => p.Length is > 0 and <= 3 && p.All(char.IsAsciiDigit)) &&
            parts.All(p => int.Parse(p, System.Globalization.CultureInfo.InvariantCulture) <= 255) &&
            IPAddress.TryParse(t, out IPAddress? address) && address.AddressFamily == AddressFamily.InterNetwork)
            return t;
        issues.Add(new Issue(stage, Status.Invalid, null));
        return null;
    }
}
