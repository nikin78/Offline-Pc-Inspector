using Microsoft.Win32;

namespace OfflinePcInspector.Core;

/// <summary>
/// "OfflineSystemInfoReader": PC name / TCP-IP host name / domain from the active ControlSet
/// (HANDOFF_SPEC §3.A, ARCH_CONTRACT §6.2). Each value is read and diagnosed independently.
/// The view is already pinned to Select\Current (offline) or CurrentControlSet (Live).
/// </summary>
internal sealed class ComputerIdentityReader : IIdentityReader
{
    internal const string ComputerNameKey = @"Control\ComputerName\ComputerName";
    internal const string TcpipParametersKey = @"Services\Tcpip\Parameters";

    public Identity Read(IControlSetView view, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        Field<string> netBios = ReadSz(view, ComputerNameKey, "ComputerName", "Identity:ComputerName", allowEmpty: false);
        ct.ThrowIfCancellationRequested();
        Field<string> host = ReadSz(view, TcpipParametersKey, "NV Hostname", "Identity:NVHostname", allowEmpty: false);
        ct.ThrowIfCancellationRequested();
        // Empty Domain = no domain information (workgroup environment).
        Field<string> domain = ReadSz(view, TcpipParametersKey, "Domain", "Identity:Domain", allowEmpty: true);
        return new Identity(netBios, host, domain);
    }

    private static Field<string> ReadSz(IControlSetView view, string key, string valueName, string stage, bool allowEmpty)
    {
        try
        {
            object? value = view.Read(key, valueName, out RegistryValueKind kind);
            if (value == null)
                return Fields.Fail<string>(new Issue(stage, Status.Missing, NativeMethods.ERROR_FILE_NOT_FOUND));
            if (kind != RegistryValueKind.String || value is not string text)
                return Fields.Fail<string>(new Issue(stage, Status.Invalid, null));
            if (!allowEmpty && text.Trim().Length == 0)
                return Fields.Fail<string>(new Issue(stage, Status.Invalid, null));
            return Fields.Ok(text);   // "NV Hostname" internal spaces are preserved as-is
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not ObjectDisposedException)
        {
            return Fields.Fail<string>(ErrorMap.ToIssue(stage, ex));
        }
    }
}
