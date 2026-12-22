using System.Security;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace OfflinePcInspector.Core;

/// <summary>A failure at a named inspection stage carrying a contract status and optional Win32 code.</summary>
internal sealed class StageException : Exception
{
    internal StageException(string stage, Status status, int? errorCode, Exception? inner = null)
        : base($"{stage}:{status}" + (errorCode is int c ? $":{c}" : string.Empty), inner)
    {
        Stage = stage;
        Status = status;
        ErrorCode = errorCode;
    }

    internal string Stage { get; }
    internal Status Status { get; }
    internal int? ErrorCode { get; }

    internal Issue ToIssue() => new(Stage, Status, ErrorCode);
}

/// <summary>Raised when a path would leave the pinned target root/volume (ARCH_CONTRACT §2).</summary>
internal sealed class TargetBoundaryException : IOException
{
    internal TargetBoundaryException(string reason) : base("Target boundary violation: " + reason) { }
}

/// <summary>Maps exceptions to contract statuses (ARCH_CONTRACT §7). Access failures are never reported as absence.</summary>
internal static class ErrorMap
{
    private const int FveFacilityPrefix = unchecked((int)0x80310000);

    internal static int? Win32Code(Exception ex)
    {
        int hr = ex.HResult;
        if ((hr & 0xFFFF0000) == 0x80070000) return hr & 0xFFFF;
        return null;
    }

    internal static (Status Status, int? Code) Classify(Exception ex)
    {
        switch (ex)
        {
            case StageException se:
                return (se.Status, se.ErrorCode);
            case TargetBoundaryException:
                return (Status.Invalid, null);
            case FileNotFoundException:
                return (Status.Missing, NativeMethods.ERROR_FILE_NOT_FOUND);
            case DirectoryNotFoundException:
                return (Status.Missing, NativeMethods.ERROR_PATH_NOT_FOUND);
            case UnauthorizedAccessException:
            case SecurityException:
                return (Status.Denied, NativeMethods.ERROR_ACCESS_DENIED);
            case IOException io:
                {
                    // BitLocker (FVE_E_*) facility 0x0031 → Locked.
                    if ((io.HResult & unchecked((int)0xFFFF0000)) == FveFacilityPrefix)
                        return (Status.Locked, io.HResult);
                    int? code = Win32Code(io);
                    return code switch
                    {
                        NativeMethods.ERROR_FILE_NOT_FOUND or NativeMethods.ERROR_PATH_NOT_FOUND => (Status.Missing, code),
                        NativeMethods.ERROR_ACCESS_DENIED => (Status.Denied, code),
                        _ => (Status.IoError, code),
                    };
                }
            case JsonException:
            case FormatException:
            case InvalidCastException:
            case RegexMatchTimeoutException:
                return (Status.Invalid, null);
            case OperationCanceledException:
                return (Status.Cancelled, null);
            default:
                return (Status.Failed, null);
        }
    }

    internal static Issue ToIssue(string stage, Exception ex)
    {
        if (ex is StageException se) return se.ToIssue();
        var (status, code) = Classify(ex);
        return new Issue(stage, status, code);
    }
}
