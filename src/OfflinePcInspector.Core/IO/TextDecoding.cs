using System.Text;

namespace OfflinePcInspector.Core;

/// <summary>
/// Encoding helpers. Entry points MUST call <c>Encoding.RegisterProvider(CodePagesEncodingProvider.Instance)</c>
/// first (AGENTS.md §3); <see cref="EnsureCodePages"/> is an idempotent defensive repeat inside Core.
/// </summary>
internal static class TextDecoding
{
    internal const int Cp949CodePage = 949;

    internal static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    internal static void EnsureCodePages() => Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);

    /// <summary>CP949 (no BOM) used for NetClient6 logs (PARSING_RULES §2, §3.1).</summary>
    internal static Encoding Cp949
    {
        get
        {
            EnsureCodePages();
            return Encoding.GetEncoding(Cp949CodePage);
        }
    }

    /// <summary>CP949 that throws on undecodable bytes (NetSetup.log: never build values from replacement chars).</summary>
    internal static Encoding StrictCp949
    {
        get
        {
            EnsureCodePages();
            return Encoding.GetEncoding(Cp949CodePage, EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);
        }
    }

    internal static bool HasUtf8Bom(ReadOnlySpan<byte> data) =>
        data.Length >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF;

    /// <summary>Common invalid-value rule (PARSING_RULES §3 공통): Trim, then reject null/empty/whitespace/NULL/(NULL).</summary>
    internal static bool TryValid(string? candidate, out string value)
    {
        value = string.Empty;
        if (candidate is null) return false;
        string t = candidate.Trim();
        if (t.Length == 0) return false;
        if (t.Equals("NULL", StringComparison.OrdinalIgnoreCase) || t.Equals("(NULL)", StringComparison.OrdinalIgnoreCase))
            return false;
        value = t;
        return true;
    }
}
