using System.Text;

namespace OfflinePcInspector.Core;

/// <summary>A decoded log line with its 1-based number (0 when unknown, i.e. tail block mode).</summary>
internal readonly record struct LogLine(int Number, string Text);

/// <summary>
/// Yields lines from last to first (ARCH_CONTRACT §6.1). Files up to 20 MiB are loaded at once;
/// larger files are read backwards in blocks, joining bytes across block boundaries before decoding
/// and skipping single lines longer than the same 20 MiB cap (reported as a partial diagnostic).
/// 0x0A is never a CP949 / UTF-8 trail byte, so splitting on raw '\n' bytes is safe.
/// </summary>
internal static class ReverseLogLines
{
    internal const long FullLoadLimit = 20L * 1024 * 1024;
    internal const int MaxLineBytes = 20 * 1024 * 1024;
    internal static int BlockSize = 1024 * 1024;   // internal for tests

    internal static IEnumerable<LogLine> Read(Stream stream, Encoding encoding, Action<Issue> report, string stage, CancellationToken ct)
    {
        if (stream.CanSeek && stream.Length > FullLoadLimit)
            return ReadBlocks(stream, encoding, report, stage, ct);
        return ReadAll(stream, encoding, ct);
    }

    private static IEnumerable<LogLine> ReadAll(Stream stream, Encoding encoding, CancellationToken ct)
    {
        string text;
        using (var buffer = new MemoryStream())
        {
            stream.CopyTo(buffer);
            text = encoding.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);
        }
        string[] lines = text.Split('\n');
        for (int i = lines.Length - 1; i >= 0; i--)
        {
            if ((i & 0xFF) == 0) ct.ThrowIfCancellationRequested();
            yield return new LogLine(i + 1, lines[i].TrimEnd('\r'));
        }
    }

    private static IEnumerable<LogLine> ReadBlocks(Stream stream, Encoding encoding, Action<Issue> report, string stage, CancellationToken ct)
    {
        long position = stream.Length;
        byte[] block = new byte[BlockSize];
        var carry = new List<byte>();   // tail of the line currently being assembled (bytes after the block start)
        bool skipping = false;
        bool reportedLong = false;

        while (position > 0)
        {
            ct.ThrowIfCancellationRequested();
            int count = (int)Math.Min(BlockSize, position);
            position -= count;
            stream.Position = position;
            stream.ReadExactly(block, 0, count);

            int end = count;
            for (int i = count - 1; i >= 0; i--)
            {
                if (block[i] != 0x0A) continue;
                if (!skipping)
                {
                    int segLen = end - (i + 1);
                    if ((long)segLen + carry.Count <= MaxLineBytes)
                    {
                        byte[] lineBytes = new byte[segLen + carry.Count];
                        Array.Copy(block, i + 1, lineBytes, 0, segLen);
                        carry.CopyTo(lineBytes, segLen);
                        yield return new LogLine(0, encoding.GetString(lineBytes).TrimEnd('\r'));
                    }
                    else if (!reportedLong)
                    {
                        report(new Issue(stage + ":LineTooLong", Status.Partial, null));
                        reportedLong = true;
                    }
                }
                carry.Clear();
                skipping = false;
                end = i;
            }

            if (!skipping)
            {
                if ((long)carry.Count + end > MaxLineBytes)
                {
                    carry.Clear();
                    skipping = true;
                    if (!reportedLong)
                    {
                        report(new Issue(stage + ":LineTooLong", Status.Partial, null));
                        reportedLong = true;
                    }
                }
                else
                {
                    carry.InsertRange(0, new ArraySegment<byte>(block, 0, end));
                }
            }
        }

        if (!skipping && carry.Count > 0)
            yield return new LogLine(0, encoding.GetString(carry.ToArray()).TrimEnd('\r'));
    }
}
