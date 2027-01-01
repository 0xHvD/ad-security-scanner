using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// The Baseline page stores the baselines that are not shown first, and the explanations of the settings, as gzip and base64 in the page
/// and unpacks them in the browser when they are needed. Tests that look into that content unpack it here.
/// </summary>
internal static class ReportPayload
{
    private static readonly Regex Packed = new(@"<script type=""application/octet-stream""[^>]*>(?<data>[^<]*)</script>", RegexOptions.Compiled);

    /// <summary>The text of every packed block of the page.</summary>
    public static IReadOnlyList<string> Blocks(string html) =>
        Packed.Matches(html).Select(m => Unpack(m.Groups["data"].Value)).ToList();

    /// <summary>The page with every packed block appended, so that a test can search the page as if everything had been built.</summary>
    public static string Expanded(string html) => html + string.Concat(Blocks(html));

    private static string Unpack(string base64)
    {
        using var input = new MemoryStream(Convert.FromBase64String(base64.Trim()));
        using var gzip = new GZipStream(input, CompressionMode.Decompress);
        using var reader = new StreamReader(gzip, Encoding.UTF8);
        return reader.ReadToEnd();
    }
}
