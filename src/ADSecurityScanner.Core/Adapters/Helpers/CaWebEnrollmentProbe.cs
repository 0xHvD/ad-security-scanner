using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Requests the web enrollment site (/certsrv) of a CA host without credentials and records how it answers: which
/// authentication schemes it offers and whether plain HTTP is served instead of being redirected to HTTPS.
/// </summary>
internal static class CaWebEnrollmentProbe
{
    public static async Task<CaWebEnrollmentInfo> ProbeAsync(string host, TimeSpan timeout, CancellationToken cancellationToken, int httpPort = 80, int httpsPort = 443)
    {
        using var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            ConnectTimeout = timeout,
            SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true }
        };
        using var client = new HttpClient(handler) { Timeout = timeout };

        var http = await RequestAsync(client, httpPort == 80 ? $"http://{host}/certsrv/" : $"http://{host}:{httpPort}/certsrv/", cancellationToken);
        var https = await RequestAsync(client, httpsPort == 443 ? $"https://{host}/certsrv/" : $"https://{host}:{httpsPort}/certsrv/", cancellationToken);

        return new CaWebEnrollmentInfo
        {
            HttpAvailable = http.Served,
            HttpAuthSchemes = http.Schemes,
            HttpRedirectsToHttps = http.RedirectsToHttps,
            HttpsAvailable = https.Served,
            HttpsAuthSchemes = https.Schemes,
            AllowsAnonymous = http.Anonymous || https.Anonymous,
            NoAnswer = new[] { (http, "HTTP"), (https, "HTTPS") }.Where(a => a.Item1.Unknown).Select(a => a.Item2).ToList()
        };
    }

    private sealed record Answer(bool Served, bool Anonymous, bool RedirectsToHttps, IReadOnlyList<string> Schemes, bool Unknown = false);

    private static async Task<Answer> RequestAsync(HttpClient client, string url, CancellationToken cancellationToken)
    {
        try
        {
            using var response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            var status = (int)response.StatusCode;
            var schemes = response.Headers.WwwAuthenticate.Select(h => h.Scheme).Where(s => !string.IsNullOrEmpty(s)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

            if (status is 301 or 302 or 303 or 307 or 308)
            {
                // only an absolute https:// target moves the site to HTTPS; a relative or same-scheme redirect (/certsrv/ -> /certsrv/default.asp) is the site answering
                var toHttps = url.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
                              && response.Headers.Location is { IsAbsoluteUri: true } location
                              && location.Scheme == Uri.UriSchemeHttps;
                return toHttps
                    ? new Answer(false, false, true, schemes)
                    : new Answer(true, false, false, schemes);
            }

            // 404: site not installed; 403: IIS refuses the request (for example "SSL required")
            if (status is 404 or 403)
            {
                return new Answer(false, false, false, schemes);
            }

            return new Answer(true, status is >= 200 and < 300, false, schemes);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException && !cancellationToken.IsCancellationRequested)
        {
            var refused = ex.InnerException is SocketException { SocketErrorCode: SocketError.ConnectionRefused };
            return new Answer(false, false, false, Array.Empty<string>(), Unknown: !refused);
        }
    }
}
