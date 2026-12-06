using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace Custodia.Core;

/// <summary>
/// How a credential's secret is put on the wire: one request header, optionally with a fixed prefix
/// (e.g. <c>"Bearer "</c>). The executor applies it itself; the caller never sees the value.
/// </summary>
internal sealed record SecretHeader
{
    // Headers that describe the message or its routing rather than authenticate it. Putting a secret in
    // one of them would change where or how the request goes, which the grant does not allow.
    private static readonly HashSet<string> Reserved = new(StringComparer.OrdinalIgnoreCase)
    {
        "Host", "Content-Length", "Content-Type", "Content-Encoding", "Transfer-Encoding", "Connection",
        "Upgrade", "TE", "Trailer", "Keep-Alive", "Proxy-Connection", "Expect", "Cookie",
    };

    public SecretHeader(string name, string prefix = "")
    {
        if (string.IsNullOrWhiteSpace(name) || !name.All(IsTokenChar))
            throw new ArgumentException("a secret header needs a valid header name", nameof(name));
        if (Reserved.Contains(name))
            throw new ArgumentException($"header '{name}' cannot carry a secret", nameof(name));
        ArgumentNullException.ThrowIfNull(prefix);
        if (!prefix.All(c => c is >= ' ' and <= '~'))
            throw new ArgumentException("a secret header prefix must be printable ASCII", nameof(prefix));
        Name = name;
        Prefix = prefix;
    }

    public string Name { get; }
    public string Prefix { get; }

    private static bool IsTokenChar(char c)
        => c is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9'
           || "!#$%&'*+-.^_`|~".Contains(c);
}

/// <summary>
/// What the trusted executor returns. Everything here is already redacted: response header values and
/// the body have every known form of the applied secret replaced by <see cref="SecretRedactor.Marker"/>,
/// and a failure carries a fixed reason and nothing from the response. This is the object receipts and
/// audit are built from, so it must serialize with no secret in it (REQ-1).
/// </summary>
internal sealed class ProtectedExecutionResult
{
    private static readonly IReadOnlyDictionary<string, IReadOnlyList<string>> NoHeaders =
        new Dictionary<string, IReadOnlyList<string>>();

    private ProtectedExecutionResult(
        bool isSuccess, string? error, int? statusCode, IReadOnlyDictionary<string, IReadOnlyList<string>> headers,
        string? body, ExecutionReceipt? receipt)
    {
        IsSuccess = isSuccess;
        Error = error;
        StatusCode = statusCode;
        Headers = headers;
        Body = body;
        Receipt = receipt;
    }

    /// <summary>True when the granted request was sent and a non-redirect response came back and was redacted.</summary>
    public bool IsSuccess { get; }

    /// <summary>A fixed, secret-free reason on failure; null on success.</summary>
    public string? Error { get; }

    public int? StatusCode { get; }

    /// <summary>Response and content headers, redacted. Empty on failure.</summary>
    public IReadOnlyDictionary<string, IReadOnlyList<string>> Headers { get; }

    /// <summary>The response body, redacted. Null on failure.</summary>
    public string? Body { get; }

    public ExecutionReceipt? Receipt { get; }

    internal static ProtectedExecutionResult Success(
        int statusCode, IReadOnlyDictionary<string, IReadOnlyList<string>> headers, string body, ExecutionReceipt receipt)
        => new(true, null, statusCode, headers, body, receipt);

    internal static ProtectedExecutionResult Failure(string error) => new(false, error, null, NoHeaders, null, null);

    public override string ToString() => IsSuccess ? $"succeeded: {StatusCode}" : $"failed: {Error}";
}

/// <summary>Replaces every known form of a secret in a piece of text.</summary>
internal static class SecretRedactor
{
    public const string Marker = "[REDACTED]";

    /// <summary>
    /// The secret as-is and in the encodings a server commonly echoes it in: URL-escaped (with <c>%20</c>
    /// or the form-encoded <c>+</c> for a space), JSON-escaped (the .NET encoder's <c>\u0022</c> form and
    /// the minimal <c>\"</c>, <c>\\</c>, with and without <c>\/</c>, as Python, Newtonsoft and PHP emit),
    /// HTML-escaped and base64 of its UTF-8 bytes. Longest first, so a longer form is not half-replaced
    /// by a shorter one. A transformation not listed here (a substring, base64 of <c>user:secret</c>,
    /// a hash) is not caught; see docs/threat-model.md.
    /// </summary>
    public static string[] FormsOf(string secret)
    {
        var escaped = Uri.EscapeDataString(secret);
        var forms = new HashSet<string>(StringComparer.Ordinal)
        {
            secret,
            escaped,
            escaped.Replace("%20", "+", StringComparison.Ordinal),
            WebUtility.UrlEncode(secret),
            JsonEncodedText.Encode(secret).ToString(),
            MinimalJson(secret, escapeSlash: false),
            MinimalJson(secret, escapeSlash: true),
            WebUtility.HtmlEncode(secret),
            Convert.ToBase64String(Encoding.UTF8.GetBytes(secret)),
        };
        return forms.Where(form => form.Length > 0).OrderByDescending(form => form.Length).ToArray();
    }

    /// <summary>The usual hand-rolled JSON string escaping: short escapes where JSON has them, <c>\u00XX</c> for other controls.</summary>
    private static string MinimalJson(string secret, bool escapeSlash)
    {
        var builder = new StringBuilder(secret.Length + 8);
        foreach (var c in secret)
        {
            switch (c)
            {
                case '"': builder.Append("\\\""); break;
                case '\\': builder.Append("\\\\"); break;
                case '/' when escapeSlash: builder.Append("\\/"); break;
                case '\b': builder.Append("\\b"); break;
                case '\f': builder.Append("\\f"); break;
                case '\n': builder.Append("\\n"); break;
                case '\r': builder.Append("\\r"); break;
                case '\t': builder.Append("\\t"); break;
                case < ' ' or '\u007f': builder.Append("\\u").Append(((int)c).ToString("x4", System.Globalization.CultureInfo.InvariantCulture)); break;
                default: builder.Append(c); break;
            }
        }
        return builder.ToString();
    }

    public static string Redact(string text, IReadOnlyList<string> forms)
    {
        foreach (var form in forms)
        {
            text = text.Replace(form, Marker, StringComparison.Ordinal);
            // Escapes are case-insensitive in hex; catch "%2f" as well as "%2F", "\u002f" as well as "\u002F".
            if (form.Contains('%', StringComparison.Ordinal) || form.Contains("\\u", StringComparison.Ordinal))
                text = text.Replace(form, Marker, StringComparison.OrdinalIgnoreCase);
        }
        return text;
    }
}

/// <summary>
/// The trusted HTTP executor (A8, T4, T8). It sends exactly one request: the grant's method to
/// <c>https://{host}{path}</c> on the default port, with no query, fragment, body or caller-chosen
/// header. It adds the caller's idempotency key (A10) and the credential's <see cref="SecretHeader"/>,
/// whose value it resolves from the credential provider for the grant's principal and applies itself.
///
/// It never follows a redirect: a 3xx response is a failure, a handler configured to follow redirects
/// is refused at construction, and a response whose request URI is not the one sent is refused too.
/// Everything it returns is redacted (see <see cref="ProtectedExecutionResult"/>). It writes no audit.
///
/// It never retries: one call sends at most one request. The broker writes the grant's execution record
/// and claims it before calling this, so the same released grant is never handed here twice (A10).
///
/// Internal (A1): it takes a <see cref="Grant"/>.
/// </summary>
internal sealed class HttpProtectedExecutor : IProtectedExecutor
{
    /// <summary>The largest response body read. A larger one is refused rather than truncated, so a secret cut in half at the edge cannot slip past redaction.</summary>
    public const int MaxResponseBytes = 1024 * 1024;

    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(30);

    private readonly HttpMessageInvoker _invoker;
    private readonly ICredentialProvider _provider;
    private readonly Dictionary<CredentialRef, SecretHeader> _secretHeaders;
    private readonly IClock _clock;
    private readonly TimeSpan _timeout;

    /// <param name="handler">The transport. Not owned and not disposed. Must not follow redirects itself.</param>
    /// <param name="provider">The credential provider the grants bind; a grant naming another provider is refused.</param>
    /// <param name="secretHeaders">How each credential is applied. A credential missing here is never sent. Copied.</param>
    public HttpProtectedExecutor(
        HttpMessageHandler handler, ICredentialProvider provider, IReadOnlyDictionary<CredentialRef, SecretHeader> secretHeaders,
        IClock clock, TimeSpan? timeout = null)
    {
        ArgumentNullException.ThrowIfNull(handler);
        ArgumentNullException.ThrowIfNull(provider);
        ArgumentNullException.ThrowIfNull(secretHeaders);
        ArgumentNullException.ThrowIfNull(clock);
        if (string.IsNullOrWhiteSpace(provider.Name)) throw new ArgumentException("the credential provider must have a name", nameof(provider));
        if (timeout is { } t && t <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(timeout));
        EnsureDoesNotFollowRedirects(handler);

        _secretHeaders = new Dictionary<CredentialRef, SecretHeader>();
        foreach (var (credential, header) in secretHeaders)
        {
            if (string.IsNullOrWhiteSpace(credential.Value)) throw new ArgumentException("a secret header must name its credential", nameof(secretHeaders));
            _secretHeaders[credential] = header ?? throw new ArgumentException("a credential needs a secret header", nameof(secretHeaders));
        }

        _invoker = new HttpMessageInvoker(handler, disposeHandler: false);
        _provider = provider;
        _clock = clock;
        _timeout = timeout ?? DefaultTimeout;
    }

    /// <summary>
    /// Sends the grant's request, carrying <paramref name="idempotencyKey"/>, and returns the redacted
    /// response, or a failure with a fixed reason. Throws only <see cref="OperationCanceledException"/>
    /// when <paramref name="cancellationToken"/> is cancelled. One call sends at most one request; it never retries.
    /// </summary>
    public async Task<ProtectedExecutionResult> ExecuteAsync(Grant grant, string idempotencyKey, CancellationToken cancellationToken)
    {
        if (grant is null) return ProtectedExecutionResult.Failure("no grant");
        // The key rides in a request header, so it must be a printable, non-empty value; a CR/LF would
        // inject a header. The broker derives it as a hex digest, which always passes.
        if (string.IsNullOrWhiteSpace(idempotencyKey) || !idempotencyKey.All(c => c is >= ' ' and <= '~'))
            return ProtectedExecutionResult.Failure("no usable idempotency key");

        var target = TargetOf(grant);
        if (target is null) return ProtectedExecutionResult.Failure("the grant does not name an exact https request");
        if (!string.Equals(grant.Provider, _provider.Name, StringComparison.Ordinal))
            return ProtectedExecutionResult.Failure("the grant binds another credential provider");
        if (!_secretHeaders.TryGetValue(grant.Credential, out var header))
            return ProtectedExecutionResult.Failure("no secret header is configured for this credential");

        string? secret;
        try
        {
            secret = await _provider.ResolveSecretAsync(grant.Credential, grant.Principal, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception) when (cancellationToken.IsCancellationRequested)
        {
            // A fresh exception: the vault's could carry the value or a request detail.
            throw new OperationCanceledException(cancellationToken);
        }
        catch (Exception)
        {
            // Any vault error becomes the fixed failure; its message is dropped, it could carry the secret.
            return ProtectedExecutionResult.Failure("the credential could not be resolved");
        }
        if (string.IsNullOrEmpty(secret)) return ProtectedExecutionResult.Failure("the credential could not be resolved");
        // A header value must be printable ASCII with no surrounding space: a CR/LF would let the secret
        // (or whatever is stored as one) inject headers, and the reason must not echo the value.
        if (!secret.All(c => c is >= ' ' and <= '~') || secret.Trim().Length != secret.Length)
            return ProtectedExecutionResult.Failure("the credential cannot be applied as a header");

        var forms = SecretRedactor.FormsOf(secret);

        using var request = new HttpRequestMessage(new HttpMethod(grant.Method), target);
        // The execution record's key, so the resource can recognise a repeated call from this grant (A10).
        if (!request.Headers.TryAddWithoutValidation(ExecutionKey.HeaderName, idempotencyKey))
            return ProtectedExecutionResult.Failure("the idempotency key cannot be applied");
        if (!request.Headers.TryAddWithoutValidation(header.Name, header.Prefix + secret))
            return ProtectedExecutionResult.Failure("the credential cannot be applied as a header");

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_timeout);

        HttpResponseMessage response;
        try
        {
            response = await _invoker.SendAsync(request, timeout.Token).ConfigureAwait(false);
        }
        catch (Exception) when (cancellationToken.IsCancellationRequested)
        {
            // A fresh exception: the transport's could carry the request, and so the secret.
            throw new OperationCanceledException(cancellationToken);
        }
        catch (OperationCanceledException)
        {
            return ProtectedExecutionResult.Failure("the request timed out");
        }
        catch (Exception)
        {
            // The message is not passed on: it could carry what the transport saw, including the secret.
            return ProtectedExecutionResult.Failure("the request failed");
        }

        using (response)
        {
            var status = (int)response.StatusCode;
            if (status is >= 300 and <= 399)
                return ProtectedExecutionResult.Failure("redirect refused: the executor sends only the granted request");
            // A handler that followed a redirect on its own reports the final request; that is not the grant.
            if (response.RequestMessage is { } sent && (!ReferenceEquals(sent, request)
                    || !string.Equals(sent.RequestUri?.AbsoluteUri, target.AbsoluteUri, StringComparison.Ordinal)))
                return ProtectedExecutionResult.Failure("redirect refused: the response is for another request");

            var encoding = response.Content.Headers.ContentEncoding;
            if (encoding.Any(value => !string.Equals(value, "identity", StringComparison.OrdinalIgnoreCase)))
                return ProtectedExecutionResult.Failure("an encoded response cannot be redacted");

            byte[]? bytes;
            try
            {
                bytes = await ReadBounded(response.Content, timeout.Token).ConfigureAwait(false);
            }
            catch (Exception) when (cancellationToken.IsCancellationRequested)
            {
                throw new OperationCanceledException(cancellationToken);
            }
            catch (Exception)
            {
                return ProtectedExecutionResult.Failure("the response could not be read");
            }
            if (bytes is null) return ProtectedExecutionResult.Failure("the response is too large to redact");

            // Redaction searches decoded text for the ASCII secret, which only works if the secret's bytes
            // decode to the same characters: a body in any other charset (UTF-16, UTF-32, a stateful one)
            // could carry the secret unseen, so it is refused like an encoded body.
            // A Content-Type that is present but does not parse (e.g. "charset=") names no charset we can trust.
            var contentType = response.Content.Headers.ContentType;
            var bodyEncoding = contentType is null && response.Content.Headers.NonValidated.Contains("Content-Type")
                ? null
                : EncodingOf(contentType);
            if (bodyEncoding is null) return ProtectedExecutionResult.Failure("a response in this charset cannot be redacted");
            var body = SecretRedactor.Redact(bodyEncoding.GetString(bytes), forms);
            var headers = RedactedHeaders(response.Headers.Concat(response.Content.Headers), forms);
            var receipt = new ExecutionReceipt(grant.Id, grant.Principal, grant.Resource, grant.Operation, status, _clock.UtcNow, Redacted: true);
            return ProtectedExecutionResult.Success(status, headers, body, receipt);
        }
    }

    /// <summary>
    /// What the broker calls. It gets the receipt only; a failure becomes an exception with the fixed
    /// reason, which the broker records as Indeterminate -- never retried -- with the grant left spent.
    /// </summary>
    async Task<ExecutionReceipt> IProtectedExecutor.ExecuteAsync(Grant grant, string idempotencyKey, CancellationToken cancellationToken)
    {
        var result = await ExecuteAsync(grant, idempotencyKey, cancellationToken).ConfigureAwait(false);
        if (!result.IsSuccess || result.Receipt is null) throw new InvalidOperationException(result.Error);
        return result.Receipt;
    }

    /// <summary>
    /// <c>https://{host}{path}</c> from the grant, or null unless that is exactly the canonical form the
    /// policy evaluated: https, port 443, the grant's method equal to its scope's, a canonical path, and
    /// a URL that parses back to the same host and path with no query, fragment or userinfo.
    /// </summary>
    private static Uri? TargetOf(Grant grant)
    {
        var scope = grant.Resource;
        if (scope is null || string.IsNullOrWhiteSpace(grant.Method)) return null;
        if (!string.Equals(scope.Scheme, "https", StringComparison.Ordinal)) return null;
        if (grant.Port != DenyByDefaultPolicy.HttpsPort) return null;
        if (!string.Equals(grant.Method, scope.Method, StringComparison.Ordinal)) return null;
        if (!grant.Method.All(c => c is >= 'A' and <= 'Z')) return null;
        if (!PathMatcher.IsCanonical(scope.Path)) return null;

        var url = PublicBrokerApi.CanonicalUrl(scope);
        ResourceScope parsed;
        try
        {
            parsed = ResourceScope.Parse(url, grant.Method);
        }
        catch (ArgumentException)
        {
            return null;
        }
        if (!string.Equals(parsed.Host, scope.Host, StringComparison.Ordinal)
            || !string.Equals(parsed.Path, scope.Path, StringComparison.Ordinal)) return null;

        var uri = new Uri(url, UriKind.Absolute);
        if (!string.Equals(uri.AbsoluteUri, url, StringComparison.Ordinal) || !uri.IsDefaultPort
            || uri.Query.Length != 0 || uri.Fragment.Length != 0 || uri.UserInfo.Length != 0) return null;
        return uri;
    }

    /// <summary>Refuses a handler chain that ends in a handler set to follow redirects.</summary>
    private static void EnsureDoesNotFollowRedirects(HttpMessageHandler handler)
    {
        var current = handler;
        while (current is DelegatingHandler delegating && delegating.InnerHandler is not null) current = delegating.InnerHandler;
        var follows = current switch
        {
            HttpClientHandler client => client.AllowAutoRedirect,
            SocketsHttpHandler sockets => sockets.AllowAutoRedirect,
            _ => false,
        };
        if (follows) throw new ArgumentException("the executor's handler must not follow redirects (AllowAutoRedirect = false)", nameof(handler));
    }

    /// <summary>The body, or null if it is longer than <see cref="MaxResponseBytes"/>.</summary>
    private static async Task<byte[]?> ReadBounded(HttpContent content, CancellationToken cancellationToken)
    {
        if (content.Headers.ContentLength is > MaxResponseBytes) return null;
        await using var stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        var chunk = new byte[16 * 1024];
        int read;
        while ((read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
        {
            if (buffer.Length + read > MaxResponseBytes) return null;
            buffer.Write(chunk, 0, read);
        }
        return buffer.ToArray();
    }

    /// <summary>
    /// How to decode the body, or null when its declared charset is not one where every ASCII byte is that
    /// ASCII character: only UTF-8 (the default), US-ASCII, ISO-8859-x and windows-125x are. For those
    /// the body is decoded as Latin-1, which maps every byte to one character and so keeps every ASCII
    /// byte -- and the ASCII secret -- in place for redaction, whatever the bytes around it are.
    /// </summary>
    private static Encoding? EncodingOf(MediaTypeHeaderValue? contentType)
    {
        if (contentType is null) return Encoding.UTF8;
        var charset = contentType.CharSet?.Trim('"', '\'', ' ');
        if (contentType.CharSet is not null && string.IsNullOrEmpty(charset)) return null;
        if (string.IsNullOrEmpty(charset)) return Encoding.UTF8;
        if (charset.Equals("utf-8", StringComparison.OrdinalIgnoreCase) || charset.Equals("utf8", StringComparison.OrdinalIgnoreCase))
            return Encoding.UTF8;
        if (AsciiCompatible(charset)) return Encoding.Latin1;
        return null;
    }

    private static bool AsciiCompatible(string charset)
    {
        if (charset.Equals("us-ascii", StringComparison.OrdinalIgnoreCase) || charset.Equals("ascii", StringComparison.OrdinalIgnoreCase))
            return true;
        static bool Numbered(string value, string prefix, int min, int max)
            => value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
               && int.TryParse(value.AsSpan(prefix.Length), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var n)
               && n >= min && n <= max && value[prefix.Length] != '0';
        return Numbered(charset, "iso-8859-", 1, 16) || Numbered(charset, "windows-", 1250, 1258);
    }

    private static IReadOnlyDictionary<string, IReadOnlyList<string>> RedactedHeaders(
        IEnumerable<KeyValuePair<string, IEnumerable<string>>> headers, IReadOnlyList<string> forms)
    {
        var redacted = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, values) in headers)
        {
            var safeName = SecretRedactor.Redact(name, forms);
            if (!redacted.TryGetValue(safeName, out var list)) redacted[safeName] = list = new List<string>();
            list.AddRange(values.Select(value => SecretRedactor.Redact(value, forms)));
        }
        return redacted.ToDictionary(pair => pair.Key, pair => (IReadOnlyList<string>)pair.Value.ToArray(), StringComparer.OrdinalIgnoreCase);
    }
}
