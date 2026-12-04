namespace Custodia.Core;

/// <summary>
/// The one path matcher (R3 A7). Every path decision in Core goes through here, so there is one
/// definition of what a path is, what a canonical path is, and when a path matches an allowlist.
///
/// <see cref="Normalize"/> collapses dot segments, including percent-encoded ones (<c>%2e</c>), the way
/// an origin server would resolve them. <see cref="IsAllowed"/> normalizes first and then needs an exact,
/// ordinal match against the allowlist: no prefixes, no wildcards, no case folding. Anything that
/// <see cref="Normalize"/> leaves ambiguous -- another percent-escape (<c>%2f</c>, <c>%252e</c>,
/// <c>%c0%ae</c>), a backslash, an empty segment, a query, a fragment, a control character -- is refused
/// rather than guessed at.
///
/// Internal: it carries no authority, but the public surface of Core is pinned (A1) and only the policy needs it.
/// </summary>
internal static class PathMatcher
{
    /// <summary>
    /// Decodes percent-encoded dots (<c>%2e</c>, <c>%2E</c>) and removes dot segments (RFC 3986 5.2.4).
    /// <c>/a/./b/../c</c> becomes <c>/a/c</c>; <c>/a/%2e%2e/b</c> becomes <c>/b</c>. A <c>..</c> above
    /// the root stays at the root. No other escape is decoded.
    /// </summary>
    /// <exception cref="ArgumentNullException">The path is null.</exception>
    /// <exception cref="ArgumentException">The path is not absolute (does not begin with <c>/</c>).</exception>
    public static string Normalize(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        if (!path.StartsWith('/'))
            throw new ArgumentException("a path must be absolute", nameof(path));

        var decoded = path.Replace("%2e", ".", StringComparison.OrdinalIgnoreCase);

        // decoded[0] is '/', so segments[0] is the empty string before it.
        var segments = decoded.Split('/');
        var output = new List<string>(segments.Length);
        var trailingSlash = false;
        for (var i = 1; i < segments.Length; i++)
        {
            var segment = segments[i];
            var last = i == segments.Length - 1;
            switch (segment)
            {
                case ".":
                    trailingSlash = last;
                    break;
                case "..":
                    if (output.Count > 0) output.RemoveAt(output.Count - 1);
                    trailingSlash = last;
                    break;
                default:
                    output.Add(segment);
                    trailingSlash = false;
                    break;
            }
        }

        var result = "/" + string.Join('/', output);
        if (trailingSlash && !result.EndsWith('/')) result += "/";
        return result;
    }

    /// <summary>
    /// True when <paramref name="path"/>, once normalized, equals one entry of <paramref name="allowlist"/>
    /// exactly (ordinal). False for a null or relative path, for a path that is not canonical after
    /// normalization, and for an empty or null allowlist. Allowlist entries that are not canonical never match.
    /// </summary>
    public static bool IsAllowed(string? path, IEnumerable<string>? allowlist)
    {
        if (path is null || allowlist is null || !path.StartsWith('/')) return false;

        var normalized = Normalize(path);
        if (Problem(normalized) is not null) return false;

        foreach (var entry in allowlist)
        {
            if (entry is not null && Problem(entry) is null && string.Equals(entry, normalized, StringComparison.Ordinal))
                return true;
        }

        return false;
    }

    /// <summary>
    /// True when <paramref name="path"/> is already in the one form the policy will bind into a grant:
    /// absolute, unencoded, free of dot segments, empty segments, backslashes, queries, fragments and
    /// control characters, and unchanged by <see cref="Normalize"/>.
    /// </summary>
    public static bool IsCanonical(string? path) => Problem(path) is null;

    /// <summary>Why <paramref name="path"/> is not canonical, or null when it is. The policy reports this reason.</summary>
    internal static string? Problem(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return "path is empty";
        if (!path.StartsWith('/')) return "path must be absolute";
        // `//host` is how a relative reference escapes to another authority (F1).
        if (path.StartsWith("//", StringComparison.Ordinal)) return "a path must not begin with two slashes";
        if (path.Contains("..", StringComparison.Ordinal)) return "path traversal is not permitted";
        if (path.Contains('%', StringComparison.Ordinal) || path.Contains('\\', StringComparison.Ordinal))
            return "path must be canonical and unencoded";
        if (path.Contains('?', StringComparison.Ordinal) || path.Contains('#', StringComparison.Ordinal))
            return "a path must not carry a query or fragment";
        foreach (var c in path)
        {
            if (char.IsControl(c) || char.IsWhiteSpace(c)) return "a path must not carry control or whitespace characters";
        }
        if (path.Contains("//", StringComparison.Ordinal)) return "a path must not contain an empty segment";
        if (!string.Equals(Normalize(path), path, StringComparison.Ordinal)) return "path must not contain dot segments";
        return null;
    }
}
