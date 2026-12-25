using System.Globalization;
using System.Net;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Encodings.Web;

namespace HkdfGuard.Diagnostics;

/// <summary>
/// Removes secrets' names from the text of a failure, in every spelling the failure may quote them
/// in, and keeps the names a failure is known to quote. See <see cref="ComponentTelemetry.LoggedException"/>.
/// </summary>
internal static class NameRedaction
{
    // A name under this many UTF-8 bytes is replaced only as a whole token.
    private const int WholeTokenBelow = 3;

    // The most names noted on one exception: an exception object thrown again and again (a custom
    // source's static one, say) would otherwise gather names without bound.
    private const int MaxNotedNames = 256;

    // The most exceptions looked at in one failure's chain.
    private const int MaxChain = 64;

    private static readonly ConditionalWeakTable<Exception, HashSet<string>> Noted = [];

    /// <summary>Remembers, for as long as exception lives, that its text may quote names.</summary>
    internal static void Note(Exception exception, IEnumerable<string?> names)
    {
        var noted = Noted.GetValue(exception, static _ => new HashSet<string>(StringComparer.Ordinal));
        lock (noted)
        {
            foreach (var name in names)
            {
                if (noted.Count >= MaxNotedNames)
                    return;
                if (!string.IsNullOrEmpty(name))
                    noted.Add(name);
            }
        }
    }

    /// <summary>Every name noted on exception or on any exception inside it.</summary>
    internal static List<string> NotedNames(Exception exception)
    {
        List<string> names = [];
        var pending = new Queue<Exception>();
        pending.Enqueue(exception);
        for (var seen = 0; seen < MaxChain && pending.TryDequeue(out var current); seen++)
        {
            if (Noted.TryGetValue(current, out var noted))
            {
                lock (noted)
                    names.AddRange(noted);
            }

            if (current is AggregateException aggregate)
            {
                foreach (var inner in aggregate.InnerExceptions)
                    pending.Enqueue(inner);
            }
            else if (current.InnerException is { } inner)
            {
                pending.Enqueue(inner);
            }
        }

        return names;
    }

    /// <summary>
    /// What to replace to remove names from a text, in order: longest name first, so one name inside
    /// another doesn't leave the rest of it behind.
    /// </summary>
    internal static IReadOnlyList<(string Token, bool WholeToken)> Tokens(IEnumerable<string> names)
        => [.. names.Distinct(StringComparer.Ordinal).OrderByDescending(name => name.Length).SelectMany(name =>
        {
            var wholeToken = Encoding.UTF8.GetByteCount(name) < WholeTokenBelow;
            return Spellings(name).Select(spelling => (spelling, wholeToken));
        })];

    /// <summary>text with every occurrence of each token replaced by <see cref="ComponentTelemetry.RedactedName"/>.</summary>
    internal static string Redact(string text, IReadOnlyList<(string Token, bool WholeToken)> tokens)
    {
        foreach (var (token, wholeToken) in tokens)
            text = Replace(text, token, wholeToken);
        return text;
    }

    /// <summary>
    /// name as written, then every other way a failure may quote it, longest first: escaped for a URL's
    /// path or query (an SDK's error may quote the request); as Go quotes it (Vault's errors); and as
    /// JSON encoders write it inside a string, .NET's included. Hexadecimal digits' case doesn't matter:
    /// matching ignores ASCII case.
    /// </summary>
    internal static IReadOnlyList<string> Spellings(string name)
    {
        var forms = new HashSet<string>(StringComparer.Ordinal);

        // Escapes everything but letters, digits, '-', '.', '_' and '~'.
        var escaped = Uri.EscapeDataString(name);
        forms.Add(escaped);
        forms.Add(escaped.Replace("%20", "+", StringComparison.Ordinal));
        forms.Add(escaped.Replace("%2F", "/", StringComparison.Ordinal)); // a path of several segments
        // What Go's url.PathEscape, and most path encoders, leave as it is.
        forms.Add(new StringBuilder(escaped).Replace("%24", "$").Replace("%26", "&").Replace("%2B", "+")
            .Replace("%3A", ":").Replace("%3D", "=").Replace("%40", "@").ToString());
        forms.Add(WebUtility.UrlEncode(name));

        forms.Add(GoQuoted(name, asciiOnly: false));
        forms.Add(GoQuoted(name, asciiOnly: true));

        foreach (var json in (string[])
            [
                JavaScriptEncoder.Default.Encode(name), // System.Text.Json's
                JavaScriptEncoder.UnsafeRelaxedJsonEscaping.Encode(name),
                // Go's, with and without HTML escaping; ASCII only (Python's); everything escaped.
                JsonEscaped(name, static r => !IsHtml(r) && r.Value is not (0x2028 or 0x2029)),
                JsonEscaped(name, static r => r.Value is not (0x2028 or 0x2029)),
                JsonEscaped(name, static r => r.IsAscii && r.Value != 0x7f),
                JsonEscaped(name, static r => r.IsAscii && Rune.IsLetterOrDigit(r)),
            ])
        {
            forms.Add(json);
            forms.Add(json.Replace("/", @"\/", StringComparison.Ordinal));
        }

        forms.Remove(name);
        forms.Remove("");
        return [name, .. forms.OrderByDescending(f => f.Length)];
    }

    private static bool IsHtml(Rune rune) => rune.Value is '<' or '>' or '&';

    // name as a JSON string's content: a character literal accepts as it is, any other as \uXXXX (UTF-16,
    // so a pair beyond the BMP) - but '"' and '\' after a backslash, and \b \f \n \r \t, unless literal
    // refuses punctuation altogether, as the fully escaped form does.
    private static string JsonEscaped(string name, Func<Rune, bool> literal)
    {
        var everything = !literal(new Rune('-'));
        var builder = new StringBuilder(name.Length + 16);
        foreach (var rune in name.EnumerateRunes())
        {
            var shortForm = everything ? '\0' : rune.Value switch
            {
                '"' => '"', '\\' => '\\', '\b' => 'b', '\f' => 'f', '\n' => 'n', '\r' => 'r', '\t' => 't', _ => '\0',
            };
            if (shortForm != '\0')
                builder.Append('\\').Append(shortForm);
            else if (rune.Value >= ' ' && literal(rune))
                builder.Append(rune.ToString());
            else
            {
                foreach (var unit in rune.ToString())
                    builder.Append(CultureInfo.InvariantCulture, $@"\u{(int)unit:x4}");
            }
        }

        return builder.ToString();
    }

    // The text between the quotes of Go's %q, or its %+q when asciiOnly.
    private static string GoQuoted(string name, bool asciiOnly)
    {
        var builder = new StringBuilder(name.Length + 16);
        foreach (var rune in name.EnumerateRunes())
        {
            switch (rune.Value)
            {
                case '"' or '\\': builder.Append('\\').Append((char)rune.Value); break;
                case '\a': builder.Append(@"\a"); break;
                case '\b': builder.Append(@"\b"); break;
                case '\f': builder.Append(@"\f"); break;
                case '\n': builder.Append(@"\n"); break;
                case '\r': builder.Append(@"\r"); break;
                case '\t': builder.Append(@"\t"); break;
                case '\v': builder.Append(@"\v"); break;
                case < ' ' or 0x7f: builder.Append(CultureInfo.InvariantCulture, $@"\x{rune.Value:x2}"); break;
                case < 0x7f: builder.Append((char)rune.Value); break;
                case var value when !asciiOnly && IsPrintable(rune): builder.Append(rune.ToString()); break;
                case < 0x10000: builder.Append(CultureInfo.InvariantCulture, $@"\u{rune.Value:x4}"); break;
                default: builder.Append(CultureInfo.InvariantCulture, $@"\U{rune.Value:x8}"); break;
            }
        }

        return builder.ToString();
    }

    private static bool IsPrintable(Rune rune) => Rune.GetUnicodeCategory(rune) is not (UnicodeCategory.Control
        or UnicodeCategory.Format or UnicodeCategory.Surrogate or UnicodeCategory.PrivateUse or UnicodeCategory.OtherNotAssigned
        or UnicodeCategory.SpaceSeparator or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator);

    // Replaces each occurrence of token, ignoring ASCII case - when wholeToken is set, only one that is
    // a whole token: neither neighbour an ASCII letter, digit, '-' or '_'.
    private static string Replace(string text, string token, bool wholeToken)
    {
        var lowerText = AsciiLower(text);
        var lowerToken = AsciiLower(token);
        StringBuilder? builder = null;
        var copied = 0;
        for (var from = 0; from < text.Length;)
        {
            var at = lowerText.IndexOf(lowerToken, from, StringComparison.Ordinal);
            if (at < 0)
                break;

            var end = at + token.Length;
            if (wholeToken && !(IsTokenEdge(text, at - 1) && IsTokenEdge(text, end)))
            {
                from = at + 1;
                continue;
            }

            (builder ??= new StringBuilder(text.Length)).Append(text, copied, at - copied).Append(ComponentTelemetry.RedactedName);
            from = copied = end;
        }

        return builder is null ? text : builder.Append(text, copied, text.Length - copied).ToString();
    }

    private static bool IsTokenEdge(string text, int index)
        => index < 0 || index >= text.Length || !(char.IsAsciiLetterOrDigit(text[index]) || text[index] is '-' or '_');

    // Only ASCII letters, so every character keeps its place.
    private static string AsciiLower(string text) => string.Create(text.Length, text, static (lower, source) =>
    {
        for (var i = 0; i < lower.Length; i++)
            lower[i] = char.IsAsciiLetterUpper(source[i]) ? (char)(source[i] | 0x20) : source[i];
    });
}
