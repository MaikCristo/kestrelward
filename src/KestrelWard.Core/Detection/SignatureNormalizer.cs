namespace KestrelWard.Core.Detection;

using System.Net;
using System.Text;

/// <summary>
/// Normalizações anti-evasão aplicadas antes da inspeção (equivalentes às <i>transformations</i> do ModSecurity/CRS):
/// minúsculas, URL-decode em até 2 passadas (captura codificação dupla), decodificação de entidades HTML, troca de
/// <c>+</c> por espaço, remoção de comentários SQL <c>/* */</c> e colapso de espaços em branco.
/// </summary>
internal static class SignatureNormalizer
{
    /// <summary>Gera as variantes distintas da entrada (bruta-minúscula, decodificada, canônica).</summary>
    public static string[] Variants(string input)
    {
        var raw = input.ToLowerInvariant();
        var decoded = Decode(input);
        var canonical = Canonicalize(decoded);

        if (string.Equals(decoded, raw, StringComparison.Ordinal))
        {
            return string.Equals(canonical, raw, StringComparison.Ordinal)
                ? new[] { raw }
                : new[] { raw, canonical };
        }

        return string.Equals(canonical, decoded, StringComparison.Ordinal)
            ? new[] { raw, decoded }
            : new[] { raw, decoded, canonical };
    }

    private static string Decode(string input)
    {
        var current = input;
        for (var pass = 0; pass < 2 && current.Contains('%', StringComparison.Ordinal); pass++)
        {
            string next;
            try
            {
                next = Uri.UnescapeDataString(current);
            }
            catch (Exception)
            {
                break;
            }

            if (string.Equals(next, current, StringComparison.Ordinal))
            {
                break;
            }

            current = next;
        }

        if (current.Contains('&', StringComparison.Ordinal))
        {
            current = WebUtility.HtmlDecode(current);
        }

        return current.ToLowerInvariant();
    }

    private static string Canonicalize(string decodedLower)
    {
        var sb = new StringBuilder(decodedLower.Length);
        var lastWasSpace = false;
        var i = 0;
        while (i < decodedLower.Length)
        {
            var c = decodedLower[i];

            // Comentários SQL: "/*!50000" (executável no MySQL) mantém o conteúdo; "/* ... */" é descartado.
            if (c == '/' && i + 1 < decodedLower.Length && decodedLower[i + 1] == '*')
            {
                if (i + 2 < decodedLower.Length && decodedLower[i + 2] == '!')
                {
                    i += 3;
                    while (i < decodedLower.Length && char.IsAsciiDigit(decodedLower[i]))
                    {
                        i++;
                    }
                }
                else
                {
                    var end = decodedLower.IndexOf("*/", i + 2, StringComparison.Ordinal);
                    i = end < 0 ? decodedLower.Length : end + 2;
                }

                AppendSpace(sb, ref lastWasSpace);
                continue;
            }

            if (c == '*' && i + 1 < decodedLower.Length && decodedLower[i + 1] == '/')
            {
                i += 2;
                AppendSpace(sb, ref lastWasSpace);
                continue;
            }

            if (c == '+' || char.IsWhiteSpace(c))
            {
                i++;
                AppendSpace(sb, ref lastWasSpace);
                continue;
            }

            sb.Append(c);
            lastWasSpace = false;
            i++;
        }

        return sb.ToString();
    }

    private static void AppendSpace(StringBuilder sb, ref bool lastWasSpace)
    {
        if (!lastWasSpace)
        {
            sb.Append(' ');
            lastWasSpace = true;
        }
    }
}
