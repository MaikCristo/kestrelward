namespace KestrelWard.Core.Telemetry;

using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Http;

/// <summary>
/// Sanitizador LGPD / GDPR de telemetria HTTP responsável por mascarar credenciais reais, tokens de sessão,
/// senhas, CPFs e e-mails antes da gravação em arquivos OCSF <c>.jsonl</c>, preservando apenas tokens isca
/// sintéticos (<c>kw_canary_*</c>) para rastreamento forense.
/// </summary>
/// <remarks>
/// <para>
/// <b>Papel na Arquitetura:</b> Garante Privacy-by-Design no pipeline de observabilidade e ML, evitando
/// que segredos reais de clientes ou dados pessoais (PII) vazem para logs, datasets RAG ou modelos ONNX.
/// </para>
/// <para>
/// <b>Padrão de Projeto / Princípio:</b> Defense in Depth / Data Minimization (LGPD Art. 6º &amp; OWASP Logging Cheat Sheet).
/// </para>
/// </remarks>
public static partial class PiiSanitizer
{
    /// <summary>
    /// Marcador padrão que substitui qualquer segredo real ou dado pessoal sensível.
    /// </summary>
    public const string RedactedPlaceholder = "[REDACTED_LGPD]";

    private static readonly HashSet<string> SensitiveHeaderNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Authorization",
        "Cookie",
        "Set-Cookie",
        "X-API-Key",
        "X-Auth-Token",
        "X-Admin-Token",
        "X-Service-Token",
        "Api-Key",
        "Proxy-Authorization"
    };

    private static readonly HashSet<string> SensitiveQueryKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "password",
        "passwd",
        "pwd",
        "senha",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "key",
        "cpf",
        "cnpj",
        "email",
        "credit_card",
        "cvv"
    };

    /// <summary>
    /// Sanitiza cabeçalhos HTTP removendo valores de credenciais reais e preservando apenas o identificador
    /// caso o valor contenha explicitamente uma Canary Credential sintética.
    /// </summary>
    public static Dictionary<string, string> SanitizeHeaders(IHeaderDictionary headers, string canaryPrefix)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var effectivePrefix = string.IsNullOrWhiteSpace(canaryPrefix) ? "kw_canary_" : canaryPrefix;

        foreach (var header in headers)
        {
            var raw = header.Value.ToString();
            if (SensitiveHeaderNames.Contains(header.Key))
            {
                result[header.Key] = raw.Contains(effectivePrefix, StringComparison.Ordinal)
                    ? $"[CANARY_PRESENT:{effectivePrefix}...]"
                    : RedactedPlaceholder;
            }
            else
            {
                result[header.Key] = SanitizeFreeText(raw);
            }
        }

        return result;
    }

    /// <summary>
    /// Sanitiza parâmetros de query string mascarando senhas, tokens reais, CPFs e e-mails.
    /// </summary>
    public static string SanitizeQueryString(IQueryCollection query, string canaryPrefix)
    {
        if (query.Count == 0)
        {
            return string.Empty;
        }

        var effectivePrefix = string.IsNullOrWhiteSpace(canaryPrefix) ? "kw_canary_" : canaryPrefix;
        var parts = new List<string>(query.Count);

        foreach (var kv in query)
        {
            var val = kv.Value.ToString();
            if (SensitiveQueryKeys.Contains(kv.Key))
            {
                var safeVal = val.Contains(effectivePrefix, StringComparison.Ordinal)
                    ? val
                    : RedactedPlaceholder;
                parts.Add($"{kv.Key}={safeVal}");
            }
            else
            {
                parts.Add($"{kv.Key}={SanitizeFreeText(val)}");
            }
        }

        return "?" + string.Join("&", parts);
    }

    /// <summary>
    /// Remove CPFs, e-mails e possíveis JWTs reais presentes em strings livres (como paths ou headers).
    /// </summary>
    public static string SanitizeFreeText(string? input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        var sanitized = JwtPattern().Replace(input, RedactedPlaceholder);
        sanitized = EmailPattern().Replace(sanitized, RedactedPlaceholder);
        sanitized = CpfPattern().Replace(sanitized, RedactedPlaceholder);
        return sanitized;
    }

    [GeneratedRegex(@"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}", RegexOptions.Compiled, 250)]
    private static partial Regex JwtPattern();

    [GeneratedRegex(@"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b", RegexOptions.Compiled, 250)]
    private static partial Regex EmailPattern();

    [GeneratedRegex(@"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b", RegexOptions.Compiled, 250)]
    private static partial Regex CpfPattern();
}
