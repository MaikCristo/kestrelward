namespace KestrelWard.Core.Detection;

using System.Text.RegularExpressions;

/// <summary>
/// Contrato do inspetor de assinaturas de ataque sobre a URL/query da requisição.
/// </summary>
public interface IRequestSignatureInspector
{
    /// <summary>Inspeciona o caminho+query e retorna as assinaturas conhecidas detectadas (sem duplicatas).</summary>
    IReadOnlyList<RequestSignatureMatch> Inspect(string pathAndQuery);
}

/// <summary>
/// Inspetor de assinaturas baseado em expressões regulares compiladas e com timeout rígido (anti-ReDoS),
/// inspirado no OWASP Core Rule Set / Coraza — porém nativo em .NET e deliberadamente minimalista.
/// </summary>
/// <remarks>
/// <para><b>Papel na Arquitetura:</b> complementa a heurística de entropia com detecções <b>nomeadas</b>
/// (SQLi, XSS, Path Traversal, Command Injection, LFI/RFI), elevando a qualidade do achado OCSF. Não é um WAF
/// completo nem uma porta do Coraza (Go); é uma primeira linha de triagem de baixa latência no hot-path.</para>
/// <para><b>Segurança/robustez:</b> cada regex tem <c>matchTimeout</c> de 50&#160;ms; em estouro, a assinatura é
/// tratada como "não casada" (fail-open local, sem impacto no fluxo) — nunca propaga exceção ao hot-path.
/// Somente detecção/telemetria: não bloqueia por si só.</para>
/// </remarks>
public sealed class RegexRequestSignatureInspector : IRequestSignatureInspector
{
    private static readonly TimeSpan MatchTimeout = TimeSpan.FromMilliseconds(50);

    private static readonly RegexOptions Options =
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;

    private sealed record Signature(Regex Pattern, RequestSignatureMatch Match);

    private static readonly Signature[] Signatures =
    [
        new(new Regex(@"union\s+select|\bselect\b.{1,80}?\bfrom\b|\bor\b\s+\d+\s*=\s*\d+|'\s*or\b|'\s*(--|#)|;\s*(drop|delete|insert|update)\b|\bsleep\s*\(\s*\d|\bbenchmark\s*\(",
            Options, MatchTimeout),
            new RequestSignatureMatch("KW-SIG-SQLI", "SQL Injection", "T1190", 4)),

        new(new Regex(@"<script\b|onerror\s*=|onload\s*=|javascript:|<img\b.{0,80}?src\s*=|<svg\b.{0,40}?onload",
            Options, MatchTimeout),
            new RequestSignatureMatch("KW-SIG-XSS", "Cross-Site Scripting", "T1059.007", 3)),

        new(new Regex(@"\.\./|\.\.\\|%2e%2e(?:%2f|/|\\)|/etc/passwd|/etc/shadow",
            Options, MatchTimeout),
            new RequestSignatureMatch("KW-SIG-TRAVERSAL", "Path Traversal", "T1083", 4)),

        new(new Regex(@"[;&|]\s*(?:cat|ls|id|whoami|curl|wget|nc|bash|sh|powershell)\b|\$\((?:.{0,40}?)\)|/bin/(?:bash|sh)\b",
            Options, MatchTimeout),
            new RequestSignatureMatch("KW-SIG-CMDI", "Command Injection", "T1059", 5)),

        new(new Regex(@"php://|file://|data://|expect://|zip://",
            Options, MatchTimeout),
            new RequestSignatureMatch("KW-SIG-LFI", "Local/Remote File Inclusion", "T1505.003", 4)),
    ];

    /// <inheritdoc />
    public IReadOnlyList<RequestSignatureMatch> Inspect(string pathAndQuery)
    {
        if (string.IsNullOrEmpty(pathAndQuery))
        {
            return Array.Empty<RequestSignatureMatch>();
        }

        // Inspeciona a forma bruta e a decodificada (captura ofuscação por URL-encoding, ex.: %2e%2e).
        var decoded = SafeUrlDecode(pathAndQuery);

        List<RequestSignatureMatch>? hits = null;
        foreach (var sig in Signatures)
        {
            if (IsMatch(sig.Pattern, pathAndQuery) || (decoded is not null && IsMatch(sig.Pattern, decoded)))
            {
                hits ??= new List<RequestSignatureMatch>();
                hits.Add(sig.Match);
            }
        }

        return (IReadOnlyList<RequestSignatureMatch>?)hits ?? Array.Empty<RequestSignatureMatch>();
    }

    private static bool IsMatch(Regex pattern, string input)
    {
        try
        {
            return pattern.IsMatch(input);
        }
        catch (RegexMatchTimeoutException)
        {
            // Entrada patológica: trata como não casada para não impactar o hot-path.
            return false;
        }
    }

    private static string? SafeUrlDecode(string input)
    {
        try
        {
            var decoded = Uri.UnescapeDataString(input);
            return string.Equals(decoded, input, StringComparison.Ordinal) ? null : decoded;
        }
        catch (Exception)
        {
            return null;
        }
    }
}
