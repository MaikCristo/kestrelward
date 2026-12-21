namespace KestrelWard.Core.Detection;

/// <summary>
/// Uma família de assinatura de ataque detectada na requisição (camada de inspeção inspirada em OWASP CRS).
/// </summary>
/// <remarks>
/// Desde a Etapa 8 cada família agrega as regras específicas do catálogo que dispararam
/// (<see cref="RuleIds"/>, ex.: <c>KW-SIG-SQLI-0001</c>) — o <see cref="SignatureId"/> permanece o id estável da
/// família (ex.: <c>KW-SIG-SQLI</c>), compatível com dashboards/consultas da Etapa 5.
/// </remarks>
/// <param name="SignatureId">Identificador estável da família (ex.: <c>KW-SIG-SQLI</c>).</param>
/// <param name="Category">Categoria legível (ex.: <c>SQL Injection</c>).</param>
/// <param name="MitreAttackId">Técnica MITRE ATT&amp;CK da regra mais severa (ex.: <c>T1190</c>).</param>
/// <param name="SeverityId">Severidade OCSF sugerida (1..5) — a maior entre as regras disparadas.</param>
public sealed record RequestSignatureMatch(
    string SignatureId,
    string Category,
    string MitreAttackId,
    int SeverityId)
{
    /// <summary>Ids das regras do catálogo que dispararam nesta família (ordenados; limitado a 16).</summary>
    public IReadOnlyList<string> RuleIds { get; init; } = Array.Empty<string>();

    /// <summary>CWE da regra mais severa (ex.: <c>CWE-89</c>).</summary>
    public string? Cwe { get; init; }

    /// <summary>Categoria OWASP Top 10 da família (ex.: <c>A03:2021</c>).</summary>
    public string? Owasp { get; init; }
}
