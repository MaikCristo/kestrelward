namespace KestrelWard.Core.Detection;

/// <summary>
/// Uma assinatura de ataque conhecida detectada na requisição (camada de inspeção inspirada em OWASP CRS).
/// </summary>
/// <param name="SignatureId">Identificador estável da assinatura (ex.: <c>KW-SIG-SQLI</c>).</param>
/// <param name="Category">Categoria legível (ex.: <c>SQL Injection</c>).</param>
/// <param name="MitreAttackId">Técnica MITRE ATT&amp;CK associada (ex.: <c>T1190</c>).</param>
/// <param name="SeverityId">Severidade OCSF sugerida (1..5).</param>
public sealed record RequestSignatureMatch(
    string SignatureId,
    string Category,
    string MitreAttackId,
    int SeverityId);
