namespace KestrelWard.Core.Detection.Crs;

using KestrelWard.Core.Abuse;
using KestrelWard.Core.Configuration;

/// <summary>
/// Sinal que o veredito do oráculo CRS externo vira quando o operador liga <see cref="CrsOracleOptions.BlockOnVerdict"/>.
/// Entregue ao motor de resposta graduada (Etapa 9) como qualquer outro sinal de abuso — o bloqueio passa pelo ponto de
/// decisão único (Monitor/Enforce, allowlist, freio de contenções), nunca é automático nem isolado. Em monitor-only
/// (padrão) nenhum sinal é emitido e o veredito só enriquece a telemetria.
/// </summary>
public static class CrsOracleSignals
{
    /// <summary>
    /// O motor CRS do sidecar marcou a requisição para bloqueio. Severidade 5 (alta confiança: o operador optou
    /// explicitamente por confiar no veredito do WAF externo); <c>MayBlock</c> para poder barrar a requisição e pontuar
    /// o ator. Não é <c>AlertOnly</c>: diferente do CSRF, aqui o ator É o atacante.
    /// </summary>
    public static readonly AbuseSignal OracleBlock = new(
        "KW-CRS-ORACLE-BLOCK", 5, MayBlock: true, AlertOnly: false, "CWE-707", "T1190",
        "WAF CRS externo (oráculo) marcou a requisição para bloqueio");

    /// <summary>
    /// Constrói o(s) sinal(is) comportamental(is) a partir do veredito, respeitando a política de bloqueio. Devolve
    /// vazio em monitor-only, quando o veredito está indisponível (fail-open) ou quando não atinge o limiar — nesses
    /// casos nada entra na decisão de bloqueio.
    /// </summary>
    public static IReadOnlyList<AbuseSignal> FromVerdict(CrsOracleVerdict? verdict, CrsOracleOptions options)
    {
        if (verdict is null || options is null || !options.BlockOnVerdict)
        {
            return System.Array.Empty<AbuseSignal>();
        }

        // Fail-open: sem resposta do sidecar, nunca bloqueia. Só bloqueia o que o CRS marcou e que atinge o limiar.
        if (!verdict.Available || !verdict.Blocked || verdict.AnomalyScore < options.BlockMinAnomalyScore)
        {
            return System.Array.Empty<AbuseSignal>();
        }

        return new[] { OracleBlock };
    }
}
