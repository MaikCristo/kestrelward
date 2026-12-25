namespace KestrelWard.Core.Detection.Crs;

/// <summary>
/// Contribuição de uma família de assinatura para o score de anomalia estilo CRS.
/// </summary>
/// <param name="SignatureId">Família que contribuiu (ex.: <c>KW-SIG-SQLI</c>).</param>
/// <param name="SeverityId">Severidade OCSF da família (1..5), usada como peso CRS.</param>
/// <param name="RuleCount">Quantas regras distintas da família dispararam nesta requisição.</param>
/// <param name="Points">Pontos somados por esta família (<see cref="SeverityId"/> × <see cref="RuleCount"/>).</param>
public sealed record CrsContribution(string SignatureId, int SeverityId, int RuleCount, int Points);

/// <summary>
/// Resultado do scoring de anomalia estilo OWASP CRS para uma requisição.
/// </summary>
/// <param name="InboundScore">Score de anomalia de entrada (soma das contribuições).</param>
/// <param name="Threshold">Limiar configurado (padrão CRS: 5).</param>
/// <param name="Contributions">Detalhe por família que contribuiu.</param>
public sealed record CrsAnomalyScore(int InboundScore, int Threshold, IReadOnlyList<CrsContribution> Contributions)
{
    /// <summary>Se o score cruzou o limiar. <b>Informativo</b>: não bloqueia por si só (postura monitor-only).</summary>
    public bool WouldBlock => InboundScore >= Threshold;
}

/// <summary>
/// Scoring de anomalia por requisição <b>compatível com o OWASP CRS</b> (Etapa 19, incremento 2). O CRS não bloqueia
/// numa única regra: ele soma a cada regra casada um peso por severidade (CRITICAL=5, ERROR=4, WARNING=3, NOTICE=2) e
/// compara a soma a um limiar de entrada (padrão 5). Aqui o peso é a própria severidade OCSF (1..5) da família, e a
/// contagem de regras por família aproxima a soma por regra do CRS.
/// </summary>
/// <remarks>
/// É uma <b>métrica de telemetria</b>: roda <i>ao lado</i> da pontuação por ator da Etapa 9 (que é quem decide o
/// bloqueio), nunca no lugar dela. <see cref="CrsAnomalyScore.WouldBlock"/> diz o que um WAF CRS faria, para comparação;
/// o KestrelWard não bloqueia com base nisto.
/// </remarks>
public static class CrsAnomalyScorer
{
    /// <summary>Calcula o score de entrada estilo CRS a partir das famílias de assinatura casadas.</summary>
    /// <param name="matches">Famílias detectadas na requisição (URL, corpo etc.).</param>
    /// <param name="inboundThreshold">Limiar de entrada (saneado para no mínimo 1).</param>
    /// <returns>O score, o limiar efetivo e o detalhe por família.</returns>
    public static CrsAnomalyScore Score(IEnumerable<RequestSignatureMatch> matches, int inboundThreshold)
    {
        ArgumentNullException.ThrowIfNull(matches);

        var contributions = new List<CrsContribution>();
        var total = 0;
        foreach (var match in matches)
        {
            var weight = Math.Clamp(match.SeverityId, 1, 5);
            var ruleCount = Math.Max(1, match.RuleIds.Count);
            var points = weight * ruleCount;
            total += points;
            contributions.Add(new CrsContribution(match.SignatureId, match.SeverityId, ruleCount, points));
        }

        return new CrsAnomalyScore(total, Math.Max(1, inboundThreshold), contributions);
    }
}
