namespace KestrelWard.Core.Configuration;

/// <summary>
/// Configuração da integração com o <b>oráculo CRS externo</b> — o serviço satélite em Go (libinjection e, adiante,
/// Coraza) que roda a detecção de WAF com paridade plena. Desligada por padrão: o Core segue leve e offline. Ver
/// ADR 029 e <c>docs/CRS-ORACLE.md</c>.
/// </summary>
public sealed class CrsOracleOptions
{
    /// <summary>Liga a consulta ao sidecar. Padrão: <c>false</c>.</summary>
    public bool Enabled { get; set; }

    /// <summary>
    /// Endpoint HTTP do sidecar. Padrão: <c>http://127.0.0.1:8099/evaluate</c> (loopback — o sidecar roda ao lado,
    /// nunca exposto à rede). Prefira loopback ou Unix socket; nunca envie dados sensíveis reais no canal.
    /// </summary>
    public string Endpoint { get; set; } = "http://127.0.0.1:8099/evaluate";

    /// <summary>
    /// Tempo máximo de espera por resposta do sidecar, em milissegundos (saneado para 10..10000). Padrão: <c>50</c> —
    /// curto, porque a consulta fica no caminho da requisição; ao estourar, o veredito é o fallback fail-open.
    /// </summary>
    public int TimeoutMs { get; set; } = 50;

    /// <summary>
    /// <para>
    /// Deixa o veredito do oráculo <b>entrar na decisão de bloqueio</b> do Core (opt-in explícito da ADR 029). Padrão:
    /// <c>false</c> — <b>monitor-only</b>: sem isto o veredito só enriquece a telemetria OCSF e nunca bloqueia nada.
    /// </para>
    /// <para>
    /// Mesmo ligado, o bloqueio <b>não é automático nem isolado</b>: ele passa pelo motor de resposta graduada (Etapa 9)
    /// como um sinal de alta severidade, então só se aplica com <c>Response</c> em <c>Enforce</c> (e o Core em Enforce), e
    /// respeita a allowlist, o freio de contenções e os tetos. Se o sidecar não responde, nenhum sinal é emitido
    /// (<b>fail-open</b>): indisponibilidade nunca bloqueia.
    /// </para>
    /// </summary>
    public bool BlockOnVerdict { get; set; }

    /// <summary>
    /// Anomaly score mínimo (do veredito) para o sinal de bloqueio ser emitido quando <see cref="BlockOnVerdict"/> está
    /// ligado. Padrão: <c>0</c> — basta o veredito marcar <c>blocked</c> (o que o motor CRS já decidiu). Suba isto para
    /// exigir mais confiança (ex.: só bloquear quando o score do CRS real do Coraza ≥ 15). Não tem efeito em monitor-only.
    /// </summary>
    public int BlockMinAnomalyScore { get; set; }
}
