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
}
