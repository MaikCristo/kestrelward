namespace KestrelWard.Core.Rules;

/// <summary>
/// Documento raiz carregado do arquivo YAML de regras de Cyber Deception (Canary Traps).
/// </summary>
public sealed class CanaryRulesDocument
{
    /// <summary>
    /// Versão semântica do schema de regras YAML.
    /// </summary>
    public string Version { get; set; } = "1.0";

    /// <summary>
    /// Coleção de regras de rotas isca carregadas pelo motor.
    /// </summary>
    public List<CanaryRule> Rules { get; set; } = [];
}

/// <summary>
/// Define uma rota isca (Canary Trap) e a estratégia de Goal Displacement associada.
/// </summary>
/// <remarks>
/// <para>
/// <b>Papel na Arquitetura:</b> Permite descrever armadilhas defensivas declarativamente em YAML sem recompilar
/// o Gateway ou a aplicação protegida, vinculando cada isca a uma técnica do MITRE ATT&amp;CK.
/// </para>
/// </remarks>
public sealed class CanaryRule
{
    /// <summary>
    /// Identificador único da regra (ex.: <c>KW-CANARY-001</c>).
    /// </summary>
    public string Id { get; set; } = string.Empty;

    /// <summary>
    /// Nome legível da armadilha para relatórios e alertas SOC/MCP.
    /// </summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>
    /// Descrição do vetor de ataque simulado ou detectado.
    /// </summary>
    public string Description { get; set; } = string.Empty;

    /// <summary>
    /// Lista de caminhos HTTP (exatos ou prefixos com <c>*</c>) que acionam esta isca.
    /// </summary>
    public List<string> Paths { get; set; } = [];

    /// <summary>
    /// Métodos HTTP interceptados (ex.: <c>GET</c>, <c>POST</c>). Vazio significa qualquer método.
    /// </summary>
    public List<string> Methods { get; set; } = [];

    /// <summary>
    /// Identificador da técnica no framework MITRE ATT&amp;CK (ex.: <c>T1552.001</c>).
    /// </summary>
    public string MitreAttackId { get; set; } = "T1595";

    /// <summary>
    /// Severidade OCSF (<c>1</c>=Informational .. <c>5</c>=Critical). Padrão: <c>4</c> (High).
    /// </summary>
    public int SeverityId { get; set; } = 4;

    /// <summary>
    /// Código HTTP devolvido ao atacante para maximizar a credibilidade da isca (Goal Displacement).
    /// </summary>
    public int StatusCode { get; set; } = 200;

    /// <summary>
    /// Cabeçalho <c>Content-Type</c> da resposta enganosa.
    /// </summary>
    public string ContentType { get; set; } = "application/json; charset=utf-8";

    /// <summary>
    /// Corpo de resposta com suporte aos placeholders <c>{{CANARY_TOKEN}}</c>, <c>{{CANARY_KEY_ID}}</c>,
    /// <c>{{ENVIRONMENT}}</c> e <c>{{TIMESTAMP}}</c>.
    /// </summary>
    public string ResponseBody { get; set; } = string.Empty;

    /// <summary>
    /// Atraso artificial opcional (tarpit em ms) para desacelerar scanners automatizados.
    /// </summary>
    public int DelayMs { get; set; } = 0;
}
