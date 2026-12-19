namespace KestrelWard.Core.Configuration;

/// <summary>
/// Opções de configuração do motor de defesa ativa, cyber deception e telemetria OCSF do KestrelWard.
/// </summary>
/// <remarks>
/// <para>
/// <b>Papel na Arquitetura:</b> Centraliza os parâmetros operacionais da biblioteca <c>KestrelWard.Core</c>,
/// vinculados à seção <c>KestrelWard</c> do <c>appsettings.json</c> ou configurados via delegate em
/// <c>AddKestrelWard(...)</c>.
/// </para>
/// <para>
/// <b>Padrão de Projeto / Princípio:</b> Options Pattern (ASP.NET Core) &amp; Secure-by-Default.
/// </para>
/// </remarks>
public sealed class KestrelWardOptions
{
    /// <summary>
    /// Nome padrão da seção de configuração no <c>appsettings.json</c>.
    /// </summary>
    public const string SectionName = "KestrelWard";

    /// <summary>
    /// Habilita ou desabilita globalmente o pipeline do KestrelWard. Padrão: <c>true</c>.
    /// </summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// Identificador do ambiente no padrão de 4 ambientes (<c>DEV</c>, <c>HOMOLOG</c>, <c>SEC</c>, <c>PROD</c>).
    /// </summary>
    public string EnvironmentName { get; set; } = "SEC";

    /// <summary>
    /// Caminho relativo ou absoluto do arquivo YAML contendo as rotas isca (Canary Traps).
    /// </summary>
    public string RulesFilePath { get; set; } = Path.Combine("rules", "attack-patterns", "default-canary-rules.yaml");

    /// <summary>
    /// Caminho do arquivo <c>.jsonl</c> onde os eventos de telemetria no formato OCSF serão persistidos.
    /// </summary>
    public string OcsfLogFilePath { get; set; } = Path.Combine("logs", "kestrelward-ocsf.jsonl");

    /// <summary>
    /// Capacidade máxima do canal assíncrono em memória (<c>System.Threading.Channels</c>) para prevenir
    /// exaustão de memória (DoS/OOM) sob rajadas extremas de tráfego.
    /// </summary>
    public int LogChannelCapacity { get; set; } = 10_000;

    /// <summary>
    /// Prefixo criptográfico rastreável aplicado a todas as Canary Credentials emitidas.
    /// </summary>
    public string CanaryTokenPrefix { get; set; } = "kw_canary_";

    /// <summary>
    /// Tempo de vida (em minutos) durante o qual uma Canary Credential permanece ativa no rastreador.
    /// </summary>
    public int CanaryTokenTtlMinutes { get; set; } = 1440;

    /// <summary>
    /// Indica se o IP de origem deve ser automaticamente bloqueado por <see cref="IpBlockMinutes"/> após
    /// reutilizar uma Canary Credential. Padrão: <c>true</c>.
    /// </summary>
    public bool BlockIpOnCanaryReuse { get; set; } = true;

    /// <summary>
    /// Duração do bloqueio temporário de IP (em minutos) após detecção de reuso de credencial isca.
    /// </summary>
    public int IpBlockMinutes { get; set; } = 60;

    /// <summary>
    /// Quando <c>true</c>, registra todas as requisições HTTP (inclusive benignas) no log OCSF para
    /// alimentar o pipeline de treinamento do modelo de detecção de anomalias (IsolationForest).
    /// </summary>
    public bool LogAllRequests { get; set; } = false;

    /// <summary>
    /// Limiar de entropia de Shannon da URL acima do qual requisições comuns são registradas como suspeitas.
    /// </summary>
    public double SuspiciousUrlEntropyThreshold { get; set; } = 4.2;

    /// <summary>
    /// Limiar da proporção de caracteres especiais na URL/query acima do qual a requisição é sinalizada.
    /// </summary>
    public double SuspiciousSpecialCharRatioThreshold { get; set; } = 0.20;
}
