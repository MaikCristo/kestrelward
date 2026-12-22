namespace KestrelWard.Core.Configuration;

/// <summary>
/// Modo de operação do motor de resposta graduada (Etapa 9).
/// </summary>
public enum ActiveResponseMode
{
    /// <summary>
    /// Calcula a decisão e a registra no OCSF (<c>WouldBlock</c> / <c>WouldContain</c>), mas não altera o fluxo.
    /// É o padrão: permite medir o impacto real de cada política antes de ligar a aplicação da resposta.
    /// </summary>
    Monitor = 0,

    /// <summary>Aplica a resposta: bloqueia a requisição e contém o ator conforme os limiares.</summary>
    Enforce = 1,
}

/// <summary>
/// Forma da resposta entregue ao atacante quando uma requisição é bloqueada ou um ator está contido.
/// </summary>
public enum ActiveResponseBlockStyle
{
    /// <summary>
    /// <c>404 Not Found</c> genérico, sem cabeçalhos do KestrelWard. É o padrão silencioso: para o atacante, o recurso
    /// simplesmente não existe, e ele não descobre que foi detectado.
    /// </summary>
    NotFound = 0,

    /// <summary><c>403 Forbidden</c> genérico. É explícito: o atacante sabe que foi barrado.</summary>
    Forbidden = 1,

    /// <summary>
    /// <c>200 OK</c> com corpo vazio plausível (<c>{}</c>). Engana técnicas de inferência (blind/boolean): o payload
    /// "funcionou", mas não devolve nada. Use com cuidado em APIs cujo cliente legítimo interprete 200 como sucesso.
    /// </summary>
    Deceive = 2,
}

/// <summary>
/// Configuração do motor de resposta graduada (seção <c>KestrelWard:Response</c>). O motor converte os sinais de
/// detecção (assinaturas, iscas, anomalia) em uma <b>pontuação de confiança por requisição e por ator</b> e decide
/// entre observar, alertar, bloquear a requisição ou conter o ator.
/// </summary>
/// <remarks>
/// <para>
/// <b>Padrões seguros:</b> <see cref="Mode"/> começa em <see cref="ActiveResponseMode.Monitor"/>, a resposta é
/// silenciosa e todos os limites de raio de impacto (blast radius) ficam ligados. Para aplicar a resposta, o operador
/// precisa escolher <see cref="ActiveResponseMode.Enforce"/> explicitamente.
/// </para>
/// <para>
/// <b>Identidade do ator:</b> o IP resolvido com segurança (só usa <c>X-Forwarded-For</c> com
/// <see cref="KestrelWardOptions.TrustForwardedForHeader"/>). Assim, forjar o cabeçalho não basta para fazer o
/// KestrelWard conter um terceiro.
/// </para>
/// </remarks>
public sealed class ActiveResponseOptions
{
    /// <summary>Liga o motor de resposta. Desligado, o comportamento é idêntico ao da versão 0.9.0.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// <see cref="ActiveResponseMode.Monitor"/> (padrão) só registra a decisão; <see cref="ActiveResponseMode.Enforce"/>
    /// a aplica. Com <see cref="KestrelWardOptions.DetectionMode"/> em <c>AuditOnly</c>, o motor fica sempre em Monitor.
    /// </summary>
    public ActiveResponseMode Mode { get; set; } = ActiveResponseMode.Monitor;

    /// <summary>
    /// Resposta silenciosa (padrão <c>true</c>): não emite os cabeçalhos <c>X-KestrelWard-*</c> e o corpo não menciona o
    /// KestrelWard. O alerta segue fora de banda (OCSF e webhook).
    /// </summary>
    public bool Silent { get; set; } = true;

    /// <summary>Forma da resposta de bloqueio. Padrão <see cref="ActiveResponseBlockStyle.NotFound"/>.</summary>
    public ActiveResponseBlockStyle BlockStyle { get; set; } = ActiveResponseBlockStyle.NotFound;

    /// <summary>
    /// Pontuação mínima de <b>uma única requisição</b> para bloqueá-la. O padrão 6 bloqueia um indicador de severidade
    /// alta (SQLi, SSRF, traversal…) ou crítica (RCE, desserialização, Log4Shell…). Um XSS refletido isolado (3) ou um
    /// scanner pelo User-Agent (1) só alertam.
    /// </summary>
    public int BlockRequestScore { get; set; } = 6;

    /// <summary>
    /// Pontuação acumulada do ator, dentro de <see cref="ActorWindowSeconds"/>, a partir da qual ele é contido
    /// (todas as requisições seguintes recebem a resposta de bloqueio até <see cref="ContainMinutes"/>).
    /// </summary>
    public int ContainActorScore { get; set; } = 30;

    /// <summary>
    /// Pontuação acumulada a partir da qual um alerta de alta fidelidade é emitido, mesmo sem bloqueio.
    /// </summary>
    public int AlertActorScore { get; set; } = 12;

    /// <summary>Janela deslizante da pontuação do ator, em segundos. Padrão: 600 (10 min).</summary>
    public int ActorWindowSeconds { get; set; } = 600;

    /// <summary>Duração da contenção do ator, em minutos. Padrão: 15. A contenção expira sozinha (TTL).</summary>
    public int ContainMinutes { get; set; } = 15;

    /// <summary>
    /// Freio de emergência (circuit breaker): número máximo de contenções novas por minuto. Acima disso, o motor
    /// deixa de conter atores novos (só bloqueia requisições) e emite um alerta. Protege contra o uso da própria
    /// resposta como arma de negação de serviço.
    /// </summary>
    public int MaxContainmentsPerMinute { get; set; } = 30;

    /// <summary>Teto de atores contidos simultaneamente (raio de impacto). Padrão: 5.000.</summary>
    public int MaxContainedActors { get; set; } = 5_000;

    /// <summary>Teto de atores rastreados em memória; acima disso, os ociosos são podados. Padrão: 50.000.</summary>
    public int MaxTrackedActors { get; set; } = 50_000;

    /// <summary>
    /// Redes (CIDR, ex.: <c>10.0.0.0/8</c>, <c>203.0.113.7/32</c>) que <b>nunca</b> são bloqueadas nem contidas, como
    /// monitoração sintética, scanners autorizados e parceiros. Elas continuam gerando telemetria e alerta.
    /// </summary>
    public List<string> AllowlistCidrs { get; set; } = new();

    /// <summary>
    /// Famílias de assinatura (ex.: <c>KW-SIG-RECON</c>) que pontuam, mas nunca causam bloqueio por requisição.
    /// </summary>
    public List<string> MonitorOnlyFamilies { get; set; } = new();

    /// <summary>Teto global de alertas de alta fidelidade por minuto (anti-inundação do SOC). Padrão: 60.</summary>
    public int MaxAlertsPerMinute { get; set; } = 60;

    /// <summary>
    /// URL opcional de webhook para alertas de alta fidelidade (POST JSON assinado com HMAC-SHA256 no cabeçalho
    /// <c>X-KestrelWard-Signature</c>). O envio é assíncrono e fora do hot-path. Vazio = só OCSF.
    /// </summary>
    public string? AlertWebhookUrl { get; set; }

    /// <summary>
    /// Segredo HMAC do webhook. <b>Nunca</b> versionar: use user-secrets, variável de ambiente ou Secret Manager.
    /// </summary>
    public string? AlertWebhookSecret { get; set; }
}
