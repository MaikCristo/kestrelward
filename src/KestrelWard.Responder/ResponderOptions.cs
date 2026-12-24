namespace KestrelWard.Responder;

/// <summary>Se o Responder executa as ações ou só as planeja.</summary>
public enum ResponderExecutionMode
{
    /// <summary>Planeja e audita, sem nenhuma chamada que altere a plataforma (padrão).</summary>
    DryRun = 0,

    /// <summary>Executa o isolamento de verdade.</summary>
    Enforce = 1,
}

/// <summary>Quem dispara a execução de um caso aceito.</summary>
public enum ResponderApprovalMode
{
    /// <summary>Um humano aprova cada caso (padrão).</summary>
    Required = 0,

    /// <summary>Execução automática, só para emissores com <see cref="EmitterPolicy.AllowAutomatic"/> e dentro dos tetos.</summary>
    Automatic = 1,
}

/// <summary>
/// Configuração do <c>KestrelWard.Responder</c> (seção <c>Responder</c>). Os padrões são os mais conservadores:
/// <see cref="ResponderExecutionMode.DryRun"/>, aprovação humana, 1 isolamento por hora e nenhum emissor confiável.
/// </summary>
public sealed class ResponderOptions
{
    /// <summary>Nome da seção de configuração.</summary>
    public const string SectionName = "Responder";

    /// <summary>Executa ou só planeja. Padrão: <see cref="ResponderExecutionMode.DryRun"/>.</summary>
    public ResponderExecutionMode ExecutionMode { get; set; } = ResponderExecutionMode.DryRun;

    /// <summary>Aprovação humana ou automática. Padrão: <see cref="ResponderApprovalMode.Required"/>.</summary>
    public ResponderApprovalMode Approval { get; set; } = ResponderApprovalMode.Required;

    /// <summary>
    /// Freio de emergência: recusa qualquer execução (os casos continuam sendo registrados). Também ativado pela
    /// variável <c>KW_RESPONDER_KILL_SWITCH=1</c> ou pela existência do arquivo <see cref="KillSwitchPath"/>.
    /// </summary>
    public bool KillSwitch { get; set; }

    /// <summary>Arquivo cuja existência liga o freio de emergência.</summary>
    public string? KillSwitchPath { get; set; }

    /// <summary>Emissores confiáveis, cada um com a chave pública e o alvo que pode apontar.</summary>
    public List<EmitterPolicy> Emitters { get; set; } = new();

    /// <summary>Aprovadores: nome e SHA-256 (hex) do token. O token em si nunca fica na configuração.</summary>
    public List<ApproverOptions> Approvers { get; set; } = new();

    /// <summary>Teto global de isolamentos reais por hora. Padrão: 1.</summary>
    public int MaxContainmentsPerHour { get; set; } = 1;

    /// <summary>Teto de casos aguardando aprovação (protege a fila de inundação).</summary>
    public int MaxPendingCases { get; set; } = 20;

    /// <summary>Pedidos aceitos por emissor por minuto.</summary>
    public int SubmissionsPerEmitterPerMinute { get; set; } = 30;

    /// <summary>Tentativas de autenticação de aprovador com falha por IP por minuto, antes de 429.</summary>
    public int FailedApproverAuthPerMinute { get; set; } = 10;

    /// <summary>Validade de um caso pendente, em minutos. Depois disso ele expira sem executar.</summary>
    public int PendingApprovalMinutes { get; set; } = 30;

    /// <summary>Duração do isolamento antes do rollback automático, em minutos. Padrão: 60.</summary>
    public int ContainmentTtlMinutes { get; set; } = 60;

    /// <summary>Tolerância de relógio para <c>issued_at</c>, em segundos.</summary>
    public int ClockSkewSeconds { get; set; } = 60;

    /// <summary>Severidade mínima (do catálogo, não do pedido) para abrir um caso.</summary>
    public int MinSeverity { get; set; } = 5;

    /// <summary>Tamanho máximo do corpo do pedido, em bytes.</summary>
    public int MaxRequestBytes { get; set; } = 16 * 1024;

    /// <summary>Intervalo do laço de manutenção (expiração e rollback), em segundos.</summary>
    public int MaintenanceIntervalSeconds { get; set; } = 5;

    /// <summary>Trilha de auditoria (JSONL encadeado por hash).</summary>
    public string AuditLogPath { get; set; } = Path.Combine("audit", "responder-audit.jsonl");

    /// <summary>Instantâneo dos casos, para sobreviver a reinícios (isolamentos ativos e seus rollbacks). Vazio: só memória.</summary>
    public string? StatePath { get; set; }

    /// <summary>Webhook avisado a cada caso novo (o SOC aprova pela API). Opcional.</summary>
    public string? NotifyWebhookUrl { get; set; }

    /// <summary>Segredo HMAC do webhook de aviso. Defina por variável de ambiente, nunca no appsettings.</summary>
    public string? NotifyWebhookSecret { get; set; }

    /// <summary>URL pública do Responder, usada para montar o link de aprovação no aviso.</summary>
    public string? PublicBaseUrl { get; set; }

    /// <summary>Adaptador Cloud Run.</summary>
    public CloudRunAdapterOptions CloudRun { get; set; } = new();

    /// <summary>Adaptador Kubernetes.</summary>
    public KubernetesAdapterOptions Kubernetes { get; set; } = new();

    /// <summary>Adaptador Docker.</summary>
    public DockerAdapterOptions Docker { get; set; } = new();
}

/// <summary>
/// Um emissor confiável. O <b>alvo vem daqui</b>, nunca do pedido: o emissor só aponta a própria instância (dica) ou um
/// IP interno, e o adaptador confere que ela pertence ao escopo abaixo.
/// </summary>
public sealed class EmitterPolicy
{
    /// <summary>Id do emissor (o <c>kid</c> da assinatura).</summary>
    public string Id { get; set; } = string.Empty;

    /// <summary>Chave pública ECDSA P-256 em PEM.</summary>
    public string PublicKeyPem { get; set; } = string.Empty;

    /// <summary>Plataforma: <c>cloudrun</c>, <c>kubernetes</c> ou <c>docker</c>.</summary>
    public string Platform { get; set; } = string.Empty;

    /// <summary>Cloud Run: nome completo do serviço (<c>projects/P/locations/R/services/S</c>).</summary>
    public string? Service { get; set; }

    /// <summary>Cloud Run: revisão sabidamente limpa para receber o tráfego quando a suspeita é a única servindo.</summary>
    public string? FallbackRevision { get; set; }

    /// <summary>Kubernetes: namespace do escopo.</summary>
    public string? Namespace { get; set; }

    /// <summary>
    /// Kubernetes: seletor de rótulos do escopo (<c>app=verb,tier=web</c>). Use os mesmos rótulos do Service e do
    /// ReplicaSet: o isolamento os remove do pod para tirá-lo do tráfego.
    /// </summary>
    public string? Selector { get; set; }

    /// <summary>Docker: prefixo do nome dos contêineres do escopo.</summary>
    public string? ContainerNamePrefix { get; set; }

    /// <summary>Permite apontar o workload dono de um IP interno (reuso de isca de dentro da rede). Padrão: <c>false</c>.</summary>
    public bool AllowSourceIpTargets { get; set; }

    /// <summary>
    /// Permite execução automática (ainda sujeita aos tetos). Padrão: <c>false</c>. Um caso só com sinais
    /// <c>KW-RUNTIME-*</c> nunca executa sozinho, mesmo com isto ligado.
    /// </summary>
    public bool AllowAutomatic { get; set; }

    /// <summary>Sinais aceitos deste emissor. Vazio: todos os <c>KW-WORKLOAD-*</c> e <c>KW-RUNTIME-*</c> do catálogo.</summary>
    public List<string> AllowedSignals { get; set; } = new();

    /// <summary>Réplicas saudáveis que precisam sobrar fora a isolada. Padrão: 1 (nunca a última).</summary>
    public int MinHealthyRemaining { get; set; } = 1;
}

/// <summary>Um aprovador humano.</summary>
public sealed class ApproverOptions
{
    /// <summary>Nome registrado na auditoria.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>SHA-256 (hex) do token do aprovador. Gere com <c>KestrelWard.Responder approver-token</c>.</summary>
    public string TokenSha256 { get; set; } = string.Empty;
}

/// <summary>Adaptador Cloud Run (API Admin v2).</summary>
public sealed class CloudRunAdapterOptions
{
    /// <summary>URL base da API. Padrão: <c>https://run.googleapis.com</c>.</summary>
    public string ApiBaseUrl { get; set; } = "https://run.googleapis.com";

    /// <summary>Busca o token OAuth no servidor de metadados (padrão quando o Responder roda no GCP).</summary>
    public bool UseMetadataServer { get; set; } = true;

    /// <summary>Token estático (só laboratório; por variável de ambiente). Ignorado se vazio.</summary>
    public string? AccessToken { get; set; }
}

/// <summary>Adaptador Kubernetes (API REST, credenciais da conta de serviço do pod).</summary>
public sealed class KubernetesAdapterOptions
{
    /// <summary>URL da API. Vazio: <c>https://$KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT</c>.</summary>
    public string? ApiBaseUrl { get; set; }

    /// <summary>Token da conta de serviço (relido a cada chamada, pois é rotacionado).</summary>
    public string TokenPath { get; set; } = "/var/run/secrets/kubernetes.io/serviceaccount/token";

    /// <summary>CA do cluster.</summary>
    public string CaPath { get; set; } = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";

    /// <summary>Rótulo de quarentena.</summary>
    public string QuarantineLabel { get; set; } = "kestrelward.io/quarantine";

    /// <summary>NetworkPolicy deny-all aplicada aos pods em quarentena.</summary>
    public string NetworkPolicyName { get; set; } = "kestrelward-quarantine";
}

/// <summary>Adaptador Docker (Engine API).</summary>
public sealed class DockerAdapterOptions
{
    /// <summary>
    /// Endpoint do daemon: <c>unix:///var/run/docker.sock</c>, <c>npipe://./pipe/docker_engine</c> ou
    /// <c>http://127.0.0.1:2375</c> (TCP só em loopback: a API do Docker sem TLS equivale a root no host).
    /// </summary>
    public string Endpoint { get; set; } = OperatingSystem.IsWindows() ? "npipe://./pipe/docker_engine" : "unix:///var/run/docker.sock";
}
