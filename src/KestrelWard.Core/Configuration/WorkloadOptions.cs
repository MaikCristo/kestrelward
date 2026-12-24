namespace KestrelWard.Core.Configuration;

/// <summary>Modo do guarda de egress (<see cref="WorkloadOptions.EgressGuardMode"/>).</summary>
public enum EgressGuardMode
{
    /// <summary>Só detecta e reporta; a chamada de saída segue normalmente (padrão).</summary>
    Monitor = 0,

    /// <summary>Detecta, reporta e recusa a chamada de saída (resposta 403 sintética, a requisição não sai).</summary>
    Enforce = 1,
}

/// <summary>
/// Etapa 11: evidência de que o atacante passou da borda e pedido de contenção do <b>workload</b> (seção
/// <c>KestrelWard:Workload</c>). O app só <b>detecta e pede</b>: quem isola é o <c>KestrelWard.Responder</c>, um serviço
/// separado, com privilégio próprio, que valida a assinatura e a política antes de agir.
/// </summary>
/// <remarks>
/// A detecção (alerta OCSF <c>KW-WORKLOAD-*</c>) funciona sempre que <see cref="Enabled"/> está ligado. O pedido ao
/// Responder só sai quando <see cref="ResponderUrl"/>, <see cref="EmitterId"/> e <see cref="SigningKeyPem"/> estão
/// definidos. A chave privada vem de variável de ambiente ou Secret Manager, nunca do appsettings versionado.
/// </remarks>
public sealed class WorkloadOptions
{
    /// <summary>Liga a detecção de comprometimento do workload. Padrão: <c>true</c> (só detecta; não pede nada sem Responder).</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>URL base do Responder (ex.: <c>https://kw-responder-xyz.run.app</c>). Vazio: só alerta local.</summary>
    public string? ResponderUrl { get; set; }

    /// <summary>Identidade deste emissor na política do Responder (ex.: <c>verb-sec</c>).</summary>
    public string? EmitterId { get; set; }

    /// <summary>
    /// Chave privada ECDSA P-256 em PEM (começa com <c>BEGIN PRIVATE KEY</c>) que assina os pedidos. Defina por
    /// <c>KestrelWard__Workload__SigningKeyPem</c> (env/Secret Manager). Gere com <c>KestrelWard.Responder keygen</c>.
    /// </summary>
    public string? SigningKeyPem { get; set; }

    /// <summary>
    /// Identificador da instância/revisão deste processo enviado como dica ao Responder. Vazio: detecta pelo ambiente
    /// (<c>K_REVISION</c> no Cloud Run, <c>HOSTNAME</c> em Kubernetes/Docker). O Responder confere que a dica pertence ao
    /// alvo da política; a dica nunca escolhe o alvo.
    /// </summary>
    public string? InstanceId { get; set; }

    /// <summary>
    /// Redes consideradas internas (CIDR). Reuso de credencial isca vindo delas indica movimento lateral. Padrão:
    /// RFC 1918 e IPv6 ULA. Loopback fica de fora para não acusar o próprio desenvolvedor.
    /// </summary>
    public List<string> InternalNetworks { get; set; } = new() { "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7" };

    /// <summary>Prefixos de caminho onde o app guarda arquivos enviados por usuários.</summary>
    public List<string> UploadPaths { get; set; } = new()
    {
        "/uploads/", "/upload/", "/files/", "/media/", "/static/uploads/", "/wp-content/uploads/", "/userfiles/", "/attachments/",
    };

    /// <summary>Extensões executáveis no servidor. Um sucesso (2xx) num desses arquivos sob <see cref="UploadPaths"/> indica web shell.</summary>
    public List<string> ScriptExtensions { get; set; } = new()
    {
        ".php", ".phtml", ".php5", ".phar", ".jsp", ".jspx", ".asp", ".aspx", ".ashx", ".asmx", ".cshtml", ".cgi", ".pl", ".py", ".sh",
    };

    /// <summary>
    /// SHA-256 (hex) de credenciais isca plantadas no próprio workload (variáveis de ambiente, arquivos de configuração
    /// falsos). Se um desses valores sair numa chamada de saída, alguém leu os segredos do workload. Só o hash fica aqui.
    /// </summary>
    public List<string> PlantedDecoySha256 { get; set; } = new();

    /// <summary>Modo do guarda de egress. Padrão: <see cref="EgressGuardMode.Monitor"/>.</summary>
    public EgressGuardMode EgressGuardMode { get; set; } = EgressGuardMode.Monitor;

    /// <summary>Hosts do serviço de metadados de nuvem (credenciais da conta de serviço).</summary>
    public List<string> MetadataHosts { get; set; } = new() { "metadata.google.internal", "metadata", "instance-data", "metadata.azure.internal" };

    /// <summary>Redes do serviço de metadados (link-local, ECS, Alibaba, AWS IPv6).</summary>
    public List<string> MetadataNetworks { get; set; } = new() { "169.254.0.0/16", "fd00:ec2::254/128", "100.100.100.200/32" };

    /// <summary>Validade do pedido assinado, em segundos. O Responder recusa pedidos vencidos (anti-replay).</summary>
    public int RequestTtlSeconds { get; set; } = 300;

    /// <summary>Intervalo mínimo entre dois pedidos para o mesmo sinal e alvo (deduplicação), em segundos.</summary>
    public int CooldownSeconds { get; set; } = 600;

    /// <summary>Tamanho da fila de envio ao Responder (descarta o mais antigo quando cheia).</summary>
    public int QueueCapacity { get; set; } = 100;
}
