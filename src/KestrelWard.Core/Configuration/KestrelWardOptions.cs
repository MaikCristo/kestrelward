namespace KestrelWard.Core.Configuration;

/// <summary>
/// Modo de operação do motor de defesa ativa do KestrelWard.
/// </summary>
public enum KestrelWardDetectionMode
{
    /// <summary>
    /// Modo de proteção ativa (produção): bloqueia reuso de Canary Credentials com HTTP 403 e aplica contenção de IP.
    /// </summary>
    Enforce = 0,

    /// <summary>
    /// Modo observação/baseline (sem bloqueio): não interrompe requisições, mas registra em OCSF
    /// todos os eventos que teriam sido bloqueados (<c>action = "WouldBlock"</c>) para comprovação de eficácia.
    /// </summary>
    AuditOnly = 1
}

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
    /// Define se o motor bloqueia ativamente (<see cref="KestrelWardDetectionMode.Enforce"/>) ou apenas audita
    /// o que teria sido bloqueado (<see cref="KestrelWardDetectionMode.AuditOnly"/>) para medição de baseline.
    /// </summary>
    public KestrelWardDetectionMode DetectionMode { get; set; } = KestrelWardDetectionMode.Enforce;

    /// <summary>
    /// Identificador do ambiente no padrão de 4 ambientes (<c>DEV</c>, <c>HOMOLOG</c>, <c>SEC</c>, <c>PROD</c>).
    /// </summary>
    public string EnvironmentName { get; set; } = "SEC";

    /// <summary>
    /// Caminho relativo ou absoluto do arquivo YAML contendo as rotas isca (Canary Traps).
    /// </summary>
    public string RulesFilePath { get; set; } = Path.Combine("rules", "attack-patterns", "default-canary-rules.yaml");

    /// <summary>
    /// Quando <c>true</c> (padrão), valida o catálogo de Canary Traps no startup e registra os achados no log
    /// (Etapa 4). Não impede a inicialização por si só — ver <see cref="ThrowOnInvalidRulesAtStartup"/>.
    /// </summary>
    public bool ValidateRulesOnStartup { get; set; } = true;

    /// <summary>
    /// Quando <c>true</c>, aborta a inicialização (fail-fast) se a validação de regras encontrar <b>erros</b>
    /// (ex.: isca sem Canary Credential rastreável). Padrão: <c>false</c> (prioriza disponibilidade; apenas loga).
    /// </summary>
    public bool ThrowOnInvalidRulesAtStartup { get; set; }

    /// <summary>
    /// Caminho do arquivo <c>.jsonl</c> onde os eventos de telemetria no formato OCSF serão persistidos.
    /// </summary>
    public string OcsfLogFilePath { get; set; } = Path.Combine("logs", "kestrelward-ocsf.jsonl");

    /// <summary>
    /// Indica se os eventos OCSF devem ser gravados em arquivo local (<see cref="OcsfLogFilePath"/>).
    /// Pode ser desabilitado em containers efêmeros/read-only (ex.: Cloud Run) quando <see cref="EmitToStdout"/> estiver ativo.
    /// </summary>
    public bool WriteToFile { get; set; } = true;

    /// <summary>
    /// Quando <c>true</c>, emite cada evento OCSF em JSON de linha única no <c>stdout</c> para ingestão
    /// automática e estruturada (<c>jsonPayload</c>) no Google Cloud Logging, AWS CloudWatch ou Loki.
    /// </summary>
    public bool EmitToStdout { get; set; } = false;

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

    /// <summary>
    /// Define se o KestrelWard pode derivar o IP de origem diretamente do cabeçalho <c>X-Forwarded-For</c> bruto.
    /// Padrão: <c>false</c> (Secure-by-Default).
    /// </summary>
    /// <remarks>
    /// <para>
    /// Quando <c>false</c>, o IP de origem é sempre <see cref="Microsoft.AspNetCore.Http.ConnectionInfo.RemoteIpAddress"/>,
    /// que já é resolvido de forma confiável pelo host quando este está atrás de um proxy (ex.: Google Cloud Run / Load Balancer)
    /// e configurado com <c>app.UseForwardedHeaders()</c> + <c>ForwardLimit</c> + <c>KnownProxies</c>/<c>KnownNetworks</c>.
    /// Esta é a forma recomendada e adotada pelo <c>VerbGerencia.Web</c>.
    /// </para>
    /// <para>
    /// <b>Aviso de segurança:</b> o cabeçalho <c>X-Forwarded-For</c> é controlado pelo cliente. Habilitar esta opção sem um
    /// proxy de borda confiável que <b>sobrescreva</b> o cabeçalho permite que um atacante (1) escape da contenção de IP
    /// trocando o valor a cada requisição e (2) force o bloqueio do IP de um usuário legítimo (negação de serviço dirigida).
    /// Só ative em ambientes onde a borda confiável garante a integridade do cabeçalho e <c>UseForwardedHeaders</c> não é viável.
    /// </para>
    /// </remarks>
    public bool TrustForwardedForHeader { get; set; }

    /// <summary>
    /// Etapa 5: habilita a inspeção de assinaturas de ataque (SQLi/XSS/Path Traversal/etc.) sobre a URL/query.
    /// Padrão: <c>true</c>. É somente detecção/telemetria — enriquece o evento OCSF, não bloqueia por si só.
    /// </summary>
    public bool SignatureInspectionEnabled { get; set; } = true;

    /// <summary>
    /// Etapa 8: nível de paranoia do catálogo de assinaturas (1..4, estilo OWASP CRS). Padrão: <c>1</c> —
    /// apenas regras de quase-zero falso-positivo. Níveis maiores ativam indicadores mais agressivos.
    /// </summary>
    public int SignatureParanoiaLevel { get; set; } = 1;

    /// <summary>
    /// Etapa 19: liga o scoring de anomalia compatível com o OWASP CRS — soma por severidade das famílias detectadas e
    /// compara a <see cref="CrsInboundAnomalyThreshold"/>. <b>Somente telemetria</b> (monitor): enriquece o evento OCSF
    /// (<c>crs_anomaly_score</c>, <c>crs_would_block</c>) e <b>nunca</b> altera a decisão de bloqueio, que continua
    /// sendo do motor de resposta por ator (Etapa 9). Padrão: <c>false</c>.
    /// </summary>
    public bool CrsAnomalyScoringEnabled { get; set; }

    /// <summary>
    /// Etapa 19: limiar de anomalia de entrada no estilo CRS (padrão <c>5</c>, como o CRS). Acima dele, o evento marca
    /// <c>crs_would_block=true</c> — informativo, para comparação com um WAF CRS; não bloqueia.
    /// </summary>
    public int CrsInboundAnomalyThreshold { get; set; } = 5;

    /// <summary>
    /// Etapa 20 (ADR 029): integração com o oráculo CRS externo — o sidecar em Go (libinjection e, adiante, Coraza) que
    /// roda a detecção de WAF com paridade plena. Desligada por padrão: o Core segue leve e offline. Ver
    /// <c>docs/CRS-ORACLE.md</c>.
    /// </summary>
    public CrsOracleOptions CrsOracle { get; set; } = new();

    /// <summary>
    /// Etapa 8: inclui o catálogo de assinaturas embutido no pacote (OWASP Top 10 + CWE + MITRE). Padrão: <c>true</c>.
    /// </summary>
    public bool IncludeBuiltInSignatureCatalog { get; set; } = true;

    /// <summary>
    /// Etapa 8: arquivos YAML adicionais de assinaturas do operador (mesmo formato do catálogo embutido).
    /// Um arquivo inválido falha o startup (fail-fast) — nunca o hot-path.
    /// </summary>
    public List<string> SignatureCatalogPaths { get; set; } = new();

    /// <summary>
    /// Etapa 8: ids de regras de assinatura desativadas (ex.: <c>KW-SIG-RECON-0042</c>) para ajuste fino de
    /// falso-positivo sem editar o catálogo.
    /// </summary>
    public List<string> DisabledSignatureRules { get; set; } = new();

    /// <summary>
    /// Etapa 17: habilita a inspeção do <b>corpo</b> da requisição pelas assinaturas de conteúdo (injeção de prompt
    /// em endpoints de IA, SQLi/XSS enviados no body). Padrão: <c>false</c>.
    /// </summary>
    /// <remarks>
    /// <para><b>Monitorar por padrão:</b> ao ligar, as detecções de corpo apenas <b>enriquecem a telemetria OCSF</b>
    /// (campo <c>body_signatures</c>) — <b>não</b> entram na decisão de bloqueio. A borda vê o HTTP, não a lógica de
    /// negócio do endpoint; cabe ao operador validar com tráfego real antes de qualquer reforço.</para>
    /// <para><b>Custo:</b> lê o corpo (uma vez, com teto e <c>EnableBuffering</c>) e roda as assinaturas de conteúdo
    /// também sobre ele — por isso é opt-in e limitado a tipos de conteúdo textuais e a <see cref="MaxBodyInspectionBytes"/>.</para>
    /// </remarks>
    public bool BodyInspectionEnabled { get; set; }

    /// <summary>
    /// Etapa 17: teto de bytes do corpo lidos para inspeção (acima disso o corpo é ignorado, sem erro). Padrão:
    /// 64&#160;KiB. Limitado a [1&#160;KiB, 1&#160;MiB].
    /// </summary>
    public int MaxBodyInspectionBytes { get; set; } = 64 * 1024;

    /// <summary>
    /// Etapa 17: habilita a inspeção da <b>resposta</b> (stack-trace, formato de segredo, CORS curinga com
    /// credenciais, divulgação de versão) que sai para o cliente. Padrão: <c>false</c>.
    /// </summary>
    /// <remarks>
    /// <para><b>Somente alerta:</b> a resposta <b>nunca</b> é alterada nem bloqueada — já foi gerada pelo backend.
    /// Os achados vão para o campo OCSF <c>response_findings</c> para o operador corrigir a origem.</para>
    /// <para><b>Custo:</b> captura apenas os primeiros <see cref="MaxResponseInspectionBytes"/> bytes de respostas
    /// textuais (o resto passa direto, sem buffering) e inspeciona os cabeçalhos. Por isso é opt-in.</para>
    /// </remarks>
    public bool ResponseInspectionEnabled { get; set; }

    /// <summary>
    /// Etapa 17: bytes iniciais da resposta capturados para inspeção (o restante passa direto, sem buffer). Padrão:
    /// 32&#160;KiB. Limitado a [1&#160;KiB, 512&#160;KiB].
    /// </summary>
    public int MaxResponseInspectionBytes { get; set; } = 32 * 1024;

    /// <summary>
    /// Etapa 17: habilita a inspeção de <b>uploads</b> (<c>multipart/form-data</c>): extensão perigosa, dupla extensão,
    /// conteúdo executável/ativo pelos primeiros bytes e tamanho. Padrão: <c>false</c>.
    /// </summary>
    /// <remarks>
    /// <para><b>Somente monitoramento:</b> os achados (só códigos, nunca o nome do arquivo ou o conteúdo) vão para o
    /// campo OCSF <c>upload_findings</c> e <b>nunca</b> entram na decisão de bloqueio — a borda não conhece a política
    /// de upload do app. É um sinal para o operador, não um antivírus.</para>
    /// <para><b>Custo:</b> opt-in; só lê os primeiros bytes de cada parte e limita o número de partes
    /// (<see cref="MaxUploadPartsInspected"/>); corpos acima de <see cref="MaxUploadBytes"/> não são parseados.</para>
    /// </remarks>
    public bool UploadInspectionEnabled { get; set; }

    /// <summary>
    /// Etapa 17: limite do corpo multipart. Acima dele, emite <c>KW-UPLOAD-OVERSIZE</c> e <b>não</b> parseia (não lê um
    /// corpo gigante na borda). Padrão: 16&#160;MiB. Limitado a [64&#160;KiB, 256&#160;MiB].
    /// </summary>
    public long MaxUploadBytes { get; set; } = 16L * 1024 * 1024;

    /// <summary>Etapa 17: teto de partes de arquivo inspecionadas por requisição. Padrão: 64. Limitado a [1, 1024].</summary>
    public int MaxUploadPartsInspected { get; set; } = 64;

    /// <summary>
    /// Etapa 17: extensões (com ponto, minúsculas) tratadas como perigosas em nomes de arquivo enviados. O padrão cobre
    /// scripts de servidor, executáveis e conteúdo ativo (HTML/SVG). Ajuste para a sua aplicação.
    /// </summary>
    public List<string> DangerousUploadExtensions { get; set; } = new()
    {
        ".php", ".php3", ".php4", ".php5", ".php7", ".phtml", ".pht", ".phar",
        ".jsp", ".jspx", ".jspf", ".jsw", ".jsv", ".asp", ".aspx", ".ascx", ".ashx", ".asmx", ".cer",
        ".cfm", ".shtml", ".exe", ".dll", ".com", ".scr", ".msi", ".bat", ".cmd", ".sh", ".bash",
        ".ps1", ".psm1", ".vbs", ".wsf", ".jar", ".war", ".py", ".pl", ".rb", ".cgi",
        ".svg", ".html", ".htm", ".xhtml", ".htaccess",
    };

    /// <summary>
    /// Etapa 5: habilita a pontuação pelo motor de detecção de anomalias (ex.: modelo ONNX via
    /// <c>KestrelWard.Detection.Onnx</c>). Padrão: <c>true</c>. Sem um backend concreto registrado, o motor fica
    /// inerte. É somente detecção/telemetria — não altera decisões de bloqueio.
    /// </summary>
    public bool AnomalyDetectionEnabled { get; set; } = true;

    /// <summary>
    /// Opções do rótulo de engajamento (Etapa 2): identificação verificável de requisições de simulação
    /// de ataque autorizada, para o dataset rotulado. É <b>somente telemetria</b> — ver <see cref="EngagementLabelingOptions"/>.
    /// Vincula-se à subseção <c>KestrelWard:Engagement</c>.
    /// </summary>
    public EngagementLabelingOptions Engagement { get; set; } = new();

    /// <summary>
    /// Etapa 9: motor de resposta graduada (seção <c>KestrelWard:Response</c>). Padrão: ligado em modo
    /// <see cref="ActiveResponseMode.Monitor"/>, que só registra as decisões e não altera o fluxo.
    /// </summary>
    public ActiveResponseOptions Response { get; set; } = new();

    /// <summary>
    /// Etapa 10: detecção de abuso de autenticação e de API na borda (seção <c>KestrelWard:AuthAbuse</c>). Os sinais
    /// alimentam a pontuação por ator do motor de resposta; ver <see cref="AuthAbuseOptions"/>.
    /// </summary>
    public AuthAbuseOptions AuthAbuse { get; set; } = new();

    /// <summary>
    /// Etapa 11: evidência de comprometimento do workload e pedido assinado de contenção ao Responder (seção
    /// <c>KestrelWard:Workload</c>); ver <see cref="WorkloadOptions"/>.
    /// </summary>
    public WorkloadOptions Workload { get; set; } = new();

    /// <summary>
    /// Etapa 12: detecção de abuso/flood na camada 7 (seção <c>KestrelWard:Flood</c>). Os sinais alimentam a pontuação
    /// por ator do motor de resposta; não é mitigação de DDoS. Ver <see cref="L7FloodOptions"/>.
    /// </summary>
    public L7FloodOptions Flood { get; set; } = new();

    /// <summary>Etapa 18: sensor de runtime plugável (Falco/Tetragon/próprio) → contenção assinada.</summary>
    public RuntimeSensorOptions RuntimeSensor { get; set; } = new();
}
