namespace KestrelWard.Core.Configuration;

/// <summary>
/// Opções do rótulo de engajamento (Etapa 2): identifica, de forma verificável, requisições
/// originadas de uma simulação de ataque controlada (<c>KestrelWard.Adversary</c>) dentro de um
/// engajamento autorizado, para construção de um <b>dataset rotulado</b> (ground-truth) de treino/avaliação.
/// </summary>
/// <remarks>
/// <para>
/// <b>Papel na Arquitetura:</b> fornece o rótulo canônico (<c>engagement.is_authorized_test</c>) gravado
/// em cada evento OCSF. O rótulo é consumido pelo pipeline de ML (<c>dataset_extractor.py</c>) como alvo
/// supervisionado, nunca como feature (evita vazamento de rótulo no treino).
/// </para>
/// <para>
/// <b>Segurança (importante):</b> o rótulo é <u>exclusivamente telemetria</u>. Ele <b>não</b> altera a
/// defesa ativa nem a deception — tráfego rotulado como teste autorizado continua sujeito a 100% das mesmas
/// regras de bloqueio/contenção. Assim, um header forjado por um atacante real jamais funciona como bypass;
/// no máximo é registrado como um claim <b>não verificado</b> (sinal de que alguém tentou forjar o rótulo).
/// </para>
/// <para>
/// <b>Padrão de Projeto / Princípio:</b> Options Pattern &amp; Secure-by-Default (HMAC-SHA256 + expiração).
/// </para>
/// </remarks>
public sealed class EngagementLabelingOptions
{
    /// <summary>
    /// Habilita a leitura/validação do header de engajamento. Padrão: <c>true</c> (apenas telemetria; seguro).
    /// </summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// Nome do cabeçalho HTTP que transporta o token de engajamento assinado.
    /// </summary>
    public string HeaderName { get; set; } = "X-KestrelWard-Engagement";

    /// <summary>
    /// Chave secreta compartilhada (HMAC-SHA256) entre o orquestrador do engajamento e o KestrelWard.
    /// Quando vazia, qualquer claim é aceito como <b>presente porém não verificado</b> (nunca <c>verified</c>).
    /// Em SEC, forneça via variável de ambiente/secret, nunca em texto no repositório.
    /// </summary>
    public string SigningKey { get; set; } = string.Empty;

    /// <summary>
    /// Tolerância de relógio (em segundos) aplicada à expiração do token, para absorver dessincronização de horário.
    /// </summary>
    public int ClockSkewSeconds { get; set; } = 300;

    /// <summary>
    /// Comprimento máximo do identificador de engajamento aceito/registrado (defesa contra abuso de log).
    /// </summary>
    public int MaxEngagementIdLength { get; set; } = 64;
}
