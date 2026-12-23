namespace KestrelWard.Core.Configuration;

/// <summary>
/// Configuração da detecção de abuso e flood na camada 7 (seção <c>KestrelWard:Flood</c>, Etapa 12).
/// </summary>
/// <remarks>
/// <para>
/// <b>Isto NÃO é mitigação de DDoS.</b> Um ataque volumétrico de verdade (gigabits, milhões de pacotes) satura a rede
/// antes de chegar à aplicação e é resolvido na borda de rede/CDN (Cloud Armor, AWS WAF/Shield, Azure Front Door,
/// Cloudflare). O KestrelWard enxerga só o tráfego que já chegou ao app e faz três coisas honestas: <b>detecta</b>
/// picos e abuso de rotas caras por ator, <b>alimenta</b> a pontuação do motor de resposta (Etapa 9) para conter um
/// atacante persistente, e <b>recomenda</b> regras de rate limit para a borda de rede da sua nuvem.
/// </para>
/// <para>
/// Os sinais aqui não bloqueiam uma requisição isolada: uma rajada legítima (um cliente atrás de NAT, um job de
/// integração) não leva 404 na cara. O que acontece é que um flood <b>sustentado</b> do mesmo ator acumula pontos e
/// pode conter o ator pelas regras da Etapa 9. Sinais que a borda não consegue atribuir a um ator (surto global,
/// muitos IPs numa rota cara) são só alerta: conter aí poderia derrubar usuários reais.
/// </para>
/// </remarks>
public sealed class L7FloodOptions
{
    /// <summary>Liga a detecção de flood L7. Padrão: <c>true</c> (só observa; a ação é do motor da Etapa 9).</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Janela curta de observação de rajada, em segundos. Padrão: 10.</summary>
    public int WindowSeconds { get; set; } = 10;

    /// <summary>
    /// Requisições do mesmo ator na janela curta que caracterizam uma <b>rajada</b> (<c>KW-L7-BURST</c>). Padrão: 120
    /// (12 req/s sustentadas por 10 s). Um cliente humano raramente passa disso; um script de flood, sim.
    /// </summary>
    public int BurstRequestsPerWindow { get; set; } = 120;

    /// <summary>Janela longa para detectar flood <b>sustentado</b>, em segundos. Padrão: 60.</summary>
    public int SustainedWindowSeconds { get; set; } = 60;

    /// <summary>
    /// Requisições do mesmo ator na janela longa que caracterizam flood sustentado (<c>KW-L7-SUSTAINED</c>, severidade
    /// maior que a rajada). Padrão: 600 (10 req/s por um minuto inteiro).
    /// </summary>
    public int SustainedRequestsPerWindow { get; set; } = 600;

    /// <summary>
    /// Prefixos de rota consideradas <b>caras</b> (relatório, exportação, busca, GraphQL): poucas requisições já pesam
    /// no backend, então o limiar por ator é menor. Comparação por prefixo, sem diferenciar maiúsculas.
    /// </summary>
    public List<string> ExpensiveRoutePrefixes { get; set; } = new()
    {
        "/api/reports",
        "/api/export",
        "/api/search",
        "/search",
        "/graphql",
        "/api/graphql",
    };

    /// <summary>
    /// Requisições do mesmo ator a uma rota cara na janela curta que disparam <c>KW-L7-ROUTE-HAMMER</c>. Padrão: 40.
    /// </summary>
    public int RouteHammerRequestsPerWindow { get; set; } = 40;

    /// <summary>
    /// Liga a observação de surto global e de rota cara martelada por muitos atores (sinais só de alerta). Padrão:
    /// <c>true</c>. Desligue em ambientes de tráfego muito irregular onde o surto global gere ruído.
    /// </summary>
    public bool GlobalSurgeDetection { get; set; } = true;

    /// <summary>
    /// Atores distintos atingindo a mesma rota cara na janela curta que caracterizam um ataque L7 distribuído
    /// (<c>KW-L7-DISTRIBUTED</c>, só alerta). Padrão: 80.
    /// </summary>
    public int DistinctActorsPerExpensiveRoute { get; set; } = 80;

    /// <summary>
    /// Multiplicador sobre a linha de base aprendida (EWMA do total de requisições por janela) acima do qual se declara
    /// surto global (<c>KW-L7-GLOBAL-SURGE</c>, só alerta). Padrão: 8×. Exige o aquecimento de
    /// <see cref="GlobalWarmupWindows"/> janelas antes de alertar.
    /// </summary>
    public double GlobalSurgeMultiplier { get; set; } = 8.0;

    /// <summary>Janelas observadas antes de a linha de base global valer para alertar. Padrão: 6.</summary>
    public int GlobalWarmupWindows { get; set; } = 6;

    /// <summary>Intervalo mínimo, em segundos, entre dois sinais iguais para o mesmo ator/rota (anti-ruído). Padrão: 30.</summary>
    public int SignalCooldownSeconds { get; set; } = 30;

    /// <summary>Máximo de atores/rotas rastreados em memória antes da poda por inatividade. Padrão: 50 000.</summary>
    public int MaxTrackedKeys { get; set; } = 50_000;
}
