namespace KestrelWard.Core.Abuse;

/// <summary>
/// Catálogo dos sinais de abuso/flood na camada 7 (Etapa 12), emitidos pelo <see cref="L7FloodDetector"/> e entregues
/// ao motor de resposta graduada (Etapa 9) na mesma escala das demais famílias.
/// </summary>
/// <remarks>
/// Nenhum destes sinais bloqueia uma requisição isolada (<c>MayBlock = false</c>): rajada não é prova de ataque. Eles
/// somam pontos ao ator; um flood sustentado acumula o bastante para a Etapa 9 conter o ator. Os sinais que a borda não
/// consegue atribuir (surto global, rota cara martelada por muitos IPs) são <c>AlertOnly</c> — conter aí poderia
/// derrubar usuários legítimos (princípio 7: a resposta não pode virar arma).
/// </remarks>
public static class L7FloodSignals
{
    private static readonly Lazy<IReadOnlyDictionary<string, AbuseSignal>> Index = new(() =>
        typeof(L7FloodSignals)
            .GetFields(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static)
            .Where(f => f.FieldType == typeof(AbuseSignal))
            .Select(f => (AbuseSignal)f.GetValue(null)!)
            .ToDictionary(s => s.Id, StringComparer.Ordinal));

    /// <summary>Todos os sinais de flood L7, por id.</summary>
    public static IReadOnlyDictionary<string, AbuseSignal> ById => Index.Value;

    /// <summary>Rajada de requisições do mesmo ator numa janela curta.</summary>
    public static readonly AbuseSignal Burst = new(
        "KW-L7-BURST", 3, MayBlock: false, AlertOnly: false, "CWE-770", "T1499.002",
        "Rajada de requisições do mesmo ator (possível flood de camada 7)");

    /// <summary>Flood sustentado do mesmo ator por uma janela longa.</summary>
    public static readonly AbuseSignal Sustained = new(
        "KW-L7-SUSTAINED", 4, MayBlock: false, AlertOnly: false, "CWE-770", "T1499.002",
        "Flood sustentado do mesmo ator (alta taxa por tempo prolongado)");

    /// <summary>Um ator martelando uma rota cara (relatório, exportação, busca, GraphQL).</summary>
    public static readonly AbuseSignal RouteHammer = new(
        "KW-L7-ROUTE-HAMMER", 4, MayBlock: false, AlertOnly: false, "CWE-400", "T1499.003",
        "Rota cara martelada pelo mesmo ator (exaustão de recurso na aplicação)");

    /// <summary>Muitos atores distintos atingindo a mesma rota cara (L7 distribuído; só alerta).</summary>
    public static readonly AbuseSignal Distributed = new(
        "KW-L7-DISTRIBUTED", 3, MayBlock: false, AlertOnly: true, "CWE-400", "T1498.001",
        "Rota cara atingida por muitos atores distintos (flood L7 distribuído — mitigação na borda de rede)");

    /// <summary>Total de requisições muito acima da linha de base aprendida (surto global; só alerta).</summary>
    public static readonly AbuseSignal GlobalSurge = new(
        "KW-L7-GLOBAL-SURGE", 3, MayBlock: false, AlertOnly: true, "CWE-400", "T1498",
        "Surto global de tráfego muito acima da linha de base (avaliar mitigação na borda de rede/CDN)");
}
