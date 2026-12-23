namespace KestrelWard.Responder.Adapters;

/// <summary>O que o adaptador precisa saber para planejar um isolamento.</summary>
/// <param name="Policy">Política do emissor (define o escopo; o pedido nunca o define).</param>
/// <param name="TargetKind"><c>self</c> ou <c>source_ip</c>.</param>
/// <param name="InstanceHint">Dica de instância do emissor (revisão, pod, contêiner).</param>
/// <param name="SourceIp">IP interno a resolver (só <c>source_ip</c>).</param>
/// <param name="CaseId">Caso (vai em rótulos/anotações, para rastrear na plataforma).</param>
public sealed record IsolationTarget(EmitterPolicy Policy, string TargetKind, string? InstanceHint, string? SourceIp, string CaseId);

/// <summary>Plano de isolamento produzido pelo adaptador, sem alterar nada.</summary>
public sealed record IsolationPlan
{
    /// <summary>O isolamento é permitido (alvo resolvido dentro do escopo e raio de impacto aceitável).</summary>
    public bool Allowed { get; init; }

    /// <summary>Código estável da recusa (ex.: <c>last_healthy_replica</c>, <c>out_of_scope</c>).</summary>
    public string? RefusalReason { get; init; }

    /// <summary>Alvo resolvido (ex.: revisão, <c>namespace/pod</c>, id do contêiner).</summary>
    public string? ResolvedTarget { get; init; }

    /// <summary>Descrição legível do que será feito.</summary>
    public string Description { get; init; } = string.Empty;

    /// <summary>Dados para executar e desfazer (serializáveis; guardados no caso).</summary>
    public Dictionary<string, string> State { get; init; } = new();

    /// <summary>Passos que o Responder não faz sozinho e recomenda ao humano.</summary>
    public IReadOnlyList<string> ManualNextSteps { get; init; } = Array.Empty<string>();

    /// <summary>Atalho para uma recusa.</summary>
    public static IsolationPlan Refuse(string reason, string description) => new() { Allowed = false, RefusalReason = reason, Description = description };
}

/// <summary>Resultado de uma chamada que altera a plataforma.</summary>
/// <param name="Success">A plataforma aceitou.</param>
/// <param name="Detail">Detalhe curto (sem segredos).</param>
/// <param name="Drift">No rollback: a plataforma mudou desde o isolamento, e nada foi desfeito.</param>
public sealed record AdapterResult(bool Success, string Detail, bool Drift = false);

/// <summary>
/// Adaptador de plataforma. <see cref="PlanAsync"/> só lê; <see cref="IsolateAsync"/> e <see cref="ReleaseAsync"/>
/// alteram. O Responder só chama os dois últimos em <see cref="ResponderExecutionMode.Enforce"/>.
/// </summary>
public interface IWorkloadAdapter
{
    /// <summary>Plataforma atendida (<c>cloudrun</c>, <c>kubernetes</c>, <c>docker</c>).</summary>
    string Platform { get; }

    /// <summary>Resolve o alvo dentro do escopo da política e verifica o raio de impacto. Não altera nada.</summary>
    Task<IsolationPlan> PlanAsync(IsolationTarget target, CancellationToken ct);

    /// <summary>Executa o plano.</summary>
    Task<AdapterResult> IsolateAsync(IsolationPlan plan, CancellationToken ct);

    /// <summary>Desfaz o isolamento, se a plataforma ainda estiver como o Responder a deixou.</summary>
    Task<AdapterResult> ReleaseAsync(IReadOnlyDictionary<string, string> state, CancellationToken ct);
}

/// <summary>Plataformas conhecidas.</summary>
public static class Platforms
{
    /// <summary>Google Cloud Run.</summary>
    public const string CloudRun = "cloudrun";

    /// <summary>Kubernetes.</summary>
    public const string Kubernetes = "kubernetes";

    /// <summary>Docker Engine.</summary>
    public const string Docker = "docker";

    /// <summary>Todas.</summary>
    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal) { CloudRun, Kubernetes, Docker };
}
