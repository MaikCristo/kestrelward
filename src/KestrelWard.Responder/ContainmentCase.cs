namespace KestrelWard.Responder;

using System.Text.Json.Serialization;

/// <summary>Estado de um caso de contenção.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<CaseStatus>))]
public enum CaseStatus
{
    /// <summary>Aceito, aguardando aprovação humana.</summary>
    PendingApproval,

    /// <summary>Planejado em DryRun: nada foi alterado na plataforma.</summary>
    DryRunPlanned,

    /// <summary>Isolado de verdade; rollback automático em <see cref="ContainmentCase.ReleaseAt"/>.</summary>
    Isolated,

    /// <summary>Isolamento desfeito (TTL ou humano).</summary>
    Released,

    /// <summary>Rollback não aplicado porque alguém mudou a plataforma depois do isolamento (precisa de humano).</summary>
    ReleaseSkippedDrift,

    /// <summary>Recusado por um aprovador.</summary>
    Rejected,

    /// <summary>Expirou sem aprovação.</summary>
    Expired,

    /// <summary>Recusado pelo adaptador (ex.: seria a última réplica saudável) ou pela política na hora de executar.</summary>
    Refused,

    /// <summary>A chamada à plataforma falhou.</summary>
    Failed,
}

/// <summary>Um caso de contenção: um alvo, os pedidos que o motivaram e o que foi feito.</summary>
public sealed class ContainmentCase
{
    /// <summary>Id do caso.</summary>
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..16];

    /// <summary>Criação.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Emissor.</summary>
    public string EmitterId { get; set; } = string.Empty;

    /// <summary>Plataforma (da política).</summary>
    public string Platform { get; set; } = string.Empty;

    /// <summary><c>self</c> ou <c>source_ip</c>.</summary>
    public string TargetKind { get; set; } = string.Empty;

    /// <summary>Dica de instância enviada pelo emissor.</summary>
    public string? InstanceHint { get; set; }

    /// <summary>IP interno apontado (só <c>source_ip</c>).</summary>
    public string? SourceIp { get; set; }

    /// <summary>Sinais acumulados.</summary>
    public List<string> Signals { get; set; } = new();

    /// <summary>Pedidos que alimentaram o caso.</summary>
    public List<string> RequestIds { get; set; } = new();

    /// <summary>Severidade (do catálogo).</summary>
    public int SeverityId { get; set; }

    /// <summary>Estado.</summary>
    public CaseStatus Status { get; set; } = CaseStatus.PendingApproval;

    /// <summary>Alvo resolvido pelo adaptador (ex.: revisão, pod, contêiner).</summary>
    public string? ResolvedTarget { get; set; }

    /// <summary>Plano legível (o que foi ou seria feito).</summary>
    public string? Plan { get; set; }

    /// <summary>Estado de rollback do adaptador (dados para desfazer).</summary>
    public Dictionary<string, string> RollbackState { get; set; } = new();

    /// <summary>Quem aprovou (ou <c>automatic</c>).</summary>
    public string? ApprovedBy { get; set; }

    /// <summary>Quando foi isolado.</summary>
    public DateTimeOffset? IsolatedAt { get; set; }

    /// <summary>Quando o rollback automático acontece.</summary>
    public DateTimeOffset? ReleaseAt { get; set; }

    /// <summary>Quando foi desfeito.</summary>
    public DateTimeOffset? ReleasedAt { get; set; }

    /// <summary>Motivo da última recusa/falha.</summary>
    public string? Reason { get; set; }

    /// <summary>Próximos passos manuais recomendados (o que o Responder não faz sozinho).</summary>
    public List<string> ManualNextSteps { get; set; } = new();

    /// <summary><c>true</c> enquanto o caso pode receber novos pedidos do mesmo alvo.</summary>
    [JsonIgnore]
    public bool IsOpen => Status is CaseStatus.PendingApproval or CaseStatus.DryRunPlanned or CaseStatus.Isolated;

    /// <summary>Chave de deduplicação: mesmo emissor, mesmo tipo de alvo e mesma instância/IP.</summary>
    [JsonIgnore]
    public string DedupKey => string.Join('|', EmitterId, TargetKind, TargetKind == "source_ip" ? SourceIp : InstanceHint);
}
