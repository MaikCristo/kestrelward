namespace KestrelWard.Core.Response;

using System.Collections.Concurrent;
using System.Net;
using Microsoft.Extensions.Options;
using KestrelWard.Core.Abuse;
using KestrelWard.Core.Configuration;
using KestrelWard.Core.Detection;

/// <summary>Ação decidida pelo motor de resposta graduada, em ordem crescente de severidade.</summary>
public enum ActiveResponseAction
{
    /// <summary>Nada a fazer além da telemetria normal.</summary>
    None = 0,

    /// <summary>Alerta de alta fidelidade, sem interferir na requisição.</summary>
    Alert = 1,

    /// <summary>Bloqueia esta requisição (o backend não a recebe).</summary>
    BlockRequest = 2,

    /// <summary>Bloqueia esta requisição e contém o ator: as próximas também serão bloqueadas até o TTL.</summary>
    ContainActor = 3,

    /// <summary>A requisição vem de um ator já contido.</summary>
    Contained = 4,
}

/// <summary>Sinais de detecção de uma requisição, entregues ao motor de resposta.</summary>
/// <param name="Actor">Identidade do ator (IP resolvido com segurança).</param>
/// <param name="Signatures">Assinaturas casadas (já filtradas por paranoia e regras desativadas).</param>
/// <param name="CanaryTrap">A requisição tocou uma rota isca (Canary Trap).</param>
/// <param name="ModelAnomaly">O modelo de ML (ONNX) marcou anomalia.</param>
/// <param name="HeuristicAnomaly">A heurística de URL (entropia/caracteres de injeção) marcou anomalia.</param>
/// <param name="Behavior">
/// Etapa 10: sinais comportamentais de abuso de autenticação/API (força bruta, JWT forjado, enumeração). Sinais só de
/// alerta são ignorados aqui; use <see cref="IActiveResponseEngine.RaiseStandaloneAlert"/>.
/// </param>
/// <param name="AfterResponse">
/// Etapa 10: a evidência chegou depois da resposta do backend (ex.: login que falhou). A requisição já passou, então o
/// motor só acumula pontos, alerta e pode conter o ator; nunca decide <see cref="ActiveResponseAction.BlockRequest"/>.
/// </param>
public sealed record ActiveResponseInput(
    string Actor,
    IReadOnlyList<RequestSignatureMatch> Signatures,
    bool CanaryTrap = false,
    bool ModelAnomaly = false,
    bool HeuristicAnomaly = false,
    IReadOnlyList<AbuseSignal>? Behavior = null,
    bool AfterResponse = false)
{
    /// <summary>Sinais comportamentais (nunca nulo).</summary>
    public IReadOnlyList<AbuseSignal> BehaviorSignals => Behavior ?? Array.Empty<AbuseSignal>();
}

/// <summary>Decisão do motor de resposta para uma requisição.</summary>
public sealed record ActiveResponseDecision
{
    /// <summary>Decisão neutra (motor desligado ou nenhum sinal).</summary>
    public static readonly ActiveResponseDecision NoneDecision = new() { Action = ActiveResponseAction.None };

    /// <summary>Ação decidida.</summary>
    public ActiveResponseAction Action { get; init; }

    /// <summary><c>true</c> quando a ação deve ser aplicada (modo Enforce e ator fora da allowlist).</summary>
    public bool Enforced { get; init; }

    /// <summary>Pontuação desta requisição.</summary>
    public int RequestScore { get; init; }

    /// <summary>Pontuação acumulada do ator na janela.</summary>
    public int ActorScore { get; init; }

    /// <summary>Motivos legíveis (ex.: <c>KW-SIG-SQLI:sev4</c>, <c>actor_score&gt;=30</c>).</summary>
    public IReadOnlyList<string> Reasons { get; init; } = Array.Empty<string>();

    /// <summary>Fim da contenção, quando aplicável.</summary>
    public DateTimeOffset? ContainedUntilUtc { get; init; }

    /// <summary>Esta decisão deve gerar um alerta de alta fidelidade (já deduplicado e sob o teto global).</summary>
    public bool RaiseAlert { get; init; }

    /// <summary>Motivo do alerta (ex.: <c>actor_contained</c>).</summary>
    public string? AlertReason { get; init; }

    /// <summary>O freio de emergência de contenções estava aberto.</summary>
    public bool CircuitOpen { get; init; }

    /// <summary>O ator está na allowlist: decisão calculada, nunca aplicada.</summary>
    public bool Allowlisted { get; init; }

    /// <summary>
    /// Para <see cref="ActiveResponseAction.Contained"/>: se este acerto deve virar evento OCSF (no máximo um por ator
    /// por minuto, com a contagem do que foi absorvido em <see cref="SuppressedHits"/>).
    /// </summary>
    public bool ShouldLog { get; init; } = true;

    /// <summary>Acertos de ator contido absorvidos desde o último evento registrado.</summary>
    public int SuppressedHits { get; init; }

    /// <summary>A requisição deve ser interrompida antes de chegar ao backend.</summary>
    public bool ShouldBlock => Enforced && Action >= ActiveResponseAction.BlockRequest;
}

/// <summary>
/// Contrato do motor de resposta graduada (Etapa 9): transforma sinais de detecção em uma decisão proporcional à
/// confiança (observar → alertar → bloquear a requisição → conter o ator).
/// </summary>
public interface IActiveResponseEngine
{
    /// <summary>Avalia a requisição, atualiza a pontuação do ator e devolve a decisão. Só memória, sem I/O.</summary>
    ActiveResponseDecision Evaluate(ActiveResponseInput input);

    /// <summary>Encerra a contenção de um ator manualmente (ex.: falso-positivo confirmado pelo SOC).</summary>
    bool Release(string actor);

    /// <summary>
    /// Etapa 10: alerta de alta fidelidade sem ator pontuável (ex.: sessão usada de várias origens, ataque distribuído a
    /// uma conta). Não bloqueia nem contém ninguém; respeita o teto global de alertas.
    /// </summary>
    /// <param name="actor">Ator observado na requisição que disparou o alerta (contexto, não culpa).</param>
    /// <param name="alertReason">Motivo do alerta (ex.: <c>token_multi_origin</c>).</param>
    /// <param name="reasons">Motivos detalhados.</param>
    ActiveResponseDecision RaiseStandaloneAlert(string actor, string alertReason, IReadOnlyList<string> reasons);
}

/// <summary>
/// Implementação em memória do motor de resposta graduada, com pontuação por ator em janela deslizante, contenção com
/// TTL, allowlist por CIDR, freio de emergência, teto de raio de impacto e deduplicação de alertas.
/// </summary>
/// <remarks>
/// <para>
/// <b>Pontuação:</b> cada família casada vale conforme a severidade (crítica 10, alta 6, média 3, baixa 1). Somam-se
/// +1 por regra adicional da mesma família (até +2), +2 por família adicional, +4 por isca tocada, +3 por anomalia
/// do modelo e +1 por anomalia heurística (estas duas só quando há assinatura ou isca: anomalia sozinha não pontua). A ideia vem do anomaly scoring do OWASP CRS, aplicado também ao ator e não
/// só à requisição: um único indício fraco não contém ninguém, mas uma campanha, sim.
/// </para>
/// <para>
/// <b>Escopo do estado:</b> por processo. Com várias réplicas, cada uma pontua e contém de forma independente.
/// Compartilhar a contenção entre réplicas é evolução planejada (backend <c>KestrelWard.Deception.Sql</c>).
/// </para>
/// <para><b>Padrão de projeto:</b> Strategy + State (pontuação por ator) + Circuit Breaker.</para>
/// </remarks>
public sealed class ActiveResponseEngine : IActiveResponseEngine
{
    private readonly IOptions<KestrelWardOptions> _options;
    private readonly TimeProvider _time;
    private readonly ConcurrentDictionary<string, ActorState> _actors = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _contained = new(StringComparer.Ordinal);
    private readonly Queue<DateTimeOffset> _recentContainments = new();
    private readonly object _containmentGate = new();
    private readonly object _alertGate = new();
    private readonly IReadOnlyList<IPNetwork> _allowlist;
    private readonly HashSet<string> _monitorOnlyFamilies;
    private DateTimeOffset _alertMinuteStart;
    private int _alertsThisMinute;
    private int _suppressedAlerts;
    private int _pruning;

    /// <summary>Inicializa o motor com as opções da seção <c>KestrelWard:Response</c>.</summary>
    /// <exception cref="ArgumentException">Algum CIDR da allowlist é inválido (fail-fast no startup).</exception>
    public ActiveResponseEngine(IOptions<KestrelWardOptions> options, TimeProvider? timeProvider = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _time = timeProvider ?? TimeProvider.System;
        var cfg = options.Value.Response;
        _allowlist = ParseAllowlist(cfg.AllowlistCidrs);
        _monitorOnlyFamilies = new HashSet<string>(cfg.MonitorOnlyFamilies, StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>Número de atores atualmente contidos (para métricas e testes).</summary>
    public int ContainedActorCount
    {
        get
        {
            PruneExpiredContainments(_time.GetUtcNow());
            return _contained.Count;
        }
    }

    /// <inheritdoc />
    public bool Release(string actor)
    {
        if (string.IsNullOrWhiteSpace(actor))
        {
            return false;
        }

        var removed = _contained.TryRemove(actor, out _);
        if (_actors.TryGetValue(actor, out var state))
        {
            lock (state)
            {
                state.ContainedUntil = null;
                state.Clear();
                state.AlertedLevel = ActiveResponseAction.None;
            }
        }

        return removed;
    }

    /// <inheritdoc />
    public ActiveResponseDecision Evaluate(ActiveResponseInput input)
    {
        ArgumentNullException.ThrowIfNull(input);

        var root = _options.Value;
        var cfg = root.Response;
        if (!cfg.Enabled || string.IsNullOrWhiteSpace(input.Actor))
        {
            return ActiveResponseDecision.NoneDecision;
        }

        // Caminho rápido (a imensa maioria do tráfego): sem nenhum sinal e ator não contido, não há o que decidir nem
        // estado a criar. Evita alocar estado para cada IP benigno.
        if (input.Signatures.Count == 0 && input.BehaviorSignals.Count == 0 && !input.CanaryTrap &&
            !_contained.ContainsKey(input.Actor))
        {
            return ActiveResponseDecision.NoneDecision;
        }

        var now = _time.GetUtcNow();
        var allowlisted = IsAllowlisted(input.Actor);
        var enforceMode = cfg.Mode == ActiveResponseMode.Enforce && root.DetectionMode == KestrelWardDetectionMode.Enforce;
        var enforced = enforceMode && !allowlisted;

        var (requestScore, blockScore, reasons) = ScoreRequest(input);

        var state = _actors.GetOrAdd(input.Actor, static _ => new ActorState());
        if (_actors.Count > Math.Max(1_000, cfg.MaxTrackedActors))
        {
            PruneIdleActors(now, TimeSpan.FromSeconds(Math.Max(30, cfg.ActorWindowSeconds)));
        }

        lock (state)
        {
            state.LastSeen = now;

            // 1. Ator já contido: a requisição é absorvida (com agregação de eventos para não inundar o log).
            if (state.ContainedUntil is { } until)
            {
                if (until > now)
                {
                    var shouldLog = now - state.LastContainedLog >= TimeSpan.FromMinutes(1);
                    var suppressed = state.ContainedHitsSinceLog;
                    if (shouldLog)
                    {
                        state.LastContainedLog = now;
                        state.ContainedHitsSinceLog = 0;
                    }
                    else
                    {
                        state.ContainedHitsSinceLog++;
                    }

                    return new ActiveResponseDecision
                    {
                        Action = ActiveResponseAction.Contained,
                        Enforced = enforced,
                        RequestScore = requestScore,
                        ActorScore = state.Sum,
                        Reasons = reasons,
                        ContainedUntilUtc = until,
                        Allowlisted = allowlisted,
                        ShouldLog = shouldLog,
                        SuppressedHits = shouldLog ? suppressed : 0,
                    };
                }

                state.ContainedUntil = null;
                _contained.TryRemove(input.Actor, out _);
            }

            if (requestScore <= 0)
            {
                return ActiveResponseDecision.NoneDecision;
            }

            // 2. Acumula na janela deslizante do ator.
            var window = TimeSpan.FromSeconds(Math.Max(30, cfg.ActorWindowSeconds));
            state.Add(now, requestScore, window);
            if (state.AlertedLevelExpires <= now)
            {
                state.AlertedLevel = ActiveResponseAction.None;
            }

            var actorScore = state.Sum;
            var action = ActiveResponseAction.None;
            var circuitOpen = false;
            DateTimeOffset? containedUntil = null;
            var decisionReasons = new List<string>(reasons);

            if (actorScore >= cfg.AlertActorScore)
            {
                action = ActiveResponseAction.Alert;
                decisionReasons.Add($"actor_score>={cfg.AlertActorScore}");
            }

            if (!input.CanaryTrap && !input.AfterResponse && blockScore >= cfg.BlockRequestScore)
            {
                // Na isca, a deception vence o bloqueio: o atacante recebe a resposta falsa e a credencial rastreável.
                action = ActiveResponseAction.BlockRequest;
                decisionReasons.Add($"request_score>={cfg.BlockRequestScore}");
            }

            if (actorScore >= cfg.ContainActorScore)
            {
                if (!allowlisted && TryReserveContainment(now, cfg, out circuitOpen))
                {
                    containedUntil = now.AddMinutes(Math.Max(1, cfg.ContainMinutes));
                    state.ContainedUntil = containedUntil;
                    state.LastContainedLog = now;
                    state.ContainedHitsSinceLog = 0;
                    _contained[input.Actor] = containedUntil.Value;
                    action = ActiveResponseAction.ContainActor;
                    decisionReasons.Add($"actor_score>={cfg.ContainActorScore}");
                }
                else if (circuitOpen)
                {
                    decisionReasons.Add("containment_circuit_open");
                }
            }

            if (allowlisted)
            {
                decisionReasons.Add("allowlisted");
            }

            // 3. Alerta de alta fidelidade: só quando o ator sobe de nível na janela, sob o teto global.
            var raiseAlert = false;
            string? alertReason = null;
            var alertLevel = circuitOpen ? ActiveResponseAction.ContainActor : action;
            if (alertLevel > state.AlertedLevel && alertLevel >= ActiveResponseAction.Alert)
            {
                if (TryReserveAlert(now, cfg))
                {
                    raiseAlert = true;
                    alertReason = circuitOpen
                        ? "containment_circuit_open"
                        : action switch
                        {
                            ActiveResponseAction.ContainActor => "actor_contained",
                            ActiveResponseAction.BlockRequest => "request_blocked",
                            _ => "actor_score_threshold",
                        };
                    state.AlertedLevel = alertLevel;
                    state.AlertedLevelExpires = now + window;
                }
            }

            return new ActiveResponseDecision
            {
                Action = action,
                Enforced = enforced,
                RequestScore = requestScore,
                ActorScore = actorScore,
                Reasons = decisionReasons,
                ContainedUntilUtc = containedUntil,
                RaiseAlert = raiseAlert,
                AlertReason = alertReason,
                CircuitOpen = circuitOpen,
                Allowlisted = allowlisted,
            };
        }
    }

    /// <inheritdoc />
    public ActiveResponseDecision RaiseStandaloneAlert(string actor, string alertReason, IReadOnlyList<string> reasons)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(alertReason);
        var cfg = _options.Value.Response;
        if (!cfg.Enabled)
        {
            return ActiveResponseDecision.NoneDecision;
        }

        var actorScore = 0;
        if (!string.IsNullOrWhiteSpace(actor) && _actors.TryGetValue(actor, out var state))
        {
            lock (state)
            {
                actorScore = state.Sum;
            }
        }

        var raise = TryReserveAlert(_time.GetUtcNow(), cfg);
        return new ActiveResponseDecision
        {
            Action = ActiveResponseAction.Alert,
            Enforced = false,
            ActorScore = actorScore,
            Reasons = reasons ?? Array.Empty<string>(),
            RaiseAlert = raise,
            AlertReason = raise ? alertReason : null,
            Allowlisted = !string.IsNullOrWhiteSpace(actor) && IsAllowlisted(actor),
        };
    }

    /// <summary>Retorna e zera o número de alertas suprimidos pelo teto global desde a última consulta.</summary>
    public int TakeSuppressedAlertCount() => Interlocked.Exchange(ref _suppressedAlerts, 0);

    internal static int SeverityPoints(int severityId) => severityId switch
    {
        >= 5 => 10,
        4 => 6,
        3 => 3,
        2 => 1,
        _ => 0,
    };

    private (int Score, int BlockScore, List<string> Reasons) ScoreRequest(ActiveResponseInput input)
    {
        var reasons = new List<string>();
        var score = 0;
        var blockScore = 0;
        var families = 0;
        var blockFamilies = 0;

        foreach (var match in input.Signatures)
        {
            var points = SeverityPoints(match.SeverityId) + Math.Min(2, Math.Max(0, match.RuleIds.Count - 1));
            if (points <= 0)
            {
                continue;
            }

            score += points;
            families++;
            reasons.Add($"{match.SignatureId}:sev{match.SeverityId}");

            if (!_monitorOnlyFamilies.Contains(match.SignatureId))
            {
                blockScore += points;
                blockFamilies++;
            }
        }

        // Etapa 10: sinais comportamentais contam como famílias, na mesma escala de severidade das assinaturas.
        HashSet<string>? seen = null;
        foreach (var signal in input.BehaviorSignals)
        {
            if (signal.AlertOnly)
            {
                continue;
            }

            seen ??= new HashSet<string>(StringComparer.Ordinal);
            if (!seen.Add(signal.Id))
            {
                continue;
            }

            var points = SeverityPoints(signal.SeverityId);
            if (points <= 0)
            {
                continue;
            }

            score += points;
            families++;
            reasons.Add($"{signal.Id}:sev{signal.SeverityId}");
            if (signal.MayBlock)
            {
                blockScore += points;
                blockFamilies++;
            }
        }

        if (families > 1)
        {
            score += 2 * (families - 1);
            reasons.Add($"multi_family:{families}");
        }

        if (blockFamilies > 1)
        {
            blockScore += 2 * (blockFamilies - 1);
        }

        if (input.CanaryTrap)
        {
            score += 4;
            reasons.Add("canary_trap");
        }

        // Anomalia (ML/heurística) só reforça um indício nomeado; sozinha nunca pontua. URLs legítimas de alta
        // entropia (tokens OAuth, assinaturas de URL) não podem, por acúmulo, levar um usuário à contenção.
        var corroborated = families > 0 || input.CanaryTrap;
        if (corroborated && input.ModelAnomaly)
        {
            score += 3;
            reasons.Add("ml_anomaly");
        }

        if (corroborated && input.HeuristicAnomaly)
        {
            score += 1;
            reasons.Add("heuristic_anomaly");
        }

        return (score, blockScore, reasons);
    }

    private bool TryReserveContainment(DateTimeOffset now, ActiveResponseOptions cfg, out bool circuitOpen)
    {
        circuitOpen = false;
        lock (_containmentGate)
        {
            while (_recentContainments.Count > 0 && now - _recentContainments.Peek() >= TimeSpan.FromMinutes(1))
            {
                _recentContainments.Dequeue();
            }

            if (_recentContainments.Count >= Math.Max(1, cfg.MaxContainmentsPerMinute))
            {
                circuitOpen = true;
                return false;
            }

            if (_contained.Count >= Math.Max(1, cfg.MaxContainedActors))
            {
                PruneExpiredContainments(now);
                if (_contained.Count >= Math.Max(1, cfg.MaxContainedActors))
                {
                    circuitOpen = true;
                    return false;
                }
            }

            _recentContainments.Enqueue(now);
            return true;
        }
    }

    private bool TryReserveAlert(DateTimeOffset now, ActiveResponseOptions cfg)
    {
        lock (_alertGate)
        {
            if (now - _alertMinuteStart >= TimeSpan.FromMinutes(1))
            {
                _alertMinuteStart = now;
                _alertsThisMinute = 0;
            }

            if (_alertsThisMinute >= Math.Max(1, cfg.MaxAlertsPerMinute))
            {
                Interlocked.Increment(ref _suppressedAlerts);
                return false;
            }

            _alertsThisMinute++;
            return true;
        }
    }

    private bool IsAllowlisted(string actor)
    {
        if (_allowlist.Count == 0 || !IPAddress.TryParse(actor, out var ip))
        {
            return false;
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        foreach (var network in _allowlist)
        {
            if (network.Contains(ip))
            {
                return true;
            }
        }

        return false;
    }

    private void PruneExpiredContainments(DateTimeOffset now)
    {
        foreach (var (actor, until) in _contained)
        {
            if (until <= now)
            {
                _contained.TryRemove(actor, out _);
            }
        }
    }

    private void PruneIdleActors(DateTimeOffset now, TimeSpan window)
    {
        if (Interlocked.Exchange(ref _pruning, 1) == 1)
        {
            return;
        }

        try
        {
            foreach (var (actor, state) in _actors)
            {
                if (now - state.LastSeen > window && !_contained.ContainsKey(actor))
                {
                    _actors.TryRemove(actor, out _);
                }
            }
        }
        finally
        {
            Volatile.Write(ref _pruning, 0);
        }
    }

    private static IReadOnlyList<IPNetwork> ParseAllowlist(IEnumerable<string> cidrs)
    {
        var list = new List<IPNetwork>();
        foreach (var raw in cidrs)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            var text = raw.Trim();
            if (!text.Contains('/'))
            {
                text += IPAddress.TryParse(text, out var single) && single.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                    ? "/128"
                    : "/32";
            }

            if (!IPNetwork.TryParse(text, out var network))
            {
                throw new ArgumentException($"KestrelWard:Response:AllowlistCidrs contém um CIDR inválido: '{raw}'.");
            }

            list.Add(network);
        }

        return list;
    }

    private sealed class ActorState
    {
        private readonly Queue<(DateTimeOffset At, int Points)> _hits = new();

        public int Sum { get; private set; }

        public DateTimeOffset LastSeen { get; set; }

        public DateTimeOffset? ContainedUntil { get; set; }

        public DateTimeOffset LastContainedLog { get; set; }

        public int ContainedHitsSinceLog { get; set; }

        public ActiveResponseAction AlertedLevel { get; set; }

        public DateTimeOffset AlertedLevelExpires { get; set; }

        public void Add(DateTimeOffset now, int points, TimeSpan window)
        {
            while (_hits.Count > 0 && now - _hits.Peek().At > window)
            {
                Sum -= _hits.Dequeue().Points;
            }

            // Teto de memória por ator: uma campanha longa não cresce a fila sem limite.
            if (_hits.Count >= 512)
            {
                Sum -= _hits.Dequeue().Points;
            }

            _hits.Enqueue((now, points));
            Sum += points;
        }

        public void Clear()
        {
            _hits.Clear();
            Sum = 0;
        }
    }
}
