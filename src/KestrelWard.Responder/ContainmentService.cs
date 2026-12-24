namespace KestrelWard.Responder;

using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using KestrelWard.Core.Runtime;
using KestrelWard.Core.Workload;
using KestrelWard.Responder.Adapters;

/// <summary>Resultado de uma operação da API do Responder.</summary>
/// <param name="StatusCode">Status HTTP a devolver.</param>
/// <param name="Code">Código estável (ex.: <c>accepted</c>, <c>invalid_signature</c>, <c>replay</c>).</param>
/// <param name="Case">Caso afetado, quando houver.</param>
public sealed record ResponderResult(int StatusCode, string Code, ContainmentCase? Case = null);

/// <summary>
/// Núcleo do Responder: valida pedidos assinados, abre e deduplica casos, aplica aprovação, tetos e freio de
/// emergência, executa pelo adaptador e desfaz no fim do TTL. Toda decisão, aceita ou recusada, vai para a auditoria.
/// </summary>
/// <remarks>
/// Ordem da validação (barato e sem segredo primeiro): formato da assinatura → emissor conhecido → assinatura → JSON →
/// <c>emitter_id</c> = <c>kid</c> → validade → nonce → cota do emissor → política (sinais, severidade do catálogo, tipo
/// de alvo). Emissor desconhecido e assinatura inválida devolvem o mesmo código, para não revelar quais emissores existem.
/// </remarks>
public sealed class ContainmentService : IDisposable
{
    private readonly IOptions<ResponderOptions> _options;
    private readonly AuditLog _audit;
    private readonly TimeProvider _time;
    private readonly ILogger<ContainmentService> _logger;
    private readonly IReadOnlyDictionary<string, IWorkloadAdapter> _adapters;
    private readonly Dictionary<string, (EmitterPolicy Policy, ECDsa Key)> _emitters = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, long> _nonces = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, Queue<long>> _submissions = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, Queue<long>> _failedAuth = new(StringComparer.Ordinal);
    private readonly Dictionary<string, ContainmentCase> _cases = new(StringComparer.Ordinal);
    private readonly object _casesLock = new();
    private readonly SemaphoreSlim _execution = new(1, 1);
    private readonly SemaphoreSlim _persist = new(1, 1);
    private readonly ResponderNotifier? _notifier;

    /// <summary>Inicializa o serviço, carrega as chaves dos emissores e o instantâneo de casos.</summary>
    public ContainmentService(
        IOptions<ResponderOptions> options,
        AuditLog audit,
        IEnumerable<IWorkloadAdapter> adapters,
        TimeProvider time,
        ILogger<ContainmentService> logger,
        ResponderNotifier? notifier = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _audit = audit ?? throw new ArgumentNullException(nameof(audit));
        _time = time ?? throw new ArgumentNullException(nameof(time));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _notifier = notifier;
        _adapters = (adapters ?? Array.Empty<IWorkloadAdapter>()).ToDictionary(a => a.Platform, StringComparer.Ordinal);
        LoadEmitters(options.Value);
        LoadState(options.Value);
    }

    /// <summary>Emissores carregados com chave válida.</summary>
    public int TrustedEmitters => _emitters.Count;

    /// <summary><c>true</c> quando o freio de emergência está ligado (config, variável ou arquivo).</summary>
    public bool KillSwitchEngaged
    {
        get
        {
            var o = _options.Value;
            return o.KillSwitch ||
                   Environment.GetEnvironmentVariable("KW_RESPONDER_KILL_SWITCH") == "1" ||
                   (!string.IsNullOrWhiteSpace(o.KillSwitchPath) && File.Exists(o.KillSwitchPath));
        }
    }

    /// <summary>Processa um pedido de contenção assinado.</summary>
    /// <param name="body">Bytes exatos do corpo.</param>
    /// <param name="signatureHeader">Valor de <see cref="ContainmentSigning.HeaderName"/>.</param>
    /// <param name="remoteIp">IP de quem enviou (só auditoria).</param>
    /// <param name="ct">Cancelamento.</param>
    public async Task<ResponderResult> SubmitAsync(byte[] body, string? signatureHeader, string remoteIp, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(body);
        var opts = _options.Value;
        var now = _time.GetUtcNow();

        if (body.Length == 0 || body.Length > opts.MaxRequestBytes)
        {
            return await RejectAsync(413, "payload_too_large", remoteIp, null, ct);
        }

        if (!ContainmentSigning.TryParseHeader(signatureHeader, out var keyId, out var signature) ||
            !_emitters.TryGetValue(keyId, out var emitter) ||
            !ContainmentSigning.Verify(body, signature, emitter.Key))
        {
            return await RejectAsync(401, "invalid_signature", remoteIp, null, ct);
        }

        var request = ContainmentSigning.Deserialize(body);
        if (request is null || request.Version != 1 || request.Signals is null || request.Signals.Count == 0 || request.Signals.Count > 16)
        {
            return await RejectAsync(400, "invalid_request", keyId, null, ct);
        }

        if (!string.Equals(request.EmitterId, keyId, StringComparison.Ordinal))
        {
            return await RejectAsync(401, "emitter_mismatch", keyId, request.RequestId, ct);
        }

        var nowUnix = now.ToUnixTimeSeconds();
        if (request.IssuedAt > nowUnix + opts.ClockSkewSeconds || request.ExpiresAt <= nowUnix ||
            request.ExpiresAt - request.IssuedAt > 3600 || request.ExpiresAt <= request.IssuedAt)
        {
            return await RejectAsync(401, "expired_or_not_yet_valid", keyId, request.RequestId, ct);
        }

        if (string.IsNullOrEmpty(request.Nonce) || request.Nonce.Length > 64 || !RememberNonce(keyId + ":" + request.Nonce, request.ExpiresAt, nowUnix))
        {
            return await RejectAsync(409, "replay", keyId, request.RequestId, ct);
        }

        if (!WithinRate(_submissions, keyId, opts.SubmissionsPerEmitterPerMinute, now))
        {
            return await RejectAsync(429, "emitter_rate_limited", keyId, request.RequestId, ct);
        }

        var policy = emitter.Policy;
        var signals = new List<string>();
        var severity = 0;
        var hasWorkloadEvidence = false;
        foreach (var s in request.Signals)
        {
            // A severidade vem do catálogo, não do pedido: um emissor não "promove" um sinal fraco.
            if (s is null ||
                !(WorkloadSignals.ById.TryGetValue(s.Id, out var known) || RuntimeSensorSignals.ById.TryGetValue(s.Id, out known)) ||
                (policy.AllowedSignals.Count > 0 && !policy.AllowedSignals.Contains(s.Id, StringComparer.Ordinal)))
            {
                return await RejectAsync(403, "signal_not_allowed", keyId, request.RequestId, ct);
            }

            signals.Add(known.Id);
            hasWorkloadEvidence |= WorkloadSignals.ById.ContainsKey(known.Id);
            severity = Math.Max(severity, known.SeverityId);
        }

        if (severity < opts.MinSeverity)
        {
            return await RejectAsync(403, "below_min_severity", keyId, request.RequestId, ct);
        }

        if (request.TargetKind == ContainmentTargetKinds.SourceIp)
        {
            if (!policy.AllowSourceIpTargets || !IPAddress.TryParse(request.SourceIp, out var ip) || !IsPrivate(ip))
            {
                return await RejectAsync(403, "target_kind_not_allowed", keyId, request.RequestId, ct);
            }
        }
        else if (request.TargetKind != ContainmentTargetKinds.Self)
        {
            return await RejectAsync(403, "target_kind_not_allowed", keyId, request.RequestId, ct);
        }

        ContainmentCase @case;
        bool merged;
        var wasRuntimeOnly = false;
        var queueFull = false;
        lock (_casesLock)
        {
            var candidate = new ContainmentCase
            {
                CreatedAt = now,
                EmitterId = keyId,
                Platform = policy.Platform,
                TargetKind = request.TargetKind,
                InstanceHint = request.TargetKind == ContainmentTargetKinds.Self ? request.InstanceHint : null,
                SourceIp = request.TargetKind == ContainmentTargetKinds.SourceIp ? request.SourceIp : null,
                SeverityId = severity,
            };

            var existing = _cases.Values.FirstOrDefault(c => c.IsOpen && c.DedupKey == candidate.DedupKey);
            merged = existing is not null;
            if (existing is not null)
            {
                @case = existing;
                wasRuntimeOnly = existing.Signals.All(RuntimeSensorSignals.ById.ContainsKey);
            }
            else
            {
                @case = candidate;
                if (_cases.Values.Count(c => c.Status == CaseStatus.PendingApproval) >= opts.MaxPendingCases)
                {
                    queueFull = true;
                }
                else
                {
                    _cases[@case.Id] = @case;
                }
            }

            if (!queueFull && !@case.RequestIds.Contains(request.RequestId) && @case.RequestIds.Count < 100)
            {
                @case.RequestIds.Add(request.RequestId);
            }

            foreach (var s in signals.Where(s => !@case.Signals.Contains(s)))
            {
                @case.Signals.Add(s);
            }

            @case.SeverityId = Math.Max(@case.SeverityId, severity);
        }

        if (queueFull)
        {
            return await RejectAsync(429, "pending_queue_full", keyId, request.RequestId, ct);
        }

        await _audit.AppendAsync(merged ? "request_merged" : "case_opened", keyId, @case.Id, request.RequestId, null,
            new Dictionary<string, string>
            {
                ["signals"] = string.Join(',', signals),
                ["target_kind"] = request.TargetKind,
                ["instance_hint"] = request.InstanceHint ?? string.Empty,
                ["source_ip"] = request.SourceIp ?? string.Empty,
                ["status"] = @case.Status.ToString(),
            }, ct);
        await PersistAsync(ct);

        // Sinal de runtime vem de um sensor externo e tem falso positivo (kubectl exec, SDK de nuvem): sozinho, sempre
        // espera um humano. Se depois chega evidência de workload para o mesmo caso, a execução automática vale para ela.
        if (opts.Approval == ResponderApprovalMode.Automatic && policy.AllowAutomatic && hasWorkloadEvidence &&
            (!merged || (wasRuntimeOnly && @case.Status == CaseStatus.PendingApproval)))
        {
            var auto = await ExecuteAsync(@case.Id, "automatic", ct);
            return auto with { StatusCode = 202, Code = "accepted_" + auto.Code };
        }

        if (merged)
        {
            return new ResponderResult(202, "merged", @case);
        }

        _notifier?.Notify("case_opened", @case);
        return new ResponderResult(202, "accepted", @case);
    }

    /// <summary>Aprova e executa um caso pendente.</summary>
    public Task<ResponderResult> ApproveAsync(string caseId, string approver, CancellationToken ct = default) =>
        ExecuteAsync(caseId, approver, ct);

    /// <summary>Recusa um caso pendente.</summary>
    public async Task<ResponderResult> RejectCaseAsync(string caseId, string approver, CancellationToken ct = default)
    {
        ContainmentCase? @case;
        lock (_casesLock)
        {
            if (!_cases.TryGetValue(caseId, out @case))
            {
                return new ResponderResult(404, "case_not_found");
            }

            if (@case.Status != CaseStatus.PendingApproval)
            {
                return new ResponderResult(409, "case_not_pending", @case);
            }

            @case.Status = CaseStatus.Rejected;
            @case.ApprovedBy = approver;
        }

        await _audit.AppendAsync("case_rejected", approver, caseId, ct: ct);
        await PersistAsync(ct);
        return new ResponderResult(200, "rejected", @case);
    }

    /// <summary>Desfaz um isolamento (humano), antes do TTL.</summary>
    public Task<ResponderResult> ReleaseAsync(string caseId, string who, CancellationToken ct = default) =>
        ReleaseCoreAsync(caseId, who, "manual", ct);

    /// <summary>Lista casos (opcionalmente filtrados por estado).</summary>
    public IReadOnlyList<ContainmentCase> List(CaseStatus? status = null)
    {
        lock (_casesLock)
        {
            return _cases.Values.Where(c => status is null || c.Status == status).OrderByDescending(c => c.CreatedAt).ToList();
        }
    }

    /// <summary>Busca um caso.</summary>
    public ContainmentCase? Get(string caseId)
    {
        lock (_casesLock)
        {
            return _cases.GetValueOrDefault(caseId);
        }
    }

    /// <summary>
    /// Autentica um aprovador pelo token (<c>Bearer</c>): compara o SHA-256 em tempo constante. Falhas são contadas por
    /// IP; acima do teto devolve <c>(null, true)</c> para que a API responda 429.
    /// </summary>
    public (string? Approver, bool RateLimited) AuthenticateApprover(string? authorizationHeader, string remoteIp)
    {
        var opts = _options.Value;
        var now = _time.GetUtcNow();
        if (_failedAuth.TryGetValue(remoteIp, out var failures))
        {
            lock (failures)
            {
                Prune(failures, now, TimeSpan.FromMinutes(1));
                if (failures.Count >= opts.FailedApproverAuthPerMinute)
                {
                    return (null, true);
                }
            }
        }

        string? match = null;
        if (authorizationHeader is not null && authorizationHeader.StartsWith("Bearer ", StringComparison.Ordinal))
        {
            var token = authorizationHeader[7..].Trim();
            if (token.Length is >= 16 and <= 512)
            {
                var presented = SHA256.HashData(Encoding.UTF8.GetBytes(token));
                foreach (var approver in opts.Approvers)
                {
                    if (approver.TokenSha256.Length == 64 &&
                        TryHex(approver.TokenSha256, out var expected) &&
                        CryptographicOperations.FixedTimeEquals(presented, expected) &&
                        !string.IsNullOrWhiteSpace(approver.Name))
                    {
                        match = approver.Name;
                    }
                }
            }
        }

        if (match is null)
        {
            var queue = _failedAuth.GetOrAdd(remoteIp, _ => new Queue<long>());
            lock (queue)
            {
                queue.Enqueue(now.UtcTicks);
            }
        }

        return (match, false);
    }

    /// <summary>Registra na auditoria uma tentativa de aprovador recusada.</summary>
    public Task AuditApproverDeniedAsync(string remoteIp, string path, bool rateLimited, CancellationToken ct = default) =>
        _audit.AppendAsync("approver_denied", remoteIp, reason: rateLimited ? "rate_limited" : "invalid_token",
            details: new Dictionary<string, string> { ["path"] = path.Length > 128 ? path[..128] : path }, ct: ct);

    /// <summary>Manutenção: expira pendentes e faz o rollback dos isolamentos vencidos. Chamado pelo laço de fundo.</summary>
    public async Task RunMaintenanceAsync(CancellationToken ct = default)
    {
        var opts = _options.Value;
        var now = _time.GetUtcNow();
        List<ContainmentCase> expired, due;
        lock (_casesLock)
        {
            expired = _cases.Values
                .Where(c => c.Status == CaseStatus.PendingApproval && now - c.CreatedAt >= TimeSpan.FromMinutes(opts.PendingApprovalMinutes))
                .ToList();
            foreach (var c in expired)
            {
                c.Status = CaseStatus.Expired;
            }

            due = _cases.Values
                .Where(c => c.Status is CaseStatus.Isolated or CaseStatus.DryRunPlanned && c.ReleaseAt is { } at && at <= now)
                .ToList();
        }

        foreach (var c in expired)
        {
            await _audit.AppendAsync("case_expired", "system", c.Id, ct: ct);
        }

        foreach (var c in due)
        {
            await ReleaseCoreAsync(c.Id, "system", "ttl", ct);
        }

        if (expired.Count > 0)
        {
            await PersistAsync(ct);
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        foreach (var (_, key) in _emitters.Values)
        {
            key.Dispose();
        }

        _execution.Dispose();
        _persist.Dispose();
    }

    private async Task<ResponderResult> ExecuteAsync(string caseId, string approver, CancellationToken ct)
    {
        var opts = _options.Value;
        await _execution.WaitAsync(ct);
        try
        {
            ContainmentCase? @case;
            lock (_casesLock)
            {
                @case = _cases.GetValueOrDefault(caseId);
            }

            if (@case is null)
            {
                return new ResponderResult(404, "case_not_found");
            }

            var now = _time.GetUtcNow();
            if (@case.Status != CaseStatus.PendingApproval)
            {
                return new ResponderResult(409, "case_not_pending", @case);
            }

            if (now - @case.CreatedAt >= TimeSpan.FromMinutes(opts.PendingApprovalMinutes))
            {
                @case.Status = CaseStatus.Expired;
                await _audit.AppendAsync("case_expired", "system", caseId, ct: ct);
                await PersistAsync(ct);
                return new ResponderResult(409, "case_expired", @case);
            }

            if (KillSwitchEngaged)
            {
                await _audit.AppendAsync("execution_blocked", approver, caseId, reason: "kill_switch", ct: ct);
                return new ResponderResult(503, "kill_switch", @case);
            }

            if (!_emitters.TryGetValue(@case.EmitterId, out var emitter) || !_adapters.TryGetValue(emitter.Policy.Platform, out var adapter))
            {
                return await RefuseAsync(@case, approver, "no_adapter_or_policy", ct);
            }

            var enforce = opts.ExecutionMode == ResponderExecutionMode.Enforce;
            if (enforce && IsolationsInLastHour(now) >= Math.Max(0, opts.MaxContainmentsPerHour))
            {
                await _audit.AppendAsync("execution_blocked", approver, caseId, reason: "rate_ceiling", ct: ct);
                return new ResponderResult(429, "rate_ceiling", @case);
            }

            IsolationPlan plan;
            try
            {
                plan = await adapter.PlanAsync(new IsolationTarget(emitter.Policy, @case.TargetKind, @case.InstanceHint, @case.SourceIp, @case.Id), ct);
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException or IOException)
            {
                _logger.LogError("[Responder] Falha ao planejar o caso {Case}: {Error}", caseId, ex.GetType().Name);
                return await RefuseAsync(@case, approver, "plan_failed", ct, CaseStatus.Failed);
            }

            @case.Plan = plan.Description;
            @case.ResolvedTarget = plan.ResolvedTarget;
            if (!plan.Allowed)
            {
                return await RefuseAsync(@case, approver, plan.RefusalReason ?? "refused", ct);
            }

            @case.RollbackState = plan.State;
            @case.ManualNextSteps = plan.ManualNextSteps.ToList();
            @case.ApprovedBy = approver;

            if (!enforce)
            {
                @case.Status = CaseStatus.DryRunPlanned;
                @case.ReleaseAt = now.AddMinutes(Math.Max(1, opts.ContainmentTtlMinutes));
                await _audit.AppendAsync("dry_run_planned", approver, caseId, reason: null,
                    details: new Dictionary<string, string> { ["target"] = plan.ResolvedTarget ?? string.Empty, ["plan"] = plan.Description }, ct: ct);
                await PersistAsync(ct);
                _notifier?.Notify("dry_run_planned", @case);
                return new ResponderResult(200, "dry_run_planned", @case);
            }

            AdapterResult result;
            try
            {
                result = await adapter.IsolateAsync(plan, ct);
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException or IOException)
            {
                result = new AdapterResult(false, ex.GetType().Name);
            }

            if (!result.Success)
            {
                @case.Status = CaseStatus.Failed;
                @case.Reason = result.Detail;
                await _audit.AppendAsync("isolation_failed", approver, caseId, reason: result.Detail, ct: ct);
                await PersistAsync(ct);
                _notifier?.Notify("isolation_failed", @case);
                return new ResponderResult(502, "isolation_failed", @case);
            }

            @case.Status = CaseStatus.Isolated;
            @case.IsolatedAt = now;
            @case.ReleaseAt = now.AddMinutes(Math.Max(1, opts.ContainmentTtlMinutes));
            await _audit.AppendAsync("isolated", approver, caseId, reason: null,
                details: new Dictionary<string, string>
                {
                    ["target"] = plan.ResolvedTarget ?? string.Empty,
                    ["plan"] = plan.Description,
                    ["adapter_detail"] = result.Detail,
                    ["release_at"] = @case.ReleaseAt.Value.ToString("O"),
                }, ct: ct);
            await PersistAsync(ct);
            _notifier?.Notify("isolated", @case);
            return new ResponderResult(200, "isolated", @case);
        }
        finally
        {
            _execution.Release();
        }
    }

    private async Task<ResponderResult> ReleaseCoreAsync(string caseId, string who, string why, CancellationToken ct)
    {
        await _execution.WaitAsync(ct);
        try
        {
            ContainmentCase? @case;
            lock (_casesLock)
            {
                @case = _cases.GetValueOrDefault(caseId);
            }

            if (@case is null)
            {
                return new ResponderResult(404, "case_not_found");
            }

            var now = _time.GetUtcNow();
            if (@case.Status == CaseStatus.DryRunPlanned)
            {
                @case.Status = CaseStatus.Released;
                @case.ReleasedAt = now;
                @case.Reason = "dry_run_" + why;
                await _audit.AppendAsync("dry_run_closed", who, caseId, reason: why, ct: ct);
                await PersistAsync(ct);
                return new ResponderResult(200, "dry_run_closed", @case);
            }

            if (@case.Status != CaseStatus.Isolated)
            {
                return new ResponderResult(409, "case_not_isolated", @case);
            }

            if (!_emitters.TryGetValue(@case.EmitterId, out var emitter) || !_adapters.TryGetValue(emitter.Policy.Platform, out var adapter))
            {
                return new ResponderResult(500, "no_adapter_or_policy", @case);
            }

            AdapterResult result;
            try
            {
                result = await adapter.ReleaseAsync(@case.RollbackState, ct);
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException or IOException)
            {
                result = new AdapterResult(false, ex.GetType().Name);
            }

            if (result.Drift)
            {
                @case.Status = CaseStatus.ReleaseSkippedDrift;
                @case.Reason = result.Detail;
                await _audit.AppendAsync("release_skipped_drift", who, caseId, reason: result.Detail, ct: ct);
                await PersistAsync(ct);
                _notifier?.Notify("release_skipped_drift", @case);
                return new ResponderResult(409, "release_skipped_drift", @case);
            }

            if (!result.Success)
            {
                // Mantém Isolated: a próxima manutenção tenta de novo.
                @case.Reason = result.Detail;
                await _audit.AppendAsync("release_failed", who, caseId, reason: result.Detail, ct: ct);
                return new ResponderResult(502, "release_failed", @case);
            }

            @case.Status = CaseStatus.Released;
            @case.ReleasedAt = now;
            @case.Reason = why;
            await _audit.AppendAsync("released", who, caseId, reason: why,
                details: new Dictionary<string, string> { ["adapter_detail"] = result.Detail }, ct: ct);
            await PersistAsync(ct);
            _notifier?.Notify("released", @case);
            return new ResponderResult(200, "released", @case);
        }
        finally
        {
            _execution.Release();
        }
    }

    private async Task<ResponderResult> RefuseAsync(ContainmentCase @case, string approver, string reason, CancellationToken ct, CaseStatus status = CaseStatus.Refused)
    {
        @case.Status = status;
        @case.Reason = reason;
        @case.ApprovedBy = approver;
        await _audit.AppendAsync(status == CaseStatus.Failed ? "plan_failed" : "execution_refused", approver, @case.Id, reason: reason,
            details: new Dictionary<string, string> { ["plan"] = @case.Plan ?? string.Empty }, ct: ct);
        await PersistAsync(ct);
        _notifier?.Notify("execution_refused", @case);
        return new ResponderResult(409, reason, @case);
    }

    private async Task<ResponderResult> RejectAsync(int status, string code, string actor, string? requestId, CancellationToken ct)
    {
        await _audit.AppendAsync("request_rejected", actor, requestId: requestId, reason: code, ct: ct);
        return new ResponderResult(status, code);
    }

    private int IsolationsInLastHour(DateTimeOffset now)
    {
        lock (_casesLock)
        {
            return _cases.Values.Count(c => c.IsolatedAt is { } at && now - at < TimeSpan.FromHours(1));
        }
    }

    private bool RememberNonce(string key, long expiresAt, long nowUnix)
    {
        if (_nonces.Count > 50_000)
        {
            foreach (var entry in _nonces)
            {
                if (entry.Value <= nowUnix)
                {
                    _nonces.TryRemove(entry.Key, out _);
                }
            }
        }

        // Um pedido vale até expires_at; depois disso a própria validade o recusa, então o nonce pode sair.
        return _nonces.TryAdd(key, expiresAt);
    }

    private static bool WithinRate(ConcurrentDictionary<string, Queue<long>> table, string key, int perMinute, DateTimeOffset now)
    {
        var queue = table.GetOrAdd(key, _ => new Queue<long>());
        lock (queue)
        {
            Prune(queue, now, TimeSpan.FromMinutes(1));
            if (queue.Count >= Math.Max(1, perMinute))
            {
                return false;
            }

            queue.Enqueue(now.UtcTicks);
            return true;
        }
    }

    private static void Prune(Queue<long> queue, DateTimeOffset now, TimeSpan window)
    {
        while (queue.Count > 0 && now.UtcTicks - queue.Peek() >= window.Ticks)
        {
            queue.Dequeue();
        }
    }

    private static bool IsPrivate(IPAddress ip) =>
        WorkloadEvidenceRules.IsInNetworks(ip, new[] { "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "127.0.0.0/8" });

    private static bool TryHex(string hex, out byte[] bytes)
    {
        try
        {
            bytes = Convert.FromHexString(hex);
            return bytes.Length == 32;
        }
        catch (FormatException)
        {
            bytes = Array.Empty<byte>();
            return false;
        }
    }

    private void LoadEmitters(ResponderOptions opts)
    {
        foreach (var policy in opts.Emitters)
        {
            if (string.IsNullOrWhiteSpace(policy.Id) || !Platforms.All.Contains(policy.Platform))
            {
                _logger.LogError("[Responder] Emissor ignorado: Id vazio ou plataforma desconhecida ({Platform}).", policy.Platform);
                continue;
            }

            try
            {
                var key = ContainmentSigning.ImportKey(policy.PublicKeyPem);
                if (!_emitters.TryAdd(policy.Id, (policy, key)))
                {
                    key.Dispose();
                    _logger.LogError("[Responder] Emissor '{Id}' duplicado: só o primeiro vale.", policy.Id);
                }
            }
            catch (Exception ex) when (ex is CryptographicException or ArgumentException)
            {
                _logger.LogError("[Responder] Emissor '{Id}' ignorado: chave pública inválida (esperado ECDSA P-256 em PEM).", policy.Id);
            }
        }
    }

    private static readonly JsonSerializerOptions StateJson = new() { WriteIndented = false };

    private void LoadState(ResponderOptions opts)
    {
        if (string.IsNullOrWhiteSpace(opts.StatePath) || !File.Exists(opts.StatePath))
        {
            return;
        }

        try
        {
            var cases = JsonSerializer.Deserialize<List<ContainmentCase>>(File.ReadAllText(opts.StatePath), StateJson) ?? new();
            foreach (var c in cases)
            {
                _cases[c.Id] = c;
            }

            var active = cases.Count(c => c.Status == CaseStatus.Isolated);
            if (active > 0)
            {
                _logger.LogWarning("[Responder] {Count} isolamento(s) ativo(s) recuperado(s) do instantâneo; o rollback por TTL continua.", active);
            }
        }
        catch (JsonException)
        {
            _logger.LogCritical("[Responder] Instantâneo de casos ilegível em {Path}: confira os isolamentos ativos pela auditoria.", opts.StatePath);
        }
    }

    private async Task PersistAsync(CancellationToken ct)
    {
        var path = _options.Value.StatePath;
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        string json;
        lock (_casesLock)
        {
            json = JsonSerializer.Serialize(_cases.Values.ToList(), StateJson);
        }

        var full = Path.GetFullPath(path);
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        var temp = full + ".tmp";
        await _persist.WaitAsync(ct);
        try
        {
            await File.WriteAllTextAsync(temp, json, ct);
            File.Move(temp, full, overwrite: true);
        }
        finally
        {
            _persist.Release();
        }
    }
}
