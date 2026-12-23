namespace KestrelWard.Responder.Adapters;

using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;

/// <summary>
/// Adaptador Cloud Run (API Admin v2). Isolar uma revisão = tirá-la do tráfego: a fatia dela vai para outra revisão que
/// já serve (ou para <see cref="EmitterPolicy.FallbackRevision"/>), e as tags que a deixariam acessível por URL própria
/// são removidas. O resto do serviço é reenviado exatamente como lido (com o <c>etag</c>, para não sobrescrever uma
/// mudança concorrente).
/// </summary>
/// <remarks>
/// O Cloud Run não tem "pausar": sem tráfego, a instância suspeita é desligada pela plataforma e a memória se perde. A
/// perícia fica com os logs e com a imagem (digest imutável) da revisão. Revogar IAM e rotacionar segredos têm raio de
/// impacto alto e ficam como passos manuais recomendados no caso.
/// </remarks>
public sealed partial class CloudRunAdapter : IWorkloadAdapter, IDisposable
{
    private const string RevisionType = "TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION";
    private const string LatestType = "TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST";
    private const string MetadataTokenUrl = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token";

    private readonly CloudRunAdapterOptions _options;
    private readonly HttpClient _http;
    private readonly ILogger<CloudRunAdapter> _logger;
    private readonly Uri _base;
    private string? _cachedToken;
    private DateTimeOffset _tokenExpiry;

    /// <summary>Inicializa o adaptador.</summary>
    public CloudRunAdapter(IOptions<ResponderOptions> options, ILogger<CloudRunAdapter> logger)
        : this(options, logger, handler: null)
    {
    }

    /// <summary>Construtor para testes, com transporte HTTP próprio.</summary>
    public CloudRunAdapter(IOptions<ResponderOptions> options, ILogger<CloudRunAdapter> logger, HttpMessageHandler? handler)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options.Value.CloudRun;
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _http = handler is null ? new HttpClient() : new HttpClient(handler, disposeHandler: false);
        _http.Timeout = TimeSpan.FromSeconds(20);
        _base = new Uri(_options.ApiBaseUrl.TrimEnd('/') + "/");
    }

    /// <inheritdoc />
    public string Platform => Platforms.CloudRun;

    /// <inheritdoc />
    public async Task<IsolationPlan> PlanAsync(IsolationTarget target, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(target);
        if (target.TargetKind != "self")
        {
            return IsolationPlan.Refuse("unsupported_target_kind",
                "Cloud Run não identifica a instância dona de um IP interno (o egress é compartilhado). Trate como alerta e investigue manualmente.");
        }

        var service = target.Policy.Service;
        if (service is null || !ServiceName().IsMatch(service))
        {
            return IsolationPlan.Refuse("invalid_policy", "Política sem Service válido (projects/P/locations/R/services/S).");
        }

        var suspect = target.InstanceHint;
        if (suspect is null || !RevisionName().IsMatch(suspect))
        {
            return IsolationPlan.Refuse("invalid_instance_hint", "O pedido não trouxe uma revisão válida (K_REVISION).");
        }

        var svc = await GetServiceAsync(service, ct);
        if (svc is null)
        {
            return IsolationPlan.Refuse("target_unavailable", "Serviço não encontrado ou API indisponível.");
        }

        if (!await RevisionExistsAsync(service, suspect, ct))
        {
            return IsolationPlan.Refuse("instance_not_in_scope", $"A revisão '{suspect}' não pertence a {service}.");
        }

        var latest = LastSegment(svc["latestReadyRevision"]?.GetValue<string>());
        var entries = Expand(svc["traffic"] as JsonArray, latest);
        var suspectShare = entries.Where(e => e.Revision == suspect).Sum(e => e.Percent);
        if (suspectShare == 0)
        {
            return IsolationPlan.Refuse("not_serving", $"A revisão '{suspect}' já não recebe tráfego.");
        }

        var serving = entries.Where(e => e.Revision != suspect && e.Percent > 0)
            .GroupBy(e => e.Revision)
            .Select(g => (Revision: g.Key, Percent: g.Sum(e => e.Percent)))
            .OrderByDescending(e => e.Percent)
            .ToList();

        var minHealthy = Math.Max(1, target.Policy.MinHealthyRemaining);
        if (serving.Count < minHealthy)
        {
            var fallback = target.Policy.FallbackRevision;
            if (string.IsNullOrEmpty(fallback) || fallback == suspect || !RevisionName().IsMatch(fallback) ||
                serving.Any(s => s.Revision == fallback) || !await RevisionExistsAsync(service, fallback, ct))
            {
                return IsolationPlan.Refuse("last_healthy_revision",
                    $"Tirar '{suspect}' do tráfego deixaria menos de {minHealthy} revisão saudável servindo, e não há FallbackRevision válida.");
            }

            serving.Add((fallback, 0));
            if (serving.Count < minHealthy)
            {
                return IsolationPlan.Refuse("last_healthy_revision", "Revisões saudáveis insuficientes mesmo com a FallbackRevision.");
            }
        }

        // A fatia da suspeita vai para a revisão saudável que já recebe mais tráfego.
        var receiver = serving[0];
        serving[0] = (receiver.Revision, receiver.Percent + suspectShare);

        // Tags de revisões que não são a suspeita continuam (URLs de teste do time); as da suspeita saem, para que ela
        // não continue acessível por uma URL própria.
        var tags = entries.Where(e => e.Tag is not null && e.Revision != suspect)
            .GroupBy(e => e.Revision)
            .ToDictionary(g => g.Key, g => new Queue<string>(g.Select(e => e.Tag!).Distinct(StringComparer.Ordinal)), StringComparer.Ordinal);

        var applied = new JsonArray();
        foreach (var (revision, percent) in serving)
        {
            var entry = new JsonObject { ["type"] = RevisionType, ["revision"] = revision, ["percent"] = percent };
            if (tags.TryGetValue(revision, out var queue) && queue.Count > 0)
            {
                entry["tag"] = queue.Dequeue();
            }

            applied.Add(entry);
        }

        foreach (var (revision, queue) in tags)
        {
            while (queue.Count > 0)
            {
                applied.Add(new JsonObject { ["type"] = RevisionType, ["revision"] = revision, ["percent"] = 0, ["tag"] = queue.Dequeue() });
            }
        }

        return new IsolationPlan
        {
            Allowed = true,
            ResolvedTarget = $"{service}/revisions/{suspect}",
            Description = $"Tirar a revisão '{suspect}' do tráfego ({suspectShare}%) e mover a fatia para '{receiver.Revision}'.",
            State = new Dictionary<string, string>
            {
                ["service"] = service,
                ["revision"] = suspect,
                ["original_traffic"] = (svc["traffic"] ?? new JsonArray()).ToJsonString(),
                ["applied_traffic"] = applied.ToJsonString(),
            },
            ManualNextSteps = new[]
            {
                $"Revogar ou rotacionar as credenciais da conta de serviço usada pela revisão '{suspect}' (IAM). O Responder não mexe em IAM sozinho.",
                "Rotacionar os segredos do Secret Manager montados na revisão (senha do banco, chaves de API).",
                "Exportar os logs da revisão para um bucket de perícia antes que a retenção os apague.",
                "Reimplantar a partir de uma imagem conferida; o digest da revisão suspeita fica preservado para análise.",
            },
        };
    }

    /// <inheritdoc />
    public async Task<AdapterResult> IsolateAsync(IsolationPlan plan, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(plan);
        var service = plan.State["service"];
        var svc = await GetServiceAsync(service, ct);
        if (svc is null)
        {
            return new AdapterResult(false, "target_unavailable");
        }

        if (Canonical(svc["traffic"] as JsonArray) != Canonical(JsonNode.Parse(plan.State["original_traffic"]) as JsonArray))
        {
            return new AdapterResult(false, "traffic_changed_since_plan");
        }

        return await PatchTrafficAsync(service, svc, JsonNode.Parse(plan.State["applied_traffic"])!.AsArray(), ct);
    }

    /// <inheritdoc />
    public async Task<AdapterResult> ReleaseAsync(IReadOnlyDictionary<string, string> state, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(state);
        var service = state["service"];
        var svc = await GetServiceAsync(service, ct);
        if (svc is null)
        {
            return new AdapterResult(false, "target_unavailable");
        }

        if (Canonical(svc["traffic"] as JsonArray) != Canonical(JsonNode.Parse(state["applied_traffic"]) as JsonArray))
        {
            return new AdapterResult(false, "traffic_changed_since_isolation", Drift: true);
        }

        return await PatchTrafficAsync(service, svc, JsonNode.Parse(state["original_traffic"])!.AsArray(), ct);
    }

    /// <inheritdoc />
    public void Dispose() => _http.Dispose();

    private async Task<AdapterResult> PatchTrafficAsync(string service, JsonObject svc, JsonArray traffic, CancellationToken ct)
    {
        svc["traffic"] = traffic.DeepClone();
        using var request = new HttpRequestMessage(HttpMethod.Patch, new Uri(_base, "v2/" + service))
        {
            Content = new StringContent(svc.ToJsonString(), Encoding.UTF8, "application/json"),
        };
        await AuthorizeAsync(request, ct);
        using var response = await _http.SendAsync(request, ct);
        if (!response.IsSuccessStatusCode)
        {
            _logger.LogError("[Responder][CloudRun] PATCH {Service} respondeu {Status}.", service, (int)response.StatusCode);
            return new AdapterResult(false, $"http_{(int)response.StatusCode}");
        }

        var operation = string.Empty;
        try
        {
            var body = await response.Content.ReadFromJsonAsync<JsonObject>(cancellationToken: ct);
            operation = body?["name"]?.GetValue<string>() ?? string.Empty;
        }
        catch (JsonException)
        {
            // corpo opcional
        }

        return new AdapterResult(true, string.IsNullOrEmpty(operation) ? "patched" : "operation=" + operation);
    }

    private async Task<JsonObject?> GetServiceAsync(string service, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, "v2/" + service));
        await AuthorizeAsync(request, ct);
        using var response = await _http.SendAsync(request, ct);
        if (!response.IsSuccessStatusCode)
        {
            _logger.LogWarning("[Responder][CloudRun] GET {Service} respondeu {Status}.", service, (int)response.StatusCode);
            return null;
        }

        return await response.Content.ReadFromJsonAsync<JsonObject>(cancellationToken: ct);
    }

    private async Task<bool> RevisionExistsAsync(string service, string revision, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, $"v2/{service}/revisions/{revision}"));
        await AuthorizeAsync(request, ct);
        using var response = await _http.SendAsync(request, ct);
        return response.StatusCode == HttpStatusCode.OK;
    }

    private async Task AuthorizeAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var token = await GetTokenAsync(ct);
        if (token is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }
    }

    private async Task<string?> GetTokenAsync(CancellationToken ct)
    {
        if (!string.IsNullOrEmpty(_options.AccessToken))
        {
            return _options.AccessToken;
        }

        if (!_options.UseMetadataServer || _base.IsLoopback)
        {
            return null;
        }

        if (_cachedToken is not null && DateTimeOffset.UtcNow < _tokenExpiry)
        {
            return _cachedToken;
        }

        using var request = new HttpRequestMessage(HttpMethod.Get, MetadataTokenUrl);
        request.Headers.Add("Metadata-Flavor", "Google");
        using var response = await _http.SendAsync(request, ct);
        response.EnsureSuccessStatusCode();
        using var doc = await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync(ct), cancellationToken: ct);
        _cachedToken = doc.RootElement.GetProperty("access_token").GetString();
        var expiresIn = doc.RootElement.TryGetProperty("expires_in", out var e) ? e.GetInt32() : 300;
        _tokenExpiry = DateTimeOffset.UtcNow.AddSeconds(Math.Max(30, expiresIn - 60));
        return _cachedToken;
    }

    private sealed record TrafficEntry(string Revision, int Percent, string? Tag);

    private static List<TrafficEntry> Expand(JsonArray? traffic, string? latestReady)
    {
        var result = new List<TrafficEntry>();
        if (traffic is null)
        {
            return result;
        }

        foreach (var node in traffic.OfType<JsonObject>())
        {
            var type = node["type"]?.GetValue<string>();
            var revision = type == LatestType ? latestReady : node["revision"]?.GetValue<string>();
            if (string.IsNullOrEmpty(revision))
            {
                continue;
            }

            var percent = node["percent"]?.GetValue<int>() ?? 0;
            result.Add(new TrafficEntry(LastSegment(revision)!, percent, node["tag"]?.GetValue<string>()));
        }

        return result;
    }

    /// <summary>Forma canônica do tráfego, para comparar o que está na plataforma com o que o Responder deixou.</summary>
    private static string Canonical(JsonArray? traffic)
    {
        if (traffic is null)
        {
            return string.Empty;
        }

        return string.Join(';', traffic.OfType<JsonObject>()
            .Select(n => string.Join(',',
                n["type"]?.GetValue<string>() ?? RevisionType,
                LastSegment(n["revision"]?.GetValue<string>()) ?? string.Empty,
                n["percent"]?.GetValue<int>() ?? 0,
                n["tag"]?.GetValue<string>() ?? string.Empty))
            .OrderBy(s => s, StringComparer.Ordinal));
    }

    private static string? LastSegment(string? name) =>
        string.IsNullOrEmpty(name) ? null : name[(name.LastIndexOf('/') + 1)..];

    [GeneratedRegex("^projects/[a-z0-9-]{1,63}/locations/[a-z0-9-]{1,63}/services/[a-z0-9-]{1,63}$")]
    private static partial Regex ServiceName();

    [GeneratedRegex("^[a-z0-9][a-z0-9-]{0,62}$")]
    private static partial Regex RevisionName();
}
