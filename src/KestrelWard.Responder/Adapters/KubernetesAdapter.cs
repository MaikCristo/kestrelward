namespace KestrelWard.Responder.Adapters;

using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;

/// <summary>
/// Adaptador Kubernetes (API REST, conta de serviço do pod do Responder). Isolar um pod = (1) garantir a NetworkPolicy
/// <i>deny-all</i> que seleciona o rótulo de quarentena e (2) trocar os rótulos do pod: entra o de quarentena e saem os
/// do seletor do escopo. Sem esses rótulos, o Service para de mandar tráfego e o ReplicaSet sobe um pod novo; o
/// suspeito continua vivo, sem rede, para perícia.
/// </summary>
/// <remarks>
/// A NetworkPolicy só vale se o CNI do cluster a aplicar (Calico, Cilium, GKE Dataplane V2...). Cordon do nó não é
/// feito: o raio de impacto é o nó inteiro; fica como passo manual.
/// </remarks>
public sealed partial class KubernetesAdapter : IWorkloadAdapter, IDisposable
{
    private const string ManagedByLabel = "app.kubernetes.io/managed-by";
    private const string ManagedByValue = "kestrelward-responder";
    private const string CaseAnnotation = "kestrelward.io/case-id";

    private readonly KubernetesAdapterOptions _options;
    private readonly HttpClient _http;
    private readonly ILogger<KubernetesAdapter> _logger;
    private readonly Uri? _base;

    /// <summary>Inicializa o adaptador com as credenciais do pod.</summary>
    public KubernetesAdapter(IOptions<ResponderOptions> options, ILogger<KubernetesAdapter> logger)
        : this(options, logger, handler: null)
    {
    }

    /// <summary>Construtor para testes, com transporte HTTP próprio.</summary>
    public KubernetesAdapter(IOptions<ResponderOptions> options, ILogger<KubernetesAdapter> logger, HttpMessageHandler? handler)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options.Value.Kubernetes;
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _http = handler is null ? new HttpClient(CreateClusterHandler(_options)) : new HttpClient(handler, disposeHandler: false);
        _http.Timeout = TimeSpan.FromSeconds(20);

        var baseUrl = _options.ApiBaseUrl;
        if (string.IsNullOrWhiteSpace(baseUrl))
        {
            var host = Environment.GetEnvironmentVariable("KUBERNETES_SERVICE_HOST");
            var port = Environment.GetEnvironmentVariable("KUBERNETES_SERVICE_PORT") ?? "443";
            baseUrl = string.IsNullOrEmpty(host) ? null : $"https://{(host.Contains(':') ? $"[{host}]" : host)}:{port}";
        }

        _base = baseUrl is null ? null : new Uri(baseUrl.TrimEnd('/') + "/");
    }

    /// <inheritdoc />
    public string Platform => Platforms.Kubernetes;

    /// <inheritdoc />
    public async Task<IsolationPlan> PlanAsync(IsolationTarget target, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(target);
        if (_base is null)
        {
            return IsolationPlan.Refuse("target_unavailable", "API do Kubernetes não configurada (fora do cluster e sem ApiBaseUrl).");
        }

        var ns = target.Policy.Namespace;
        if (ns is null || !NamespaceName().IsMatch(ns) || !TryParseSelector(target.Policy.Selector, out var selector))
        {
            return IsolationPlan.Refuse("invalid_policy", "Política sem Namespace/Selector válidos (ex.: app=verb).");
        }

        var selectorQuery = Uri.EscapeDataString(string.Join(',', selector.Select(kv => $"{kv.Key}={kv.Value}")));
        JsonObject? pod;
        if (target.TargetKind == "self")
        {
            if (target.InstanceHint is null || !PodName().IsMatch(target.InstanceHint))
            {
                return IsolationPlan.Refuse("invalid_instance_hint", "O pedido não trouxe um nome de pod válido (HOSTNAME).");
            }

            pod = await GetAsync($"api/v1/namespaces/{ns}/pods/{target.InstanceHint}", ct);
            if (pod is null || !Matches(pod, selector))
            {
                return IsolationPlan.Refuse("instance_not_in_scope", $"O pod '{target.InstanceHint}' não existe em '{ns}' ou não casa com o seletor.");
            }
        }
        else
        {
            if (!target.Policy.AllowSourceIpTargets || target.SourceIp is null || !IPAddress.TryParse(target.SourceIp, out _))
            {
                return IsolationPlan.Refuse("out_of_scope", "A política não permite apontar workloads por IP.");
            }

            var list = await GetAsync(
                $"api/v1/namespaces/{ns}/pods?labelSelector={selectorQuery}&fieldSelector={Uri.EscapeDataString("status.podIP=" + target.SourceIp)}", ct);
            var items = (list?["items"] as JsonArray)?.OfType<JsonObject>().ToList() ?? new();
            if (items.Count != 1)
            {
                return IsolationPlan.Refuse("instance_not_in_scope",
                    $"Nenhum pod (ou mais de um) com IP {target.SourceIp} dentro do escopo '{ns}'/{target.Policy.Selector}.");
            }

            pod = items[0];
        }

        var podName = pod["metadata"]?["name"]?.GetValue<string>() ?? string.Empty;
        var labels = pod["metadata"]?["labels"] as JsonObject;
        if (labels?[_options.QuarantineLabel]?.GetValue<string>() == "true")
        {
            return IsolationPlan.Refuse("already_isolated", $"O pod '{podName}' já está em quarentena.");
        }

        var all = await GetAsync($"api/v1/namespaces/{ns}/pods?labelSelector={selectorQuery}", ct);
        var healthy = (all?["items"] as JsonArray)?.OfType<JsonObject>()
            .Count(p => p["metadata"]?["name"]?.GetValue<string>() != podName && IsReady(p) &&
                        (p["metadata"]?["labels"] as JsonObject)?[_options.QuarantineLabel] is null) ?? 0;
        var minHealthy = Math.Max(1, target.Policy.MinHealthyRemaining);
        if (healthy < minHealthy)
        {
            return IsolationPlan.Refuse("last_healthy_replica",
                $"Isolar '{podName}' deixaria {healthy} pod(s) pronto(s) no escopo; o mínimo é {minHealthy}.");
        }

        var detached = selector.ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.Ordinal);
        return new IsolationPlan
        {
            Allowed = true,
            ResolvedTarget = $"{ns}/{podName}",
            Description = $"Aplicar a NetworkPolicy deny-all '{_options.NetworkPolicyName}' e tirar o pod '{ns}/{podName}' do Service/ReplicaSet " +
                          $"(remove {string.Join(", ", detached.Keys)}; adiciona {_options.QuarantineLabel}=true). Restam {healthy} pod(s) pronto(s).",
            State = new Dictionary<string, string>
            {
                ["namespace"] = ns,
                ["pod"] = podName,
                ["detached_labels"] = JsonSerializer.Serialize(detached),
                ["case_id"] = target.CaseId,
            },
            ManualNextSteps = new[]
            {
                $"Coletar evidências do pod em quarentena (kubectl logs, kubectl debug, snapshot do volume) antes de apagá-lo.",
                "Rotacionar os Secrets montados no pod e as credenciais da ServiceAccount dele.",
                "Avaliar o cordon do nó se houver sinal de fuga de contêiner (o Responder não faz cordon: o raio é o nó inteiro).",
                "Encerrar o pod depois da perícia; o ReplicaSet já subiu um substituto.",
            },
        };
    }

    /// <inheritdoc />
    public async Task<AdapterResult> IsolateAsync(IsolationPlan plan, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(plan);
        var ns = plan.State["namespace"];
        var pod = plan.State["pod"];

        var policyResult = await EnsureNetworkPolicyAsync(ns, ct);
        if (!policyResult.Success)
        {
            return policyResult;
        }

        var detached = JsonSerializer.Deserialize<Dictionary<string, string>>(plan.State["detached_labels"])!;
        var labels = new JsonObject { [_options.QuarantineLabel] = "true" };
        foreach (var key in detached.Keys)
        {
            labels[key] = null;
        }

        var patch = new JsonObject
        {
            ["metadata"] = new JsonObject
            {
                ["labels"] = labels,
                ["annotations"] = new JsonObject { [CaseAnnotation] = plan.State["case_id"] },
            },
        };

        return await MergePatchAsync($"api/v1/namespaces/{ns}/pods/{pod}", patch, ct);
    }

    /// <inheritdoc />
    public async Task<AdapterResult> ReleaseAsync(IReadOnlyDictionary<string, string> state, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(state);
        var ns = state["namespace"];
        var podName = state["pod"];
        var pod = await GetAsync($"api/v1/namespaces/{ns}/pods/{podName}", ct);
        if (pod is null)
        {
            return new AdapterResult(true, "pod_gone");
        }

        var labels = pod["metadata"]?["labels"] as JsonObject;
        var detached = JsonSerializer.Deserialize<Dictionary<string, string>>(state["detached_labels"])!;
        if (labels?[_options.QuarantineLabel]?.GetValue<string>() != "true" || detached.Keys.Any(k => labels?[k] is not null))
        {
            return new AdapterResult(false, "labels_changed_since_isolation", Drift: true);
        }

        var restore = new JsonObject { [_options.QuarantineLabel] = null };
        foreach (var (key, value) in detached)
        {
            restore[key] = value;
        }

        return await MergePatchAsync($"api/v1/namespaces/{ns}/pods/{podName}", new JsonObject
        {
            ["metadata"] = new JsonObject
            {
                ["labels"] = restore,
                ["annotations"] = new JsonObject { [CaseAnnotation] = null },
            },
        }, ct);
    }

    /// <inheritdoc />
    public void Dispose() => _http.Dispose();

    private async Task<AdapterResult> EnsureNetworkPolicyAsync(string ns, CancellationToken ct)
    {
        var path = $"apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies";
        var existing = await GetAsync($"{path}/{_options.NetworkPolicyName}", ct);
        if (existing is not null)
        {
            var managedBy = (existing["metadata"]?["labels"] as JsonObject)?[ManagedByLabel]?.GetValue<string>();
            return managedBy == ManagedByValue
                ? new AdapterResult(true, "network_policy_present")
                : new AdapterResult(false, "network_policy_name_conflict");
        }

        var body = new JsonObject
        {
            ["apiVersion"] = "networking.k8s.io/v1",
            ["kind"] = "NetworkPolicy",
            ["metadata"] = new JsonObject
            {
                ["name"] = _options.NetworkPolicyName,
                ["labels"] = new JsonObject { [ManagedByLabel] = ManagedByValue },
            },
            ["spec"] = new JsonObject
            {
                ["podSelector"] = new JsonObject { ["matchLabels"] = new JsonObject { [_options.QuarantineLabel] = "true" } },
                // Sem regras de ingress/egress: nega tudo nos dois sentidos.
                ["policyTypes"] = new JsonArray("Ingress", "Egress"),
            },
        };

        using var request = await CreateRequestAsync(HttpMethod.Post, path, ct);
        request.Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");
        using var response = await _http.SendAsync(request, ct);
        return response.IsSuccessStatusCode || response.StatusCode == HttpStatusCode.Conflict
            ? new AdapterResult(true, "network_policy_created")
            : new AdapterResult(false, $"network_policy_http_{(int)response.StatusCode}");
    }

    private async Task<AdapterResult> MergePatchAsync(string path, JsonObject patch, CancellationToken ct)
    {
        using var request = await CreateRequestAsync(HttpMethod.Patch, path, ct);
        request.Content = new StringContent(patch.ToJsonString(), Encoding.UTF8);
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/merge-patch+json");
        using var response = await _http.SendAsync(request, ct);
        if (!response.IsSuccessStatusCode)
        {
            _logger.LogError("[Responder][K8s] PATCH {Path} respondeu {Status}.", path, (int)response.StatusCode);
            return new AdapterResult(false, $"http_{(int)response.StatusCode}");
        }

        return new AdapterResult(true, "patched");
    }

    private async Task<JsonObject?> GetAsync(string path, CancellationToken ct)
    {
        using var request = await CreateRequestAsync(HttpMethod.Get, path, ct);
        using var response = await _http.SendAsync(request, ct);
        if (!response.IsSuccessStatusCode)
        {
            return null;
        }

        return await response.Content.ReadFromJsonAsync<JsonObject>(cancellationToken: ct);
    }

    private async Task<HttpRequestMessage> CreateRequestAsync(HttpMethod method, string path, CancellationToken ct)
    {
        var request = new HttpRequestMessage(method, new Uri(_base!, path));
        if (File.Exists(_options.TokenPath))
        {
            var token = (await File.ReadAllTextAsync(_options.TokenPath, ct)).Trim();
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        return request;
    }

    private static bool Matches(JsonObject pod, IReadOnlyDictionary<string, string> selector)
    {
        var labels = pod["metadata"]?["labels"] as JsonObject;
        return labels is not null && selector.All(kv => labels[kv.Key]?.GetValue<string>() == kv.Value);
    }

    private static bool IsReady(JsonObject pod)
    {
        if (pod["status"]?["phase"]?.GetValue<string>() != "Running")
        {
            return false;
        }

        return (pod["status"]?["conditions"] as JsonArray)?.OfType<JsonObject>()
            .Any(c => c["type"]?.GetValue<string>() == "Ready" && c["status"]?.GetValue<string>() == "True") ?? false;
    }

    /// <summary>Lê um seletor de igualdade (<c>k=v,k2=v2</c>) com chaves e valores válidos no Kubernetes.</summary>
    internal static bool TryParseSelector(string? text, out Dictionary<string, string> selector)
    {
        selector = new Dictionary<string, string>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        foreach (var part in text.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = part.IndexOf('=');
            if (eq <= 0 || part.Contains("!=", StringComparison.Ordinal) || part.Contains("==", StringComparison.Ordinal))
            {
                return false;
            }

            var key = part[..eq];
            var value = part[(eq + 1)..];
            if (!LabelKey().IsMatch(key) || !LabelValue().IsMatch(value) || value.Length == 0 || !selector.TryAdd(key, value))
            {
                return false;
            }
        }

        return selector.Count > 0;
    }

    private static HttpMessageHandler CreateClusterHandler(KubernetesAdapterOptions options)
    {
        var handler = new HttpClientHandler();
        if (File.Exists(options.CaPath))
        {
            // Só certificados, sem chave privada (CreateFromPemFile exigiria uma); pode ser um bundle em rotação de CA.
            var ca = new X509Certificate2Collection();
            ca.ImportFromPemFile(options.CaPath);
            handler.ServerCertificateCustomValidationCallback = (_, cert, _, errors) =>
            {
                if (cert is null)
                {
                    return false;
                }

                if (errors == System.Net.Security.SslPolicyErrors.None)
                {
                    return true;
                }

                using var chain = new X509Chain();
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                chain.ChainPolicy.CustomTrustStore.AddRange(ca);
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                return chain.Build(cert) &&
                       (errors & ~System.Net.Security.SslPolicyErrors.RemoteCertificateChainErrors) == System.Net.Security.SslPolicyErrors.None;
            };
        }

        return handler;
    }

    [GeneratedRegex("^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")]
    private static partial Regex NamespaceName();

    [GeneratedRegex("^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")]
    private static partial Regex PodName();

    [GeneratedRegex("^([a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?/)?[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$")]
    private static partial Regex LabelKey();

    [GeneratedRegex("^([A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?)?$")]
    private static partial Regex LabelValue();
}
