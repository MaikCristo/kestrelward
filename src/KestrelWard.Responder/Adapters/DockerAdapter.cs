namespace KestrelWard.Responder.Adapters;

using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;

/// <summary>
/// Adaptador Docker (Engine API). Isolar um contêiner = desconectá-lo de todas as redes e depois <c>pause</c>: o
/// processo congela com a memória intacta, para perícia (ao contrário de <c>kill</c>/<c>stop</c>).
/// </summary>
/// <remarks>
/// Acesso ao socket do Docker equivale a root no host. Rode o Responder fora dos contêineres protegidos e, se possível,
/// atrás de um proxy de socket que libere só <c>inspect</c>, <c>pause</c>/<c>unpause</c> e <c>network connect/disconnect</c>.
/// </remarks>
public sealed partial class DockerAdapter : IWorkloadAdapter, IDisposable
{
    private readonly HttpClient _http;
    private readonly ILogger<DockerAdapter> _logger;

    /// <summary>Inicializa o adaptador no endpoint configurado.</summary>
    public DockerAdapter(IOptions<ResponderOptions> options, ILogger<DockerAdapter> logger)
        : this(options, logger, handler: null)
    {
    }

    /// <summary>Construtor para testes, com transporte HTTP próprio.</summary>
    public DockerAdapter(IOptions<ResponderOptions> options, ILogger<DockerAdapter> logger, HttpMessageHandler? handler)
    {
        ArgumentNullException.ThrowIfNull(options);
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        var endpoint = options.Value.Docker.Endpoint;
        var (transport, baseAddress) = handler is null ? CreateTransport(endpoint) : (handler, new Uri("http://docker/"));
        _http = new HttpClient(transport, disposeHandler: handler is null) { BaseAddress = baseAddress, Timeout = TimeSpan.FromSeconds(20) };
    }

    /// <inheritdoc />
    public string Platform => Platforms.Docker;

    /// <inheritdoc />
    public async Task<IsolationPlan> PlanAsync(IsolationTarget target, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(target);
        var prefix = target.Policy.ContainerNamePrefix;
        if (string.IsNullOrWhiteSpace(prefix) || !NamePrefix().IsMatch(prefix))
        {
            return IsolationPlan.Refuse("invalid_policy", "Política sem ContainerNamePrefix válido.");
        }

        var running = await ListRunningAsync(ct);
        if (running is null)
        {
            return IsolationPlan.Refuse("target_unavailable", "API do Docker indisponível.");
        }

        var inScope = running.Where(c => NameOf(c).StartsWith(prefix, StringComparison.Ordinal)).ToList();
        JsonObject? container;
        if (target.TargetKind == "self")
        {
            var hint = target.InstanceHint;
            if (hint is null || !ContainerRef().IsMatch(hint))
            {
                return IsolationPlan.Refuse("invalid_instance_hint", "O pedido não trouxe um id/nome de contêiner válido (HOSTNAME).");
            }

            container = inScope.FirstOrDefault(c =>
                (c["Id"]?.GetValue<string>() ?? string.Empty).StartsWith(hint, StringComparison.Ordinal) && hint.Length >= 12 ||
                NameOf(c) == hint);
        }
        else
        {
            if (!target.Policy.AllowSourceIpTargets || target.SourceIp is null || !IPAddress.TryParse(target.SourceIp, out _))
            {
                return IsolationPlan.Refuse("out_of_scope", "A política não permite apontar workloads por IP.");
            }

            var matches = inScope.Where(c => IpsOf(c).Contains(target.SourceIp, StringComparer.Ordinal)).ToList();
            container = matches.Count == 1 ? matches[0] : null;
        }

        if (container is null)
        {
            return IsolationPlan.Refuse("instance_not_in_scope", $"Nenhum contêiner em execução com prefixo '{prefix}' corresponde ao alvo.");
        }

        var id = container["Id"]!.GetValue<string>();
        if (container["State"]?.GetValue<string>() == "paused")
        {
            return IsolationPlan.Refuse("already_isolated", $"O contêiner '{NameOf(container)}' já está pausado.");
        }

        var healthy = inScope.Count(c => c["Id"]?.GetValue<string>() != id && c["State"]?.GetValue<string>() == "running");
        var minHealthy = Math.Max(1, target.Policy.MinHealthyRemaining);
        if (healthy < minHealthy)
        {
            return IsolationPlan.Refuse("last_healthy_replica",
                $"Isolar '{NameOf(container)}' deixaria {healthy} contêiner(es) saudável(is) com prefixo '{prefix}'; o mínimo é {minHealthy}.");
        }

        var networks = (container["NetworkSettings"]?["Networks"] as JsonObject)?.Select(n => n.Key).ToList() ?? new List<string>();
        return new IsolationPlan
        {
            Allowed = true,
            ResolvedTarget = $"{NameOf(container)} ({id[..12]})",
            Description = $"Desconectar '{NameOf(container)}' de {networks.Count} rede(s) ({string.Join(", ", networks)}) e pausá-lo " +
                          $"(memória preservada). Restam {healthy} contêiner(es) saudável(is).",
            State = new Dictionary<string, string>
            {
                ["container_id"] = id,
                ["networks"] = JsonSerializer.Serialize(networks),
            },
            ManualNextSteps = new[]
            {
                "Coletar evidências com o contêiner pausado (docker export, docker inspect, dump de memória com a ferramenta de perícia do time).",
                "Rotacionar os segredos montados no contêiner (variáveis de ambiente, volumes de credenciais).",
                "Recriar o contêiner a partir de uma imagem conferida; não despausar o suspeito na rede de produção.",
            },
        };
    }

    /// <inheritdoc />
    public async Task<AdapterResult> IsolateAsync(IsolationPlan plan, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(plan);
        var id = plan.State["container_id"];
        var networks = JsonSerializer.Deserialize<List<string>>(plan.State["networks"])!;
        foreach (var network in networks)
        {
            var result = await PostAsync($"networks/{Uri.EscapeDataString(network)}/disconnect",
                new JsonObject { ["Container"] = id, ["Force"] = true }, ct);
            if (!result.Success)
            {
                return result with { Detail = $"disconnect_{network}_{result.Detail}" };
            }
        }

        var paused = await PostAsync($"containers/{id}/pause", null, ct);
        return paused.Success ? new AdapterResult(true, $"disconnected={networks.Count};paused") : paused with { Detail = "pause_" + paused.Detail };
    }

    /// <inheritdoc />
    public async Task<AdapterResult> ReleaseAsync(IReadOnlyDictionary<string, string> state, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(state);
        var id = state["container_id"];
        var inspect = await GetAsync($"containers/{id}/json", ct);
        if (inspect is null)
        {
            return new AdapterResult(true, "container_gone");
        }

        if (inspect["State"]?["Paused"]?.GetValue<bool>() != true)
        {
            return new AdapterResult(false, "container_changed_since_isolation", Drift: true);
        }

        var networks = JsonSerializer.Deserialize<List<string>>(state["networks"])!;
        var unpaused = await PostAsync($"containers/{id}/unpause", null, ct);
        if (!unpaused.Success)
        {
            return unpaused with { Detail = "unpause_" + unpaused.Detail };
        }

        foreach (var network in networks)
        {
            var result = await PostAsync($"networks/{Uri.EscapeDataString(network)}/connect", new JsonObject { ["Container"] = id }, ct);
            if (!result.Success)
            {
                return result with { Detail = $"connect_{network}_{result.Detail}" };
            }
        }

        return new AdapterResult(true, $"unpaused;reconnected={networks.Count}");
    }

    /// <inheritdoc />
    public void Dispose() => _http.Dispose();

    private async Task<List<JsonObject>?> ListRunningAsync(CancellationToken ct)
    {
        // all=true inclui os pausados (para recusar isolar duas vezes); o estado vem em "State".
        using var response = await _http.GetAsync("containers/json?all=true", ct);
        if (!response.IsSuccessStatusCode)
        {
            return null;
        }

        var array = await response.Content.ReadFromJsonAsync<JsonArray>(cancellationToken: ct);
        return array?.OfType<JsonObject>()
            .Where(c => c["State"]?.GetValue<string>() is "running" or "paused")
            .ToList();
    }

    private async Task<JsonObject?> GetAsync(string path, CancellationToken ct)
    {
        using var response = await _http.GetAsync(path, ct);
        return response.IsSuccessStatusCode ? await response.Content.ReadFromJsonAsync<JsonObject>(cancellationToken: ct) : null;
    }

    private async Task<AdapterResult> PostAsync(string path, JsonObject? body, CancellationToken ct)
    {
        using var content = body is null ? null : new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");
        using var response = await _http.PostAsync(path, content, ct);
        if (response.IsSuccessStatusCode || response.StatusCode == HttpStatusCode.NotModified)
        {
            return new AdapterResult(true, "ok");
        }

        _logger.LogError("[Responder][Docker] POST {Path} respondeu {Status}.", path, (int)response.StatusCode);
        return new AdapterResult(false, $"http_{(int)response.StatusCode}");
    }

    private static string NameOf(JsonObject container) =>
        ((container["Names"] as JsonArray)?.FirstOrDefault()?.GetValue<string>() ?? string.Empty).TrimStart('/');

    private static IEnumerable<string> IpsOf(JsonObject container) =>
        (container["NetworkSettings"]?["Networks"] as JsonObject)?
            .Select(n => n.Value?["IPAddress"]?.GetValue<string>())
            .Where(ip => !string.IsNullOrEmpty(ip))
            .Select(ip => ip!) ?? Enumerable.Empty<string>();

    /// <summary>Cria o transporte para <c>unix://</c>, <c>npipe://</c> ou <c>http://</c> (só loopback).</summary>
    internal static (HttpMessageHandler Handler, Uri BaseAddress) CreateTransport(string endpoint)
    {
        if (endpoint.StartsWith("unix://", StringComparison.Ordinal))
        {
            var socketPath = endpoint["unix://".Length..];
            return (new SocketsHttpHandler
            {
                ConnectCallback = async (_, ct) =>
                {
                    var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                    try
                    {
                        await socket.ConnectAsync(new UnixDomainSocketEndPoint(socketPath), ct);
                        return new NetworkStream(socket, ownsSocket: true);
                    }
                    catch
                    {
                        socket.Dispose();
                        throw;
                    }
                },
            }, new Uri("http://docker/"));
        }

        if (endpoint.StartsWith("npipe://", StringComparison.Ordinal))
        {
            var pipe = endpoint["npipe://".Length..].Replace('\\', '/').TrimStart('/');
            var parts = pipe.Split('/', StringSplitOptions.RemoveEmptyEntries); // ".", "pipe", "docker_engine"
            var server = parts.Length >= 3 ? parts[0] : ".";
            var name = parts[^1];
            return (new SocketsHttpHandler
            {
                ConnectCallback = async (_, ct) =>
                {
                    var stream = new NamedPipeClientStream(server, name, PipeDirection.InOut, PipeOptions.Asynchronous);
                    try
                    {
                        await stream.ConnectAsync(ct);
                        return stream;
                    }
                    catch
                    {
                        await stream.DisposeAsync();
                        throw;
                    }
                },
            }, new Uri("http://docker/"));
        }

        if (Uri.TryCreate(endpoint, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback)
        {
            return (new SocketsHttpHandler(), new Uri(endpoint.TrimEnd('/') + "/"));
        }

        throw new InvalidOperationException("Endpoint do Docker inválido: use unix://, npipe:// ou http:// em loopback (TCP sem TLS fora do host equivale a root remoto).");
    }

    [GeneratedRegex("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")]
    private static partial Regex NamePrefix();

    [GeneratedRegex("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")]
    private static partial Regex ContainerRef();
}
