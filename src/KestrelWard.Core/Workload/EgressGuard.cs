namespace KestrelWard.Core.Workload;

using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using KestrelWard.Core.Abuse;
using KestrelWard.Core.Configuration;
using KestrelWard.Core.Telemetry;

/// <summary>
/// Etapa 11: inspeção pura de uma chamada HTTP de saída. Reconhece (1) o serviço de metadados de nuvem como destino e
/// (2) uma credencial isca (prefixo de canary ou valor plantado, por SHA-256) na URL ou nos cabeçalhos.
/// </summary>
/// <remarks>
/// O corpo não é inspecionado (custo e streams de uso único). Um nome de host que resolve para o endereço de metadados
/// (DNS rebinding) só é pego pelo <see cref="EgressGuard.CreateGuardedSocketsHandler"/>, que confere o endereço resolvido.
/// </remarks>
public static class EgressInspector
{
    private static readonly char[] TokenSeparators = { ' ', ',', ';', '=', '&', ':', '"', '\'', '/', '?', '\t' };

    /// <summary>Resultado: o sinal e o host de destino, ou <c>null</c> se nada suspeito.</summary>
    public static (AbuseSignal Signal, string Host)? Inspect(HttpRequestMessage request, KestrelWardOptions options)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(options);
        var uri = request.RequestUri;
        if (uri is null || !uri.IsAbsoluteUri)
        {
            return null;
        }

        var host = uri.IdnHost.TrimEnd('.');
        var cfg = options.Workload;
        if (IsMetadataHost(host, cfg))
        {
            return (WorkloadSignals.EgressMetadata, host);
        }

        if (ContainsDecoy(uri.OriginalString, options) || HeadersContainDecoy(request, options))
        {
            return (WorkloadSignals.EgressCanary, host);
        }

        return null;
    }

    /// <summary><c>true</c> quando o host é um nome de metadados ou um IP literal numa rede de metadados.</summary>
    public static bool IsMetadataHost(string host, WorkloadOptions cfg)
    {
        ArgumentNullException.ThrowIfNull(cfg);
        if (string.IsNullOrEmpty(host))
        {
            return false;
        }

        var bare = host.Trim('[', ']');
        if (IPAddress.TryParse(bare, out var ip))
        {
            return IsMetadataAddress(ip, cfg);
        }

        return cfg.MetadataHosts.Any(h => string.Equals(h.TrimEnd('.'), bare, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary><c>true</c> quando o endereço pertence a <see cref="WorkloadOptions.MetadataNetworks"/>.</summary>
    public static bool IsMetadataAddress(IPAddress address, WorkloadOptions cfg)
    {
        ArgumentNullException.ThrowIfNull(cfg);
        return WorkloadEvidenceRules.IsInNetworks(address, cfg.MetadataNetworks);
    }

    private static bool HeadersContainDecoy(HttpRequestMessage request, KestrelWardOptions options)
    {
        foreach (var header in request.Headers)
        {
            foreach (var value in header.Value)
            {
                if (ContainsDecoy(value, options))
                {
                    return true;
                }
            }
        }

        if (request.Content is not null)
        {
            foreach (var header in request.Content.Headers)
            {
                foreach (var value in header.Value)
                {
                    if (ContainsDecoy(value, options))
                    {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    private static bool ContainsDecoy(string? text, KestrelWardOptions options)
    {
        if (string.IsNullOrEmpty(text) || text.Length > 16 * 1024)
        {
            return false;
        }

        var prefix = options.CanaryTokenPrefix;
        if (!string.IsNullOrEmpty(prefix) && text.Contains(prefix, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var hashes = options.Workload.PlantedDecoySha256;
        if (hashes.Count == 0)
        {
            return false;
        }

        var decoded = Uri.UnescapeDataString(text);
        foreach (var token in decoded.Split(TokenSeparators, StringSplitOptions.RemoveEmptyEntries))
        {
            if (token.Length is < 8 or > 512)
            {
                continue;
            }

            var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
            if (hashes.Any(h => string.Equals(h, hash, StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
        }

        return false;
    }
}

/// <summary>
/// <see cref="DelegatingHandler"/> que inspeciona cada chamada de saída de um <see cref="HttpClient"/> do app. Em
/// <see cref="EgressGuardMode.Monitor"/> só reporta; em <see cref="EgressGuardMode.Enforce"/> devolve um 403 sintético
/// e a chamada não sai.
/// </summary>
/// <remarks>
/// Ligue no cliente que busca URLs influenciadas por usuários (o alvo clássico de SSRF):
/// <c>services.AddHttpClient("fetcher").AddKestrelWardEgressGuard();</c>. Não ligue em clientes que precisam do
/// serviço de metadados de propósito.
/// </remarks>
public sealed class EgressGuardHandler : DelegatingHandler
{
    private readonly IWorkloadContainmentEmitter _emitter;
    private readonly IOptions<KestrelWardOptions> _options;

    /// <summary>Inicializa o guarda.</summary>
    public EgressGuardHandler(IWorkloadContainmentEmitter emitter, IOptions<KestrelWardOptions> options)
    {
        _emitter = emitter ?? throw new ArgumentNullException(nameof(emitter));
        _options = options ?? throw new ArgumentNullException(nameof(options));
    }

    /// <inheritdoc />
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var opts = _options.Value;
        if (opts.Enabled && opts.Workload.Enabled && EgressInspector.Inspect(request, opts) is { } finding)
        {
            var enforce = opts.Workload.EgressGuardMode == EgressGuardMode.Enforce;
            _emitter.Report(
                new WorkloadEvidence(finding.Signal, ContainmentTargetKinds.Self, SourceIp: null, new ContainmentEvidence
                {
                    EgressHost = finding.Host,
                    Path = PiiSanitizer.SanitizeFreeText(request.RequestUri?.AbsolutePath ?? "/"),
                }),
                egressBlocked: enforce);

            if (enforce)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden)
                {
                    RequestMessage = request,
                    ReasonPhrase = "Blocked by KestrelWard egress guard",
                });
            }
        }

        return base.SendAsync(request, cancellationToken);
    }
}

/// <summary>Ligação do guarda de egress aos clientes HTTP do app.</summary>
public static class EgressGuard
{
    /// <summary>
    /// Adiciona o <see cref="EgressGuardHandler"/> ao cliente e, por padrão, troca o handler primário por um
    /// <see cref="SocketsHttpHandler"/> que confere o <b>endereço resolvido</b> antes de conectar (pega DNS rebinding para
    /// o serviço de metadados). Passe <paramref name="guardResolvedAddresses"/> = <c>false</c> se o cliente já tem um
    /// handler primário próprio.
    /// </summary>
    public static IHttpClientBuilder AddKestrelWardEgressGuard(this IHttpClientBuilder builder, bool guardResolvedAddresses = true)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.AddHttpMessageHandler(sp => new EgressGuardHandler(
            sp.GetRequiredService<IWorkloadContainmentEmitter>(),
            sp.GetRequiredService<IOptions<KestrelWardOptions>>()));

        if (guardResolvedAddresses)
        {
            builder.ConfigurePrimaryHttpMessageHandler(sp => CreateGuardedSocketsHandler(
                sp.GetRequiredService<IWorkloadContainmentEmitter>(),
                sp.GetRequiredService<IOptions<KestrelWardOptions>>()));
        }

        return builder;
    }

    /// <summary>
    /// Cria um <see cref="SocketsHttpHandler"/> cujo <c>ConnectCallback</c> resolve o nome, reporta qualquer endereço de
    /// metadados e, em Enforce, recusa conectar nele.
    /// </summary>
    public static SocketsHttpHandler CreateGuardedSocketsHandler(IWorkloadContainmentEmitter emitter, IOptions<KestrelWardOptions> options)
    {
        ArgumentNullException.ThrowIfNull(emitter);
        ArgumentNullException.ThrowIfNull(options);
        return new SocketsHttpHandler
        {
            ConnectCallback = async (context, ct) =>
            {
                var host = context.DnsEndPoint.Host;
                var addresses = await ResolveAllowedAsync(host, emitter, options.Value, ct);
                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    await socket.ConnectAsync(addresses, context.DnsEndPoint.Port, ct);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            },
        };
    }

    /// <summary>
    /// Resolve o host e aplica a regra de metadados aos endereços. Exposto para testes; o <c>ConnectCallback</c> o usa.
    /// </summary>
    /// <exception cref="HttpRequestException">Em Enforce, quando só restam endereços de metadados.</exception>
    public static async Task<IPAddress[]> ResolveAllowedAsync(string host, IWorkloadContainmentEmitter emitter, KestrelWardOptions opts, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(emitter);
        ArgumentNullException.ThrowIfNull(opts);
        var addresses = IPAddress.TryParse(host.Trim('[', ']'), out var literal)
            ? new[] { literal }
            : await Dns.GetHostAddressesAsync(host, ct);

        if (!opts.Enabled || !opts.Workload.Enabled)
        {
            return addresses;
        }

        var cfg = opts.Workload;
        var metadata = addresses.Where(a => EgressInspector.IsMetadataAddress(a, cfg)).ToArray();
        if (metadata.Length == 0)
        {
            return addresses;
        }

        var enforce = cfg.EgressGuardMode == EgressGuardMode.Enforce;
        emitter.Report(
            new WorkloadEvidence(WorkloadSignals.EgressMetadata, ContainmentTargetKinds.Self, SourceIp: null,
                new ContainmentEvidence { EgressHost = host }),
            egressBlocked: enforce);

        if (!enforce)
        {
            return addresses;
        }

        var allowed = addresses.Except(metadata).ToArray();
        return allowed.Length > 0
            ? allowed
            : throw new HttpRequestException("Conexão recusada pelo guarda de egress do KestrelWard (serviço de metadados).");
    }
}
