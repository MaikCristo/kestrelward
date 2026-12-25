namespace KestrelWard.Core.Detection.Crs;

using System;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using KestrelWard.Core.Configuration;
using Microsoft.Extensions.Logging;

/// <summary>
/// Oráculo CRS sobre HTTP+JSON: consulta o sidecar em Go (loopback). <b>Fail-open</b> — qualquer erro, status não-2xx ou
/// timeout vira <see cref="CrsOracleVerdict.Unavailable"/> (com aviso no log), e o Core segue com o motor local; nunca
/// lança na avaliação. O contrato do canal está em <c>docs/CRS-ORACLE.md</c>.
/// </summary>
public sealed class HttpCrsOracle : ICrsOracle, IDisposable
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    private readonly HttpClient _http;
    private readonly bool _ownsClient;
    private readonly string _endpoint;
    private readonly ILogger<HttpCrsOracle> _logger;

    /// <summary>Cria o oráculo. Em teste, passe um <paramref name="httpClient"/> apontando para um sidecar falso.</summary>
    public HttpCrsOracle(CrsOracleOptions options, ILogger<HttpCrsOracle> logger, HttpClient? httpClient = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _endpoint = string.IsNullOrWhiteSpace(options.Endpoint) ? "http://127.0.0.1:8099/evaluate" : options.Endpoint;
        _ownsClient = httpClient is null;
        _http = httpClient ?? new HttpClient();
        _http.Timeout = TimeSpan.FromMilliseconds(Math.Clamp(options.TimeoutMs, 10, 10_000));
    }

    /// <inheritdoc />
    public bool Enabled => true;

    /// <inheritdoc />
    public async ValueTask<CrsOracleVerdict> EvaluateAsync(CrsOracleRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        try
        {
            using var response = await _http.PostAsJsonAsync(_endpoint, request, Json, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                return FailOpen($"status {(int)response.StatusCode}");
            }

            var dto = await response.Content.ReadFromJsonAsync<OracleResponse>(Json, cancellationToken).ConfigureAwait(false);
            if (dto is null)
            {
                return FailOpen("resposta vazia");
            }

            return new CrsOracleVerdict(
                Available: true,
                Blocked: dto.Blocked,
                AnomalyScore: dto.AnomalyScore,
                MatchedRuleIds: dto.MatchedRuleIds ?? Array.Empty<string>(),
                Messages: dto.Messages ?? Array.Empty<string>());
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or OperationCanceledException or JsonException or InvalidOperationException or UriFormatException)
        {
            return FailOpen(ex.GetType().Name);
        }
    }

    private CrsOracleVerdict FailOpen(string reason)
    {
        _logger.LogWarning(
            "[KestrelWard][CRS-ORACLE] sidecar indisponível ({Reason}); fail-open — seguindo com o motor local.",
            reason);
        return CrsOracleVerdict.Unavailable;
    }

    /// <summary>Libera o <see cref="HttpClient"/> próprio (não o injetado em teste).</summary>
    public void Dispose()
    {
        if (_ownsClient)
        {
            _http.Dispose();
        }
    }

    private sealed record OracleResponse(
        [property: JsonPropertyName("blocked")] bool Blocked,
        [property: JsonPropertyName("anomaly_score")] int AnomalyScore,
        [property: JsonPropertyName("matched_rule_ids")] string[]? MatchedRuleIds,
        [property: JsonPropertyName("messages")] string[]? Messages);
}
