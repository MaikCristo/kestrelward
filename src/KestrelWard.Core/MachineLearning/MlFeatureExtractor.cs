namespace KestrelWard.Core.MachineLearning;

using System.Collections.Concurrent;
using Microsoft.AspNetCore.Http;

/// <summary>
/// Contrato do extrator de métricas numéricas de segurança por requisição HTTP.
/// </summary>
public interface IMlFeatureExtractor
{
    /// <summary>
    /// Extrai o <see cref="MlFeatureVector"/> da requisição atual e contabiliza a taxa por IP.
    /// </summary>
    MlFeatureVector Extract(HttpRequest request, string sourceIp, bool isCanaryTriggered);
}

/// <summary>
/// Extrator determinístico de características numéricas (<c>url_entropy</c>, <c>payload_length</c>,
/// <c>special_char_ratio</c>, <c>requests_per_minute_by_ip</c>, <c>is_canary_triggered</c>) para
/// enriquecimento de logs OCSF e inferência ONNX em tempo real.
/// </summary>
/// <remarks>
/// <para>
/// <b>Papel na Arquitetura:</b> Converte sinais brutos de requisições HTTP em features numéricas leves
/// (sem alocações pesadas ou regex vulneráveis a ReDoS) compatíveis com o modelo <c>IsolationForest</c>.
/// </para>
/// <para>
/// <b>Padrão de Projeto / Princípio:</b> Sliding Window Counter + Shannon Information Entropy.
/// </para>
/// </remarks>
public sealed class MlFeatureExtractor : IMlFeatureExtractor
{
    private const long WindowTicks = TimeSpan.TicksPerMinute;
    private const int MaxTrackedIps = 50_000;

    private static readonly HashSet<char> SuspiciousSpecialChars =
    [
        '\'', '"', ';', '<', '>', '(', ')', '{', '}', '[', ']',
        '$', '%', '&', '|', '\\', '`', '=', '*', '!', '^', '~'
    ];

    private readonly ConcurrentDictionary<string, ConcurrentQueue<long>> _ipWindows = new(StringComparer.Ordinal);
    private readonly TimeProvider _timeProvider;

    /// <summary>
    /// Inicializa o extrator utilizando o <see cref="TimeProvider"/> informado (ou <see cref="TimeProvider.System"/>).
    /// </summary>
    public MlFeatureExtractor(TimeProvider? timeProvider = null)
    {
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <inheritdoc />
    public MlFeatureVector Extract(HttpRequest request, string sourceIp, bool isCanaryTriggered)
    {
        ArgumentNullException.ThrowIfNull(request);

        var fullTarget = string.Concat(request.Path.Value ?? "/", request.QueryString.Value ?? string.Empty);
        var urlEntropy = CalculateShannonEntropy(fullTarget);
        var payloadLength = Math.Max(0L, request.ContentLength ?? 0L);
        var specialCharRatio = CalculateSpecialCharRatio(fullTarget);
        var rpm = RecordAndCountRequestsPerMinute(string.IsNullOrWhiteSpace(sourceIp) ? "unknown" : sourceIp);

        return new MlFeatureVector(
            UrlEntropy: Math.Round(urlEntropy, 4),
            PayloadLength: payloadLength,
            SpecialCharRatio: Math.Round(specialCharRatio, 4),
            RequestsPerMinuteByIp: rpm,
            IsCanaryTriggered: isCanaryTriggered ? 1 : 0);
    }

    /// <summary>
    /// Calcula a entropia de Shannon (em bits por caractere) de uma URL/query para detectar payloads
    /// ofuscados, Base64, SQLi ou tentativas de fuzzing aleatório.
    /// </summary>
    public static double CalculateShannonEntropy(string input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return 0.0;
        }

        Span<int> asciiCounts = stackalloc int[128];
        Dictionary<char, int>? nonAsciiCounts = null;

        foreach (var ch in input)
        {
            if (ch < 128)
            {
                asciiCounts[ch]++;
            }
            else
            {
                nonAsciiCounts ??= new Dictionary<char, int>();
                nonAsciiCounts[ch] = nonAsciiCounts.GetValueOrDefault(ch) + 1;
            }
        }

        double length = input.Length;
        double entropy = 0.0;

        for (var i = 0; i < asciiCounts.Length; i++)
        {
            var count = asciiCounts[i];
            if (count > 0)
            {
                var p = count / length;
                entropy -= p * Math.Log2(p);
            }
        }

        if (nonAsciiCounts is not null)
        {
            foreach (var count in nonAsciiCounts.Values)
            {
                var p = count / length;
                entropy -= p * Math.Log2(p);
            }
        }

        return entropy;
    }

    /// <summary>
    /// Calcula a proporção de caracteres especiais tipicamente associados a injeções (SQLi, XSS, SSTI, Path Traversal).
    /// </summary>
    public static double CalculateSpecialCharRatio(string input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return 0.0;
        }

        var specialCount = 0;
        foreach (var ch in input)
        {
            if (SuspiciousSpecialChars.Contains(ch))
            {
                specialCount++;
            }
        }

        // Penaliza explicitamente sequências de Path Traversal ("../" ou "..\\")
        if (input.Contains("..", StringComparison.Ordinal))
        {
            specialCount += 2;
        }

        return Math.Min(1.0, (double)specialCount / input.Length);
    }

    private int RecordAndCountRequestsPerMinute(string ipKey)
    {
        var nowTicks = _timeProvider.GetUtcNow().UtcTicks;
        var cutoffTicks = nowTicks - WindowTicks;

        // Proteção contra memory exhaustion sob ataque distribuído com milhões de IPs forjados
        if (_ipWindows.Count > MaxTrackedIps && !_ipWindows.ContainsKey(ipKey))
        {
            _ipWindows.Clear();
        }

        var queue = _ipWindows.GetOrAdd(ipKey, _ => new ConcurrentQueue<long>());
        queue.Enqueue(nowTicks);

        while (queue.TryPeek(out var oldest) && oldest < cutoffTicks)
        {
            queue.TryDequeue(out _);
        }

        return queue.Count;
    }
}
