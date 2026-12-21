namespace KestrelWard.Detection.Onnx;

using KestrelWard.Core.Detection;
using KestrelWard.Core.MachineLearning;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.ML.OnnxRuntime;
using Microsoft.ML.OnnxRuntime.Tensors;

/// <summary>
/// Motor de detecção de anomalias baseado em ONNX (IsolationForest exportado pelo <c>ml-pipeline</c>),
/// com inferência de baixa latência via <c>Microsoft.ML.OnnxRuntime</c>.
/// </summary>
/// <remarks>
/// <para><b>Papel na Arquitetura:</b> implementação concreta e opt-in de <see cref="IAnomalyDetectionEngine"/>.
/// Vive em um pacote separado para manter a dependência nativa fora do <c>KestrelWard.Core</c>. O modelo é
/// carregado UMA vez na construção (singleton); a inferência por requisição é CPU-only, sem I/O (respeita a
/// regra do hot-path do CLAUDE.md).</para>
/// <para><b>Degradação graciosa:</b> se o modelo não existe ou falha ao carregar/inferir, o motor fica inerte
/// (<see cref="AnomalyScore.Inert"/>) e nunca lança no hot-path.</para>
/// </remarks>
public sealed class OnnxAnomalyDetectionEngine : IAnomalyDetectionEngine, IDisposable
{
    private readonly ILogger<OnnxAnomalyDetectionEngine> _logger;
    private readonly InferenceSession? _session;
    private readonly string? _inputName;
    private int _inferenceFailureLogged;

    /// <summary>Inicializa o motor carregando o modelo ONNX (ou ficando inerte se indisponível).</summary>
    public OnnxAnomalyDetectionEngine(
        IOptions<OnnxDetectionOptions> options,
        ILogger<OnnxAnomalyDetectionEngine> logger)
    {
        ArgumentNullException.ThrowIfNull(options);
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));

        var opts = options.Value;
        if (!opts.Enabled)
        {
            _logger.LogInformation("[KestrelWard][Onnx] Motor de anomalia desabilitado por configuração.");
            return;
        }

        var resolved = ResolveModelPath(opts.ModelFilePath);
        if (resolved is null)
        {
            _logger.LogWarning(
                "[KestrelWard][Onnx] Modelo '{Path}' não encontrado. Motor de anomalia inerte (sem bloqueio; detecção por assinatura/heurística segue ativa).",
                opts.ModelFilePath);
            return;
        }

        try
        {
            _session = new InferenceSession(resolved);
            _inputName = _session.InputMetadata.Keys.First();
            _logger.LogInformation(
                "[KestrelWard][Onnx] Modelo de anomalia carregado de '{Path}' (input='{Input}').", resolved, _inputName);
        }
        catch (Exception ex)
        {
            _session = null;
            _logger.LogError(ex, "[KestrelWard][Onnx] Falha ao carregar o modelo '{Path}'. Motor inerte.", resolved);
        }
    }

    /// <inheritdoc />
    public bool IsModelLoaded => _session is not null;

    /// <inheritdoc />
    public AnomalyScore Score(MlFeatureVector features)
    {
        if (_session is null || _inputName is null || features is null)
        {
            return AnomalyScore.Inert;
        }

        try
        {
            var tensor = new DenseTensor<float>(features.ToNumericArray(), new[] { 1, 5 });
            using var results = _session.Run(new[] { NamedOnnxValue.CreateFromTensor(_inputName, tensor) });

            int? label = null;
            double? score = null;

            foreach (var r in results)
            {
                switch (r.Value)
                {
                    case Tensor<long> lt when label is null:
                        label = (int)First(lt);
                        break;
                    case Tensor<int> it when label is null:
                        label = First(it);
                        break;
                    case Tensor<float> ft when score is null:
                        score = First(ft);
                        break;
                }
            }

            // IsolationForest (skl2onnx): label -1 = anomalia; scores (decision_function) < 0 = anomalia.
            var isAnomaly = label.HasValue ? label.Value == -1 : score is < 0.0;
            return new AnomalyScore(ModelLoaded: true, IsAnomaly: isAnomaly, Score: score ?? 0.0);
        }
        catch (Exception ex)
        {
            if (Interlocked.Exchange(ref _inferenceFailureLogged, 1) == 0)
            {
                _logger.LogError(ex, "[KestrelWard][Onnx] Falha na inferência. Motor tratado como inerte a partir de agora.");
            }
            return AnomalyScore.Inert;
        }
    }

    private static T First<T>(Tensor<T> tensor)
    {
        foreach (var v in tensor)
        {
            return v;
        }
        return default!;
    }

    private static string? ResolveModelPath(string configuredPath)
    {
        if (string.IsNullOrWhiteSpace(configuredPath))
        {
            return null;
        }

        if (Path.IsPathRooted(configuredPath))
        {
            return File.Exists(configuredPath) ? configuredPath : null;
        }

        var candidates = new[]
        {
            Path.Combine(Directory.GetCurrentDirectory(), configuredPath),
            Path.Combine(AppContext.BaseDirectory, configuredPath)
        };

        foreach (var candidate in candidates)
        {
            if (File.Exists(candidate))
            {
                return Path.GetFullPath(candidate);
            }
        }

        // Sobe a árvore de diretórios (útil rodando de src/* ou tests/*).
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (var i = 0; i < 8 && dir is not null; i++)
        {
            var probe = Path.Combine(dir.FullName, configuredPath);
            if (File.Exists(probe))
            {
                return probe;
            }
            dir = dir.Parent;
        }

        return null;
    }

    /// <summary>Libera a sessão de inferência ONNX.</summary>
    public void Dispose() => _session?.Dispose();
}
