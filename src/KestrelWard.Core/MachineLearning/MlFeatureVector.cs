namespace KestrelWard.Core.MachineLearning;

using System.Text.Json.Serialization;

/// <summary>
/// Vetor numérico de características extraídas por requisição HTTP para alimentar modelos de detecção
/// de anomalias (IsolationForest / ONNX) e pipelines RAG.
/// </summary>
/// <remarks>
/// <para>
/// <b>Papel na Arquitetura:</b> Ponte estruturada entre a telemetria de runtime em .NET (KestrelWard.Core)
/// e o pipeline de Machine Learning em Python (<c>ml-pipeline/train_anomaly_detector.py</c>).
/// </para>
/// </remarks>
public sealed record MlFeatureVector(
    [property: JsonPropertyName("url_entropy")] double UrlEntropy,
    [property: JsonPropertyName("payload_length")] long PayloadLength,
    [property: JsonPropertyName("special_char_ratio")] double SpecialCharRatio,
    [property: JsonPropertyName("requests_per_minute_by_ip")] int RequestsPerMinuteByIp,
    [property: JsonPropertyName("is_canary_triggered")] int IsCanaryTriggered)
{
    /// <summary>
    /// Converte o vetor para o array <see cref="float"/> na ordem exata esperada pelo modelo ONNX.
    /// </summary>
    public float[] ToNumericArray() =>
    [
        (float)UrlEntropy,
        (float)PayloadLength,
        (float)SpecialCharRatio,
        (float)RequestsPerMinuteByIp,
        (float)IsCanaryTriggered
    ];
}
