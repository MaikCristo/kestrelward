namespace KestrelWard.Detection.Onnx;

/// <summary>
/// Opções do motor de detecção de anomalias ONNX (opt-in).
/// </summary>
public sealed class OnnxDetectionOptions
{
    /// <summary>Nome da seção de configuração (<c>KestrelWard:Onnx</c>).</summary>
    public const string SectionName = "KestrelWard:Onnx";

    /// <summary>
    /// Caminho (relativo ou absoluto) do modelo ONNX exportado pelo <c>ml-pipeline</c>. Se o arquivo não for
    /// encontrado, o motor fica inerte (degradação graciosa) e o KestrelWard segue operando sem o modelo.
    /// </summary>
    public string ModelFilePath { get; set; } =
        Path.Combine("ml-pipeline", "models", "kestrelward_anomaly.onnx");

    /// <summary>Habilita o carregamento do modelo. Padrão: <c>true</c>.</summary>
    public bool Enabled { get; set; } = true;
}
