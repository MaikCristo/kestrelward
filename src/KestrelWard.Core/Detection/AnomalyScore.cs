namespace KestrelWard.Core.Detection;

/// <summary>
/// Resultado da avaliação de uma requisição pelo motor de detecção de anomalias (ex.: modelo ONNX).
/// </summary>
/// <param name="ModelLoaded">Indica se há um modelo carregado e operante. Quando <c>false</c>, o motor está
/// inerte (degradação graciosa) e os demais campos são neutros.</param>
/// <param name="IsAnomaly">Veredito do modelo: <c>true</c> se a requisição foi classificada como anômala.</param>
/// <param name="Score">Pontuação bruta do modelo (ex.: <c>decision_function</c> do IsolationForest; valores
/// menores indicam maior anomalia). Apenas significativo quando <see cref="ModelLoaded"/> é <c>true</c>.</param>
public readonly record struct AnomalyScore(bool ModelLoaded, bool IsAnomaly, double Score)
{
    /// <summary>Resultado inerte, usado quando nenhum modelo está carregado. Nunca marca anomalia.</summary>
    public static AnomalyScore Inert => new(ModelLoaded: false, IsAnomaly: false, Score: 0.0);
}
