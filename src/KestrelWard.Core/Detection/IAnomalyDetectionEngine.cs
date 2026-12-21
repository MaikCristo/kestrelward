namespace KestrelWard.Core.Detection;

using KestrelWard.Core.MachineLearning;

/// <summary>
/// Contrato do motor de detecção de anomalias que pontua o vetor de features de uma requisição.
/// </summary>
/// <remarks>
/// <para><b>Papel na Arquitetura:</b> abstração do "cérebro" de detecção online. O Core registra por padrão um
/// motor inerte (<see cref="NullAnomalyDetectionEngine"/>); um backend concreto (ex.: o pacote opt-in
/// <c>KestrelWard.Detection.Onnx</c>, com <c>Microsoft.ML.OnnxRuntime</c>) pode sobrescrevê-lo registrando-se
/// APÓS <c>AddKestrelWard</c>. Assim o Core não carrega a dependência nativa do ONNX.</para>
/// <para><b>Contrato de segurança:</b> a inferência é <b>somente detecção/telemetria</b> — enriquece o evento
/// OCSF, mas não altera por si só decisões de bloqueio. O bloqueio permanece atrelado ao reuso de Canary
/// Credential. A implementação não deve lançar exceções no hot-path: em qualquer falha, retorna
/// <see cref="AnomalyScore.Inert"/>.</para>
/// </remarks>
public interface IAnomalyDetectionEngine
{
    /// <summary>Indica se o motor possui um modelo carregado e pronto para inferência.</summary>
    bool IsModelLoaded { get; }

    /// <summary>Pontua o vetor de features. Nunca lança: em falha ou sem modelo, retorna <see cref="AnomalyScore.Inert"/>.</summary>
    AnomalyScore Score(MlFeatureVector features);
}

/// <summary>
/// Motor de detecção inerte (padrão): não há modelo carregado e nenhuma requisição é marcada como anomalia.
/// Mantém o pipeline funcional sem a dependência nativa do ONNX até que um backend concreto seja registrado.
/// </summary>
public sealed class NullAnomalyDetectionEngine : IAnomalyDetectionEngine
{
    /// <inheritdoc />
    public bool IsModelLoaded => false;

    /// <inheritdoc />
    public AnomalyScore Score(MlFeatureVector features) => AnomalyScore.Inert;
}
