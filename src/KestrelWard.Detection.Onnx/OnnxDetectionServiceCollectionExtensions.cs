namespace KestrelWard.Detection.Onnx;

using KestrelWard.Core.Detection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

/// <summary>
/// Extensões de DI para habilitar o motor de detecção de anomalias ONNX (opt-in).
/// </summary>
/// <remarks>
/// Deve ser chamado <b>após</b> <c>AddKestrelWard(...)</c>: a última resolução de
/// <see cref="IAnomalyDetectionEngine"/> vence, substituindo o motor inerte padrão do Core.
/// </remarks>
public static class OnnxDetectionServiceCollectionExtensions
{
    /// <summary>Registra o motor ONNX vinculando as opções à seção <c>KestrelWard:Onnx</c> da configuração.</summary>
    public static IServiceCollection AddKestrelWardOnnxDetection(
        this IServiceCollection services,
        IConfiguration configuration,
        Action<OnnxDetectionOptions>? postConfigure = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);

        var builder = services.AddOptions<OnnxDetectionOptions>()
            .Bind(configuration.GetSection(OnnxDetectionOptions.SectionName));
        if (postConfigure is not null)
        {
            builder.Configure(postConfigure);
        }

        services.AddSingleton<IAnomalyDetectionEngine, OnnxAnomalyDetectionEngine>();
        return services;
    }

    /// <summary>Registra o motor ONNX usando configuração programática via delegate.</summary>
    public static IServiceCollection AddKestrelWardOnnxDetection(
        this IServiceCollection services,
        Action<OnnxDetectionOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        var builder = services.AddOptions<OnnxDetectionOptions>();
        if (configure is not null)
        {
            builder.Configure(configure);
        }

        services.AddSingleton<IAnomalyDetectionEngine, OnnxAnomalyDetectionEngine>();
        return services;
    }
}
