namespace KestrelWard.Core.Extensions;

using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using KestrelWard.Core.Abuse;
using KestrelWard.Core.Configuration;
using KestrelWard.Core.Deception;
using KestrelWard.Core.Detection;
using KestrelWard.Core.Detection.Crs;
using KestrelWard.Core.Engagement;
using KestrelWard.Core.MachineLearning;
using KestrelWard.Core.Middleware;
using KestrelWard.Core.Response;
using KestrelWard.Core.Rules;
using KestrelWard.Core.Runtime;
using KestrelWard.Core.Telemetry;
using KestrelWard.Core.Workload;

/// <summary>
/// Métodos de extensão ergonômicos para integrar o motor KestrelWard em qualquer aplicação ASP.NET Core
/// ou proxy reverso YARP (<c>AddKestrelWard</c> e <c>UseKestrelWard</c>).
/// </summary>
/// <remarks>
/// <para>
/// <b>Papel na Arquitetura:</b> Composition Root da biblioteca <c>KestrelWard.Core</c>, registrando todos os
/// serviços de Cyber Deception, ML Feature Extraction, Defesa Ativa e Telemetria OCSF com injeção limpa.
/// </para>
/// <para>
/// <b>Padrão de Projeto / Princípio:</b> Dependency Injection Extension Pattern (Microsoft.Extensions.DependencyInjection).
/// </para>
/// </remarks>
public static class KestrelWardServiceCollectionExtensions
{
    /// <summary>
    /// Registra os serviços do KestrelWard vinculando as opções à seção <c>KestrelWard</c> da configuração.
    /// </summary>
    public static IServiceCollection AddKestrelWard(
        this IServiceCollection services,
        IConfiguration configuration,
        Action<KestrelWardOptions>? postConfigure = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);

        var optionsBuilder = services.AddOptions<KestrelWardOptions>()
            .Bind(configuration.GetSection(KestrelWardOptions.SectionName));

        if (postConfigure is not null)
        {
            optionsBuilder.Configure(postConfigure);
        }

        RegisterCoreServices(services);
        return services;
    }

    /// <summary>
    /// Registra os serviços do KestrelWard usando configuração programática via delegate.
    /// </summary>
    public static IServiceCollection AddKestrelWard(
        this IServiceCollection services,
        Action<KestrelWardOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        var optionsBuilder = services.AddOptions<KestrelWardOptions>();
        if (configure is not null)
        {
            optionsBuilder.Configure(configure);
        }

        RegisterCoreServices(services);
        return services;
    }

    /// <summary>
    /// Adiciona o pipeline de Cyber Deception, defesa ativa contra Canary Credentials e telemetria OCSF
    /// ao pipeline HTTP do ASP.NET Core. Deve ser registrado antes do roteamento/proxy reverso.
    /// </summary>
    public static IApplicationBuilder UseKestrelWard(this IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);
        return app.UseMiddleware<CanaryTrapMiddleware>();
    }

    private static void RegisterCoreServices(IServiceCollection services)
    {
        services.AddSingleton<ICanaryRuleProvider, YamlCanaryRuleProvider>();
        // Etapa 4: validação do catálogo de Canary Traps (estática) + hook de validação no startup.
        services.TryAddSingleton<ICanaryRuleValidator, CanaryRuleValidator>();
        services.AddSingleton<IHostedService, RuleValidationStartupService>();
        // Estado distribuível (tokens + blocklist de IP): em memória por padrão.
        // Um backend compartilhado (ex.: KestrelWard.Deception.Sql) pode sobrescrever ICanaryStateStore
        // registrando-o APÓS AddKestrelWard (a última resolução vence). O parsing permanece no Core.
        services.TryAddSingleton<ICanaryStateStore, InMemoryCanaryStateStore>();
        services.AddSingleton<ICanaryCredentialStore, CanaryCredentialStore>();
        services.AddSingleton<IMlFeatureExtractor, MlFeatureExtractor>();
        // Etapa 5: camada de detecção. Assinaturas nativas no Core; motor de anomalia inerte por padrão —
        // um backend concreto (ex.: KestrelWard.Detection.Onnx) sobrescreve IAnomalyDetectionEngine
        // registrando-se APÓS AddKestrelWard (a última resolução vence).
        services.TryAddSingleton<IRequestSignatureInspector, RegexRequestSignatureInspector>();
        services.TryAddSingleton<IAnomalyDetectionEngine, NullAnomalyDetectionEngine>();

        // Etapa 20 (ADR 029): oráculo CRS externo (sidecar em Go). Desligado por padrão => NullCrsOracle (não consulta
        // nada, Core segue leve). Ligado => cliente HTTP fail-open contra o sidecar em loopback.
        services.TryAddSingleton<ICrsOracle>(sp =>
        {
            var oracle = sp.GetRequiredService<IOptions<KestrelWardOptions>>().Value.CrsOracle;
            return oracle.Enabled
                ? new HttpCrsOracle(oracle, sp.GetRequiredService<ILogger<HttpCrsOracle>>())
                : NullCrsOracle.Instance;
        });
        // Etapa 2: rótulo de engajamento (somente telemetria). Pode ser sobrescrito registrando
        // outro IEngagementLabeler APÓS AddKestrelWard.
        services.TryAddSingleton<IEngagementLabeler, HmacEngagementLabeler>();
        services.AddSingleton<OcsfSecurityLogger>();
        services.AddSingleton<IOcsfSecurityLogger>(sp => sp.GetRequiredService<OcsfSecurityLogger>());
        services.AddSingleton<IHostedService>(sp => sp.GetRequiredService<OcsfSecurityLogger>());
        services.AddSingleton<ICanaryAuthHandler, CanaryAuthHandler>();
        // Etapa 9: motor de resposta graduada (padrão Monitor) + alertas de alta fidelidade fora de banda.
        // Destinos extras de alerta: registre outros IHighFidelityAlertSink (todos recebem cada alerta).
        services.TryAddSingleton<IActiveResponseEngine, ActiveResponseEngine>();
        // Etapa 10: abuso de autenticação/API na borda (força bruta, stuffing, JWT forjado, enumeração).
        services.TryAddSingleton<IAuthAbuseDetector, AuthAbuseDetector>();
        // Etapa 12: detecção de flood/abuso na camada 7 (rajada, flood sustentado, rota cara, surto). Não é anti-DDoS.
        services.TryAddSingleton<IL7FloodDetector, L7FloodDetector>();
        services.AddSingleton<HighFidelityAlertPublisher>();
        services.AddSingleton<WebhookAlertSink>();
        services.AddSingleton<IHighFidelityAlertSink>(sp => sp.GetRequiredService<WebhookAlertSink>());
        services.AddSingleton<IHostedService>(sp => sp.GetRequiredService<WebhookAlertSink>());
        // Etapa 11: evidência de workload comprometido + pedido assinado ao Responder (fora de banda). O app só pede;
        // quem isola é o KestrelWard.Responder. Egress: services.AddHttpClient("x").AddKestrelWardEgressGuard().
        services.TryAddSingleton<WorkloadContainmentEmitter>();
        services.TryAddSingleton<IWorkloadContainmentEmitter>(sp => sp.GetRequiredService<WorkloadContainmentEmitter>());
        services.AddSingleton<IHostedService>(sp => sp.GetRequiredService<WorkloadContainmentEmitter>());
    }

    /// <summary>
    /// Etapa 18 (opt-in): liga o sensor de runtime. Consome uma <see cref="IRuntimeSignalSource"/> (que o chamador
    /// registra — tail de alertas do Falco, webhook do Tetragon, fila…) e encaminha cada sinal ao caminho de
    /// contenção assinado e com aprovação humana da Etapa 11 (<c>AddKestrelWard</c> deve ter sido chamado antes).
    /// O KestrelWard não responde no kernel; eBPF/resposta no kernel são fases futuras do roadmap e o Cloud Run nem
    /// permite eBPF. Registre esta chamada DEPOIS de <c>AddKestrelWard</c>.
    /// </summary>
    /// <param name="services">A coleção de serviços.</param>
    public static IServiceCollection AddKestrelWardRuntimeSensor(this IServiceCollection services)
    {
        services.AddSingleton<RuntimeSignalMonitor>();
        services.AddSingleton<IHostedService>(sp => sp.GetRequiredService<RuntimeSignalMonitor>());
        return services;
    }

    /// <summary>
    /// Sobrecarga que também registra a <see cref="IRuntimeSignalSource"/> fornecida (ex.: uma
    /// <see cref="ChannelRuntimeSignalSource"/> que um endpoint de webhook alimenta).
    /// </summary>
    /// <param name="services">A coleção de serviços.</param>
    /// <param name="source">A fonte de sinais de runtime.</param>
    public static IServiceCollection AddKestrelWardRuntimeSensor(this IServiceCollection services, IRuntimeSignalSource source)
    {
        services.TryAddSingleton<IRuntimeSignalSource>(source ?? throw new System.ArgumentNullException(nameof(source)));
        return services.AddKestrelWardRuntimeSensor();
    }
}
