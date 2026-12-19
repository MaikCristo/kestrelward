namespace KestrelWard.Deception.Sql;

using KestrelWard.Core.Deception;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

/// <summary>
/// Extensões de DI para habilitar o backend Postgres compartilhado de Cyber Deception do KestrelWard.
/// </summary>
/// <remarks>
/// Deve ser chamado <b>após</b> <c>AddKestrelWard(...)</c>: a última resolução de <see cref="ICanaryStateStore"/>
/// vence, substituindo o estado em memória pelo compartilhado sem alterar o parsing do Core.
/// </remarks>
public static class KestrelWardPostgresDeceptionExtensions
{
    /// <summary>
    /// Registra o estado compartilhado de deception em Postgres, vinculando as opções à seção
    /// <c>KestrelWard:Postgres</c> da configuração.
    /// </summary>
    public static IServiceCollection AddKestrelWardPostgresDeception(
        this IServiceCollection services,
        IConfiguration configuration,
        Action<PostgresDeceptionOptions>? postConfigure = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);

        var optionsBuilder = services.AddOptions<PostgresDeceptionOptions>()
            .Bind(configuration.GetSection(PostgresDeceptionOptions.SectionName));
        if (postConfigure is not null)
        {
            optionsBuilder.Configure(postConfigure);
        }

        return RegisterShared(services);
    }

    /// <summary>
    /// Registra o estado compartilhado de deception em Postgres via configuração programática.
    /// </summary>
    public static IServiceCollection AddKestrelWardPostgresDeception(
        this IServiceCollection services,
        Action<PostgresDeceptionOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        services.AddOptions<PostgresDeceptionOptions>().Configure(configure);
        return RegisterShared(services);
    }

    private static IServiceCollection RegisterShared(IServiceCollection services)
    {
        services.AddSingleton<PostgresCanaryStateStore>();
        // Última resolução de ICanaryStateStore vence: substitui o InMemory registrado por AddKestrelWard.
        services.AddSingleton<ICanaryStateStore>(sp => sp.GetRequiredService<PostgresCanaryStateStore>());
        services.AddSingleton<IHostedService, PostgresCanaryStateSyncService>();
        return services;
    }
}
