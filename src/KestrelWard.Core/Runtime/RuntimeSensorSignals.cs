namespace KestrelWard.Core.Runtime;

using System;
using System.Collections.Generic;
using System.Linq;
using KestrelWard.Core.Abuse;

/// <summary>
/// Catálogo dos sinais de runtime (<c>KW-RUNTIME-*</c>) que o <see cref="RuntimeSignalMonitor"/> encaminha ao caminho
/// de contenção da Etapa 11. São sinais <b>fora da borda HTTP</b>: observados por um sensor in-workload, não pontuam
/// um ator de requisição (<c>MayBlock=false</c>) e não são meramente informativos (<c>AlertOnly=false</c>) — eles
/// propõem contenção assinada, que por padrão é DryRun + aprovação humana (nunca resposta automática no kernel).
/// </summary>
public static class RuntimeSensorSignals
{
    /// <summary>Processo inesperado iniciado no workload (shell interativo, interpretador).</summary>
    public static readonly AbuseSignal ProcessSpawn = new(
        "KW-RUNTIME-PROCESS-SPAWN", 5, MayBlock: false, AlertOnly: false, "CWE-77", "T1059",
        "Processo inesperado iniciado no workload (ex.: shell dentro do contêiner)");

    /// <summary>Acesso a arquivo sensível (credenciais, segredos montados).</summary>
    public static readonly AbuseSignal SensitiveFileAccess = new(
        "KW-RUNTIME-SENSITIVE-FILE", 4, MayBlock: false, AlertOnly: false, "CWE-552", "T1552.001",
        "Acesso a arquivo sensível no workload (credenciais/segredos montados)");

    /// <summary>Conexão de saída suspeita (endpoint de metadados da nuvem, host não esperado).</summary>
    public static readonly AbuseSignal SuspiciousEgress = new(
        "KW-RUNTIME-EGRESS", 4, MayBlock: false, AlertOnly: false, "CWE-200", "T1048",
        "Conexão de saída suspeita do workload (metadados da nuvem ou host não esperado)");

    /// <summary>Tentativa de elevação de privilégio ou escape de contêiner.</summary>
    public static readonly AbuseSignal PrivilegeEscalation = new(
        "KW-RUNTIME-PRIVESC", 5, MayBlock: false, AlertOnly: false, "CWE-269", "T1068",
        "Tentativa de elevação de privilégio/escape de contêiner no workload");

    /// <summary>Sinal de runtime de alta severidade cuja natureza não foi reconhecida.</summary>
    public static readonly AbuseSignal Anomaly = new(
        "KW-RUNTIME-ANOMALY", 3, MayBlock: false, AlertOnly: false, "CWE-693", "T1562",
        "Sinal de runtime de alta severidade não classificado pelo adaptador");

    private static readonly Lazy<IReadOnlyDictionary<RuntimeSignalKind, AbuseSignal>> ByKind = new(() =>
        new Dictionary<RuntimeSignalKind, AbuseSignal>
        {
            [RuntimeSignalKind.ProcessSpawn] = ProcessSpawn,
            [RuntimeSignalKind.SensitiveFileAccess] = SensitiveFileAccess,
            [RuntimeSignalKind.SuspiciousEgress] = SuspiciousEgress,
            [RuntimeSignalKind.PrivilegeEscalation] = PrivilegeEscalation,
            [RuntimeSignalKind.Unknown] = Anomaly,
        });

    private static readonly Lazy<IReadOnlyDictionary<string, AbuseSignal>> IndexById = new(() =>
        new[] { ProcessSpawn, SensitiveFileAccess, SuspiciousEgress, PrivilegeEscalation, Anomaly }
            .ToDictionary(s => s.Id, StringComparer.Ordinal));

    /// <summary>Todos os sinais de runtime, por id.</summary>
    public static IReadOnlyDictionary<string, AbuseSignal> ById => IndexById.Value;

    /// <summary>O sinal correspondente à natureza normalizada do evento de runtime.</summary>
    /// <param name="kind">A natureza do sinal.</param>
    public static AbuseSignal ForKind(RuntimeSignalKind kind) =>
        ByKind.Value.TryGetValue(kind, out var signal) ? signal : Anomaly;
}
