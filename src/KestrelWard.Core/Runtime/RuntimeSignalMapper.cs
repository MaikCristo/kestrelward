namespace KestrelWard.Core.Runtime;

using KestrelWard.Core.Workload;

/// <summary>
/// Traduz um <see cref="RuntimeSignal"/> normalizado em uma <see cref="WorkloadEvidence"/> para o
/// <see cref="IWorkloadContainmentEmitter"/> da Etapa 11. O alvo é sempre o próprio workload
/// (<see cref="ContainmentTargetKinds.Self"/>): o
/// <see cref="RuntimeSignalMonitor"/> já descartou os eventos de outros pods do nó.
/// </summary>
public static class RuntimeSignalMapper
{
    /// <summary>Monta a evidência de contenção a partir do sinal de runtime.</summary>
    /// <param name="signal">O sinal normalizado.</param>
    public static WorkloadEvidence ToEvidence(RuntimeSignal signal)
    {
        System.ArgumentNullException.ThrowIfNull(signal);
        var abuse = RuntimeSensorSignals.ForKind(signal.Kind);
        var evidence = new ContainmentEvidence
        {
            Path = signal.Path,
            EgressHost = signal.EgressHost,
        };
        return new WorkloadEvidence(abuse, ContainmentTargetKinds.Self, SourceIp: null, evidence);
    }
}
