namespace KestrelWard.Core.Configuration;

using System.Collections.Generic;

/// <summary>
/// Opções do sensor de runtime (Etapa 18): ingestão de sinais de um detector in-workload (Falco/Tetragon/próprio) e
/// encaminhamento ao caminho de contenção assinado da Etapa 11. <b>Opt-in</b>: só tem efeito quando
/// <c>AddKestrelWardRuntimeSensor</c> é chamado e uma <c>IRuntimeSignalSource</c> é registrada. Seção de binding:
/// <c>KestrelWard:RuntimeSensor</c>.
/// </summary>
public sealed class RuntimeSensorOptions
{
    /// <summary>Seção de configuração.</summary>
    public const string SectionName = "KestrelWard:RuntimeSensor";

    /// <summary>Liga o consumo de sinais de runtime. Padrão <c>false</c> (desligado).</summary>
    public bool Enabled { get; set; }

    /// <summary>
    /// Severidade mínima (1–5) para encaminhar um sinal à contenção; abaixo disso é descartado. Padrão 3. Para sinais de
    /// natureza reconhecida vale a maior entre a do sensor e a do catálogo <c>KW-RUNTIME-*</c>; para os não
    /// reconhecidos, só a do sensor. Para calar uma regra ruidosa, use <see cref="IgnoredRuleNames"/>.
    /// </summary>
    public int MinSeverity { get; set; } = 3;

    /// <summary>
    /// Namespace do pod do app. Só eventos do próprio pod (<c>KestrelWard:Workload:InstanceId</c> ou <c>HOSTNAME</c>) viram
    /// sinal; preencha para distinguir também pods de mesmo nome em namespaces diferentes (StatefulSet). Padrão vazio.
    /// </summary>
    public string? PodNamespace { get; set; }

    /// <summary>Nomes de regra do sensor de origem a ignorar (ruído conhecido/benigno). Padrão vazio.</summary>
    public List<string> IgnoredRuleNames { get; set; } = new();
}
