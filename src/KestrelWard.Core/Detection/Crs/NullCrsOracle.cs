namespace KestrelWard.Core.Detection.Crs;

using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Oráculo nulo: o padrão quando a integração com o sidecar está desligada. Nunca consulta nada e sempre devolve
/// <see cref="CrsOracleVerdict.Unavailable"/> — mantém o Core leve e offline por padrão.
/// </summary>
public sealed class NullCrsOracle : ICrsOracle
{
    /// <summary>Instância compartilhada (sem estado).</summary>
    public static NullCrsOracle Instance { get; } = new();

    /// <inheritdoc />
    public bool Enabled => false;

    /// <inheritdoc />
    public ValueTask<CrsOracleVerdict> EvaluateAsync(CrsOracleRequest request, CancellationToken cancellationToken = default) =>
        new(CrsOracleVerdict.Unavailable);
}
