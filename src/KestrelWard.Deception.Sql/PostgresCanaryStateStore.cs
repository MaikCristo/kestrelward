namespace KestrelWard.Deception.Sql;

using System.Threading.Channels;
using KestrelWard.Core.Deception;

/// <summary>
/// Backend distribuível de estado de Cyber Deception sobre Postgres (ex.: Cloud SQL), compartilhado entre réplicas.
/// </summary>
/// <remarks>
/// <para>
/// <b>Hot-path seguro:</b> as leituras (<see cref="TryGetToken"/>, <see cref="IsIpBlocked"/>) resolvem apenas a
/// partir de um cache em memória (<see cref="InMemoryCanaryStateStore"/>), nunca tocando o banco — respeitando a
/// regra do CLAUDE.md de não executar I/O de rede síncrono no <c>CanaryTrapMiddleware</c>.
/// </para>
/// <para>
/// <b>Write-through assíncrono:</b> cada escrita (token emitido, IP bloqueado) atualiza o cache imediatamente e é
/// enfileirada num <see cref="Channel"/> ilimitado — eventos de canary são raros por natureza — para persistência
/// no Postgres pelo <see cref="PostgresCanaryStateSyncService"/>. Esse mesmo serviço recarrega periodicamente a
/// blocklist compartilhada no cache, de modo que um IP contido numa réplica passa a ser bloqueado nas demais em
/// poucos segundos.
/// </para>
/// </remarks>
public sealed class PostgresCanaryStateStore : ICanaryStateStore
{
    private readonly InMemoryCanaryStateStore _cache;
    private readonly Channel<PendingWrite> _writes = Channel.CreateUnbounded<PendingWrite>(
        new UnboundedChannelOptions { SingleReader = true, SingleWriter = false });

    /// <summary>Inicializa o store distribuído com um cache local opcional (em memória por padrão).</summary>
    public PostgresCanaryStateStore(InMemoryCanaryStateStore? cache = null)
    {
        _cache = cache ?? new InMemoryCanaryStateStore();
    }

    /// <summary>Fila de escritas pendentes consumida pelo serviço de sincronização.</summary>
    internal ChannelReader<PendingWrite> PendingWrites => _writes.Reader;

    /// <summary>Cache local usado tanto para leituras do hot-path quanto para aplicar a blocklist vinda do banco.</summary>
    internal InMemoryCanaryStateStore Cache => _cache;

    /// <inheritdoc />
    public void SaveToken(CanaryTokenRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        _cache.SaveToken(record);
        _writes.Writer.TryWrite(PendingWrite.ForToken(record));
    }

    /// <inheritdoc />
    public bool TryGetToken(string token, out CanaryTokenRecord? record) => _cache.TryGetToken(token, out record);

    /// <inheritdoc />
    public void BlockIp(string ipAddress, DateTimeOffset untilUtc)
    {
        if (string.IsNullOrWhiteSpace(ipAddress) || ipAddress == "unknown")
        {
            return;
        }
        _cache.BlockIp(ipAddress, untilUtc);
        _writes.Writer.TryWrite(PendingWrite.ForBlockedIp(ipAddress, untilUtc));
    }

    /// <inheritdoc />
    public bool IsIpBlocked(string ipAddress) => _cache.IsIpBlocked(ipAddress);

    /// <summary>Uma escrita pendente a ser persistida no Postgres (upsert de token ou de IP bloqueado).</summary>
    internal readonly record struct PendingWrite(
        PendingWriteKind Kind,
        CanaryTokenRecord? Token,
        string? Ip,
        DateTimeOffset UntilUtc)
    {
        public static PendingWrite ForToken(CanaryTokenRecord record) =>
            new(PendingWriteKind.Token, record, null, default);

        public static PendingWrite ForBlockedIp(string ip, DateTimeOffset untilUtc) =>
            new(PendingWriteKind.BlockedIp, null, ip, untilUtc);
    }

    /// <summary>Tipo de escrita pendente.</summary>
    internal enum PendingWriteKind
    {
        /// <summary>Upsert de um registro de Canary Credential emitido.</summary>
        Token,

        /// <summary>Upsert de um IP bloqueado.</summary>
        BlockedIp
    }
}
