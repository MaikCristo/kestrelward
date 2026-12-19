namespace KestrelWard.Deception.Sql;

using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Npgsql;

/// <summary>
/// Serviço em background que (1) cria o schema, (2) persiste de forma assíncrona as escritas enfileiradas pelo
/// <see cref="PostgresCanaryStateStore"/> e (3) recarrega periodicamente a blocklist compartilhada do Postgres
/// para o cache local, propagando a contenção de IP entre réplicas.
/// </summary>
/// <remarks>
/// <b>Padrão de Projeto / Princípio:</b> Write-Behind Cache + Periodic Refresh (fail-safe: falhas de banco são
/// registradas, nunca derrubam o pipeline HTTP; o cache local segue respondendo o hot-path).
/// </remarks>
public sealed class PostgresCanaryStateSyncService : BackgroundService
{
    private readonly PostgresCanaryStateStore _store;
    private readonly PostgresDeceptionOptions _options;
    private readonly ILogger<PostgresCanaryStateSyncService> _logger;
    private readonly string _blockedIpsTable;
    private readonly string _tokensTable;
    private NpgsqlDataSource? _dataSource;

    /// <summary>Inicializa o serviço de sincronização.</summary>
    public PostgresCanaryStateSyncService(
        PostgresCanaryStateStore store,
        IOptions<PostgresDeceptionOptions> options,
        ILogger<PostgresCanaryStateSyncService> logger)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));

        var prefix = string.IsNullOrWhiteSpace(_options.TablePrefix) ? "kestrelward_" : _options.TablePrefix;
        _blockedIpsTable = prefix + "blocked_ips";
        _tokensTable = prefix + "canary_tokens";
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (string.IsNullOrWhiteSpace(_options.ConnectionString))
        {
            _logger.LogError(
                "[KestrelWard][Postgres] ConnectionString vazia em KestrelWard:Postgres. O estado de deception permanece apenas local (cache em memória).");
            return;
        }

        try
        {
            _dataSource = NpgsqlDataSource.Create(_options.ConnectionString);
            await EnsureSchemaAsync(stoppingToken);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex,
                "[KestrelWard][Postgres] Falha ao inicializar o backend de deception. Operando apenas com cache local.");
            return;
        }

        var drainTask = DrainWritesAsync(stoppingToken);
        var refreshTask = RefreshBlocklistLoopAsync(stoppingToken);
        await Task.WhenAll(drainTask, refreshTask);
    }

    private async Task DrainWritesAsync(CancellationToken stoppingToken)
    {
        try
        {
            await foreach (var write in _store.PendingWrites.ReadAllAsync(stoppingToken))
            {
                try
                {
                    await PersistAsync(write, stoppingToken);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogWarning(ex, "[KestrelWard][Postgres] Falha ao persistir escrita de deception; mantida em cache local.");
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Encerramento normal.
        }
    }

    private async Task RefreshBlocklistLoopAsync(CancellationToken stoppingToken)
    {
        var interval = TimeSpan.FromSeconds(Math.Max(1, _options.SyncIntervalSeconds));
        using var timer = new PeriodicTimer(interval);

        do
        {
            try
            {
                await RefreshBlocklistAsync(stoppingToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogWarning(ex, "[KestrelWard][Postgres] Falha ao recarregar a blocklist compartilhada; cache local inalterado.");
            }
        }
        while (await SafeWaitAsync(timer, stoppingToken));
    }

    private static async Task<bool> SafeWaitAsync(PeriodicTimer timer, CancellationToken stoppingToken)
    {
        try
        {
            return await timer.WaitForNextTickAsync(stoppingToken);
        }
        catch (OperationCanceledException)
        {
            return false;
        }
    }

    private async Task EnsureSchemaAsync(CancellationToken ct)
    {
        const string ddlTemplate = @"
CREATE TABLE IF NOT EXISTS {0} (
    ip text PRIMARY KEY,
    until_utc timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS {1} (
    token text PRIMARY KEY,
    key_id text NOT NULL,
    rule_id text NOT NULL,
    trigger_path text NOT NULL,
    issued_to_ip text NOT NULL,
    issued_at_utc timestamptz NOT NULL,
    expires_at_utc timestamptz NOT NULL
);";
        var ddl = string.Format(System.Globalization.CultureInfo.InvariantCulture, ddlTemplate, _blockedIpsTable, _tokensTable);
        await using var cmd = _dataSource!.CreateCommand(ddl);
        await cmd.ExecuteNonQueryAsync(ct);
        _logger.LogInformation("[KestrelWard][Postgres] Schema de deception pronto ({BlockedIps}, {Tokens}).", _blockedIpsTable, _tokensTable);
    }

    private async Task PersistAsync(PostgresCanaryStateStore.PendingWrite write, CancellationToken ct)
    {
        if (write.Kind == PostgresCanaryStateStore.PendingWriteKind.BlockedIp && write.Ip is not null)
        {
            var sql = $@"INSERT INTO {_blockedIpsTable} (ip, until_utc) VALUES (@ip, @until)
                        ON CONFLICT (ip) DO UPDATE SET until_utc = GREATEST({_blockedIpsTable}.until_utc, EXCLUDED.until_utc);";
            await using var cmd = _dataSource!.CreateCommand(sql);
            cmd.Parameters.AddWithValue("ip", write.Ip);
            cmd.Parameters.AddWithValue("until", write.UntilUtc.UtcDateTime);
            await cmd.ExecuteNonQueryAsync(ct);
        }
        else if (write.Kind == PostgresCanaryStateStore.PendingWriteKind.Token && write.Token is not null)
        {
            var r = write.Token;
            var sql = $@"INSERT INTO {_tokensTable} (token, key_id, rule_id, trigger_path, issued_to_ip, issued_at_utc, expires_at_utc)
                        VALUES (@token, @key_id, @rule_id, @trigger_path, @issued_to_ip, @issued_at, @expires_at)
                        ON CONFLICT (token) DO NOTHING;";
            await using var cmd = _dataSource!.CreateCommand(sql);
            cmd.Parameters.AddWithValue("token", r.Token);
            cmd.Parameters.AddWithValue("key_id", r.KeyId);
            cmd.Parameters.AddWithValue("rule_id", r.RuleId);
            cmd.Parameters.AddWithValue("trigger_path", r.TriggerPath);
            cmd.Parameters.AddWithValue("issued_to_ip", r.IssuedToIp);
            cmd.Parameters.AddWithValue("issued_at", r.IssuedAtUtc.UtcDateTime);
            cmd.Parameters.AddWithValue("expires_at", r.ExpiresAtUtc.UtcDateTime);
            await cmd.ExecuteNonQueryAsync(ct);
        }
    }

    private async Task RefreshBlocklistAsync(CancellationToken ct)
    {
        // Remove expirados (housekeeping leve) e recarrega os ativos no cache local.
        await using (var cleanup = _dataSource!.CreateCommand(
            $"DELETE FROM {_blockedIpsTable} WHERE until_utc < now(); DELETE FROM {_tokensTable} WHERE expires_at_utc < now();"))
        {
            await cleanup.ExecuteNonQueryAsync(ct);
        }

        await using var cmd = _dataSource!.CreateCommand($"SELECT ip, until_utc FROM {_blockedIpsTable} WHERE until_utc >= now();");
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        var count = 0;
        while (await reader.ReadAsync(ct))
        {
            var ip = reader.GetString(0);
            var until = new DateTimeOffset(reader.GetDateTime(1).ToUniversalTime(), TimeSpan.Zero);
            _store.Cache.BlockIp(ip, until);
            count++;
        }

        _logger.LogDebug("[KestrelWard][Postgres] Blocklist compartilhada sincronizada: {Count} IP(s) ativos.", count);
    }

    /// <inheritdoc />
    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await base.StopAsync(cancellationToken);
        if (_dataSource is not null)
        {
            await _dataSource.DisposeAsync();
        }
    }
}
