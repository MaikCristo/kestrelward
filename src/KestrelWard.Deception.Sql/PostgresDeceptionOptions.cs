namespace KestrelWard.Deception.Sql;

/// <summary>
/// Opções do backend Postgres de estado de Cyber Deception do KestrelWard.
/// </summary>
/// <remarks>
/// Vinculado por padrão à seção <c>KestrelWard:Postgres</c> da configuração. Reutiliza uma instância Cloud SQL
/// existente (custo marginal próximo de zero), mantendo o <c>KestrelWard.Core</c> livre de dependências pesadas.
/// </remarks>
public sealed class PostgresDeceptionOptions
{
    /// <summary>Nome padrão da seção de configuração.</summary>
    public const string SectionName = "KestrelWard:Postgres";

    /// <summary>
    /// Connection string Npgsql. Em Cloud Run com Cloud SQL, use o socket Unix, ex.:
    /// <c>Host=/cloudsql/PROJ:REGIAO:INSTANCIA;Username=...;Password=...;Database=...</c>.
    /// </summary>
    public string ConnectionString { get; set; } = string.Empty;

    /// <summary>Intervalo (segundos) de sincronização da blocklist compartilhada para o cache local. Padrão: 5.</summary>
    public int SyncIntervalSeconds { get; set; } = 5;

    /// <summary>Prefixo das tabelas criadas/consultadas. Padrão: <c>kestrelward_</c>.</summary>
    public string TablePrefix { get; set; } = "kestrelward_";
}
