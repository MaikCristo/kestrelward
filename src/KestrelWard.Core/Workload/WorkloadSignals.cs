namespace KestrelWard.Core.Workload;

using System.Net;
using KestrelWard.Core.Abuse;
using KestrelWard.Core.Configuration;

/// <summary>
/// Etapa 11: sinais de que o atacante passou da borda e o <b>workload</b> pode estar comprometido. São raros por
/// construção: cada um exige algo que tráfego legítimo não faz (usar uma credencial que só existe como isca, executar um
/// script dentro da pasta de uploads, o próprio app chamar o serviço de metadados por um cliente que não devia).
/// </summary>
public static class WorkloadSignals
{
    /// <summary>Credencial isca reusada a partir de uma rede interna: movimento lateral de dentro do ambiente.</summary>
    public static readonly AbuseSignal CanaryInternalReuse = new(
        "KW-WORKLOAD-CANARY-INTERNAL", 5, MayBlock: true, AlertOnly: false, "CWE-522", "T1552",
        "Credencial isca reusada de dentro da rede: provável workload interno comprometido (movimento lateral)");

    /// <summary>Arquivo executável sob a pasta de uploads respondeu com sucesso: web shell provável.</summary>
    public static readonly AbuseSignal WebShell = new(
        "KW-WORKLOAD-WEBSHELL", 5, MayBlock: true, AlertOnly: false, "CWE-434", "T1505.003",
        "Script executado a partir da pasta de uploads respondeu com sucesso: web shell provável");

    /// <summary>Credencial isca plantada no próprio workload saiu numa chamada de saída: alguém leu os segredos dele.</summary>
    public static readonly AbuseSignal EgressCanary = new(
        "KW-WORKLOAD-EGRESS-CANARY", 5, MayBlock: false, AlertOnly: false, "CWE-522", "T1552.001",
        "Credencial isca plantada no workload foi usada numa chamada de saída: segredos do workload foram lidos");

    /// <summary>Cliente HTTP do app chamou o serviço de metadados de nuvem (SSRF bem-sucedido ou pós-exploração).</summary>
    public static readonly AbuseSignal EgressMetadata = new(
        "KW-WORKLOAD-EGRESS-METADATA", 5, MayBlock: false, AlertOnly: false, "CWE-918", "T1552.005",
        "Chamada de saída ao serviço de metadados de nuvem: roubo de credencial da conta de serviço");

    /// <summary>Todos os sinais, por id.</summary>
    public static IReadOnlyDictionary<string, AbuseSignal> ById { get; } = new[]
    {
        CanaryInternalReuse, WebShell, EgressCanary, EgressMetadata,
    }.ToDictionary(s => s.Id, StringComparer.Ordinal);
}

/// <summary>Regras puras (sem estado) que reconhecem a evidência de workload comprometido.</summary>
public static class WorkloadEvidenceRules
{
    /// <summary>
    /// <c>true</c> quando o caminho aponta um arquivo executável dentro de uma pasta de uploads e a resposta foi 2xx.
    /// Considera qualquer segmento após o prefixo (<c>/uploads/a/shell.php/x</c> e <c>shell.php;.jpg</c> contam).
    /// </summary>
    public static bool IsWebShellHit(string? path, int statusCode, WorkloadOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (statusCode is < 200 or > 299 || string.IsNullOrEmpty(path))
        {
            return false;
        }

        string? rest = null;
        foreach (var prefix in options.UploadPaths)
        {
            if (!string.IsNullOrEmpty(prefix) && path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                rest = path[prefix.Length..];
                break;
            }
        }

        if (string.IsNullOrEmpty(rest))
        {
            return false;
        }

        foreach (var segment in rest.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            // "shell.php;.jpg" (truque do IIS) e "shell.php%00.jpg" já decodificado: corta no primeiro separador.
            var name = segment;
            var cut = name.IndexOfAny(new[] { ';', '\0', ':' });
            if (cut >= 0)
            {
                name = name[..cut];
            }

            name = name.TrimEnd('.', ' ');
            foreach (var ext in options.ScriptExtensions)
            {
                if (!string.IsNullOrEmpty(ext) && name.EndsWith(ext, StringComparison.OrdinalIgnoreCase) && name.Length > ext.Length)
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary><c>true</c> quando o IP pertence a alguma das redes (CIDR) informadas. Entradas inválidas são ignoradas.</summary>
    public static bool IsInNetworks(string? ip, IEnumerable<string> networks)
    {
        if (string.IsNullOrWhiteSpace(ip) || !IPAddress.TryParse(ip, out var address))
        {
            return false;
        }

        return IsInNetworks(address, networks);
    }

    /// <summary><c>true</c> quando o endereço pertence a alguma das redes (CIDR). IPv4 mapeado em IPv6 é tratado como IPv4.</summary>
    public static bool IsInNetworks(IPAddress address, IEnumerable<string> networks)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        foreach (var cidr in networks ?? Array.Empty<string>())
        {
            if (!string.IsNullOrWhiteSpace(cidr) && System.Net.IPNetwork.TryParse(cidr.Trim(), out var network) && network.Contains(address))
            {
                return true;
            }
        }

        return false;
    }
}
