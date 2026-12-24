namespace KestrelWard.Core.Runtime;

using System;
using System.Linq;

/// <summary>
/// Heurística compartilhada pelos adaptadores de sensor (Falco/Tetragon) para classificar um evento bruto em um
/// <see cref="RuntimeSignalKind"/>. Best-effort e conservadora: na dúvida, <see cref="RuntimeSignalKind.Unknown"/>
/// (que é gated pela severidade). Não substitui as regras do próprio sensor; só traduz o resultado delas.
/// </summary>
public static class RuntimeHeuristics
{
    private static readonly string[] ShellBinaries =
        { "sh", "bash", "zsh", "dash", "ash", "busybox", "ksh", "nc", "ncat", "netcat", "socat" };

    private static readonly string[] ScriptInterpreters = { "python", "python3", "perl", "ruby", "php" };

    private static readonly string[] SensitivePathMarkers =
    {
        "/etc/shadow", "/etc/passwd", "/root/.ssh", "/.ssh/id_", "id_rsa", ".aws/credentials",
        ".config/gcloud", "/var/run/secrets/kubernetes.io", "serviceaccount/token", ".kube/config", ".docker/config.json",
    };

    private static readonly string[] SuspiciousHostMarkers =
    {
        "169.254.169.254", "metadata.google.internal", "100.100.100.200", "fd00:ec2::254",
    };

    private static readonly string[] PrivEscMarkers =
    {
        "setuid", "privilege", "escalat", "escape", "capset", "ptrace", "/proc/sys/kernel", "mount", "sudo",
    };

    /// <summary>Normaliza a prioridade textual do Falco (ou similar) para severidade 1–5.</summary>
    /// <param name="priority">A prioridade textual (ex.: <c>Critical</c>, <c>Warning</c>).</param>
    public static int NormalizePriority(string? priority) => (priority ?? "").Trim().ToLowerInvariant() switch
    {
        "emergency" or "alert" or "critical" => 5,
        "error" => 4,
        "warning" => 3,
        "notice" => 2,
        "informational" or "info" or "debug" => 1,
        _ => 3,
    };

    /// <summary>
    /// Extrai o host de destino de um <c>fd.name</c> do Falco (<c>origem:porta-&gt;destino:porta</c>). Sem isso a porta
    /// efêmera de origem entraria na chave de deduplicação e cada conexão viraria um alerta novo. Um valor que não é
    /// tupla (IP puro, caminho de arquivo) volta como veio.
    /// </summary>
    /// <param name="value">O IP, host ou tupla de conexão.</param>
    public static string? RemoteHost(string? value)
    {
        var arrow = value?.IndexOf("->", StringComparison.Ordinal) ?? -1;
        if (arrow < 0)
        {
            return value;
        }

        var remote = value![(arrow + 2)..];
        var port = remote.LastIndexOf(':');
        return port > 0 ? remote[..port] : remote;
    }

    /// <summary>
    /// O binário de uma linha de comando, sem os argumentos: argumentos podem carregar senha ou token, e a evidência
    /// só leva metadados.
    /// </summary>
    /// <param name="commandLine">A linha de comando observada pelo sensor.</param>
    public static string? BinaryOf(string? commandLine) =>
        string.IsNullOrWhiteSpace(commandLine)
            ? null
            : commandLine.Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries)[0];

    private static string LastSegmentName(string value)
    {
        var trimmed = value.Trim();
        var cut = trimmed.IndexOfAny(new[] { ' ', '\t' });
        if (cut > 0)
        {
            trimmed = trimmed[..cut];
        }
        var slash = trimmed.LastIndexOf('/');
        return (slash >= 0 ? trimmed[(slash + 1)..] : trimmed).ToLowerInvariant();
    }

    /// <summary>Se o comando/binário aparenta ser um shell ou interpretador interativo.</summary>
    /// <param name="commandOrBinary">O cmdline ou caminho do binário.</param>
    public static bool IsShellOrInterpreter(string? commandOrBinary)
    {
        if (string.IsNullOrWhiteSpace(commandOrBinary))
        {
            return false;
        }
        var name = LastSegmentName(commandOrBinary);
        return ShellBinaries.Contains(name) || ScriptInterpreters.Contains(name);
    }

    /// <summary>Se o caminho aponta para um arquivo sensível conhecido (credenciais/segredos).</summary>
    /// <param name="path">O caminho de arquivo.</param>
    public static bool IsSensitivePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }
        var lower = path.ToLowerInvariant();
        return SensitivePathMarkers.Any(lower.Contains);
    }

    /// <summary>Se o host/IP é um destino de egresso suspeito (endpoint de metadados da nuvem).</summary>
    /// <param name="host">O host ou IP de destino.</param>
    public static bool IsSuspiciousHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return false;
        }
        var lower = host.ToLowerInvariant();
        return SuspiciousHostMarkers.Any(lower.Contains);
    }

    /// <summary>Se o texto (nome de regra/política) sugere elevação de privilégio ou escape.</summary>
    /// <param name="text">O texto a inspecionar.</param>
    public static bool LooksLikePrivilegeEscalation(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }
        var lower = text.ToLowerInvariant();
        return PrivEscMarkers.Any(lower.Contains);
    }
}
