namespace KestrelWard.Core.Runtime;

using System;
using System.Text.Json;

/// <summary>
/// Adaptador para a saída JSON do <see href="https://falco.org">Falco</see> (<c>json_output=true</c>). Cada linha é
/// um alerta com <c>rule</c>, <c>priority</c> e <c>output_fields</c>. Best-effort: mapeia os campos comuns
/// (<c>proc.cmdline</c>/<c>proc.exepath</c>, <c>fd.name</c>, <c>container.name</c>, host de egresso) para um
/// <see cref="RuntimeSignal"/>; não é um parser do schema completo do Falco.
/// </summary>
public static class FalcoEventParser
{
    /// <summary>Converte uma linha JSON de alerta do Falco em um <see cref="RuntimeSignal"/>, ou <c>null</c> se inválida.</summary>
    /// <param name="json">A linha JSON do alerta.</param>
    public static RuntimeSignal? ParseLine(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return null;
        }

        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return null;
            }

            var rule = GetString(root, "rule") ?? "";
            var severity = RuntimeHeuristics.NormalizePriority(GetString(root, "priority"));

            string? cmdline = null, exepath = null, fileName = null, container = null, host = null, pod = null, ns = null, eventType = null;
            if (root.TryGetProperty("output_fields", out var fields) && fields.ValueKind == JsonValueKind.Object)
            {
                cmdline = GetString(fields, "proc.cmdline");
                exepath = GetString(fields, "proc.exepath");
                fileName = GetString(fields, "fd.name");
                container = GetString(fields, "container.name") ?? GetString(fields, "container.id");
                pod = GetString(fields, "k8s.pod.name");
                ns = GetString(fields, "k8s.ns.name");
                eventType = GetString(fields, "evt.type");
                host = GetString(fields, "fd.sip") ?? GetString(fields, "fd.rip")
                    ?? RuntimeHeuristics.RemoteHost(GetString(fields, "fd.name"));
            }

            var (kind, path, egress) = Classify(rule, cmdline, exepath, fileName, host, eventType);

            return new RuntimeSignal
            {
                Kind = kind,
                Source = "falco",
                RuleName = rule.Length > 0 ? rule : "(sem regra)",
                Workload = pod ?? container,
                PodName = pod,
                PodNamespace = ns,
                Path = path,
                EgressHost = egress,
                SeverityHint = severity,
            };
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static (RuntimeSignalKind, string? path, string? egress) Classify(
        string rule, string? cmdline, string? exepath, string? fileName, string? host, string? eventType)
    {
        if (RuntimeHeuristics.LooksLikePrivilegeEscalation(rule))
        {
            return (RuntimeSignalKind.PrivilegeEscalation, exepath ?? RuntimeHeuristics.BinaryOf(cmdline), null);
        }
        if (RuntimeHeuristics.IsSuspiciousHost(host))
        {
            return (RuntimeSignalKind.SuspiciousEgress, null, host);
        }
        if (RuntimeHeuristics.IsSensitivePath(fileName))
        {
            return (RuntimeSignalKind.SensitiveFileAccess, RuntimeHeuristics.StablePath(fileName), null);
        }

        // O binário só caracteriza um spawn se o evento É uma execução: um app Python que faz um connect também tem um
        // interpretador como processo, e não pode virar "shell no contêiner".
        var isExec = eventType is null || eventType.StartsWith("exec", StringComparison.OrdinalIgnoreCase);
        if ((isExec && (RuntimeHeuristics.IsShellOrInterpreter(cmdline) || RuntimeHeuristics.IsShellOrInterpreter(exepath)))
            || rule.ToLowerInvariant().Contains("shell") || rule.ToLowerInvariant().Contains("terminal"))
        {
            return (RuntimeSignalKind.ProcessSpawn, exepath ?? RuntimeHeuristics.BinaryOf(cmdline), null);
        }
        return (RuntimeSignalKind.Unknown, exepath ?? fileName, null);
    }

    private static string? GetString(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
}
