namespace KestrelWard.Core.Runtime;

using System;
using System.Text.Json;

/// <summary>
/// Adaptador para os eventos JSON do <see href="https://tetragon.io">Tetragon</see> (ex.: <c>tetra getevents -o json</c>).
/// Reconhece <c>process_exec</c> (binário/argumentos) e <c>process_kprobe</c>/<c>process_tracepoint</c>/<c>process_uprobe</c>
/// (args de arquivo/socket). Best-effort sobre os campos comuns, não o schema completo do Tetragon.
/// </summary>
public static class TetragonEventParser
{
    private static readonly string[] EventKeys =
        { "process_exec", "process_kprobe", "process_tracepoint", "process_uprobe" };

    /// <summary>Converte uma linha JSON de evento do Tetragon em um <see cref="RuntimeSignal"/>, ou <c>null</c> se inválida/irrelevante.</summary>
    /// <param name="json">A linha JSON do evento.</param>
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

            string? wrapperKey = null;
            JsonElement ev = default;
            foreach (var key in EventKeys)
            {
                if (root.TryGetProperty(key, out ev) && ev.ValueKind == JsonValueKind.Object)
                {
                    wrapperKey = key;
                    break;
                }
            }
            if (wrapperKey is null)
            {
                return null;
            }

            string? binary = null, workload = null, ns = null;
            if (ev.TryGetProperty("process", out var process) && process.ValueKind == JsonValueKind.Object)
            {
                binary = GetString(process, "binary");
                if (process.TryGetProperty("pod", out var pod) && pod.ValueKind == JsonValueKind.Object)
                {
                    workload = GetString(pod, "name");
                    ns = GetString(pod, "namespace");
                }
            }

            var policy = GetString(ev, "policy_name") ?? GetString(ev, "function_name") ?? wrapperKey;
            var (kind, path, egress, severity) = Classify(wrapperKey, ev, binary, policy);

            return new RuntimeSignal
            {
                Kind = kind,
                Source = "tetragon",
                RuleName = policy,
                Workload = workload,
                PodName = workload,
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

    private static (RuntimeSignalKind, string? path, string? egress, int severity) Classify(
        string wrapperKey, JsonElement ev, string? binary, string policy)
    {
        if (RuntimeHeuristics.LooksLikePrivilegeEscalation(policy))
        {
            return (RuntimeSignalKind.PrivilegeEscalation, binary, null, 5);
        }

        if (wrapperKey == "process_exec")
        {
            if (RuntimeHeuristics.IsShellOrInterpreter(binary))
            {
                return (RuntimeSignalKind.ProcessSpawn, binary, null, 4);
            }

            // O Tetragon emite todo exec, não só os suspeitos: é telemetria, não anomalia.
            return (RuntimeSignalKind.Unknown, binary, null, 1);
        }

        // kprobe/tracepoint/uprobe: inspeciona os args por arquivo sensível ou socket de egresso.
        if (ev.TryGetProperty("args", out var args) && args.ValueKind == JsonValueKind.Array)
        {
            foreach (var arg in args.EnumerateArray())
            {
                if (arg.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }
                if (arg.TryGetProperty("file_arg", out var fileArg) && fileArg.ValueKind == JsonValueKind.Object)
                {
                    var p = GetString(fileArg, "path");
                    if (RuntimeHeuristics.IsSensitivePath(p))
                    {
                        return (RuntimeSignalKind.SensitiveFileAccess, RuntimeHeuristics.StablePath(p), null, 4);
                    }
                }
                if (arg.TryGetProperty("sock_arg", out var sockArg) && sockArg.ValueKind == JsonValueKind.Object)
                {
                    var daddr = GetString(sockArg, "daddr");
                    if (RuntimeHeuristics.IsSuspiciousHost(daddr))
                    {
                        return (RuntimeSignalKind.SuspiciousEgress, null, daddr, 4);
                    }
                }
            }
        }

        // Uma política casou, mas nada nos argumentos é suspeito (ex.: conexão comum vista por uma política de tcp_connect).
        return (RuntimeSignalKind.Unknown, binary, null, 2);
    }

    private static string? GetString(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
}
