namespace KestrelWard.Core.Tests;

using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using KestrelWard.Core.Detection;
using KestrelWard.Core.Detection.Crs;
using YamlDotNet.Serialization;

/// <summary>
/// Etapa 19 (incremento 3): execução, in-process e em C#, dos testes de regressão do OWASP CRS no formato FTW
/// (o mesmo que a ferramenta oficial <c>go-ftw</c> consome). Como aqui não há Go nem servidor HTTP, cada requisição
/// do teste é passada direto pelo <see cref="IRequestSignatureInspector"/> — determinístico e sem rede.
/// </summary>
/// <remarks>
/// Não comparamos ids de regra (os nossos não são os do CRS), então medimos <b>concordância de detecção</b>: dos testes
/// que o CRS espera que disparem, quantos o nosso motor sinaliza; dos que espera que passem, quantos ele deixa quietos.
/// </remarks>
public sealed record FtwStage(string Label, string Uri, string? UserAgent, string? Body, bool ExpectsDetection, bool ExpectsClean);

/// <summary>Resultado agregado da suíte FTW contra o motor.</summary>
public sealed record CrsParityReport(int PositiveTotal, int PositiveDetected, int NegativeTotal, int NegativeClean, int Indeterminate)
{
    /// <summary>Fração dos testes positivos (CRS espera disparo) que o nosso motor sinalizou.</summary>
    public double DetectionRate => PositiveTotal == 0 ? 0 : (double)PositiveDetected / PositiveTotal;

    /// <summary>Fração dos testes negativos (CRS espera passagem) em que o nosso motor ficou quieto.</summary>
    public double CleanRate => NegativeTotal == 0 ? 0 : (double)NegativeClean / NegativeTotal;

    /// <summary>Linha única legível para log/documentação.</summary>
    public override string ToString() => string.Create(CultureInfo.InvariantCulture,
        $"positivos {PositiveDetected}/{PositiveTotal} ({DetectionRate:P1}), negativos limpos {NegativeClean}/{NegativeTotal} ({CleanRate:P1}), indeterminados {Indeterminate}");
}

/// <summary>Carrega e roda testes FTW contra um <see cref="IRequestSignatureInspector"/>.</summary>
public static class FtwTestRunner
{
    private static readonly IDeserializer Yaml = new DeserializerBuilder().Build();

    /// <summary>Lê todos os <c>*.yaml</c>/<c>*.yml</c> (recursivo) de um diretório de testes FTW.</summary>
    /// <remarks>Arquivos ilegíveis são pulados — ex.: um teste de web-shell com payload real que o antivírus bloqueia.</remarks>
    public static IReadOnlyList<FtwStage> LoadDirectory(string dir)
    {
        var stages = new List<FtwStage>();
        var files = Directory.EnumerateFiles(dir, "*.yaml", SearchOption.AllDirectories)
            .Concat(Directory.EnumerateFiles(dir, "*.yml", SearchOption.AllDirectories));
        foreach (var f in files)
        {
            string text;
            try { text = File.ReadAllText(f); }
            catch (IOException) { continue; }
            catch (System.UnauthorizedAccessException) { continue; }
            stages.AddRange(ParseFile(text));
        }

        return stages;
    }

    /// <summary>Parseia um documento FTW (tolerante às variações de formato da go-ftw).</summary>
    public static IReadOnlyList<FtwStage> ParseFile(string yaml)
    {
        var stages = new List<FtwStage>();
        object? root;
        try { root = Yaml.Deserialize<object>(new StringReader(yaml)); }
        catch { return stages; }

        var doc = AsMap(root);
        if (doc is null) { return stages; }

        var ruleId = Str(Get(doc, "rule_id")) ?? "?";
        foreach (var test in AsList(Get(doc, "tests")))
        {
            var testMap = AsMap(test);
            if (testMap is null) { continue; }
            var title = Str(Get(testMap, "test_title")) ?? Str(Get(testMap, "test_id")) ?? "?";

            foreach (var stageItem in AsList(Get(testMap, "stages")))
            {
                // Formato novo: input/output direto no item; formato antigo: aninhado em 'stage'.
                var stageMap = AsMap(stageItem);
                if (stageMap is null) { continue; }
                var inner = AsMap(Get(stageMap, "stage")) ?? stageMap;

                var input = AsMap(Get(inner, "input"));
                var output = AsMap(Get(inner, "output"));
                if (input is null) { continue; }

                var uri = Str(Get(input, "uri")) ?? "/";
                var body = Str(Get(input, "data"));
                string? ua = null;
                var headers = AsMap(Get(input, "headers"));
                if (headers is not null)
                {
                    foreach (var kv in headers)
                    {
                        if (string.Equals(Str(kv.Key), "User-Agent", System.StringComparison.OrdinalIgnoreCase))
                        {
                            ua = Str(kv.Value);
                        }
                    }
                }

                var (expectsDetection, expectsClean) = Classify(output);
                stages.Add(new FtwStage($"{ruleId}/{title}", uri, ua, body, expectsDetection, expectsClean));
            }
        }

        return stages;
    }

    /// <summary>
    /// Roda os estágios contra o inspetor e agrega a concordância de detecção. Com <paramref name="anomalyThreshold"/>,
    /// a decisão é a do CRS de verdade — <b>bloquear quando o score de anomalia cruza o limiar</b> (via
    /// <see cref="CrsAnomalyScorer"/>), e não "alguma regra disparou"; sem ele, basta uma regra casar.
    /// </summary>
    public static CrsParityReport Run(IEnumerable<FtwStage> stages, IRequestSignatureInspector inspector, int? anomalyThreshold = null)
    {
        int pTot = 0, pDet = 0, nTot = 0, nClean = 0, ind = 0;
        foreach (var s in stages)
        {
            bool detected;
            if (anomalyThreshold is int threshold)
            {
                var matches = inspector.InspectRequest(s.Uri, s.UserAgent)
                    .Concat(inspector.InspectBody(s.Body)).ToList();
                detected = CrsAnomalyScorer.Score(matches, threshold).WouldBlock;
            }
            else
            {
                detected = inspector.InspectRequest(s.Uri, s.UserAgent).Count > 0
                    || inspector.InspectBody(s.Body).Count > 0;
            }

            if (s.ExpectsDetection) { pTot++; if (detected) { pDet++; } }
            else if (s.ExpectsClean) { nTot++; if (!detected) { nClean++; } }
            else { ind++; }
        }

        return new CrsParityReport(pTot, pDet, nTot, nClean, ind);
    }

    private static (bool Detection, bool Clean) Classify(IDictionary<object, object>? output)
    {
        if (output is null) { return (false, false); }

        // 'log' pode estar aninhado (formato novo) ou os campos ficam no próprio output (antigo).
        var log = AsMap(Get(output, "log")) ?? output;
        var expectIds = AsList(Get(log, "expect_ids")).Any();
        var logContains = Get(log, "log_contains") is not null || Get(log, "match_regex") is not null;
        var noExpectIds = AsList(Get(log, "no_expect_ids")).Any();
        var noLogContains = Get(log, "no_log_contains") is not null;

        var statuses = AsList(Get(output, "status")).Select(Str).Where(s => s is not null).ToList();
        var blocks = statuses.Any(s => s is "403" or "405" or "406" or "501");
        var onlyOk = statuses.Count > 0 && statuses.All(s => s is "200" or "404");

        if (expectIds || logContains || blocks) { return (true, false); }
        if (noExpectIds || noLogContains || onlyOk) { return (false, true); }
        return (false, false);
    }

    private static IDictionary<object, object>? AsMap(object? o) => o as IDictionary<object, object>;

    private static IEnumerable<object> AsList(object? o) =>
        o is IEnumerable<object> list ? list : System.Array.Empty<object>();

    private static object? Get(IDictionary<object, object> map, string key)
    {
        foreach (var kv in map)
        {
            if (string.Equals(Str(kv.Key), key, System.StringComparison.OrdinalIgnoreCase)) { return kv.Value; }
        }

        return null;
    }

    private static string? Str(object? o) => o switch
    {
        null => null,
        string s => s,
        _ => System.Convert.ToString(o, CultureInfo.InvariantCulture),
    };
}
