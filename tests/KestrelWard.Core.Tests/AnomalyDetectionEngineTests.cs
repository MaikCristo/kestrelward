namespace KestrelWard.Core.Tests;

using System.IO;
using FluentAssertions;
using KestrelWard.Core.Detection;
using KestrelWard.Core.MachineLearning;
using KestrelWard.Detection.Onnx;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

/// <summary>
/// Testes do motor de detecção de anomalias (Etapa 5): motor inerte padrão e degradação graciosa do backend
/// ONNX quando o modelo não está presente, além de scoring real quando um modelo existe.
/// </summary>
public sealed class AnomalyDetectionEngineTests
{
    private static readonly MlFeatureVector SampleFeatures = new(
        UrlEntropy: 4.9, PayloadLength: 8192, SpecialCharRatio: 0.3, RequestsPerMinuteByIp: 120, IsCanaryTriggered: 0);

    [Fact]
    public void NullEngine_IsAlwaysInert()
    {
        var engine = new NullAnomalyDetectionEngine();
        engine.IsModelLoaded.Should().BeFalse();

        var score = engine.Score(SampleFeatures);
        score.ModelLoaded.Should().BeFalse();
        score.IsAnomaly.Should().BeFalse();
    }

    [Fact]
    public void OnnxEngine_MissingModel_DegradesGracefully()
    {
        var opts = Options.Create(new OnnxDetectionOptions
        {
            Enabled = true,
            ModelFilePath = Path.Combine(Path.GetTempPath(), $"kw-nao-existe-{Guid.NewGuid():N}.onnx")
        });

        using var engine = new OnnxAnomalyDetectionEngine(opts, NullLogger<OnnxAnomalyDetectionEngine>.Instance);

        engine.IsModelLoaded.Should().BeFalse();
        engine.Score(SampleFeatures).Should().Be(AnomalyScore.Inert);
    }

    [Fact]
    public void OnnxEngine_Disabled_IsInert()
    {
        var opts = Options.Create(new OnnxDetectionOptions { Enabled = false });
        using var engine = new OnnxAnomalyDetectionEngine(opts, NullLogger<OnnxAnomalyDetectionEngine>.Instance);
        engine.IsModelLoaded.Should().BeFalse();
    }

    [Fact]
    public void OnnxEngine_WithRealModel_Scores()
    {
        var model = LocateModel();
        if (model is null)
        {
            // Nenhum modelo exportado disponível neste ambiente; o scoring real é validado quando presente.
            return;
        }

        var opts = Options.Create(new OnnxDetectionOptions { Enabled = true, ModelFilePath = model });
        using var engine = new OnnxAnomalyDetectionEngine(opts, NullLogger<OnnxAnomalyDetectionEngine>.Instance);

        engine.IsModelLoaded.Should().BeTrue();
        var score = engine.Score(SampleFeatures);
        score.ModelLoaded.Should().BeTrue();
    }

    private static string? LocateModel()
    {
        var relative = Path.Combine("ml-pipeline", "models", "kestrelward_anomaly.onnx");
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (var i = 0; i < 8 && dir is not null; i++)
        {
            var probe = Path.Combine(dir.FullName, relative);
            if (File.Exists(probe))
            {
                return probe;
            }
            dir = dir.Parent;
        }
        return null;
    }
}
