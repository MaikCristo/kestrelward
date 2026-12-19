namespace KestrelWard.Core.Tests;

using System.Text.Json;
using FluentAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using KestrelWard.Core.Configuration;
using KestrelWard.Core.MachineLearning;
using KestrelWard.Core.Telemetry;
using Xunit;

/// <summary>
/// Testes unitários para <see cref="MlFeatureExtractor"/>, <see cref="PiiSanitizer"/> e <see cref="OcsfSecurityLogger"/>.
/// </summary>
public sealed class MlFeatureExtractorAndSanitizerTests
{
    [Fact]
    public void MlFeatureExtractor_DeveCalcularEntropiaPayloadSpecialRatioERpmPorIp()
    {
        var extractor = new MlFeatureExtractor();

        var normalContext = new DefaultHttpContext();
        normalContext.Request.Path = "/api/v1/products";
        normalContext.Request.ContentLength = 128;

        var attackContext = new DefaultHttpContext();
        attackContext.Request.Path = "/api/v1/search";
        attackContext.Request.QueryString = new QueryString("?q=';SELECT%20*FROM%20users--&p=../../etc/passwd");
        attackContext.Request.ContentLength = 4096;

        var v1 = extractor.Extract(normalContext.Request, "10.0.0.5", isCanaryTriggered: false);
        var v2 = extractor.Extract(attackContext.Request, "10.0.0.5", isCanaryTriggered: true);

        v1.PayloadLength.Should().Be(128);
        v1.RequestsPerMinuteByIp.Should().Be(1);
        v1.IsCanaryTriggered.Should().Be(0);
        v1.UrlEntropy.Should().BeGreaterThan(2.0);

        v2.PayloadLength.Should().Be(4096);
        v2.RequestsPerMinuteByIp.Should().Be(2);
        v2.IsCanaryTriggered.Should().Be(1);
        v2.SpecialCharRatio.Should().BeGreaterThan(v1.SpecialCharRatio);
        v2.UrlEntropy.Should().BeGreaterThan(v1.UrlEntropy);
        v2.ToNumericArray().Should().HaveCount(5);
    }

    [Fact]
    public void PiiSanitizer_DeveMascararPiiESegredosReais_EPreservarCanaryTokenSintetico()
    {
        var context = new DefaultHttpContext();
        context.Request.Headers["Authorization"] = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.assinatura12345"; // gitleaks:allow
        context.Request.Headers["X-Custom-Note"] = "contato joao.silva@empresa.com.br cpf 123.456.789-01";
        context.Request.QueryString = new QueryString("?password=Segredo123&api_key=kw_canary_0123456789abcdef0123456789abcdef&q=normal"); // gitleaks:allow

        var sanitizedHeaders = PiiSanitizer.SanitizeHeaders(context.Request.Headers, "kw_canary_");
        var sanitizedQuery = PiiSanitizer.SanitizeQueryString(context.Request.Query, "kw_canary_");

        sanitizedHeaders["Authorization"].Should().Be(PiiSanitizer.RedactedPlaceholder);
        sanitizedHeaders["X-Custom-Note"].Should().NotContain("joao.silva@empresa.com.br");
        sanitizedHeaders["X-Custom-Note"].Should().NotContain("123.456.789-01");

        sanitizedQuery.Should().Contain("password=[REDACTED_LGPD]");
        sanitizedQuery.Should().Contain("api_key=kw_canary_0123456789abcdef0123456789abcdef"); // gitleaks:allow
        sanitizedQuery.Should().Contain("q=normal");
    }

    [Fact]
    public async Task OcsfSecurityLogger_DeveGravarMultiplosEventosAssincronosEmJsonlValido()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "kw_logger_test_" + Guid.NewGuid().ToString("N"));
        var logFile = Path.Combine(tempDir, "events.jsonl");

        try
        {
            var options = Options.Create(new KestrelWardOptions
            {
                OcsfLogFilePath = logFile,
                LogChannelCapacity = 500
            });

            await using var logger = new OcsfSecurityLogger(options, NullLogger<OcsfSecurityLogger>.Instance);
            await logger.StartAsync(CancellationToken.None);

            for (var i = 0; i < 25; i++)
            {
                logger.Enqueue(new OcsfSecurityEvent
                {
                    Environment = "DEV",
                    Action = "Allowed",
                    SrcEndpoint = new OcsfEndpoint($"10.0.1.{i}", 443),
                    HttpRequest = new OcsfHttpRequest("GET", $"/item/{i}", "", "TestAgent", new Dictionary<string, string>(), 0),
                    HttpResponse = new OcsfHttpResponse(200),
                    MlFeatures = new MlFeatureVector(3.1, 0, 0.0, i + 1, 0)
                });
            }

            await logger.FlushAsync();
            await logger.StopAsync(CancellationToken.None);

            var lines = await File.ReadAllLinesAsync(logFile);
            lines.Should().HaveCount(25);

            foreach (var line in lines)
            {
                using var doc = JsonDocument.Parse(line);
                doc.RootElement.GetProperty("category_uid").GetInt32().Should().Be(4);
                doc.RootElement.GetProperty("class_uid").GetInt32().Should().Be(4002);
                doc.RootElement.GetProperty("metadata").GetProperty("product").GetProperty("name").GetString().Should().Be("KestrelWard");
            }
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }
}
