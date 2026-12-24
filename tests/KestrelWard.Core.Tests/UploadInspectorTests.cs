namespace KestrelWard.Core.Tests;

using System.Text;
using FluentAssertions;
using Microsoft.AspNetCore.Http;
using KestrelWard.Core.Configuration;
using KestrelWard.Core.Detection;
using Xunit;

/// <summary>
/// Etapa 17: inspeção de upload (<c>multipart/form-data</c>). Conteúdos sintéticos. Prova os achados (extensão
/// perigosa, dupla extensão, executável/ativo por magic bytes, tamanho) e, principalmente, os <b>não</b>-achados
/// (arquivo benigno, campo sem arquivo).
/// </summary>
public sealed class UploadInspectorTests
{
    private static readonly byte[] Jpeg = { 0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10 };

    [Fact]
    public async Task DangerousExtension_IsFlagged()
    {
        var findings = await InspectAsync(("file", "shell.phtml", Jpeg));
        findings.Should().Contain(UploadInspector.DangerousExtension);
    }

    [Fact]
    public async Task DoubleExtension_WithDangerousNotLast_IsFlagged()
    {
        var findings = await InspectAsync(("file", "invoice.php.jpg", Jpeg));
        findings.Should().Contain(UploadInspector.DoubleExtension)
            .And.NotContain(UploadInspector.DangerousExtension, "a extensão final (.jpg) é benigna");
    }

    [Fact]
    public async Task ExecutableMagicBytes_UnderInnocentName_IsFlagged()
    {
        var findings = await InspectAsync(("file", "avatar.png", new byte[] { 0x4D, 0x5A, 0x90, 0x00 }));
        findings.Should().Contain(UploadInspector.ExecutableContent)
            .And.NotContain(UploadInspector.DangerousExtension);
    }

    [Fact]
    public async Task ElfMagicBytes_IsExecutable()
    {
        var findings = await InspectAsync(("file", "data.bin", new byte[] { 0x7F, 0x45, 0x4C, 0x46, 0x02, 0x01 }));
        findings.Should().Contain(UploadInspector.ExecutableContent);
    }

    [Fact]
    public async Task PhpContent_IsExecutable()
    {
        var findings = await InspectAsync(("file", "notes.txt", Encoding.UTF8.GetBytes("<?php system($_GET['c']); ?>")));
        findings.Should().Contain(UploadInspector.ExecutableContent);
    }

    [Fact]
    public async Task Shebang_IsExecutable()
    {
        var findings = await InspectAsync(("file", "run", Encoding.UTF8.GetBytes("#!/bin/sh\nrm -rf /\n")));
        findings.Should().Contain(UploadInspector.ExecutableContent);
    }

    [Fact]
    public async Task ActiveHtmlContent_UnderTextName_IsFlagged()
    {
        var findings = await InspectAsync(("file", "note.txt", Encoding.UTF8.GetBytes("<html><script>alert(1)</script></html>")));
        findings.Should().Contain(UploadInspector.ActiveContent);
    }

    [Fact]
    public async Task BenignImage_IsNotFlagged()
    {
        var findings = await InspectAsync(("file", "photo.jpg", Jpeg));
        findings.Should().BeEmpty();
    }

    [Fact]
    public async Task NonFileFormField_IsIgnored()
    {
        var findings = await InspectAsync(("comment", null, Encoding.UTF8.GetBytes("<?php evil(); ?>")));
        findings.Should().BeEmpty("campos sem filename não são arquivos: não se inspeciona o conteúdo de texto do form");
    }

    [Fact]
    public async Task Oversize_IsFlagged_WithoutParsing()
    {
        var (body, boundary) = BuildMultipart(("file", "shell.php", Jpeg));
        var request = MultipartRequest(body, boundary);
        request.ContentLength = 10 * 1024 * 1024; // declara acima do teto

        var findings = await UploadInspector.InspectAsync(request, Settings(maxUploadBytes: 1024 * 1024), default);

        findings.Should().ContainSingle().Which.Should().Be(UploadInspector.Oversize);
        findings.Should().NotContain(UploadInspector.DangerousExtension, "corpo grande demais não é parseado");
    }

    [Fact]
    public async Task NonMultipart_IsIgnored()
    {
        var context = new DefaultHttpContext();
        context.Request.Method = "POST";
        context.Request.ContentType = "application/json";
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes("{\"x\":\"<?php ?>\"}"));
        context.Request.ContentLength = context.Request.Body.Length;

        (await UploadInspector.InspectAsync(context.Request, Settings(), default)).Should().BeEmpty();
    }

    [Fact]
    public async Task MissingContentLength_IsNotInspected()
    {
        var (body, boundary) = BuildMultipart(("file", "shell.php", Jpeg));
        var request = MultipartRequest(body, boundary);
        request.ContentLength = null;

        (await UploadInspector.InspectAsync(request, Settings(), default)).Should().BeEmpty();
    }

    [Fact]
    public async Task BackendCanStillReadBody_AfterInspection()
    {
        var (body, boundary) = BuildMultipart(("file", "shell.php", Jpeg));
        var request = MultipartRequest(body, boundary);

        await UploadInspector.InspectAsync(request, Settings(), default);

        request.Body.Position.Should().Be(0, "o corpo é rebobinado para o backend poder relê-lo");
        using var ms = new MemoryStream();
        await request.Body.CopyToAsync(ms);
        ms.Length.Should().Be(body.Length);
    }

    private static Task<IReadOnlyList<string>> InspectAsync(params (string name, string? filename, byte[] content)[] parts)
    {
        var (body, boundary) = BuildMultipart(parts);
        var request = MultipartRequest(body, boundary);
        return UploadInspector.InspectAsync(request, Settings(), default).AsTask();
    }

    private static UploadInspectionSettings Settings(long maxUploadBytes = 16L * 1024 * 1024) => new(
        maxUploadBytes,
        new HashSet<string>(new KestrelWardOptions().DangerousUploadExtensions, StringComparer.Ordinal),
        MaxPartsInspected: 64);

    private static HttpRequest MultipartRequest(byte[] body, string boundary)
    {
        var context = new DefaultHttpContext();
        context.Request.Method = "POST";
        context.Request.ContentType = $"multipart/form-data; boundary={boundary}";
        context.Request.Body = new MemoryStream(body);
        context.Request.ContentLength = body.Length;
        return context.Request;
    }

    private static (byte[] Body, string Boundary) BuildMultipart(params (string name, string? filename, byte[] content)[] parts)
    {
        var boundary = "----kwtest" + Guid.NewGuid().ToString("N");
        using var ms = new MemoryStream();

        void Write(string s)
        {
            var b = Encoding.UTF8.GetBytes(s);
            ms.Write(b, 0, b.Length);
        }

        foreach (var (name, filename, content) in parts)
        {
            Write($"--{boundary}\r\n");
            Write(filename is null
                ? $"Content-Disposition: form-data; name=\"{name}\"\r\n\r\n"
                : $"Content-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n");
            ms.Write(content, 0, content.Length);
            Write("\r\n");
        }

        Write($"--{boundary}--\r\n");
        return (ms.ToArray(), boundary);
    }
}
