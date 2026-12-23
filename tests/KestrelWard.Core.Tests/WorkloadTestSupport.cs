namespace KestrelWard.Core.Tests;

using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;

/// <summary>Uma requisição registrada pelo <see cref="RecordingHandler"/>.</summary>
internal sealed record RecordedRequest(HttpMethod Method, string PathAndQuery, string Body, IReadOnlyDictionary<string, string> Headers);

/// <summary>Transporte HTTP falso: responde por função e registra tudo o que recebeu.</summary>
internal sealed class RecordingHandler : HttpMessageHandler
{
    private readonly Func<RecordedRequest, (HttpStatusCode Status, string Body)> _respond;

    public RecordingHandler(Func<RecordedRequest, (HttpStatusCode Status, string Body)> respond) => _respond = respond;

    public ConcurrentQueue<RecordedRequest> Requests { get; } = new();

    public IEnumerable<RecordedRequest> Mutations => Requests.Where(r => r.Method != HttpMethod.Get);

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var body = request.Content is null ? string.Empty : await request.Content.ReadAsStringAsync(cancellationToken);
        var headers = request.Headers.ToDictionary(h => h.Key, h => string.Join(",", h.Value), StringComparer.OrdinalIgnoreCase);
        var recorded = new RecordedRequest(request.Method, request.RequestUri!.PathAndQuery, body, headers);
        Requests.Enqueue(recorded);
        var (status, responseBody) = _respond(recorded);
        return new HttpResponseMessage(status)
        {
            Content = new StringContent(responseBody, Encoding.UTF8, "application/json"),
            RequestMessage = request,
        };
    }
}

/// <summary>Par de chaves ECDSA P-256 de teste (gerado por execução; nada fixo no código).</summary>
internal sealed class TestKeyPair : IDisposable
{
    public TestKeyPair()
    {
        Key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        PrivatePem = Key.ExportPkcs8PrivateKeyPem();
        PublicPem = Key.ExportSubjectPublicKeyInfoPem();
    }

    public ECDsa Key { get; }

    public string PrivatePem { get; }

    public string PublicPem { get; }

    public void Dispose() => Key.Dispose();
}
