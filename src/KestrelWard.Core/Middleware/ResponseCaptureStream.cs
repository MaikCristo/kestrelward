namespace KestrelWard.Core.Middleware;

using System.Buffers;
using System.Text;

/// <summary>
/// Stream de resposta que <b>repassa tudo</b> ao stream real (o cliente recebe a resposta inalterada) e, em paralelo,
/// <b>captura apenas os primeiros N bytes</b> para inspeção de vazamentos (Etapa 17). Não bufferiza a resposta inteira:
/// o excedente passa direto. Alerta-apenas — nunca altera o conteúdo.
/// </summary>
internal sealed class ResponseCaptureStream : Stream
{
    private readonly Stream _inner;
    private readonly byte[] _buffer;
    private readonly int _cap;
    private int _captured;

    public ResponseCaptureStream(Stream inner, int cap)
    {
        _inner = inner;
        _cap = Math.Max(0, cap);
        _buffer = ArrayPool<byte>.Shared.Rent(_cap == 0 ? 1 : _cap);
    }

    public override bool CanRead => false;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    private void Capture(ReadOnlySpan<byte> source)
    {
        var room = _cap - _captured;
        if (room <= 0 || source.Length == 0)
        {
            return;
        }

        var take = Math.Min(room, source.Length);
        source[..take].CopyTo(_buffer.AsSpan(_captured));
        _captured += take;
    }

    public override void Write(byte[] buffer, int offset, int count)
    {
        Capture(buffer.AsSpan(offset, count));
        _inner.Write(buffer, offset, count);
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        Capture(buffer);
        _inner.Write(buffer);
    }

    public override async Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        Capture(buffer.AsSpan(offset, count));
        await _inner.WriteAsync(buffer.AsMemory(offset, count), cancellationToken).ConfigureAwait(false);
    }

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        Capture(buffer.Span);
        await _inner.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
    }

    public override void Flush() => _inner.Flush();

    public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    /// <summary>Texto capturado (UTF-8) dos primeiros bytes da resposta. Não desaloca o buffer.</summary>
    public string GetCapturedText() => _captured == 0 ? string.Empty : Encoding.UTF8.GetString(_buffer, 0, _captured);

    /// <summary>Devolve o buffer alugado ao pool. Chame uma vez, após ler <see cref="GetCapturedText"/>.</summary>
    public void ReturnBuffer() => ArrayPool<byte>.Shared.Return(_buffer);
}
