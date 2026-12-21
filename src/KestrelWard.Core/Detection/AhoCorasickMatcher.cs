namespace KestrelWard.Core.Detection;

/// <summary>
/// Autômato Aho-Corasick sobre literais em minúsculas: encontra todas as ocorrências de N frases em uma única
/// passada O(comprimento da entrada + ocorrências), independente de quantas frases existem no catálogo.
/// </summary>
/// <remarks>Imutável após a construção — seguro para uso concorrente no hot-path.</remarks>
internal sealed class AhoCorasickMatcher
{
    private readonly List<Dictionary<char, int>> _goto = new();
    private readonly List<int> _fail = new();
    private readonly List<List<int>?> _output = new();

    public AhoCorasickMatcher(IReadOnlyList<string> keys)
    {
        KeyCount = keys.Count;
        NewNode();
        for (var k = 0; k < keys.Count; k++)
        {
            var node = 0;
            foreach (var c in keys[k])
            {
                if (!_goto[node].TryGetValue(c, out var next))
                {
                    next = NewNode();
                    _goto[node][c] = next;
                }

                node = next;
            }

            (_output[node] ??= new List<int>()).Add(k);
        }

        BuildFailureLinks();
    }

    /// <summary>Número de chaves do autômato.</summary>
    public int KeyCount { get; }

    /// <summary>Marca em <paramref name="found"/> o índice de cada chave presente em <paramref name="text"/>.</summary>
    public void MarkMatches(string text, Span<bool> found)
    {
        var node = 0;
        foreach (var c in text)
        {
            while (node != 0 && !_goto[node].ContainsKey(c))
            {
                node = _fail[node];
            }

            node = _goto[node].TryGetValue(c, out var next) ? next : 0;
            var outputs = _output[node];
            if (outputs is not null)
            {
                foreach (var k in outputs)
                {
                    found[k] = true;
                }
            }
        }
    }

    private int NewNode()
    {
        _goto.Add(new Dictionary<char, int>());
        _fail.Add(0);
        _output.Add(null);
        return _goto.Count - 1;
    }

    private void BuildFailureLinks()
    {
        var queue = new Queue<int>();
        foreach (var child in _goto[0].Values)
        {
            _fail[child] = 0;
            queue.Enqueue(child);
        }

        while (queue.Count > 0)
        {
            var r = queue.Dequeue();
            foreach (var (c, s) in _goto[r])
            {
                queue.Enqueue(s);
                var state = _fail[r];
                while (state != 0 && !_goto[state].ContainsKey(c))
                {
                    state = _fail[state];
                }

                _fail[s] = _goto[state].TryGetValue(c, out var f) && f != s ? f : 0;

                // Herda as saídas do estado de falha (sufixos que também são chaves).
                var inherited = _output[_fail[s]];
                if (inherited is not null)
                {
                    var own = _output[s] ??= new List<int>();
                    own.AddRange(inherited);
                }
            }
        }
    }
}
