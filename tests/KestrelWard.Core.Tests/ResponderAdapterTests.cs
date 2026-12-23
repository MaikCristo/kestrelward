namespace KestrelWard.Core.Tests;

using System.Net;
using System.Text.Json.Nodes;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using KestrelWard.Responder;
using KestrelWard.Responder.Adapters;
using Xunit;

/// <summary>
/// Etapa 11: adaptadores de plataforma contra APIs simuladas em memória (Cloud Run v2, Kubernetes, Docker Engine).
/// Confere o plano, o raio de impacto (nunca a última réplica saudável), a chamada que altera a plataforma e o
/// rollback que não sobrescreve mudança humana.
/// </summary>
public sealed class ResponderAdapterTests
{
    private const string Service = "projects/kw-sec/locations/southamerica-east1/services/verb-sec";

    // ---------------- Cloud Run ----------------

    [Fact]
    public async Task CloudRun_SplitTraffic_MovesSuspectShareToHealthyRevision_AndDropsItsTag()
    {
        var api = new FakeCloudRun(
            Traffic(("verb-sec-00010-aaa", 50, null), ("verb-sec-00011-bbb", 50, null), ("verb-sec-00011-bbb", 0, "canary")),
            latest: "verb-sec-00011-bbb",
            revisions: new[] { "verb-sec-00010-aaa", "verb-sec-00011-bbb" });
        var adapter = CloudRun(api);

        var plan = await adapter.PlanAsync(Target(CloudRunPolicy(), "verb-sec-00011-bbb"), default);
        plan.Allowed.Should().BeTrue();
        plan.ManualNextSteps.Should().Contain(s => s.Contains("IAM"));

        (await adapter.IsolateAsync(plan, default)).Success.Should().BeTrue();
        api.Patches.Should().Be(1);
        api.Current.Should().Be("REV:verb-sec-00010-aaa:100:");
        api.Service["template"]!["containers"]![0]!["image"]!.GetValue<string>().Should().Be("gcr.io/kw/verb@sha256:abc",
            "o resto do serviço volta exatamente como foi lido");

        var release = await adapter.ReleaseAsync(plan.State, default);
        release.Success.Should().BeTrue();
        api.Current.Should().Be("REV:verb-sec-00010-aaa:50:|REV:verb-sec-00011-bbb:0:canary|REV:verb-sec-00011-bbb:50:");
    }

    [Fact]
    public async Task CloudRun_LatestOnlySuspect_WithoutFallback_RefusesLastHealthy()
    {
        var api = new FakeCloudRun(LatestOnly(), latest: "verb-sec-00011-bbb", revisions: new[] { "verb-sec-00011-bbb" });
        var plan = await CloudRun(api).PlanAsync(Target(CloudRunPolicy(), "verb-sec-00011-bbb"), default);

        plan.Allowed.Should().BeFalse();
        plan.RefusalReason.Should().Be("last_healthy_revision");
        api.Patches.Should().Be(0);
    }

    [Fact]
    public async Task CloudRun_LatestOnlySuspect_WithFallback_PinsFallback()
    {
        var api = new FakeCloudRun(LatestOnly(), latest: "verb-sec-00011-bbb", revisions: new[] { "verb-sec-00009-zzz", "verb-sec-00011-bbb" });
        var policy = CloudRunPolicy();
        policy.FallbackRevision = "verb-sec-00009-zzz";
        var adapter = CloudRun(api);

        var plan = await adapter.PlanAsync(Target(policy, "verb-sec-00011-bbb"), default);
        plan.Allowed.Should().BeTrue();
        await adapter.IsolateAsync(plan, default);
        api.Current.Should().Be("REV:verb-sec-00009-zzz:100:");
    }

    [Fact]
    public async Task CloudRun_RevisionFromAnotherService_IsOutOfScope()
    {
        var api = new FakeCloudRun(LatestOnly(), latest: "verb-sec-00011-bbb", revisions: new[] { "verb-sec-00011-bbb" });
        var plan = await CloudRun(api).PlanAsync(Target(CloudRunPolicy(), "other-svc-00001-xyz"), default);
        plan.RefusalReason.Should().Be("instance_not_in_scope");
    }

    [Theory]
    [InlineData("../../etc", "invalid_instance_hint")]
    [InlineData(null, "invalid_instance_hint")]
    public async Task CloudRun_RejectsBadHints(string? hint, string reason)
    {
        var api = new FakeCloudRun(LatestOnly(), latest: "verb-sec-00011-bbb", revisions: new[] { "verb-sec-00011-bbb" });
        (await CloudRun(api).PlanAsync(Target(CloudRunPolicy(), hint), default)).RefusalReason.Should().Be(reason);
        api.Requests.Should().BeEmpty("nada é consultado com uma dica inválida");
    }

    [Fact]
    public async Task CloudRun_SourceIpTargets_AreUnsupported()
    {
        var api = new FakeCloudRun(LatestOnly(), latest: "x", revisions: Array.Empty<string>());
        var plan = await CloudRun(api).PlanAsync(new IsolationTarget(CloudRunPolicy(), "source_ip", null, "10.0.0.8", "c1"), default);
        plan.RefusalReason.Should().Be("unsupported_target_kind");
    }

    [Fact]
    public async Task CloudRun_TrafficChangedBetweenPlanAndApproval_DoesNotPatch()
    {
        var api = new FakeCloudRun(
            Traffic(("verb-sec-00010-aaa", 50, null), ("verb-sec-00011-bbb", 50, null)),
            latest: "verb-sec-00011-bbb",
            revisions: new[] { "verb-sec-00010-aaa", "verb-sec-00011-bbb" });
        var adapter = CloudRun(api);
        var plan = await adapter.PlanAsync(Target(CloudRunPolicy(), "verb-sec-00011-bbb"), default);

        api.Service["traffic"] = Traffic(("verb-sec-00010-aaa", 90, null), ("verb-sec-00011-bbb", 10, null)); // humano mexeu
        var result = await adapter.IsolateAsync(plan, default);
        result.Success.Should().BeFalse();
        result.Detail.Should().Be("traffic_changed_since_plan");
        api.Patches.Should().Be(0);
    }

    [Fact]
    public async Task CloudRun_ReleaseAfterHumanChange_IsDrift()
    {
        var api = new FakeCloudRun(
            Traffic(("verb-sec-00010-aaa", 50, null), ("verb-sec-00011-bbb", 50, null)),
            latest: "verb-sec-00011-bbb",
            revisions: new[] { "verb-sec-00010-aaa", "verb-sec-00011-bbb" });
        var adapter = CloudRun(api);
        var plan = await adapter.PlanAsync(Target(CloudRunPolicy(), "verb-sec-00011-bbb"), default);
        await adapter.IsolateAsync(plan, default);

        api.Service["traffic"] = Traffic(("verb-sec-00012-new", 100, null)); // time já reimplantou
        var release = await adapter.ReleaseAsync(plan.State, default);
        release.Drift.Should().BeTrue();
        api.Patches.Should().Be(1, "o rollback não sobrescreve a correção do time");
    }

    // ---------------- Kubernetes ----------------

    [Fact]
    public async Task Kubernetes_Isolate_CreatesDenyAllPolicy_AndDetachesPod()
    {
        var api = new FakeKubernetes(Pod("verb-abc", "10.4.0.11", ready: true), Pod("verb-def", "10.4.0.12", ready: true));
        var adapter = Kubernetes(api);

        var plan = await adapter.PlanAsync(new IsolationTarget(K8sPolicy(), "self", "verb-abc", null, "case123"), default);
        plan.Allowed.Should().BeTrue(plan.RefusalReason);
        plan.ResolvedTarget.Should().Be("prod/verb-abc");

        (await adapter.IsolateAsync(plan, default)).Success.Should().BeTrue();
        api.NetworkPolicy.Should().NotBeNull();
        api.NetworkPolicy!["spec"]!["policyTypes"]!.AsArray().Select(n => n!.GetValue<string>()).Should().Equal("Ingress", "Egress");
        api.NetworkPolicy["spec"]!["ingress"].Should().BeNull("sem regras: nega tudo");
        var labels = api.Pods["verb-abc"]["metadata"]!["labels"]!.AsObject();
        labels["kestrelward.io/quarantine"]!.GetValue<string>().Should().Be("true");
        labels.ContainsKey("app").Should().BeFalse("sem o rótulo do seletor o pod sai do Service e do ReplicaSet");
        api.Pods["verb-abc"]["metadata"]!["annotations"]!["kestrelward.io/case-id"]!.GetValue<string>().Should().Be("case123");

        (await adapter.ReleaseAsync(plan.State, default)).Success.Should().BeTrue();
        labels = api.Pods["verb-abc"]["metadata"]!["labels"]!.AsObject();
        labels["app"]!.GetValue<string>().Should().Be("verb");
        labels.ContainsKey("kestrelward.io/quarantine").Should().BeFalse();
    }

    [Fact]
    public async Task Kubernetes_LastReadyPod_IsRefused()
    {
        var api = new FakeKubernetes(Pod("verb-abc", "10.4.0.11", ready: true), Pod("verb-def", "10.4.0.12", ready: false));
        var plan = await Kubernetes(api).PlanAsync(new IsolationTarget(K8sPolicy(), "self", "verb-abc", null, "c"), default);
        plan.RefusalReason.Should().Be("last_healthy_replica");
        api.Mutations.Should().Be(0);
    }

    [Fact]
    public async Task Kubernetes_PodOutsideSelector_IsOutOfScope()
    {
        var other = Pod("db-0", "10.4.0.20", ready: true);
        other["metadata"]!["labels"]!["app"] = "postgres";
        var api = new FakeKubernetes(Pod("verb-abc", "10.4.0.11", ready: true), Pod("verb-def", "10.4.0.12", ready: true), other);
        var plan = await Kubernetes(api).PlanAsync(new IsolationTarget(K8sPolicy(), "self", "db-0", null, "c"), default);
        plan.RefusalReason.Should().Be("instance_not_in_scope", "um app comprometido não consegue mandar isolar o banco");
    }

    [Fact]
    public async Task Kubernetes_SourceIp_ResolvesOwnerPodWithinScope()
    {
        var api = new FakeKubernetes(Pod("verb-abc", "10.4.0.11", ready: true), Pod("verb-def", "10.4.0.12", ready: true));
        var policy = K8sPolicy();
        policy.AllowSourceIpTargets = true;
        var plan = await Kubernetes(api).PlanAsync(new IsolationTarget(policy, "source_ip", null, "10.4.0.12", "c"), default);
        plan.ResolvedTarget.Should().Be("prod/verb-def");

        var unknown = await Kubernetes(api).PlanAsync(new IsolationTarget(policy, "source_ip", null, "10.4.0.99", "c"), default);
        unknown.RefusalReason.Should().Be("instance_not_in_scope");
    }

    [Fact]
    public async Task Kubernetes_ForeignNetworkPolicyWithSameName_IsNotHijacked()
    {
        var api = new FakeKubernetes(Pod("verb-abc", "10.4.0.11", ready: true), Pod("verb-def", "10.4.0.12", ready: true))
        {
            NetworkPolicy = JsonNode.Parse("{\"metadata\":{\"name\":\"kestrelward-quarantine\",\"labels\":{}},\"spec\":{}}")!.AsObject(),
        };
        var adapter = Kubernetes(api);
        var plan = await adapter.PlanAsync(new IsolationTarget(K8sPolicy(), "self", "verb-abc", null, "c"), default);
        var result = await adapter.IsolateAsync(plan, default);
        result.Success.Should().BeFalse();
        result.Detail.Should().Be("network_policy_name_conflict");
        api.Pods["verb-abc"]["metadata"]!["labels"]!["app"]!.GetValue<string>().Should().Be("verb", "sem a política, o pod não é tocado");
    }

    [Theory]
    [InlineData("app!=verb")]
    [InlineData("app==verb")]
    [InlineData("")]
    [InlineData("app=verb,app=other")]
    [InlineData("bad key=verb")]
    public void Kubernetes_SelectorParser_AcceptsOnlySimpleEquality(string selector) =>
        KubernetesAdapter.TryParseSelector(selector, out _).Should().BeFalse();

    // ---------------- Docker ----------------

    [Fact]
    public async Task Docker_Isolate_DisconnectsThenPauses_AndReleaseReverses()
    {
        var api = new FakeDocker(Container("aaaaaaaaaaaa1111", "verb-1", "172.18.0.5"), Container("bbbbbbbbbbbb2222", "verb-2", "172.18.0.6"));
        var adapter = Docker(api);

        var plan = await adapter.PlanAsync(new IsolationTarget(DockerPolicy(), "self", "aaaaaaaaaaaa", null, "c"), default);
        plan.Allowed.Should().BeTrue(plan.RefusalReason);
        (await adapter.IsolateAsync(plan, default)).Success.Should().BeTrue();
        api.Calls.Should().Equal("POST /networks/verb-net/disconnect", "POST /containers/aaaaaaaaaaaa1111/pause");

        (await adapter.ReleaseAsync(plan.State, default)).Success.Should().BeTrue();
        api.Calls.Skip(2).Should().Equal("POST /containers/aaaaaaaaaaaa1111/unpause", "POST /networks/verb-net/connect");
    }

    [Fact]
    public async Task Docker_LastRunningContainer_IsRefused()
    {
        var api = new FakeDocker(Container("aaaaaaaaaaaa1111", "verb-1", "172.18.0.5"), Container("cccccccccccc3333", "db-1", "172.18.0.9"));
        var plan = await Docker(api).PlanAsync(new IsolationTarget(DockerPolicy(), "self", "aaaaaaaaaaaa", null, "c"), default);
        plan.RefusalReason.Should().Be("last_healthy_replica", "o db-1 não conta: está fora do prefixo do escopo");
    }

    [Fact]
    public async Task Docker_SourceIp_AndShortHintsAreHandledSafely()
    {
        var api = new FakeDocker(Container("aaaaaaaaaaaa1111", "verb-1", "172.18.0.5"), Container("bbbbbbbbbbbb2222", "verb-2", "172.18.0.6"));
        var policy = DockerPolicy();
        policy.AllowSourceIpTargets = true;
        (await Docker(api).PlanAsync(new IsolationTarget(policy, "source_ip", null, "172.18.0.6", "c"), default))
            .ResolvedTarget.Should().StartWith("verb-2");
        (await Docker(api).PlanAsync(new IsolationTarget(policy, "self", "a", null, "c"), default))
            .RefusalReason.Should().Be("instance_not_in_scope", "prefixo de id curto demais seria ambíguo");
    }

    [Theory]
    [InlineData("tcp://10.0.0.5:2375")]
    [InlineData("http://10.0.0.5:2375")]
    [InlineData("https://docker.example.com")]
    public void Docker_RemoteTcpEndpoint_IsRefused(string endpoint)
    {
        var act = () => DockerAdapter.CreateTransport(endpoint);
        act.Should().Throw<InvalidOperationException>();
    }

    // ---------------- helpers ----------------

    private static IsolationTarget Target(EmitterPolicy policy, string? hint) => new(policy, "self", hint, null, "case1");

    private static EmitterPolicy CloudRunPolicy() => new() { Id = "verb-sec", Platform = Platforms.CloudRun, Service = Service };

    private static EmitterPolicy K8sPolicy() => new() { Id = "verb", Platform = Platforms.Kubernetes, Namespace = "prod", Selector = "app=verb" };

    private static EmitterPolicy DockerPolicy() => new() { Id = "verb", Platform = Platforms.Docker, ContainerNamePrefix = "verb-" };

    private static CloudRunAdapter CloudRun(FakeCloudRun api) => new(
        Options.Create(new ResponderOptions { CloudRun = { ApiBaseUrl = "https://run.example.test", UseMetadataServer = false } }),
        NullLogger<CloudRunAdapter>.Instance, api.Handler);

    private static KubernetesAdapter Kubernetes(FakeKubernetes api) => new(
        Options.Create(new ResponderOptions { Kubernetes = { ApiBaseUrl = "https://k8s.example.test", TokenPath = "/nonexistent" } }),
        NullLogger<KubernetesAdapter>.Instance, api.Handler);

    private static DockerAdapter Docker(FakeDocker api) => new(
        Options.Create(new ResponderOptions()), NullLogger<DockerAdapter>.Instance, api.Handler);

    private static JsonArray LatestOnly() =>
        JsonNode.Parse("[{\"type\":\"TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST\",\"percent\":100}]")!.AsArray();

    private static JsonArray Traffic(params (string Revision, int Percent, string? Tag)[] entries)
    {
        var array = new JsonArray();
        foreach (var (revision, percent, tag) in entries)
        {
            var o = new JsonObject { ["type"] = "TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION", ["revision"] = revision, ["percent"] = percent };
            if (tag is not null)
            {
                o["tag"] = tag;
            }

            array.Add(o);
        }

        return array;
    }

    private static JsonObject Pod(string name, string ip, bool ready) => new()
    {
        ["metadata"] = new JsonObject
        {
            ["name"] = name,
            ["namespace"] = "prod",
            ["labels"] = new JsonObject { ["app"] = "verb", ["pod-template-hash"] = "x1" },
        },
        ["status"] = new JsonObject
        {
            ["phase"] = "Running",
            ["podIP"] = ip,
            ["conditions"] = new JsonArray(new JsonObject { ["type"] = "Ready", ["status"] = ready ? "True" : "False" }),
        },
    };

    private static JsonObject Container(string id, string name, string ip) => new()
    {
        ["Id"] = id,
        ["Names"] = new JsonArray("/" + name),
        ["State"] = "running",
        ["NetworkSettings"] = new JsonObject
        {
            ["Networks"] = new JsonObject { ["verb-net"] = new JsonObject { ["IPAddress"] = ip } },
        },
    };

    private static (HttpStatusCode, string) Json(JsonNode node) => (HttpStatusCode.OK, node.ToJsonString());

    private static readonly (HttpStatusCode, string) NotFound = (HttpStatusCode.NotFound, "{}");

    /// <summary>API Admin v2 do Cloud Run em memória: um serviço, suas revisões e o tráfego.</summary>
    private sealed class FakeCloudRun
    {
        public FakeCloudRun(JsonArray traffic, string latest, string[] revisions)
        {
            Service = new JsonObject
            {
                ["name"] = ResponderAdapterTests.Service,
                ["etag"] = "\"e1\"",
                ["latestReadyRevision"] = $"{ResponderAdapterTests.Service}/revisions/{latest}",
                ["template"] = JsonNode.Parse("{\"containers\":[{\"image\":\"gcr.io/kw/verb@sha256:abc\"}]}"),
                ["traffic"] = traffic,
            };
            Handler = new RecordingHandler(r =>
            {
                var path = r.PathAndQuery;
                if (r.Method == HttpMethod.Get && path == "/v2/" + ResponderAdapterTests.Service)
                {
                    return Json(Service);
                }

                if (r.Method == HttpMethod.Get && path.StartsWith("/v2/" + ResponderAdapterTests.Service + "/revisions/", StringComparison.Ordinal))
                {
                    return revisions.Contains(path[(path.LastIndexOf('/') + 1)..]) ? Json(new JsonObject()) : NotFound;
                }

                if (r.Method == HttpMethod.Patch && path == "/v2/" + ResponderAdapterTests.Service)
                {
                    Patches++;
                    var body = JsonNode.Parse(r.Body)!.AsObject();
                    body["etag"]!.GetValue<string>().Should().Be("\"e1\"", "o etag lido vai junto (concorrência otimista)");
                    Service = body;
                    return Json(new JsonObject { ["name"] = "operations/op-1" });
                }

                return NotFound;
            });
        }

        public JsonObject Service { get; set; }

        public RecordingHandler Handler { get; }

        public int Patches { get; private set; }

        public IEnumerable<RecordedRequest> Requests => Handler.Requests;

        public string Current => string.Join('|', Service["traffic"]!.AsArray().OfType<JsonObject>()
            .Select(e => $"REV:{e["revision"]!.GetValue<string>()}:{e["percent"]!.GetValue<int>()}:{e["tag"]?.GetValue<string>()}")
            .OrderBy(s => s, StringComparer.Ordinal));
    }

    /// <summary>API do Kubernetes em memória: pods de um namespace e a NetworkPolicy de quarentena.</summary>
    private sealed class FakeKubernetes
    {
        public FakeKubernetes(params JsonObject[] pods)
        {
            foreach (var pod in pods)
            {
                Pods[pod["metadata"]!["name"]!.GetValue<string>()] = pod;
            }

            Handler = new RecordingHandler(Respond);
        }

        public Dictionary<string, JsonObject> Pods { get; } = new(StringComparer.Ordinal);

        public JsonObject? NetworkPolicy { get; set; }

        public RecordingHandler Handler { get; }

        public int Mutations => Handler.Mutations.Count();

        private (HttpStatusCode, string) Respond(RecordedRequest r)
        {
            var path = Uri.UnescapeDataString(r.PathAndQuery);
            const string podsPrefix = "/api/v1/namespaces/prod/pods";
            const string netpol = "/apis/networking.k8s.io/v1/namespaces/prod/networkpolicies";

            if (path.StartsWith(netpol, StringComparison.Ordinal))
            {
                if (r.Method == HttpMethod.Get)
                {
                    return NetworkPolicy is null ? NotFound : Json(NetworkPolicy);
                }

                NetworkPolicy = JsonNode.Parse(r.Body)!.AsObject();
                return (HttpStatusCode.Created, "{}");
            }

            if (path.StartsWith(podsPrefix + "?", StringComparison.Ordinal))
            {
                var items = Pods.Values.Where(p => p["metadata"]!["labels"]!["app"]?.GetValue<string>() == "verb");
                var ipFilter = path.Split("status.podIP=").ElementAtOrDefault(1);
                if (ipFilter is not null)
                {
                    items = items.Where(p => p["status"]!["podIP"]!.GetValue<string>() == ipFilter);
                }

                return Json(new JsonObject { ["items"] = new JsonArray(items.Select(p => p.DeepClone()).ToArray()) });
            }

            if (path.StartsWith(podsPrefix + "/", StringComparison.Ordinal))
            {
                var name = path[(podsPrefix.Length + 1)..];
                if (!Pods.TryGetValue(name, out var pod))
                {
                    return NotFound;
                }

                if (r.Method == HttpMethod.Get)
                {
                    return Json(pod);
                }

                // merge-patch: null remove, valor define.
                var patch = JsonNode.Parse(r.Body)!["metadata"]!.AsObject();
                foreach (var section in new[] { "labels", "annotations" })
                {
                    if (patch[section] is not JsonObject changes)
                    {
                        continue;
                    }

                    var target = pod["metadata"]![section] as JsonObject ?? new JsonObject();
                    pod["metadata"]![section] = target;
                    foreach (var (key, value) in changes.ToList())
                    {
                        if (value is null)
                        {
                            target.Remove(key);
                        }
                        else
                        {
                            target[key] = value.DeepClone();
                        }
                    }
                }

                return Json(pod);
            }

            return NotFound;
        }
    }

    /// <summary>Docker Engine API em memória.</summary>
    private sealed class FakeDocker
    {
        private readonly Dictionary<string, JsonObject> _containers = new(StringComparer.Ordinal);

        public FakeDocker(params JsonObject[] containers)
        {
            foreach (var c in containers)
            {
                _containers[c["Id"]!.GetValue<string>()] = c;
            }

            Handler = new RecordingHandler(Respond);
        }

        public RecordingHandler Handler { get; }

        public List<string> Calls { get; } = new();

        private (HttpStatusCode, string) Respond(RecordedRequest r)
        {
            var path = r.PathAndQuery;
            if (r.Method == HttpMethod.Get && path.StartsWith("/containers/json", StringComparison.Ordinal))
            {
                return (HttpStatusCode.OK, new JsonArray(_containers.Values.Select(c => c.DeepClone()).ToArray()).ToJsonString());
            }

            if (r.Method == HttpMethod.Get && path.StartsWith("/containers/", StringComparison.Ordinal) && path.EndsWith("/json", StringComparison.Ordinal))
            {
                var id = path.Split('/')[2];
                return _containers.TryGetValue(id, out var c)
                    ? Json(new JsonObject { ["Id"] = id, ["State"] = new JsonObject { ["Paused"] = c["State"]!.GetValue<string>() == "paused" } })
                    : NotFound;
            }

            if (r.Method == HttpMethod.Post)
            {
                Calls.Add($"POST {path}");
                var parts = path.Split('/');
                if (parts[1] == "containers" && _containers.TryGetValue(parts[2], out var c))
                {
                    c["State"] = parts[3] == "pause" ? "paused" : "running";
                }

                return (HttpStatusCode.NoContent, string.Empty);
            }

            return NotFound;
        }
    }
}
