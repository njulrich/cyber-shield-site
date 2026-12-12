using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json.Nodes;

namespace FolsomCyberShield.VulnCheck;

public sealed record FeedBody(bool Found, string Json, string Source)
{
    public static FeedBody Missing(string source) => new(false, "", source);
}

public interface IFeedSource
{
    Task<FeedBody> GetKevAsync(CancellationToken cancellationToken);
    Task<FeedBody> GetNvdAsync(string parameterName, string cpe, CancellationToken cancellationToken);
    Task<FeedBody> GetEolAsync(string slug, CancellationToken cancellationToken);
}

public sealed class FixtureFeedSource : IFeedSource
{
    private readonly string _directory;
    public List<string> NvdParameters { get; } = new();
    public List<string> NvdCpes { get; } = new();
    public List<string> EolSlugs { get; } = new();

    public FixtureFeedSource(string directory)
    {
        _directory = directory;
    }

    public Task<FeedBody> GetKevAsync(CancellationToken cancellationToken)
    {
        var path = Path.Combine(_directory, "kev.json");
        return Task.FromResult(File.Exists(path)
            ? new FeedBody(true, File.ReadAllText(path), "fixture")
            : FeedBody.Missing("fixture"));
    }

    public Task<FeedBody> GetNvdAsync(string parameterName, string cpe, CancellationToken cancellationToken)
    {
        NvdParameters.Add(parameterName);
        NvdCpes.Add(cpe);
        var identity = CpeIdentity.Parse(cpe);
        if (identity is null || !CpeRequest.SafeToken(identity.Vendor) || !CpeRequest.SafeToken(identity.Product))
        {
            return Task.FromResult(FeedBody.Missing("fixture"));
        }
        var path = Path.Combine(_directory, "nvd", identity.Vendor, identity.Product + ".json");
        if (!File.Exists(path))
        {
            return Task.FromResult(new FeedBody(true, """{"totalResults":0,"vulnerabilities":[]}""", "fixture"));
        }
        return Task.FromResult(new FeedBody(true, File.ReadAllText(path), "fixture"));
    }

    public Task<FeedBody> GetEolAsync(string slug, CancellationToken cancellationToken)
    {
        EolSlugs.Add(slug);
        if (!Regex.IsMatch(slug, @"^[a-z0-9][a-z0-9.-]{0,60}$"))
        {
            return Task.FromResult(FeedBody.Missing("fixture"));
        }
        var path = Path.Combine(_directory, "eol", slug + ".json");
        if (!File.Exists(path))
        {
            return Task.FromResult(new FeedBody(true, "[]", "fixture"));
        }
        return Task.FromResult(new FeedBody(true, File.ReadAllText(path), "fixture"));
    }
}

public sealed class NvdRateLimiter
{
    private readonly int _max;
    private readonly TimeSpan _window;
    private readonly Func<DateTimeOffset> _clock;
    private readonly Action<TimeSpan> _sleep;
    private readonly Queue<DateTimeOffset> _hits = new();

    public NvdRateLimiter(int maxRequests, TimeSpan window, Func<DateTimeOffset> clock, Action<TimeSpan> sleep)
    {
        _max = maxRequests;
        _window = window;
        _clock = clock;
        _sleep = sleep;
    }

    public void Acquire()
    {
        var now = _clock();
        DropExpired(now);
        if (_hits.Count >= _max)
        {
            var wait = _window - (now - _hits.Peek());
            if (wait < TimeSpan.Zero)
            {
                wait = TimeSpan.Zero;
            }
            _sleep(wait);
            now = _clock();
            DropExpired(now);
        }
        _hits.Enqueue(_clock());
    }

    private void DropExpired(DateTimeOffset now)
    {
        while (_hits.Count > 0 && now - _hits.Peek() >= _window)
        {
            _hits.Dequeue();
        }
    }
}

public sealed class FeedCache
{
    private readonly UsbStore _store;
    private readonly Func<DateTimeOffset> _clock;
    private readonly TimeSpan _ttl;

    public FeedCache(UsbStore store, Func<DateTimeOffset> clock, TimeSpan? ttl = null)
    {
        _store = store;
        _clock = clock;
        _ttl = ttl ?? TimeSpan.FromHours(24);
    }

    public bool TryGetKev(out string body) => TryGetFresh("cache/kev/catalog.json", daily: true, out body);

    public void PutKev(string body) => Put("cache/kev/catalog.json", body);

    public bool TryGetNvd(string parameterName, string cpe, out string body) =>
        TryGetFresh(NvdPath(parameterName, cpe), daily: false, out body);

    public void PutNvd(string parameterName, string cpe, string body) => Put(NvdPath(parameterName, cpe), body);

    public bool TryGetEol(string slug, out string body)
    {
        body = "";
        if (!Regex.IsMatch(slug, @"^[a-z0-9][a-z0-9.-]{0,60}$"))
        {
            return false;
        }
        return TryGetFresh($"cache/eol/{slug}.json", daily: false, out body);
    }

    public void PutEol(string slug, string body)
    {
        if (Regex.IsMatch(slug, @"^[a-z0-9][a-z0-9.-]{0,60}$"))
        {
            Put($"cache/eol/{slug}.json", body);
        }
    }

    private bool TryGetFresh(string relative, bool daily, out string body)
    {
        body = "";
        if (!_store.Exists(relative))
        {
            return false;
        }
        try
        {
            using var doc = JsonDocument.Parse(_store.ReadText(relative));
            if (daily)
            {
                var fetchedOn = doc.RootElement.TryGetProperty("fetchedOn", out var day) ? day.GetString() : "";
                var today = _clock().UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
                if (!string.Equals(fetchedOn, today, StringComparison.Ordinal))
                {
                    return false;
                }
            }
            else
            {
                var fetchedAt = doc.RootElement.TryGetProperty("fetchedAt", out var at) ? at.GetString() : "";
                if (!DateTimeOffset.TryParse(fetchedAt, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var when))
                {
                    return false;
                }
                if (_clock() - when >= _ttl)
                {
                    return false;
                }
            }
            body = doc.RootElement.TryGetProperty("body", out var payload) ? payload.GetString() ?? "" : "";
            return body.Length > 0;
        }
        catch (JsonException)
        {
            return false;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    private void Put(string relative, string body)
    {
        var envelope = new Dictionary<string, string>
        {
            ["fetchedOn"] = _clock().UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
            ["fetchedAt"] = _clock().UtcDateTime.ToString("o", CultureInfo.InvariantCulture),
            ["body"] = body
        };
        _store.WriteText(relative, JsonSerializer.Serialize(envelope));
    }

    public static string NvdPath(string parameterName, string cpe)
    {
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(parameterName + "\n" + cpe))).ToLowerInvariant();
        return "cache/nvd/" + hash + ".json";
    }
}

public sealed class CachingFeedSource : IFeedSource
{
    private readonly IFeedSource _inner;
    private readonly FeedCache _cache;
    private readonly ApiKey _key;
    private readonly VisitLog _log;

    public CachingFeedSource(IFeedSource inner, FeedCache cache, ApiKey key, VisitLog log)
    {
        _inner = inner;
        _cache = cache;
        _key = key;
        _log = log;
    }

    public async Task<FeedBody> GetKevAsync(CancellationToken cancellationToken)
    {
        if (_cache.TryGetKev(out var cached))
        {
            return new FeedBody(true, cached, "cache");
        }
        var live = await _inner.GetKevAsync(cancellationToken);
        if (live.Found && !_key.AppearsIn(live.Json))
        {
            _cache.PutKev(live.Json);
        }
        return live;
    }

    public async Task<FeedBody> GetNvdAsync(string parameterName, string cpe, CancellationToken cancellationToken)
    {
        if (_cache.TryGetNvd(parameterName, cpe, out var cached))
        {
            return new FeedBody(true, cached, "cache");
        }
        var live = await _inner.GetNvdAsync(parameterName, cpe, cancellationToken);
        if (live.Found && !_key.AppearsIn(live.Json))
        {
            _cache.PutNvd(parameterName, cpe, live.Json);
        }
        else if (_key.AppearsIn(live.Json))
        {
            _log.Info("An NVD response was discarded.");
            return FeedBody.Missing("nvd");
        }
        return live;
    }

    public async Task<FeedBody> GetEolAsync(string slug, CancellationToken cancellationToken)
    {
        if (_cache.TryGetEol(slug, out var cached))
        {
            return new FeedBody(true, cached, "cache");
        }
        var live = await _inner.GetEolAsync(slug, cancellationToken);
        if (live.Found && !_key.AppearsIn(live.Json))
        {
            _cache.PutEol(slug, live.Json);
        }
        return live;
    }
}

public sealed class CacheOnlyFeedSource : IFeedSource
{
    private readonly FeedCache _cache;

    public CacheOnlyFeedSource(FeedCache cache)
    {
        _cache = cache;
    }

    public Task<FeedBody> GetKevAsync(CancellationToken cancellationToken) =>
        Task.FromResult(_cache.TryGetKev(out var body) ? new FeedBody(true, body, "cache") : FeedBody.Missing("cache"));

    public Task<FeedBody> GetNvdAsync(string parameterName, string cpe, CancellationToken cancellationToken) =>
        Task.FromResult(_cache.TryGetNvd(parameterName, cpe, out var body) ? new FeedBody(true, body, "cache") : FeedBody.Missing("cache"));

    public Task<FeedBody> GetEolAsync(string slug, CancellationToken cancellationToken) =>
        Task.FromResult(_cache.TryGetEol(slug, out var body) ? new FeedBody(true, body, "cache") : FeedBody.Missing("cache"));
}

public sealed class LiveFeedSource : IFeedSource
{
    public const string KevUrl = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
    public const string NvdBase = "https://services.nvd.nist.gov/rest/json/cves/2.0";
    public const string EolBase = "https://endoflife.date/api";

    private readonly HttpClient _http;
    private readonly ApiKey _key;
    private readonly NvdRateLimiter _limiter;
    private readonly Action<TimeSpan> _sleep;
    private readonly VisitLog _log;
    private readonly IReadOnlyList<string> _forbidden;
    private readonly string _kevUrl;
    private readonly string _nvdBase;
    private readonly string _eolBase;

    public LiveFeedSource(
        HttpMessageHandler handler,
        ApiKey key,
        NvdRateLimiter limiter,
        Action<TimeSpan> sleep,
        VisitLog log,
        IEnumerable<string> forbidden,
        string? kevUrl = null,
        string? nvdBase = null,
        string? eolBase = null)
    {
        _http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(60) };
        _key = key;
        _limiter = limiter;
        _sleep = sleep;
        _log = log;
        _forbidden = forbidden.ToList();
        _kevUrl = kevUrl ?? KevUrl;
        _nvdBase = nvdBase ?? NvdBase;
        _eolBase = eolBase ?? EolBase;
    }

    public Task<FeedBody> GetKevAsync(CancellationToken cancellationToken) =>
        GetOne(_kevUrl, rateLimit: false, "kev", cancellationToken);

    public async Task<FeedBody> GetNvdAsync(string parameterName, string cpe, CancellationToken cancellationToken)
    {
        if (parameterName is not ("virtualMatchString" or "cpeName"))
        {
            return FeedBody.Missing("nvd");
        }
        var combined = new JsonArray();
        var total = int.MaxValue;
        var start = 0;
        var failed = false;
        while (start < total && start < 150)
        {
            var url = $"{_nvdBase}?{parameterName}={Uri.EscapeDataString(cpe)}&resultsPerPage=50&startIndex={start.ToString(CultureInfo.InvariantCulture)}";
            var page = await GetOne(url, rateLimit: true, "nvd", cancellationToken);
            if (!page.Found)
            {
                failed = true;
                break;
            }
            JsonObject root;
            try
            {
                root = JsonNode.Parse(page.Json)?.AsObject() ?? new JsonObject();
            }
            catch (JsonException)
            {
                failed = true;
                break;
            }
            total = root["totalResults"]?.GetValue<int>() ?? 0;
            var vulns = root["vulnerabilities"]?.AsArray();
            var count = vulns?.Count ?? 0;
            if (vulns is not null)
            {
                while (vulns.Count > 0)
                {
                    var item = vulns[0];
                    vulns.RemoveAt(0);
                    combined.Add(item);
                }
            }
            if (count == 0)
            {
                break;
            }
            start += count;
        }
        if (combined.Count == 0 && failed)
        {
            return FeedBody.Missing("nvd");
        }
        if (failed)
        {
            total = combined.Count + 1;
        }
        var merged = new JsonObject
        {
            ["totalResults"] = total,
            ["startIndex"] = 0,
            ["resultsPerPage"] = combined.Count,
            ["vulnerabilities"] = combined
        };
        var json = merged.ToJsonString();
        if (_key.AppearsIn(json))
        {
            _log.Info("An NVD response was discarded.");
            return FeedBody.Missing("nvd");
        }
        return new FeedBody(true, json, "nvd");
    }

    public Task<FeedBody> GetEolAsync(string slug, CancellationToken cancellationToken)
    {
        if (!Regex.IsMatch(slug, @"^[a-z0-9][a-z0-9.-]{0,60}$"))
        {
            return Task.FromResult(FeedBody.Missing("eol"));
        }
        return GetOne($"{_eolBase}/{slug}.json", rateLimit: false, "eol", cancellationToken);
    }

    private async Task<FeedBody> GetOne(string url, bool rateLimit, string source, CancellationToken cancellationToken)
    {
        OutboundPolicy.Ensure(url, _forbidden);
        var waits = new[] { TimeSpan.FromSeconds(6), TimeSpan.FromSeconds(12), TimeSpan.FromSeconds(24) };
        for (var attempt = 0; attempt <= waits.Length; attempt++)
        {
            if (rateLimit)
            {
                _limiter.Acquire();
            }
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.UserAgent.ParseAdd("FolsomCyberShield-VulnCheck/1.0");
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            _key.Apply(request);
            HttpResponseMessage response;
            try
            {
                response = await _http.SendAsync(request, cancellationToken);
            }
            catch (HttpRequestException)
            {
                _log.Info("A feed lookup failed (" + source + ").");
                return FeedBody.Missing(source);
            }
            catch (TaskCanceledException)
            {
                _log.Info("A feed lookup timed out (" + source + ").");
                return FeedBody.Missing(source);
            }
            using (response)
            {
                var code = (int)response.StatusCode;
                if (code is 429 or 403)
                {
                    if (attempt == waits.Length)
                    {
                        _log.Info("A feed lookup was rate limited (" + source + ").");
                        return FeedBody.Missing(source);
                    }
                    var wait = waits[attempt];
                    if (response.Headers.RetryAfter?.Delta is TimeSpan delta && delta > TimeSpan.Zero)
                    {
                        wait = delta;
                    }
                    _sleep(wait);
                    continue;
                }
                if (!response.IsSuccessStatusCode)
                {
                    _log.Info("A feed lookup failed (" + source + ", HTTP " + code.ToString(CultureInfo.InvariantCulture) + ").");
                    return FeedBody.Missing(source);
                }
                var body = await response.Content.ReadAsStringAsync(cancellationToken);
                if (_key.AppearsIn(body))
                {
                    _log.Info("A feed response was discarded.");
                    return FeedBody.Missing(source);
                }
                return new FeedBody(true, body, source);
            }
        }
        return FeedBody.Missing(source);
    }
}
