namespace FolsomCyberShield.VulnCheck.Tests;

public static class RepoPaths
{
    public static string Root()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "checks", "vulncheck", "fixtures", "kev.json")))
            {
                return dir.FullName;
            }
            dir = dir.Parent;
        }
        throw new InvalidOperationException("Could not find the repository root.");
    }

    public static string Fixtures() => Path.Combine(Root(), "checks", "vulncheck", "fixtures");

    public static string SampleAssessment(string platform) =>
        Path.Combine(Root(), "checks", "samples", platform, "unredacted",
            platform == "windows" ? "FCS-Report_PC-1_2026-12-11_1530.json" : "FCS-Report_Mac-1_2026-12-11_1530.json");

    public static string Src() => Path.Combine(Root(), "checks", "vulncheck", "src", "FolsomCyberShield.VulnCheck");
}

public static class TestIo
{
    public static (AppIO Io, StringWriter Out, StringWriter Error) Create(string? exe = null, IReadOnlyDictionary<string, string?>? env = null)
    {
        var output = new StringWriter();
        var error = new StringWriter();
        var io = new AppIO
        {
            Input = new StringReader(""),
            Output = output,
            Error = error,
            Clock = static () => new DateTimeOffset(2026, 12, 11, 15, 30, 0, TimeSpan.Zero),
            Environment = name => env is not null && env.TryGetValue(name, out var value) ? value : null,
            ExecutablePath = exe ?? Path.Combine(Path.GetTempPath(), "Windows", "fcs-vulncheck")
        };
        return (io, output, error);
    }
}

public sealed class ScriptedHandler : HttpMessageHandler
{
    public List<Uri?> Urls { get; } = new();
    public List<string?> ApiKeys { get; } = new();
    public Func<int, HttpResponseMessage>? Respond { get; set; }
    private int _count;

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Urls.Add(request.RequestUri);
        ApiKeys.Add(request.Headers.TryGetValues("apiKey", out var values) ? string.Join(",", values) : null);
        var response = Respond?.Invoke(_count++) ?? new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"vulnerabilities":[]}""")
        };
        return Task.FromResult(response);
    }
}
