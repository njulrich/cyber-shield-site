namespace FolsomCyberShield.VulnCheck.Tests;

public class FeedTests
{
    [Fact]
    public void Rate_limit_is_5_without_a_key_and_50_with_one()
    {
        AssertWait(NvdLimits.Keyless);
        AssertWait(NvdLimits.WithKey);
    }

    [Fact]
    public void Kev_cache_lasts_a_day_and_nvd_cache_uses_a_ttl()
    {
        var root = Path.Combine(Path.GetTempPath(), "fcs-cache-" + Guid.NewGuid().ToString("N"));
        var store = new UsbStore(root);
        var now = new DateTimeOffset(2026, 12, 11, 12, 0, 0, TimeSpan.Zero);
        var cache = new FeedCache(store, () => now, TimeSpan.FromHours(24));
        var inner = new CountingFeed();
        var cached = new CachingFeedSource(inner, cache, ApiKey.None(), new VisitLog());
        Assert.True(cached.GetKevAsync(CancellationToken.None).Result.Found);
        Assert.True(cached.GetKevAsync(CancellationToken.None).Result.Found);
        Assert.Equal(1, inner.KevCalls);
        now = now.AddDays(1);
        Assert.True(cached.GetKevAsync(CancellationToken.None).Result.Found);
        Assert.Equal(2, inner.KevCalls);

        var cpe = "cpe:2.3:a:google:chrome:1:*:*:*:*:*:*:*";
        Assert.True(cached.GetNvdAsync("virtualMatchString", cpe, CancellationToken.None).Result.Found);
        Assert.True(cached.GetNvdAsync("virtualMatchString", cpe, CancellationToken.None).Result.Found);
        Assert.Equal(1, inner.NvdCalls);
        now = now.AddHours(25);
        Assert.True(cached.GetNvdAsync("virtualMatchString", cpe, CancellationToken.None).Result.Found);
        Assert.Equal(2, inner.NvdCalls);
    }

    [Fact]
    public void Live_nvd_request_uses_virtual_match_sends_the_key_only_as_a_header_and_backs_off()
    {
        var handler = new ScriptedHandler();
        var calls = 0;
        handler.Respond = _ =>
        {
            calls++;
            if (calls == 1)
            {
                return new HttpResponseMessage((HttpStatusCode)429);
            }
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"totalResults":0,"vulnerabilities":[]}""")
            };
        };
        var log = new VisitLog();
        var key = ApiKey.Present("LIVE-NVD-KEY-DO-NOT-PRINT-4444", KeySource.Environment);
        log.RegisterSecret("LIVE-NVD-KEY-DO-NOT-PRINT-4444");
        var sleeps = new List<TimeSpan>();
        var limiter = new NvdRateLimiter(50, NvdLimits.Window, () => DateTimeOffset.UnixEpoch, _ => { });
        var live = new LiveFeedSource(handler, key, limiter, sleeps.Add, log, new[] { "HALE-OFFICE", "5CG1234ABC" });
        var body = live.GetNvdAsync("virtualMatchString", "cpe:2.3:a:google:chrome:131.0.6778.204:*:*:*:*:*:*:*", CancellationToken.None).Result;
        Assert.True(body.Found);
        Assert.Equal(2, handler.Urls.Count);
        Assert.Contains("virtualMatchString=", handler.Urls[0]!.Query);
        Assert.DoesNotContain("keywordSearch", handler.Urls[0]!.Query);
        Assert.Equal("LIVE-NVD-KEY-DO-NOT-PRINT-4444", handler.ApiKeys[0]);
        Assert.DoesNotContain("LIVE-NVD-KEY-DO-NOT-PRINT-4444", log.Text);
        Assert.NotEmpty(sleeps);

        var leaked = new ScriptedHandler
        {
            Respond = _ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("secret LIVE-NVD-KEY-DO-NOT-PRINT-4444")
            }
        };
        var liveLeak = new LiveFeedSource(leaked, key, limiter, _ => { }, log, Array.Empty<string>());
        var discarded = liveLeak.GetKevAsync(CancellationToken.None).Result;
        Assert.False(discarded.Found);
        Assert.DoesNotContain("LIVE-NVD-KEY-DO-NOT-PRINT-4444", log.Text);
    }

    [Fact]
    public void Outbound_policy_blocks_identity_and_allows_a_product_lookup()
    {
        var url = "https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:google:chrome:131.0.6778.204:*:*:*:*:*:*:*";
        OutboundPolicy.Ensure(url, new[] { "Hale Family Workshop", "HALE-OFFICE", "192.168.1.42" });
        Assert.Throws<InvalidOperationException>(() => OutboundPolicy.Ensure(url + "&note=HALE-OFFICE", new[] { "HALE-OFFICE" }));
        Assert.Throws<InvalidOperationException>(() => OutboundPolicy.Ensure(url + "&keywordSearch=chrome", Array.Empty<string>()));
    }

    private static void AssertWait(int limit)
    {
        var now = DateTimeOffset.UnixEpoch;
        var sleeps = new List<TimeSpan>();
        var limiter = new NvdRateLimiter(limit, NvdLimits.Window, () => now, delay =>
        {
            sleeps.Add(delay);
            now = now.Add(delay);
        });
        for (var i = 0; i < limit; i++)
        {
            limiter.Acquire();
        }
        Assert.Empty(sleeps);
        limiter.Acquire();
        Assert.NotEmpty(sleeps);
        Assert.True(sleeps[0] > TimeSpan.Zero);
    }

    private sealed class CountingFeed : IFeedSource
    {
        public int KevCalls { get; private set; }
        public int NvdCalls { get; private set; }
        public Task<FeedBody> GetKevAsync(CancellationToken cancellationToken)
        {
            KevCalls++;
            return Task.FromResult(new FeedBody(true, """{"vulnerabilities":[{"cveID":"CVE-2024-1"}]}""", "live"));
        }
        public Task<FeedBody> GetNvdAsync(string parameterName, string cpe, CancellationToken cancellationToken)
        {
            NvdCalls++;
            return Task.FromResult(new FeedBody(true, """{"totalResults":0,"vulnerabilities":[]}""", "live"));
        }
        public Task<FeedBody> GetEolAsync(string slug, CancellationToken cancellationToken) =>
            Task.FromResult(new FeedBody(true, "[]", "live"));
    }
}

public class GuardTests
{
    [Fact]
    public void Store_refuses_paths_outside_the_usb_root()
    {
        var root = Path.Combine(Path.GetTempPath(), "fcs-usb-" + Guid.NewGuid().ToString("N"));
        var outside = Path.Combine(Path.GetTempPath(), "fcs-outside-" + Guid.NewGuid().ToString("N") + ".txt");
        var store = new UsbStore(root);
        store.WriteText("Reports/ok.txt", "kept");
        Assert.True(File.Exists(Path.Combine(root, "Reports", "ok.txt")));
        Assert.Throws<InvalidOperationException>(() => store.WriteText(outside, "nope"));
        Assert.Throws<InvalidOperationException>(() => store.WriteText("../escape.txt", "nope"));
        Assert.False(File.Exists(outside));
        Assert.False(File.Exists(Path.Combine(Directory.GetParent(root)!.FullName, "escape.txt")));
    }

    [Fact]
    public void Source_writes_files_only_through_the_usb_store()
    {
        var patterns = new[]
        {
            @"\bFile\.(Write|Append|Copy|Move|Delete|Create|OpenWrite|Replace)\b",
            @"\bnew\s+FileStream\b",
            @"\bnew\s+StreamWriter\b",
            @"\bDirectory\.(CreateDirectory|Delete|Move)\b",
            @"\bGetTempFileName\b",
            @"\bGetTempPath\b",
            @"\bEnvironment\.GetFolderPath\b",
            @"\bSpecialFolder\.(Desktop|LocalApplicationData|ApplicationData|Personal)\b",
            @"\bSmtpClient\b",
            @"\bHttpListener\b"
        };
        var hits = new List<string>();
        foreach (var file in Directory.EnumerateFiles(RepoPaths.Src(), "*.cs"))
        {
            if (Path.GetFileName(file).Equals("UsbStore.cs", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            var lines = File.ReadAllLines(file);
            for (var i = 0; i < lines.Length; i++)
            {
                var line = StripComment(lines[i]);
                foreach (var pattern in patterns)
                {
                    if (Regex.IsMatch(line, pattern))
                    {
                        hits.Add(Path.GetFileName(file) + ":" + (i + 1) + " " + lines[i].Trim());
                    }
                }
            }
        }
        Assert.True(hits.Count == 0, string.Join("\n", hits));
    }

    [Fact]
    public void Key_file_is_gitignored_and_not_part_of_the_project()
    {
        var gitignore = File.ReadAllText(Path.Combine(RepoPaths.Root(), ".gitignore"));
        Assert.Contains("nvd-key.txt", gitignore);
        var csproj = File.ReadAllText(Path.Combine(RepoPaths.Src(), "FolsomCyberShield.VulnCheck.csproj"));
        Assert.DoesNotContain("nvd-key", csproj);
        var packed = Directory.EnumerateFiles(Path.Combine(RepoPaths.Root(), "checks", "vulncheck"), "nvd-key.txt", SearchOption.AllDirectories);
        Assert.Empty(packed);
    }

    [Fact]
    public void Collection_plan_stays_read_only_and_does_not_pass_the_api_key()
    {
        var answers = new VisitAnswers
        {
            ClientName = "Hale Family Workshop",
            ContactPerson = "Jordan Hale",
            ContactInfo = "",
            DeviceLabel = "PC-1",
            DeviceUser = "Sam Rivera",
            Location = "home office",
            Concern = "Slow computer",
            Technician = "Nick Ulrich",
            Generated = new DateTimeOffset(2026, 12, 11, 15, 30, 0, TimeSpan.Zero)
        };
        var windows = ScriptPlans.WindowsArguments("Invoke-FCSAssessment.ps1", answers, false, noElevate: true, @"D:\Folsom Cyber Shield\Windows");
        Assert.Contains("-NonInteractive", windows);
        Assert.DoesNotContain("-NoNetwork:$true", windows);
        Assert.DoesNotContain(windows, arg => arg.Contains("NoNetwork", StringComparison.OrdinalIgnoreCase));
        Assert.Contains("-NoElevate", windows);
        Assert.Equal("Y", windows[windows.ToList().IndexOf("-Authorized") + 1]);
        Assert.Equal(@"D:\Folsom Cyber Shield\Windows", windows[windows.ToList().IndexOf("-ReportRoot") + 1]);
        Assert.DoesNotContain("--allow-network", windows);
        var mac = ScriptPlans.MacArguments("fcs-assessment.sh", answers, true);
        Assert.Contains("--no-network", mac);
        Assert.Contains("--redact", mac);
        Assert.DoesNotContain("--allow-network", mac);
        var env = new Dictionary<string, string?> { ["NVD_API_KEY"] = "SECRET-KEY" };
        ScriptPlans.Scrub(env);
        Assert.False(env.ContainsKey("NVD_API_KEY"));
    }

    private static string StripComment(string line)
    {
        var mark = line.IndexOf("//", StringComparison.Ordinal);
        return mark < 0 ? line : line[..mark];
    }
}
