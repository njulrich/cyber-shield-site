namespace FolsomCyberShield.VulnCheck.Tests;

public class EndToEndTests
{
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    [Fact]
    public void Authorization_no_exits_before_any_file_is_written()
    {
        var root = NewRoot();
        var (io, _, error) = TestIo.Create();
        var code = Program.Run(new[]
        {
            "--noninteractive", "--authorized", "N", "--usb-root", root, "--label", "PC-1",
            "--fixtures", RepoPaths.Fixtures()
        }, io);
        Assert.Equal(2, code);
        Assert.Contains("was not run", error.ToString());
        Assert.Empty(Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories));
    }

    [Fact]
    public void Windows_sample_against_fixtures_writes_findings_and_the_visit_comparison()
    {
        var root = NewRoot();
        PlantHistory(root);
        var (io, output, _) = TestIo.Create();
        var code = RunVisit(io, root, "windows", "PC-1", redact: false);
        Assert.Equal(0, code);
        var jsonPath = Directory.EnumerateFiles(root, "FCS-Vuln_PC-1_2026-12-11_*.json", SearchOption.AllDirectories).Single();
        Assert.Contains(Path.Combine("Reports", "Hale-Family-Workshop", "2026-12-11"), jsonPath);
        var report = JsonSerializer.Deserialize<VulnReport>(File.ReadAllText(jsonPath), Json)!;
        Assert.Equal(Disclaimer.Text, report.Disclaimer);
        Assert.True(report.ReadOnly);
        Assert.True(report.Sample);
        Assert.Equal("Hale Family Workshop", report.Header["clientName"]);
        Assert.Equal("Nick Ulrich", report.Header["technician"]);
        Assert.Equal("2026-12-11 15:30", report.Generated);

        var chrome = Assert.Single(report.Findings, row => row.CveDisplay == "CVE-2024-99901");
        Assert.Equal("yes", chrome.Kev);
        Assert.Equal("High", chrome.Severity);
        Assert.Equal("PC-1", chrome.Device);
        Assert.Contains("Google Chrome 131.0.6778.204", chrome.Software);
        Assert.DoesNotContain(report.Findings, row => row.CveDisplay.Contains("CVE-2024-99902"));
        Assert.DoesNotContain(report.Findings, row => row.CveDisplay.Contains("CVE-2024-99941"));
        Assert.Contains(report.Findings, row => row.CveDisplay == "CVE-2024-99910" && row.Kev == "no");
        Assert.Contains(report.Findings, row => row.CveDisplay == "CVE-2024-99940");
        Assert.Contains(report.Findings, row => row.CveDisplay == "CVE-2024-99930");
        Assert.Contains(report.Findings, row => row.Software.StartsWith("Java ", StringComparison.Ordinal) && row.CveDisplay == "verify");
        Assert.Contains(report.Findings, row => row.Software.StartsWith("Microsoft 365 ", StringComparison.Ordinal) && row.CveDisplay == "verify");
        Assert.Contains(report.Findings, row => row.Finding.Contains("past its end of updates (2025-11-11)", StringComparison.Ordinal));
        Assert.Contains(report.Findings, row => row.Software == "BitLocker on C: (Off)");
        Assert.Contains(report.Findings, row => row.Finding.Contains("Defender signatures are 12 days old", StringComparison.Ordinal));
        Assert.Contains(report.Findings, row => row.Finding.Contains("pending Windows updates", StringComparison.Ordinal));
        Assert.Contains(report.Findings, row => row.Finding.Contains("Screensaver is not set to require a password", StringComparison.Ordinal));
        Assert.Contains(report.Findings, row => row.Software.Contains("TeamViewer", StringComparison.Ordinal) && row.CveDisplay == "n/a");
        Assert.DoesNotContain(report.Findings, row => row.Finding.Contains("SMBv1 is enabled", StringComparison.Ordinal));
        Assert.DoesNotContain(report.Findings, row => row.Finding.Contains("firewall profile is off", StringComparison.Ordinal));
        Assert.DoesNotContain(report.Findings, row => row.Finding.Contains("JavaScript", StringComparison.Ordinal));
        Assert.Contains(report.Checked, item => item.Software.StartsWith("Microsoft Edge ", StringComparison.Ordinal) && item.Result.Contains("no matching CVE", StringComparison.Ordinal));
        Assert.Contains(report.Checked, item => item.Software.StartsWith("Mozilla Firefox ", StringComparison.Ordinal) && item.Result.Contains("no matching CVE", StringComparison.Ordinal));

        Assert.NotNull(report.Changes);
        Assert.Contains(report.Changes!.Fixed, item => item.Cve == "CVE-2024-88888");
        Assert.Contains(report.Changes.StillOpen, item => item.Software == "BitLocker on C: (Off)" && item.DaysOpen == 71);
        Assert.Contains(report.Changes.NewItems, item => item.Cve == "CVE-2024-99901");

        var markdown = File.ReadAllText(Path.ChangeExtension(jsonPath, ".md"));
        var html = File.ReadAllText(Path.ChangeExtension(jsonPath, ".html"));
        var csv = File.ReadAllText(Path.ChangeExtension(jsonPath, ".csv"));
        foreach (var text in new[] { markdown, html, csv, output.ToString() })
        {
            Assert.Contains(Disclaimer.Text, text);
        }
        Assert.Contains("## Changes since last visit", markdown);
        Assert.Contains("### Fixed", markdown);
        Assert.Contains("### Still open", markdown);
        Assert.Contains("### New", markdown);
        Assert.Contains("71 days", markdown);
        foreach (var header in ReportColumns.Headers)
        {
            Assert.Contains(header, markdown);
            Assert.Contains(header, csv);
        }
        Assert.All(report.Findings, row => Assert.Equal("", row.ClientApproved));
    }

    [Fact]
    public void Mac_sample_includes_configuration_findings_and_the_chrome_kev_hit()
    {
        var root = NewRoot();
        var (io, _, _) = TestIo.Create();
        var code = RunVisit(io, root, "mac", "Mac-1", redact: false, clientInfo: "916-555-0148");
        Assert.Equal(0, code);
        var jsonPath = Directory.EnumerateFiles(root, "FCS-Vuln_Mac-1_*.json", SearchOption.AllDirectories).Single();
        var report = JsonSerializer.Deserialize<VulnReport>(File.ReadAllText(jsonPath), Json)!;
        Assert.Contains(report.Findings, row => row.Finding.Contains("FileVault is off", StringComparison.Ordinal));
        Assert.Contains(report.Findings, row => row.Finding.Contains("firewall is off", StringComparison.Ordinal));
        Assert.Contains(report.Findings, row => row.Finding.Contains("Remote Login", StringComparison.Ordinal));
        Assert.Contains(report.Findings, row => row.Finding.Contains("AirDrop", StringComparison.Ordinal));
        Assert.Contains(report.Findings, row => row.Finding.Contains("Screen lock", StringComparison.Ordinal));
        Assert.Contains(report.Findings, row => row.Software.Contains("TeamViewer", StringComparison.Ordinal));
        Assert.Contains(report.Findings, row => row.CveDisplay == "CVE-2024-99901" && row.Kev == "yes");
        Assert.Contains(report.Findings, row => row.Software.StartsWith("Java ", StringComparison.Ordinal) && row.CveDisplay == "verify");
        Assert.Contains(Disclaimer.Text, File.ReadAllText(Path.ChangeExtension(jsonPath, ".html")));
    }

    [Fact]
    public void Redacted_report_drops_identity_and_uses_a_neutral_folder()
    {
        var root = NewRoot();
        var (io, _, _) = TestIo.Create();
        var code = RunVisit(io, root, "windows", "PC-1", redact: true);
        Assert.Equal(0, code);
        var jsonPath = Directory.EnumerateFiles(root, "FCS-Vuln_PC-1_2026-12-11_*.json", SearchOption.AllDirectories).Single();
        Assert.Contains(Path.Combine("Reports", "redacted", "2026-12-11"), jsonPath);
        Assert.DoesNotContain("Hale", jsonPath);
        var text = File.ReadAllText(jsonPath) + File.ReadAllText(Path.ChangeExtension(jsonPath, ".md"));
        foreach (var secret in new[] { "Hale", "Jordan", "Sam Rivera", "916-555-0142", "HALE-OFFICE", "192.168.1.42", "5CG1234ABC", "3C-22-FB-1A-09-44", "Nick Ulrich", "Browser popups" })
        {
            Assert.DoesNotContain(secret, text);
        }
        Assert.Contains("PC-1", text);
        Assert.Contains("2026-12-11 15:30", text);
        var report = JsonSerializer.Deserialize<VulnReport>(File.ReadAllText(jsonPath), Json)!;
        Assert.True(report.Redacted);
        Assert.False(report.Header.ContainsKey("clientName"));
        Assert.Equal("PC-1", report.Header["deviceLabel"]);
    }

    [Fact]
    public void Compare_rebuilds_the_three_groups_without_a_network_fixture()
    {
        var root = NewRoot();
        PlantHistory(root);
        var folder = Path.Combine(root, "Reports", "Hale-Family-Workshop");
        var (io, output, _) = TestIo.Create();
        var code = Program.Run(new[] { "compare", "--client-folder", folder, "--label", "PC-1" }, io);
        Assert.Equal(0, code);
        var text = output.ToString();
        Assert.Contains(Disclaimer.Text, text);
        Assert.Contains("Fixed", text);
        Assert.Contains("Still open", text);
        Assert.Contains("New", text);
        Assert.Contains("CVE-2024-88888", text);
    }

    [Fact]
    public void Committed_sample_matches_the_fixture_run()
    {
        var sample = Path.Combine(RepoPaths.Root(), "checks", "vulncheck", "samples", "Hale-Family-Workshop", "2026-12-11", "FCS-Vuln_PC-1_2026-12-11_1530.md");
        var text = File.ReadAllText(sample);
        Assert.Contains(Disclaimer.Text, text);
        Assert.Contains("CVE-2024-99901", text);
        Assert.Contains("Still open", text);
        Assert.Contains("71 days", text);
        var redacted = File.ReadAllText(Path.Combine(RepoPaths.Root(), "checks", "vulncheck", "samples", "redacted", "2026-12-11", "FCS-Vuln_PC-1_2026-12-11_1530.md"));
        Assert.DoesNotContain("Hale", redacted);
        Assert.Contains("PC-1", redacted);
        Assert.Contains(Disclaimer.Text, redacted);
    }

    private static int RunVisit(AppIO io, string root, string platform, string label, bool redact, string clientInfo = "916-555-0142")
    {
        var args = new List<string>
        {
            "--noninteractive",
            "--usb-root", root,
            "--fixtures", RepoPaths.Fixtures(),
            "--report", RepoPaths.SampleAssessment(platform),
            "--generated", "2026-12-11T15:30:00",
            "--client", "Hale Family Workshop",
            "--contact", "Jordan Hale",
            "--contact-info", clientInfo,
            "--label", label,
            "--device-user", "Sam Rivera",
            "--location", "home office",
            "--authorized", "Y",
            "--concern", "Browser popups and a slow computer"
        };
        if (redact)
        {
            args.Add("--redact");
        }
        return Program.Run(args.ToArray(), io);
    }

    private static void PlantHistory(string root)
    {
        WritePrior(root, "2026-10-01", "0900",
            Row("BitLocker on C: (Off)", "n/a", "BitLocker is off on C:."),
            Row("Mozilla Firefox 132.0", "CVE-2024-88888", "Old Firefox issue."));
        WritePrior(root, "2026-11-01", "0900",
            Row("BitLocker on C: (Off)", "n/a", "BitLocker is off on C:."),
            Row("Mozilla Firefox 132.0", "CVE-2024-88888", "Old Firefox issue."),
            Row("Adobe Acrobat Reader 24.002.20857", "CVE-2024-99910", "Reader issue."));
    }

    private static void WritePrior(string root, string day, string hm, params FindingRow[] rows)
    {
        var report = new VulnReport
        {
            DeviceLabel = "PC-1",
            Generated = day + " " + hm[..2] + ":" + hm[2..],
            Findings = rows.ToList()
        };
        var dir = Path.Combine(root, "Reports", "Hale-Family-Workshop", day);
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, $"FCS-Vuln_PC-1_{day}_{hm}.json"), ReportWriter.ToJson(report));
    }

    private static FindingRow Row(string software, string cve, string finding) =>
        new() { Device = "PC-1", Software = software, CveDisplay = cve, Finding = finding, Kev = "no", Severity = "High" };

    private static string NewRoot()
    {
        var path = Path.Combine(Path.GetTempPath(), "fcs-e2e-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        return path;
    }
}
