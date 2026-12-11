namespace FolsomCyberShield.VulnCheck.Tests;

public class VersionComparerTests
{
    [Fact]
    public void Dotted_numbers_compare_numerically()
    {
        Assert.True(VersionComparer.TryCompare("131.0.6778.204", "131.0.6778.265", out var chrome));
        Assert.Equal(-1, chrome);
        Assert.True(VersionComparer.TryCompare("133.0", "133.0.0", out var firefox));
        Assert.Equal(0, firefox);
        Assert.True(VersionComparer.TryCompare("24.08", "24.07", out var seven));
        Assert.Equal(1, seven);
        Assert.True(VersionComparer.TryCompare("15.6.1", "15.6", out var mac));
        Assert.Equal(1, mac);
    }

    [Fact]
    public void Unreadable_versions_do_not_match()
    {
        Assert.False(VersionComparer.TryParse("", out _));
        Assert.False(VersionComparer.TryParse("unknown", out _));
        Assert.False(VersionComparer.TryParse("needs admin", out _));
        Assert.Equal(RangeMatch.No, VersionComparer.Evaluate("needs admin", "1", null, null, "2", "*"));
    }

    [Fact]
    public void Ranges_honor_inclusive_and_exclusive_ends()
    {
        Assert.Equal(RangeMatch.Yes, VersionComparer.Evaluate("131.0.6778.204", "120.0.0.0", null, null, "131.0.6778.265", "*"));
        Assert.Equal(RangeMatch.No, VersionComparer.Evaluate("131.0.6778.265", "120.0.0.0", null, null, "131.0.6778.265", "*"));
        Assert.Equal(RangeMatch.Yes, VersionComparer.Evaluate("24.08", null, null, "24.08", null, "*"));
        Assert.Equal(RangeMatch.No, VersionComparer.Evaluate("24.09", null, null, "24.08", null, "*"));
        Assert.Equal(RangeMatch.No, VersionComparer.Evaluate("1.0", null, "1.0", null, null, "*"));
        Assert.Equal(RangeMatch.Yes, VersionComparer.Evaluate("1.0.1", null, "1.0", null, null, "*"));
        Assert.Equal(RangeMatch.No, VersionComparer.Evaluate("133.0", null, null, null, "133.0", "*"));
    }

    [Fact]
    public void Exact_version_and_unbounded_wildcard()
    {
        Assert.Equal(RangeMatch.Yes, VersionComparer.Evaluate("15.58.4", null, null, null, null, "15.58.4"));
        Assert.Equal(RangeMatch.No, VersionComparer.Evaluate("15.58.5", null, null, null, null, "15.58.4"));
        Assert.Equal(RangeMatch.Unbounded, VersionComparer.Evaluate("1.2.3", null, null, null, null, "*"));
    }
}

public class CpeMatcherTests
{
    [Fact]
    public void Installed_version_uses_virtualMatchString_and_exact_cpe_uses_cpeName()
    {
        Assert.True(CpeRequest.TryForInstalled("a", "google", "chrome", "131.0.6778.204", out var virtualMatch));
        Assert.Equal("virtualMatchString", virtualMatch.ParameterName);
        Assert.Equal("cpe:2.3:a:google:chrome:131.0.6778.204:*:*:*:*:*:*:*", virtualMatch.Cpe);

        Assert.True(CpeRequest.TryForExactName("cpe:2.3:a:google:chrome:131.0.6778.204:*:*:*:*:*:*:*", out var exact));
        Assert.Equal("cpeName", exact.ParameterName);
        Assert.False(CpeRequest.TryForInstalled("a", "google", "chrome", "131 0", out _));
    }

    [Fact]
    public void Version_in_range_matches_and_older_cve_does_not()
    {
        var json = File.ReadAllText(Path.Combine(RepoPaths.Fixtures(), "nvd", "google", "chrome.json"));
        var hits = CpeMatcher.Match("131.0.6778.204", "google", "chrome", json);
        Assert.Contains(hits, hit => hit.Id == "CVE-2024-99901" && hit.Confidence == HitConfidence.Exact && hit.Severity == "High");
        Assert.DoesNotContain(hits, hit => hit.Id == "CVE-2024-99902");
    }

    [Fact]
    public void Platform_constraint_drops_a_cve_for_a_different_os()
    {
        var json = """
        {"vulnerabilities":[{"cve":{"id":"CVE-2024-99950","metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":8,"baseSeverity":"HIGH"}}]},"configurations":[{"operator":"AND","nodes":[
          {"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*","versionEndExcluding":"132"}]},
          {"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:o:microsoft:windows_xp:*:*:*:*:*:*:*:*"}]}
        ]}]}}]}
        """;
        var onMac = CpeMatcher.Match("131.0.6778.204", "google", "chrome", json, new OsHint("apple", "macos"));
        Assert.Empty(onMac);
        var onXp = CpeMatcher.Match("131.0.6778.204", "google", "chrome", json, new OsHint("microsoft", "windows_xp"));
        Assert.Contains(onXp, hit => hit.Id == "CVE-2024-99950");
    }

    [Fact]
    public void Missing_configuration_is_not_a_confirmed_match()
    {
        var json = """{"vulnerabilities":[{"cve":{"id":"CVE-2024-99960","descriptions":[{"lang":"en","value":"no config"}]}}]}""";
        Assert.Empty(CpeMatcher.Match("1.0", "google", "chrome", json));
    }
}

public class KevCatalogTests
{
    [Fact]
    public void Cve_id_is_yes_or_no_and_a_product_name_is_not_enough()
    {
        var kev = KevCatalog.Parse(File.ReadAllText(Path.Combine(RepoPaths.Fixtures(), "kev.json")));
        Assert.Equal("yes", kev.StatusFor("CVE-2024-99901", true));
        Assert.Equal("no", kev.StatusFor("CVE-2024-99910", true));
        Assert.Equal("verify", kev.StatusFor("verify", true));
        Assert.Equal("no", kev.StatusFor("n/a", true));
        Assert.Equal("verify", kev.StatusFor("CVE-2024-99901", false));
        Assert.False(kev.Contains("Chrome"));
    }
}

public class KeyResolverTests
{
    private const string EnvKey = "ENV-NVD-KEY-DO-NOT-PRINT-1111";
    private const string UsbKey = "USB-NVD-KEY-DO-NOT-PRINT-2222";
    private const string ExeKey = "EXE-NVD-KEY-DO-NOT-PRINT-3333";

    [Fact]
    public void Environment_wins_then_usb_root_then_beside_the_program_and_the_key_is_never_logged()
    {
        var root = Temp("root");
        var exe = Temp("exe");
        File.WriteAllText(Path.Combine(root, "nvd-key.txt"), "# comment\n" + UsbKey + "\n");
        File.WriteAllText(Path.Combine(exe, "nvd-key.txt"), ExeKey);

        var envLog = new VisitLog();
        var fromEnv = KeyResolver.Resolve(root, exe, name => name == "NVD_API_KEY" ? EnvKey : null, envLog);
        Assert.Equal(KeySource.Environment, fromEnv.Source);
        Assert.Equal("[redacted]", fromEnv.ToString());
        Assert.DoesNotContain(EnvKey, envLog.Text);
        Assert.DoesNotContain(UsbKey, envLog.Text);

        var usbLog = new VisitLog();
        var fromUsb = KeyResolver.Resolve(root, exe, _ => "  ", usbLog);
        Assert.Equal(KeySource.UsbRoot, fromUsb.Source);
        Assert.DoesNotContain(UsbKey, usbLog.Text);
        Assert.Contains("USB root", usbLog.Text);

        var besideLog = new VisitLog();
        File.Delete(Path.Combine(root, "nvd-key.txt"));
        var fromBeside = KeyResolver.Resolve(root, exe, _ => null, besideLog);
        Assert.Equal(KeySource.BesideExecutable, fromBeside.Source);
        Assert.DoesNotContain(ExeKey, besideLog.Text);

        var noneLog = new VisitLog();
        File.Delete(Path.Combine(exe, "nvd-key.txt"));
        var none = KeyResolver.Resolve(root, exe, _ => null, noneLog);
        Assert.Equal(KeySource.None, none.Source);
        Assert.Contains("5 requests every 30 seconds", noneLog.Text);
    }

    [Fact]
    public void Log_refuses_to_record_a_registered_secret()
    {
        var log = new VisitLog();
        log.RegisterSecret(EnvKey);
        var ex = Assert.Throws<InvalidOperationException>(() => log.Info("key " + EnvKey));
        Assert.DoesNotContain(EnvKey, ex.Message);
        Assert.DoesNotContain(EnvKey, log.Text);
    }

    private static string Temp(string name)
    {
        var path = Path.Combine(Path.GetTempPath(), "fcs-key-" + Guid.NewGuid().ToString("N"), name);
        Directory.CreateDirectory(path);
        return path;
    }
}

public class IntakeAndRedactionTests
{
    [Fact]
    public void Authorization_no_stops_before_other_answers_are_required()
    {
        var result = Intake.Resolve(new IntakeRequest { Authorized = "N", NonInteractive = true }, null, When());
        Assert.False(result.Ok);
        Assert.Equal("authorization", result.Reason);
        Assert.Equal(Intake.AuthRefusal, result.Message);
    }

    [Fact]
    public void Header_keeps_the_visit_answers_and_defaults_the_technician()
    {
        var result = Intake.Resolve(Full("Y"), null, When());
        Assert.True(result.Ok);
        var header = Analyzer.Header(result.Answers!, false);
        Assert.Equal("Hale Family Workshop", header["clientName"]);
        Assert.Equal("Jordan Hale", header["contactPerson"]);
        Assert.Equal("916-555-0142", header["contactInfo"]);
        Assert.Equal("PC-1", header["deviceLabel"]);
        Assert.Equal("Sam Rivera", header["deviceUser"]);
        Assert.Equal("home office", header["location"]);
        Assert.Equal("Yes", header["authorizationOnFile"]);
        Assert.Equal("Browser popups", header["concern"]);
        Assert.Equal("Nick Ulrich", header["technician"]);
        Assert.Equal("2026-12-11 15:30", header["generated"]);
    }

    [Fact]
    public void Redaction_drops_the_header_and_identity_but_keeps_versions()
    {
        var answers = Intake.Resolve(Full("Y"), null, When()).Answers!;
        var picture = AssessmentParser.Parse(File.ReadAllText(RepoPaths.SampleAssessment("windows")));
        var seeds = RedactionSeeds.From(answers, picture);
        var redactor = new Redactor(seeds);
        var body = redactor.Apply("User Jordan Hale on HALE-OFFICE serial 5CG1234ABC at 192.168.1.42 mac 3C-22-FB-1A-09-44 mail jordan@example.com Chrome 131.0.6778.204 build 10.0.22631.6199 WORKGROUP");
        Assert.DoesNotContain("Jordan", body);
        Assert.DoesNotContain("HALE-OFFICE", body);
        Assert.DoesNotContain("5CG1234ABC", body);
        Assert.DoesNotContain("192.168.1.42", body);
        Assert.DoesNotContain("3C-22-FB-1A-09-44", body);
        Assert.DoesNotContain("jordan@example.com", body);
        Assert.Contains("131.0.6778.204", body);
        Assert.Contains("10.0.22631.6199", body);
        Assert.Contains("WORKGROUP", body);
        Assert.Contains("PC-1", answers.DeviceLabel);

        var report = new VulnReport
        {
            DeviceLabel = "PC-1",
            Generated = "2026-12-11 15:30",
            Header = Analyzer.Header(answers, false),
            Findings = { FindingRow.Config("PC-1", "BitLocker off on C: for Jordan", "BitLocker on C: (Off)", "High", "Lost PC", "Turn it on") }
        };
        ReportWriter.ApplyRedaction(report, seeds);
        Assert.Equal(2, report.Header.Count);
        Assert.Equal("PC-1", report.Header["deviceLabel"]);
        Assert.False(report.Header.ContainsKey("clientName"));
        Assert.DoesNotContain("Jordan", report.Findings[0].Finding);
    }

    [Fact]
    public void Safe_client_folder_cannot_escape_reports()
    {
        Assert.Equal("Hale-Family-Workshop", SafeNames.ClientFolder("Hale Family Workshop"));
        var sneaky = SafeNames.ClientFolder("../Hale/../../tmp");
        Assert.NotNull(sneaky);
        Assert.DoesNotContain("/", sneaky);
        Assert.DoesNotContain("\\", sneaky);
        Assert.DoesNotContain("..", sneaky);
    }

    private static DateTimeOffset When() => new(2026, 12, 11, 15, 30, 0, TimeSpan.Zero);

    private static IntakeRequest Full(string authorized) => new()
    {
        ClientName = "Hale Family Workshop",
        ContactPerson = "Jordan Hale",
        ContactInfo = "916-555-0142",
        DeviceLabel = "PC-1",
        DeviceUser = "Sam Rivera",
        Location = "home office",
        Authorized = authorized,
        Concern = "Browser popups",
        NonInteractive = true
    };
}

public class ReportShapeTests
{
    [Fact]
    public void One_record_is_read_as_an_object_or_as_an_array()
    {
        var windows = JsonNode.Parse(File.ReadAllText(RepoPaths.SampleAssessment("windows")))!.AsObject();
        var asObject = AssessmentParser.Parse(windows.ToJsonString());
        Assert.Contains(asObject.Config, row => row.Software.Contains("TeamViewer", StringComparison.Ordinal));
        Assert.Contains(asObject.IdentityTokens, token => token == "192.168.1.42");

        var wrapped = JsonNode.Parse(windows.ToJsonString())!.AsObject();
        var remote = wrapped["remoteTools"]!;
        var oneTool = remote is JsonArray remoteList ? remoteList[0]!.DeepClone() : remote.DeepClone();
        wrapped["remoteTools"] = oneTool;
        wrapped["bitlocker"]!["Volumes"] = wrapped["bitlocker"]!["Volumes"]![0]!.DeepClone();
        wrapped["firewall"]!["Profiles"] = wrapped["firewall"]!["Profiles"]![0]!.DeepClone();
        wrapped["os"]!["Adapters"] = wrapped["os"]!["Adapters"]![0]!.DeepClone();
        wrapped["os"]!["Adapters"]!["IPs"] = "192.168.1.42";
        wrapped["software"]!["Products"] = wrapped["software"]!["Products"]![2]!.DeepClone();
        wrapped["smb1"]!["Enabled"] = "true";
        var single = AssessmentParser.Parse(wrapped.ToJsonString());
        Assert.Contains(single.Config, row => row.Software.Contains("TeamViewer", StringComparison.Ordinal));
        Assert.Contains(single.Config, row => row.Software == "BitLocker on C: (Off)");
        Assert.Contains(single.Software, item => item.Software.StartsWith("Google Chrome ", StringComparison.Ordinal));
        Assert.Contains(single.IdentityTokens, token => token == "192.168.1.42");
        Assert.Contains(single.Config, row => row.Finding.Contains("SMBv1 is enabled", StringComparison.Ordinal));
        Assert.DoesNotContain(single.Software, item => item.PlainName == "Java");

        var keysOnly = JsonNode.Parse(windows.ToJsonString())!.AsObject();
        keysOnly["remoteTools"] = new JsonArray("Key", "Name", "Version", "Installed", "Running");
        var ignored = AssessmentParser.Parse(keysOnly.ToJsonString());
        Assert.DoesNotContain(ignored.Config, row => row.Finding.StartsWith("Key ", StringComparison.Ordinal));

        var mac = JsonNode.Parse(File.ReadAllText(RepoPaths.SampleAssessment("mac")))!.AsObject();
        mac["apps"] = mac["apps"]![0]!.DeepClone();
        var macPicture = AssessmentParser.Parse(mac.ToJsonString());
        Assert.Contains(macPicture.Software, item => item.Software.StartsWith("Google Chrome ", StringComparison.Ordinal));
    }
}

public class ComparisonTests
{
    [Fact]
    public void Fixed_still_open_and_new_use_device_software_and_cve()
    {
        var october = Visit(new DateTimeOffset(2026, 10, 1, 9, 0, 0, TimeSpan.Zero), "oct.json",
            Row("BitLocker on C: (Off)", "n/a"),
            Row("Mozilla Firefox 132.0", "CVE-2024-88888"));
        var november = Visit(new DateTimeOffset(2026, 11, 1, 9, 0, 0, TimeSpan.Zero), "nov.json",
            Row("BitLocker on C: (Off)", "n/a"),
            Row("Mozilla Firefox 132.0", "CVE-2024-88888"),
            Row("Adobe Acrobat Reader 24.002.20857", "CVE-2024-99910"));
        var current = new[]
        {
            Row("BitLocker on C: (Off)", "n/a"),
            Row("Adobe Acrobat Reader 24.002.20857", "CVE-2024-99910"),
            Row("Google Chrome 131.0.6778.204", "CVE-2024-99901")
        };
        var changes = VisitComparison.Compare(new[] { october, november }, "PC-1", new DateTimeOffset(2026, 12, 11, 15, 30, 0, TimeSpan.Zero), current);
        Assert.NotNull(changes);
        Assert.Contains(changes!.Fixed, item => item.Software == "Mozilla Firefox 132.0" && item.Cve == "CVE-2024-88888");
        var bitlocker = Assert.Single(changes.StillOpen, item => item.Software == "BitLocker on C: (Off)");
        Assert.Equal("2026-10-01", bitlocker.FirstSeen);
        Assert.Equal(71, bitlocker.DaysOpen);
        var adobe = Assert.Single(changes.StillOpen, item => item.Cve == "CVE-2024-99910");
        Assert.Equal("2026-11-01", adobe.FirstSeen);
        Assert.Equal(40, adobe.DaysOpen);
        Assert.Contains(changes.NewItems, item => item.Cve == "CVE-2024-99901");
        Assert.DoesNotContain(changes.NewItems, item => item.Software.Contains("BitLocker"));
    }

    [Fact]
    public void No_earlier_report_means_no_comparison()
    {
        var changes = VisitComparison.Compare(Array.Empty<StoredVisit>(), "PC-1", DateTimeOffset.UnixEpoch, new[] { Row("BitLocker on C: (Off)", "n/a") });
        Assert.Null(changes);
    }

    private static StoredVisit Visit(DateTimeOffset when, string file, params FindingRow[] rows) =>
        new() { Generated = when, FileName = file, DeviceLabel = "PC-1", Findings = rows.ToList() };

    private static FindingRow Row(string software, string cve) =>
        new() { Device = "PC-1", Software = software, CveDisplay = cve, Finding = software };
}
