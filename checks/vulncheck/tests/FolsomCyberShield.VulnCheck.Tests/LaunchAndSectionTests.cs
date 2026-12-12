namespace FolsomCyberShield.VulnCheck.Tests;

public class LaunchTests
{
    [Fact]
    public void Windows_powershell_is_64_bit_system32_or_sysnative_and_paths_with_spaces_are_quoted()
    {
        var system32 = ScriptPlans.Powershell64(@"C:\Windows", is64BitOperatingSystem: true, is64BitProcess: true);
        Assert.Equal(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", system32);
        var sysnative = ScriptPlans.Powershell64(@"C:\Windows", is64BitOperatingSystem: true, is64BitProcess: false);
        Assert.Contains("SysNative", sysnative);

        var answers = SampleAnswers();
        var script = @"D:\Folsom Cyber Shield\Windows\Invoke-FCSAssessment.ps1";
        var runner = ScriptPlans.WindowsRunnerScript(system32, script, answers, redact: false, noElevate: false, @"D:\Folsom Cyber Shield\cache\collect-last.log");
        Assert.Contains("'D:\\Folsom Cyber Shield\\Windows\\Invoke-FCSAssessment.ps1'", runner);
        Assert.Contains("-NonInteractive", runner);
        Assert.DoesNotContain("-NoElevate", runner);
        Assert.Equal(@"D:\Folsom Cyber Shield\Windows\Reports\a.json", ScriptPlans.ReadReportJson("noise\nREPORT_JSON=D:\\Folsom Cyber Shield\\Windows\\Reports\\a.json\n"));
        var unelevated = ScriptPlans.WindowsArguments(script, answers, false, noElevate: true);
        Assert.Contains("-NoElevate", unelevated);
        Assert.Equal(script, unelevated[unelevated.ToList().IndexOf("-File") + 1]);
    }

    [Fact]
    public void Two_blank_enters_stop_and_an_invalid_answer_does_not_count()
    {
        var prompts = new Queue<string?>(new[] { "", "" });
        var result = Intake.Resolve(new IntakeRequest(), _ => prompts.Dequeue(), When());
        Assert.False(result.Ok);
        Assert.Equal(Intake.StoppedBeforeReport, result.Message);

        var hints = new List<string>();
        var again = new Queue<string?>(new[] { "", "not a label", "PC-1", "Sam Rivera", "home office", "Y", "Slow computer", "" });
        var ok = Intake.Resolve(new IntakeRequest { ClientName = "Hale", ContactPerson = "Jordan" }, _ => again.Dequeue(), When(), hints.Add);
        Assert.True(ok.Ok);
        Assert.Equal("PC-1", ok.Answers!.DeviceLabel);
        Assert.Contains(hints, hint => hint.Contains("Device label", StringComparison.Ordinal));
    }

    [Fact]
    public void Admin_prompt_defaults_to_yes()
    {
        Assert.True(Program.AskFullCheck(_ => "", _ => { }));
        Assert.False(Program.AskFullCheck(_ => "n", _ => { }));
    }

    private static VisitAnswers SampleAnswers() => new()
    {
        ClientName = "Hale Family Workshop",
        ContactPerson = "Jordan Hale",
        ContactInfo = "",
        DeviceLabel = "PC-1",
        DeviceUser = "Sam Rivera",
        Location = "home office",
        Concern = "Slow computer",
        Technician = "Nick Ulrich",
        Generated = When()
    };

    private static DateTimeOffset When() => new(2026, 12, 11, 15, 30, 0, TimeSpan.Zero);
}

public class SectionTests
{
    [Fact]
    public void Sample_adds_removed_account_task_and_hardening_without_a_low_extension_row()
    {
        var picture = AssessmentParser.Parse(File.ReadAllText(RepoPaths.SampleAssessment("windows")));
        Assert.NotNull(picture.Facts);
        Assert.Contains(picture.Config, row => row.Finding.Contains("removed account", StringComparison.OrdinalIgnoreCase) && row.CveDisplay == "n/a" && row.Kev == "n/a");
        Assert.Contains(picture.Config, row => row.Finding.Contains("User Account Control is off", StringComparison.Ordinal) && row.Kev == "n/a");
        Assert.DoesNotContain(picture.Config, row => row.Finding.StartsWith("Browser extensions:", StringComparison.Ordinal));
        Assert.Contains(picture.Config, row => row.Finding.Contains("Visual C++ 2010", StringComparison.Ordinal));
    }

    [Fact]
    public void Section_diff_ignores_a_side_that_has_no_section()
    {
        var current = AssessmentParser.Parse(File.ReadAllText(RepoPaths.SampleAssessment("windows"))).Facts!;
        var empty = new VisitFacts();
        var skipped = VisitSections.Diff(empty, current);
        Assert.False(skipped.Any);
        Assert.Empty(skipped.NewTasks);

        var previous = new VisitFacts
        {
            HasTasks = true,
            Tasks = { new TaskSnap { Name = "OldTask", Path = "\\", Verdict = "Looks normal" }, new TaskSnap { Name = "Same", Path = "\\", Verdict = "Looks normal" } },
            HasDeviceHistory = true,
            EarlierComputers = { new NamedSource { Name = "OLD-PC", Source = "task" } },
            HasWallets = true,
            WalletApps = { new WalletAppSnap { Name = "Exodus" } },
            SecretFileCount = 1,
            HasHardening = true,
            Hardening = { new HardeningSnap { Id = "uac", Name = "User Account Control", Status = "Good" } },
            HasExtensions = true,
            Extensions = { new ExtensionSnap { Browser = "Chrome", Profile = "Default", Id = "abc", Name = "Quiet", Risk = "Low" } },
            HasMalware = true,
            MalwareHits = { new MalwareHitSnap { Rule = "OldRule", Path = @"C:\a.exe" } }
        };
        var next = new VisitFacts
        {
            HasTasks = true,
            Tasks = { new TaskSnap { Name = "Same", Path = "\\", Verdict = "Worth a look" }, new TaskSnap { Name = "NewTask", Path = "\\", Verdict = "Worth a look" } },
            HasDeviceHistory = true,
            EarlierComputers = { new NamedSource { Name = "OLD-PC", Source = "task" }, new NamedSource { Name = "NEW-PC", Source = "task" } },
            EarlierUsers = { new NamedSource { Name = "Pat", Source = "task" } },
            HasWallets = true,
            WalletApps = { new WalletAppSnap { Name = "Ledger Live" } },
            WalletExtensions = { new WalletExtensionSnap { Browser = "Chrome", Id = "meta", Name = "MetaMask" } },
            SecretFileCount = 3,
            HasHardening = true,
            Hardening = { new HardeningSnap { Id = "uac", Name = "User Account Control", Status = "Worth a look" } },
            HasExtensions = true,
            Extensions = { new ExtensionSnap { Browser = "Chrome", Profile = "Default", Id = "abc", Name = "Quiet", Risk = "High" } },
            HasMalware = true,
            MalwareHits = { new MalwareHitSnap { Rule = "NewRule", Path = @"C:\b.exe" } }
        };
        var diff = VisitSections.Diff(previous, next);
        Assert.Contains(diff.NewTasks, line => line.StartsWith("NewTask", StringComparison.Ordinal));
        Assert.Contains(diff.RemovedTasks, line => line == "OldTask");
        Assert.Contains(diff.TaskVerdictChanges, line => line.Contains("Looks normal → Worth a look", StringComparison.Ordinal));
        Assert.Contains(diff.NewComputers, line => line.StartsWith("NEW-PC", StringComparison.Ordinal));
        Assert.Contains(diff.NewUsers, line => line.StartsWith("Pat", StringComparison.Ordinal));
        Assert.Contains("Ledger Live", diff.NewWalletApps);
        Assert.Contains("Exodus", diff.RemovedWalletApps);
        Assert.Contains(diff.NewWalletExtensions, line => line.Contains("meta", StringComparison.Ordinal));
        Assert.Equal("Secret file count 1 → 3", diff.SecretFileCount);
        Assert.DoesNotContain("wallet.dat", diff.SecretFileCount);
        Assert.Contains("User Account Control", diff.HardeningNew);
        Assert.Contains(diff.ExtensionRiskChanges, line => line.Contains("Low → High", StringComparison.Ordinal));
        Assert.Contains("NewRule", diff.MalwareNew);
        Assert.Contains("OldRule", diff.MalwareGone);
    }
}
