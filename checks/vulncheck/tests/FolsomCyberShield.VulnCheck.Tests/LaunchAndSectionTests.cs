using System.Diagnostics;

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
        var root = @"D:\Folsom Cyber Shield\Windows";
        var full = ScriptPlans.WindowsArguments(script, answers, false, noElevate: false, root);
        Assert.DoesNotContain("-NoElevate", full);
        Assert.Equal("Y", full[full.ToList().IndexOf("-Authorized") + 1]);
        Assert.Equal(root, full[full.ToList().IndexOf("-ReportRoot") + 1]);
        Assert.Equal(script, full[full.ToList().IndexOf("-File") + 1]);
        Assert.Equal(ScriptPlans.QuoteCmd(root), "\"" + root + "\"");
        Assert.Equal(@"D:\Folsom Cyber Shield\Windows\Reports\a.json", ScriptPlans.ReadReportJson("noise\nREPORT_JSON=D:\\Folsom Cyber Shield\\Windows\\Reports\\a.json\n"));
        var stopped = ScriptPlans.Interpret(2, "Stopped, no report written.", path => path, File.Exists);
        Assert.False(stopped.Ok);
        Assert.Equal(2, stopped.Code);
        Assert.Equal(Intake.StoppedBeforeReport, stopped.Message);
        var ok = ScriptPlans.Interpret(0, "REPORT_JSON=" + script, path => path, _ => true);
        Assert.True(ok.Ok);
        Assert.Equal(script, ok.JsonPath);
        var missingLine = ScriptPlans.Interpret(0, "finished without the line", path => path, _ => true);
        Assert.False(missingLine.Ok);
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
    public void Generated_arguments_bind_through_pwsh_file_including_a_path_with_spaces()
    {
        var pwsh = ResolvePwsh();
        Assert.False(string.IsNullOrEmpty(pwsh));
        var source = Path.Combine(RepoPaths.Root(), "checks", "windows", "Invoke-FCSAssessment.ps1");
        var folder = Path.Combine(Path.GetTempPath(), "Folsom Cyber Shield");
        Directory.CreateDirectory(folder);
        var script = Path.Combine(folder, "Invoke-FCSAssessment.ps1");
        File.Copy(source, script, overwrite: true);
        var args = ScriptPlans.WindowsArguments(script, SampleAnswers(), redact: false, noElevate: false, reportRoot: folder).ToList();
        Assert.DoesNotContain(args, arg => arg.Contains("NoNetwork", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(args, arg => arg.Contains(":$", StringComparison.Ordinal));
        Assert.Equal("Y", args[args.IndexOf("-Authorized") + 1]);
        Assert.Equal(folder, args[args.IndexOf("-ReportRoot") + 1]);
        args.Add("-ParameterCheck");

        var start = new ProcessStartInfo
        {
            FileName = pwsh,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };
        foreach (var arg in args)
        {
            start.ArgumentList.Add(arg);
        }
        using var process = Process.Start(start);
        Assert.NotNull(process);
        var stdout = process.StandardOutput.ReadToEnd();
        var stderr = process.StandardError.ReadToEnd();
        process.WaitForExit();
        var combined = stdout + stderr;
        Assert.Equal(0, process.ExitCode);
        Assert.Contains("PARAMCHECK NoNetwork=true", combined);
        Assert.Contains("PARAMCHECK ReportRoot=" + folder, combined);
        Assert.Contains("PARAMCHECK ClientName=Hale Family Workshop", combined);
        Assert.DoesNotContain("ParameterArgumentTransformationError", combined);
        Assert.DoesNotContain("Cannot convert value", combined);
        try
        {
            File.Delete(script);
        }
        catch (IOException)
        {
            // The copy is only there so the -File path contains a space.
        }
    }

    private static string ResolvePwsh()
    {
        var names = new[]
        {
            "pwsh",
            "/usr/bin/pwsh",
            "/usr/local/bin/pwsh",
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".local", "bin", "pwsh"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".local", "pwsh", "pwsh")
        };
        foreach (var name in names)
        {
            if (name == "pwsh")
            {
                var path = Environment.GetEnvironmentVariable("PATH") ?? "";
                foreach (var dir in path.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
                {
                    var candidate = Path.Combine(dir, "pwsh");
                    if (File.Exists(candidate))
                    {
                        return candidate;
                    }
                }
                continue;
            }
            if (File.Exists(name))
            {
                return name;
            }
        }
        return "";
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
        Assert.Equal("Jordan", picture.SignedInUser);
        Assert.Equal("not elevated", picture.ElevatedAs);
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
