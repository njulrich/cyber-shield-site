namespace FolsomCyberShield.VulnCheck.Tests;

public class AccountTests
{
    [Fact]
    public void Sample_report_carries_worth_a_look_backup_and_not_a_missing_password_manager()
    {
        var picture = AssessmentParser.Parse(File.ReadAllText(RepoPaths.SampleAssessment("windows")));
        Assert.NotNull(picture.Accounts);
        Assert.Equal(6, picture.Accounts!.Accounts.Count);
        var worth = picture.Config.Where(row => row.Finding.Contains("worth a look", StringComparison.OrdinalIgnoreCase) && row.Software.StartsWith("Account ", StringComparison.Ordinal)).ToList();
        Assert.Equal(5, worth.Count);
        Assert.All(worth, row =>
        {
            Assert.Equal("n/a", row.CveDisplay);
            Assert.Equal("n/a", row.Kev);
        });
        Assert.DoesNotContain(picture.Config, row => row.Software.Contains("Quiet", StringComparison.Ordinal));
        Assert.Contains(picture.Config, row => row.Finding.Contains("No backup was evident", StringComparison.Ordinal) && row.Kev == "n/a");
        Assert.DoesNotContain(picture.Config, row => row.Finding.Contains("No password manager", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Older_report_without_the_new_sections_still_parses()
    {
        var node = JsonNode.Parse(File.ReadAllText(RepoPaths.SampleAssessment("windows")))!.AsObject();
        node.Remove("accounts");
        node.Remove("passwordManagers");
        node.Remove("backup");
        node.Remove("softwareSupportAsOf");
        var picture = AssessmentParser.Parse(node.ToJsonString());
        Assert.Null(picture.Accounts);
        Assert.DoesNotContain(picture.Config, row => row.Software.StartsWith("Account ", StringComparison.Ordinal));
        Assert.DoesNotContain(picture.Config, row => row.Finding.Contains("password manager", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(picture.Config, row => row.Finding.Contains("No backup was evident", StringComparison.Ordinal));
        Assert.Contains(picture.Config, row => row.Software == "BitLocker on C: (Off)");
    }

    [Fact]
    public void End_of_life_software_is_flagged_and_framework_4_8_is_not()
    {
        Assert.Contains("Python 3.10", CollectionNotes.EndOfLifeNote("Python 3.10.12 (64-bit)"));
        Assert.Contains("Visual C++ 2013", CollectionNotes.EndOfLifeNote("Microsoft Visual C++ 2013 Redistributable (x64)"));
        Assert.Contains(".NET 8", CollectionNotes.EndOfLifeNote("Microsoft .NET Runtime - 8.0.11 (x64)"));
        Assert.Null(CollectionNotes.EndOfLifeNote("Microsoft .NET Framework 4.8"));
        Assert.Null(CollectionNotes.EndOfLifeNote("Microsoft Visual C++ 2015-2022 Redistributable"));
        Assert.Null(CollectionNotes.EndOfLifeNote("Python 3.12.1"));
    }

    [Fact]
    public void Account_diff_reports_added_removed_changed_and_new_orphan_profiles()
    {
        var previous = new DeviceAccounts
        {
            Accounts =
            {
                Account("Quiet", "S-1-5-21-1-2-3-1004", enabled: true, admin: false, never: false, required: true, "Looks normal"),
                Account("Jordan", "S-1-5-21-1-2-3-1001", enabled: true, admin: true, never: false, required: true, "Looks normal"),
                Account("Gone", "S-1-5-21-1-2-3-1009", enabled: true, admin: false, never: false, required: true, "Looks normal")
            },
            Profiles =
            {
                new ProfileSnapshot { Sid = "S-1-5-21-1-2-3-1001", Path = @"C:\Users\Jordan", Orphan = false, Temporary = false }
            }
        };
        var current = new DeviceAccounts
        {
            Accounts =
            {
                Account("Quiet", "S-1-5-21-1-2-3-1004", enabled: true, admin: false, never: false, required: true, "Looks normal"),
                Account("Jordan", "S-1-5-21-1-2-3-1001", enabled: false, admin: true, never: true, required: false, "Worth a look"),
                Account("NewUser", null, enabled: true, admin: false, never: null, required: null, "Worth a look", uid: 503)
            },
            Profiles =
            {
                new ProfileSnapshot { Sid = "S-1-5-21-1-2-3-1001", Path = @"C:\Users\Jordan", Orphan = false, Temporary = false },
                new ProfileSnapshot { Sid = "S-1-5-21-9-9-9-9999", Path = @"C:\Users\TEMP", Orphan = true, Temporary = true }
            }
        };
        var diff = AccountDiff.Build("PC-1", previous, current);
        Assert.True(diff.Compared);
        Assert.Contains(diff.Added, item => item.Name == "NewUser");
        Assert.Contains(diff.Removed, item => item.Name == "Gone");
        var changed = Assert.Single(diff.Changed);
        Assert.Equal("Jordan", changed.Name);
        Assert.Contains("enabled true → false", changed.Summary);
        Assert.Contains("passwordNeverExpires false → true", changed.Summary);
        Assert.Contains("passwordRequired true → false", changed.Summary);
        Assert.Contains("verdict Looks normal → Worth a look", changed.Summary);
        Assert.DoesNotContain("admin ", changed.Summary);
        var profile = Assert.Single(diff.NewOrphanOrTemporary);
        Assert.Equal("S-1-5-21-9-9-9-9999", profile.Sid);

        var skipped = AccountDiff.Build("PC-1", null, current);
        Assert.False(skipped.Compared);
        Assert.Empty(skipped.Added);
        Assert.Contains("earlier report has no account list", skipped.Note);
    }

    [Fact]
    public void Mac_sample_uses_uid_when_sid_is_missing_and_notes_time_machine()
    {
        var picture = AssessmentParser.Parse(File.ReadAllText(RepoPaths.SampleAssessment("mac")));
        Assert.NotNull(picture.Accounts);
        Assert.Contains(picture.Config, row => row.Software.Contains("uid 501", StringComparison.Ordinal) && row.Kev == "n/a");
        Assert.Contains(picture.Config, row => row.Finding.Contains("No Time Machine backup", StringComparison.Ordinal));
        Assert.DoesNotContain(picture.Config, row => row.Finding.Contains("No password manager", StringComparison.OrdinalIgnoreCase));
    }

    private static AccountSnapshot Account(string name, string? sid, bool? enabled, bool? admin, bool? never, bool? required, string verdict, int? uid = null) =>
        new()
        {
            Name = name,
            Sid = sid,
            Uid = uid,
            Enabled = enabled,
            Admin = admin,
            PasswordNeverExpires = never,
            PasswordRequired = required,
            Verdict = verdict
        };
}