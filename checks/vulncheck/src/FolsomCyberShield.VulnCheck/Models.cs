namespace FolsomCyberShield.VulnCheck;

public sealed class FindingRow
{
    public string Finding { get; set; } = "";
    public string Device { get; set; } = "";
    public string Software { get; set; } = "";
    public string CveDisplay { get; set; } = "";
    public string Kev { get; set; } = "";
    public string Severity { get; set; } = "";
    public string Why { get; set; } = "";
    public string Fix { get; set; } = "";
    public string ClientApproved { get; set; } = "";

    public static FindingRow Config(string device, string finding, string software, string severity, string why, string fix) =>
        new()
        {
            Finding = finding,
            Device = device,
            Software = software,
            CveDisplay = "n/a",
            Kev = "no",
            Severity = severity,
            Why = why,
            Fix = fix
        };

    public static FindingRow Listed(string device, string finding, string software, string severity, string why, string fix) =>
        new()
        {
            Finding = finding,
            Device = device,
            Software = software,
            CveDisplay = "n/a",
            Kev = "n/a",
            Severity = severity,
            Why = why,
            Fix = fix
        };

    public static FindingRow Verify(string device, string software, string why) =>
        new()
        {
            Finding = software + " needs a manual check. The version or the CPE match is not certain.",
            Device = device,
            Software = software,
            CveDisplay = "verify",
            Kev = "verify",
            Severity = "verify",
            Why = why,
            Fix = "Confirm the exact product and version on the vendor's security page before deciding. This tool does not install updates."
        };
}

public sealed class CheckedItem
{
    public string Software { get; set; } = "";
    public string Result { get; set; } = "";
}

public sealed class ChangeItem
{
    public string Device { get; set; } = "";
    public string Software { get; set; } = "";
    public string Cve { get; set; } = "";
    public string Finding { get; set; } = "";
    public string? FirstSeen { get; set; }
    public int? DaysOpen { get; set; }
}

public sealed class ChangeSet
{
    public string? BaselineFile { get; set; }
    public string? BaselineDate { get; set; }
    public List<ChangeItem> Fixed { get; set; } = new();
    public List<ChangeItem> StillOpen { get; set; } = new();

    [JsonPropertyName("new")]
    public List<ChangeItem> NewItems { get; set; } = new();

    public AccountChanges? Accounts { get; set; }
    public SectionChanges? Sections { get; set; }
}

public sealed class VulnReport
{
    public string Schema { get; set; } = FolsomCyberShield.VulnCheck.Disclaimer.Schema;
    public string Disclaimer { get; set; } = FolsomCyberShield.VulnCheck.Disclaimer.Text;
    public bool ReadOnly { get; set; } = true;
    public bool Sample { get; set; }
    public bool Redacted { get; set; }
    public string DeviceLabel { get; set; } = "";
    public string Generated { get; set; } = "";
    public Dictionary<string, string> Header { get; set; } = new();
    public string FeedNote { get; set; } = "";
    public ChangeSet? Changes { get; set; }
    public List<CheckedItem> Checked { get; set; } = new();
    public List<FindingRow> Findings { get; set; } = new();

    /// <summary>
    /// Null when the collection report had no accounts section (an older visit).
    /// </summary>
    public DeviceAccounts? Accounts { get; set; }
    public VisitFacts? Facts { get; set; }
}

public sealed class SoftwareTarget
{
    public required string PlainName { get; init; }
    public required string Version { get; init; }
    public required string Software { get; init; }
    public bool Uncertain { get; init; }
    public string Reason { get; init; } = "";
    public CpeRequest? Cpe { get; init; }
    public string? EolSlug { get; init; }
    public IReadOnlyList<string> EolKeys { get; init; } = Array.Empty<string>();
    public string EditionGroup { get; init; } = "";
    public bool AssessmentSupportEnded { get; init; }
    public string? AssessmentSupportSummary { get; init; }
    public string? AssessmentSupportDate { get; init; }
}

public sealed class DevicePicture
{
    public string Platform { get; set; } = "";
    public string DeviceLabel { get; set; } = "";
    public string ComputerName { get; set; } = "";
    public string SignedInUser { get; set; } = "";
    public string ElevatedAs { get; set; } = "";
    public List<string> Serials { get; } = new();
    public List<string> IdentityTokens { get; } = new();
    public bool Sample { get; set; }
    public SoftwareTarget? Os { get; set; }
    public OsHint? OsHint { get; set; }
    public List<SoftwareTarget> Software { get; } = new();
    public List<FindingRow> Config { get; } = new();
    public DeviceAccounts? Accounts { get; set; }
    public VisitFacts? Facts { get; set; }
}
