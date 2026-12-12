namespace FolsomCyberShield.VulnCheck;

public sealed class StoredVisit
{
    public required DateTimeOffset Generated { get; init; }
    public required string FileName { get; init; }
    public required string DeviceLabel { get; init; }
    public required List<FindingRow> Findings { get; init; }
    public DeviceAccounts? Accounts { get; init; }
    public VisitFacts? Facts { get; init; }
}

public static class VisitComparison
{
    public static ChangeSet? Compare(IReadOnlyList<StoredVisit> history, string device, DateTimeOffset currentWhen, IReadOnlyList<FindingRow> current) =>
        Compare(history, device, currentWhen, current, null);

    public static ChangeSet? Compare(IReadOnlyList<StoredVisit> history, string device, DateTimeOffset currentWhen, IReadOnlyList<FindingRow> current, DeviceAccounts? currentAccounts, VisitFacts? currentFacts = null)
    {
        var prior = history
            .Where(visit => visit.DeviceLabel.Equals(device, StringComparison.OrdinalIgnoreCase))
            .Where(visit => visit.Generated < currentWhen)
            .OrderBy(visit => visit.Generated)
            .ToList();
        if (prior.Count == 0)
        {
            return null;
        }

        var baseline = prior[^1];
        var currentMap = Index(current);
        var baseMap = Index(baseline.Findings);
        var changes = new ChangeSet
        {
            BaselineFile = baseline.FileName,
            BaselineDate = baseline.Generated.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)
        };

        foreach (var (key, row) in baseMap.OrderBy(pair => pair.Value.Software, StringComparer.OrdinalIgnoreCase))
        {
            if (!currentMap.ContainsKey(key))
            {
                changes.Fixed.Add(Item(row, null, null));
            }
        }

        var currentDay = DateOnly.FromDateTime(currentWhen.DateTime);
        foreach (var (key, row) in currentMap.OrderBy(pair => pair.Value.Software, StringComparer.OrdinalIgnoreCase))
        {
            if (!baseMap.ContainsKey(key))
            {
                changes.NewItems.Add(Item(row, null, null));
                continue;
            }
            var first = FirstSeen(prior, key);
            var days = currentDay.DayNumber - first.DayNumber;
            changes.StillOpen.Add(Item(row, first.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), days));
        }

        changes.Accounts = AccountDiff.Build(device, baseline.Accounts, currentAccounts);
        changes.Sections = VisitSections.Diff(baseline.Facts, currentFacts);
        return changes;
    }

    public static string Key(FindingRow row) =>
        row.Device.Trim().ToLowerInvariant() + "\n" +
        row.Software.Trim().ToLowerInvariant() + "\n" +
        row.CveDisplay.Trim().ToLowerInvariant();

    private static Dictionary<string, FindingRow> Index(IReadOnlyList<FindingRow> rows)
    {
        var map = new Dictionary<string, FindingRow>(StringComparer.Ordinal);
        foreach (var row in rows)
        {
            map.TryAdd(Key(row), row);
        }
        return map;
    }

    private static DateOnly FirstSeen(IReadOnlyList<StoredVisit> priorAscending, string key)
    {
        var first = DateOnly.FromDateTime(priorAscending[^1].Generated.DateTime);
        for (var i = priorAscending.Count - 1; i >= 0; i--)
        {
            if (priorAscending[i].Findings.Any(row => Key(row) == key))
            {
                first = DateOnly.FromDateTime(priorAscending[i].Generated.DateTime);
            }
            else
            {
                break;
            }
        }
        return first;
    }

    private static ChangeItem Item(FindingRow row, string? firstSeen, int? days) =>
        new()
        {
            Device = row.Device,
            Software = row.Software,
            Cve = row.CveDisplay,
            Finding = row.Finding,
            FirstSeen = firstSeen,
            DaysOpen = days
        };
}

public static class History
{
    private static readonly JsonSerializerOptions ReadOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    public static List<StoredVisit> Load(string folder)
    {
        var visits = new List<StoredVisit>();
        if (!Directory.Exists(folder))
        {
            return visits;
        }
        foreach (var path in Directory.EnumerateFiles(folder, "FCS-Vuln_*.json", SearchOption.AllDirectories).OrderBy(path => path, StringComparer.Ordinal))
        {
            VulnReport? report;
            try
            {
                report = JsonSerializer.Deserialize<VulnReport>(File.ReadAllText(path), ReadOptions);
            }
            catch (JsonException)
            {
                continue;
            }
            catch (IOException)
            {
                continue;
            }
            if (report is null || report.Schema != Disclaimer.Schema || string.IsNullOrWhiteSpace(report.DeviceLabel))
            {
                continue;
            }
            DateTimeOffset when;
            try
            {
                when = ClockText.ParseGenerated(report.Generated);
            }
            catch (FormatException)
            {
                continue;
            }
            visits.Add(new StoredVisit
            {
                Generated = when,
                FileName = Path.GetFileName(path),
                DeviceLabel = report.DeviceLabel,
                Findings = report.Findings ?? new List<FindingRow>(),
                Accounts = report.Accounts,
                Facts = report.Facts
            });
        }
        return visits;
    }
}
