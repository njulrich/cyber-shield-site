namespace FolsomCyberShield.VulnCheck;

public static class ReportColumns
{
    public static readonly string[] Headers =
    {
        "Finding",
        "Device",
        "Software/Setting and version",
        "CVE(s) or 'verify'",
        "In CISA KEV? (yes/no/verify)",
        "Severity",
        "Why it matters",
        "Recommended fix (plain English)",
        "Client approved (Y/N)"
    };
}

public static class ReportWriter
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public static string ToJson(VulnReport report) => JsonSerializer.Serialize(report, JsonOptions);

    public static IReadOnlyList<string> Write(UsbStore store, VisitAnswers answers, VulnReport report, bool redact)
    {
        var folder = RelativeFolder(answers, redact);
        var baseName = NextBaseName(store, folder, answers);
        var paths = new List<string>();
        foreach (var (extension, content) in new (string, string)[]
        {
            (".md", ToMarkdown(report)),
            (".html", ToHtml(report)),
            (".csv", ToCsv(report)),
            (".json", ToJson(report))
        })
        {
            var relative = Path.Combine(folder, baseName + extension);
            store.WriteText(relative, content);
            paths.Add(store.Full(relative));
        }
        return paths;
    }

    public static string RelativeFolder(VisitAnswers answers, bool redact)
    {
        if (redact)
        {
            return Path.Combine("Reports", "redacted", answers.Day);
        }
        var client = SafeNames.ClientFolder(answers.ClientName)
            ?? throw new InvalidOperationException("The client name could not be turned into a safe folder name.");
        return Path.Combine("Reports", client, answers.Day);
    }

    public static string ToMarkdown(VulnReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine("# Folsom Cyber Shield version and configuration check");
        sb.AppendLine();
        sb.AppendLine(Disclaimer.Text);
        sb.AppendLine();
        sb.AppendLine(Disclaimer.ReadOnly);
        sb.AppendLine();
        if (report.Sample)
        {
            sb.AppendLine("SAMPLE. The collection file was marked as sample data, not a live computer.");
            sb.AppendLine();
        }
        sb.AppendLine(ChangesMarkdown(report.Changes));
        sb.AppendLine();
        sb.AppendLine("## Visit");
        sb.AppendLine();
        sb.AppendLine("| Field | Value |");
        sb.AppendLine("| --- | --- |");
        foreach (var pair in HeaderLines(report))
        {
            sb.AppendLine("| " + Cell(pair.Key) + " | " + Cell(pair.Value) + " |");
        }
        sb.AppendLine();
        sb.AppendLine(report.FeedNote);
        sb.AppendLine();
        sb.AppendLine("## What was checked");
        sb.AppendLine();
        if (report.Checked.Count == 0)
        {
            sb.AppendLine("No product was checked against the feeds.");
        }
        else
        {
            foreach (var item in report.Checked)
            {
                sb.AppendLine("- " + Cell(item.Software) + ": " + Cell(item.Result));
            }
        }
        sb.AppendLine();
        sb.AppendLine("## Findings");
        sb.AppendLine();
        sb.AppendLine("| " + string.Join(" | ", ReportColumns.Headers) + " |");
        sb.AppendLine("| " + string.Join(" | ", ReportColumns.Headers.Select(_ => "---")) + " |");
        foreach (var row in report.Findings)
        {
            sb.AppendLine("| " + string.Join(" | ", Cells(row).Select(Cell)) + " |");
        }
        if (report.Findings.Count == 0)
        {
            sb.AppendLine("| No issues stood out in this check. |  |  |  |  |  |  |  |  |");
        }
        sb.AppendLine();
        sb.AppendLine(Disclaimer.Text);
        return sb.ToString();
    }

    public static string ChangesMarkdown(ChangeSet? changes)
    {
        if (changes is null)
        {
            return "No earlier report for this device was found, so there is no changes-since-last-visit comparison.";
        }
        var sb = new StringBuilder();
        sb.AppendLine("## Changes since last visit");
        sb.AppendLine();
        sb.AppendLine($"Compared with {changes.BaselineFile} from {changes.BaselineDate}.");
        sb.AppendLine();
        sb.AppendLine("### Fixed");
        sb.AppendLine();
        AppendGroup(sb, changes.Fixed, static item => $"{item.Software} - {item.Cve}");
        sb.AppendLine("### Still open");
        sb.AppendLine();
        AppendGroup(sb, changes.StillOpen, static item =>
        {
            var days = item.DaysOpen == 1 ? "1 day" : $"{item.DaysOpen} days";
            return $"{item.Software} - {item.Cve} - open since {item.FirstSeen} ({days})";
        });
        sb.AppendLine("### New");
        sb.AppendLine();
        AppendGroup(sb, changes.NewItems, static item => $"{item.Software} - {item.Cve}");
        AppendAccountChanges(sb, changes.Accounts);
        var extra = VisitSections.Markdown(changes.Sections);
        if (extra.Length > 0)
        {
            sb.AppendLine(extra);
        }
        return sb.ToString().TrimEnd();
    }

    private static void AppendAccountChanges(StringBuilder sb, AccountChanges? accounts)
    {
        if (accounts is null)
        {
            return;
        }
        sb.AppendLine("### Accounts");
        sb.AppendLine();
        if (!accounts.Compared)
        {
            sb.AppendLine(accounts.Note ?? "Accounts were not compared.");
            sb.AppendLine();
            return;
        }
        sb.AppendLine("#### Added");
        sb.AppendLine();
        AppendAccountList(sb, accounts.Added);
        sb.AppendLine("#### Removed");
        sb.AppendLine();
        AppendAccountList(sb, accounts.Removed);
        sb.AppendLine("#### Changed");
        sb.AppendLine();
        AppendAccountList(sb, accounts.Changed);
        sb.AppendLine("#### New orphan or temporary profiles");
        sb.AppendLine();
        if (accounts.NewOrphanOrTemporary.Count == 0)
        {
            sb.AppendLine("- None.");
            sb.AppendLine();
            return;
        }
        foreach (var profile in accounts.NewOrphanOrTemporary)
        {
            var flags = profile.Orphan && profile.Temporary ? "orphan, temporary" : profile.Orphan ? "orphan" : "temporary";
            sb.AppendLine("- " + (profile.Path ?? profile.Sid ?? profile.AccountName ?? "profile") + " (" + flags + ")");
        }
        sb.AppendLine();
    }

    private static void AppendAccountList(StringBuilder sb, IReadOnlyList<AccountDelta> items)
    {
        if (items.Count == 0)
        {
            sb.AppendLine("- None.");
            sb.AppendLine();
            return;
        }
        foreach (var item in items)
        {
            var id = !string.IsNullOrWhiteSpace(item.Sid) ? item.Sid : item.Uid is int uid ? "uid " + uid.ToString(CultureInfo.InvariantCulture) : item.Name;
            sb.AppendLine("- " + item.Name + " (" + id + ") - " + item.Summary);
        }
        sb.AppendLine();
    }

    public static string ToHtml(VulnReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine("<html lang=\"en\"><head><meta charset=\"utf-8\">");
        sb.AppendLine("<title>Folsom Cyber Shield version and configuration check</title>");
        sb.AppendLine("<style>body{font-family:Segoe UI,Helvetica,Arial,sans-serif;margin:2rem;color:#1a1a1a;line-height:1.4}table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccc;padding:.4rem;vertical-align:top;text-align:left}th{background:#f4f4f4}.note{background:#fff8e8;padding:.8rem}</style>");
        sb.AppendLine("</head><body>");
        sb.AppendLine("<h1>Folsom Cyber Shield version and configuration check</h1>");
        sb.AppendLine("<p class=\"note\">" + H(Disclaimer.Text) + "</p>");
        sb.AppendLine("<p>" + H(Disclaimer.ReadOnly) + "</p>");
        if (report.Sample)
        {
            sb.AppendLine("<p>SAMPLE. The collection file was marked as sample data, not a live computer.</p>");
        }
        sb.AppendLine(ChangesHtml(report.Changes));
        sb.AppendLine("<h2>Visit</h2><table>");
        foreach (var pair in HeaderLines(report))
        {
            sb.AppendLine("<tr><th>" + H(pair.Key) + "</th><td>" + H(pair.Value) + "</td></tr>");
        }
        sb.AppendLine("</table>");
        sb.AppendLine("<p>" + H(report.FeedNote) + "</p>");
        sb.AppendLine("<h2>What was checked</h2><ul>");
        foreach (var item in report.Checked)
        {
            sb.AppendLine("<li>" + H(item.Software) + ": " + H(item.Result) + "</li>");
        }
        sb.AppendLine("</ul>");
        sb.AppendLine("<h2>Findings</h2><table><thead><tr>");
        foreach (var header in ReportColumns.Headers)
        {
            sb.AppendLine("<th>" + H(header) + "</th>");
        }
        sb.AppendLine("</tr></thead><tbody>");
        foreach (var row in report.Findings)
        {
            sb.AppendLine("<tr>" + string.Concat(Cells(row).Select(value => "<td>" + H(value) + "</td>")) + "</tr>");
        }
        sb.AppendLine("</tbody></table>");
        sb.AppendLine("<p class=\"note\">" + H(Disclaimer.Text) + "</p>");
        sb.AppendLine("</body></html>");
        return sb.ToString();
    }

    public static string ToCsv(VulnReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine(Csv(Disclaimer.Text));
        sb.AppendLine(string.Join(",", ReportColumns.Headers.Select(Csv)));
        foreach (var row in report.Findings)
        {
            sb.AppendLine(string.Join(",", Cells(row).Select(Csv)));
        }
        return sb.ToString();
    }

    public static void ApplyRedaction(VulnReport report, RedactionSeeds seeds)
    {
        var redactor = new Redactor(seeds);
        report.Redacted = true;
        report.Header = new Dictionary<string, string>
        {
            ["deviceLabel"] = report.DeviceLabel,
            ["generated"] = report.Generated
        };
        report.FeedNote = redactor.Apply(report.FeedNote);
        foreach (var row in report.Findings)
        {
            row.Finding = redactor.Apply(row.Finding);
            row.Software = redactor.Apply(row.Software);
            row.Why = redactor.Apply(row.Why);
            row.Fix = redactor.Apply(row.Fix);
            row.Device = report.DeviceLabel;
        }
        foreach (var item in report.Checked)
        {
            item.Software = redactor.Apply(item.Software);
            item.Result = redactor.Apply(item.Result);
        }
        RedactAccounts(report.Accounts, redactor);
        RedactFacts(report.Facts, redactor);
        if (report.Changes?.Sections is not null)
        {
            report.Changes.Sections = RedactSections(report.Changes.Sections, redactor);
        }
        if (report.Changes is null)
        {
            return;
        }
        report.Changes.BaselineFile = redactor.Apply(report.Changes.BaselineFile ?? "");
        foreach (var item in report.Changes.Fixed.Concat(report.Changes.StillOpen).Concat(report.Changes.NewItems))
        {
            item.Finding = redactor.Apply(item.Finding);
            item.Software = redactor.Apply(item.Software);
            item.Device = report.DeviceLabel;
        }
        if (report.Changes.Accounts is not null)
        {
            report.Changes.Accounts.Note = redactor.Apply(report.Changes.Accounts.Note ?? "");
            foreach (var item in report.Changes.Accounts.Added.Concat(report.Changes.Accounts.Removed).Concat(report.Changes.Accounts.Changed))
            {
                item.Name = redactor.Apply(item.Name);
                item.Summary = redactor.Apply(item.Summary);
                item.Device = report.DeviceLabel;
            }
            foreach (var profile in report.Changes.Accounts.NewOrphanOrTemporary)
            {
                profile.Path = redactor.Apply(profile.Path);
                profile.AccountName = redactor.Apply(profile.AccountName);
            }
        }
    }

    private static void RedactFacts(VisitFacts? facts, Redactor redactor)
    {
        if (facts is null)
        {
            return;
        }
        foreach (var item in facts.EarlierComputers.Concat(facts.EarlierUsers))
        {
            item.Name = redactor.Apply(item.Name);
            item.Source = redactor.Apply(item.Source);
        }
        foreach (var task in facts.Tasks)
        {
            task.Name = redactor.Apply(task.Name);
            task.Reasons = task.Reasons.Select(redactor.Apply).ToList();
        }
        foreach (var hit in facts.MalwareHits)
        {
            hit.Path = redactor.Apply(hit.Path);
            hit.Rule = redactor.Apply(hit.Rule);
        }
    }

    private static SectionChanges RedactSections(SectionChanges changes, Redactor redactor)
    {
        void Map(List<string> lines)
        {
            for (var i = 0; i < lines.Count; i++)
            {
                lines[i] = redactor.Apply(lines[i]);
            }
        }
        Map(changes.NewTasks);
        Map(changes.RemovedTasks);
        Map(changes.TaskVerdictChanges);
        Map(changes.NewComputers);
        Map(changes.NewUsers);
        Map(changes.NewWalletApps);
        Map(changes.RemovedWalletApps);
        Map(changes.NewWalletExtensions);
        Map(changes.RemovedWalletExtensions);
        Map(changes.HardeningNew);
        Map(changes.HardeningFixed);
        Map(changes.ExtensionsAdded);
        Map(changes.ExtensionsRemoved);
        Map(changes.ExtensionRiskChanges);
        Map(changes.MalwareNew);
        Map(changes.MalwareGone);
        if (changes.SecretFileCount is not null)
        {
            changes.SecretFileCount = redactor.Apply(changes.SecretFileCount);
        }
        return changes;
    }

    private static void RedactAccounts(DeviceAccounts? accounts, Redactor redactor)
    {
        if (accounts is null)
        {
            return;
        }
        foreach (var account in accounts.Accounts)
        {
            account.Name = redactor.Apply(account.Name);
            account.Reasons = account.Reasons.Select(redactor.Apply).ToList();
        }
        foreach (var profile in accounts.Profiles)
        {
            profile.Path = redactor.Apply(profile.Path);
            profile.AccountName = redactor.Apply(profile.AccountName);
        }
    }

    private static string ChangesHtml(ChangeSet? changes)
    {
        if (changes is null)
        {
            return "<p>No earlier report for this device was found, so there is no changes-since-last-visit comparison.</p>";
        }
        var sb = new StringBuilder();
        sb.AppendLine("<h2>Changes since last visit</h2>");
        sb.AppendLine("<p>Compared with " + H(changes.BaselineFile ?? "") + " from " + H(changes.BaselineDate ?? "") + ".</p>");
        void Group(string title, IReadOnlyList<ChangeItem> items, Func<ChangeItem, string> line)
        {
            sb.AppendLine("<h3>" + H(title) + "</h3><ul>");
            if (items.Count == 0)
            {
                sb.AppendLine("<li>None.</li>");
            }
            foreach (var item in items)
            {
                sb.AppendLine("<li>" + H(line(item)) + "</li>");
            }
            sb.AppendLine("</ul>");
        }
        Group("Fixed", changes.Fixed, item => item.Software + " - " + item.Cve);
        Group("Still open", changes.StillOpen, item =>
        {
            var days = item.DaysOpen == 1 ? "1 day" : $"{item.DaysOpen} days";
            return item.Software + " - " + item.Cve + " - open since " + item.FirstSeen + " (" + days + ")";
        });
        Group("New", changes.NewItems, item => item.Software + " - " + item.Cve);
        if (changes.Accounts is not null)
        {
            sb.AppendLine("<h3>Accounts</h3>");
            if (!changes.Accounts.Compared)
            {
                sb.AppendLine("<p>" + H(changes.Accounts.Note ?? "Accounts were not compared.") + "</p>");
            }
            else
            {
                void People(string title, IReadOnlyList<AccountDelta> items)
                {
                    sb.AppendLine("<h4>" + H(title) + "</h4><ul>");
                    if (items.Count == 0)
                    {
                        sb.AppendLine("<li>None.</li>");
                    }
                    foreach (var item in items)
                    {
                        var id = !string.IsNullOrWhiteSpace(item.Sid) ? item.Sid : item.Uid is int uid ? "uid " + uid.ToString(CultureInfo.InvariantCulture) : item.Name;
                        sb.AppendLine("<li>" + H(item.Name + " (" + id + ") - " + item.Summary) + "</li>");
                    }
                    sb.AppendLine("</ul>");
                }
                People("Added", changes.Accounts.Added);
                People("Removed", changes.Accounts.Removed);
                People("Changed", changes.Accounts.Changed);
                sb.AppendLine("<h4>New orphan or temporary profiles</h4><ul>");
                if (changes.Accounts.NewOrphanOrTemporary.Count == 0)
                {
                    sb.AppendLine("<li>None.</li>");
                }
                foreach (var profile in changes.Accounts.NewOrphanOrTemporary)
                {
                    var flags = profile.Orphan && profile.Temporary ? "orphan, temporary" : profile.Orphan ? "orphan" : "temporary";
                    sb.AppendLine("<li>" + H((profile.Path ?? profile.Sid ?? "profile") + " (" + flags + ")") + "</li>");
                }
                sb.AppendLine("</ul>");
            }
        }
        return sb.ToString();
    }

    private static void AppendGroup(StringBuilder sb, IReadOnlyList<ChangeItem> items, Func<ChangeItem, string> line)
    {
        if (items.Count == 0)
        {
            sb.AppendLine("- None.");
            sb.AppendLine();
            return;
        }
        foreach (var item in items)
        {
            sb.AppendLine("- " + line(item));
        }
        sb.AppendLine();
    }

    private static IEnumerable<KeyValuePair<string, string>> HeaderLines(VulnReport report)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["clientName"] = "Client",
            ["contactPerson"] = "Contact",
            ["contactInfo"] = "Phone or email",
            ["deviceLabel"] = "Device",
            ["deviceUser"] = "Who uses it",
            ["location"] = "Location",
            ["authorizationOnFile"] = "Signed authorization on file",
            ["concern"] = "Main concern",
            ["technician"] = "Technician",
            ["signedInUser"] = "User signed in",
            ["elevatedAs"] = "Elevated as",
            ["generated"] = "Date"
        };
        foreach (var pair in report.Header)
        {
            var label = map.TryGetValue(pair.Key, out var nice) ? nice : pair.Key;
            yield return new KeyValuePair<string, string>(label, pair.Value);
        }
    }

    private static IEnumerable<string> Cells(FindingRow row)
    {
        yield return row.Finding;
        yield return row.Device;
        yield return row.Software;
        yield return row.CveDisplay;
        yield return row.Kev;
        yield return row.Severity;
        yield return row.Why;
        yield return row.Fix;
        yield return row.ClientApproved;
    }

    private static string NextBaseName(UsbStore store, string folder, VisitAnswers answers)
    {
        var stem = "FCS-Vuln_" + answers.DeviceLabel + "_" + answers.Stamp;
        var candidate = stem;
        for (var n = 2; n < 20; n++)
        {
            if (!store.Exists(Path.Combine(folder, candidate + ".md")))
            {
                return candidate;
            }
            candidate = stem + "-" + n.ToString(CultureInfo.InvariantCulture);
        }
        return candidate;
    }

    private static string Cell(string? value) =>
        (value ?? "").Replace("|", "/").Replace("\r", " ").Replace("\n", " ").Trim();

    private static string H(string? value) => WebUtility.HtmlEncode(value ?? "");

    private static string Csv(string? value)
    {
        var text = value ?? "";
        if (text.Contains('"') || text.Contains(',') || text.Contains('\n') || text.Contains('\r'))
        {
            return "\"" + text.Replace("\"", "\"\"") + "\"";
        }
        return text;
    }
}
