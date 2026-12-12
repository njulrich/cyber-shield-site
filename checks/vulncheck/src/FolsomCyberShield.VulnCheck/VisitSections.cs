namespace FolsomCyberShield.VulnCheck;

public sealed class NamedSource
{
    public string Name { get; set; } = "";
    public string Source { get; set; } = "";
}

public sealed class TaskSnap
{
    public string Name { get; set; } = "";
    public string Path { get; set; } = "";
    public string Sid { get; set; } = "";
    public string Verdict { get; set; } = "";
    public List<string> Reasons { get; set; } = new();
}

public sealed class WalletAppSnap
{
    public string Name { get; set; } = "";
    public string Version { get; set; } = "";
}

public sealed class WalletExtensionSnap
{
    public string Browser { get; set; } = "";
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
}

public sealed class HardeningSnap
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Status { get; set; } = "";
    public string Why { get; set; } = "";
}

public sealed class ExtensionSnap
{
    public string Browser { get; set; } = "";
    public string Profile { get; set; } = "";
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Risk { get; set; } = "";
}

public sealed class MalwareHitSnap
{
    public string Path { get; set; } = "";
    public string Rule { get; set; } = "";
    public string Level { get; set; } = "";
}

/// <summary>Null on an older saved report. Each Has* flag is false when that section was absent.</summary>
public sealed class VisitFacts
{
    public bool HasDeviceHistory { get; set; }
    public List<NamedSource> EarlierComputers { get; set; } = new();
    public List<NamedSource> EarlierUsers { get; set; } = new();
    public bool HasTasks { get; set; }
    public List<TaskSnap> Tasks { get; set; } = new();
    public bool HasWallets { get; set; }
    public List<WalletAppSnap> WalletApps { get; set; } = new();
    public List<WalletExtensionSnap> WalletExtensions { get; set; } = new();
    public int? SecretFileCount { get; set; }
    public bool HasHardening { get; set; }
    public List<HardeningSnap> Hardening { get; set; } = new();
    public bool HasExtensions { get; set; }
    public List<ExtensionSnap> Extensions { get; set; } = new();
    public bool HasMalware { get; set; }
    public List<MalwareHitSnap> MalwareHits { get; set; } = new();
}

public sealed class SectionChanges
{
    public bool Any { get; set; }
    public List<string> NewTasks { get; set; } = new();
    public List<string> RemovedTasks { get; set; } = new();
    public List<string> TaskVerdictChanges { get; set; } = new();
    public List<string> NewComputers { get; set; } = new();
    public List<string> NewUsers { get; set; } = new();
    public List<string> NewWalletApps { get; set; } = new();
    public List<string> RemovedWalletApps { get; set; } = new();
    public List<string> NewWalletExtensions { get; set; } = new();
    public List<string> RemovedWalletExtensions { get; set; } = new();
    public string? SecretFileCount { get; set; }
    public List<string> HardeningNew { get; set; } = new();
    public List<string> HardeningFixed { get; set; } = new();
    public List<string> ExtensionsAdded { get; set; } = new();
    public List<string> ExtensionsRemoved { get; set; } = new();
    public List<string> ExtensionRiskChanges { get; set; } = new();
    public List<string> MalwareNew { get; set; } = new();
    public List<string> MalwareGone { get; set; } = new();
}

public static class VisitSections
{
    public static void Add(JsonElement root, DevicePicture picture)
    {
        var facts = Read(root, out var any);
        if (!any)
        {
            return;
        }
        picture.Facts = facts;
        AddFindings(picture, facts, root);
    }

    public static VisitFacts Read(JsonElement root, out bool any)
    {
        var facts = new VisitFacts();
        any = false;
        if (Try(root, "deviceHistory", out var history) && history.ValueKind == JsonValueKind.Object)
        {
            any = true;
            facts.HasDeviceHistory = true;
            facts.EarlierComputers = ReadNamed(history, "earlierComputers");
            facts.EarlierUsers = ReadNamed(history, "earlierUsers");
        }
        if (Try(root, "scheduledTasks", out var tasks) && tasks.ValueKind == JsonValueKind.Object && Try(tasks, "Tasks", out var taskList))
        {
            any = true;
            facts.HasTasks = true;
            foreach (var item in Objects(taskList))
            {
                facts.Tasks.Add(new TaskSnap
                {
                    Name = Text(item, "name"),
                    Path = Text(item, "path"),
                    Sid = Text(item, "sid"),
                    Verdict = Text(item, "verdict"),
                    Reasons = Strings(item, "reasons")
                });
            }
        }
        if (Try(root, "cryptoWallets", out var wallets) && wallets.ValueKind == JsonValueKind.Object)
        {
            any = true;
            facts.HasWallets = true;
            if (Try(wallets, "apps", out var apps))
            {
                foreach (var item in Objects(apps))
                {
                    facts.WalletApps.Add(new WalletAppSnap { Name = Text(item, "name"), Version = Text(item, "version") });
                }
            }
            if (Try(wallets, "extensions", out var extensions))
            {
                foreach (var item in Objects(extensions))
                {
                    facts.WalletExtensions.Add(new WalletExtensionSnap
                    {
                        Browser = Text(item, "browser"),
                        Id = Text(item, "id"),
                        Name = Text(item, "name")
                    });
                }
            }
            facts.SecretFileCount = Number(wallets, "secretFileCount");
        }
        if (Try(root, "hardening", out var hardening) && hardening.ValueKind == JsonValueKind.Object && Try(hardening, "items", out var items))
        {
            any = true;
            facts.HasHardening = true;
            foreach (var item in Objects(items))
            {
                facts.Hardening.Add(new HardeningSnap
                {
                    Id = Text(item, "id"),
                    Name = Text(item, "name"),
                    Status = Text(item, "status"),
                    Why = Text(item, "why")
                });
            }
        }
        if (Try(root, "browserExtensions", out var browser) && browser.ValueKind == JsonValueKind.Object && Try(browser, "extensions", out var browserList))
        {
            any = true;
            facts.HasExtensions = true;
            foreach (var item in Objects(browserList))
            {
                facts.Extensions.Add(new ExtensionSnap
                {
                    Browser = Text(item, "browser"),
                    Profile = Text(item, "profile"),
                    Id = Text(item, "id"),
                    Name = Text(item, "name"),
                    Risk = Text(item, "risk")
                });
            }
        }
        if (Try(root, "malwareScan", out var malware) && malware.ValueKind == JsonValueKind.Object)
        {
            any = true;
            facts.HasMalware = true;
            if (Try(malware, "hits", out var hits))
            {
                foreach (var item in Objects(hits))
                {
                    facts.MalwareHits.Add(new MalwareHitSnap
                    {
                        Path = Text(item, "path"),
                        Rule = Text(item, "rule"),
                        Level = Text(item, "level")
                    });
                }
            }
        }
        return facts;
    }

    public static void AddFindings(DevicePicture picture, VisitFacts facts, JsonElement root)
    {
        var device = picture.DeviceLabel;
        if (facts.HasTasks)
        {
            var sids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (picture.Accounts is not null)
            {
                foreach (var account in picture.Accounts.Accounts)
                {
                    if (!string.IsNullOrWhiteSpace(account.Sid))
                    {
                        sids.Add(account.Sid);
                    }
                }
            }
            foreach (var task in facts.Tasks)
            {
                var removed = task.Reasons.Any(reason => reason.Contains("not on this PC", StringComparison.OrdinalIgnoreCase))
                    || (picture.Accounts is not null && IsUserSid(task.Sid) && !sids.Contains(task.Sid));
                if (!removed)
                {
                    continue;
                }
                picture.Config.Add(FindingRow.Listed(
                    device,
                    "Scheduled task '" + task.Name + "' is for a removed account.",
                    "Scheduled task " + task.Name,
                    "High",
                    task.Reasons.Count == 0 ? "The task runs as an account that is not on this PC." : string.Join("; ", task.Reasons),
                    "If nobody uses this task, disable it after the client agrees. This tool does not change tasks."));
            }
        }
        foreach (var item in facts.Hardening.Where(item => item.Status.Equals("Worth a look", StringComparison.OrdinalIgnoreCase)))
        {
            picture.Config.Add(FindingRow.Listed(
                device,
                item.Why.Length == 0 ? item.Name + " is worth a look." : item.Why,
                item.Name + " (" + item.Status + ")",
                "Medium",
                item.Why.Length == 0 ? "This setting is not what the check expects." : item.Why,
                "Review this setting with the client. This tool does not change it."));
        }
        var high = facts.Extensions.Count(item => item.Risk.Equals("High", StringComparison.OrdinalIgnoreCase));
        var look = facts.Extensions.Count(item => item.Risk.Equals("Worth a look", StringComparison.OrdinalIgnoreCase));
        if (high > 0 || look > 0)
        {
            picture.Config.Add(FindingRow.Listed(
                device,
                "Browser extensions: " + high.ToString(CultureInfo.InvariantCulture) + " high, " + look.ToString(CultureInfo.InvariantCulture) + " worth a look.",
                "Browser extensions (" + high.ToString(CultureInfo.InvariantCulture) + " high, " + look.ToString(CultureInfo.InvariantCulture) + " worth a look)",
                high > 0 ? "High" : "Medium",
                "An extension can read pages or passwords in the browser.",
                "Remove extensions the client does not recognize. This tool does not remove them."));
        }
        foreach (var hit in facts.MalwareHits)
        {
            picture.Config.Add(FindingRow.Listed(
                device,
                "Malware scan hit: " + hit.Rule + " in " + hit.Path + ".",
                "Malware scan " + hit.Rule,
                string.IsNullOrWhiteSpace(hit.Level) ? "High" : hit.Level,
                "The optional scanner matched a rule on a file. This is not a full malware investigation.",
                "Look at the file with the client before deleting anything. This tool does not delete files."));
        }
        _ = root;
    }

    public static SectionChanges Diff(VisitFacts? previous, VisitFacts? current)
    {
        var changes = new SectionChanges();
        if (previous is null || current is null)
        {
            return changes;
        }
        if (previous.HasTasks && current.HasTasks)
        {
            var before = previous.Tasks.ToDictionary(TaskKey, task => task, StringComparer.OrdinalIgnoreCase);
            var after = current.Tasks.ToDictionary(TaskKey, task => task, StringComparer.OrdinalIgnoreCase);
            foreach (var task in current.Tasks.Where(task => !before.ContainsKey(TaskKey(task))))
            {
                changes.NewTasks.Add(task.Name + " (" + task.Verdict + ")");
            }
            foreach (var task in previous.Tasks.Where(task => !after.ContainsKey(TaskKey(task))))
            {
                changes.RemovedTasks.Add(task.Name);
            }
            foreach (var task in current.Tasks)
            {
                if (before.TryGetValue(TaskKey(task), out var old) &&
                    !old.Verdict.Equals(task.Verdict, StringComparison.OrdinalIgnoreCase))
                {
                    changes.TaskVerdictChanges.Add(task.Name + ": " + old.Verdict + " → " + task.Verdict);
                }
            }
        }
        if (previous.HasDeviceHistory && current.HasDeviceHistory)
        {
            var oldComputers = previous.EarlierComputers.Select(item => item.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var oldUsers = previous.EarlierUsers.Select(item => item.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
            changes.NewComputers.AddRange(current.EarlierComputers.Where(item => !oldComputers.Contains(item.Name)).Select(item => item.Name + " (" + item.Source + ")"));
            changes.NewUsers.AddRange(current.EarlierUsers.Where(item => !oldUsers.Contains(item.Name)).Select(item => item.Name + " (" + item.Source + ")"));
        }
        if (previous.HasWallets && current.HasWallets)
        {
            DiffNames(previous.WalletApps.Select(item => item.Name), current.WalletApps.Select(item => item.Name), changes.NewWalletApps, changes.RemovedWalletApps);
            DiffNames(
                previous.WalletExtensions.Select(WalletExtKey),
                current.WalletExtensions.Select(WalletExtKey),
                changes.NewWalletExtensions,
                changes.RemovedWalletExtensions);
            if (previous.SecretFileCount is int oldCount && current.SecretFileCount is int newCount && oldCount != newCount)
            {
                changes.SecretFileCount = "Secret file count " + oldCount.ToString(CultureInfo.InvariantCulture) + " → " + newCount.ToString(CultureInfo.InvariantCulture);
            }
        }
        if (previous.HasHardening && current.HasHardening)
        {
            var before = previous.Hardening.ToDictionary(item => item.Id, item => item, StringComparer.OrdinalIgnoreCase);
            foreach (var item in current.Hardening)
            {
                if (!before.TryGetValue(item.Id, out var old))
                {
                    continue;
                }
                if (old.Status.Equals("Good", StringComparison.OrdinalIgnoreCase) && item.Status.Equals("Worth a look", StringComparison.OrdinalIgnoreCase))
                {
                    changes.HardeningNew.Add(item.Name);
                }
                else if (old.Status.Equals("Worth a look", StringComparison.OrdinalIgnoreCase) && item.Status.Equals("Good", StringComparison.OrdinalIgnoreCase))
                {
                    changes.HardeningFixed.Add(item.Name);
                }
            }
        }
        if (previous.HasExtensions && current.HasExtensions)
        {
            var before = previous.Extensions.ToDictionary(ExtKey, item => item, StringComparer.OrdinalIgnoreCase);
            var after = current.Extensions.ToDictionary(ExtKey, item => item, StringComparer.OrdinalIgnoreCase);
            foreach (var item in current.Extensions.Where(item => !before.ContainsKey(ExtKey(item))))
            {
                changes.ExtensionsAdded.Add(item.Browser + " " + item.Name);
            }
            foreach (var item in previous.Extensions.Where(item => !after.ContainsKey(ExtKey(item))))
            {
                changes.ExtensionsRemoved.Add(item.Browser + " " + item.Name);
            }
            foreach (var item in current.Extensions)
            {
                if (before.TryGetValue(ExtKey(item), out var old) && !old.Risk.Equals(item.Risk, StringComparison.OrdinalIgnoreCase))
                {
                    changes.ExtensionRiskChanges.Add(item.Name + ": " + old.Risk + " → " + item.Risk);
                }
            }
        }
        if (previous.HasMalware && current.HasMalware)
        {
            var before = previous.MalwareHits.Select(HitKey).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var after = current.MalwareHits.Select(HitKey).ToHashSet(StringComparer.OrdinalIgnoreCase);
            changes.MalwareNew.AddRange(current.MalwareHits.Where(hit => !before.Contains(HitKey(hit))).Select(hit => hit.Rule));
            changes.MalwareGone.AddRange(previous.MalwareHits.Where(hit => !after.Contains(HitKey(hit))).Select(hit => hit.Rule));
        }
        changes.Any = changes.NewTasks.Count + changes.RemovedTasks.Count + changes.TaskVerdictChanges.Count +
            changes.NewComputers.Count + changes.NewUsers.Count + changes.NewWalletApps.Count + changes.RemovedWalletApps.Count +
            changes.NewWalletExtensions.Count + changes.RemovedWalletExtensions.Count +
            (changes.SecretFileCount is null ? 0 : 1) + changes.HardeningNew.Count + changes.HardeningFixed.Count +
            changes.ExtensionsAdded.Count + changes.ExtensionsRemoved.Count + changes.ExtensionRiskChanges.Count +
            changes.MalwareNew.Count + changes.MalwareGone.Count > 0;
        return changes;
    }

    public static string Markdown(SectionChanges? changes)
    {
        if (changes is null || !changes.Any)
        {
            return "";
        }
        var sb = new StringBuilder();
        void Group(string title, IReadOnlyList<string> lines)
        {
            if (lines.Count == 0)
            {
                return;
            }
            sb.AppendLine("#### " + title);
            sb.AppendLine();
            foreach (var line in lines)
            {
                sb.AppendLine("- " + line);
            }
            sb.AppendLine();
        }
        sb.AppendLine("### Other changes");
        sb.AppendLine();
        Group("Scheduled tasks added", changes.NewTasks);
        Group("Scheduled tasks removed", changes.RemovedTasks);
        Group("Scheduled task verdict changes", changes.TaskVerdictChanges);
        Group("Earlier computers", changes.NewComputers);
        Group("Earlier users", changes.NewUsers);
        Group("Wallet apps added", changes.NewWalletApps);
        Group("Wallet apps removed", changes.RemovedWalletApps);
        Group("Wallet extensions added", changes.NewWalletExtensions);
        Group("Wallet extensions removed", changes.RemovedWalletExtensions);
        if (changes.SecretFileCount is not null)
        {
            sb.AppendLine("- " + changes.SecretFileCount);
            sb.AppendLine();
        }
        Group("Hardening now worth a look", changes.HardeningNew);
        Group("Hardening fixed", changes.HardeningFixed);
        Group("Browser extensions added", changes.ExtensionsAdded);
        Group("Browser extensions removed", changes.ExtensionsRemoved);
        Group("Browser extension risk changes", changes.ExtensionRiskChanges);
        Group("Malware hits new", changes.MalwareNew);
        Group("Malware hits gone", changes.MalwareGone);
        return sb.ToString();
    }

    private static void DiffNames(IEnumerable<string> previous, IEnumerable<string> current, List<string> added, List<string> removed)
    {
        var before = previous.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var after = current.ToHashSet(StringComparer.OrdinalIgnoreCase);
        added.AddRange(after.Where(name => !before.Contains(name)));
        removed.AddRange(before.Where(name => !after.Contains(name)));
    }

    private static string TaskKey(TaskSnap task) => (task.Path + "|" + task.Name).ToLowerInvariant();
    private static string WalletExtKey(WalletExtensionSnap item) => (item.Browser + "|" + (string.IsNullOrWhiteSpace(item.Id) ? item.Name : item.Id)).ToLowerInvariant();
    private static string ExtKey(ExtensionSnap item) => (item.Browser + "|" + item.Profile + "|" + item.Id).ToLowerInvariant();
    private static string HitKey(MalwareHitSnap hit) => (hit.Rule + "|" + hit.Path).ToLowerInvariant();

    private static bool IsUserSid(string sid) =>
        sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase);

    private static List<NamedSource> ReadNamed(JsonElement parent, string name)
    {
        var list = new List<NamedSource>();
        if (!Try(parent, name, out var value))
        {
            return list;
        }
        foreach (var item in Objects(value))
        {
            list.Add(new NamedSource { Name = Text(item, "name"), Source = Text(item, "source") });
        }
        return list;
    }

    private static bool Try(JsonElement element, string name, out JsonElement value)
    {
        value = default;
        if (element.ValueKind != JsonValueKind.Object)
        {
            return false;
        }
        if (element.TryGetProperty(name, out value))
        {
            return true;
        }
        foreach (var property in element.EnumerateObject())
        {
            if (property.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
            {
                value = property.Value;
                return true;
            }
        }
        return false;
    }

    private static string Text(JsonElement element, string name)
    {
        if (!Try(element, name, out var value) || value.ValueKind == JsonValueKind.Null)
        {
            return "";
        }
        return value.ValueKind switch
        {
            JsonValueKind.String => value.GetString() ?? "",
            JsonValueKind.Number => value.ToString(),
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            _ => ""
        };
    }

    private static int? Number(JsonElement element, string name)
    {
        if (!Try(element, name, out var value))
        {
            return null;
        }
        return value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var number) ? number : null;
    }

    private static List<string> Strings(JsonElement element, string name)
    {
        if (!Try(element, name, out var value) || value.ValueKind != JsonValueKind.Array)
        {
            return new List<string>();
        }
        return value.EnumerateArray().Where(item => item.ValueKind == JsonValueKind.String).Select(item => item.GetString() ?? "").Where(item => item.Length > 0).ToList();
    }

    private static IEnumerable<JsonElement> Objects(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            yield return element;
            yield break;
        }
        if (element.ValueKind != JsonValueKind.Array)
        {
            yield break;
        }
        foreach (var item in element.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.Object)
            {
                yield return item;
            }
        }
    }
}
