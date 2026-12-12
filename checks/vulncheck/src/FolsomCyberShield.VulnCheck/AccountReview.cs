namespace FolsomCyberShield.VulnCheck;

public sealed class AccountSnapshot
{
    public string Name { get; set; } = "";
    public string? Sid { get; set; }
    public int? Uid { get; set; }
    public bool? Enabled { get; set; }
    public bool? Admin { get; set; }
    public bool? PasswordNeverExpires { get; set; }
    public bool? PasswordRequired { get; set; }
    public string Verdict { get; set; } = "";
    public List<string> Reasons { get; set; } = new();
}

public sealed class ProfileSnapshot
{
    public string? Sid { get; set; }
    public string? Path { get; set; }
    public string? AccountName { get; set; }
    public bool Orphan { get; set; }
    public bool Temporary { get; set; }
}

/// <summary>Copied from a collection report. Null on a saved visit means that report had no accounts section.</summary>
public sealed class DeviceAccounts
{
    public List<AccountSnapshot> Accounts { get; set; } = new();
    public List<ProfileSnapshot> Profiles { get; set; } = new();
}

public sealed class AccountDelta
{
    public string Device { get; set; } = "";
    public string Name { get; set; } = "";
    public string? Sid { get; set; }
    public int? Uid { get; set; }
    public string Summary { get; set; } = "";
}

public sealed class AccountChanges
{
    public bool Compared { get; set; }
    public string? Note { get; set; }
    public List<AccountDelta> Added { get; set; } = new();
    public List<AccountDelta> Removed { get; set; } = new();
    public List<AccountDelta> Changed { get; set; } = new();
    public List<ProfileSnapshot> NewOrphanOrTemporary { get; set; } = new();
}

public static class AccountDiff
{
    public static string Key(string device, AccountSnapshot account)
    {
        var label = device.Trim().ToLowerInvariant();
        if (!string.IsNullOrWhiteSpace(account.Sid))
        {
            return label + "\nsid:" + account.Sid.Trim();
        }
        if (!string.IsNullOrWhiteSpace(account.Name))
        {
            return label + "\nname:" + account.Name.Trim().ToLowerInvariant();
        }
        if (account.Uid is int uid)
        {
            return label + "\nuid:" + uid.ToString(CultureInfo.InvariantCulture);
        }
        return label + "\nblank";
    }

    public static AccountChanges Build(string device, DeviceAccounts? previous, DeviceAccounts? current)
    {
        if (previous is null || current is null)
        {
            var missing = previous is null && current is null
                ? "Neither report has an account list, so accounts were not compared."
                : previous is null
                    ? "The earlier report has no account list, so accounts were not compared."
                    : "This visit has no account list, so accounts were not compared.";
            return new AccountChanges { Compared = false, Note = missing };
        }

        var before = Index(device, previous.Accounts);
        var after = Index(device, current.Accounts);
        var changes = new AccountChanges { Compared = true };
        foreach (var (key, account) in before.OrderBy(pair => pair.Value.Name, StringComparer.OrdinalIgnoreCase))
        {
            if (!after.ContainsKey(key))
            {
                changes.Removed.Add(Delta(device, account, "Removed."));
            }
        }
        foreach (var (key, account) in after.OrderBy(pair => pair.Value.Name, StringComparer.OrdinalIgnoreCase))
        {
            if (!before.TryGetValue(key, out var old))
            {
                changes.Added.Add(Delta(device, account, "Added."));
                continue;
            }
            var fields = ChangedFields(old, account);
            if (fields.Count > 0)
            {
                changes.Changed.Add(Delta(device, account, string.Join("; ", fields)));
            }
        }

        foreach (var profile in current.Profiles.Where(profile => profile.Orphan || profile.Temporary))
        {
            var key = ProfileKey(profile);
            var prior = previous.Profiles.FirstOrDefault(old => string.Equals(ProfileKey(old), key, StringComparison.OrdinalIgnoreCase));
            if (prior is null || profile.Orphan && !prior.Orphan || profile.Temporary && !prior.Temporary)
            {
                changes.NewOrphanOrTemporary.Add(profile);
            }
        }
        return changes;
    }

    private static Dictionary<string, AccountSnapshot> Index(string device, IEnumerable<AccountSnapshot> accounts)
    {
        var map = new Dictionary<string, AccountSnapshot>(StringComparer.Ordinal);
        foreach (var account in accounts)
        {
            map.TryAdd(Key(device, account), account);
        }
        return map;
    }

    private static List<string> ChangedFields(AccountSnapshot old, AccountSnapshot current)
    {
        var fields = new List<string>();
        Note(fields, "enabled", old.Enabled, current.Enabled);
        Note(fields, "admin", old.Admin, current.Admin);
        Note(fields, "passwordNeverExpires", old.PasswordNeverExpires, current.PasswordNeverExpires);
        Note(fields, "passwordRequired", old.PasswordRequired, current.PasswordRequired);
        if (!string.Equals(old.Verdict ?? "", current.Verdict ?? "", StringComparison.OrdinalIgnoreCase))
        {
            fields.Add("verdict " + Show(old.Verdict) + " → " + Show(current.Verdict));
        }
        return fields;
    }

    private static void Note(List<string> fields, string name, bool? old, bool? current)
    {
        if (old == current)
        {
            return;
        }
        fields.Add(name + " " + Show(old) + " → " + Show(current));
    }

    private static string Show(bool? value) => value switch
    {
        true => "true",
        false => "false",
        _ => "blank"
    };

    private static string Show(string? value) => string.IsNullOrWhiteSpace(value) ? "blank" : value.Trim();

    private static AccountDelta Delta(string device, AccountSnapshot account, string summary) =>
        new()
        {
            Device = device,
            Name = account.Name,
            Sid = account.Sid,
            Uid = account.Uid,
            Summary = summary
        };

    public static string ProfileKey(ProfileSnapshot profile)
    {
        if (!string.IsNullOrWhiteSpace(profile.Sid))
        {
            return "sid:" + profile.Sid.Trim();
        }
        return "path:" + (profile.Path ?? "").Trim().ToLowerInvariant();
    }
}
