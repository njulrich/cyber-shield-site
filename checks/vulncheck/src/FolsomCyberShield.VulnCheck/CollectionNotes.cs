namespace FolsomCyberShield.VulnCheck;

public static class CollectionNotes
{
    public static void Add(JsonElement root, DevicePicture picture)
    {
        AddPasswordManager(root, picture);
        AddBackup(root, picture);
        AddEndOfLife(root, picture);
        AddAccounts(root, picture);
    }

    private static void AddPasswordManager(JsonElement root, DevicePicture picture)
    {
        if (!root.TryGetProperty("passwordManagers", out var section) || section.ValueKind != JsonValueKind.Object)
        {
            return;
        }
        var found = false;
        if (TryProperty(section, "Found", out var list) || TryProperty(section, "found", out list))
        {
            found = ObjectsOf(list).Any(item => ReadEither(item, "Name", "name").Length > 0);
        }
        if (found)
        {
            return;
        }
        picture.Config.Add(FindingRow.Listed(
            picture.DeviceLabel,
            "No password manager was found.",
            "Password manager (none found)",
            "Medium",
            "Passwords that are reused or written down are easier to steal.",
            "Ask how passwords are stored, and suggest a password manager the client will actually use. This tool does not install one."));
    }

    private static void AddBackup(JsonElement root, DevicePicture picture)
    {
        if (root.TryGetProperty("backup", out var backup) && backup.ValueKind == JsonValueKind.Object)
        {
            if (BackupEvident(backup))
            {
                return;
            }
            var restore = ObjOf(backup, "SystemRestore");
            var needsAdmin = ReadEither(restore, "CheckStatus", "checkStatus").Equals("needs admin", StringComparison.OrdinalIgnoreCase);
            var finding = needsAdmin
                ? "No backup was evident from File History, OneDrive folder backup, or a backup program. System Restore needs admin to read."
                : "No backup was evident.";
            picture.Config.Add(FindingRow.Listed(
                picture.DeviceLabel,
                finding,
                "Backup (none evident)",
                "High",
                "If the disk fails, the files may be gone.",
                "Confirm the client has a copy of their files somewhere else. This tool does not start a backup."));
            return;
        }
        if (root.TryGetProperty("timeMachine", out var timeMachine) && timeMachine.ValueKind == JsonValueKind.String)
        {
            var text = timeMachine.GetString() ?? "";
            if (text.Contains("tmutil is not", StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
            var noDest = text.Contains("No destination", StringComparison.OrdinalIgnoreCase);
            var noBackup = text.Contains("No backup", StringComparison.OrdinalIgnoreCase) || text.Contains("Unable", StringComparison.OrdinalIgnoreCase);
            if (noDest && noBackup)
            {
                picture.Config.Add(FindingRow.Listed(
                    picture.DeviceLabel,
                    "No Time Machine backup was evident.",
                    "Time Machine (none evident)",
                    "High",
                    "If the disk fails, the files may be gone.",
                    "Turn on Time Machine, or confirm another backup the client already uses. This tool does not start a backup."));
            }
        }
    }

    private static bool BackupEvident(JsonElement backup)
    {
        if (ReadEither(backup, "FileHistory", "fileHistory").Equals("on", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }
        if (ReadEither(backup, "OneDriveKfm", "oneDriveKfm").Equals("on", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }
        if (ReadEither(backup, "WindowsBackup", "windowsBackup").Equals("present", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }
        if (TryProperty(backup, "ThirdParty", out var third) || TryProperty(backup, "thirdParty", out third))
        {
            if (third.ValueKind == JsonValueKind.Array && third.GetArrayLength() > 0)
            {
                return true;
            }
            if (third.ValueKind == JsonValueKind.Object)
            {
                return true;
            }
        }
        var restore = ObjOf(backup, "SystemRestore");
        var count = ReadIntOf(restore, "Count");
        return count > 0;
    }

    private static void AddEndOfLife(JsonElement root, DevicePicture picture)
    {
        var asOf = root.TryGetProperty("softwareSupportAsOf", out var stamp) && stamp.ValueKind == JsonValueKind.String
            ? stamp.GetString() ?? ""
            : "";
        var names = new List<string>();
        if (root.TryGetProperty("software", out var software) && software.ValueKind == JsonValueKind.Object &&
            (TryProperty(software, "Products", out var products) || TryProperty(software, "products", out products)))
        {
            names.AddRange(ObjectsOf(products).Select(item => ReadEither(item, "Name", "name")));
        }
        if (root.TryGetProperty("apps", out var apps))
        {
            names.AddRange(ObjectsOf(apps).Select(item => ReadEither(item, "Name", "name")));
        }
        foreach (var name in names.Where(name => name.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var note = EndOfLifeNote(name);
            if (note is null)
            {
                continue;
            }
            var suffix = asOf.Length == 0 ? "" : " Software support table copied " + asOf + ".";
            picture.Config.Add(FindingRow.Listed(
                picture.DeviceLabel,
                name + " is worth a look: " + note + "." + suffix,
                name + " (end of life)",
                "Medium",
                "The vendor is no longer publishing fixes for this version.",
                "Uninstall it if nothing needs it, and install a supported version. This tool does not remove software."));
        }
    }

    public static string? EndOfLifeNote(string name)
    {
        if (Regex.IsMatch(name, @"Visual C\+\+ (2005|2008|2010|2012|2013)\b", RegexOptions.IgnoreCase) &&
            !Regex.IsMatch(name, @"2015|2017|2019|2022", RegexOptions.IgnoreCase))
        {
            var year = Regex.Match(name, @"Visual C\+\+ (2005|2008|2010|2012|2013)\b", RegexOptions.IgnoreCase).Groups[1].Value;
            return "Visual C++ " + year + " redistributable is out of support";
        }
        if (!Regex.IsMatch(name, @"\.NET Framework", RegexOptions.IgnoreCase))
        {
            var dotnet = Regex.Match(name, @"(?:Windows Desktop Runtime|\.NET(?: Core)?)[^\d]*([0-9]+)", RegexOptions.IgnoreCase);
            if (dotnet.Success && int.TryParse(dotnet.Groups[1].Value, out var major))
            {
                if (major <= 6)
                {
                    return ".NET " + major + " is out of support (ended by 2024-11-12)";
                }
                if (major == 7)
                {
                    return ".NET 7 is out of support (ended 2024-05-14)";
                }
                if (major == 8)
                {
                    return ".NET 8 is out of support (ended 2026-11-10)";
                }
                if (major == 9)
                {
                    return ".NET 9 is out of support (ended 2026-05-12)";
                }
            }
        }
        var python = Regex.Match(name, @"\bPython\s+([0-9]+)\.([0-9]+)", RegexOptions.IgnoreCase);
        if (python.Success &&
            int.TryParse(python.Groups[1].Value, out var pyMaj) &&
            int.TryParse(python.Groups[2].Value, out var pyMin) &&
            (pyMaj < 3 || pyMaj == 3 && pyMin <= 10))
        {
            return "Python " + pyMaj + "." + pyMin + " is past end of life";
        }
        return null;
    }

    private static void AddAccounts(JsonElement root, DevicePicture picture)
    {
        if (!root.TryGetProperty("accounts", out var accounts) || accounts.ValueKind != JsonValueKind.Object)
        {
            return;
        }
        var snapshot = new DeviceAccounts();
        if (TryProperty(accounts, "Accounts", out var list) || TryProperty(accounts, "accounts", out list))
        {
            foreach (var item in ObjectsOf(list))
            {
                var account = ReadAccount(item);
                snapshot.Accounts.Add(account);
                if (!account.Verdict.Equals("Worth a look", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                var id = !string.IsNullOrWhiteSpace(account.Sid)
                    ? account.Sid
                    : account.Uid is int uid ? "uid " + uid.ToString(CultureInfo.InvariantCulture) : account.Name;
                var why = account.Reasons.Count == 0
                    ? "The collection marked this account worth a look."
                    : string.Join("; ", account.Reasons);
                picture.Config.Add(FindingRow.Listed(
                    picture.DeviceLabel,
                    "Account " + account.Name + " is worth a look.",
                    "Account " + account.Name + " (" + id + ")",
                    "Medium",
                    why,
                    "Review this account with the client. This tool does not disable accounts or change passwords."));
            }
        }
        if (TryProperty(accounts, "Profiles", out var profiles) || TryProperty(accounts, "profiles", out profiles))
        {
            foreach (var item in ObjectsOf(profiles))
            {
                snapshot.Profiles.Add(new ProfileSnapshot
                {
                    Sid = NullIfBlank(ReadEither(item, "sid", "Sid")),
                    Path = NullIfBlank(ReadEither(item, "path", "Path")),
                    AccountName = NullIfBlank(ReadEither(item, "accountName", "AccountName")),
                    Orphan = ReadBoolOf(item, "orphan", "Orphan") == true,
                    Temporary = ReadBoolOf(item, "temporary", "Temporary") == true
                });
            }
        }
        picture.Accounts = snapshot;
    }

    private static AccountSnapshot ReadAccount(JsonElement item) =>
        new()
        {
            Name = ReadEither(item, "name", "Name"),
            Sid = NullIfBlank(ReadEither(item, "sid", "Sid")),
            Uid = ReadNullableIntOf(item, "uid", "Uid"),
            Enabled = ReadBoolOf(item, "enabled", "Enabled"),
            Admin = ReadBoolOf(item, "admin", "Admin"),
            PasswordNeverExpires = ReadBoolOf(item, "passwordNeverExpires", "PasswordNeverExpires"),
            PasswordRequired = ReadBoolOf(item, "passwordRequired", "PasswordRequired"),
            Verdict = ReadEither(item, "verdict", "Verdict"),
            Reasons = ReadStrings(item, "reasons", "Reasons")
        };

    private static List<string> ReadStrings(JsonElement item, string lower, string upper)
    {
        if (!TryProperty(item, lower, out var value) && !TryProperty(item, upper, out value))
        {
            return new List<string>();
        }
        if (value.ValueKind == JsonValueKind.String)
        {
            var text = value.GetString();
            return string.IsNullOrWhiteSpace(text) ? new List<string>() : new List<string> { text };
        }
        if (value.ValueKind != JsonValueKind.Array)
        {
            return new List<string>();
        }
        return value.EnumerateArray()
            .Where(part => part.ValueKind == JsonValueKind.String)
            .Select(part => part.GetString() ?? "")
            .Where(part => part.Length > 0)
            .ToList();
    }

    private static IEnumerable<JsonElement> ObjectsOf(JsonElement element)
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

    private static bool TryProperty(JsonElement element, string name, out JsonElement value)
    {
        if (element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out value))
        {
            return true;
        }
        value = default;
        return false;
    }

    private static JsonElement ObjOf(JsonElement element, string name) =>
        TryProperty(element, name, out var value) ? value : default;

    private static string ReadEither(JsonElement element, string a, string b)
    {
        var first = ReadRaw(element, a);
        return first.Length > 0 ? first : ReadRaw(element, b);
    }

    private static string ReadRaw(JsonElement element, string name)
    {
        if (element.ValueKind != JsonValueKind.Object || !element.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null)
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

    private static bool? ReadBoolOf(JsonElement element, string lower, string upper)
    {
        if (!TryProperty(element, lower, out var value) && !TryProperty(element, upper, out value))
        {
            return null;
        }
        return value.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            JsonValueKind.String => value.GetString()?.Trim().ToLowerInvariant() switch
            {
                "true" or "1" or "yes" => true,
                "false" or "0" or "no" => false,
                _ => null
            },
            _ => null
        };
    }

    private static int ReadIntOf(JsonElement element, string name)
    {
        if (!TryProperty(element, name, out var value) || value.ValueKind != JsonValueKind.Number || !value.TryGetInt32(out var number))
        {
            return 0;
        }
        return number;
    }

    private static int? ReadNullableIntOf(JsonElement element, string lower, string upper)
    {
        if (!TryProperty(element, lower, out var value) && !TryProperty(element, upper, out value))
        {
            return null;
        }
        if (value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var number))
        {
            return number;
        }
        return value.ValueKind == JsonValueKind.String && int.TryParse(value.GetString(), out var parsed) ? parsed : null;
    }

    private static string? NullIfBlank(string value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}
