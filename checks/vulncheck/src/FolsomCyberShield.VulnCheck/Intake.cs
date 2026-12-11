namespace FolsomCyberShield.VulnCheck;

public sealed class IntakeRequest
{
    public string? ClientName { get; init; }
    public string? ContactPerson { get; init; }
    public string? ContactInfo { get; init; }
    public string? DeviceLabel { get; init; }
    public string? DeviceUser { get; init; }
    public string? Location { get; init; }
    public string? Authorized { get; init; }
    public string? Concern { get; init; }
    public string? Technician { get; init; }
    public bool NonInteractive { get; init; }
}

public sealed class VisitAnswers
{
    public required string ClientName { get; init; }
    public required string ContactPerson { get; init; }
    public required string ContactInfo { get; init; }
    public required string DeviceLabel { get; init; }
    public required string DeviceUser { get; init; }
    public required string Location { get; init; }
    public required string Concern { get; init; }
    public required string Technician { get; init; }
    public required DateTimeOffset Generated { get; init; }
    public string Day => Generated.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
    public string Stamp => Generated.ToString("yyyy-MM-dd_HHmm", CultureInfo.InvariantCulture);
    public string GeneratedText => Generated.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
}

public sealed class IntakeResult
{
    public bool Ok { get; init; }
    public string Reason { get; init; } = "";
    public string Message { get; init; } = "";
    public VisitAnswers? Answers { get; init; }

    public static IntakeResult Stop(string reason, string message) =>
        new() { Ok = false, Reason = reason, Message = message };

    public static IntakeResult Ready(VisitAnswers answers) =>
        new() { Ok = true, Answers = answers };
}

public static class Intake
{
    public const string AuthRefusal =
        "This assessment was not run. Folsom Cyber Shield needs a signed client authorization on file before any check. No report was written.";

    public static IntakeResult Resolve(IntakeRequest request, Func<string, string?>? prompt, DateTimeOffset now)
    {
        if (!string.IsNullOrWhiteSpace(request.Authorized))
        {
            var early = YesNo(request.Authorized);
            if (early == false)
            {
                return IntakeResult.Stop("authorization", AuthRefusal);
            }
            if (early is null)
            {
                return IntakeResult.Stop("invalid", "Signed authorization must be Y or N.");
            }
        }

        var client = Need(request.ClientName, "Client or company name", prompt, request.NonInteractive);
        if (client is null)
        {
            return IntakeResult.Stop("missing", "A client or company name is required.");
        }

        var contact = Need(request.ContactPerson, "Contact person", prompt, request.NonInteractive);
        if (contact is null)
        {
            return IntakeResult.Stop("missing", "A contact person is required.");
        }

        var info = request.ContactInfo?.Trim() ?? "";
        if (string.IsNullOrWhiteSpace(request.ContactInfo) && prompt is not null && !request.NonInteractive)
        {
            info = (prompt("Contact phone or email (optional, Enter to skip)") ?? "").Trim();
        }

        var label = Need(request.DeviceLabel, "Device label (for example PC-1, Laptop-1, or Mac-1)", prompt, request.NonInteractive);
        if (!SafeNames.ValidLabel(label))
        {
            return IntakeResult.Stop("invalid", "Device label must be 2-40 letters, numbers, dots, underscores, or hyphens (for example PC-1, Laptop-1, Mac-1).");
        }

        var who = Need(request.DeviceUser, "Who uses this device", prompt, request.NonInteractive);
        if (who is null)
        {
            return IntakeResult.Stop("missing", "Who uses this device is required.");
        }

        var place = SafeNames.Location(request.Location);
        if (place is null && prompt is not null && !request.NonInteractive && string.IsNullOrWhiteSpace(request.Location))
        {
            place = SafeNames.Location(prompt("Location (home, home office, or office)"));
        }
        if (place is null)
        {
            return IntakeResult.Stop("invalid", "Location must be home, home office, or office.");
        }

        var auth = YesNo(request.Authorized);
        if (auth is null && prompt is not null && !request.NonInteractive)
        {
            auth = YesNo(prompt("Signed authorization on file? (Y/N)"));
        }
        if (auth == false)
        {
            return IntakeResult.Stop("authorization", AuthRefusal);
        }
        if (auth != true)
        {
            return IntakeResult.Stop("invalid", "Signed authorization must be Y or N. No check was run.");
        }

        var concern = Need(request.Concern, "Client's main concern", prompt, request.NonInteractive);
        if (concern is null)
        {
            return IntakeResult.Stop("missing", "The client's main concern is required.");
        }

        var tech = request.Technician?.Trim();
        if (string.IsNullOrWhiteSpace(tech))
        {
            if (prompt is not null && !request.NonInteractive)
            {
                var typed = prompt("Technician name [Nick Ulrich]");
                tech = string.IsNullOrWhiteSpace(typed) ? "Nick Ulrich" : typed.Trim();
            }
            else
            {
                tech = "Nick Ulrich";
            }
        }

        foreach (var field in new[] { client, contact, info, label, who, concern, tech })
        {
            if (field is not null && field.TrimStart().StartsWith('-'))
            {
                return IntakeResult.Stop("invalid", "An answer cannot start with a dash.");
            }
        }

        return IntakeResult.Ready(new VisitAnswers
        {
            ClientName = client.Trim(),
            ContactPerson = contact.Trim(),
            ContactInfo = info.Trim(),
            DeviceLabel = label!.Trim(),
            DeviceUser = who.Trim(),
            Location = place,
            Concern = concern.Trim(),
            Technician = tech.Trim(),
            Generated = now
        });
    }

    private static string? Need(string? current, string promptText, Func<string, string?>? prompt, bool nonInteractive)
    {
        if (!string.IsNullOrWhiteSpace(current))
        {
            return current.Trim();
        }
        if (prompt is null || nonInteractive)
        {
            return null;
        }
        var typed = prompt(promptText);
        return string.IsNullOrWhiteSpace(typed) ? null : typed.Trim();
    }

    public static bool? YesNo(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }
        var text = value.Trim().ToLowerInvariant();
        if (text is "y" or "yes" or "true" or "1")
        {
            return true;
        }
        if (text is "n" or "no" or "false" or "0")
        {
            return false;
        }
        return null;
    }
}

public static class SafeNames
{
    private static readonly HashSet<string> Reserved = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "LPT1", "LPT2"
    };

    public static bool ValidLabel(string? label)
    {
        if (string.IsNullOrWhiteSpace(label))
        {
            return false;
        }
        var text = label.Trim();
        if (text.Length < 2 || text.Length > 40)
        {
            return false;
        }
        return Regex.IsMatch(text, @"^[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]$");
    }

    public static string? ClientFolder(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return null;
        }
        var safe = name.Trim();
        safe = Regex.Replace(safe, @"[\\/:*?""<>|]+", "-");
        safe = Regex.Replace(safe, @"\s+", "-");
        safe = Regex.Replace(safe, @"[^A-Za-z0-9._-]", "");
        safe = Regex.Replace(safe, @"-{2,}", "-");
        safe = Regex.Replace(safe, @"\.{2,}", ".");
        safe = safe.Trim('.', '-', '_');
        if (string.IsNullOrWhiteSpace(safe))
        {
            return null;
        }
        if (safe.Length > 60)
        {
            safe = safe[..60].Trim('.', '-', '_');
        }
        if (string.IsNullOrWhiteSpace(safe))
        {
            return null;
        }
        if (Reserved.Contains(safe))
        {
            safe += "-client";
        }
        if (Regex.IsMatch(safe, @"^\.+$"))
        {
            return null;
        }
        return safe;
    }

    public static string? Location(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }
        var text = Regex.Replace(value.Trim().ToLowerInvariant().Replace('-', ' '), @"\s+", " ");
        if (text == "homeoffice")
        {
            text = "home office";
        }
        return text is "home" or "office" or "home office" ? text : null;
    }
}

public static class ClockText
{
    public static DateTimeOffset ParseGenerated(string text)
    {
        var trimmed = text.Trim();
        trimmed = Regex.Replace(trimmed, @"(Z|[+-]\d\d:?\d\d)$", "", RegexOptions.IgnoreCase);
        var formats = new[]
        {
            "yyyy-MM-dd'T'HH:mm:ss",
            "yyyy-MM-dd'T'HH:mm",
            "yyyy-MM-dd HH:mm:ss",
            "yyyy-MM-dd HH:mm",
            "yyyy-MM-dd"
        };
        if (!DateTime.TryParseExact(trimmed, formats, CultureInfo.InvariantCulture, DateTimeStyles.None, out var dt))
        {
            throw new FormatException("The report date could not be read.");
        }
        if (dt.TimeOfDay == TimeSpan.Zero && trimmed.Length <= 10)
        {
            dt = dt.Date.AddHours(9);
        }
        return new DateTimeOffset(DateTime.SpecifyKind(dt, DateTimeKind.Unspecified), TimeSpan.Zero);
    }
}
