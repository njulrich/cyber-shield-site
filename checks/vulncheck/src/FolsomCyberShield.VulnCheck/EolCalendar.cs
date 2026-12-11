namespace FolsomCyberShield.VulnCheck;

public enum EolKind
{
    Supported,
    Ended,
    Unknown
}

public sealed record EolStatus(EolKind Kind, string? Date, string? Cycle)
{
    public static EolStatus SupportedCycle(string cycle) => new(EolKind.Supported, null, cycle);
    public static EolStatus EndedOn(string date, string cycle) => new(EolKind.Ended, date, cycle);
    public static EolStatus NotSure() => new(EolKind.Unknown, null, null);
}

public static class EolCalendar
{
    public static EolStatus Evaluate(string json, IReadOnlyList<string> keys, string editionGroup, DateOnly today)
    {
        List<EolCycle> cycles;
        try
        {
            using var doc = JsonDocument.Parse(string.IsNullOrWhiteSpace(json) ? "[]" : json);
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
            {
                return EolStatus.NotSure();
            }
            cycles = doc.RootElement.EnumerateArray().Select(ReadCycle).ToList();
        }
        catch (JsonException)
        {
            return EolStatus.NotSure();
        }

        var wanted = keys.Select(Normalize).Where(key => key.Length > 0).ToList();
        var matches = cycles.Where(cycle =>
        {
            var name = Normalize(cycle.Name);
            return wanted.Any(key => name.Contains(key, StringComparison.Ordinal));
        }).ToList();
        if (matches.Count == 0)
        {
            return EolStatus.NotSure();
        }

        if (editionGroup == "home-pro")
        {
            var specific = matches.Where(cycle => IsHomePro(cycle.Name) && !IsEnterprise(cycle.Name)).ToList();
            if (specific.Count > 0)
            {
                matches = specific;
            }
        }
        else if (editionGroup == "enterprise")
        {
            var specific = matches.Where(cycle => IsEnterprise(cycle.Name)).ToList();
            if (specific.Count > 0)
            {
                matches = specific;
            }
        }

        var statuses = matches.Select(cycle => ReadStatus(cycle, today)).ToList();
        var first = statuses[0];
        if (statuses.Any(item => item.Kind != first.Kind || item.Date != first.Date))
        {
            return EolStatus.NotSure();
        }
        return first;
    }

    private readonly record struct EolCycle(string Name, string? EolText, bool? EolFlag);

    private static EolCycle ReadCycle(JsonElement cycle)
    {
        var name = ReadString(cycle, "cycle");
        if (!cycle.TryGetProperty("eol", out var eol))
        {
            return new EolCycle(name, null, null);
        }
        if (eol.ValueKind == JsonValueKind.True)
        {
            return new EolCycle(name, null, true);
        }
        if (eol.ValueKind == JsonValueKind.False)
        {
            return new EolCycle(name, null, false);
        }
        if (eol.ValueKind == JsonValueKind.String)
        {
            return new EolCycle(name, eol.GetString(), null);
        }
        return new EolCycle(name, null, null);
    }

    private static EolStatus ReadStatus(EolCycle cycle, DateOnly today)
    {
        if (cycle.EolFlag == false)
        {
            return EolStatus.SupportedCycle(cycle.Name);
        }
        if (cycle.EolFlag == true)
        {
            return EolStatus.EndedOn("", cycle.Name);
        }
        if (cycle.EolText is null)
        {
            return EolStatus.NotSure();
        }
        if (!DateOnly.TryParse(cycle.EolText, CultureInfo.InvariantCulture, DateTimeStyles.None, out var date))
        {
            return EolStatus.NotSure();
        }
        return date < today ? EolStatus.EndedOn(cycle.EolText, cycle.Name) : EolStatus.SupportedCycle(cycle.Name);
    }

    private static bool IsEnterprise(string cycle)
    {
        var text = cycle.ToLowerInvariant();
        return text.Contains("enterprise") || text.Contains("education") || text.EndsWith("-e", StringComparison.Ordinal);
    }

    private static bool IsHomePro(string cycle)
    {
        var text = cycle.ToLowerInvariant();
        return text.Contains("home") || text.Contains("pro");
    }

    private static string Normalize(string value) =>
        Regex.Replace(value.ToLowerInvariant(), @"[^a-z0-9]", "");

    private static string ReadString(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString() ?? ""
            : "";
}
