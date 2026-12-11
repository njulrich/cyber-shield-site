namespace FolsomCyberShield.VulnCheck;

public sealed class KevCatalog
{
    private readonly HashSet<string> _ids;

    private KevCatalog(HashSet<string> ids)
    {
        _ids = ids;
    }

    public static KevCatalog Empty { get; } = new(new HashSet<string>(StringComparer.OrdinalIgnoreCase));

    public int Count => _ids.Count;

    public static KevCatalog Parse(string json)
    {
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using var doc = JsonDocument.Parse(json);
        if (doc.RootElement.TryGetProperty("vulnerabilities", out var list) && list.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in list.EnumerateArray())
            {
                if (item.TryGetProperty("cveID", out var id) && id.ValueKind == JsonValueKind.String)
                {
                    var text = id.GetString();
                    if (!string.IsNullOrWhiteSpace(text))
                    {
                        ids.Add(text.Trim());
                    }
                }
            }
        }
        return new KevCatalog(ids);
    }

    public string StatusFor(string? cveDisplay, bool catalogLoaded)
    {
        if (string.IsNullOrWhiteSpace(cveDisplay) || cveDisplay is "verify" or "n/a")
        {
            return cveDisplay == "n/a" ? "no" : "verify";
        }
        if (!catalogLoaded)
        {
            return "verify";
        }
        var parts = cveDisplay.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0 || parts.Any(part => !part.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase)))
        {
            return "verify";
        }
        return parts.Any(part => _ids.Contains(part)) ? "yes" : "no";
    }

    public bool Contains(string cveId) => _ids.Contains(cveId);
}
