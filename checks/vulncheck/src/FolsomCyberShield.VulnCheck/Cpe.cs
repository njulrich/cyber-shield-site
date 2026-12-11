namespace FolsomCyberShield.VulnCheck;

public sealed record CpeRequest(string ParameterName, string Cpe)
{
    public static bool TryForInstalled(string part, string vendor, string product, string version, out CpeRequest request)
    {
        request = new CpeRequest("", "");
        if (part is not ("a" or "o"))
        {
            return false;
        }
        if (!SafeToken(vendor) || !SafeToken(product) || !SafeVersion(version))
        {
            return false;
        }
        request = new CpeRequest(
            "virtualMatchString",
            $"cpe:2.3:{part}:{vendor}:{product}:{version}:*:*:*:*:*:*:*");
        return true;
    }

    public static bool TryForExactName(string cpe, out CpeRequest request)
    {
        request = new CpeRequest("", "");
        if (string.IsNullOrWhiteSpace(cpe) || !cpe.StartsWith("cpe:2.3:", StringComparison.Ordinal))
        {
            return false;
        }
        if (cpe.Contains("..", StringComparison.Ordinal) || cpe.Contains('/', StringComparison.Ordinal))
        {
            return false;
        }
        request = new CpeRequest("cpeName", cpe.Trim());
        return true;
    }

    public static bool SafeVersion(string version) =>
        !string.IsNullOrWhiteSpace(version) && Regex.IsMatch(version, @"^[A-Za-z0-9._+-]+$");

    public static bool SafeToken(string token) =>
        !string.IsNullOrWhiteSpace(token) &&
        token != "." &&
        token != ".." &&
        Regex.IsMatch(token, @"^[A-Za-z0-9._+-]+$");
}

public sealed record CpeIdentity(string Part, string Vendor, string Product, string Version)
{
    public static CpeIdentity? Parse(string cpe)
    {
        var parts = Split(cpe);
        if (parts.Count < 6 || parts[0] != "cpe" || parts[1] != "2.3")
        {
            return null;
        }
        return new CpeIdentity(Unescape(parts[2]), Unescape(parts[3]), Unescape(parts[4]), Unescape(parts[5]));
    }

    public static List<string> Split(string cpe)
    {
        var parts = new List<string>();
        var current = new StringBuilder();
        for (var i = 0; i < cpe.Length; i++)
        {
            var ch = cpe[i];
            if (ch == '\\' && i + 1 < cpe.Length)
            {
                current.Append(cpe[i + 1]);
                i++;
                continue;
            }
            if (ch == ':')
            {
                parts.Add(current.ToString());
                current.Clear();
                continue;
            }
            current.Append(ch);
        }
        parts.Add(current.ToString());
        return parts;
    }

    private static string Unescape(string value) => value;
}

public sealed record OsHint(string Vendor, string Product);

public enum HitConfidence
{
    Exact,
    Verify
}

public sealed record CveHit(string Id, string Severity, double Score, HitConfidence Confidence);

public static class CpeMatcher
{
    public static IReadOnlyList<CveHit> Match(string installedVersion, string vendor, string product, string nvdJson, OsHint? os = null)
    {
        var hits = new List<CveHit>();
        using var doc = JsonDocument.Parse(nvdJson);
        if (!doc.RootElement.TryGetProperty("vulnerabilities", out var vulns) || vulns.ValueKind != JsonValueKind.Array)
        {
            return hits;
        }
        foreach (var wrapper in vulns.EnumerateArray())
        {
            if (!wrapper.TryGetProperty("cve", out var cve))
            {
                continue;
            }
            var id = cve.TryGetProperty("id", out var idEl) ? idEl.GetString() ?? "" : "";
            if (id.Length == 0)
            {
                continue;
            }
            var (severity, score) = ReadSeverity(cve);
            var confidence = EvaluateCve(cve, installedVersion, vendor, product, os);
            if (confidence is null)
            {
                continue;
            }
            hits.Add(new CveHit(id, severity, score, confidence.Value));
        }
        return hits;
    }

    public static bool IsTruncated(string nvdJson)
    {
        using var doc = JsonDocument.Parse(nvdJson);
        var root = doc.RootElement;
        var total = root.TryGetProperty("totalResults", out var totalEl) && totalEl.TryGetInt32(out var n) ? n : 0;
        var start = root.TryGetProperty("startIndex", out var startEl) && startEl.TryGetInt32(out var s) ? s : 0;
        var count = 0;
        if (root.TryGetProperty("vulnerabilities", out var vulns) && vulns.ValueKind == JsonValueKind.Array)
        {
            count = vulns.GetArrayLength();
        }
        return total > start + count;
    }

    private static HitConfidence? EvaluateCve(JsonElement cve, string installed, string vendor, string product, OsHint? os)
    {
        if (!cve.TryGetProperty("configurations", out var configs) || configs.ValueKind != JsonValueKind.Array || configs.GetArrayLength() == 0)
        {
            return null;
        }
        var sawUnbounded = false;
        var sawExact = false;
        foreach (var config in configs.EnumerateArray())
        {
            var result = EvaluateConfiguration(config, installed, vendor, product, os);
            if (result == RangeMatch.Yes)
            {
                sawExact = true;
            }
            else if (result == RangeMatch.Unbounded)
            {
                sawUnbounded = true;
            }
        }
        if (sawExact)
        {
            return HitConfidence.Exact;
        }
        if (sawUnbounded)
        {
            return HitConfidence.Verify;
        }
        return null;
    }

    private static RangeMatch EvaluateConfiguration(JsonElement config, string installed, string vendor, string product, OsHint? os)
    {
        if (!config.TryGetProperty("nodes", out var nodes) || nodes.ValueKind != JsonValueKind.Array)
        {
            return RangeMatch.No;
        }
        var app = RangeMatch.No;
        var osCpes = new List<CpeIdentity>();
        var sawOs = false;
        foreach (var node in nodes.EnumerateArray())
        {
            if (!node.TryGetProperty("cpeMatch", out var matches) || matches.ValueKind != JsonValueKind.Array)
            {
                continue;
            }
            foreach (var match in matches.EnumerateArray())
            {
                var criteria = match.TryGetProperty("criteria", out var c) ? c.GetString() ?? "" : "";
                var identity = CpeIdentity.Parse(criteria);
                if (identity is null)
                {
                    continue;
                }
                var vulnerable = !match.TryGetProperty("vulnerable", out var v) || v.ValueKind != JsonValueKind.False;
                var isTarget = identity.Vendor.Equals(vendor, StringComparison.OrdinalIgnoreCase) &&
                    identity.Product.Equals(product, StringComparison.OrdinalIgnoreCase);
                if (isTarget)
                {
                    if (!vulnerable)
                    {
                        continue;
                    }
                }
                else if (identity.Part == "o")
                {
                    sawOs = true;
                    osCpes.Add(identity);
                    continue;
                }
                else
                {
                    continue;
                }
                var range = VersionComparer.Evaluate(
                    installed,
                    StringProp(match, "versionStartIncluding"),
                    StringProp(match, "versionStartExcluding"),
                    StringProp(match, "versionEndIncluding"),
                    StringProp(match, "versionEndExcluding"),
                    identity.Version);
                if (range == RangeMatch.Yes)
                {
                    app = RangeMatch.Yes;
                }
                else if (range == RangeMatch.Unbounded && app != RangeMatch.Yes)
                {
                    app = RangeMatch.Unbounded;
                }
            }
        }
        if (app == RangeMatch.No)
        {
            return RangeMatch.No;
        }
        if (sawOs && os is not null && !osCpes.Any(item => OsMatches(item, os)))
        {
            return RangeMatch.No;
        }
        return app;
    }

    private static bool OsMatches(CpeIdentity identity, OsHint os)
    {
        if (!identity.Vendor.Equals(os.Vendor, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }
        if (identity.Product is "*" or "-")
        {
            return true;
        }
        return identity.Product.Equals(os.Product, StringComparison.OrdinalIgnoreCase);
    }

    private static string? StringProp(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static (string Severity, double Score) ReadSeverity(JsonElement cve)
    {
        if (!cve.TryGetProperty("metrics", out var metrics))
        {
            return ("Unknown", 0);
        }
        foreach (var name in new[] { "cvssMetricV31", "cvssMetricV30", "cvssMetricV2" })
        {
            if (!metrics.TryGetProperty(name, out var list) || list.ValueKind != JsonValueKind.Array || list.GetArrayLength() == 0)
            {
                continue;
            }
            var first = list[0];
            if (!first.TryGetProperty("cvssData", out var data))
            {
                continue;
            }
            var score = data.TryGetProperty("baseScore", out var scoreEl) && scoreEl.TryGetDouble(out var n) ? n : 0;
            var severity = data.TryGetProperty("baseSeverity", out var sevEl) ? sevEl.GetString() ?? "" : "";
            if (severity.Length == 0)
            {
                severity = score >= 9 ? "CRITICAL" : score >= 7 ? "HIGH" : score >= 4 ? "MEDIUM" : score > 0 ? "LOW" : "UNKNOWN";
            }
            return (NormalizeSeverity(severity), score);
        }
        return ("Unknown", 0);
    }

    public static string NormalizeSeverity(string severity) => severity.Trim().ToUpperInvariant() switch
    {
        "CRITICAL" => "Critical",
        "HIGH" => "High",
        "MEDIUM" => "Medium",
        "LOW" => "Low",
        _ => "Unknown"
    };

    public static int SeverityRank(string severity) => severity switch
    {
        "Critical" => 4,
        "High" => 3,
        "Medium" => 2,
        "Low" => 1,
        _ => 0
    };
}
