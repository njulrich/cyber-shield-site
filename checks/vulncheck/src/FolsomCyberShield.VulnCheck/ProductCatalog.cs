namespace FolsomCyberShield.VulnCheck;

public sealed record CatalogMatch(
    string PlainName,
    string Part,
    string Vendor,
    string Product,
    string? EolSlug,
    bool Uncertain,
    string Reason);

public static class ProductCatalog
{
    public static CatalogMatch? Match(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return null;
        }
        var text = name.Trim();
        if (Regex.IsMatch(text, "javascript", RegexOptions.IgnoreCase))
        {
            return null;
        }
        if (Regex.IsMatch(text, "chrome remote desktop", RegexOptions.IgnoreCase))
        {
            return null;
        }
        if (Regex.IsMatch(text, @"google chrome|^chrome$", RegexOptions.IgnoreCase))
        {
            return Certain("Google Chrome", "a", "google", "chrome", "chrome");
        }
        if (Regex.IsMatch(text, @"microsoft edge|^edge$", RegexOptions.IgnoreCase))
        {
            return Certain("Microsoft Edge", "a", "microsoft", "edge", "microsoft-edge");
        }
        if (Regex.IsMatch(text, "firefox", RegexOptions.IgnoreCase))
        {
            return Certain("Mozilla Firefox", "a", "mozilla", "firefox", "firefox");
        }
        if (Regex.IsMatch(text, @"7-zip|7zip", RegexOptions.IgnoreCase))
        {
            return Certain("7-Zip", "a", "7-zip", "7-zip", null);
        }
        if (Regex.IsMatch(text, "zoom", RegexOptions.IgnoreCase))
        {
            return Certain("Zoom", "a", "zoom", "meetings", null);
        }
        if (Regex.IsMatch(text, "teamviewer", RegexOptions.IgnoreCase))
        {
            return Certain("TeamViewer", "a", "teamviewer", "teamviewer", null);
        }
        if (Regex.IsMatch(text, @"acrobat reader|adobe reader", RegexOptions.IgnoreCase))
        {
            return Certain("Adobe Acrobat Reader", "a", "adobe", "acrobat_reader", null);
        }
        if (Regex.IsMatch(text, "acrobat", RegexOptions.IgnoreCase))
        {
            return UncertainProduct("Adobe Acrobat", "Acrobat and Acrobat Reader do not share one CPE.");
        }
        if (Regex.IsMatch(text, @"(?<![A-Za-z])java(?![A-Za-z])", RegexOptions.IgnoreCase))
        {
            return UncertainProduct("Java", "Java's version can be written several ways (8 Update 421, 1.8, or 8.0), so the CPE is not certain.");
        }
        if (Regex.IsMatch(text, @"microsoft 365|microsoft office", RegexOptions.IgnoreCase))
        {
            return UncertainProduct("Microsoft 365", "Microsoft 365 and Office share version numbers that do not map cleanly to one CPE.");
        }
        return null;
    }

    public static CatalogMatch Windows(string caption, string displayVersion, string build, string editionId)
    {
        var windows11 = caption.Contains("Windows 11", StringComparison.OrdinalIgnoreCase);
        var windows10 = caption.Contains("Windows 10", StringComparison.OrdinalIgnoreCase);
        var display = displayVersion.Trim();
        var plainVersion = string.IsNullOrWhiteSpace(display) ? (windows11 ? "Windows 11" : windows10 ? "Windows 10" : "Windows") : (windows11 ? "Windows 11 " : windows10 ? "Windows 10 " : "Windows ") + display;
        if ((!windows11 && !windows10) || !Regex.IsMatch(display, @"^\d{2}[Hh][12]$") || !Regex.IsMatch(build.Trim(), @"^\d+\.\d+$"))
        {
            return new CatalogMatch(plainVersion.Trim(), "o", "microsoft", "windows", "windows", true,
                "The Windows edition or build was not complete enough to build a CPE.");
        }
        var channel = display.ToLowerInvariant();
        var family = windows11 ? "windows_11" : "windows_10";
        var product = family + "_" + channel;
        return new CatalogMatch(plainVersion.Trim(), "o", "microsoft", product, "windows", false, "");
    }

    public static CatalogMatch MacOs(string version)
    {
        var plain = "macOS " + version;
        if (!CpeRequest.SafeVersion(version))
        {
            return new CatalogMatch(plain, "o", "apple", "macos", "macos", true, "The macOS version was not a single version number.");
        }
        return new CatalogMatch(plain, "o", "apple", "macos", "macos", false, "");
    }

    public static string EditionGroup(string editionId, string caption)
    {
        var text = (editionId + " " + caption).ToLowerInvariant();
        if (text.Contains("enterprise") || text.Contains("education"))
        {
            return "enterprise";
        }
        return "home-pro";
    }

    private static CatalogMatch Certain(string plain, string part, string vendor, string product, string? eol) =>
        new(plain, part, vendor, product, eol, false, "");

    private static CatalogMatch UncertainProduct(string plain, string reason) =>
        new(plain, "a", "", "", null, true, reason);
}
