namespace FolsomCyberShield.VulnCheck;

public static class OutboundPolicy
{
    public static void Ensure(string url, IEnumerable<string> forbiddenTokens)
    {
        var decoded = Uri.UnescapeDataString(url);
        if (decoded.Contains("keywordSearch", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("Refusing a keyword search. Lookups are CPE and product feeds only.");
        }
        foreach (var token in forbiddenTokens)
        {
            if (string.IsNullOrWhiteSpace(token) || token.Trim().Length < 4)
            {
                continue;
            }
            if (decoded.Contains(token.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("Refusing a lookup that includes client or device identity.");
            }
        }
    }
}
