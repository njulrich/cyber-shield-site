namespace FolsomCyberShield.VulnCheck;

public enum RangeMatch
{
    No,
    Yes,
    Unbounded
}

public static class VersionComparer
{
    public static bool TryParse(string? text, out int[] parts)
    {
        parts = Array.Empty<int>();
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }
        var raw = text.Trim();
        if (raw is "-" or "*" or "unknown" or "n/a" or "needs admin")
        {
            return false;
        }
        if (raw.Contains("needs admin", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }
        var tokens = Regex.Split(raw, @"[._+\-]+");
        if (tokens.Length == 0)
        {
            return false;
        }
        var numbers = new List<int>();
        foreach (var token in tokens)
        {
            if (token.Length == 0)
            {
                continue;
            }
            var match = Regex.Match(token, @"^(\d+)");
            if (!match.Success)
            {
                return false;
            }
            if (!int.TryParse(match.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var number))
            {
                return false;
            }
            numbers.Add(number);
            var rest = token[match.Length..];
            if (rest.Length > 0 && !Regex.IsMatch(rest, @"^[A-Za-z]+$"))
            {
                return false;
            }
        }
        if (numbers.Count == 0)
        {
            return false;
        }
        parts = numbers.ToArray();
        return true;
    }

    public static bool TryCompare(string left, string right, out int result)
    {
        result = 0;
        if (!TryParse(left, out var a) || !TryParse(right, out var b))
        {
            return false;
        }
        var count = Math.Max(a.Length, b.Length);
        for (var i = 0; i < count; i++)
        {
            var av = i < a.Length ? a[i] : 0;
            var bv = i < b.Length ? b[i] : 0;
            if (av != bv)
            {
                result = av < bv ? -1 : 1;
                return true;
            }
        }
        result = 0;
        return true;
    }

    public static RangeMatch Evaluate(
        string installed,
        string? startIncluding,
        string? startExcluding,
        string? endIncluding,
        string? endExcluding,
        string? exactVersion)
    {
        if (!TryParse(installed, out _))
        {
            return RangeMatch.No;
        }

        var hasRange = NotEmpty(startIncluding) || NotEmpty(startExcluding) || NotEmpty(endIncluding) || NotEmpty(endExcluding);
        var exact = exactVersion is "*" or "-" or null or "" ? null : exactVersion;
        if (!hasRange && exact is null)
        {
            return exactVersion == "*" ? RangeMatch.Unbounded : RangeMatch.No;
        }

        if (exact is not null && !hasRange)
        {
            return TryCompare(installed, exact, out var cmp) && cmp == 0 ? RangeMatch.Yes : RangeMatch.No;
        }

        if (NotEmpty(startIncluding) && !(TryCompare(installed, startIncluding!, out var s1) && s1 >= 0))
        {
            return RangeMatch.No;
        }
        if (NotEmpty(startExcluding) && !(TryCompare(installed, startExcluding!, out var s2) && s2 > 0))
        {
            return RangeMatch.No;
        }
        if (NotEmpty(endIncluding) && !(TryCompare(installed, endIncluding!, out var e1) && e1 <= 0))
        {
            return RangeMatch.No;
        }
        if (NotEmpty(endExcluding) && !(TryCompare(installed, endExcluding!, out var e2) && e2 < 0))
        {
            return RangeMatch.No;
        }
        if (exact is not null && !(TryCompare(installed, exact, out var ex) && ex == 0))
        {
            return RangeMatch.No;
        }
        return RangeMatch.Yes;
    }

    private static bool NotEmpty(string? value) => !string.IsNullOrWhiteSpace(value);
}
