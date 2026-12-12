namespace FolsomCyberShield.VulnCheck;

public sealed class RedactionSeeds
{
    public List<string> Clients { get; } = new();
    public List<string> Contacts { get; } = new();
    public List<string> PhonesOrEmails { get; } = new();
    public List<string> Users { get; } = new();
    public List<string> Computers { get; } = new();
    public List<string> Serials { get; } = new();
    public string DeviceLabel { get; set; } = "";
    public string Technician { get; set; } = "";
    public string Concern { get; set; } = "";
    public string Location { get; set; } = "";

    public static RedactionSeeds From(VisitAnswers answers, DevicePicture picture)
    {
        var seeds = new RedactionSeeds
        {
            DeviceLabel = answers.DeviceLabel,
            Technician = answers.Technician,
            Concern = answers.Concern,
            Location = answers.Location
        };
        Add(seeds.Clients, answers.ClientName);
        Add(seeds.Contacts, answers.ContactPerson);
        Add(seeds.PhonesOrEmails, answers.ContactInfo);
        Add(seeds.Users, answers.DeviceUser);
        Add(seeds.Users, answers.ContactPerson);
        foreach (var token in picture.IdentityTokens)
        {
            if (LooksLikeIp(token))
            {
                continue;
            }
            if (LooksLikeMac(token))
            {
                continue;
            }
            if (token.Contains('@'))
            {
                Add(seeds.PhonesOrEmails, token);
            }
            else if (token.Equals(picture.ComputerName, StringComparison.OrdinalIgnoreCase))
            {
                Add(seeds.Computers, token);
            }
            else if (picture.Serials.Contains(token))
            {
                Add(seeds.Serials, token);
            }
            else
            {
                Add(seeds.Users, token);
            }
        }
        Add(seeds.Computers, picture.ComputerName);
        foreach (var serial in picture.Serials)
        {
            Add(seeds.Serials, serial);
        }
        return seeds;
    }

    private static void Add(List<string> list, string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return;
        }
        var trimmed = value.Trim();
        if (trimmed.Length < 3 || trimmed.Equals("WORKGROUP", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }
        if (!list.Contains(trimmed, StringComparer.OrdinalIgnoreCase))
        {
            list.Add(trimmed);
        }
    }

    private static bool LooksLikeIp(string token) => Regex.IsMatch(token, @"^\d{1,3}(\.\d{1,3}){3}$");

    private static bool LooksLikeMac(string token) => Regex.IsMatch(token, @"^(?i)[0-9a-f]{2}([-:])[0-9a-f]{2}(\1[0-9a-f]{2}){4}$");
}

public sealed class Redactor
{
    private readonly List<(string Token, string Placeholder)> _pairs = new();

    public Redactor(RedactionSeeds seeds)
    {
        AddGroup(seeds.Clients, "CLIENT");
        AddGroup(seeds.Contacts, "CONTACT");
        AddGroup(seeds.PhonesOrEmails, "CONTACTINFO");
        AddGroup(seeds.Users, "USER");
        AddGroup(seeds.Computers, "PC");
        AddGroup(seeds.Serials, "SERIAL");
        if (!string.IsNullOrWhiteSpace(seeds.Technician) &&
            !seeds.Technician.Equals("Nick Ulrich", StringComparison.OrdinalIgnoreCase))
        {
            _pairs.Add((seeds.Technician.Trim(), "TECH1"));
        }
        else if (!string.IsNullOrWhiteSpace(seeds.Technician))
        {
            _pairs.Add((seeds.Technician.Trim(), "TECH1"));
        }
        if (!string.IsNullOrWhiteSpace(seeds.Concern))
        {
            _pairs.Add((seeds.Concern.Trim(), "CONCERN1"));
        }
        _pairs.RemoveAll(pair =>
            pair.Token.Length < 3 ||
            pair.Token.Equals(seeds.DeviceLabel, StringComparison.OrdinalIgnoreCase) ||
            pair.Token.Equals("WORKGROUP", StringComparison.OrdinalIgnoreCase));
        _pairs.Sort((a, b) => b.Token.Length.CompareTo(a.Token.Length));
    }

    public string Apply(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return text ?? "";
        }
        var current = text;
        foreach (var (token, placeholder) in _pairs)
        {
            current = ReplaceBounded(current, token, placeholder);
        }
        current = Regex.Replace(current, @"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b", Allocate("IP"));
        current = Regex.Replace(current, @"(?i)\b[0-9A-F]{2}(?:[:-][0-9A-F]{2}){5}\b", Allocate("MAC"));
        current = Regex.Replace(current, @"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", Allocate("EMAIL"));
        return current;
    }

    private int _ip = 1;
    private int _mac = 1;
    private int _email = 1;

    private MatchEvaluator Allocate(string kind) => _ =>
    {
        var n = kind switch
        {
            "IP" => _ip++,
            "MAC" => _mac++,
            _ => _email++
        };
        return kind + n.ToString(CultureInfo.InvariantCulture);
    };

    private void AddGroup(IEnumerable<string> values, string prefix)
    {
        var n = 1;
        foreach (var value in values)
        {
            _pairs.Add((value, prefix + n.ToString(CultureInfo.InvariantCulture)));
            n++;
            foreach (var word in value.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            {
                if (word.Length >= 4)
                {
                    _pairs.Add((word, prefix + n.ToString(CultureInfo.InvariantCulture)));
                    n++;
                }
            }
        }
    }

    private static string ReplaceBounded(string text, string token, string placeholder)
    {
        var comparison = StringComparison.OrdinalIgnoreCase;
        var result = new StringBuilder();
        var index = 0;
        while (index < text.Length)
        {
            var found = text.IndexOf(token, index, comparison);
            if (found < 0)
            {
                result.Append(text[index..]);
                break;
            }
            var beforeOk = found == 0 || !IsIdent(text[found - 1]);
            var end = found + token.Length;
            var afterOk = end >= text.Length || !IsIdent(text[end]);
            if (beforeOk && afterOk)
            {
                result.Append(text[index..found]);
                result.Append(placeholder);
                index = end;
            }
            else
            {
                result.Append(text[index..(found + 1)]);
                index = found + 1;
            }
        }
        return result.ToString();
    }

    private static bool IsIdent(char c) => char.IsLetterOrDigit(c);
}
