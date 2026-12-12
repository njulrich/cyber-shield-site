namespace FolsomCyberShield.VulnCheck;

public sealed class VisitLog
{
    private readonly List<string> _lines = new();
    private readonly List<string> _secrets = new();

    public void RegisterSecret(string? secret)
    {
        if (!string.IsNullOrEmpty(secret))
        {
            _secrets.Add(secret);
        }
    }

    public void Info(string message)
    {
        Guard(message);
        _lines.Add(message);
    }

    public string Text => string.Join("\n", _lines);

    public IReadOnlyList<string> Lines => _lines;

    private void Guard(string message)
    {
        foreach (var secret in _secrets)
        {
            if (secret.Length > 0 && message.Contains(secret, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Refusing to log a secret.");
            }
        }
    }
}
