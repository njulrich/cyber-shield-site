namespace FolsomCyberShield.VulnCheck;

public enum KeySource
{
    None,
    Environment,
    UsbRoot,
    BesideExecutable
}

public sealed class ApiKey
{
    private readonly string? _value;

    private ApiKey(string? value, KeySource source)
    {
        _value = string.IsNullOrEmpty(value) ? null : value;
        Source = source;
    }

    public KeySource Source { get; }

    public bool IsPresent => _value is not null;

    public int RequestsPerWindow => IsPresent ? NvdLimits.WithKey : NvdLimits.Keyless;

    public static ApiKey Present(string value, KeySource source) => new(value, source);

    public static ApiKey None() => new(null, KeySource.None);

    public override string ToString() => IsPresent ? "[redacted]" : "";

    public void Apply(HttpRequestMessage request)
    {
        if (_value is not null)
        {
            request.Headers.Remove("apiKey");
            request.Headers.TryAddWithoutValidation("apiKey", _value);
        }
    }

    public bool AppearsIn(string? text) =>
        _value is not null && text is not null && text.Contains(_value, StringComparison.Ordinal);
}

public static class NvdLimits
{
    public const int Keyless = 5;
    public const int WithKey = 50;
    public static readonly TimeSpan Window = TimeSpan.FromSeconds(30);
}

public static class KeyResolver
{
    public static ApiKey Resolve(string usbRoot, string exeDirectory, Func<string, string?> environment, VisitLog log)
    {
        var fromEnv = environment("NVD_API_KEY");
        if (!string.IsNullOrWhiteSpace(fromEnv))
        {
            var trimmed = fromEnv.Trim();
            log.RegisterSecret(trimmed);
            log.Info("NVD API key loaded from the environment.");
            return ApiKey.Present(trimmed, KeySource.Environment);
        }

        if (TryReadKeyFile(Path.Combine(usbRoot, "nvd-key.txt"), log, out var rootKey))
        {
            log.Info("NVD API key loaded from the USB root.");
            return ApiKey.Present(rootKey, KeySource.UsbRoot);
        }

        var beside = Path.Combine(exeDirectory, "nvd-key.txt");
        var rootFile = Path.Combine(usbRoot, "nvd-key.txt");
        if (!string.Equals(Path.GetFullPath(beside), Path.GetFullPath(rootFile), StringComparison.Ordinal) &&
            TryReadKeyFile(beside, log, out var besideKey))
        {
            log.Info("NVD API key loaded from the folder next to the program.");
            return ApiKey.Present(besideKey, KeySource.BesideExecutable);
        }

        log.Info("No NVD API key found. Lookups are limited to 5 requests every 30 seconds.");
        return ApiKey.None();
    }

    private static bool TryReadKeyFile(string path, VisitLog log, out string key)
    {
        key = "";
        if (!File.Exists(path))
        {
            return false;
        }

        string text;
        try
        {
            text = File.ReadAllText(path);
        }
        catch (IOException)
        {
            log.Info("The NVD key file could not be read. Lookups will run without a key.");
            return false;
        }

        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim().TrimStart('\uFEFF');
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }
            if (line.Length > 128)
            {
                log.RegisterSecret(line);
                log.Info("The NVD key file was not usable. Lookups will run without a key.");
                return false;
            }
            log.RegisterSecret(line);
            key = line;
            return true;
        }

        return false;
    }
}
