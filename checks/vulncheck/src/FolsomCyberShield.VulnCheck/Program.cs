namespace FolsomCyberShield.VulnCheck;

public sealed class AppIO
{
    public required TextReader Input { get; init; }
    public required TextWriter Output { get; init; }
    public required TextWriter Error { get; init; }
    public required Func<DateTimeOffset> Clock { get; init; }
    public required Func<string, string?> Environment { get; init; }
    public required string ExecutablePath { get; init; }
    public IProcessRunner Processes { get; init; } = new SystemProcessRunner();
    public bool PauseAtEnd { get; init; }

    public static AppIO FromConsole() => new()
    {
        Input = Console.In,
        Output = Console.Out,
        Error = Console.Error,
        Clock = static () => DateTimeOffset.Now,
        Environment = static name => System.Environment.GetEnvironmentVariable(name),
        ExecutablePath = System.Environment.ProcessPath ?? AppContext.BaseDirectory,
        PauseAtEnd = !Console.IsInputRedirected
    };
}

public static class Program
{
    public static int Main(string[] args) => Run(args, AppIO.FromConsole());

    public static int Run(string[] args, AppIO io)
    {
        if (!TryParse(args, io, out var options, out var error))
        {
            io.Error.WriteLine(error);
            io.Error.WriteLine("Run fcs-vulncheck --help for the short instructions.");
            return 2;
        }
        if (options.Help)
        {
            io.Output.WriteLine(HelpText);
            return 0;
        }
        if (options.Compare)
        {
            return Compare(options, io);
        }
        return Finish(Visit(options, io).GetAwaiter().GetResult(), options, io);
    }

    private static int Finish(int code, RunOptions options, AppIO io)
    {
        if (!options.Intake.NonInteractive && !options.Compare && io.PauseAtEnd)
        {
            io.Output.WriteLine();
            io.Output.WriteLine("Press Enter to close.");
            io.Input.ReadLine();
        }
        return code;
    }

    public static bool AskFullCheck(Func<string, string?> prompt, Action<string> say)
    {
        while (true)
        {
            var typed = prompt("Run with admin rights for a full check? (Y/n)");
            if (string.IsNullOrWhiteSpace(typed))
            {
                return true;
            }
            var text = typed.Trim().ToLowerInvariant();
            if (text is "y" or "yes")
            {
                return true;
            }
            if (text is "n" or "no")
            {
                return false;
            }
            say("Answer Y or N. Press Enter for yes.");
        }
    }

    public static string UsbRootFromExecutable(string executablePath)
    {
        var dir = Path.GetDirectoryName(Path.GetFullPath(executablePath));
        if (string.IsNullOrEmpty(dir))
        {
            throw new InvalidOperationException("Could not find the folder that contains this program.");
        }
        var parent = Directory.GetParent(dir)?.FullName;
        if (string.IsNullOrEmpty(parent))
        {
            throw new InvalidOperationException("Could not find the USB root. The program should live in the Windows or Mac folder on the stick.");
        }
        return parent;
    }

    private static async Task<int> Visit(RunOptions options, AppIO io)
    {
        var now = options.Generated ?? new DateTimeOffset(DateTime.SpecifyKind(io.Clock().DateTime, DateTimeKind.Unspecified), TimeSpan.Zero);
        string? Prompt(string text)
        {
            io.Output.Write(text + ": ");
            return io.Input.ReadLine();
        }
        var intake = Intake.Resolve(options.Intake, options.Intake.NonInteractive ? null : Prompt, now, line => io.Output.WriteLine(line));
        if (!intake.Ok || intake.Answers is null)
        {
            io.Error.WriteLine(intake.Message);
            return 2;
        }
        var answers = intake.Answers;
        if (!options.Redact && SafeNames.ClientFolder(answers.ClientName) is null)
        {
            io.Error.WriteLine("The client name could not be turned into a safe folder name. No report was written.");
            return 2;
        }

        var store = new UsbStore(options.UsbRoot);
        var log = new VisitLog();
        var exeDir = Path.GetDirectoryName(Path.GetFullPath(options.ExecutablePath)) ?? options.UsbRoot;
        ApiKey key;
        if (!string.IsNullOrWhiteSpace(options.FixturesDir))
        {
            key = ApiKey.None();
        }
        else
        {
            key = KeyResolver.Resolve(store.Root, exeDir, options.Environment, log);
            foreach (var line in log.Lines)
            {
                io.Output.WriteLine(line);
            }
        }

        string json;
        if (!string.IsNullOrWhiteSpace(options.ReportPath))
        {
            if (!File.Exists(options.ReportPath))
            {
                io.Error.WriteLine("The collection report was not found.");
                return 2;
            }
            json = File.ReadAllText(options.ReportPath);
        }
        else
        {
            var elevate = false;
            if (OperatingSystem.IsWindows())
            {
                if (options.Elevate)
                {
                    elevate = true;
                }
                else if (!options.NoElevate && !options.Intake.NonInteractive)
                {
                    elevate = AskFullCheck(Prompt, line => io.Output.WriteLine(line));
                }
            }
            var collected = await ScriptCollector.RunAsync(store, exeDir, answers, options.Redact, elevate, line => io.Output.WriteLine(line), io.Processes, CancellationToken.None);
            if (!collected.Ok)
            {
                io.Error.WriteLine(collected.Message);
                return collected.Code;
            }
            json = File.ReadAllText(collected.JsonPath);
        }

        DevicePicture picture;
        try
        {
            picture = AssessmentParser.Parse(json);
        }
        catch (JsonException)
        {
            io.Error.WriteLine("The collection report is not valid JSON. No vulnerability report was written.");
            return 1;
        }
        picture.DeviceLabel = answers.DeviceLabel;
        foreach (var row in picture.Config)
        {
            row.Device = answers.DeviceLabel;
        }

        var forbidden = Analyzer.ForbiddenTokens(answers, picture).ToList();
        var (feeds, feedNote) = BuildFeeds(options, store, key, log, forbidden);
        var report = await Analyzer.BuildAsync(picture, answers, feeds, feedNote, options.Redact, CancellationToken.None);
        var historyFolder = options.Redact
            ? Path.Combine(store.Root, "Reports", "redacted")
            : Path.Combine(store.Root, "Reports", SafeNames.ClientFolder(answers.ClientName)!);
        var history = History.Load(historyFolder);
        report.Accounts = picture.Accounts;
        report.Facts = picture.Facts;
        report.Changes = VisitComparison.Compare(history, answers.DeviceLabel, answers.Generated, report.Findings, picture.Accounts, picture.Facts);
        if (options.Redact)
        {
            ReportWriter.ApplyRedaction(report, RedactionSeeds.From(answers, picture));
        }
        var written = ReportWriter.Write(store, answers, report, options.Redact);
        io.Output.WriteLine("Report written:");
        foreach (var path in written)
        {
            io.Output.WriteLine("  " + path);
        }
        io.Output.WriteLine(Disclaimer.Text);
        return 0;
    }

    private static (IFeedSource Feeds, string Note) BuildFeeds(RunOptions options, UsbStore store, ApiKey key, VisitLog log, IReadOnlyList<string> forbidden)
    {
        if (!string.IsNullOrWhiteSpace(options.FixturesDir))
        {
            return (new FixtureFeedSource(options.FixturesDir),
                "Vulnerability data came from recorded fixtures (CISA KEV, NVD CVE API 2.0, and endoflife.date shapes). No live network lookup was made. No API key is written in this report.");
        }
        var clock = () => DateTimeOffset.UtcNow;
        var cache = new FeedCache(store, clock);
        if (options.Offline)
        {
            var note = key.IsPresent
                ? "Offline mode used the cache on this stick. An NVD API key is present but was not sent. The key is not written in this report."
                : "Offline mode used the cache on this stick. No NVD API key was loaded, and no network lookup was made.";
            return (new CacheOnlyFeedSource(cache), note);
        }
        Action<TimeSpan> sleep = delay =>
        {
            if (delay > TimeSpan.Zero)
            {
                Thread.Sleep(delay);
            }
        };
        var limiter = new NvdRateLimiter(key.RequestsPerWindow, NvdLimits.Window, clock, sleep);
        var live = new LiveFeedSource(new HttpClientHandler(), key, limiter, sleep, log, forbidden);
        var noteLive = key.IsPresent
            ? "Live lookups used CISA KEV, the NVD CVE API 2.0, and endoflife.date. An NVD API key was used. The key is not written in this report."
            : "Live lookups used CISA KEV, the NVD CVE API 2.0, and endoflife.date. No NVD API key was found, so NVD is limited to 5 requests every 30 seconds.";
        return (new CachingFeedSource(live, cache, key, log), noteLive);
    }

    private static int Compare(RunOptions options, AppIO io)
    {
        if (string.IsNullOrWhiteSpace(options.ClientFolder))
        {
            io.Error.WriteLine("compare needs --client-folder pointing at a saved Reports folder.");
            return 2;
        }
        var folder = Path.GetFullPath(options.ClientFolder);
        if (!Directory.Exists(folder))
        {
            io.Error.WriteLine("That folder was not found.");
            return 2;
        }
        var visits = History.Load(folder);
        if (!string.IsNullOrWhiteSpace(options.Intake.DeviceLabel))
        {
            visits = visits.Where(visit => visit.DeviceLabel.Equals(options.Intake.DeviceLabel, StringComparison.OrdinalIgnoreCase)).ToList();
        }
        if (visits.Count == 0)
        {
            io.Error.WriteLine("No saved vulnerability reports were found in that folder.");
            return 2;
        }
        var text = new StringBuilder();
        text.AppendLine(Disclaimer.Text);
        text.AppendLine();
        foreach (var device in visits.Select(visit => visit.DeviceLabel).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var mine = visits.Where(visit => visit.DeviceLabel.Equals(device, StringComparison.OrdinalIgnoreCase)).OrderBy(visit => visit.Generated).ToList();
            var latest = mine[^1];
            var changes = VisitComparison.Compare(mine, device, latest.Generated, latest.Findings);
            text.AppendLine("Device " + device);
            text.AppendLine(ReportWriter.ChangesMarkdown(changes));
            text.AppendLine();
        }
        var body = text.ToString();
        io.Output.Write(body);
        if (!string.IsNullOrWhiteSpace(options.OutputPath))
        {
            try
            {
                var store = new UsbStore(folder);
                store.WriteText(options.OutputPath, body);
            }
            catch (InvalidOperationException ex)
            {
                io.Error.WriteLine(ex.Message);
                return 2;
            }
        }
        return 0;
    }

    private static bool TryParse(string[] args, AppIO io, out RunOptions options, out string error)
    {
        options = new RunOptions
        {
            ExecutablePath = io.ExecutablePath,
            Environment = io.Environment,
            Intake = new IntakeRequest()
        };
        error = "";
        string? client = null, contact = null, info = null, label = null, user = null, location = null, authorized = null, concern = null, tech = null;
        var nonInteractive = false;
        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (arg is "--help" or "-h")
            {
                options.Help = true;
                return true;
            }
            if (arg == "compare" && i == 0)
            {
                options.Compare = true;
                continue;
            }
            switch (arg)
            {
                case "--redact":
                    options.Redact = true;
                    break;
                case "--elevate":
                    options.Elevate = true;
                    break;
                case "--no-elevate":
                    options.NoElevate = true;
                    break;
                case "--offline":
                    options.Offline = true;
                    break;
                case "--noninteractive":
                    nonInteractive = true;
                    break;
                case "--client":
                    if (!Next(args, ref i, out client, out error)) return false;
                    break;
                case "--contact":
                    if (!Next(args, ref i, out contact, out error)) return false;
                    break;
                case "--contact-info":
                    if (!Next(args, ref i, out info, out error)) return false;
                    break;
                case "--label":
                    if (!Next(args, ref i, out label, out error)) return false;
                    break;
                case "--device-user":
                    if (!Next(args, ref i, out user, out error)) return false;
                    break;
                case "--location":
                    if (!Next(args, ref i, out location, out error)) return false;
                    break;
                case "--authorized":
                    if (!Next(args, ref i, out authorized, out error)) return false;
                    break;
                case "--concern":
                    if (!Next(args, ref i, out concern, out error)) return false;
                    break;
                case "--technician":
                    if (!Next(args, ref i, out tech, out error)) return false;
                    break;
                case "--report":
                    if (!Next(args, ref i, out var report, out error)) return false;
                    options.ReportPath = report;
                    break;
                case "--fixtures":
                    if (!Next(args, ref i, out var fixtures, out error)) return false;
                    options.FixturesDir = fixtures;
                    break;
                case "--usb-root":
                    if (!Next(args, ref i, out var usb, out error)) return false;
                    options.UsbRoot = usb ?? "";
                    break;
                case "--generated":
                    if (!Next(args, ref i, out var generated, out error)) return false;
                    try
                    {
                        options.Generated = ClockText.ParseGenerated(generated ?? "");
                    }
                    catch (FormatException)
                    {
                        error = "Use --generated yyyy-MM-ddTHH:mm:ss";
                        return false;
                    }
                    break;
                case "--client-folder":
                    if (!Next(args, ref i, out var folder, out error)) return false;
                    options.ClientFolder = folder;
                    break;
                case "--output":
                    if (!Next(args, ref i, out var output, out error)) return false;
                    options.OutputPath = output;
                    break;
                default:
                    if (arg.StartsWith('-'))
                    {
                        error = "Unknown option: " + arg;
                        return false;
                    }
                    error = "Unknown argument: " + arg;
                    return false;
            }
        }
        options.Intake = new IntakeRequest
        {
            ClientName = client,
            ContactPerson = contact,
            ContactInfo = info,
            DeviceLabel = label,
            DeviceUser = user,
            Location = location,
            Authorized = authorized,
            Concern = concern,
            Technician = tech,
            NonInteractive = nonInteractive
        };
        if (string.IsNullOrWhiteSpace(options.UsbRoot) && !options.Compare)
        {
            try
            {
                options.UsbRoot = UsbRootFromExecutable(options.ExecutablePath);
            }
            catch (InvalidOperationException ex)
            {
                error = ex.Message;
                return false;
            }
        }
        return true;
    }

    private static bool Next(string[] args, ref int index, out string? value, out string error)
    {
        value = null;
        error = "";
        if (index + 1 >= args.Length)
        {
            error = args[index] + " needs a value.";
            return false;
        }
        index++;
        value = args[index];
        return true;
    }

    private const string HelpText = """
        Folsom Cyber Shield version and configuration check.

        This program reads a collection report and checks OS and app versions
        against CISA KEV, the NVD CVE API, and endoflife.date. It does not change
        the computer. It does not install anything. It is not a full vulnerability scan.

        On the USB stick the program lives in Windows\ or Mac\. The stick root is
        the folder that contains those. Reports and the cache are written only there.

        Questions (or pass them with --noninteractive):
          client, contact, phone or email (optional), device label, who uses it,
          location (home / home office / office), signed authorization Y/N,
          main concern, technician (Enter for Nick Ulrich).
        N stops before any check and does not write a report.

        Examples:
          fcs-vulncheck
          fcs-vulncheck --report collection.json --noninteractive --client "Hale Family" --contact "Jordan Hale" --label PC-1 --device-user "Sam Rivera" --location "home office" --authorized Y --concern "Slow computer"
          fcs-vulncheck --redact
          fcs-vulncheck compare --client-folder E:\Reports\Hale-Family

        The NVD key is read from NVD_API_KEY, then nvd-key.txt at the stick root,
        then nvd-key.txt next to the program. Without a key, NVD is limited to
        5 requests every 30 seconds. The key is never printed.
        """;
}

public sealed class RunOptions
{
    public bool Help { get; set; }
    public bool Compare { get; set; }
    public bool Redact { get; set; }
    public bool Elevate { get; set; }
    public bool NoElevate { get; set; }
    public bool Offline { get; set; }
    public string UsbRoot { get; set; } = "";
    public string ExecutablePath { get; set; } = "";
    public string? ReportPath { get; set; }
    public string? FixturesDir { get; set; }
    public string? ClientFolder { get; set; }
    public string? OutputPath { get; set; }
    public DateTimeOffset? Generated { get; set; }
    public IntakeRequest Intake { get; set; } = new();
    public Func<string, string?> Environment { get; set; } = static _ => null;
}
