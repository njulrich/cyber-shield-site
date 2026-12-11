using System.Diagnostics;

namespace FolsomCyberShield.VulnCheck;

public sealed record ProcessResult(int ExitCode, string Stdout, string Stderr);

public interface IProcessRunner
{
    Task<ProcessResult> RunAsync(ProcessStartInfo start, CancellationToken cancellationToken);
}

public sealed class SystemProcessRunner : IProcessRunner
{
    public async Task<ProcessResult> RunAsync(ProcessStartInfo start, CancellationToken cancellationToken)
    {
        start.RedirectStandardOutput = true;
        start.RedirectStandardError = true;
        start.UseShellExecute = false;
        start.CreateNoWindow = true;
        using var process = new Process { StartInfo = start };
        process.Start();
        var stdout = await process.StandardOutput.ReadToEndAsync(cancellationToken);
        var stderr = await process.StandardError.ReadToEndAsync(cancellationToken);
        await process.WaitForExitAsync(cancellationToken);
        return new ProcessResult(process.ExitCode, stdout, stderr);
    }
}

public sealed class CollectResult
{
    public bool Ok { get; init; }
    public int Code { get; init; }
    public string Message { get; init; } = "";
    public string JsonPath { get; init; } = "";
}

public static class ScriptPlans
{
    public static IReadOnlyList<string> WindowsArguments(string scriptPath, VisitAnswers answers, bool redact)
    {
        var args = new List<string>
        {
            "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", scriptPath,
            "-NonInteractive",
            "-ClientName", answers.ClientName,
            "-ContactPerson", answers.ContactPerson,
            "-ContactInfo", answers.ContactInfo,
            "-DeviceLabel", answers.DeviceLabel,
            "-DeviceUser", answers.DeviceUser,
            "-Location", answers.Location,
            "-Authorized", "Y",
            "-NoNetwork:$true",
            "-Concern", answers.Concern,
            "-Technician", answers.Technician
        };
        if (redact)
        {
            args.Add("-Redact");
        }
        return args;
    }

    public static IReadOnlyList<string> MacArguments(string scriptPath, VisitAnswers answers, bool redact)
    {
        var args = new List<string>
        {
            scriptPath,
            "--noninteractive",
            "--no-network",
            "--client", answers.ClientName,
            "--contact", answers.ContactPerson,
            "--contact-info", answers.ContactInfo,
            "--label", answers.DeviceLabel,
            "--device-user", answers.DeviceUser,
            "--location", answers.Location,
            "--authorized", "Y",
            "--concern", answers.Concern,
            "--technician", answers.Technician
        };
        if (redact)
        {
            args.Add("--redact");
        }
        return args;
    }

    public static void Scrub(IDictionary<string, string?> environment)
    {
        environment.Remove("NVD_API_KEY");
    }

    public static string? FindScript(string exeDirectory)
    {
        var name = OperatingSystem.IsWindows()
            ? "Invoke-FCSAssessment.ps1"
            : OperatingSystem.IsMacOS() ? "fcs-assessment.sh" : "";
        if (name.Length == 0)
        {
            return null;
        }
        var path = Path.Combine(exeDirectory, name);
        return File.Exists(path) ? path : null;
    }
}

public static class ScriptCollector
{
    public static async Task<CollectResult> RunAsync(
        UsbStore store,
        string exeDirectory,
        VisitAnswers answers,
        bool redact,
        IProcessRunner processes,
        CancellationToken cancellationToken)
    {
        var script = ScriptPlans.FindScript(exeDirectory);
        if (script is null)
        {
            return Fail(2, "The read-only collection script was not next to this program. Put Invoke-FCSAssessment.ps1 in Windows, or fcs-assessment.sh in Mac, or pass --report with an existing JSON file.");
        }
        var scriptDir = Path.GetDirectoryName(Path.GetFullPath(script)) ?? exeDirectory;
        var probe = Path.GetRelativePath(store.Root, Path.Combine(scriptDir, ".fcs-write-probe"));
        try
        {
            store.WriteText(probe, "ok");
            store.Delete(probe);
        }
        catch (InvalidOperationException)
        {
            return Fail(2, "The collection script is not on the USB stick, or that folder cannot be written. The check was not started.");
        }

        var start = new ProcessStartInfo
        {
            WorkingDirectory = scriptDir,
            UseShellExecute = false
        };
        if (OperatingSystem.IsWindows())
        {
            start.FileName = "powershell.exe";
            foreach (var arg in ScriptPlans.WindowsArguments(script, answers, redact))
            {
                start.ArgumentList.Add(arg);
            }
        }
        else
        {
            start.FileName = File.Exists("/bin/bash") ? "/bin/bash" : "bash";
            foreach (var arg in ScriptPlans.MacArguments(script, answers, redact))
            {
                start.ArgumentList.Add(arg);
            }
        }
        start.Environment.Remove("NVD_API_KEY");

        var result = await processes.RunAsync(start, cancellationToken);
        if (result.ExitCode != 0)
        {
            return Fail(1, "The collection script stopped before it wrote a report. Nothing from off the stick was used.");
        }

        var reports = Path.Combine(scriptDir, "Reports");
        if (!Directory.Exists(reports))
        {
            return Fail(1, "The collection script did not write a report on the USB stick.");
        }
        var prefix = "FCS-Report_" + answers.DeviceLabel + "_";
        var match = Directory.EnumerateFiles(reports, "FCS-Report_*.json", SearchOption.AllDirectories)
            .Where(path => Path.GetFileName(path).StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            .Select(path => new FileInfo(path))
            .OrderByDescending(info => info.LastWriteTimeUtc)
            .FirstOrDefault();
        if (match is null)
        {
            return Fail(1, "The collection script did not write a JSON report for this device on the USB stick.");
        }
        try
        {
            store.Full(match.FullName);
        }
        catch (InvalidOperationException)
        {
            return Fail(1, "The collection script wrote outside the USB stick. That file was not used.");
        }
        return new CollectResult { Ok = true, JsonPath = match.FullName };
    }

    private static CollectResult Fail(int code, string message) =>
        new() { Ok = false, Code = code, Message = message };
}
