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
        if (start.UseShellExecute)
        {
            using var elevated = new Process { StartInfo = start };
            elevated.Start();
            await elevated.WaitForExitAsync(cancellationToken);
            return new ProcessResult(elevated.ExitCode, "", "");
        }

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
    public string Output { get; init; } = "";
}

public static class ScriptPlans
{
    public const string NeedsAdminNote =
        "Running without administrator rights. BitLocker, Secure Boot, TPM, and sign-in history will be marked needs admin.";

    public static string QuoteCmd(string text) => "\"" + (text ?? "").Replace("\"", "\\\"") + "\"";

    public static string Powershell64(string? windir, bool is64BitOperatingSystem, bool is64BitProcess)
    {
        var root = string.IsNullOrWhiteSpace(windir) ? @"C:\Windows" : windir.TrimEnd('\\', '/');
        var folder = is64BitOperatingSystem && !is64BitProcess ? "SysNative" : "System32";
        return root + @"\System32\WindowsPowerShell\v1.0\powershell.exe".Replace("System32", folder, StringComparison.Ordinal);
    }

    public static IReadOnlyList<string> WindowsArguments(string scriptPath, VisitAnswers answers, bool redact, bool noElevate, string reportRoot)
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
            "-Technician", answers.Technician,
            "-ReportRoot", reportRoot
        };
        if (noElevate)
        {
            args.Add("-NoElevate");
        }
        if (redact)
        {
            args.Add("-Redact");
        }
        return args;
    }

    public static CollectResult Interpret(int exitCode, string output, Func<string, string> requireInside, Func<string, bool> exists)
    {
        if (exitCode == 2)
        {
            return new CollectResult { Ok = false, Code = 2, Message = Intake.StoppedBeforeReport, Output = output };
        }
        var reported = ReadReportJson(output);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(reported))
        {
            var tail = Tail(output);
            var message = exitCode == 0
                ? "The collection script finished without a REPORT_JSON line. No report was used."
                : "The collection script stopped before it wrote a report. Nothing from off the stick was used.";
            if (tail.Length > 0)
            {
                message += "\n" + tail;
            }
            return new CollectResult { Ok = false, Code = exitCode == 0 ? 1 : exitCode, Message = message, Output = output };
        }
        string full;
        try
        {
            full = requireInside(reported);
        }
        catch (InvalidOperationException)
        {
            return new CollectResult
            {
                Ok = false,
                Code = 1,
                Message = "The collection script named a report outside the USB stick. That file was not used.\n" + Tail(output),
                Output = output
            };
        }
        if (!exists(full))
        {
            return new CollectResult
            {
                Ok = false,
                Code = 1,
                Message = "The collection script named a report that is not on the stick.\n" + Tail(output),
                Output = output
            };
        }
        return new CollectResult { Ok = true, JsonPath = full, Output = output };
    }

    public static string? ReadReportJson(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return null;
        }
        string? found = null;
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim().TrimEnd('\r');
            const string prefix = "REPORT_JSON=";
            if (line.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                found = line[prefix.Length..].Trim().Trim('"');
            }
        }
        return string.IsNullOrWhiteSpace(found) ? null : found;
    }

    public static string Tail(string? text, int lines = 12)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return "";
        }
        var kept = text.Split('\n').Select(line => line.TrimEnd('\r')).Where(line => line.Trim().Length > 0).ToList();
        if (kept.Count <= lines)
        {
            return string.Join('\n', kept);
        }
        return string.Join('\n', kept.Skip(kept.Count - lines));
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
        bool elevate,
        Action<string>? say,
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

        var windows = OperatingSystem.IsWindows();
        if (windows && !elevate)
        {
            say?.Invoke(ScriptPlans.NeedsAdminNote);
        }

        var start = new ProcessStartInfo
        {
            WorkingDirectory = scriptDir,
            UseShellExecute = false
        };
        if (windows)
        {
            // The script relaunches itself with RunAs unless -NoElevate is set, then waits and returns that exit code.
            // A 32-bit process starts the 64-bit host via SysNative so the script is not looking at the 32-bit registry.
            start.FileName = ScriptPlans.Powershell64(
                Environment.GetEnvironmentVariable("WINDIR"),
                Environment.Is64BitOperatingSystem,
                Environment.Is64BitProcess);
            foreach (var arg in ScriptPlans.WindowsArguments(script, answers, redact, noElevate: !elevate, scriptDir))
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

        ProcessResult result;
        try
        {
            result = await processes.RunAsync(start, cancellationToken);
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return Fail(1, "The collection script could not be started. " + ex.Message);
        }

        var combined = result.Stdout + "\n" + result.Stderr;
        if (!string.IsNullOrWhiteSpace(combined))
        {
            try
            {
                store.WriteText(Path.Combine("cache", "collect-last.log"), combined);
            }
            catch (InvalidOperationException)
            {
                // The visit log is best-effort. A refusal to leave the stick is already the rule.
            }
        }

        return ScriptPlans.Interpret(result.ExitCode, combined, path => store.Full(path), File.Exists);
    }

    private static CollectResult Fail(int code, string message) =>
        new() { Ok = false, Code = code, Message = message };
}
