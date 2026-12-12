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

    public static string QuotePowerShell(string text) => "'" + (text ?? "").Replace("'", "''") + "'";

    public static string QuoteCmd(string text) => "\"" + (text ?? "").Replace("\"", "\\\"") + "\"";

    public static string Powershell64(string? windir, bool is64BitOperatingSystem, bool is64BitProcess)
    {
        var root = string.IsNullOrWhiteSpace(windir) ? @"C:\Windows" : windir.TrimEnd('\\', '/');
        var folder = is64BitOperatingSystem && !is64BitProcess ? "SysNative" : "System32";
        return root + @"\System32\WindowsPowerShell\v1.0\powershell.exe".Replace("System32", folder, StringComparison.Ordinal);
    }

    public static IReadOnlyList<string> WindowsArguments(string scriptPath, VisitAnswers answers, bool redact, bool noElevate)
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

    public static string WindowsRunnerScript(string powershellPath, string scriptPath, VisitAnswers answers, bool redact, bool noElevate, string logPath)
    {
        var call = new StringBuilder();
        call.Append("& ").Append(QuotePowerShell(scriptPath));
        call.Append(" -NonInteractive");
        call.Append(" -ClientName ").Append(QuotePowerShell(answers.ClientName));
        call.Append(" -ContactPerson ").Append(QuotePowerShell(answers.ContactPerson));
        call.Append(" -ContactInfo ").Append(QuotePowerShell(answers.ContactInfo));
        call.Append(" -DeviceLabel ").Append(QuotePowerShell(answers.DeviceLabel));
        call.Append(" -DeviceUser ").Append(QuotePowerShell(answers.DeviceUser));
        call.Append(" -Location ").Append(QuotePowerShell(answers.Location));
        call.Append(" -Authorized 'Y'");
        call.Append(" -NoNetwork:$true");
        call.Append(" -Concern ").Append(QuotePowerShell(answers.Concern));
        call.Append(" -Technician ").Append(QuotePowerShell(answers.Technician));
        if (noElevate)
        {
            call.Append(" -NoElevate");
        }
        if (redact)
        {
            call.Append(" -Redact");
        }
        return "$ErrorActionPreference = 'Continue'\r\n" +
               "& " + QuotePowerShell(powershellPath) + " -NoProfile -ExecutionPolicy Bypass -Command " +
               QuotePowerShell(call + " *>&1 | Tee-Object -FilePath " + QuotePowerShell(logPath) + "; exit $LASTEXITCODE") +
               "\r\nexit $LASTEXITCODE\r\n";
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

        var started = DateTime.UtcNow.AddSeconds(-2);
        var windows = OperatingSystem.IsWindows();
        if (windows && !elevate)
        {
            say?.Invoke(ScriptPlans.NeedsAdminNote);
        }

        ProcessStartInfo start;
        string? logRelative = null;
        if (windows && elevate)
        {
            var powershell = ScriptPlans.Powershell64(
                Environment.GetEnvironmentVariable("WINDIR"),
                Environment.Is64BitOperatingSystem,
                Environment.Is64BitProcess);
            logRelative = Path.Combine("cache", "collect-last.log");
            var logFull = store.Full(logRelative);
            var runnerRelative = Path.Combine("cache", "collect-runner.ps1");
            store.WriteText(runnerRelative, ScriptPlans.WindowsRunnerScript(powershell, script, answers, redact, noElevate: false, logFull));
            start = new ProcessStartInfo
            {
                FileName = powershell,
                WorkingDirectory = scriptDir,
                UseShellExecute = true,
                Verb = "runas"
            };
            start.ArgumentList.Clear();
            start.Arguments = "-NoProfile -ExecutionPolicy Bypass -File " + ScriptPlans.QuoteCmd(store.Full(runnerRelative));
        }
        else if (windows)
        {
            start = new ProcessStartInfo
            {
                FileName = ScriptPlans.Powershell64(
                    Environment.GetEnvironmentVariable("WINDIR"),
                    Environment.Is64BitOperatingSystem,
                    Environment.Is64BitProcess),
                WorkingDirectory = scriptDir,
                UseShellExecute = false
            };
            foreach (var arg in ScriptPlans.WindowsArguments(script, answers, redact, noElevate: true))
            {
                start.ArgumentList.Add(arg);
            }
        }
        else
        {
            start = new ProcessStartInfo
            {
                FileName = File.Exists("/bin/bash") ? "/bin/bash" : "bash",
                WorkingDirectory = scriptDir,
                UseShellExecute = false
            };
            foreach (var arg in ScriptPlans.MacArguments(script, answers, redact))
            {
                start.ArgumentList.Add(arg);
            }
        }
        if (!start.UseShellExecute)
        {
            start.Environment.Remove("NVD_API_KEY");
        }

        ProcessResult result;
        try
        {
            result = await processes.RunAsync(start, cancellationToken);
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return Fail(1, "The administrator window was not opened. Continuing was not possible. " + ex.Message);
        }

        var combined = result.Stdout + "\n" + result.Stderr;
        if (logRelative is not null && store.Exists(logRelative))
        {
            combined = store.ReadText(logRelative) + "\n" + combined;
        }
        else if (!string.IsNullOrWhiteSpace(combined))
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

        var reported = ScriptPlans.ReadReportJson(combined);
        string? jsonPath = null;
        if (!string.IsNullOrWhiteSpace(reported))
        {
            try
            {
                jsonPath = store.Full(reported);
            }
            catch (InvalidOperationException)
            {
                return Fail(1, "The collection script named a report outside the USB stick. That file was not used.\n" + ScriptPlans.Tail(combined));
            }
        }
        jsonPath ??= NewestReport(store, scriptDir, answers, started);
        if (jsonPath is null || result.ExitCode != 0 && !File.Exists(jsonPath))
        {
            var tail = ScriptPlans.Tail(combined);
            var message = "The collection script stopped before it wrote a report. Nothing from off the stick was used.";
            if (tail.Length > 0)
            {
                message += "\n" + tail;
            }
            return new CollectResult { Ok = false, Code = result.ExitCode == 0 ? 1 : result.ExitCode, Message = message, Output = combined };
        }
        if (!File.Exists(jsonPath))
        {
            return Fail(1, "The collection script named a report that is not on the stick.\n" + ScriptPlans.Tail(combined));
        }
        return new CollectResult { Ok = true, JsonPath = jsonPath, Output = combined };
    }

    private static string? NewestReport(UsbStore store, string scriptDir, VisitAnswers answers, DateTime startedUtc)
    {
        var reports = Path.Combine(scriptDir, "Reports");
        if (!Directory.Exists(reports))
        {
            return null;
        }
        var prefix = "FCS-Report_" + answers.DeviceLabel + "_";
        var client = SafeNames.ClientFolder(answers.ClientName);
        var match = Directory.EnumerateFiles(reports, "FCS-Report_*.json", SearchOption.AllDirectories)
            .Select(path => new FileInfo(path))
            .Where(info => info.Name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            .Where(info => info.LastWriteTimeUtc >= startedUtc)
            .OrderByDescending(info => info.LastWriteTimeUtc)
            .ThenByDescending(info => client is not null && info.FullName.Contains(client, StringComparison.OrdinalIgnoreCase))
            .FirstOrDefault();
        if (match is null)
        {
            return null;
        }
        try
        {
            return store.Full(match.FullName);
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    private static CollectResult Fail(int code, string message) =>
        new() { Ok = false, Code = code, Message = message };
}
