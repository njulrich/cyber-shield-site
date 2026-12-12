# Folsom Cyber Shield assessments

These scripts read a computer and write a report. They do not change settings, install software, start or stop services, or send the report anywhere.

Run them only after the client has signed an authorization. If the answer to that question is no, the script stops before it reads the computer and does not write a report.

Each device is its own run and its own report. Tomorrow's visit has a Windows PC, a laptop (Windows or Mac), a Mac, and an iPad. Use the Windows script or the Mac script for the laptop, with its own device label such as `Laptop-1`. There is no iPad script. The iPad is a manual checklist on the business side.

The scripts are not part of the public website. See "GitHub Pages" below.

## What a run collects

Windows (`checks/windows/Invoke-FCSAssessment.ps1`), on Windows PowerShell 5.1 or PowerShell 7, with or without administrator rights:

- Windows edition, version, build, and whether that release is still in support. The dates are a table copied on 2026-12-11. It goes stale and has to be updated in the script. It does not check Extended Security Updates enrollment.
- Pending Windows updates, as a list only. By default this is a local list and may be empty. Nothing is downloaded or installed, and the Windows Update service is not started.
- Installed programs and versions from the uninstall registry, plus an optional `winget list`.
- A flag when Java, Adobe Reader or Acrobat, Chrome, Edge, Firefox, Microsoft 365 or Office, Zoom, or 7-Zip is installed.
- Password managers (Proton Pass, Bitwarden, 1Password, LastPass, Dashlane, Keeper, KeePass, KeePassXC, NordPass, RoboForm, Enpass). A finding if none is found.
- Backup: File History, OneDrive folder backup, Windows Backup, common backup programs, and System Restore when an administrator window can read it. A finding if no backup is evident. Zero restore points is reported as `no restore points` and is its own finding.
- End-of-life software from a table copied on 2026-12-11. .NET dates follow [Microsoft's .NET support policy](https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core): .NET 9 ended 2026-11-10, .NET 8 ended 2026-11-10, .NET 7 ended 2024-05-14, and .NET 6 ended 2024-11-12. .NET Framework 4.8 and Visual C++ 2015-2022 are not flagged. .NET Targeting Packs, SDK reference packs, the ASP.NET Diagnostic Pack, and the .NET Host / FX Resolver are developer reference files and are not counted. Only the Runtime, Desktop Runtime, and ASP.NET Core Runtime are. Findings use one line for every out-of-support runtime, and the software section lists the items. Chrome, Edge, and Zoom stay in the software section and are not findings unless a version check marks them outdated.
- Antivirus (Defender and Security Center), real-time protection, and signature age.
- Firewall profiles. A default inbound action of NotConfigured is shown as `Block (default)`. BitLocker per drive, local administrators (matched by SID and by name, including `MicrosoftAccount\name@...`, with enabled and RID filled in), and screen lock. Screen lock counts as configured when `InactivityTimeoutSecs` is 1 to 900 seconds, or the screensaver is on with a password and a timeout of 1 to 900 seconds, or Windows will lock on wake and a display timeout is set.
- Remote-access tools (AnyDesk, TeamViewer, ScreenConnect or ConnectWise, Splashtop, RustDesk, LogMeIn, VNC, Chrome Remote Desktop).
- SMBv1, Remote Desktop and Network Level Authentication, Secure Boot, TPM.
- Startup programs: Run keys, the Startup folders, and scheduled tasks that run at sign-in. Listed only. `desktop.ini` in a Startup folder is skipped.
- Accounts and sign-ins. Every local account is listed with a verdict of `Looks normal` or `Worth a look`, and a `reasons` list in plain words (for example `Admin account other than the main user`, `Enabled but unused for 143 days`, `Created 3 days ago`, `12 failed sign-ins on 2026-12-09`, `Remote Desktop sign-in from another computer`). The same rules fill the per-account reasons and the Findings list. The wording stays neutral. Administrator membership is matched by SID, so a Microsoft account listed as `MicrosoftAccount\...` or `COMPUTER\name` still lines up with the local user. Last use is the latest of LastLogon, the profile's last use, a loaded profile, and the last successful sign-in for that SID. The signed-in user is never called unused. `Password never expires` is a reason only for an enabled local administrator who is not the person using the PC. It is not a reason for a Microsoft account. Sign-in history (the last 30 days of the Security log) is printed in the report, or `none in last 30 days` when the log was readable and empty. Without an administrator window that part is marked needs admin, and a failed read is written in the log. Service profiles and well-known system SIDs are skipped. Real `C:\Users` profiles are listed, including orphans. A scheduled task whose SID has no current account is `task for a removed account`.
- Device history: the original Windows install date, earlier in-place upgrade dates from `HKLM\SYSTEM\Setup\Source OS*`, and earlier computer or user names from scheduled-task principals, task authors, and System event 6011 when that log can be read. A finding asks the technician to confirm an earlier name or account with the client.
- Scheduled task review: every task outside `\Microsoft\Windows\`, with a verdict of `Looks normal` or `Worth a look`. The program path is taken out of quotes, split from its arguments, and `%environment%` names are expanded (including the 64-bit Program Files names when 32-bit PowerShell would point `%ProgramFiles%` at the x86 folder). A bare name is looked up in System32 and on PATH. A COM handler action (a ClassId and no program) is not "missing." A task is for a removed account only when its SID or its Run As name matches neither a local account nor a Microsoft account. A blank Run As is not a removed account. `NT AUTHORITY`, `BUILTIN`, and `NT SERVICE` are not earlier computers, and the current computer and current accounts are not earlier users. Last run `1999-11-30` is printed as `never`. Common result codes are shown in hex with a short meaning (`0x80070002` file not found, `0x41303` never run, `0x41325` queued). A valid Authenticode signature from any publisher, including HP Inc., is `Looks normal` unless another reason remains. A signed updater from Google, Microsoft, Brave, Adobe, Zoom, or Dell is labeled `updater - keep`. Findings has one summary line and a count. The task section keeps the detail. A removed-account task is not also listed a second time.
- Crypto wallets: installed wallet apps and browser extensions (name and version from `manifest.json` only). Files such as `wallet.dat` are matched by name in Desktop, Documents, Downloads, and OneDrive, two levels deep. Those files are not opened or copied. A redacted copy shows only the count and a `WALLETFILE` placeholder.
- A "Please confirm with the client" checklist of every enabled account, every earlier computer or user, and every task that is worth a look. The same rows are `confirmations` in the JSON.
- Security settings in `hardening.items`. Each item has `id`, `name`, `value`, `expected`, `status` (`Good`, `Worth a look`, or `Unknown`), and `why`. System Integrity Protection and Gatekeeper are Mac checks and are not printed on Windows. A registry value that is simply not set is reported as the Windows default, not as Unknown: PowerShell script block logging and module logging default to off (`Worth a look`), AutoRun defaults to allowing some drives (`Worth a look`), and SmartScreen defaults to on (`Good`) after the policy, Explorer, and app-and-browser values are all absent. The Guest account uses `Get-LocalUser`. Unknown is kept for a real read error. Only a short list is copied into Findings: UAC off, Defender tamper protection off, and LSA RunAsPPL off, plus the logging and AutoRun defaults when they are off. SMBv1 and Remote Desktop without NLA stay in the existing findings and are not repeated.
- Browser extensions in `browserExtensions.extensions`. Profiles are `Default` and `Profile N`. Guest profiles are skipped. Preferences and Secure Preferences are read, and if those cannot be parsed the extension folder `manifest.json` files are read directly. Each row has `browser`, `profile`, `id`, `name`, `version`, `enabled`, `fromStore`, `installType` (`normal`, `policy`, `sideloaded`, or `dev`), `permissions`, `hostPermissions`, `risk` (`Low`, `Worth a look`, or `High`), `reasons`, and `walletExtension`. Findings has one summary line for the high and worth-a-look counts. A check that errors says `Could not be checked (error)` and does not say `none found`.
- An optional malware scan, off unless you pass `-MalwareScan` or `--malware-scan`. It runs Loki-RS from the USB `Tools` folder if that file is already there. It does not download the scanner. See `checks/Tools/README.md`. Results are `malwareScan`: `ran`, `tool`, `toolVersion`, `rulesVersion`, `scannedPaths`, `durationSec`, `hits` (`path`, `rule`, `score`, `level`), and `error`.

Mac (`checks/mac/fcs-assessment.sh`), on the Mac's own bash or zsh. Nothing is installed.

- macOS version and hardware from `system_profiler`.
- Pending Apple updates with `softwareupdate -l` (list only, and only if you allow network).
- FileVault, the firewall and stealth mode, Gatekeeper, and System Integrity Protection.
- Screen lock, administrator accounts, and installed apps with the same product flags as Windows.
- Password managers in `/Applications`, and Time Machine (`tmutil` status, destination, and latest backup only).
- Accounts and sign-ins for accounts with UID 500 or higher, plus the guest setting. Each account has the same `verdict` and `reasons` fields as Windows.
- Device history from `/var/db/.AppleSetupDone`, `system_profiler SPInstallHistoryDataType`, and `scutil --get ComputerName` / `LocalHostName`.
- LaunchAgents and LaunchDaemons in `/Library` and the user Library (not `/System`), with `codesign -dv` read only.
- Crypto wallets by app name and extension id. Secret files are matched by name only and are not opened.
- Remote-access tools, login items, LaunchAgents, and LaunchDaemons. Listed only. They are not loaded or unloaded.
- Sharing: Screen Sharing, File Sharing, Remote Login (SSH), Remote Management, Internet Sharing, Bluetooth Sharing, and AirDrop when that setting can be read.

BitLocker, Secure Boot, TPM, and sign-in history need an administrator PowerShell window. The script asks the intake questions first, then elevates. An interactive window that is not already elevated asks `Restart as administrator? (Y/N)`. Yes opens the same script with `powershell.exe -Verb RunAs`, waits, and returns that window's exit code. A caller that passes `-NonInteractive` and is not elevated does the same relaunch without asking, so `fcs-vulncheck.exe` gets the elevated report. `-NoElevate` stays in the current window. If User Account Control is cancelled, an interactive run says so and continues; a non-interactive run stops and does not write a report. The relaunch quotes paths that contain spaces and forwards every answer plus `-ReportRoot` when that folder was set.

Per-user checks (browser extensions, wallets, the user's Run keys, the Startup folder, OneDrive backup, File History, and user tasks) use the person signed in at the keyboard, not the account typed into User Account Control. The header records `User signed in` and `Elevated as`. On a Mac started with sudo, those checks use `SUDO_USER` and that user's home, not root. Sudo is not used to change settings.

A 32-bit PowerShell window on 64-bit Windows relaunches `%WINDIR%\SysNative\WindowsPowerShell\v1.0\powershell.exe` and waits. If that host cannot be started, the script stops and tells you to open the 64-bit Windows PowerShell. It does not continue under the 32-bit registry view.

Checks that cannot be read are `needs admin` and do not become a finding that the feature is off or missing. A failed check is never fatal.

### Caller contract

`fcs-vulncheck.exe` can start the Windows script. The contract is:

- Pass the intake answers as parameters (`-ClientName`, `-ContactPerson`, `-ContactInfo`, `-DeviceLabel`, `-DeviceUser`, `-Location`, `-Authorized`, `-Concern`, `-Technician`). `-Authorized Y` is required or the script stops before any check.
- `-ReportRoot` sets the folder that contains `Reports\...`. Example: `-ReportRoot "D:\Folsom Cyber Shield\Windows"`. Paths with spaces are quoted when the script relaunches itself.
- `-NoElevate` runs in the current window even when it is not an administrator.
- Without `-NoElevate`, a window that is not elevated relaunches itself elevated, waits, and exits with the elevated window's code. The first window does not also write a report.
- `-NonInteractive` does not ask questions. Combined with a missing required answer, it exits 2. Combined with a complete answer set and a window that is not elevated, it relaunches elevated and waits.
- Exit 0: a report was written. The last stdout line is `REPORT_JSON=<full path to the .json file>`.
- Exit 2: stopped, and no report was written. That covers authorization N, two blank answers in a row, a non-Windows host, a 64-bit relaunch that could not start, and a non-interactive elevation that User Account Control refused.
- The parent returns the child's exit code after an elevated or 64-bit relaunch.
- Network queries stay off unless you pass `-AllowNetwork`. `-NoNetwork` still works from `powershell -File` and accepts `true`, `false`, `$true`, `$false`, `1`, or `0`. The relaunch writes `-NoNetwork true` or `-NoNetwork false` as a separate word. It does not write `-NoNetwork:$true`, which `-File` cannot bind.

## What it does not do

It does not change settings, write the registry, install or remove software, start or stop services, create scheduled tasks, turn the firewall or BitLocker or Defender on or off, or run a Defender scan. The only files it creates are the report next to the script (or on the Desktop if that folder cannot be written).

Network is off by default. Nothing in the report is uploaded. The only optional network use is a list query: Windows Update and `winget list` on Windows, or `softwareupdate -l` on a Mac. Those still do not install anything.

## Questions it asks first

You can type these, or pass them as parameters so a test does not have to type. Date and time are filled in automatically.

1. Client or company name
2. Contact person
3. Contact phone or email (optional)
4. Device label, for example `PC-1`, `Laptop-1`, or `Mac-1`
5. Who uses this device
6. Location: `home`, `home office`, or `office`
7. Signed authorization on file? `Y` or `N`. **N stops the script before any check.**
8. The client's main concern
9. Technician name. Press Enter for `Nick Ulrich`.

On a required question, a blank Enter asks again. A second blank Enter in a row stops with `Stopped, no report written.` and does not write a report. An answer that is not blank but is not valid (for example `hom` for the location) shows the hint and asks again. That does not count toward the two blanks. The optional phone or email, and the technician name, still accept one Enter to skip or to keep the default. The same rule is in the Mac script.

The answers are the header of the `.txt` and the `.json`, with `User signed in` and `Elevated as`. A `.log` of every check, including errors, is written with them.

## Where the report is saved

Next to the script, which is the USB drive if that is where you run it:

`Reports/<ClientName>/<yyyy-MM-dd>/FCS-Report_<DeviceLabel>_<yyyy-MM-dd>_<HHmm>.txt`

plus the same base name with `.json` and `.log`.

The client folder name is a safe spelling of the client name: spaces become hyphens, and characters that could change the path (`/`, `\`, `..`, and similar) are removed. Example: `Hale Family` becomes `Reports/Hale-Family/2026-12-11/`. The file name uses the device label, not the client name, so `PC-1` and `Laptop-1` are not mixed up.

If the folder next to the script cannot be written, the same `Reports/...` path is created on the current user's Desktop instead. The script says so on screen and in the report.

`-Redact` / `--redact` removes the client name, contact, phone or email, who uses the device, location, authorization answer, concern, and technician from the header. It also replaces the computer name, serial numbers, MAC addresses, and IP addresses with placeholders (`PC1`, `SERIAL1`, `MAC1`, `IP1`, and so on). Local account names stay, so the technician can match the account table. Sign-in source addresses are still replaced, and another computer's name in a sign-in becomes `WORKSTATION1`. The device label and the date stay. The redacted files are not stored under the client folder. They go in a neutral folder so the path does not contain the client name:

`Reports/redacted/<yyyy-MM-dd>/FCS-Report_<DeviceLabel>_<yyyy-MM-dd>_<HHmm>.txt`

`WORKGROUP` is left as-is. It is not a private domain name. Use a label like `PC-1`, not the person's name, if you want that name removed.

## Account fields in the JSON

Windows and Mac use the same account object so a later visit can be compared with this one. Each item in `accounts.Accounts` has:

`name`, `enabled`, `admin`, `sid`, `rid`, `uid`, `created`, `lastLogon`, `passwordLastSet`, `passwordNeverExpires`, `passwordExpires`, `passwordRequired`, `accountKind` (`local` or `microsoft`), `builtInAdministrator`, `guest`, `verdict` (`Looks normal` or `Worth a look`), `reasons` (a list of plain strings; empty when the verdict is `Looks normal`).

`accounts.Profiles` has `path`, `sid`, `lastUseTime`, `special`, `loaded`, `accountName`, `orphan`, `temporary`.

`accounts.SignIns` has `readable`, `windowDays` (30), `successful`, `failed`, and `changes`. A successful row has `account`, `sid`, `count`, `first`, `last`, `logonTypes`, and `sources` (`logonType`, `ip`, `workstation`, `count`). A failed row has `account`, `sid`, `count`, and `sources` (`ip`, `workstation`, `count`, `day`). A change row has `eventId`, `time`, `account`, and `detail`. On a Mac, fields that do not apply are null, and `uid` is the account id. `created` is filled only when the script actually saw the account get created. It is not the profile folder's date.

Added objects, same names on Windows and Mac:

- `deviceHistory`: `installDate`, `earlierInstallDates`, `earlierComputers` (`name`, `source`), `earlierUsers` (`name`, `source`), `currentComputer`
- `scheduledTasks.Tasks[]`: `name`, `path`, `state`, `author`, `runAs`, `sid`, `actions` (`exe`, `arguments`), `triggers`, `lastRun`, `lastResult`, `signatureStatus`, `signer`, `verdict`, `reasons`, `label` (`updater - keep` or empty)
- `confirmations[]`: `type` (`account`, `earlierComputer`, `earlierUser`, or `task`), `name`, `detail`
- `cryptoWallets`: `apps` (`name`, `version`, `source`), `extensions` (`browser`, `profile`, `id`, `name`, `version`), `secretFiles` (`path`, `name`, `kind`), `secretFileCount`, `filesOpened` (always false), `clipboardNote`, `clipboardFlags` (`name`, `location`, `reason`)

## How to run it tomorrow

Copy the script onto the USB stick from this repository. Do not run a copy until the hash matches. On the client, open PowerShell or Terminal in the folder that contains the script (the USB folder) and run the hash command, then the script.

### Windows PC

Hash, in PowerShell:

```powershell
Get-FileHash -Algorithm SHA256 .\Invoke-FCSAssessment.ps1
```

Or in Command Prompt:

```text
certutil -hashfile Invoke-FCSAssessment.ps1 SHA256
```

The SHA256 value must be:

```text
0df9c546252403bfe64387169c3b0047459b7c6c4af0c0fdc67966a23d3bd9dc
```

That is the `windows/Invoke-FCSAssessment.ps1` line in `checks/SHA256SUMS`. If it does not match, do not run the file.

Then:

```powershell
powershell -ExecutionPolicy Bypass -File .\Invoke-FCSAssessment.ps1
```

Answer the questions. For this PC, use the device label `PC-1`. If the laptop is also Windows, run the same command again and use `Laptop-1`.

A redacted copy, still read-only, network still off:

```powershell
powershell -ExecutionPolicy Bypass -File .\Invoke-FCSAssessment.ps1 -Redact
```

A live Windows Update list and `winget list` (still no install, and the report is still not uploaded):

```powershell
powershell -ExecutionPolicy Bypass -File .\Invoke-FCSAssessment.ps1 -AllowNetwork
```

### Mac

Hash:

```bash
shasum -a 256 fcs-assessment.sh
```

The SHA256 value must be:

```text
47474e978687260a1353bd30f85c1b1f66f3530476130bb33359e3bfb227ffb3
```

That is the `mac/fcs-assessment.sh` line in `checks/SHA256SUMS`.

Then either of these. Both work on a stock Mac:

```bash
bash fcs-assessment.sh
```

```bash
zsh fcs-assessment.sh
```

Use the device label `Mac-1`. If the laptop is a Mac, run it again with `Laptop-1`.

Redacted, or with a list of Apple updates:

```bash
bash fcs-assessment.sh --redact
bash fcs-assessment.sh --allow-network
```

### Getting the file onto the USB

On your own computer, save these files from this repository (this branch until it is merged, then `main`):

- `checks/windows/Invoke-FCSAssessment.ps1`
- `checks/mac/fcs-assessment.sh`
- `checks/SHA256SUMS`

Put them on the USB stick. On the client, check the hash in the folder you will run from, then run the command above. Do not pipe a download straight into PowerShell or bash.

After this is merged, download from `main` and check the hash again. The hash changes if the script changes.

## Samples

`checks/samples/` has fake reports, marked SAMPLE, for a made-up Hale Family Workshop PC and Mac. `unredacted/` shows the full header. `redacted/` shows the same visit with client details removed. Those files are examples. They were not collected from a real machine. On a real run the redacted copy is stored in `Reports/redacted/`, not under the client name.

## Tests

Windows tests use Pester (PowerShell 7 is enough; Windows-only checks are not executed on Linux):

```bash
pwsh -NoProfile -Command "Import-Module Pester; Invoke-Pester -Path checks/tests/Invoke-FCSAssessment.Tests.ps1"
```

Mac tests:

```bash
bash checks/tests/test-fcs-assessment.sh
```

The tests check redaction, the header, the stop when authorization is N, the report folder, and that the scripts do not contain state-changing commands.

## GitHub Pages

`main` does not have a Pages workflow yet. The draft site in pull request #1 (branch `cursor/folsom-cyber-shield-draft-ed5c`) uploads the whole repository with `path: "."`. If that workflow is used as-is, `checks/` would be published on the website.

Before that workflow deploys, the Pages artifact must exclude `checks/`. Stage the site into a separate folder, leave `checks/` out of that folder, and upload the staged folder. For example, `rsync` the repo to a temp directory with `--exclude checks`, then set `actions/upload-pages-artifact` `path` to that directory. This change does not edit that workflow or that branch.
