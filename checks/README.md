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
- Antivirus (Defender and Security Center), real-time protection, and signature age.
- Firewall profiles, BitLocker per drive, local administrators, and screen lock.
- Remote-access tools (AnyDesk, TeamViewer, ScreenConnect or ConnectWise, Splashtop, RustDesk, LogMeIn, VNC, Chrome Remote Desktop).
- SMBv1, Remote Desktop and Network Level Authentication, Secure Boot, TPM.
- Startup programs: Run keys, the Startup folders, and scheduled tasks that run at sign-in. Listed only.

Mac (`checks/mac/fcs-assessment.sh`), on the Mac's own bash or zsh. Nothing is installed.

- macOS version and hardware from `system_profiler`.
- Pending Apple updates with `softwareupdate -l` (list only, and only if you allow network).
- FileVault, the firewall and stealth mode, Gatekeeper, and System Integrity Protection.
- Screen lock, administrator accounts, and installed apps with the same product flags as Windows.
- Remote-access tools, login items, LaunchAgents, and LaunchDaemons. Listed only. They are not loaded or unloaded.
- Sharing: Screen Sharing, File Sharing, Remote Login (SSH), Remote Management, Internet Sharing, Bluetooth Sharing, and AirDrop when that setting can be read.

BitLocker, and sometimes a fuller Defender read, need an administrator PowerShell window. The script does not ask for a password. If it cannot read something, it records `needs admin` or the error and continues. A failed check is never fatal.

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

The answers are the header of the `.txt` and the `.json`. A `.log` of every check, including errors, is written with them.

## Where the report is saved

Next to the script, which is the USB drive if that is where you run it:

`Reports/<ClientName>/<yyyy-MM-dd>/FCS-Report_<DeviceLabel>_<yyyy-MM-dd>_<HHmm>.txt`

plus the same base name with `.json` and `.log`.

The client folder name is a safe spelling of the client name: spaces become hyphens, and characters that could change the path (`/`, `\`, `..`, and similar) are removed. Example: `Hale Family` becomes `Reports/Hale-Family/2026-12-11/`. The file name uses the device label, not the client name, so `PC-1` and `Laptop-1` are not mixed up.

If the folder next to the script cannot be written, the same `Reports/...` path is created on the current user's Desktop instead. The script says so on screen and in the report.

`-Redact` / `--redact` removes the client name, contact, phone or email, who uses the device, location, authorization answer, concern, and technician. It also replaces computer names, account names, serial numbers, MAC and IP addresses, profile paths, and email addresses with placeholders (`USER1`, `PC1`, `CLIENT1`, and so on). The device label and the date stay. The redacted files are not stored under the client folder. They go in a neutral folder so the path does not contain the client name:

`Reports/redacted/<yyyy-MM-dd>/FCS-Report_<DeviceLabel>_<yyyy-MM-dd>_<HHmm>.txt`

`WORKGROUP` is left as-is. It is not a private domain name. Use a label like `PC-1`, not the person's name, if you want that name removed.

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
eaad1e53a7257b04fa37275b022d6393334f60c9728934fe3c71baf2f94d8818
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
powershell -ExecutionPolicy Bypass -File .\Invoke-FCSAssessment.ps1 -NoNetwork:$false
```

### Mac

Hash:

```bash
shasum -a 256 fcs-assessment.sh
```

The SHA256 value must be:

```text
f25abc5b0026afc99f40e0c7a194ab0a4abf0083365eafe12fd7429fbd636e38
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
