# Folsom Cyber Shield version check

This program runs from the USB stick. It reads one computer and checks the operating system and the apps it knows against three public feeds:

- the CISA known exploited vulnerabilities list
- the NVD CVE API (version 2.0), matched by CPE
- endoflife.date, for end of support

It does not change settings, install software, start services, or write the registry. It does not send a username, computer name, IP address, serial number, or anything about the client. The only things that can leave the machine are product names and versions, and only when a live lookup is turned on. It does not call any AI service. It is not a full vulnerability scan. Every report says that.

The check is one run, then it exits. It does not stay running, and it does not send email.

## Why it uses the collection scripts

The Windows and Mac scripts in this repository already collect the read-only assessment and write the JSON report. They are tested for that. This program does not collect the PC or Mac a second way, because a second copy of those checks would drift and could not be proven here. After the authorization answer is Y, it starts the matching script with the answers filled in and with the script's network still off, then reads the JSON the script wrote on the stick. If you already have a JSON report, pass `--report` and it skips the script.

The script still writes its own assessment under `Windows/Reports` or `Mac/Reports`. That is how those scripts work. The vulnerability report you keep is the one at the stick root, under `Reports/`. If the script's JSON is not on the stick, this program will not use it.

## USB layout

The stick is exFAT. The program finds the stick root as the parent of its own folder.

```text
USB/
  nvd-key.txt          optional, see below
  Windows/
    fcs-vulncheck.exe
    Invoke-FCSAssessment.ps1
  Mac/
    fcs-vulncheck-osx-arm64
    fcs-vulncheck-osx-x64
    fcs-assessment.sh
  Reports/             vulnerability reports, shared
  cache/               created on first live lookup
```

Copy the scripts from `checks/windows` and `checks/mac` next to the programs. Do not put `nvd-key.txt` in git. A build does not package it.

## Questions it asks

Same as the collection scripts. Date and time are filled in. Press Enter on the technician question for Nick Ulrich.

1. Client or company name
2. Contact person
3. Contact phone or email (optional)
4. Device label (`PC-1`, `Laptop-1`, `Mac-1`)
5. Who uses the device
6. Location: `home`, `home office`, or `office`
7. Signed authorization on file? `Y` or `N`. **N stops before any check and does not write a report.**
8. The client's main concern
9. Technician

You can pass the same answers on the command line with `--noninteractive` so a repeat visit does not retype them. `--authorized N` still stops immediately.

## Windows

This program is a .NET 10 single-file program. SmartScreen will say the publisher is unknown, because the file is not signed with a paid certificate. Choose **More info**, then **Run anyway**.

It asks the visit questions first. On a required question, a blank Enter asks again. A second blank Enter in a row stops with `Stopped, no report written.` A wrong answer (not a blank) asks again and shows the hint. It does not count as one of the blanks.

It then asks `Run with admin rights for a full check? (Y/n)`. Enter or Y starts 64-bit Windows PowerShell (`System32`, or `SysNative` if this program is 32-bit) and does not pass `-NoElevate`. The collection script then opens the administrator window itself, waits, and returns that window's exit code. N passes `-NoElevate` and says that BitLocker, Secure Boot, TPM, and sign-in history need an administrator. The answers are passed as parameters, including `-Authorized Y`, and `-ReportRoot` is the `Windows` folder (for example `D:\Folsom Cyber Shield\Windows`). Paths with spaces are quoted. It does not pass `-NoNetwork`. The script already keeps network queries off, and `-NoNetwork:$true` cannot be bound by `powershell.exe -File`.

Exit 0 means a report was written. The last line is `REPORT_JSON=<full path>`, and that is the only collection file this program reads. Exit 2 means the script stopped and no report was written. This program says `Stopped, no report written.` and does not treat that as a crash. The script's output is saved on the stick as `cache\collect-last.log`.

When you start it by double-click, it waits with `Press Enter to close` after the report path or the error. `--noninteractive` skips that wait. `--no-elevate` skips the administrator window.

```text
Windows\fcs-vulncheck.exe
```

Or, if you already have a collection JSON:

```text
fcs-vulncheck.exe --report D:\some\FCS-Report_PC-1.json
```

A redacted copy, which leaves out the client header and is stored under `Reports\redacted\<date>\`:

```text
fcs-vulncheck.exe --redact
```

## Mac

On the stick, in Terminal:

```text
chmod +x fcs-vulncheck-osx-arm64
```

Use `fcs-vulncheck-osx-x64` on an Intel Mac. If Gatekeeper blocks it, go to **System Settings > Privacy & Security > Open Anyway**. Right-click > Open no longer works on macOS 15+. Or clear the quarantine flag:

```text
xattr -d com.apple.quarantine fcs-vulncheck-osx-arm64
```

The Mac binaries are ad-hoc signed (`codesign -s -`) so the system will at least accept the signature format. They are not signed with an Apple Developer ID.

## NVD API key

Without a key, NVD allows 5 requests every 30 seconds. With a key, 50. The program waits and backs off when NVD says to slow down. It tells you when it is running without a key.

It looks for the key in this order:

1. The `NVD_API_KEY` environment variable
2. `nvd-key.txt` at the USB root
3. `nvd-key.txt` in the same folder as the program

The file is one line. Blank lines and lines starting with `#` are ignored. The key is never printed, never written into a report, and never put in the cache file name.

Windows, for new command windows after you set it:

```text
setx NVD_API_KEY "<key>"
```

Close that window and open a new one before you run the check. `setx` does not change the window you are already in.

Mac, for new Terminal windows, add this line to `~/.zprofile`:

```text
export NVD_API_KEY="<key>"
```

The simpler choice on either system is to copy `nvd-key.txt` to the root of the stick and not put the key in a profile. Do not commit that file.

## What the report contains

For each device it writes Markdown, HTML, CSV, and JSON:

```text
Reports/<ClientName>/<yyyy-MM-dd>/FCS-Vuln_<DeviceLabel>_<yyyy-MM-dd>_<HHmm>.*
```

The findings table columns are: Finding, Device, Software/Setting and version, CVE(s) or `verify`, In CISA KEV? (yes/no/verify), Severity, Why it matters, Recommended fix (plain English), Client approved (Y/N). The last column is left blank for the client to mark.

Configuration items from the collection report are included: BitLocker off, firewall off, SMBv1, Remote Desktop, remote-access tools, FileVault, screen lock, and the others those scripts already flag. A version or CPE that is not certain is marked `verify` and is not sent to NVD. Office and Java are `verify` on purpose, because their version numbers do not map cleanly to one CPE.

If `Reports/<ClientName>/` already has an earlier report for the same device label, the top of the new report has three groups: **Fixed** (it was in the last report and is gone), **Still open** (with how long, from the first visit it showed up and stayed), and **New**. A row matches on device label + software/setting + CVE.

The same section compares accounts when both reports have an account list. An account matches on device label + SID, or on the name if there is no SID, or on the uid if there is no name. It lists **Added**, **Removed**, and **Changed** (enabled, admin, password never expires, password required, and the verdict). A profile that is newly orphan or temporary is listed too. An older report with no account list is left alone; those accounts are not all marked new.

Accounts marked `Worth a look`, end-of-life software from the collection (.NET through 9, old Visual C++ redistributables, and old Python), a missing password manager, and no evident backup are rows in the findings table. Their CVE and CISA KEV columns are `n/a`. Sign-in IP addresses are not copied into that table.

`--redact` drops the whole header except the device label and the date, and it also strips usernames, the computer name, serials, and IP addresses from the text. The file goes to `Reports/redacted/<date>/`, so the client name is not in the path. Redacted runs compare only against earlier redacted reports.

## Offline comparison

On your own PC, with the stick plugged in or the `Reports` folder copied off it:

```text
fcs-vulncheck compare --client-folder "E:\Reports\Hale-Family-Workshop"
```

That rebuilds Fixed / Still open / New from the saved JSON. It does not use the network. Add `--label PC-1` to limit it to one device. Add `--output comparison.md` to write the text inside that same folder. A path outside the folder is refused.

## Cache

Live lookups are stored on the stick under `cache/`. The CISA list is kept for the UTC day. NVD and endoflife.date results are kept for 24 hours per product. `--offline` uses the cache only and marks anything missing as `verify`. `--fixtures <folder>` is for tests and uses recorded feeds with no network.

## Sample

`samples/Hale-Family-Workshop/2026-12-11/` is a findings report built from `checks/samples` and the recorded feeds in `fixtures/`. The names are the made-up Hale Family Workshop sample, not a real client. `samples/redacted/` is the same visit with the header removed. The October and November JSON files under the client folder are earlier visits so the December report can show what changed.

## Tests

From the repository:

```text
dotnet test checks/vulncheck/FolsomCyberShield.VulnCheck.sln -c Release
```

The tests use the recorded feeds. They do not call NVD, CISA, or endoflife.date.

## Build

The program targets .NET 10. GitHub Actions workflow `vulncheck` builds `win-x64` on Linux and `osx-arm64` plus `osx-x64` on a macOS runner, ad-hoc signs the Mac binaries, and uploads them with SHA256 sums. Download the `fcs-vulncheck-usb` artifact from the workflow run. A universal Mac binary is not used: a .NET single-file build does not combine cleanly with `lipo`, so the stick carries both Mac binaries.
