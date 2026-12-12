# Folsom Cyber Shield Fix Assistant

A Windows program for a technician on a client visit, run from the USB stick we already use. The command-line check stays, with the same commands, and it still changes nothing on the PC. The new program reads the PC, walks through what it found, and writes a client PDF. The technician makes any change by hand. This version never changes a setting and never runs a fix command.

The stick stays as it is: `Windows\`, `Mac\`, `Reports\`, `cache\`, and optional `nvd-key.txt`. A new optional file, `gemini-key.txt`, is only for an AI suggestion and is never put in git.

## A visit

**1. Intake.** The screen asks for the client, the contact, the device label (`PC-1`), the location (`home`, `home office`, or `office`), and the concern, plus an optional phone or email, who uses the device, and the technician. Enter on the technician line still means Nick Ulrich. Signed authorization is required. No stops the visit with today's message and writes no report.

Run starts the existing Windows script the way the console program already does: authorization yes, save under the `Windows` folder, and let the script ask Windows for an administrator window so BitLocker, Secure Boot, TPM, and sign-in history can be read. Exit 0 means a report exists and the last line names the JSON file. Exit 2 means it stopped, and the screen stays on intake. Script notes still go to `Windows\Reports\`. The report we keep still goes to `Reports\` at the top of the stick.

**2. One issue at a time.** The list is the check's findings plus the vulnerability results, including holes CISA lists as already used in real attacks. Duplicates drop. Several holes in one product are one page. Order is known-exploited, then critical, high, medium, low, then anything we could not confirm. Each page has a plain explanation, why it matters, and Settings or PowerShell steps with Copy. Copy only fills the clipboard. Next and Back move through the list.

**3. The technician makes the change.** The steps are carried out by hand, then the visit returns to this page. The program does not click, type, or run those steps. A later Run fix button would be a separate approval: a confirm dialog with the exact command and the risk note, a log of what ran, and a re-check. BitLocker, firmware, deleting an account, and deleting a file would stay manual even then.

**4. Mark the outcome.** Each issue ends as Fixed, Skipped, or Needs follow-up. Follow-up takes a short note. Fixed appears only after a re-check says the issue is gone. "Confirm with the client" items, such as an earlier computer name, cannot be cleared that way, so Fixed stays off. Re-check runs only that one read. It uses the lists already on the stick and does not start another full visit.

**5. Reboot and resume.** After every action the program writes `session-<device label>.json` in that client's `Reports\` folder, so `PC-1` and `Laptop-1` stay separate. Paths are relative to the stick, so a new drive letter still works. Next launch, an unfinished session offers "Resume at issue N of M" and re-checks that issue first. The stick has to be plugged back in. The file holds the visit and does not hold an API key.

**6. Finish.** The PDF in that folder is also the monthly report: found, fixed this visit, still open, skipped, follow-up notes, next steps, dates, and technician. An earlier session or report for the same client and device supplies what is gone, still open, and new. The PDF sits beside today's Markdown, HTML, CSV, and JSON files. The program does not email it. AI wording stays off the PDF. A suggestion can sit in the session, labeled as an AI suggestion, for the technician to reread. It is never run.

## Suggested fixes

The default is a fix library in this repository, one reviewed entry per check: title, plain explanation, why it matters, steps, how to verify, reboot yes or no, and a risk note. You review the wording before it ships. Steps are Settings paths and vendor updates. A remote-access tool the client uses says to leave it and close it at the end of the visit. A malware hit says to look at the file with the client before deleting anything. The library has no exploit steps, no password dumping, and no instructions to turn security off.

Ask AI is for a missing entry or an odd case. The page shows the library text whenever an entry exists. A consent box for this visit comes first, and that answer is stored in the session. The program then shows the exact text it will send. That text is the check, the severity, and a generic fact such as "BitLocker is off on a drive," with names, usernames, computer names, serials, IP addresses, user-folder paths, and the client details removed. The key is read from `gemini-key.txt`. It is never committed and never logged. The log records that a request happened, which check, and the time. The answer is labeled an AI suggestion and is never run. A missing key or an offline PC explains itself, and the rest of the visit continues. Live vulnerability lookups stay as they are today. The AI question is the only new thing that leaves the machine, and only after consent and the preview.

## Window, file, Mac, and PDF

Use WPF on .NET 10. The visit is a page of text and a Next button, repeated. WPF lays that out cleanly and still builds as one self-contained program file, the same kind of publish the console program already uses. WinForms can draw the form and is a little less to learn, but long explanations become a cramped dialog. The program is `Windows\fcs-fix-assistant.exe`. The old `fcs-vulncheck.exe` still runs a check and exits. SmartScreen will warn, as it does today. `cache\fix-assistant.log` records the session, results, and AI requests, and it leaves out keys and the text that was sent. Mac visits stay in Terminal. There is no Mac window in this version. An iPad stays a paper checklist.

For the PDF, use QuestPDF under its Community license (6 July 2026). It runs on the PC and does not phone home. A private business under one million dollars a year can ship it inside our program at no charge, with 90 days to buy a license or stop if revenue later passes that line. That is a revenue-capped license, not a no-conditions open-source license. PDFsharp and MigraDoc 6.5 (October 2026) are a poor fit: the free terms require publishing this program's source, or we pay, and the older free edition gets no more fixes. If the Community terms are wrong for us, use PdfPig (Apache 2.0) instead. The PDF will look plainer, and it still works offline. Tests read the PDF back with PdfPig either way.

## Tests, order of work, questions

Tests use the redacted sample reports plus made-up tokens. No real client data, and no test calls the AI service or the live feeds. They check that every sample issue has a library entry, that a session resumes after a drive-letter change, that redaction strips names and paths, and that a sample PDF has the found, fixed, still open, and next-steps headings. Existing console tests stay, including the ban on state-changing commands.

The window is most of the work. Library, session, and PDF can be tested before any window exists.

1. Check ids and the fix library. Medium.
2. Session save and resume. Smaller.
3. The window: intake, run, one page per issue, Copy, and the three marks. Large, and it needs a Windows PC to click through.
4. Re-check one item. Medium.
5. PDF and the month comparison. Medium.
6. Ask AI. Medium. The visit works if this waits.
7. One file on the stick, and ignore `gemini-key.txt` the way we already ignore `nvd-key.txt`. Small.

## Questions for you

1. Confirm revenue is under one million dollars, so QuestPDF's free terms apply. Otherwise we use PdfPig.
2. The PDF includes skipped items and follow-up notes unless you want those left off.
3. Is a redacted issue sent to Google, after the client agrees, acceptable, and which Gemini model is the key for?
4. Should any check be explanation only? BitLocker on a short visit can surprise someone if the recovery key is not saved first.
5. Authorization stays yes or no. Say if we should also store a file name for the signed form.
6. Say if a paid code-signing certificate should be a follow-up so SmartScreen stops warning.

---

## Technical appendix

### Projects

Leave `fcs-vulncheck` as the console program. Commands, exit codes, and report paths stay. Add a `net10.0` library for the fix library, the session file, AI redaction, and the PDF, so those tests run on Linux. Add a WPF program, `net10.0-windows`, named `fcs-fix-assistant`. It is a thin window over that library and over the public types the console program already has (`ScriptCollector`, intake, the analyzer, the redactor, the USB store, the visit log). Do not write a second script launcher.

Add a stable check id beside the finding text. Old reports still load. Console output stays sentences. The window uses the id.

### One-check re-check

`Invoke-FCSAssessment.ps1` gains an optional switch naming one check id. Absent, behavior is unchanged. Present, authorization yes is still required, no full report is written, that one read runs, and one result line is printed. Exit 0 means the read ran. Exit 2 means it stopped. The result is Good, Worth a look, or Unknown. The existing scan for state-changing commands covers this path. A version re-check reads the installed version and compares it with the cache on the stick. It does not call NVD. A confirm-with-the-client item has no clearing re-check, so Fixed stays off.

### Check ids and the session file

Use the ids the Windows script already stamps on hardening items (`uac`, `defender-tamper`, `smb1`, `rdp`, `screen-lock`, and the rest of that list). Give the same kind of id to the other rows the console already creates: pending updates, Defender, firewall, BitLocker per drive, Secure Boot, TPM, remote-access tools, backup, password manager, end-of-support software, a task for a removed account, browser extensions, and a malware hit. Group CVE matches as one id per product. One page per account that is worth a look; the library entry is the reason (guest enabled, unused admin, password never expires), and the page fills in the account name locally. The AI payload omits that name. A test requires a library entry for every id the redacted sample can produce.

The session file is `Reports\<safe client name>\session-<device label>.json`. It holds intake answers, relative paths to both JSON reports, the issues with status and note, the current index, whether the visit is finished, the consent flag and time, AI requests as check id plus time, and any suggestion text labeled for the technician. No API key, and no copy of the text that was sent. Save after the run, a mark, a note, a re-check, consent, and when leaving an issue.

### Logging, publish, and limits

Reuse the console redactor, and also strip user-profile paths, emails, and phone-shaped numbers. The preview is what would be sent. Register the Gemini key with the visit log's secret guard before any line is written, the same pattern as the NVD key, and keep it out of the PowerShell process.

Publish `win-x64`, self-contained, single file, matching the console workflow. Add `gemini-key.txt` to `.gitignore`. The upload step refuses that file the way it refuses `nvd-key.txt`.

New tests read `checks/samples/windows/redacted/` and `checks/vulncheck/samples/redacted/` only. Hale Family Workshop there is the made-up sample. Unredacted copies are not inputs. The WPF project needs a Windows build job. The library tests stay on Ubuntu.

Out of scope: a Mac window, an iPad check, email, a second collection script, running a fix, and any exploit or offensive content. Nothing new leaves the machine without the consent checkbox and the preview. No secret and no real client data is committed.
