# USB tools folder

This folder sits next to the assessment script on the USB stick:

`Tools/loki.exe` (Windows) or `Tools/loki` (Mac)

and, if you have them, the signature files under `Tools/signature-base/` or `Tools/signatures/`.

The assessment does not download these tools. If `-MalwareScan` or `--malware-scan` is used and the scanner is not in this folder, the report says `Scanner not found on USB, skipped`.

## What to copy

1. Loki-RS from https://github.com/Neo23x0/Loki-RS/releases
   License: GNU General Public License v3.0. Copyright Florian Roth. Read the license in that repository before you copy the binary.
2. Optional signature files. The Detection Rule License 1.1 applies to many public YARA and IOC rule sets, including signature-base style rules. Read that license before you copy rules onto the USB stick.

Loki-RS is a scanner. This assessment runs it with `--no-tui --no-procs --no-html --cpu-limit 30 --threads 1` and a 20 minute cap. It does not quarantine or delete files. It does not run `loki-util update`.

## Check the hashes

Create `Tools/SHA256SUMS` next to the binaries. One line per file, hash then two spaces then the file name relative to `Tools/`:

```text
<64 hex characters>  loki.exe
<64 hex characters>  signature-base/VERSION
```

On Windows, from the `Tools` folder:

```powershell
powershell -ExecutionPolicy Bypass -File .\Verify-FCSTools.ps1
```

On a Mac:

```bash
bash verify-fcs-tools.sh
```

The helper only compares files that are already on the USB stick with the hashes you wrote down. It does not download anything.
