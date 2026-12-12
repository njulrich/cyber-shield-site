<#
.SYNOPSIS
    Folsom Cyber Shield read-only assessment for a Windows PC.

.DESCRIPTION
    Reads security settings and writes a report. It does not change the PC.
    A test scans the code (not this comment) and rejects cmdlets such as
    Set-ItemProperty, New-Item, Remove-Item, Start-Service, Stop-Service,
    Enable-NetFirewallRule, Disable-NetFirewallRule, reg add, and netsh set.

.NOTES
    Run only with a signed client authorization on file.
    Windows PowerShell 5.1 and PowerShell 7.
    The only files written are the report (.txt, .json, and .log).
#>
param(
    [string]$ClientName,
    [string]$ContactPerson,
    [string]$ContactInfo,
    [string]$DeviceLabel,
    [string]$DeviceUser,
    [string]$Location,
    [string]$Authorized,
    [string]$Concern,
    [string]$Technician,
    [switch]$Redact,
    # Network stays off unless -AllowNetwork is passed. -NoNetwork is a string so
    # powershell.exe -File can bind it. -File passes every argument as text, and a
    # [bool] parameter rejects -NoNetwork:$true with "Cannot convert value System.String".
    # Accepted words: true, false, $true, $false, 1, 0. Default is true (no network).
    [string]$NoNetwork = 'true',
    [switch]$AllowNetwork,
    [switch]$ParameterCheck,
    [switch]$NonInteractive,
    [switch]$NoElevate,
    [switch]$MalwareScan,
    [int]$MalwareScanMinutes = 20,
    [string]$ReportRoot
)

# ---------------------------------------------------------------------------
# Support dates. Copied 2026-12-11 from Microsoft's public pages.
# LastUpdateDay is the last day updates are published for that edition.
# The release is past support on the next day. This table goes stale.
# Windows 11: learn.microsoft.com/windows/release-health/windows11-release-information
# and the Home/Pro and Enterprise lifecycle pages.
# Windows 10 22H2 regular support ended 2025-10-14.
# Consumer Extended Security Updates for a personal Windows 10 22H2 PC,
# if enrolled, run through 2027-10-12. This script cannot see enrollment.
# 24H2 Home/Pro last update day is 2026-10-13 (lifecycle retirement
# 2026-10-14 06:59 PT). Enterprise/Education last day is 2027-10-12.
# 26H1 is only for new devices sold in 2026, not an upgrade from 24H2/25H2.
# LTSC/LTSB dates are not decided here.
# ---------------------------------------------------------------------------
$script:FCSSupportTableAsOf = '2026-12-11'
$script:FCSWin11Support = @(
    @{ Version = '26H2'; Build = 26300; HomePro = '2028-10-10'; Enterprise = '2029-10-09' }
    @{ Version = '26H1'; Build = 28000; HomePro = '2028-03-14'; Enterprise = '2029-03-13' }
    @{ Version = '25H2'; Build = 26200; HomePro = '2027-10-12'; Enterprise = '2028-10-10' }
    @{ Version = '24H2'; Build = 26100; HomePro = '2026-10-13'; Enterprise = '2027-10-12' }
    @{ Version = '23H2'; Build = 22631; HomePro = '2025-11-11'; Enterprise = '2026-11-10' }
    @{ Version = '22H2'; Build = 22621; HomePro = '2024-10-08'; Enterprise = '2025-10-14' }
    @{ Version = '21H2'; Build = 22000; HomePro = '2023-10-10'; Enterprise = '2024-10-08' }
)

$script:FCSAuthRefusal = 'This assessment was not run. Folsom Cyber Shield needs a signed client authorization on file before any check. No report was written.'

function Test-FCSIsWindows {
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        return [bool]$IsWindows
    }
    return ($env:OS -eq 'Windows_NT')
}

function Get-FCSProp {
    param($Object, [string]$Name, $Default = $null)
    if ($null -eq $Object) { return $Default }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) {
            $value = $Object[$Name]
            if ($null -ne $value) { return $value }
        }
        return $Default
    }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -ne $prop -and $null -ne $prop.Value) { return $prop.Value }
    return $Default
}

function Copy-FCSListItems {
    # Windows PowerShell 5.1 throws "Argument types do not match" on @($list)
    # when $list is a Generic.List[object]. Read the raw value and walk
    # GetEnumerator(). A dictionary is one item, not a list of its keys.
    param($Value)
    $list = New-Object System.Collections.Generic.List[object]
    if ($null -eq $Value) {
        Write-Output -NoEnumerate $list
        return
    }
    if ($Value -is [string] -or $Value -is [System.Collections.IDictionary]) {
        $list.Add($Value)
        Write-Output -NoEnumerate $list
        return
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $enumerator = $Value.GetEnumerator()
        while ($enumerator.MoveNext()) {
            if ($null -ne $enumerator.Current) { $list.Add($enumerator.Current) }
        }
        Write-Output -NoEnumerate $list
        return
    }
    $list.Add($Value)
    Write-Output -NoEnumerate $list
}

function Get-FCSDictionaryKeys {
    param($Dictionary)
    $keys = New-Object System.Collections.Generic.List[object]
    if ($null -ne $Dictionary) {
        $enumerator = $Dictionary.Keys.GetEnumerator()
        while ($enumerator.MoveNext()) { $keys.Add($enumerator.Current) }
    }
    Write-Output -NoEnumerate $keys
}

function Get-FCSDictionaryList {
    # Indexer, not dot access, so a one-item list is not unwrapped.
    param($Object, [string]$Name)
    $value = $null
    if ($Object -is [System.Collections.IDictionary] -and $Object.Contains($Name)) {
        $value = $Object[$Name]
    }
    Write-Output -NoEnumerate (Copy-FCSListItems $value)
}

function ConvertTo-FCSList {
    param($Value)
    Write-Output -NoEnumerate (Copy-FCSListItems $Value)
}

function Test-FCSDeviceLabel {
    param([string]$Label)
    if ([string]::IsNullOrWhiteSpace($Label)) { return $false }
    if ($Label.Length -lt 2 -or $Label.Length -gt 40) { return $false }
    return [bool]($Label -match '^[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]$')
}

function Get-FCSSafeClientFolder {
    # Folder name only. Slashes and ".." cannot escape Reports/.
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $null }
    $safe = $Name.Trim()
    $safe = $safe -replace '[\\/:*?"<>|]+', '-'
    $safe = $safe -replace '\s+', '-'
    $safe = $safe -replace '[^A-Za-z0-9._-]', ''
    $safe = $safe -replace '-{2,}', '-'
    $safe = $safe -replace '\.{2,}', '.'
    $safe = $safe.Trim('.-_')
    if ([string]::IsNullOrWhiteSpace($safe)) { return $null }
    if ($safe.Length -gt 60) {
        $safe = $safe.Substring(0, 60).Trim('.-_')
    }
    $reserved = @('CON','PRN','AUX','NUL','COM1','COM2','LPT1','LPT2')
    if ($reserved -contains $safe.ToUpper()) { $safe = $safe + '-client' }
    if ($safe -match '^\.+$') { return $null }
    return $safe
}

function Convert-FCSYesNo {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $text = $Value.Trim().ToLower()
    if ($text -in @('y','yes','true','1')) { return $true }
    if ($text -in @('n','no','false','0')) { return $false }
    return $null
}

function Convert-FCSLocation {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $text = $Value.Trim().ToLower() -replace '\s+', ' '
    $text = $text -replace '-', ' '
    if ($text -eq 'home') { return 'home' }
    if ($text -eq 'office') { return 'office' }
    if ($text -eq 'home office' -or $text -eq 'homeoffice') { return 'home office' }
    return $null
}

function Read-FCSLine {
    param([string]$Prompt, [switch]$NonInteractive)
    if ($script:FCSInputQueue -is [System.Collections.IList] -and $script:FCSInputQueue.Count -gt 0) {
        $next = [string]$script:FCSInputQueue[0]
        $script:FCSInputQueue.RemoveAt(0)
        return $next
    }
    if ($NonInteractive) { return $null }
    return (Read-Host $Prompt)
}

function Read-FCSRequiredAnswer {
    # A blank Enter asks again. A second blank Enter stops. A bad answer shows the hint and does not count as a blank.
    param([string]$Prompt, [string]$Hint, [scriptblock]$Validate)
    $blanks = 0
    while ($true) {
        $typed = Read-FCSLine -Prompt $Prompt
        if ([string]::IsNullOrWhiteSpace([string]$typed)) {
            $blanks++
            if ($blanks -ge 2) {
                return [pscustomobject]@{ Ok = $false; Value = $null; Message = (Format-FCSStoppedMessage) }
            }
            Write-Host 'Enter an answer, or press Enter again to stop.'
            continue
        }
        $blanks = 0
        $value = & $Validate $typed
        $empty = $false
        if ($null -eq $value) { $empty = $true }
        elseif ($value -is [string] -and [string]::IsNullOrWhiteSpace($value)) { $empty = $true }
        if ($empty) {
            Write-Host $Hint
            continue
        }
        return [pscustomobject]@{ Ok = $true; Value = $value; Message = $null }
    }
}

function New-FCSIntakeStop {
    param([string]$Reason, [string]$Message)
    return [pscustomobject]@{
        Ok = $false
        StopReason = $Reason
        Message = $Message
        Intake = $null
    }
}

function Resolve-FCSIntake {
    param(
        [string]$ClientName,
        [string]$ContactPerson,
        [string]$ContactInfo,
        [string]$DeviceLabel,
        [string]$DeviceUser,
        [string]$Location,
        [string]$Authorized,
        [string]$Concern,
        [string]$Technician,
        [switch]$NonInteractive,
        [Nullable[datetime]]$Generated
    )
    # An explicit "no" stops the visit immediately. No other question and no check.
    if (-not [string]::IsNullOrWhiteSpace($Authorized)) {
        $early = Convert-FCSYesNo $Authorized
        if ($early -eq $false) {
            return (New-FCSIntakeStop -Reason 'authorization' -Message $script:FCSAuthRefusal)
        }
        if ($null -eq $early) {
            return (New-FCSIntakeStop -Reason 'invalid' -Message 'Signed authorization must be Y or N.')
        }
    }

    $client = $ClientName
    if ([string]::IsNullOrWhiteSpace($client)) {
        if ($NonInteractive) {
            return (New-FCSIntakeStop -Reason 'missing' -Message 'A client or company name is required. Pass -ClientName, or run without -NonInteractive to be asked.')
        }
        $asked = Read-FCSRequiredAnswer -Prompt 'Client or company name' -Hint 'A client or company name is required.' -Validate { param($Text) return (Format-FCSPersonName $Text) }
        if (-not $asked.Ok) { return (New-FCSIntakeStop -Reason 'stopped' -Message $asked.Message) }
        $client = [string]$asked.Value
    }

    $contact = $ContactPerson
    if ([string]::IsNullOrWhiteSpace($contact)) {
        if ($NonInteractive) {
            return (New-FCSIntakeStop -Reason 'missing' -Message 'A contact person is required. Pass -ContactPerson, or run without -NonInteractive to be asked.')
        }
        $asked = Read-FCSRequiredAnswer -Prompt 'Contact person' -Hint 'A contact person is required.' -Validate { param($Text) return (Format-FCSPersonName $Text) }
        if (-not $asked.Ok) { return (New-FCSIntakeStop -Reason 'stopped' -Message $asked.Message) }
        $contact = [string]$asked.Value
    }

    $info = $ContactInfo
    if ([string]::IsNullOrWhiteSpace($info)) {
        $typed = Read-FCSLine -Prompt 'Contact phone or email (optional, Enter to skip)' -NonInteractive:$NonInteractive
        if (-not [string]::IsNullOrWhiteSpace($typed)) { $info = $typed.Trim() } else { $info = '' }
    }

    $labelHint = 'Device label must be 2-40 letters, numbers, dots, underscores, or hyphens (for example PC-1, Laptop-1, Mac-1).'
    $label = $DeviceLabel
    if (-not (Test-FCSDeviceLabel $label)) {
        if ($NonInteractive) {
            return (New-FCSIntakeStop -Reason 'invalid' -Message $labelHint)
        }
        $asked = Read-FCSRequiredAnswer -Prompt 'Device label (for example PC-1 or Laptop-1)' -Hint $labelHint -Validate { param($Text) if (Test-FCSDeviceLabel $Text) { return (Format-FCSPersonName $Text) }; return $null }
        if (-not $asked.Ok) { return (New-FCSIntakeStop -Reason 'stopped' -Message $asked.Message) }
        $label = [string]$asked.Value
    }

    $who = $DeviceUser
    if ([string]::IsNullOrWhiteSpace($who)) {
        if ($NonInteractive) {
            return (New-FCSIntakeStop -Reason 'missing' -Message 'Who uses this device is required. Pass -DeviceUser, or run without -NonInteractive to be asked.')
        }
        $asked = Read-FCSRequiredAnswer -Prompt 'Who uses this device' -Hint 'Who uses this device is required.' -Validate { param($Text) return (Format-FCSPersonName $Text) }
        if (-not $asked.Ok) { return (New-FCSIntakeStop -Reason 'stopped' -Message $asked.Message) }
        $who = [string]$asked.Value
    }

    $place = Convert-FCSLocation $Location
    if (-not $place) {
        if ($NonInteractive) {
            return (New-FCSIntakeStop -Reason 'invalid' -Message 'Location must be home, home office, or office.')
        }
        $asked = Read-FCSRequiredAnswer -Prompt 'Location (home, home office, or office)' -Hint 'Location must be home, home office, or office.' -Validate { param($Text) return (Convert-FCSLocation $Text) }
        if (-not $asked.Ok) { return (New-FCSIntakeStop -Reason 'stopped' -Message $asked.Message) }
        $place = [string]$asked.Value
    }

    $auth = Convert-FCSYesNo $Authorized
    if ($null -eq $auth) {
        if ($NonInteractive) {
            return (New-FCSIntakeStop -Reason 'invalid' -Message 'Signed authorization must be Y or N. No check was run.')
        }
        $asked = Read-FCSRequiredAnswer -Prompt 'Signed authorization on file? (Y/N)' -Hint 'Signed authorization must be Y or N.' -Validate { param($Text) return (Convert-FCSYesNo $Text) }
        if (-not $asked.Ok) { return (New-FCSIntakeStop -Reason 'stopped' -Message $asked.Message) }
        $auth = $asked.Value
    }
    if ($auth -eq $false) {
        return (New-FCSIntakeStop -Reason 'authorization' -Message $script:FCSAuthRefusal)
    }
    if ($auth -ne $true) {
        return (New-FCSIntakeStop -Reason 'invalid' -Message 'Signed authorization must be Y or N. No check was run.')
    }

    $worry = $Concern
    if ([string]::IsNullOrWhiteSpace($worry)) {
        if ($NonInteractive) {
            return (New-FCSIntakeStop -Reason 'missing' -Message "The client's main concern is required. Pass -Concern, or run without -NonInteractive to be asked.")
        }
        $asked = Read-FCSRequiredAnswer -Prompt "Client's main concern" -Hint "The client's main concern is required." -Validate { param($Text) return ([string]$Text).Trim() }
        if (-not $asked.Ok) { return (New-FCSIntakeStop -Reason 'stopped' -Message $asked.Message) }
        $worry = [string]$asked.Value
    }

    $tech = $Technician
    if ([string]::IsNullOrWhiteSpace($tech)) {
        $typedTech = Read-FCSLine -Prompt 'Technician name [Nick Ulrich]' -NonInteractive:$NonInteractive
        if ([string]::IsNullOrWhiteSpace($typedTech)) { $tech = 'Nick Ulrich' } else { $tech = $typedTech.Trim() }
    }

    if ($null -eq $Generated) { $when = Get-Date } else { $when = [datetime]$Generated }
    $intake = [ordered]@{
        ClientName = (Format-FCSPersonName $client)
        ContactPerson = (Format-FCSPersonName $contact)
        ContactInfo = ([string]$info).Trim()
        DeviceLabel = (Format-FCSPersonName $label)
        DeviceUser = (Format-FCSPersonName $who)
        Location = $place
        AuthorizationOnFile = $true
        Concern = $worry.Trim()
        Technician = (Format-FCSPersonName $tech)
        Generated = $when.ToString('yyyy-MM-ddTHH:mm:ss')
        GeneratedText = $when.ToString('yyyy-MM-dd HH:mm')
        Day = $when.ToString('yyyy-MM-dd')
        Stamp = $when.ToString('yyyy-MM-dd_HHmm')
    }
    return [pscustomobject]@{
        Ok = $true
        StopReason = $null
        Message = $null
        Intake = $intake
    }
}

function Get-FCSElevatedLine {
    param($Intake)
    $yes = $false
    if ($Intake -is [System.Collections.IDictionary] -and $Intake.Contains('Elevated')) {
        $yes = [bool]$Intake['Elevated']
    }
    if ($yes) { return 'Elevated: Yes' }
    return 'Elevated: No'
}

function Format-FCSSetOrNot {
    param($Value)
    if ($null -eq $Value) { return 'not set' }
    if ("$Value" -eq '') { return 'not set' }
    return [string]$Value
}

function Format-FCSNameWord {
    param([string]$Word)
    if ([string]::IsNullOrEmpty($Word)) { return $Word }
    if ($Word -match '[0-9]') { return $Word }
    $lettersOnly = $Word -replace '[^A-Za-z]', ''
    if (-not $lettersOnly) { return $Word }
    $allLower = $lettersOnly -ceq $lettersOnly.ToLower()
    $allUpper = $lettersOnly -ceq $lettersOnly.ToUpper()
    $secondUpper = $false
    if ($Word.Length -ge 2 -and $Word.Substring(1, 1) -cmatch '[A-Z]') { $secondUpper = $true }
    if ($allUpper -and $lettersOnly.Length -gt 1) { return $Word }
    if ($allLower -or $secondUpper) {
        if ($Word.Length -eq 1) { return $Word.ToUpper() }
        return $Word.Substring(0, 1).ToUpper() + $Word.Substring(1).ToLower()
    }
    return $Word
}

function Format-FCSPersonName {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return '' }
    $trimmed = $Text.Trim()
    if ($trimmed -match '@') { return $trimmed }
    $parts = $trimmed -split '\s+'
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($part in $parts) { $out.Add((Format-FCSNameWord $part)) }
    return [string]::Join(' ', $out.ToArray())
}

function Format-FCSHeaderText {
    param($Intake, [bool]$Redacted, [string]$SaveNote)
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add('============================================================')
    $lines.Add('Folsom Cyber Shield - read-only assessment')
    $lines.Add('============================================================')
    if ($Redacted) {
        # Client, contact, location, concern, and technician are omitted on purpose.
        $lines.Add(('Device label: {0}' -f (Get-FCSProp $Intake 'DeviceLabel' '')))
        $lines.Add(('Date: {0}' -f (Get-FCSProp $Intake 'GeneratedText' '')))
        $lines.Add(('User signed in: {0}' -f (Get-FCSProp $Intake 'SignedInUser' '')))
        $lines.Add(('Elevated as: {0}' -f (Get-FCSProp $Intake 'ElevatedAs' '')))
        $lines.Add((Get-FCSElevatedLine $Intake))
    } else {
        $lines.Add(('Client: {0}' -f (Get-FCSProp $Intake 'ClientName' '')))
        $lines.Add(('Contact: {0}' -f (Get-FCSProp $Intake 'ContactPerson' '')))
        $info = [string](Get-FCSProp $Intake 'ContactInfo' '')
        if ($info) { $lines.Add(('Contact phone or email: {0}' -f $info)) } else { $lines.Add('Contact phone or email: (not given)') }
        $lines.Add(('Device label: {0}' -f (Get-FCSProp $Intake 'DeviceLabel' '')))
        $lines.Add(('Who uses this device: {0}' -f (Get-FCSProp $Intake 'DeviceUser' '')))
        $lines.Add(('Location: {0}' -f (Get-FCSProp $Intake 'Location' '')))
        $lines.Add('Signed authorization on file: Yes')
        $lines.Add(('Client main concern: {0}' -f (Get-FCSProp $Intake 'Concern' '')))
        $lines.Add(('Technician: {0}' -f (Get-FCSProp $Intake 'Technician' '')))
        $lines.Add(('Date: {0}' -f (Get-FCSProp $Intake 'GeneratedText' '')))
        $lines.Add(('User signed in: {0}' -f (Get-FCSProp $Intake 'SignedInUser' '')))
        $lines.Add(('Elevated as: {0}' -f (Get-FCSProp $Intake 'ElevatedAs' '')))
        $lines.Add((Get-FCSElevatedLine $Intake))
    }
    if (-not [string]::IsNullOrWhiteSpace($SaveNote)) { $lines.Add($SaveNote) }
    return [string]::Join("`n", $lines.ToArray())
}

function New-FCSReportDirectory {
    # Creates only the report folder. This is the allowed write, not a system change.
    param([string]$Path)
    try {
        if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
        [System.IO.Directory]::CreateDirectory($Path) | Out-Null
        return $true
    } catch {
        return $false
    }
}

function Get-FCSReportRelative {
    param([string]$ClientFolder, [string]$Day, [bool]$Redact)
    if ($Redact) {
        # Neutral folder. The client name is not in the path.
        return (Join-Path (Join-Path 'Reports' 'redacted') $Day)
    }
    return (Join-Path (Join-Path 'Reports' $ClientFolder) $Day)
}

function Get-FCSOutputFolder {
    param(
        [Parameter(Mandatory = $true)][string]$ScriptRoot,
        [Parameter(Mandatory = $true)][string]$ClientFolder,
        [Parameter(Mandatory = $true)][string]$Day,
        [bool]$Redact,
        [Parameter(Mandatory = $true)][string]$Desktop,
        [scriptblock]$CreateDirectory
    )
    $relative = Get-FCSReportRelative -ClientFolder $ClientFolder -Day $Day -Redact $Redact
    $primary = Join-Path $ScriptRoot $relative
    $fallback = Join-Path $Desktop $relative
    if (-not $CreateDirectory) {
        $CreateDirectory = { param($Path) New-FCSReportDirectory -Path $Path }
    }
    if (& $CreateDirectory $primary) {
        return [pscustomobject]@{ Path = $primary; FellBack = $false; Note = '' }
    }
    if (& $CreateDirectory $fallback) {
        return [pscustomobject]@{
            Path = $fallback
            FellBack = $true
            Note = 'The folder next to the script was not writable. This report was saved on the Desktop instead.'
        }
    }
    return [pscustomobject]@{
        Path = $null
        FellBack = $true
        Note = 'The report could not be saved. The script folder and the Desktop were not writable.'
    }
}

function Get-FCSReportBaseName {
    param([Parameter(Mandatory = $true)][string]$DeviceLabel, [Parameter(Mandatory = $true)][string]$Stamp)
    if (-not (Test-FCSDeviceLabel $DeviceLabel)) { throw 'Invalid device label.' }
    return ('FCS-Report_{0}_{1}' -f $DeviceLabel, $Stamp)
}

function Get-FCSReportPaths {
    param(
        [Parameter(Mandatory = $true)][string]$Folder,
        [Parameter(Mandatory = $true)][string]$DeviceLabel,
        [Parameter(Mandatory = $true)][string]$Stamp
    )
    $base = Get-FCSReportBaseName -DeviceLabel $DeviceLabel -Stamp $Stamp
    $txt = Join-Path $Folder ($base + '.txt')
    $n = 2
    while ((Test-Path -LiteralPath $txt) -and $n -lt 20) {
        $base = (Get-FCSReportBaseName -DeviceLabel $DeviceLabel -Stamp $Stamp) + '-' + $n
        $txt = Join-Path $Folder ($base + '.txt')
        $n++
    }
    return [pscustomobject]@{
        Base = $base
        Text = Join-Path $Folder ($base + '.txt')
        Json = Join-Path $Folder ($base + '.json')
        Log = Join-Path $Folder ($base + '.log')
    }
}

# --- Redaction --------------------------------------------------------------

function Test-FCSSkipSerial {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $true }
    if ($Value.Trim().Length -lt 5) { return $true }
    $t = $Value.Trim().ToLower()
    $skip = @(
        'to be filled by o.e.m.',
        'default string',
        'system serial number',
        'not specified',
        'none',
        'chassis serial number'
    )
    if ($skip -contains $t) { return $true }
    if ($t -match '^0+$') { return $true }
    return $false
}

function Get-FCSMacForms {
    param([string]$Mac)
    $hex = ($Mac -replace '[^0-9A-Fa-f]', '').ToUpper()
    if ($hex.Length -ne 12) { return @() }
    $pairs = @()
    for ($i = 0; $i -lt 12; $i += 2) { $pairs += $hex.Substring($i, 2) }
    $dash = $pairs -join '-'
    $colon = $pairs -join ':'
    return @($dash, $colon, $dash.ToLower(), $colon.ToLower())
}

function New-FCSRedactionMap {
    param(
        [string[]]$UserNames = @(),
        [string]$ComputerName = '',
        [string]$Domain = '',
        [string[]]$SerialNumbers = @(),
        [string[]]$MacAddresses = @(),
        [string[]]$IpAddresses = @(),
        [string[]]$ClientNames = @(),
        [string[]]$ContactValues = @(),
        [string]$Technician = '',
        [string[]]$PreserveNames = @(),
        [string[]]$WorkstationNames = @()
    )
    $map = [pscustomobject]@{
        Entries = (New-Object System.Collections.Generic.List[object])
        Seen = @{}
        Preserve = @{}
        NextUser = 1
        NextSerial = 1
        NextMac = 1
        NextIp = 1
        NextClient = 1
        NextContact = 1
        NextTech = 1
        NextWorkstation = 1
        Order = 0
    }
    foreach ($keep in @($PreserveNames)) {
        if (-not [string]::IsNullOrWhiteSpace($keep)) { $map.Preserve[$keep.Trim().ToLower()] = $true }
    }
    if ($ComputerName -and $ComputerName.Trim().Length -ge 2) {
        Add-FCSRedactionToken -Map $map -Kind 'computer' -Token $ComputerName.Trim()
    }
    if ($Domain -and $Domain.Trim().Length -ge 2) {
        $dom = $Domain.Trim()
        $samePc = $ComputerName -and ($dom.ToLower() -eq $ComputerName.Trim().ToLower())
        $workgroup = $dom.ToLower() -eq 'workgroup'
        if (-not $samePc -and -not $workgroup) {
            Add-FCSRedactionToken -Map $map -Kind 'domain' -Token $dom
        }
    }
    foreach ($name in @($UserNames)) {
        Add-FCSRedactionToken -Map $map -Kind 'user' -Token $name
    }
    foreach ($name in @($ClientNames)) {
        Add-FCSRedactionToken -Map $map -Kind 'client' -Token $name
    }
    foreach ($value in @($ContactValues)) {
        Add-FCSRedactionToken -Map $map -Kind 'contact' -Token $value
    }
    if ($Technician) { Add-FCSRedactionToken -Map $map -Kind 'tech' -Token $Technician }
    foreach ($serial in @($SerialNumbers)) {
        Add-FCSRedactionToken -Map $map -Kind 'serial' -Token $serial
    }
    foreach ($mac in @($MacAddresses)) {
        Add-FCSRedactionToken -Map $map -Kind 'mac' -Token $mac
    }
    foreach ($ip in @($IpAddresses)) {
        Add-FCSRedactionToken -Map $map -Kind 'ip' -Token $ip
    }
    foreach ($station in @($WorkstationNames)) {
        Add-FCSRedactionToken -Map $map -Kind 'workstation' -Token $station
    }
    return $map
}

function Add-FCSRedactionToken {
    param($Map, [string]$Kind, [string]$Token)
    if ([string]::IsNullOrWhiteSpace($Token)) { return }
    $token = $Token.Trim()
    if ($token.Length -lt 2) { return }
    if ($token -match '^(?i)(USER|PC|DOMAIN|SERIAL|MAC|IP|CLIENT|CONTACT|TECH)\d+$') { return }
    if ($token -eq '___FCSLABEL0___') { return }
    if ($Kind -eq 'serial' -and (Test-FCSSkipSerial $token)) { return }
    if ($Kind -eq 'domain' -and $token.ToLower() -eq 'workgroup') { return }
    if ($Kind -eq 'user' -and $Map.Preserve -and $Map.Preserve.ContainsKey($token.ToLower())) { return }

    $forms = @($token)
    $seenKey = $Kind + '|' + $token.ToLower()
    if ($Kind -eq 'mac') {
        $forms = @(Get-FCSMacForms $token)
        $hex = ($token -replace '[^0-9A-Fa-f]', '').ToUpper()
        if ($hex.Length -ne 12) { return }
        $seenKey = 'mac|' + $hex
    }
    if ($Map.Seen.ContainsKey($seenKey)) { return }

    $placeholder = ''
    switch ($Kind) {
        'computer' { $placeholder = 'PC1' }
        'domain' { $placeholder = 'DOMAIN1' }
        'user' { $placeholder = 'USER{0}' -f $Map.NextUser; $Map.NextUser++ }
        'client' { $placeholder = 'CLIENT{0}' -f $Map.NextClient; $Map.NextClient++ }
        'contact' { $placeholder = 'CONTACT{0}' -f $Map.NextContact; $Map.NextContact++ }
        'tech' { $placeholder = 'TECH{0}' -f $Map.NextTech; $Map.NextTech++ }
        'workstation' { $placeholder = 'WORKSTATION{0}' -f $Map.NextWorkstation; $Map.NextWorkstation++ }
        'serial' { $placeholder = 'SERIAL{0}' -f $Map.NextSerial; $Map.NextSerial++ }
        'mac' { $placeholder = 'MAC{0}' -f $Map.NextMac; $Map.NextMac++ }
        'ip' { $placeholder = 'IP{0}' -f $Map.NextIp; $Map.NextIp++ }
        default { return }
    }
    $Map.Seen[$seenKey] = $placeholder
    foreach ($form in @($forms)) {
        if ([string]::IsNullOrWhiteSpace($form)) { continue }
        $Map.Order++
        $Map.Entries.Add([pscustomobject]@{
            Token = [string]$form
            Placeholder = $placeholder
            Order = $Map.Order
        })
    }
}

function Replace-FCSBounded {
    param([string]$Text, [string]$Token, [string]$Placeholder, [int]$MinLength = 2)
    if ($null -eq $Text) { return '' }
    if ([string]::IsNullOrEmpty($Token) -or $Token.Length -lt $MinLength) { return $Text }
    $pattern = '(?i)(?<![A-Za-z0-9])' + [regex]::Escape($Token) + '(?![A-Za-z0-9])'
    $safe = $Placeholder.Replace('$', '$$')
    return [regex]::Replace($Text, $pattern, $safe)
}

function Invoke-FCSRedact {
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text,
        [Parameter(Mandatory = $true)]$Map,
        [string]$DeviceLabel
    )
    $sentinel = '___FCSLABEL0___'
    if ($DeviceLabel) {
        $Text = Replace-FCSBounded -Text $Text -Token $DeviceLabel -Placeholder $sentinel -MinLength 1
    }
    $ordered = @($Map.Entries | Sort-Object @{ Expression = { $_.Token.Length }; Descending = $true }, @{ Expression = { $_.Order }; Descending = $false })
    foreach ($entry in $ordered) {
        $Text = Replace-FCSBounded -Text $Text -Token $entry.Token -Placeholder $entry.Placeholder -MinLength 2
    }
    $Text = Protect-FCSProfilePaths -Text $Text -Map $Map
    $Text = Protect-FCSMacs -Text $Text -Map $Map
    $Text = Protect-FCSIpv4 -Text $Text -Map $Map
    $Text = Protect-FCSEmails -Text $Text -Map $Map
    if ($DeviceLabel) { $Text = $Text.Replace($sentinel, $DeviceLabel) }
    return $Text
}

function Protect-FCSProfilePaths {
    param([string]$Text, $Map)
    $patterns = @(
        '[A-Za-z]:\\Users\\([^\\/:\s]+)',
        '/Users/([^/\s]+)'
    )
    foreach ($pattern in $patterns) {
        $matches = [regex]::Matches($Text, $pattern)
        # Walk from the end so indexes stay valid.
        for ($i = $matches.Count - 1; $i -ge 0; $i--) {
            $m = $matches[$i]
            $folder = $m.Groups[1].Value
            if ($folder -match '^(?i)USER\d+$') { continue }
            if ($Map.Preserve -and $Map.Preserve.ContainsKey($folder.ToLower())) { continue }
            Add-FCSRedactionToken -Map $Map -Kind 'user' -Token $folder
            $ph = $Map.Seen['user|' + $folder.ToLower()]
            if (-not $ph) { continue }
            $prefix = $m.Value.Substring(0, $m.Value.Length - $folder.Length)
            $Text = $Text.Remove($m.Index, $m.Length).Insert($m.Index, $prefix + $ph)
        }
    }
    return $Text
}

function Protect-FCSMacs {
    param([string]$Text, $Map)
    $pattern = '[0-9A-Fa-f][0-9A-Fa-f][:-][0-9A-Fa-f][0-9A-Fa-f][:-][0-9A-Fa-f][0-9A-Fa-f][:-][0-9A-Fa-f][0-9A-Fa-f][:-][0-9A-Fa-f][0-9A-Fa-f][:-][0-9A-Fa-f][0-9A-Fa-f]'
    $matches = [regex]::Matches($Text, $pattern)
    for ($i = $matches.Count - 1; $i -ge 0; $i--) {
        $m = $matches[$i]
        Add-FCSRedactionToken -Map $Map -Kind 'mac' -Token $m.Value
        $hex = ($m.Value -replace '[^0-9A-Fa-f]', '').ToUpper()
        $ph = $Map.Seen['mac|' + $hex]
        if (-not $ph) { continue }
        $Text = $Text.Remove($m.Index, $m.Length).Insert($m.Index, $ph)
    }
    return $Text
}

function Test-FCSIpv4 {
    param([string]$Value)
    $parts = $Value.Split('.')
    if ($parts.Count -ne 4) { return $false }
    foreach ($part in $parts) {
        if ($part -notmatch '^\d+$') { return $false }
        $n = [int]$part
        if ($n -lt 0 -or $n -gt 255) { return $false }
    }
    return $true
}

function Protect-FCSIpv4 {
    param([string]$Text, $Map)
    $matches = [regex]::Matches($Text, '(?<![0-9])(\d{1,3}(?:\.\d{1,3}){3})(?![0-9])')
    for ($i = $matches.Count - 1; $i -ge 0; $i--) {
        $m = $matches[$i]
        $candidate = $m.Groups[1].Value
        if (-not (Test-FCSIpv4 $candidate)) { continue }
        if ($candidate -match '^(?i)IP\d+$') { continue }
        Add-FCSRedactionToken -Map $Map -Kind 'ip' -Token $candidate
        $ph = $Map.Seen['ip|' + $candidate.ToLower()]
        if (-not $ph) { continue }
        $Text = $Text.Remove($m.Groups[1].Index, $m.Groups[1].Length).Insert($m.Groups[1].Index, $ph)
    }
    return $Text
}

function Protect-FCSEmails {
    param([string]$Text, $Map)
    $matches = [regex]::Matches($Text, '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}')
    for ($i = $matches.Count - 1; $i -ge 0; $i--) {
        $m = $matches[$i]
        if ($m.Value -match '^(?i)CONTACT\d+$') { continue }
        Add-FCSRedactionToken -Map $Map -Kind 'contact' -Token $m.Value
        $ph = $Map.Seen['contact|' + $m.Value.ToLower()]
        if (-not $ph) { continue }
        $Text = $Text.Remove($m.Index, $m.Length).Insert($m.Index, $ph)
    }
    return $Text
}

function Update-FCSRedactedValue {
    param($Value, $Map, [string]$DeviceLabel)
    if ($null -eq $Value) { return $null }
    if ($Value -is [string]) {
        return (Invoke-FCSRedact -Text $Value -Map $Map -DeviceLabel $DeviceLabel)
    }
    if ($Value -is [bool]) { return $Value }
    if ($Value -is [byte] -or $Value -is [int] -or $Value -is [long] -or $Value -is [double] -or $Value -is [decimal]) {
        return $Value
    }
    if ($Value -is [datetime]) { return $Value }
    if ($Value -is [System.Collections.IDictionary]) {
        $copy = [ordered]@{}
        foreach ($key in (Get-FCSDictionaryKeys $Value)) {
            $copy[$key] = Update-FCSRedactedValue -Value $Value[$key] -Map $Map -DeviceLabel $DeviceLabel
        }
        return $copy
    }
    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        $copy = [ordered]@{}
        foreach ($prop in $Value.PSObject.Properties) {
            $copy[$prop.Name] = Update-FCSRedactedValue -Value $prop.Value -Map $Map -DeviceLabel $DeviceLabel
        }
        return $copy
    }
    if ($Value -is [System.Collections.IList]) {
        $copy = New-Object System.Collections.Generic.List[object]
        $enumerator = $Value.GetEnumerator()
        while ($enumerator.MoveNext()) {
            $copy.Add((Update-FCSRedactedValue -Value $enumerator.Current -Map $Map -DeviceLabel $DeviceLabel))
        }
        # Keep a one-item list a list. A bare return would unwrap it.
        return ,$copy
    }
    return $Value
}

function Get-FCSRedactionSeed {
    param($Assessment)
    $users = New-Object System.Collections.Generic.List[string]
    $seenUsers = @{}
    $computer = [string](Get-FCSProp (Get-FCSProp $Assessment 'os') 'ComputerName' '')
    $domain = [string](Get-FCSProp (Get-FCSProp $Assessment 'os') 'Domain' '')
    $addUser = {
        param([string]$Name)
        if ([string]::IsNullOrWhiteSpace($Name)) { return }
        $short = $Name.Trim()
        if ($short -match '\\') { $short = ($short -split '\\')[-1] }
        if ($computer -and $short.ToLower() -eq $computer.ToLower()) { return }
        if ($domain -and $short.ToLower() -eq $domain.ToLower()) { return }
        $key = $short.ToLower()
        if ($seenUsers.ContainsKey($key)) { return }
        $seenUsers[$key] = $true
        $users.Add($short)
    }
    $preserve = New-Object System.Collections.Generic.List[string]
    $preserveSeen = @{}
    $addKeep = {
        param([string]$Name)
        if ([string]::IsNullOrWhiteSpace($Name)) { return }
        $short = $Name.Trim()
        if ($short -match '\\') { $short = ($short -split '\\')[-1] }
        $key = $short.ToLower()
        if ($preserveSeen.ContainsKey($key)) { return }
        $preserveSeen[$key] = $true
        $preserve.Add($short)
    }
    & $addKeep ([string](Get-FCSProp (Get-FCSProp $Assessment 'os') 'UserName' ''))
    foreach ($acct in (ConvertTo-FCSList (Get-FCSProp (Get-FCSProp $Assessment 'accounts') 'Accounts' @()))) {
        & $addKeep ([string](Get-FCSProp $acct 'name' ''))
    }
    foreach ($member in (ConvertTo-FCSList (Get-FCSProp (Get-FCSProp $Assessment 'administrators') 'Members' @()))) {
        & $addKeep ([string](Get-FCSProp $member 'Name' ''))
    }
    $intake = Get-FCSProp $Assessment 'intake'
    $owner = [string](Get-FCSProp (Get-FCSProp $Assessment 'os') 'RegisteredOwner' '')
    if ($owner -and $owner -notmatch '^(?i)microsoft$|^(?i)user$|to be filled by o\.e\.m\.$' -and -not $preserveSeen.ContainsKey($owner.Trim().ToLower())) {
        & $addUser $owner
    }
    $contactPerson = [string](Get-FCSProp $intake 'ContactPerson' '')
    $deviceUser = [string](Get-FCSProp $intake 'DeviceUser' '')
    if ($contactPerson -and -not $preserveSeen.ContainsKey($contactPerson.Trim().ToLower())) { & $addUser $contactPerson }
    if ($deviceUser -and -not $preserveSeen.ContainsKey($deviceUser.Trim().ToLower())) { & $addUser $deviceUser }
    $stations = New-Object System.Collections.Generic.List[string]
    $extraIps = New-Object System.Collections.Generic.List[string]
    $stationSeen = @{}
    $signIns = Get-FCSProp (Get-FCSProp $Assessment 'accounts') 'SignIns'
    foreach ($bucketName in @('successful','failed')) {
        foreach ($row in (ConvertTo-FCSList (Get-FCSProp $signIns $bucketName @()))) {
            foreach ($src in (ConvertTo-FCSList (Get-FCSProp $row 'sources' @()))) {
                $station = [string](Get-FCSProp $src 'workstation' '')
                if ([string]::IsNullOrWhiteSpace($station) -or $station -eq '-') { continue }
                $skey = $station.ToLower()
                if ($stationSeen.ContainsKey($skey)) { continue }
                if ($preserveSeen.ContainsKey($skey)) { continue }
                if ($computer -and $skey -eq $computer.ToLower()) { continue }
                $stationSeen[$skey] = $true
                $stations.Add($station)
                $ip = [string](Get-FCSProp $src 'ip' '')
                if ($ip -and $ip -ne '-' -and $ip -notmatch '^fe80:') { $extraIps.Add($ip) }
            }
        }
    }

    $serials = New-Object System.Collections.Generic.List[string]
    foreach ($key in @('BiosSerial','BoardSerial')) {
        $s = [string](Get-FCSProp (Get-FCSProp $Assessment 'os') $key '')
        if ($s -and -not (Test-FCSSkipSerial $s)) { $serials.Add($s) }
    }
    $macs = New-Object System.Collections.Generic.List[string]
    $ips = New-Object System.Collections.Generic.List[string]
    foreach ($nic in (ConvertTo-FCSList (Get-FCSProp (Get-FCSProp $Assessment 'os') 'Adapters' @()))) {
        $mac = [string](Get-FCSProp $nic 'Mac' '')
        if ($mac) { $macs.Add($mac) }
        foreach ($ip in (ConvertTo-FCSList (Get-FCSProp $nic 'IPs' @()))) {
            if ($ip) { $ips.Add([string]$ip) }
        }
    }
    foreach ($extraIp in $extraIps) { $ips.Add($extraIp) }
    $clients = @()
    $clientName = [string](Get-FCSProp $intake 'ClientName' '')
    if ($clientName) { $clients = @($clientName) }
    $contacts = @()
    $contactInfo = [string](Get-FCSProp $intake 'ContactInfo' '')
    if ($contactInfo) { $contacts = @($contactInfo) }
    return @{
        UserNames = [string[]]@($users.ToArray())
        ComputerName = $computer
        Domain = $domain
        SerialNumbers = [string[]]@($serials.ToArray())
        MacAddresses = [string[]]@($macs.ToArray())
        IpAddresses = [string[]]@($ips.ToArray())
        ClientNames = [string[]]$clients
        ContactValues = [string[]]$contacts
        Technician = [string](Get-FCSProp $intake 'Technician' '')
        PreserveNames = [string[]]@($preserve.ToArray())
        WorkstationNames = [string[]]@($stations.ToArray())
    }
}

# --- Support lookup ---------------------------------------------------------

function Get-FCSBuildNumber {
    param([string]$Build)
    if (-not $Build) { return 0 }
    if ($Build -match '^10\.0\.(\d+)') { return [int]$Matches[1] }
    if ($Build -match '^(\d{4,5})') { return [int]$Matches[1] }
    return 0
}

function Get-FCSEditionGroup {
    param([string]$EditionId, [string]$Caption)
    $id = ''
    if ($EditionId) { $id = $EditionId }
    $cap = ''
    if ($Caption) { $cap = $Caption }
    if ($id -match 'EnterpriseS|IoTEnterpriseS' -or $cap -match 'LTSC|LTSB') { return 'LTSC' }
    if ($id -match 'Server' -or $cap -match 'Windows Server') { return 'Server' }
    # Pro Education follows Home/Pro dates, so it is checked before Education.
    if ($id -match 'Professional|Core|Home') { return 'HomePro' }
    if ($id -match 'Enterprise|Education|IoTEnterprise') { return 'Enterprise' }
    if ($cap -match 'Pro Education|Pro for Workstations|\bPro\b|\bHome\b') { return 'HomePro' }
    if ($cap -match 'Enterprise|\bEducation\b') { return 'Enterprise' }
    return 'Unknown'
}

function Get-FCSWindowsSupportStatus {
    param(
        [string]$Caption = '',
        [string]$DisplayVersion = '',
        [string]$Build = '',
        [string]$EditionId = '',
        [datetime]$AsOf = [datetime]'2026-12-11'
    )
    $buildNum = Get-FCSBuildNumber $Build
    $display = ''
    if ($DisplayVersion) { $display = $DisplayVersion.ToUpper().Trim() }
    $family = 'Unknown'
    if ($buildNum -ge 22000) { $family = 'Windows 11' }
    elseif ($buildNum -ge 10240) { $family = 'Windows 10' }
    elseif ($Caption -match 'Windows 11') { $family = 'Windows 11' }
    elseif ($Caption -match 'Windows 10') { $family = 'Windows 10' }

    $group = Get-FCSEditionGroup -EditionId $EditionId -Caption $Caption
    $asOfDate = $AsOf.Date
    $base = [ordered]@{
        Family = $family
        Version = $display
        EditionGroup = $group
        EndDate = $null
        Status = 'Unknown'
        Summary = ''
        TableAsOf = $script:FCSSupportTableAsOf
    }

    if ($group -eq 'LTSC') {
        $base.Status = 'Unknown'
        $base.Summary = 'This looks like an LTSC or LTSB edition. This table does not date those editions. Windows 11 Enterprise LTSC 2024 is serviced through 2029-10-09 (IoT Enterprise LTSC 2024 extended support through 2034-10-10). Confirm the exact product on Microsoft''s lifecycle page. Table copied ' + $script:FCSSupportTableAsOf + '.'
        return [pscustomobject]$base
    }
    if ($group -eq 'Server' -or $family -eq 'Unknown') {
        $base.Status = 'Unknown'
        $base.Summary = 'This Windows release is not in the lookup table dated ' + $script:FCSSupportTableAsOf + '. The table covers Windows 10 and Windows 11 client editions, not Windows Server. Treat support as unknown until the table is updated.'
        return [pscustomobject]$base
    }

    $editionNote = ''
    $dateGroup = $group
    if ($group -eq 'Unknown') {
        $dateGroup = 'HomePro'
        $editionNote = ' The edition was not identified, so this uses the earlier Home/Pro date.'
        $base.EditionGroup = 'Unknown'
    }

    $row = $null
    if ($family -eq 'Windows 11') {
        foreach ($item in $script:FCSWin11Support) {
            if ($display -and $item.Version -eq $display) { $row = $item; break }
        }
        if (-not $row -and $buildNum -gt 0) {
            foreach ($item in $script:FCSWin11Support) {
                if ([int]$item.Build -eq $buildNum) { $row = $item; $base.Version = $item.Version; break }
            }
        }
    }

    if ($family -eq 'Windows 10') {
        $is22 = ($display -eq '22H2' -or $buildNum -eq 19045)
        if ($is22) {
            $endText = '2025-10-14'
            $base.Version = '22H2'
            $base.EndDate = $endText
            $end = [datetime]::ParseExact($endText, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
            if ($asOfDate -gt $end.Date) { $base.Status = 'Ended' } else { $base.Status = 'EndingSoon' }
            $base.Summary = 'Windows 10 22H2 is past its end of updates (2025-10-14). Regular support is over. Security updates continue only if Extended Security Updates are enrolled. Consumer ESU for a personal Windows 10 22H2 PC runs through 2027-10-12. This script does not check enrollment.'
            if ($asOfDate -le $end.Date) {
                $base.Summary = 'Windows 10 22H2 reaches its last day of regular updates on 2025-10-14. Consumer Extended Security Updates, if enrolled, run through 2027-10-12. This script does not check enrollment.'
            }
            return [pscustomobject]$base
        }
        $base.Status = 'Ended'
        $base.Version = $(if ($display) { $display } else { 'older than 22H2' })
        $base.Summary = 'This Windows 10 release is older than 22H2. Windows 10 22H2, the final Windows 10 version, reached end of updates on 2025-10-14, so this older release is past regular support too.'
        return [pscustomobject]$base
    }

    if (-not $row) {
        $shown = $display
        if (-not $shown) { $shown = [string]$buildNum }
        $base.Status = 'Unknown'
        $base.Summary = 'This Windows release (' + $shown + ' build ' + $Build + ') is not in the lookup table dated ' + $script:FCSSupportTableAsOf + '. Treat the support status as unknown until the table is updated.'
        return [pscustomobject]$base
    }

    $endText = $row.HomePro
    $groupLabel = 'Home/Pro'
    if ($dateGroup -eq 'Enterprise') {
        $endText = $row.Enterprise
        $groupLabel = 'Enterprise/Education'
    }
    if ($group -ne 'Unknown') { $base.EditionGroup = $groupLabel }
    $base.Version = $row.Version
    $base.EndDate = $endText
    $end = [datetime]::ParseExact($endText, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    $days = ($end.Date - $asOfDate).TotalDays
    if ($days -lt 0) { $base.Status = 'Ended' }
    elseif ($days -le 90) { $base.Status = 'EndingSoon' }
    else { $base.Status = 'Supported' }

    $prefix = 'Windows 11 ' + $row.Version + ' (' + $groupLabel + ')'
    if ($base.Status -eq 'Ended') {
        $base.Summary = $prefix + ' is past its end of updates (' + $endText + ').' + $editionNote
    } elseif ($base.Status -eq 'EndingSoon') {
        $base.Summary = $prefix + ' reaches its last day of updates on ' + $endText + '.' + $editionNote
    } else {
        $base.Summary = $prefix + ' is still in support. The last day of updates in this table is ' + $endText + '.' + $editionNote
    }
    if ($row.Version -eq '26H1') {
        $base.Summary = $base.Summary + ' Windows 11 26H1 is for new devices that shipped in 2026. It is not an in-place update for PCs that are on 24H2 or 25H2.'
    }
    return [pscustomobject]$base
}

function Get-FCSSupportTableText {
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add('Support lookup copied ' + $script:FCSSupportTableAsOf + ' (last day of updates).')
    $lines.Add('Windows 11 Home/Pro also covers Pro Education and Pro for Workstations.')
    $lines.Add('Windows 11 Enterprise also covers Education and IoT Enterprise.')
    $lines.Add('Version  Home/Pro    Enterprise')
    foreach ($row in $script:FCSWin11Support) {
        $lines.Add(('{0,-8} {1,-11} {2}' -f $row.Version, $row.HomePro, $row.Enterprise))
    }
    $lines.Add('Windows 10 22H2 (build 19045): 2025-10-14 for regular support.')
    $lines.Add('Windows 10 older than 22H2 is past regular support.')
    $lines.Add('LTSC/LTSB is not dated by this table. Update this table before relying on it.')
    return [string]::Join("`n", $lines.ToArray())
}

# --- Software flags and findings --------------------------------------------

function Get-FCSFlagPatterns {
    $notable = @(
        @{ Key = 'Java'; Label = 'Java installed'; Pattern = '(?i)\bJava\b|\bJRE\b|\bJDK\b' }
        @{ Key = 'Adobe'; Label = 'Adobe Reader or Acrobat installed'; Pattern = '(?i)Adobe Acrobat|Acrobat Reader|Adobe Reader' }
        @{ Key = 'Chrome'; Label = 'Google Chrome installed'; Pattern = '(?i)Google Chrome' }
        @{ Key = 'Edge'; Label = 'Microsoft Edge installed'; Pattern = '(?i)Microsoft Edge' }
        @{ Key = 'Firefox'; Label = 'Mozilla Firefox installed'; Pattern = '(?i)Mozilla Firefox|\bFirefox\b' }
        @{ Key = 'Office'; Label = 'Microsoft 365 or Office installed'; Pattern = '(?i)Microsoft 365|Microsoft Office\b' }
        @{ Key = 'Zoom'; Label = 'Zoom installed'; Pattern = '(?i)\bZoom\b' }
        @{ Key = 'SevenZip'; Label = '7-Zip installed'; Pattern = '(?i)7-Zip' }
    )
    $remote = @(
        @{ Key = 'AnyDesk'; Name = 'AnyDesk'; Pattern = '(?i)AnyDesk' }
        @{ Key = 'TeamViewer'; Name = 'TeamViewer'; Pattern = '(?i)TeamViewer' }
        @{ Key = 'ScreenConnect'; Name = 'ConnectWise or ScreenConnect'; Pattern = '(?i)ScreenConnect|ConnectWise' }
        @{ Key = 'Splashtop'; Name = 'Splashtop'; Pattern = '(?i)Splashtop' }
        @{ Key = 'RustDesk'; Name = 'RustDesk'; Pattern = '(?i)RustDesk' }
        @{ Key = 'LogMeIn'; Name = 'LogMeIn'; Pattern = '(?i)LogMeIn' }
        @{ Key = 'VNC'; Name = 'VNC'; Pattern = '(?i)\bVNC\b|RealVNC|TightVNC|UltraVNC|TigerVNC|winvnc|tvnserver' }
        @{ Key = 'ChromeRemoteDesktop'; Name = 'Chrome Remote Desktop'; Pattern = '(?i)Chrome Remote Desktop|chromoting|remoting_host' }
    )
    return @{ Notable = $notable; Remote = $remote }
}

function Get-FCSSoftwareFlags {
    param([array]$Products)
    $patterns = Get-FCSFlagPatterns
    $seen = @{}
    $notable = New-Object System.Collections.Generic.List[object]
    $remote = New-Object System.Collections.Generic.List[object]
    foreach ($product in (Copy-FCSListItems $Products)) {
        $name = [string](Get-FCSProp $product 'Name' '')
        if (-not $name) { continue }
        $version = [string](Get-FCSProp $product 'Version' '')
        foreach ($pat in $patterns.Notable) {
            if ($seen.ContainsKey('n:' + $pat.Key)) { continue }
            if ($name -match $pat.Pattern) {
                $seen['n:' + $pat.Key] = $true
                $notable.Add([ordered]@{ Key = $pat.Key; Label = $pat.Label; Name = $name; Version = $version })
            }
        }
        foreach ($pat in $patterns.Remote) {
            if ($seen.ContainsKey('r:' + $pat.Key)) { continue }
            if ($name -match $pat.Pattern) {
                $seen['r:' + $pat.Key] = $true
                $remote.Add([ordered]@{ Key = $pat.Key; Name = $pat.Name; Version = $version })
            }
        }
    }
    return [ordered]@{ Notable = $notable; Remote = $remote }
}

function Merge-FCSRemoteTools {
    param($Installed, $Hits)
    $byKey = @{}
    $order = New-Object System.Collections.Generic.List[string]
    foreach ($item in (ConvertTo-FCSList $Installed)) {
        $key = [string](Get-FCSProp $item 'Key' '')
        if (-not $key) { continue }
        if (-not $byKey.ContainsKey($key)) { $order.Add($key) }
        $byKey[$key] = [ordered]@{
            Key = $key
            Name = [string](Get-FCSProp $item 'Name' $key)
            Version = [string](Get-FCSProp $item 'Version' '')
            Installed = $true
            Running = $false
        }
    }
    foreach ($hit in (ConvertTo-FCSList $Hits)) {
        $key = [string](Get-FCSProp $hit 'Key' '')
        if (-not $key) { continue }
        if (-not $byKey.ContainsKey($key)) {
            $order.Add($key)
            $byKey[$key] = [ordered]@{
                Key = $key
                Name = [string](Get-FCSProp $hit 'Name' $key)
                Version = ''
                Installed = $false
                Running = $true
            }
        } else {
            $byKey[$key].Running = $true
        }
    }
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($key in $order) { $list.Add($byKey[$key]) }
    return $list
}

function Get-FCSFindings {
    param($Assessment)
    $found = New-Object System.Collections.Generic.List[string]
    $os = Get-FCSProp $Assessment 'os'
    if ($os) {
        $status = [string](Get-FCSProp $os 'Status' '')
        $summary = [string](Get-FCSProp $os 'Summary' '')
        if ($status -and $status -ne 'Supported' -and $summary) { $found.Add($summary) }
    }
    $updates = Get-FCSProp $Assessment 'updates'
    $count = Get-FCSProp $updates 'Count'
    if ($null -ne $count -and [int]$count -gt 0) {
        $mode = [string](Get-FCSProp $updates 'Mode' '')
        $modeText = 'list'
        if ($mode -eq 'offline') { $modeText = 'offline list' }
        elseif ($mode -eq 'online') { $modeText = 'live list' }
        $found.Add(('There are {0} pending Windows updates ({1}).' -f [int]$count, $modeText))
    }
    foreach ($item in (ConvertTo-FCSList (Get-FCSProp (Get-FCSProp $Assessment 'softwareFlags') 'Notable' @()))) {
        $label = [string](Get-FCSProp $item 'Label' '')
        $name = [string](Get-FCSProp $item 'Name' '')
        $ver = [string](Get-FCSProp $item 'Version' '')
        if (-not $label) { continue }
        # Chrome, Edge, and Zoom stay in the software section. They are a finding
        # only when a version check marks them outdated.
        $inventoryOnly = ($label -eq 'Google Chrome installed' -or $label -eq 'Microsoft Edge installed' -or $label -eq 'Zoom installed')
        if ($inventoryOnly -and (Get-FCSProp $item 'Outdated') -ne $true) { continue }
        if ($name -and $ver) { $found.Add(('{0} ({1}, {2}).' -f $label, $name, $ver)) }
        elseif ($name) { $found.Add(('{0} ({1}).' -f $label, $name)) }
        else { $found.Add(('{0}.' -f $label)) }
    }
    foreach ($tool in (ConvertTo-FCSList (Get-FCSProp $Assessment 'remoteTools' @()))) {
        $name = [string](Get-FCSProp $tool 'Name' 'Remote tool')
        $installed = (Get-FCSProp $tool 'Installed' $false) -eq $true
        $running = (Get-FCSProp $tool 'Running' $false) -eq $true
        $ver = [string](Get-FCSProp $tool 'Version' '')
        $bits = New-Object System.Collections.Generic.List[string]
        if ($installed -and $running) { $bits.Add('installed and running') }
        elseif ($running) { $bits.Add('running') }
        if ($ver) { $bits.Add($ver) }
        if ($bits.Count -eq 0) { $found.Add(('{0} present.' -f $name)) }
        else { $found.Add(('{0} present ({1}).' -f $name, ([string]::Join(', ', $bits.ToArray())))) }
    }
    $av = Get-FCSProp $Assessment 'antivirus'
    if ($av) {
        $rtp = Get-FCSProp $av 'RealTimeProtection'
        if ($rtp -eq $false) { $found.Add('Real-time protection is off.') }
        $age = Get-FCSProp $av 'SignatureAgeDays'
        if ($null -ne $age -and "$age" -ne '' -and [int]$age -gt 7) {
            $found.Add(('Defender signatures are {0} days old.' -f [int]$age))
        }
        $avStatus = [string](Get-FCSProp $av 'CheckStatus' '')
        $products = (ConvertTo-FCSList (Get-FCSProp $av 'Products' @()))
        if ($avStatus -eq 'needs admin' -and $null -eq $rtp) {
            $found.Add('Antivirus status needs admin.')
        } elseif ($avStatus -ne 'needs admin' -and $null -eq $rtp -and $products.Count -eq 0) {
            $found.Add('No antivirus product was reported.')
        }
    }
    foreach ($profile in (ConvertTo-FCSList (Get-FCSProp (Get-FCSProp $Assessment 'firewall') 'Profiles' @()))) {
        $enabled = Get-FCSProp $profile 'Enabled'
        $name = [string](Get-FCSProp $profile 'Name' 'A')
        if ($enabled -eq $false) { $found.Add(('{0} firewall profile is off.' -f $name)) }
        $inbound = [string](Get-FCSProp $profile 'DefaultInbound' '')
        if ($name -eq 'Public' -and $inbound -eq 'Allow' -and $enabled -ne $false) {
            $found.Add('Public firewall profile allows inbound connections by default.')
        }
    }
    $bitlocker = Get-FCSProp $Assessment 'bitlocker'
    if ((Get-FCSProp $bitlocker 'CheckStatus') -eq 'needs admin') { $found.Add('BitLocker needs admin.') }
    foreach ($vol in (ConvertTo-FCSList (Get-FCSProp $bitlocker 'Volumes' @()))) {
        $prot = [string](Get-FCSProp $vol 'Protection' '')
        $mount = [string](Get-FCSProp $vol 'Mount' 'a drive')
        if ($prot -eq 'Off') { $found.Add(('BitLocker off on {0}.' -f $mount)) }
        elseif ($prot -eq 'Unknown') { $found.Add(('BitLocker status on {0} was not readable.' -f $mount)) }
    }
    if ((Get-FCSProp (Get-FCSProp $Assessment 'smb1') 'Enabled') -eq $true) { $found.Add('SMBv1 is enabled.') }
    $rdp = Get-FCSProp $Assessment 'rdp'
    if ((Get-FCSProp $rdp 'Enabled') -eq $true -and (Get-FCSProp $rdp 'Nla') -eq $false) {
        $found.Add('Remote Desktop is on and Network Level Authentication is off.')
    } elseif ((Get-FCSProp $rdp 'Enabled') -eq $true) {
        $found.Add('Remote Desktop is on.')
    }
    $secure = Get-FCSProp $Assessment 'secureBoot'
    if ((Get-FCSProp $secure 'CheckStatus') -ne 'needs admin') {
        if ((Get-FCSProp $secure 'Enabled') -eq $false) { $found.Add('Secure Boot is off.') }
        elseif ($null -eq (Get-FCSProp $secure 'Enabled') -and (Get-FCSProp $secure 'Note')) {
            $found.Add([string](Get-FCSProp $secure 'Note'))
        }
    }
    $tpm = Get-FCSProp $Assessment 'tpm'
    if ((Get-FCSProp $tpm 'CheckStatus') -ne 'needs admin') {
        $present = Get-FCSProp $tpm 'Present'
        $ready = Get-FCSProp $tpm 'Ready'
        if ($present -eq $false -or ($present -eq $true -and $ready -eq $false)) {
            $found.Add('TPM is missing or not ready.')
        }
    }
    $screen = Get-FCSProp $Assessment 'screenLock'
    if ($screen) {
        $timeout = Get-FCSProp $screen 'EffectiveTimeoutSeconds'
        $secureSaver = Get-FCSProp $screen 'SaverSecure'
        $idle = Get-FCSProp $screen 'InactivityTimeoutSeconds'
        $displayOff = Get-FCSProp $screen 'DcDisplayOffMinutes'
        if ($null -eq $displayOff -or "$displayOff" -eq '') { $displayOff = Get-FCSProp $screen 'AcDisplayOffMinutes' }
        $policyLocks = Test-FCSScreenLockConfigured -IdleSeconds $idle -SaverSecure $secureSaver -TimeoutSeconds $timeout -DisplayOffMinutes $displayOff
        if (-not $policyLocks) {
            $noSaver = ($null -eq $timeout -or "$timeout" -eq '' -or [int]$timeout -eq 0)
            if ($noSaver -and $secureSaver -ne $true) { $found.Add('Screen lock does not look configured.') }
            elseif ($secureSaver -ne $true) { $found.Add('Screensaver is not set to require a password.') }
            if ($null -ne $timeout -and "$timeout" -ne '' -and [int]$timeout -gt 900) {
                $found.Add('Screen lock timeout is longer than 15 minutes.')
            }
        }
        if ($null -ne $idle -and "$idle" -ne '' -and [int]$idle -gt 900) {
            $found.Add('The inactivity lock is longer than 15 minutes.')
        }
    }
    foreach ($entry in (ConvertTo-FCSList (Get-FCSProp $Assessment 'log' @()))) {
        if ((Get-FCSProp $entry 'Status') -eq 'error') {
            $found.Add(('{0} could not be read. See the check log.' -f [string](Get-FCSProp $entry 'Name' 'A check')))
        }
    }
    foreach ($line in (Get-FCSPasswordManagerFindings (Get-FCSProp $Assessment 'passwordManagers'))) { $found.Add($line) }
    foreach ($line in (Get-FCSBackupFindings (Get-FCSProp $Assessment 'backup'))) { $found.Add($line) }
    foreach ($line in (Get-FCSEndOfLifeFindings (Get-FCSProp (Get-FCSProp $Assessment 'software') 'Products'))) { $found.Add($line) }
    foreach ($line in (Get-FCSAccountFindings -Accounts (Get-FCSProp (Get-FCSProp $Assessment 'accounts') 'Accounts') -Profiles (Get-FCSProp (Get-FCSProp $Assessment 'accounts') 'Profiles') -SignIns (Get-FCSProp (Get-FCSProp $Assessment 'accounts') 'SignIns') -MainUser ([string](Get-FCSProp (Get-FCSProp $Assessment 'os') 'UserName' '')) -AsOf (Get-Date))) { $found.Add($line) }
    foreach ($line in (Get-FCSDeviceHistoryFindings (Get-FCSProp $Assessment 'deviceHistory'))) { $found.Add($line) }
    foreach ($line in (Get-FCSTaskReviewFindings (Get-FCSProp (Get-FCSProp $Assessment 'scheduledTasks') 'Tasks'))) { $found.Add($line) }
    foreach ($line in (Get-FCSWalletFindings (Get-FCSProp $Assessment 'cryptoWallets'))) { $found.Add($line) }
    foreach ($line in (Get-FCSHardeningFindings (Get-FCSProp (Get-FCSProp $Assessment 'hardening') 'items'))) { $found.Add($line) }
    foreach ($line in (Get-FCSExtensionFindings (Get-FCSProp (Get-FCSProp $Assessment 'browserExtensions') 'extensions'))) { $found.Add($line) }
    foreach ($line in (Get-FCSMalwareFindings (Get-FCSProp $Assessment 'malwareScan'))) { $found.Add($line) }
    if ($found.Count -eq 0) { $found.Add('No issues stood out in this list.') }
    foreach ($line in $found) { Write-Output $line }
}


# --- Elevation, software support, accounts ---------------------------------
$script:FCSSoftwareSupportAsOf = '2026-12-11'

function Get-FCSElevationDecision {
    param([bool]$IsElevated, [bool]$NonInteractive, [bool]$NoElevate)
    if ($IsElevated) { return 'continue' }
    if ($NoElevate) { return 'continue' }
    if ($NonInteractive) { return 'relaunch' }
    return 'prompt'
}

function Format-FCSQuotedArg {
    param([string]$Text)
    return '"' + ($Text -replace '"', '""') + '"'
}

function Convert-FCSFileBool {
    # Words that powershell -File can pass. Anything else keeps the default.
    param($Value, $Default = $true)
    if ($null -eq $Value) { return [bool]$Default }
    if ($Value -is [bool]) { return [bool]$Value }
    $text = ([string]$Value).Trim()
    if ($text.Length -eq 0) { return [bool]$Default }
    if ($text -match '^(?i)(\$true|true|1)$') { return $true }
    if ($text -match '^(?i)(\$false|false|0)$') { return $false }
    return [bool]$Default
}

function Get-FCSRelaunchArguments {
    # Never emit -Name:$true or -Name:$false. powershell.exe -File cannot bind those to [bool].
    param([string]$ScriptPath, $Bound)
    $pieces = New-Object System.Collections.Generic.List[string]
    $pieces.Add('-NoProfile')
    $pieces.Add('-ExecutionPolicy')
    $pieces.Add('Bypass')
    $pieces.Add('-File')
    $pieces.Add((Format-FCSQuotedArg $ScriptPath))
    $names = Get-FCSDictionaryKeys $Bound
    $sorted = New-Object System.Collections.Generic.List[string]
    foreach ($name in $names) { $sorted.Add([string]$name) }
    $sorted.Sort()
    foreach ($key in $sorted) {
        $value = $Bound[$key]
        if ($value -is [System.Management.Automation.SwitchParameter]) {
            if ($value.IsPresent) { $pieces.Add('-' + $key) }
        } elseif ($key -eq 'NoNetwork' -or $value -is [bool]) {
            $pieces.Add('-' + $key)
            if (Convert-FCSFileBool $value $true) { $pieces.Add('true') } else { $pieces.Add('false') }
        } else {
            $pieces.Add('-' + $key)
            $pieces.Add((Format-FCSQuotedArg ([string]$value)))
        }
    }
    return [string]::Join(' ', $pieces.ToArray())
}

function Start-FCSElevatedRelaunch {
    # Opens the same read-only script and waits. It does not change PC settings.
    # The exit code is the elevated window's exit code so a caller such as fcs-vulncheck.exe can use it.
    param([string]$ArgumentList)
    $proc = Start-Process -FilePath powershell.exe -Verb RunAs -ArgumentList $ArgumentList -Wait -PassThru
    if ($proc) { return [int]$proc.ExitCode }
    return 2
}

function Test-FCSNeeds64BitRelaunch {
    param([bool]$RunningOnWindows, [bool]$Is64BitOperatingSystem, [bool]$Is64BitProcess)
    if (-not $RunningOnWindows) { return $false }
    if ($Is64BitOperatingSystem -and -not $Is64BitProcess) { return $true }
    return $false
}

function Start-FCS64BitRelaunch {
    # 32-bit PowerShell on 64-bit Windows sees the wrong registry and Program Files. Relaunch the 64-bit host.
    param([string]$ArgumentList)
    $fcs64BitHost = Join-Path $env:WINDIR 'SysNative\WindowsPowerShell\v1.0\powershell.exe'
    $proc = Start-Process -FilePath $fcs64BitHost -ArgumentList $ArgumentList -Wait -PassThru
    if ($proc) { return [int]$proc.ExitCode }
    return 2
}

function Get-FCSProfileLocal {
    if ($script:FCSUserProfile) { return (Join-Path ([string]$script:FCSUserProfile) 'AppData\Local') }
    return [string]$env:LOCALAPPDATA
}

function Get-FCSProfileRoaming {
    if ($script:FCSUserProfile) { return (Join-Path ([string]$script:FCSUserProfile) 'AppData\Roaming') }
    return [string]$env:APPDATA
}

function Get-FCSUserRegRoot {
    if ($script:FCSSignedInSid) { return ('Registry::HKEY_USERS\' + [string]$script:FCSSignedInSid) }
    return 'HKCU:'
}

function Resolve-FCSProfilePath {
    param([string]$SignedInUser, [string]$ProfileImagePath, [string]$ElevatedProfile)
    if (-not [string]::IsNullOrWhiteSpace($ProfileImagePath)) { return $ProfileImagePath }
    if (-not [string]::IsNullOrWhiteSpace($SignedInUser)) { return ('C:\Users\' + $SignedInUser) }
    return [string]$ElevatedProfile
}

function Get-FCSForwardedParameters {
    # The elevated child must see the same answers and the same report folder.
    param($Intake, $Bound, [string]$ReportRoot)
    $copy = @{}
    if ($Bound) {
        foreach ($key in $Bound.Keys) { $copy[[string]$key] = $Bound[$key] }
    }
    $copy['ClientName'] = [string](Get-FCSProp $Intake 'ClientName' '')
    $copy['ContactPerson'] = [string](Get-FCSProp $Intake 'ContactPerson' '')
    $copy['ContactInfo'] = [string](Get-FCSProp $Intake 'ContactInfo' '')
    $copy['DeviceLabel'] = [string](Get-FCSProp $Intake 'DeviceLabel' '')
    $copy['DeviceUser'] = [string](Get-FCSProp $Intake 'DeviceUser' '')
    $copy['Location'] = [string](Get-FCSProp $Intake 'Location' '')
    $copy['Authorized'] = 'Y'
    $copy['Concern'] = [string](Get-FCSProp $Intake 'Concern' '')
    $copy['Technician'] = [string](Get-FCSProp $Intake 'Technician' '')
    if (-not [string]::IsNullOrWhiteSpace($ReportRoot)) { $copy['ReportRoot'] = $ReportRoot }
    return $copy
}

function Read-FCSInteractiveSession {
    # The person at the keyboard, not the account used for User Account Control.
    $elevated = [string]$env:USERNAME
    $computerUser = ''
    $explorerOwner = ''
    $quserName = ''
    try { $computerUser = [string](Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).UserName } catch { }
    try {
        $proc = Get-CimInstance -ClassName Win32_Process -Filter "Name='explorer.exe'" -ErrorAction Stop | Select-Object -First 1
        if ($proc) {
            $owner = Invoke-CimMethod -InputObject $proc -MethodName GetOwner -ErrorAction Stop
            if ($owner.User) {
                $explorerOwner = [string]$owner.User
                if ($owner.Domain) { $explorerOwner = [string]$owner.Domain + '\' + $explorerOwner }
            }
        }
    } catch { }
    try {
        $qtext = & quser.exe 2>&1 | Out-String
        $quserName = Get-FCSQuserName -Text $qtext
    } catch { }
    $choice = Resolve-FCSSignedInChoice -ComputerSystemUser $computerUser -ExplorerOwner $explorerOwner -QuserName $quserName -ElevatedUser $elevated
    $sid = ''
    $image = ''
    if ($choice.SignedInUser) {
        try {
            $user = Get-LocalUser -Name ([string]$choice.SignedInUser) -ErrorAction Stop
            $sid = [string]$user.SID
        } catch { }
        if ($sid) {
            try {
                $item = Get-ItemProperty -Path ('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\' + $sid) -Name ProfileImagePath -ErrorAction Stop
                $image = [string]$item.ProfileImagePath
            } catch { }
        }
    }
    $script:FCSSignedInUser = [string]$choice.SignedInUser
    $script:FCSElevatedUser = [string]$choice.ElevatedAs
    $script:FCSSignedInSid = $sid
    $script:FCSUserProfile = Resolve-FCSProfilePath -SignedInUser ([string]$choice.SignedInUser) -ProfileImagePath $image -ElevatedProfile ([string]$env:USERPROFILE)
}

function Get-FCSQuserName {
    param([string]$Text)
    foreach ($line in ([string]$Text -split "`r?`n")) {
        $trim = $line.Trim()
        if (-not $trim) { continue }
        if ($trim -match '^(?i)USERNAME\b') { continue }
        if ($trim -match '^>?([A-Za-z0-9._$-]+)') { return $Matches[1] }
    }
    return ''
}

function Get-FCSPasswordManagerCatalog {
    return @(
        @{ Name = 'Proton Pass'; Pattern = '(?i)Proton\s*Pass' }
        @{ Name = 'Bitwarden'; Pattern = '(?i)Bitwarden' }
        @{ Name = '1Password'; Pattern = '(?i)1Password' }
        @{ Name = 'LastPass'; Pattern = '(?i)LastPass' }
        @{ Name = 'Dashlane'; Pattern = '(?i)Dashlane' }
        @{ Name = 'Keeper'; Pattern = '(?i)\bKeeper\b' }
        @{ Name = 'KeePassXC'; Pattern = '(?i)KeePassXC' }
        @{ Name = 'KeePass'; Pattern = '(?i)KeePass(?!XC)' }
        @{ Name = 'NordPass'; Pattern = '(?i)NordPass' }
        @{ Name = 'RoboForm'; Pattern = '(?i)RoboForm' }
        @{ Name = 'Enpass'; Pattern = '(?i)Enpass' }
    )
}

function Get-FCSPasswordManagerHits {
    param($Products)
    $found = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    foreach ($product in (Copy-FCSListItems $Products)) {
        $name = [string](Get-FCSProp $product 'Name' '')
        if (-not $name) { continue }
        foreach ($item in (Get-FCSPasswordManagerCatalog)) {
            if ($seen.ContainsKey($item.Name)) { continue }
            if ($name -match $item.Pattern) {
                $seen[$item.Name] = $true
                $found.Add([ordered]@{ Name = $item.Name; Version = [string](Get-FCSProp $product 'Version' ''); Source = 'installed program' })
            }
        }
    }
    Write-Output -NoEnumerate $found
}

function Get-FCSPasswordManagerFindings {
    param($Result)
    if ($null -eq $Result) { return }
    $found = ConvertTo-FCSList (Get-FCSProp $Result 'Found')
    if ($found.Count -eq 0) { Write-Output 'No password manager was found.' }
}

# .NET end dates from https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core
# (page last updated 2026-12-08, read 2026-12-11). STS releases are supported for
# two years. .NET 9 ended 2026-11-10, not 2026-05-12. .NET 8 ended 2026-11-10.
# .NET 7 ended 2024-05-14. .NET 6 ended 2024-11-12. .NET 5 ended 2022-05-10.
# .NET Core 3.1 ended 2022-12-13. .NET 10 and .NET 11 were still in support.
function Get-FCSDotNetEndDate {
    param([int]$Major)
    if ($Major -ge 10) { return $null }
    if ($Major -eq 9) { return '2026-11-10' }
    if ($Major -eq 8) { return '2026-11-10' }
    if ($Major -eq 7) { return '2024-05-14' }
    if ($Major -eq 6) { return '2024-11-12' }
    if ($Major -eq 5) { return '2022-05-10' }
    if ($Major -eq 3) { return '2022-12-13' }
    if ($Major -eq 2) { return '2021-08-21' }
    if ($Major -le 1) { return '2019-06-27' }
    return $null
}

function Get-FCSEndOfLifeReport {
    param($Products)
    $groups = New-Object System.Collections.Generic.List[object]
    $index = @{}
    foreach ($product in (Copy-FCSListItems $Products)) {
        $name = [string](Get-FCSProp $product 'Name' '')
        if (-not $name) { continue }
        $family = $null
        $ended = $null
        $wording = 'out of support'
        if ($name -match '(?i)Targeting Pack|\bSDK\b|Diagnostic Pack|FX Resolver|\.NET Host\b') { continue }
        if ($name -match '(?i)Visual C\+\+ (2005|2008|2010|2012|2013)\b' -and $name -notmatch '(?i)2015|2017|2019|2022') {
            $family = 'Visual C++ ' + $Matches[1]
        } elseif ($name -notmatch '(?i)\.NET Framework' -and $name -match '(?i)(?:Windows Desktop Runtime|ASP\.NET Core|\.NET Runtime)[^\d]*([0-9]+)') {
            $major = [int]$Matches[1]
            $ended = Get-FCSDotNetEndDate $major
            if ($ended) { $family = '.NET ' + $major }
        } elseif ($name -match '(?i)\bPython\s+([0-9]+)\.([0-9]+)') {
            $pyMaj = [int]$Matches[1]
            $pyMin = [int]$Matches[2]
            $pyEnded = $false
            if ($pyMaj -lt 3) { $pyEnded = $true }
            elseif ($pyMaj -eq 3 -and $pyMin -le 10) { $pyEnded = $true }
            if ($pyEnded) {
                $family = 'Python ' + $pyMaj + '.' + $pyMin
                $wording = 'past end of life'
            }
        }
        if (-not $family) { continue }
        if (-not $index.ContainsKey($family)) {
            $bucket = [ordered]@{ Family = $family; Ended = $ended; Wording = $wording; Items = (New-Object System.Collections.Generic.List[string]) }
            $index[$family] = $bucket
            $groups.Add($bucket)
        }
        if (-not $index[$family].Items.Contains($name)) { $index[$family].Items.Add($name) }
    }
    Write-Output -NoEnumerate $groups
}

function Get-FCSEndOfLifeFindings {
    param($Products)
    $groups = Get-FCSEndOfLifeReport $Products
    $names = New-Object System.Collections.Generic.List[string]
    $total = 0
    foreach ($group in $groups) {
        $names.Add([string]$group.Family)
        $total = $total + $group.Items.Count
    }
    if ($total -lt 1) { return }
    $noun = 'items'
    if ($total -eq 1) { $noun = 'item' }
    Write-Output ('Out-of-support runtimes: ' + [string]::Join(', ', $names.ToArray()) + ' (' + $total + ' ' + $noun + '). Software support table copied ' + $script:FCSSoftwareSupportAsOf + '.')
}

function Get-FCSBackupFindings {
    param($Backup)
    if ($null -eq $Backup) { return }
    $evident = $false
    if ((Get-FCSProp $Backup 'FileHistory') -eq 'on') { $evident = $true }
    if ((Get-FCSProp $Backup 'OneDriveKfm') -eq 'on') { $evident = $true }
    if ((Get-FCSProp $Backup 'WindowsBackup') -eq 'present') { $evident = $true }
    if ((ConvertTo-FCSList (Get-FCSProp $Backup 'ThirdParty')).Count -gt 0) { $evident = $true }
    $restore = Get-FCSProp $Backup 'SystemRestore'
    $count = Get-FCSProp $restore 'Count'
    if ($null -ne $count -and "$count" -ne '' -and [int]$count -gt 0) { $evident = $true }
    $restoreStatus = [string](Get-FCSProp $restore 'CheckStatus' '')
    if ($restoreStatus -eq 'ok' -and $null -ne $count -and "$count" -ne '' -and [int]$count -eq 0) {
        Write-Output 'System Restore has no restore points.'
    }
    if ($evident) { return }
    if ($restoreStatus -eq 'needs admin') {
        Write-Output 'No backup was evident from File History, OneDrive folder backup, or a backup program. System Restore needs admin to read.'
    } else {
        Write-Output 'No backup was evident.'
    }
}

function Get-FCSShortName {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return '' }
    $short = $Name.Trim()
    if ($short -match '\\') { $short = ($short -split '\\')[-1] }
    return $short
}

function Get-FCSDaysSince {
    param($When, [datetime]$AsOf)
    if ($null -eq $When -or "$When" -eq '') { return $null }
    $parsed = $null
    if ($When -is [datetime]) { $parsed = $When }
    else {
        try { $parsed = [datetime]::Parse([string]$When) } catch { return $null }
    }
    return [int][Math]::Floor(($AsOf.Date - $parsed.Date).TotalDays)
}

function Add-FCSAccountReason {
    param($Account, [string]$Reason)
    if (-not $Account.Contains('reasons') -or $null -eq $Account['reasons']) {
        $Account['reasons'] = (New-Object System.Collections.Generic.List[string])
    }
    if (-not $Account['reasons'].Contains($Reason)) { $Account['reasons'].Add($Reason) }
}

function Get-FCSLaterIso {
    param($Left, $Right)
    if ($null -eq $Left -or "$Left" -eq '') { return $Right }
    if ($null -eq $Right -or "$Right" -eq '') { return $Left }
    if ([string]$Right -gt [string]$Left) { return [string]$Right }
    return [string]$Left
}

function Test-FCSSameAccount {
    param($Account, $Row)
    $name = (Get-FCSShortName ([string](Get-FCSProp $Account 'name' ''))).ToLower()
    $rowName = (Get-FCSShortName ([string](Get-FCSProp $Row 'account' ''))).ToLower()
    if ($name -and $rowName -and $name -eq $rowName) { return $true }
    $sid = [string](Get-FCSProp $Account 'sid' '')
    $rowSid = [string](Get-FCSProp $Row 'sid' '')
    if ($sid -and $rowSid -and $sid -eq $rowSid) { return $true }
    return $false
}

function Update-FCSAccountLastUse {
    # Microsoft accounts often have a null LastLogon. Use the latest of LastLogon,
    # the profile LastUseTime, a loaded profile, and the last 4624 for that SID.
    # The signed-in user is in use right now.
    param($Accounts, $Profiles, $SignIns, [string]$MainUser, [datetime]$AsOf)
    $main = (Get-FCSShortName $MainUser).ToLower()
    $nowIso = $AsOf.ToString('yyyy-MM-ddTHH:mm:ss')
    foreach ($account in (Copy-FCSListItems $Accounts)) {
        if (-not ($account -is [System.Collections.IDictionary])) { continue }
        $best = Get-FCSProp $account 'lastLogon'
        $sid = [string](Get-FCSProp $account 'sid' '')
        $name = (Get-FCSShortName ([string](Get-FCSProp $account 'name' ''))).ToLower()
        foreach ($profile in (Copy-FCSListItems $Profiles)) {
            $profileSid = [string](Get-FCSProp $profile 'sid' '')
            $linked = (Get-FCSShortName ([string](Get-FCSProp $profile 'accountName' ''))).ToLower()
            $match = $false
            if ($sid -and $profileSid -and $sid -eq $profileSid) { $match = $true }
            elseif ($name -and $linked -and $name -eq $linked) { $match = $true }
            if (-not $match) { continue }
            $best = Get-FCSLaterIso $best (Get-FCSProp $profile 'lastUseTime')
            if ((Get-FCSProp $profile 'loaded') -eq $true) { $best = Get-FCSLaterIso $best $nowIso }
        }
        foreach ($ok in (ConvertTo-FCSList (Get-FCSProp $SignIns 'successful'))) {
            if (-not (Test-FCSSameAccount $account $ok)) { continue }
            $best = Get-FCSLaterIso $best (Get-FCSProp $ok 'last')
        }
        if (($null -eq $best -or "$best" -eq '') -and $name -and $name -eq $main) { $best = $nowIso }
        if ($null -ne $best -and "$best" -ne '') { $account['lastLogon'] = [string]$best }
    }
}

function Get-FCSAccountFindings {
    param($Accounts, $Profiles, $SignIns, [string]$MainUser, [datetime]$AsOf = ([datetime]'2026-12-11'))
    Update-FCSAccountLastUse -Accounts $Accounts -Profiles $Profiles -SignIns $SignIns -MainUser $MainUser -AsOf $AsOf
    $main = (Get-FCSShortName $MainUser).ToLower()
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($account in (Copy-FCSListItems $Accounts)) {
        if (-not ($account -is [System.Collections.IDictionary])) { continue }
        if ($account.Contains('reasons')) { $account['reasons'] = (New-Object System.Collections.Generic.List[string]) }
        $name = [string](Get-FCSProp $account 'name' '')
        $enabled = (Get-FCSProp $account 'enabled') -eq $true
        $admin = (Get-FCSProp $account 'admin') -eq $true
        $guest = (Get-FCSProp $account 'guest') -eq $true -or $name.ToLower() -eq 'guest'
        $builtIn = (Get-FCSProp $account 'builtInAdministrator') -eq $true
        if ($enabled -and $guest) { Add-FCSAccountReason $account 'Guest account is enabled' }
        if ($enabled -and $builtIn) { Add-FCSAccountReason $account 'Built-in Administrator account is enabled' }
        if ($admin -and $name.ToLower() -eq $main -and $main -ne '') { Add-FCSAccountReason $account 'Signed-in user is a local administrator. A standard daily account is safer' }
        elseif ($admin -and $name.ToLower() -ne $main) { Add-FCSAccountReason $account 'Admin account other than the main user' }
        $createdDays = Get-FCSDaysSince (Get-FCSProp $account 'created') $AsOf
        if ($null -ne $createdDays -and $createdDays -ge 0 -and $createdDays -le 30) {
            if ($createdDays -eq 0) { Add-FCSAccountReason $account 'Created today' }
            elseif ($createdDays -eq 1) { Add-FCSAccountReason $account 'Created 1 day ago' }
            else { Add-FCSAccountReason $account ('Created ' + $createdDays + ' days ago') }
        }
        $isMain = ($name.ToLower() -eq $main -and $main -ne '')
        $kind = [string](Get-FCSProp $account 'accountKind' '')
        $microsoft = ($kind -eq 'microsoft' -or $kind -eq 'MicrosoftAccount')
        if ($enabled) {
            $last = Get-FCSProp $account 'lastLogon'
            if ($null -eq $last -or "$last" -eq '') {
                if (-not $isMain) { Add-FCSAccountReason $account 'Enabled but never used' }
            } else {
                $idle = Get-FCSDaysSince $last $AsOf
                if ($null -ne $idle -and $idle -ge 90) { Add-FCSAccountReason $account ('Enabled but unused for ' + $idle + ' days') }
            }
            # Password expiry is not expected for Microsoft accounts, and it is
            # not required for a normal local account. Flag it only for an
            # enabled local administrator who is not the main user.
            if ((Get-FCSProp $account 'passwordNeverExpires') -eq $true -and $admin -and -not $microsoft -and -not $isMain) {
                Add-FCSAccountReason $account 'Password never expires'
            }
            if ((Get-FCSProp $account 'passwordRequired') -eq $false) { Add-FCSAccountReason $account 'Password is not required' }
        }
        foreach ($ok in (ConvertTo-FCSList (Get-FCSProp $SignIns 'successful' @()))) {
            if (-not (Test-FCSSameAccount $account $ok)) { continue }
            foreach ($src in (ConvertTo-FCSList (Get-FCSProp $ok 'sources' @()))) {
                $ip = [string](Get-FCSProp $src 'ip' '')
                $kind = 0
                $rawKind = Get-FCSProp $src 'logonType'
                if ($null -ne $rawKind -and "$rawKind" -ne '') { $kind = [int]$rawKind }
                $remote = $ip -and $ip -ne '-' -and $ip -ne '127.0.0.1' -and $ip -ne '::1' -and $ip -notmatch '^fe80:'
                if ($remote -and $kind -eq 10) { Add-FCSAccountReason $account 'Remote Desktop sign-in from another computer' }
                elseif ($remote -and $kind -eq 3) { Add-FCSAccountReason $account 'Network sign-in from another computer' }
            }
        }
        foreach ($bad in (ConvertTo-FCSList (Get-FCSProp $SignIns 'failed' @()))) {
            if (-not (Test-FCSSameAccount $account $bad)) { continue }
            foreach ($src in (ConvertTo-FCSList (Get-FCSProp $bad 'sources' @()))) {
                $count = Get-FCSProp $src 'count'
                $day = [string](Get-FCSProp $src 'day' '')
                if ($null -ne $count -and [int]$count -ge 10) {
                    $text = [string]$count + ' failed sign-ins'
                    if ($day) { $text = $text + ' on ' + $day }
                    Add-FCSAccountReason $account $text
                }
            }
        }
        foreach ($change in (ConvertTo-FCSList (Get-FCSProp $SignIns 'changes' @()))) {
            $eventId = Get-FCSProp $change 'eventId'
            if ("$eventId" -ne '4732') { continue }
            if (-not (Test-FCSSameAccount $account $change)) { continue }
            Add-FCSAccountReason $account 'Added to Administrators'
        }
        foreach ($profile in (Copy-FCSListItems $Profiles)) {
            $linked = [string](Get-FCSProp $profile 'accountName' '')
            if ($linked.ToLower() -ne $name.ToLower()) { continue }
            if ((Get-FCSProp $profile 'temporary') -eq $true) { Add-FCSAccountReason $account 'Temporary profile on disk' }
            if ((Get-FCSProp $profile 'orphan') -eq $true) { Add-FCSAccountReason $account 'Profile does not match a current account' }
        }
        $reasons = $account['reasons']
        $reasonCount = 0
        if ($reasons) { $reasonCount = $reasons.Count }
        if ($reasonCount -gt 0) {
            $account['verdict'] = 'Worth a look'
            foreach ($reason in $reasons) { $lines.Add($name + ': ' + $reason + '.') }
        } else {
            $account['verdict'] = 'Looks normal'
            if (-not $account.Contains('reasons')) { $account['reasons'] = (New-Object System.Collections.Generic.List[string]) }
        }
    }
    foreach ($profile in (Copy-FCSListItems $Profiles)) {
        $path = [string](Get-FCSProp $profile 'path' '')
        if (Test-FCSSkipProfile -Path $path -Sid ([string](Get-FCSProp $profile 'sid' '')) -Special (Get-FCSProp $profile 'special')) { continue }
        $linked = [string](Get-FCSProp $profile 'accountName' '')
        if ($linked) { continue }
        if ((Get-FCSProp $profile 'temporary') -eq $true) { $lines.Add('Profile ' + $path + ' is worth a look: temporary profile.') }
        elseif ((Get-FCSProp $profile 'orphan') -eq $true) { $lines.Add('Profile ' + $path + ' is worth a look: it does not match a current account.') }
    }
    foreach ($line in $lines) { Write-Output $line }
}

function Test-FCSNoiseAccount {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $true }
    if ($Name.EndsWith('$')) { return $true }
    $upper = $Name.ToUpper()
    if ($upper -eq 'ANONYMOUS LOGON' -or $upper -eq 'SYSTEM' -or $upper -eq 'LOCAL SERVICE' -or $upper -eq 'NETWORK SERVICE') { return $true }
    if ($upper.StartsWith('DWM-') -or $upper.StartsWith('UMFD-')) { return $true }
    return $false
}

function ConvertTo-FCSIso {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    if ($Value -is [datetime]) {
        if ($Value.Year -ge 9999 -or $Value.Year -le 1601) { return $null }
        return $Value.ToString('yyyy-MM-ddTHH:mm:ss')
    }
    return [string]$Value
}

function Get-FCSPasswordManagers {
    $hits = Get-FCSPasswordManagerHits -Products (Get-FCSProp (Get-FCSInstalledSoftware) 'Products')
    $console = 'No password manager was found.'
    if ($hits.Count -gt 0) {
        $names = New-Object System.Collections.Generic.List[string]
        foreach ($hit in $hits) { $names.Add([string]$hit.Name) }
        $console = [string]::Join(', ', $names.ToArray())
    }
    return [ordered]@{ Found = $hits; ConsoleResult = $console }
}

function Get-FCSBackupThirdPartyHits {
    param($Products)
    $catalog = @(
        @{ Name = 'Backblaze'; Pattern = '(?i)Backblaze' }
        @{ Name = 'Carbonite'; Pattern = '(?i)Carbonite' }
        @{ Name = 'Acronis'; Pattern = '(?i)Acronis' }
        @{ Name = 'Macrium'; Pattern = '(?i)Macrium' }
        @{ Name = 'Veeam'; Pattern = '(?i)Veeam' }
        @{ Name = 'iDrive'; Pattern = '(?i)iDrive' }
    )
    $found = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    foreach ($product in (Copy-FCSListItems $Products)) {
        $name = [string](Get-FCSProp $product 'Name' '')
        foreach ($item in $catalog) {
            if ($seen.ContainsKey($item.Name)) { continue }
            if ($name -and $name -match $item.Pattern) {
                $seen[$item.Name] = $true
                $found.Add([ordered]@{ Name = $item.Name; Version = [string](Get-FCSProp $product 'Version' '') })
            }
        }
    }
    Write-Output -NoEnumerate $found
}

function Get-FCSBackupStatus {
    param($Products, [bool]$IsAdmin)
    $fileHistory = 'off'
    try {
        $cfg = Join-Path (Get-FCSProfileLocal) 'Microsoft\Windows\FileHistory\Configuration\Config1.xml'
        if (Test-Path -LiteralPath $cfg) { $fileHistory = 'on' }
        $svc = Get-Service -Name fhsvc -ErrorAction Stop
        if ([string]$svc.StartType -eq 'Automatic' -or [string]$svc.Status -eq 'Running') { $fileHistory = 'on' }
    } catch { }
    $kfm = 'off'
    try {
        $shell = Get-ItemProperty -Path ((Get-FCSUserRegRoot) + '\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders') -ErrorAction Stop
        foreach ($propName in @('Desktop','Personal','My Pictures')) {
            $prop = $shell.PSObject.Properties[$propName]
            if ($prop -and [string]$prop.Value -match '(?i)\\OneDrive') { $kfm = 'on' }
        }
    } catch { }
    $windowsBackup = 'not found'
    if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsBackup') { $windowsBackup = 'present' }
    $restore = [ordered]@{ CheckStatus = 'ok'; Count = 0; Latest = $null }
    if (-not $IsAdmin) {
        $restore = [ordered]@{ CheckStatus = 'needs admin'; Count = $null; Latest = $null }
    } else {
        try {
            $points = @(Get-ComputerRestorePoint -ErrorAction Stop)
            $restore.Count = $points.Count
        } catch {
            if (Test-FCSNeedsAdminMessage $_.Exception.Message) { $restore.CheckStatus = 'needs admin' }
        }
    }
    $third = Get-FCSBackupThirdPartyHits $Products
    $bits = New-Object System.Collections.Generic.List[string]
    $bits.Add('File History ' + $fileHistory)
    $bits.Add('OneDrive folder backup ' + $kfm)
    if ($third.Count -gt 0) { $bits.Add($third.Count.ToString() + ' backup program(s)') }
    return [ordered]@{
        FileHistory = $fileHistory
        OneDriveKfm = $kfm
        WindowsBackup = $windowsBackup
        SystemRestore = $restore
        ThirdParty = $third
        ConsoleResult = [string]::Join('; ', $bits.ToArray())
    }
}

function New-FCSAccountRecord {
    param($User, [bool]$IsAdminFlag)
    $sid = ''
    if ($User.SID) { $sid = [string]$User.SID }
    $rid = 0
    if ($sid -match '-(\d+)$') { $rid = [int]$Matches[1] }
    $name = [string]$User.Name
    $never = $false
    $expires = $null
    if ($User.PSObject.Properties['PasswordExpires']) {
        $expires = ConvertTo-FCSIso $User.PasswordExpires
        if ($null -eq $User.PasswordExpires) { $never = $true }
        elseif ($User.PasswordExpires -is [datetime] -and $User.PasswordExpires.Year -ge 9999) { $never = $true; $expires = $null }
    }
    $kind = 'local'
    if ($User.PSObject.Properties['PrincipalSource'] -and [string]$User.PrincipalSource -eq 'MicrosoftAccount') { $kind = 'microsoft' }
    $guest = ($rid -eq 501) -or ($name.ToLower() -eq 'guest')
    return [ordered]@{
        name = $name
        enabled = [bool]$User.Enabled
        admin = $IsAdminFlag
        sid = $sid
        rid = $rid
        created = $null
        lastLogon = (ConvertTo-FCSIso $User.LastLogon)
        passwordLastSet = (ConvertTo-FCSIso $User.PasswordLastSet)
        passwordNeverExpires = $never
        passwordExpires = $expires
        passwordRequired = [bool]$User.PasswordRequired
        accountKind = $kind
        builtInAdministrator = ($rid -eq 500)
        guest = $guest
        verdict = 'Looks normal'
        reasons = (New-Object System.Collections.Generic.List[string])
    }
}

function Get-FCSSidRid {
    param([string]$Sid)
    if ($Sid -match '-(\d+)$') { return [int]$Matches[1] }
    return $null
}

function Test-FCSSkipProfile {
    param([string]$Path, [string]$Sid, $Special)
    if ($Special -eq $true) { return $true }
    if ($Path -match '(?i)\\Windows\\ServiceProfiles\\') { return $true }
    if ($Sid -eq 'S-1-5-18' -or $Sid -eq 'S-1-5-19' -or $Sid -eq 'S-1-5-20') { return $true }
    if ($Sid -match '(?i)^S-1-5-80-') { return $true }
    return $false
}

function Resolve-FCSAdminAccounts {
    # Match Administrators members to local users by SID first. A Microsoft
    # account is often listed as MicrosoftAccount\... or COMPUTER\name, so the
    # short name does not equal the local user name.
    param($Accounts, $Members)
    $memberSids = @{}
    $memberNames = @{}
    foreach ($member in (Copy-FCSListItems $Members)) {
        $sid = [string](Get-FCSProp $member 'Sid' '')
        if (-not $sid) { $sid = [string](Get-FCSProp $member 'SID' '') }
        if ($sid) { $memberSids[$sid] = $true }
        $short = (Get-FCSShortName ([string](Get-FCSProp $member 'Name' ''))).ToLower()
        if ($short) { $memberNames[$short] = $true }
    }
    foreach ($account in (Copy-FCSListItems $Accounts)) {
        if (-not ($account -is [System.Collections.IDictionary])) { continue }
        $sid = [string](Get-FCSProp $account 'sid' '')
        $name = (Get-FCSShortName ([string](Get-FCSProp $account 'name' ''))).ToLower()
        $isAdmin = $false
        if ($sid -and $memberSids.ContainsKey($sid)) { $isAdmin = $true }
        elseif ($name -and $memberNames.ContainsKey($name)) { $isAdmin = $true }
        $account['admin'] = $isAdmin
        if ($sid -and $null -eq (Get-FCSProp $account 'rid')) { $account['rid'] = (Get-FCSSidRid $sid) }
    }
}

function Add-FCSMemberAccountDetails {
    param($Members, $Accounts)
    $bySid = @{}
    $byName = @{}
    foreach ($account in (Copy-FCSListItems $Accounts)) {
        $sid = [string](Get-FCSProp $account 'sid' '')
        if ($sid) { $bySid[$sid] = $account }
        $name = (Get-FCSShortName ([string](Get-FCSProp $account 'name' ''))).ToLower()
        if ($name) { $byName[$name] = $account }
    }
    foreach ($member in (Copy-FCSListItems $Members)) {
        if (-not ($member -is [System.Collections.IDictionary])) { continue }
        $sid = [string](Get-FCSProp $member 'Sid' '')
        $account = $null
        if ($sid -and $bySid.ContainsKey($sid)) { $account = $bySid[$sid] }
        if (-not $account) {
            $short = (Get-FCSShortName ([string](Get-FCSProp $member 'Name' ''))).ToLower()
            $mail = ''
            if ($short -match '^([^@]+)@') { $mail = $Matches[1].ToLower() }
            if ($short -and $byName.ContainsKey($short)) { $account = $byName[$short] }
            elseif ($mail -and $byName.ContainsKey($mail)) { $account = $byName[$mail] }
        }
        if ($account) {
            if (-not $sid) { $sid = [string](Get-FCSProp $account 'sid' '') }
            if ($sid) { $member['Sid'] = $sid }
            $member['Enabled'] = (Get-FCSProp $account 'enabled')
            $rid = Get-FCSProp $account 'rid'
            if ($null -eq $rid -or "$rid" -eq '') { $rid = Get-FCSSidRid $sid }
            $member['Rid'] = $rid
        } elseif ($sid) {
            $member['Rid'] = Get-FCSSidRid $sid
        }
    }
}

function Get-FCSNetLocalGroupMembers {
    param([string]$Text)
    $members = New-Object System.Collections.Generic.List[object]
    $inList = $false
    foreach ($line in ($Text -split "`r?`n")) {
        if ($line -match '^-+$') { $inList = $true; continue }
        if (-not $inList) { continue }
        $trim = $line.Trim()
        if (-not $trim) { continue }
        if ($trim -like 'The command completed*') { break }
        $members.Add([ordered]@{ Name = $trim; Sid = ''; Class = 'User'; Enabled = $null; Rid = $null })
    }
    Write-Output -NoEnumerate $members
}

function Get-FCSTaskAccountSid {
    param([string]$Text)
    if ($Text -match 'S-1-5-21-[0-9]+(?:-[0-9]+)+') { return $Matches[0] }
    return ''
}

function Get-FCSRemovedAccountTaskFindings {
    param($Tasks, $AccountSids)
    $seen = @{}
    foreach ($task in (Copy-FCSListItems $Tasks)) {
        $name = [string](Get-FCSProp $task 'Name' '')
        $sid = [string](Get-FCSProp $task 'Sid' '')
        if (-not $sid) { $sid = Get-FCSTaskAccountSid ($name + ' ' + [string](Get-FCSProp $task 'Command' '')) }
        if (-not $sid) { continue }
        if ($AccountSids -and $AccountSids.ContainsKey($sid)) { continue }
        if ($seen.ContainsKey($sid + '|' + $name)) { continue }
        $seen[$sid + '|' + $name] = $true
        Write-Output ('Scheduled task ''' + $name + ''' is for a removed account.')
    }
}

function Get-FCSAccountsAndSignIns {
    param([bool]$IsAdmin, [string]$MainUser)
    $adminMembers = New-Object System.Collections.Generic.List[object]
    try {
        $adminBlock = Get-FCSLocalAdministrators
        foreach ($member in (Copy-FCSListItems (Get-FCSProp $adminBlock 'Members'))) { $adminMembers.Add($member) }
    } catch { }
    $accounts = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($user in @(Get-LocalUser -ErrorAction Stop)) {
            $accounts.Add((New-FCSAccountRecord -User $user -IsAdminFlag $false))
        }
    } catch {
        foreach ($user in @(Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction Stop)) {
            $accounts.Add([ordered]@{
                name = [string]$user.Name
                enabled = -not [bool]$user.Disabled
                admin = $false
                sid = [string]$user.SID
                rid = $(if ([string]$user.SID -match '-(\d+)$') { [int]$Matches[1] } else { 0 })
                created = $null
                lastLogon = $null
                passwordLastSet = $null
                passwordNeverExpires = -not [bool]$user.PasswordExpires
                passwordExpires = $null
                passwordRequired = [bool]$user.PasswordRequired
                accountKind = 'local'
                builtInAdministrator = ([string]$user.SID -match '-500$')
                guest = ($user.Name -eq 'Guest')
                verdict = 'Looks normal'
                reasons = (New-Object System.Collections.Generic.List[string])
            })
        }
    }
    Resolve-FCSAdminAccounts -Accounts $accounts -Members $adminMembers
    Add-FCSMemberAccountDetails -Members $adminMembers -Accounts $accounts
    $known = @{}
    foreach ($account in $accounts) { if ($account.sid) { $known[$account.sid] = [string]$account.name } }
    $profiles = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($profile in @(Get-CimInstance -ClassName Win32_UserProfile -ErrorAction Stop)) {
            $path = [string]$profile.LocalPath
            $sid = [string]$profile.SID
            $special = [bool]$profile.Special
            if (Test-FCSSkipProfile -Path $path -Sid $sid -Special $special) { continue }
            $leaf = ''
            if ($path) { $leaf = Split-Path -Leaf $path }
            $temp = $false
            if ($leaf -match '(?i)^TEMP(\.|$)') { $temp = $true }
            $orphan = -not $known.ContainsKey($sid)
            $linked = $null
            if ($known.ContainsKey($sid)) { $linked = $known[$sid] }
            $profiles.Add([ordered]@{
                path = $path
                sid = $sid
                lastUseTime = (ConvertTo-FCSIso $profile.LastUseTime)
                special = $special
                loaded = [bool]$profile.Loaded
                accountName = $linked
                orphan = $orphan
                temporary = $temp
            })
        }
    } catch { }
    $signIns = [ordered]@{
        readable = $false
        windowDays = 30
        successful = (New-Object System.Collections.Generic.List[object])
        failed = (New-Object System.Collections.Generic.List[object])
        changes = (New-Object System.Collections.Generic.List[object])
    }
    if (-not $IsAdmin) {
        $signIns.readable = $false
    } else {
        try {
            $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = @(4624,4625,4720,4726,4732,4738); StartTime = (Get-Date).AddDays(-30) } -MaxEvents 3000 -ErrorAction Stop)
            $signIns = ConvertTo-FCSSignInSummary -Events $events
            $signIns.readable = $true
        } catch {
            $signIns.readable = $false
            $signIns['error'] = [string]$_.Exception.Message
        }
    }
    $null = Get-FCSAccountFindings -Accounts $accounts -Profiles $profiles -SignIns $signIns -MainUser $MainUser -AsOf (Get-Date)
    $console = ($accounts.Count.ToString() + ' local accounts')
    $signInNote = ''
    if (-not $IsAdmin) {
        $console = $console + '; sign-in history needs admin'
        $signInNote = 'Sign-in history in the Security log needs an administrator window. The account list was still read.'
    } elseif ($signIns.Contains('error') -and $signIns['error']) {
        $signInNote = 'Sign-in history could not be read: ' + [string]$signIns['error']
        $console = $console + '; sign-in history could not be read'
    }
    $result = [ordered]@{
        Accounts = $accounts
        Profiles = $profiles
        SignIns = $signIns
        SignInNote = $signInNote
        ConsoleResult = $console
    }
    if ($signInNote) { $result['CheckMessage'] = $signInNote }
    $script:FCSKnownAccountSids = @{}
    $script:FCSKnownAccountNames = @{}
    foreach ($account in $accounts) {
        $knownSid = [string](Get-FCSProp $account 'sid' '')
        $knownName = (Get-FCSShortName ([string](Get-FCSProp $account 'name' ''))).ToLower()
        if ($knownSid) { $script:FCSKnownAccountSids[$knownSid] = $true }
        if ($knownName) { $script:FCSKnownAccountNames[$knownName] = $true }
    }
    return $result
}

function Test-FCSEventNoise {
    param([string]$Account)
    return (Test-FCSNoiseAccount $Account)
}

function ConvertTo-FCSSignInSummary {
    param($Events)
    $success = @{}
    $failed = @{}
    $changes = New-Object System.Collections.Generic.List[object]
    foreach ($event in $Events) {
        if ($null -eq $event) { continue }
        $id = 0
        if ($event.Id) { $id = [int]$event.Id } elseif ($event.eventId) { $id = [int]$event.eventId }
        $when = $null
        if ($event.TimeCreated) { $when = $event.TimeCreated } elseif ($event.time) { $when = $event.time }
        $iso = ConvertTo-FCSIso $when
        $day = ''
        if ($when -is [datetime]) { $day = $when.ToString('yyyy-MM-dd') }
        elseif ($iso -and $iso.Length -ge 10) { $day = $iso.Substring(0, 10) }
        $account = ''
        $logonType = 0
        $ip = ''
        $station = ''
        $eventSid = ''
        if ($event -is [System.Collections.IDictionary]) {
            $account = [string](Get-FCSProp $event 'account' '')
            $eventSid = [string](Get-FCSProp $event 'sid' '')
            $rawType = Get-FCSProp $event 'logonType'
            if ($null -ne $rawType -and "$rawType" -ne '') { $logonType = [int]$rawType }
            $ip = [string](Get-FCSProp $event 'ip' '')
            $station = [string](Get-FCSProp $event 'workstation' '')
        } elseif ($event.Properties) {
            $propCount = $event.Properties.Count
            if ($id -eq 4624 -and $propCount -gt 18) {
                # 4624: TargetUserSid 4, TargetUserName 5, LogonType 8, WorkstationName 11, IpAddress 18.
                $eventSid = [string]$event.Properties[4].Value
                $account = [string]$event.Properties[5].Value
                $logonType = [int]$event.Properties[8].Value
                $station = [string]$event.Properties[11].Value
                $ip = [string]$event.Properties[18].Value
            } elseif ($id -eq 4625 -and $propCount -gt 19) {
                # 4625: TargetUserSid 4, TargetUserName 5, LogonType 10, WorkstationName 13, IpAddress 19.
                $eventSid = [string]$event.Properties[4].Value
                $account = [string]$event.Properties[5].Value
                $logonType = [int]$event.Properties[10].Value
                $station = [string]$event.Properties[13].Value
                $ip = [string]$event.Properties[19].Value
            }
        }
        if ($id -in 4720,4726,4732,4738) {
            if (-not $account -and $event.Message) {
                $names = [regex]::Matches([string]$event.Message, '(?m)Account Name:\s*(\S+)')
                if ($names.Count -gt 0) { $account = $names[$names.Count - 1].Groups[1].Value }
            }
            if (Test-FCSNoiseAccount $account) { continue }
            $detail = 'account changed'
            if ($id -eq 4720) { $detail = 'account created' }
            elseif ($id -eq 4726) { $detail = 'account deleted' }
            elseif ($id -eq 4732) { $detail = 'added to Administrators' }
            $changes.Add([ordered]@{ eventId = $id; time = $iso; account = (Get-FCSShortName $account); detail = $detail })
            continue
        }
        if (Test-FCSNoiseAccount $account) { continue }
        $account = Get-FCSShortName $account
        if ($id -eq 4624) {
            if (-not $success.ContainsKey($account)) {
                $success[$account] = [ordered]@{ account = $account; sid = $eventSid; count = 0; first = $iso; last = $iso; logonTypes = (New-Object System.Collections.Generic.List[int]); sources = (New-Object System.Collections.Generic.List[object]) }
            }
            $row = $success[$account]
            if ($eventSid -and -not $row.sid) { $row.sid = $eventSid }
            $row.count = [int]$row.count + 1
            if ($iso -and ((-not $row.first) -or $iso -lt [string]$row.first)) { $row.first = $iso }
            if ($iso -and ((-not $row.last) -or $iso -gt [string]$row.last)) { $row.last = $iso }
            if (-not $row.logonTypes.Contains($logonType)) { $row.logonTypes.Add($logonType) }
            if ($logonType -eq 3 -or $logonType -eq 10) {
                $row.sources.Add([ordered]@{ logonType = $logonType; ip = $ip; workstation = $station; count = 1 })
            }
        } elseif ($id -eq 4625) {
            $key = $account + '|' + $day + '|' + $ip + '|' + $station
            if (-not $failed.ContainsKey($key)) {
                $failed[$key] = [ordered]@{ account = $account; sid = $eventSid; day = $day; ip = $ip; workstation = $station; count = 0 }
            }
            $failed[$key].count = [int]$failed[$key].count + 1
        }
    }
    $failedRows = @{}
    foreach ($item in $failed.Values) {
        $acct = [string]$item.account
        if (-not $failedRows.ContainsKey($acct)) {
            $failedRows[$acct] = [ordered]@{ account = $acct; sid = [string]$item.sid; count = 0; sources = (New-Object System.Collections.Generic.List[object]) }
        }
        $failedRows[$acct].count = [int]$failedRows[$acct].count + [int]$item.count
        $failedRows[$acct].sources.Add([ordered]@{ ip = [string]$item.ip; workstation = [string]$item.workstation; count = [int]$item.count; day = [string]$item.day })
    }
    $okList = New-Object System.Collections.Generic.List[object]
    foreach ($row in $success.Values) { $okList.Add($row) }
    $badList = New-Object System.Collections.Generic.List[object]
    foreach ($row in $failedRows.Values) { $badList.Add($row) }
    return [ordered]@{ readable = $true; windowDays = 30; successful = $okList; failed = $badList; changes = $changes }
}


# --- Device history, task review, confirmations, wallets -----------------

function Test-FCSRandomTaskName {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    $n = $Name.Trim()
    if ($n -match '^[{(]?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}[)}]?$') { return $true }
    if ($n -match '^[0-9A-Fa-f]{16,}$') { return $true }
    $letters = ($n -replace '[^A-Za-z]', '')
    if ($letters.Length -ge 8) {
        $vowels = ([regex]::Matches($letters, '[AEIOUaeiou]')).Count
        if ($vowels -eq 0) { return $true }
    }
    return $false
}

function Test-FCSUserWritablePath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $p = $Path.ToLower()
    if ($p -match '\\appdata\\') { return $true }
    if ($p -match '\\temp\\' -or $p -match '\\tmp\\') { return $true }
    if ($p -match '\\downloads\\') { return $true }
    if ($p -match '\\users\\public\\') { return $true }
    if ($p -match '\\programdata\\[^\\]+$') { return $true }
    return $false
}

function Test-FCSKnownSigner {
    param([string]$Signer)
    if ([string]::IsNullOrWhiteSpace($Signer)) { return $false }
    return [bool]($Signer -match '(?i)Google|Microsoft|Brave|Adobe|Zoom Video|Dell')
}

function Test-FCSUpdaterHint {
    param([string]$Name, [string]$Exe)
    $blob = ($Name + ' ' + $Exe)
    return [bool]($blob -match '(?i)update|updater|onedrive|office|edge|brave|adobe|zoom|dell|google')
}

function Get-FCSFileLeaf {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    $part = $Path -replace '/', '\'
    $i = $part.LastIndexOf('\')
    if ($i -ge 0) { return $part.Substring($i + 1).ToLower() }
    return $part.ToLower()
}

function Test-FCSScriptHostDownload {
    param([string]$Exe, [string]$Arguments)
    $leaf = Get-FCSFileLeaf $Exe
    $hostOk = $leaf -match '^(powershell|powershell\.exe|pwsh|pwsh\.exe|cmd|cmd\.exe|wscript|wscript\.exe|cscript|cscript\.exe|mshta|mshta\.exe|rundll32|rundll32\.exe)$'
    if (-not $hostOk) { return $false }
    $a = [string]$Arguments
    $web = 'invoke-' + 'webrequest'
    $rest = 'invoke-' + 'restmethod'
    return [bool]($a -match ('(?i)-enc|-encodedcommand|frombase64string|downloadstring|downloadfile|' + $web + '|' + $rest + '|\biwr\b|\bcurl\b|\bwget\b|bitsadmin|certutil|http://|https://|javascript:'))
}

function Test-FCSClipboardHint {
    param([string]$Text)
    return [bool]([string]$Text -match '(?i)clipboard|clipper')
}

function Add-FCSUniqueString {
    param($List, $Seen, [string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return }
    $key = $Value.Trim().ToLower()
    if ($Seen.ContainsKey($key)) { return }
    $Seen[$key] = $true
    $List.Add($Value.Trim())
}

function Resolve-FCSTaskProgram {
    # Turn a scheduled-task action into a real program path. COM handlers are not missing files.
    param([string]$Execute, [string]$Arguments, [bool]$ComHandler, [scriptblock]$PathExists)
    if ($ComHandler -and [string]::IsNullOrWhiteSpace($Execute)) {
        return [ordered]@{ exe = ''; arguments = [string]$Arguments; exists = $true; comHandler = $true }
    }
    $raw = [string]$Execute
    $raw = $raw.Trim()
    $extra = [string]$Arguments
    if ($raw.StartsWith('"')) {
        $end = $raw.IndexOf('"', 1)
        if ($end -gt 1) {
            $extra = ($raw.Substring($end + 1).Trim() + ' ' + $extra).Trim()
            $raw = $raw.Substring(1, $end - 1)
        }
    } elseif ($raw -match '^(?i)(.*\.exe)\s+(.+)$') {
        $extra = ($Matches[2] + ' ' + $extra).Trim()
        $raw = $Matches[1]
    }
    $raw = $raw.Trim().Trim('"')
    $expanded = $raw
    try { $expanded = [Environment]::ExpandEnvironmentVariables($raw) } catch { }
    $candidates = New-Object System.Collections.Generic.List[string]
    if ($expanded) { $candidates.Add($expanded) }
    if ($raw -match '(?i)%ProgramFiles%') {
        $candidates.Add(($raw -replace '(?i)%ProgramFiles%', 'C:\Program Files'))
        $candidates.Add(($raw -replace '(?i)%ProgramFiles%', 'C:\Program Files (x86)'))
    }
    if ($raw -match '(?i)%CommonProgramFiles%') {
        $candidates.Add(($raw -replace '(?i)%CommonProgramFiles%', 'C:\Program Files\Common Files'))
        $candidates.Add(($raw -replace '(?i)%CommonProgramFiles%', 'C:\Program Files (x86)\Common Files'))
    }
    if ($expanded -and ($expanded -notmatch '\\') -and ($expanded -notmatch '/')) {
        $windir = [string]$env:WINDIR
        if (-not $windir) { $windir = 'C:\Windows' }
        $windir = $windir.TrimEnd('\')
        $candidates.Add($windir + '\System32\' + $expanded)
        $candidates.Add($windir + '\SysWOW64\' + $expanded)
    }
    $found = ''
    foreach ($candidate in $candidates) {
        if (-not $candidate) { continue }
        $ok = $false
        if ($PathExists) { $ok = [bool](& $PathExists $candidate) }
        else {
            try { $ok = Test-Path -LiteralPath $candidate } catch { $ok = $false }
        }
        if ($ok) { $found = $candidate; break }
    }
    $exists = $false
    if ($found) { $exists = $true }
    $exeOut = $expanded
    if ($found) { $exeOut = $found }
    return [ordered]@{ exe = $exeOut; arguments = $extra; exists = $exists; comHandler = $false }
}

function Test-FCSRemovedRunAs {
    param([string]$Sid, [string]$RunAs, $AccountSids, $AccountNames)
    if ([string]::IsNullOrWhiteSpace($Sid) -and [string]::IsNullOrWhiteSpace($RunAs)) { return $false }
    if ($Sid -match '^(?i)S-1-5-18$|^S-1-5-19$|^S-1-5-20$') { return $false }
    if ($RunAs -match '(?i)^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|NT AUTHORITY\\|BUILTIN\\|NT SERVICE\\|Window Manager\\|Font Driver Host\\)') { return $false }
    $short = (Get-FCSShortName $RunAs).ToLower()
    $mail = ''
    if ($short -match '^([^@]+)@') { $mail = $Matches[1].ToLower() }
    if ($AccountNames) {
        if ($short -and $AccountNames.ContainsKey($short)) { return $false }
        if ($mail -and $AccountNames.ContainsKey($mail)) { return $false }
    }
    if ($Sid -match '(?i)^S-1-5-21-' -and $AccountSids -and $AccountSids.ContainsKey($Sid)) { return $false }
    if ($Sid -match '(?i)^S-1-5-21-') { return $true }
    return $false
}

function Format-FCSTaskLastRun {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return 'never' }
    $text = [string]$Value
    if ($text -match '1999-11-30' -or $text -match '^1601-' -or $text -match '0001-01-01') { return 'never' }
    return $text
}

function Format-FCSTaskResult {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return '' }
    $code = 0
    try { $code = [int64]$Value } catch { return [string]$Value }
    if ($code -lt 0) { $code = $code -band 0xFFFFFFFF }
    $hex = ('0x{0:X}' -f $code)
    $meaning = ''
    if ($code -eq 0) { $meaning = 'success' }
    elseif ($code -eq 0x80070002) { $meaning = 'file not found' }
    elseif ($code -eq 0x41303) { $meaning = 'never run' }
    elseif ($code -eq 0x41325) { $meaning = 'queued' }
    if ($meaning) { return ($hex + ' ' + $meaning) }
    return $hex
}

function Test-FCSScreenLockConfigured {
    param($IdleSeconds, $SaverSecure, $TimeoutSeconds, $DisplayOffMinutes)
    if ($null -ne $IdleSeconds -and "$IdleSeconds" -ne '') {
        $idle = [int]$IdleSeconds
        if ($idle -ge 1 -and $idle -le 900) { return $true }
    }
    if ($SaverSecure -eq $true -and $null -ne $TimeoutSeconds -and "$TimeoutSeconds" -ne '') {
        $timeout = [int]$TimeoutSeconds
        if ($timeout -ge 1 -and $timeout -le 900) { return $true }
    }
    if ($null -ne $DisplayOffMinutes -and "$DisplayOffMinutes" -ne '' -and [int]$DisplayOffMinutes -ge 1) { return $true }
    return $false
}

function Test-FCSBrowserProfileName {
    param([string]$Name)
    if ($Name -eq 'Default') { return $true }
    if ($Name -match '^Profile [0-9]+$') { return $true }
    return $false
}

function Resolve-FCSSignedInChoice {
    param([string]$ComputerSystemUser, [string]$ExplorerOwner, [string]$QuserName, [string]$ElevatedUser)
    $signed = ''
    foreach ($candidate in @($ComputerSystemUser, $ExplorerOwner, $QuserName, $ElevatedUser)) {
        $short = Get-FCSShortName $candidate
        if ($short) { $signed = $short; break }
    }
    $elevated = Get-FCSShortName $ElevatedUser
    return [ordered]@{ SignedInUser = $signed; ElevatedAs = $elevated }
}

function Format-FCSStoppedMessage {
    return 'Stopped, no report written.'
}

function Get-FCSTaskVerdict {
    param($Task, $AccountSids, $AccountNames)
    $reasons = New-Object System.Collections.Generic.List[string]
    $name = [string](Get-FCSProp $Task 'name' '')
    $runAs = [string](Get-FCSProp $Task 'runAs' '')
    $sid = [string](Get-FCSProp $Task 'sid' '')
    $actions = ConvertTo-FCSList (Get-FCSProp $Task 'actions')
    if ($actions.Count -eq 0) {
        $one = New-Object System.Collections.Generic.List[object]
        $one.Add([ordered]@{
            exe = [string](Get-FCSProp $Task 'exe' '')
            arguments = [string](Get-FCSProp $Task 'arguments' '')
            exists = (Get-FCSProp $Task 'exists')
            signatureStatus = [string](Get-FCSProp $Task 'signatureStatus' '')
            signer = [string](Get-FCSProp $Task 'signer' '')
        })
        $actions = $one
    }
    $removed = Test-FCSRemovedRunAs -Sid $sid -RunAs $runAs -AccountSids $AccountSids -AccountNames $AccountNames
    $updater = $false
    $systemWritable = $false
    $missing = $false
    $writable = $false
    $badSig = $false
    $unknownSigner = $false
    $download = $false
    $clipboard = (Test-FCSClipboardHint $name)
    $clipboardWritable = $false
    foreach ($action in $actions) {
        $exe = [string](Get-FCSProp $action 'exe' '')
        $args = [string](Get-FCSProp $action 'arguments' '')
        $exists = Get-FCSProp $action 'exists'
        if ($null -eq $exists) { $exists = (Get-FCSProp $Task 'exists') }
        $comHandler = (Get-FCSProp $action 'comHandler') -eq $true
        $status = [string](Get-FCSProp $action 'signatureStatus' '')
        if (-not $status) { $status = [string](Get-FCSProp $Task 'signatureStatus' '') }
        $signer = [string](Get-FCSProp $action 'signer' '')
        if (-not $signer) { $signer = [string](Get-FCSProp $Task 'signer' '') }
        if ($comHandler) { $exists = $true }
        if ($exe -and $exists -eq $false) { $missing = $true }
        $isWritable = (Test-FCSUserWritablePath $exe)
        if ($isWritable) { $writable = $true }
        if ($exe -and $exists -ne $false -and -not $comHandler) {
            if ($status -and $status -ne 'Valid') { $badSig = $true }
        }
        if (Test-FCSScriptHostDownload $exe $args) { $download = $true }
        if ((Test-FCSClipboardHint ($name + ' ' + $exe + ' ' + $args)) -and $isWritable) { $clipboardWritable = $true }
        $runUpper = $runAs.ToUpper()
        $isSystem = ($runUpper -eq 'SYSTEM' -or $runUpper -eq 'NT AUTHORITY\SYSTEM' -or $sid -eq 'S-1-5-18')
        if ($isSystem -and $isWritable) { $systemWritable = $true }
        if ($status -eq 'Valid' -and (Test-FCSKnownSigner $signer) -and (Test-FCSUpdaterHint $name $exe) -and $exists -ne $false) {
            $updater = $true
        }
    }
    if ($updater -and -not $removed -and -not $download -and -not $clipboardWritable -and -not $systemWritable -and -not $missing) {
        return [ordered]@{ verdict = 'Looks normal'; reasons = (New-Object System.Collections.Generic.List[string]); label = 'updater - keep' }
    }
    if (Test-FCSRandomTaskName $name) { $reasons.Add('Task name is only a GUID or random') }
    if ($missing) { $reasons.Add('Target program is missing') }
    if ($writable) { $reasons.Add('Target is in a user-writable location') }
    if ($badSig) { $reasons.Add('Program has no valid signature') }
    if ($systemWritable) { $reasons.Add('Runs as SYSTEM from a user-writable path') }
    if ($removed) { $reasons.Add('Task is for an account that is not on this PC') }
    if ($download) { $reasons.Add('Runs a script host with encoded or download-style arguments') }
    if ($clipboard -or $clipboardWritable) { $reasons.Add('Clipboard-related name or command running from a user-writable path') }
    $verdict = 'Looks normal'
    if ($reasons.Count -gt 0) { $verdict = 'Worth a look' }
    return [ordered]@{ verdict = $verdict; reasons = $reasons; label = '' }
}

function Get-FCSHistoryClues {
    param([string]$Text, [string]$Source)
    $found = New-Object System.Collections.Generic.List[object]
    if ([string]::IsNullOrWhiteSpace($Text)) {
        Write-Output -NoEnumerate $found
        return
    }
    $pair = [regex]::Matches($Text, '(?i)(NT AUTHORITY|NT SERVICE|Window Manager|Font Driver Host|BUILTIN|[A-Za-z0-9][A-Za-z0-9._-]{0,30})\\([^\\,;]{1,80})')
    foreach ($m in $pair) {
        $found.Add([ordered]@{ kind = 'computer'; name = $m.Groups[1].Value; source = $Source })
        $user = $m.Groups[2].Value.Trim()
        $user = [regex]::Replace($user, '(?i)\s+and\s+.*$', '')
        if ($user -and $user -notmatch '^(?i)SYSTEM$|^(?i)LOCAL SERVICE$|^(?i)NETWORK SERVICE$') {
            $found.Add([ordered]@{ kind = 'user'; name = $user; source = $Source })
        }
    }
    $renamed = [regex]::Matches($Text, '(?i)from\s+([A-Za-z0-9][A-Za-z0-9._-]{1,40})\s+to\s+([A-Za-z0-9][A-Za-z0-9._-]{1,40})')
    foreach ($m in $renamed) {
        $found.Add([ordered]@{ kind = 'computer'; name = $m.Groups[1].Value; source = $Source })
    }
    Write-Output -NoEnumerate $found
}

function Get-FCSSourceOsDates {
    param([string[]]$KeyNames)
    $dates = New-Object System.Collections.Generic.List[string]
    $seen = @{}
    foreach ($name in @($KeyNames)) {
        if (-not $name) { continue }
        $hits = [regex]::Matches($name, '(19|20)[0-9]{2}[-/][0-9]{1,2}[-/][0-9]{1,2}')
        foreach ($hit in $hits) {
            Add-FCSUniqueString $dates $seen ($hit.Value -replace '/', '-')
        }
    }
    Write-Output -NoEnumerate $dates
}

function Merge-FCSDeviceHistory {
    param($Clues, [string]$CurrentComputer, $CurrentUsers, $InstallDate, $EarlierDates)
    $computers = New-Object System.Collections.Generic.List[object]
    $users = New-Object System.Collections.Generic.List[object]
    $seenC = @{}
    $seenU = @{}
    $current = ''
    if ($CurrentComputer) { $current = $CurrentComputer.Trim().ToLower() }
    $userSet = @{}
    foreach ($user in (ConvertTo-FCSList $CurrentUsers)) {
        $short = (Get-FCSShortName ([string]$user)).ToLower()
        if ($short) { $userSet[$short] = $true }
    }
    foreach ($clue in (Copy-FCSListItems $Clues)) {
        $kind = [string](Get-FCSProp $clue 'kind' '')
        $name = [string](Get-FCSProp $clue 'name' '')
        $source = [string](Get-FCSProp $clue 'source' '')
        if (-not $name) { continue }
        if ($kind -eq 'computer') {
            if ($name -match '(?i)^(NT AUTHORITY|AUTHORITY|BUILTIN|NT SERVICE|Window Manager|Font Driver Host|SYSTEM|LOCAL SERVICE|NETWORK SERVICE)$') { continue }
            if ($current -and $name.ToLower() -eq $current) { continue }
            $key = $name.ToLower()
            if ($seenC.ContainsKey($key)) { continue }
            $seenC[$key] = $true
            $computers.Add([ordered]@{ name = $name; source = $source })
        } elseif ($kind -eq 'user') {
            $short = (Get-FCSShortName $name).ToLower()
            if ($userSet.ContainsKey($short)) { continue }
            if ($seenU.ContainsKey($short)) { continue }
            $seenU[$short] = $true
            $users.Add([ordered]@{ name = $name; source = $source })
        }
    }
    return [ordered]@{
        installDate = $InstallDate
        earlierInstallDates = (ConvertTo-FCSList $EarlierDates)
        earlierComputers = $computers
        earlierUsers = $users
        currentComputer = $CurrentComputer
    }
}

function Get-FCSDeviceHistoryFindings {
    param($History)
    if ($null -eq $History) { return }
    $computers = ConvertTo-FCSList (Get-FCSProp $History 'earlierComputers')
    $users = ConvertTo-FCSList (Get-FCSProp $History 'earlierUsers')
    if ($computers.Count -gt 0 -or $users.Count -gt 0) {
        Write-Output 'This PC was set up before under another name/account; confirm with the client.'
    }
}

function Get-FCSConfirmations {
    param($Accounts, $History, $Tasks)
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($account in (Copy-FCSListItems $Accounts)) {
        if ((Get-FCSProp $account 'enabled') -ne $true) { continue }
        $name = [string](Get-FCSProp $account 'name' '')
        $bits = New-Object System.Collections.Generic.List[string]
        $bits.Add('enabled')
        if ((Get-FCSProp $account 'admin') -eq $true) { $bits.Add('administrator') }
        else { $bits.Add('standard') }
        $rows.Add([ordered]@{ type = 'account'; name = $name; detail = [string]::Join(', ', $bits.ToArray()) })
    }
    foreach ($row in (ConvertTo-FCSList (Get-FCSProp $History 'earlierComputers'))) {
        $rows.Add([ordered]@{ type = 'earlierComputer'; name = [string](Get-FCSProp $row 'name' ''); detail = [string](Get-FCSProp $row 'source' '') })
    }
    foreach ($row in (ConvertTo-FCSList (Get-FCSProp $History 'earlierUsers'))) {
        $rows.Add([ordered]@{ type = 'earlierUser'; name = [string](Get-FCSProp $row 'name' ''); detail = [string](Get-FCSProp $row 'source' '') })
    }
    foreach ($task in (Copy-FCSListItems $Tasks)) {
        if ((Get-FCSProp $task 'verdict') -ne 'Worth a look') { continue }
        $why = ''
        foreach ($reason in (ConvertTo-FCSList (Get-FCSProp $task 'reasons'))) {
            if ($why) { $why = $why + '; ' }
            $why = $why + [string]$reason
        }
        $rows.Add([ordered]@{ type = 'task'; name = [string](Get-FCSProp $task 'name' ''); detail = $why })
    }
    Write-Output -NoEnumerate $rows
}

function Get-FCSReportConfirmations {
    param($Assessment)
    $existing = Get-FCSProp $Assessment 'confirmations'
    if ($existing) {
        Write-Output -NoEnumerate (ConvertTo-FCSList $existing)
        return
    }
    $built = Get-FCSConfirmations -Accounts (Get-FCSProp (Get-FCSProp $Assessment 'accounts') 'Accounts') -History (Get-FCSProp $Assessment 'deviceHistory') -Tasks (Get-FCSProp (Get-FCSProp $Assessment 'scheduledTasks') 'Tasks')
    Write-Output -NoEnumerate $built
}

function Get-FCSWalletAppCatalog {
    return @(
        @{ Name = 'Daedalus'; Pattern = '(?i)Daedalus' }
        @{ Name = 'Neuron'; Pattern = '(?i)\bNeuron\b' }
        @{ Name = 'Exodus'; Pattern = '(?i)Exodus' }
        @{ Name = 'Electrum'; Pattern = '(?i)Electrum' }
        @{ Name = 'Atomic'; Pattern = '(?i)Atomic Wallet' }
        @{ Name = 'Ledger Live'; Pattern = '(?i)Ledger Live' }
        @{ Name = 'Trezor Suite'; Pattern = '(?i)Trezor Suite' }
        @{ Name = 'Sparrow'; Pattern = '(?i)Sparrow' }
        @{ Name = 'Wasabi'; Pattern = '(?i)Wasabi' }
        @{ Name = 'Bitcoin Core'; Pattern = '(?i)Bitcoin Core' }
        @{ Name = 'Yoroi'; Pattern = '(?i)Yoroi' }
        @{ Name = 'Lace'; Pattern = '(?i)\bLace\b' }
    )
}

function Get-FCSWalletExtensionCatalog {
    return @(
        @{ Name = 'MetaMask'; Id = 'nkbihfbeogaeaoehlefnkodbefgpgknn' }
        @{ Name = 'Phantom'; Id = 'bfnaelmomeimhlpmgjnjophhpkkoljpa' }
        @{ Name = 'Coinbase Wallet'; Id = 'hnfanknocfeofbddgcijnmhnfnkdnaad' }
        @{ Name = 'Yoroi'; Id = 'ffnbelfdoeiohenkjibnmadjiehjhajb' }
        @{ Name = 'Lace'; Id = 'gafhhkghbfjjkeiendhlofajokpaflmk' }
        @{ Name = 'Eternl'; Id = 'kmhcihpebfmpgmihbkipmjlmmioameka' }
        @{ Name = 'Nami'; Id = 'lpfcbjknijpeeillifnkikgncikgfhdo' }
        @{ Name = 'Trust Wallet'; Id = 'egjidjbpglichdcondbcbdnbeeppgdph' }
        @{ Name = 'Rabby'; Id = 'acmacodkjbdgmoleebolmdjonilkdbch' }
        @{ Name = 'OKX Wallet'; Id = 'mcohilncbfahbmgdjkbpemcciiolgcge' }
    )
}

function Get-FCSWalletAppHits {
    param($Products)
    $found = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    foreach ($product in (Copy-FCSListItems $Products)) {
        $name = [string](Get-FCSProp $product 'Name' '')
        if (-not $name) { continue }
        foreach ($item in (Get-FCSWalletAppCatalog)) {
            if ($seen.ContainsKey($item.Name)) { continue }
            if ($name -match $item.Pattern) {
                $seen[$item.Name] = $true
                $found.Add([ordered]@{ name = $item.Name; version = [string](Get-FCSProp $product 'Version' ''); source = 'installed program' })
            }
        }
    }
    Write-Output -NoEnumerate $found
}

function Test-FCSWalletSecretName {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    $n = $Name.ToLower()
    if ($n -eq 'wallet.dat') { return $true }
    if ($n -like '*seed*') { return $true }
    if ($n -like '*mnemonic*') { return $true }
    if ($n -like '*recovery*phrase*') { return $true }
    if ($n -like '*private*key*') { return $true }
    if ($n -like 'utc--*') { return $true }
    if ($n -like '*.wallet') { return $true }
    return $false
}

function Get-FCSWalletSecretKind {
    param([string]$Name)
    $n = $Name.ToLower()
    if ($n -eq 'wallet.dat') { return 'wallet file' }
    if ($n -like 'utc--*') { return 'keystore' }
    if ($n -like '*.wallet') { return 'wallet' }
    if ($n -like '*seed*') { return 'seed' }
    if ($n -like '*mnemonic*') { return 'mnemonic' }
    if ($n -like '*recovery*phrase*') { return 'recovery phrase' }
    if ($n -like '*private*key*') { return 'private key' }
    return 'secret'
}

function Get-FCSWalletFindings {
    param($Crypto)
    $count = Get-FCSProp $Crypto 'secretFileCount'
    if ($null -eq $count) { $count = (ConvertTo-FCSList (Get-FCSProp $Crypto 'secretFiles')).Count }
    if ($null -ne $count -and "$count" -ne '' -and [int]$count -gt 0) {
        Write-Output 'Possible wallet secret stored as a plain file: move to the hardware wallet / password manager or offline paper backup.'
    }
}

function Get-FCSTaskReviewFindings {
    param($Tasks)
    $count = 0
    foreach ($task in (Copy-FCSListItems $Tasks)) {
        if ((Get-FCSProp $task 'verdict') -eq 'Worth a look') { $count++ }
    }
    if ($count -gt 0) {
        Write-Output ('Scheduled tasks worth a look: ' + $count + '. Details are in the task review section.')
    }
}

function Hide-FCSWalletSecretNames {
    param($Assessment)
    $crypto = Get-FCSProp $Assessment 'cryptoWallets'
    if (-not ($crypto -is [System.Collections.IDictionary])) { return }
    $files = ConvertTo-FCSList (Get-FCSProp $crypto 'secretFiles')
    $hidden = New-Object System.Collections.Generic.List[object]
    $i = 0
    foreach ($file in $files) {
        $i++
        $hidden.Add([ordered]@{
            path = ('WALLETFILE{0}' -f $i)
            name = ('WALLETFILE{0}' -f $i)
            kind = [string](Get-FCSProp $file 'kind' '')
        })
    }
    $crypto['secretFiles'] = $hidden
    $crypto['secretFileCount'] = $i
    $crypto['namesHidden'] = $true
}

function Format-FCSExtraReportSections {
    param($Assessment)
    $lines = New-Object System.Collections.Generic.List[string]
    $redacted = [bool](Get-FCSProp $Assessment 'redacted' $false)
    $lines.Add('')
    $lines.Add('------------------------------------------------------------')
    $lines.Add('Device history')
    $lines.Add('------------------------------------------------------------')
    $history = Get-FCSProp $Assessment 'deviceHistory'
    if (-not $history) { $lines.Add('This check did not return data. See the check log.') }
    else {
        $lines.Add('Original install: ' + [string](Get-FCSProp $history 'installDate' ''))
        $lines.Add('Earlier install or upgrade dates:')
        $anyDate = $false
        foreach ($day in (ConvertTo-FCSList (Get-FCSProp $history 'earlierInstallDates'))) {
            $anyDate = $true
            $lines.Add('  ' + [string]$day)
        }
        if (-not $anyDate) { $lines.Add('  (none found)') }
        $lines.Add('Earlier computer names:')
        $anyC = $false
        foreach ($row in (ConvertTo-FCSList (Get-FCSProp $history 'earlierComputers'))) {
            $anyC = $true
            $lines.Add('  ' + [string](Get-FCSProp $row 'name' '') + ' (' + [string](Get-FCSProp $row 'source' '') + ')')
        }
        if (-not $anyC) { $lines.Add('  (none)') }
        $lines.Add('Earlier user names:')
        $anyU = $false
        foreach ($row in (ConvertTo-FCSList (Get-FCSProp $history 'earlierUsers'))) {
            $anyU = $true
            $lines.Add('  ' + [string](Get-FCSProp $row 'name' '') + ' (' + [string](Get-FCSProp $row 'source' '') + ')')
        }
        if (-not $anyU) { $lines.Add('  (none)') }
    }
    $lines.Add('')
    $lines.Add('------------------------------------------------------------')
    $lines.Add('Scheduled task review')
    $lines.Add('------------------------------------------------------------')
    $review = Get-FCSProp $Assessment 'scheduledTasks'
    $tasks = ConvertTo-FCSList (Get-FCSProp $review 'Tasks')
    if ($tasks.Count -eq 0) { $lines.Add('No tasks outside Microsoft Windows were listed.') }
    foreach ($task in $tasks) {
        $label = [string](Get-FCSProp $task 'label' '')
        $line = [string](Get-FCSProp $task 'name' '') + ' | ' + [string](Get-FCSProp $task 'verdict' '')
        if ($label) { $line = $line + ' | ' + $label }
        $lines.Add($line)
        $why = ''
        foreach ($reason in (ConvertTo-FCSList (Get-FCSProp $task 'reasons'))) {
            if ($why) { $why = $why + '; ' }
            $why = $why + [string]$reason
        }
        if ($why) { $lines.Add('  Reasons: ' + $why) }
        $lines.Add('  Run as: ' + [string](Get-FCSProp $task 'runAs' '') + '  Last run: ' + (Format-FCSTaskLastRun (Get-FCSProp $task 'lastRun' '')) + '  Result: ' + (Format-FCSTaskResult (Get-FCSProp $task 'lastResult' '')))
    }
    $lines.Add('')
    $lines.Add('------------------------------------------------------------')
    $lines.Add('Please confirm with the client')
    $lines.Add('------------------------------------------------------------')
    $confirm = Get-FCSProp $Assessment 'confirmations'
    if (-not $confirm) {
        $confirm = Get-FCSConfirmations -Accounts (Get-FCSProp (Get-FCSProp $Assessment 'accounts') 'Accounts') -History $history -Tasks $tasks
    }
    $confirmRows = ConvertTo-FCSList $confirm
    if ($confirmRows.Count -eq 0) { $lines.Add('(nothing to confirm)') }
    foreach ($row in $confirmRows) {
        $kind = [string](Get-FCSProp $row 'type' '')
        $title = $kind
        if ($kind -eq 'earlierComputer') { $title = 'Earlier computer' }
        elseif ($kind -eq 'earlierUser') { $title = 'Earlier user' }
        elseif ($kind -eq 'account') { $title = 'Account' }
        elseif ($kind -eq 'task') { $title = 'Task' }
        $lines.Add('[ ] Recognized  [ ] Not recognized  ' + $title + ': ' + [string](Get-FCSProp $row 'name' '') + ' | ' + [string](Get-FCSProp $row 'detail' ''))
    }
    $lines.Add('')
    $lines.Add('------------------------------------------------------------')
    $lines.Add('Crypto wallets')
    $lines.Add('------------------------------------------------------------')
    $lines.Add('No wallet file was opened or copied. Names were matched only.')
    $crypto = Get-FCSProp $Assessment 'cryptoWallets'
    $note = [string](Get-FCSProp $crypto 'clipboardNote' '')
    if (-not $note) { $note = 'Clipboard-swap risk is covered by the scheduled task review and the startup review, which flag clipboard-related or random names running from AppData.' }
    $lines.Add($note)
    $walletFailed = ([string](Get-FCSProp $crypto 'CheckStatus' '') -eq 'error')
    if ($walletFailed) { $lines.Add('Could not be checked (error)') }
    $apps = ConvertTo-FCSList (Get-FCSProp $crypto 'apps')
    if (-not $walletFailed -and $apps.Count -eq 0) { $lines.Add('Wallet apps: none found.') }
    foreach ($app in $apps) { $lines.Add('App: ' + [string](Get-FCSProp $app 'name' '') + ' ' + [string](Get-FCSProp $app 'version' '')) }
    $exts = ConvertTo-FCSList (Get-FCSProp $crypto 'extensions')
    if (-not $walletFailed -and $exts.Count -eq 0) { $lines.Add('Wallet extensions: none found.') }
    foreach ($ext in $exts) {
        $lines.Add('Extension: ' + [string](Get-FCSProp $ext 'name' '') + ' ' + [string](Get-FCSProp $ext 'version' '') + ' (' + [string](Get-FCSProp $ext 'browser' '') + ')')
    }
    if (-not $walletFailed) {
        $count = Get-FCSProp $crypto 'secretFileCount'
        if ($null -eq $count) { $count = (ConvertTo-FCSList (Get-FCSProp $crypto 'secretFiles')).Count }
        if ($redacted -or (Get-FCSProp $crypto 'namesHidden') -eq $true) {
            $lines.Add('Possible wallet secret files: ' + [string]$count + '. Names are omitted from this copy.')
        } else {
            $lines.Add('Possible wallet secret files: ' + [string]$count)
            foreach ($file in (ConvertTo-FCSList (Get-FCSProp $crypto 'secretFiles'))) {
                $lines.Add('  ' + [string](Get-FCSProp $file 'path' '') + ' (' + [string](Get-FCSProp $file 'kind' '') + ')')
            }
        }
    }
    foreach ($flag in (ConvertTo-FCSList (Get-FCSProp $crypto 'clipboardFlags'))) {
        $lines.Add('Clipboard-related item: ' + [string](Get-FCSProp $flag 'name' '') + ' | ' + [string](Get-FCSProp $flag 'location' ''))
    }
    foreach ($line in $lines) { Write-Output $line }
}



function New-FCSHardeningItem {
    param([string]$Id, [string]$Name, $Value, [string]$Expected, [string]$Status, [string]$Why)
    return [ordered]@{
        id = $Id
        name = $Name
        value = $Value
        expected = $Expected
        status = $Status
        why = $Why
    }
}

function Test-FCSHasKey {
    param($Bag, [string]$Key)
    if ($Bag -is [System.Collections.IDictionary] -and $Bag.Contains($Key)) { return $true }
    return $false
}

function Add-FCSBoolItem {
    param($Items, $Bag, [string]$Key, [string]$Id, [string]$Name, [string]$Expected, [bool]$GoodWhenTrue, [string]$GoodWhy, [string]$BadWhy)
    if (-not (Test-FCSHasKey $Bag $Key) -or $null -eq $Bag[$Key]) {
        $Items.Add((New-FCSHardeningItem -Id $Id -Name $Name -Value $null -Expected $Expected -Status 'Unknown' -Why 'This setting could not be read.'))
        return
    }
    $on = [bool]$Bag[$Key]
    $shown = 'off'
    if ($on) { $shown = 'on' }
    $good = $false
    if ($GoodWhenTrue -and $on) { $good = $true }
    if ((-not $GoodWhenTrue) -and (-not $on)) { $good = $true }
    if ($good) {
        $Items.Add((New-FCSHardeningItem -Id $Id -Name $Name -Value $shown -Expected $Expected -Status 'Good' -Why $GoodWhy))
    } else {
        $Items.Add((New-FCSHardeningItem -Id $Id -Name $Name -Value $shown -Expected $Expected -Status 'Worth a look' -Why $BadWhy))
    }
}

function Get-FCSHardeningItems {
    # $Values holds raw reads. Missing keys become Unknown. This does not touch the PC.
    param($Values)
    $items = New-Object System.Collections.Generic.List[object]
    if (-not (Test-FCSHasKey $Values 'EnableLUA') -or $null -eq $Values['EnableLUA']) {
        $items.Add((New-FCSHardeningItem -Id 'uac' -Name 'User Account Control' -Value $null -Expected 'on' -Status 'Unknown' -Why 'This setting could not be read.'))
    } elseif ([int]$Values['EnableLUA'] -eq 0) {
        $items.Add((New-FCSHardeningItem -Id 'uac' -Name 'User Account Control' -Value 'off' -Expected 'on' -Status 'Worth a look' -Why 'User Account Control is off.'))
    } else {
        $items.Add((New-FCSHardeningItem -Id 'uac' -Name 'User Account Control' -Value 'on' -Expected 'on' -Status 'Good' -Why 'User Account Control is on.'))
    }
    if (-not (Test-FCSHasKey $Values 'Consent') -or $null -eq $Values['Consent']) {
        $items.Add((New-FCSHardeningItem -Id 'uac-consent' -Name 'UAC admin prompt' -Value $null -Expected 'prompt' -Status 'Unknown' -Why 'This setting could not be read.'))
    } elseif ([int]$Values['Consent'] -eq 0) {
        $items.Add((New-FCSHardeningItem -Id 'uac-consent' -Name 'UAC admin prompt' -Value '0' -Expected 'prompt' -Status 'Worth a look' -Why 'An administrator can elevate without a prompt.'))
    } else {
        $items.Add((New-FCSHardeningItem -Id 'uac-consent' -Name 'UAC admin prompt' -Value ([string]$Values['Consent']) -Expected 'prompt' -Status 'Good' -Why 'Elevation asks for a prompt.'))
    }
    Add-FCSBoolItem $items $Values 'SecureDesktop' 'uac-secure-desktop' 'UAC secure desktop' 'on' $true 'The consent prompt is on the secure desktop.' 'The consent prompt is not on the secure desktop.'
    Add-FCSBoolItem $items $Values 'Tamper' 'defender-tamper' 'Defender tamper protection' 'on' $true 'Tamper protection is on.' 'Defender tamper protection is off.'
    Add-FCSBoolItem $items $Values 'Maps' 'defender-maps' 'Defender cloud protection' 'on' $true 'Cloud-delivered protection is on.' 'Cloud-delivered protection is off.'
    Add-FCSBoolItem $items $Values 'Samples' 'defender-samples' 'Defender sample submission' 'on' $true 'Sample submission is on.' 'Sample submission is off.'
    Add-FCSBoolItem $items $Values 'Pua' 'defender-pua' 'Defender PUA protection' 'on' $true 'Potentially unwanted app protection is on.' 'Potentially unwanted app protection is off.'
    Add-FCSBoolItem $items $Values 'Realtime' 'defender-realtime' 'Defender real-time protection' 'on' $true 'Real-time protection is on.' 'Real-time protection is off.'
    Add-FCSBoolItem $items $Values 'Cfa' 'defender-cfa' 'Controlled folder access' 'on' $true 'Controlled folder access is on.' 'Controlled folder access is off.'
    Add-FCSBoolItem $items $Values 'Network' 'defender-network' 'Defender network protection' 'on' $true 'Network protection is on.' 'Network protection is off.'
    if (-not (Test-FCSHasKey $Values 'AsrCount') -or $null -eq $Values['AsrCount']) {
        $items.Add((New-FCSHardeningItem -Id 'defender-asr' -Name 'Defender ASR rules' -Value $null -Expected 'at least one rule' -Status 'Unknown' -Why 'Attack surface reduction rules could not be read.'))
    } elseif ([int]$Values['AsrCount'] -gt 0) {
        $items.Add((New-FCSHardeningItem -Id 'defender-asr' -Name 'Defender ASR rules' -Value ([string]$Values['AsrCount']) -Expected 'at least one rule' -Status 'Good' -Why 'Attack surface reduction rules are configured.'))
    } else {
        $items.Add((New-FCSHardeningItem -Id 'defender-asr' -Name 'Defender ASR rules' -Value '0' -Expected 'at least one rule' -Status 'Worth a look' -Why 'No attack surface reduction rules are configured.'))
    }
    Add-FCSBoolItem $items $Values 'RunAsPPL' 'lsa-ppl' 'LSA protection (RunAsPPL)' 'on' $true 'LSA protection is on.' 'LSA protection (RunAsPPL) is off.'
    Add-FCSBoolItem $items $Values 'CredentialGuard' 'credential-guard' 'Credential Guard' 'on' $true 'Credential Guard is running.' 'Credential Guard is not running.'
    Add-FCSBoolItem $items $Values 'Vbs' 'vbs' 'Virtualization-based security' 'on' $true 'Virtualization-based security is running.' 'Virtualization-based security is not running.'
    Add-FCSBoolItem $items $Values 'Hvci' 'hvci' 'Memory integrity (HVCI)' 'on' $true 'Memory integrity is on.' 'Memory integrity is off.'
    if (-not (Test-FCSHasKey $Values 'ScriptBlock')) {
        $items.Add((New-FCSHardeningItem -Id 'ps-scriptblock' -Name 'PowerShell script block logging' -Value 'Not set (Windows default: off)' -Expected 'on' -Status 'Worth a look' -Why 'Script block logging is off by default when the policy is not set.'))
    } else { Add-FCSBoolItem $items $Values 'ScriptBlock' 'ps-scriptblock' 'PowerShell script block logging' 'on' $true 'Script block logging is on.' 'Script block logging is off.' }
    if (-not (Test-FCSHasKey $Values 'ModuleLog')) {
        $items.Add((New-FCSHardeningItem -Id 'ps-module' -Name 'PowerShell module logging' -Value 'Not set (Windows default: off)' -Expected 'on' -Status 'Worth a look' -Why 'Module logging is off by default when the policy is not set.'))
    } else { Add-FCSBoolItem $items $Values 'ModuleLog' 'ps-module' 'PowerShell module logging' 'on' $true 'Module logging is on.' 'Module logging is off.' }
    Add-FCSBoolItem $items $Values 'PsV2' 'ps-v2' 'PowerShell version 2' 'not installed' $false 'PowerShell version 2 is not installed.' 'PowerShell version 2 is installed.'
    if (-not (Test-FCSHasKey $Values 'AutoRunBlocked')) {
        $items.Add((New-FCSHardeningItem -Id 'autorun' -Name 'AutoRun and AutoPlay' -Value 'Not set (Windows default: some drives still autoplay)' -Expected 'blocked' -Status 'Worth a look' -Why 'AutoRun is not fully blocked when the policy is not set.'))
    } else { Add-FCSBoolItem $items $Values 'AutoRunBlocked' 'autorun' 'AutoRun and AutoPlay' 'blocked' $true 'AutoRun is blocked for drives.' 'AutoRun is not fully blocked.' }
    Add-FCSBoolItem $items $Values 'Smb1' 'smb1' 'SMBv1' 'off' $false 'SMBv1 is off.' 'SMBv1 is enabled.'
    Add-FCSBoolItem $items $Values 'Rdp' 'rdp' 'Remote Desktop' 'off' $false 'Remote Desktop is off.' 'Remote Desktop is on.'
    if ((Test-FCSHasKey $Values 'Rdp') -and ($Values['Rdp'] -eq $true)) {
        Add-FCSBoolItem $items $Values 'RdpNla' 'rdp-nla' 'Remote Desktop NLA' 'on' $true 'Network Level Authentication is required.' 'Remote Desktop is on and Network Level Authentication is off.'
    }
    Add-FCSBoolItem $items $Values 'RemoteAssist' 'remote-assist' 'Remote Assistance' 'off' $false 'Remote Assistance is off.' 'Remote Assistance is on.'
    Add-FCSBoolItem $items $Values 'Wsh' 'wsh' 'Windows Script Host' 'off' $false 'Windows Script Host is off.' 'Windows Script Host is on.'
    Add-FCSBoolItem $items $Values 'Llmnr' 'llmnr' 'LLMNR' 'off' $false 'LLMNR is off.' 'LLMNR is on.'
    Add-FCSBoolItem $items $Values 'Netbios' 'netbios' 'NetBIOS' 'off' $false 'NetBIOS over TCP/IP is off.' 'NetBIOS over TCP/IP is on.'
    if ((Test-FCSHasKey $Values 'GuestReadError') -and ($Values['GuestReadError'] -eq $true)) {
        $items.Add((New-FCSHardeningItem -Id 'guest' -Name 'Guest account' -Value $null -Expected 'off' -Status 'Unknown' -Why 'The Guest account could not be read.'))
    } elseif (-not (Test-FCSHasKey $Values 'Guest')) {
        $items.Add((New-FCSHardeningItem -Id 'guest' -Name 'Guest account' -Value 'off' -Expected 'off' -Status 'Good' -Why 'The Guest account is off.'))
    } else { Add-FCSBoolItem $items $Values 'Guest' 'guest' 'Guest account' 'off' $false 'The Guest account is off.' 'The Guest account is enabled.' }
    Add-FCSBoolItem $items $Values 'ScreenLock' 'screen-lock' 'Screen lock' 'configured' $true 'Screen lock looks configured.' 'Screen lock does not look configured.'
    if (-not (Test-FCSHasKey $Values 'SmartScreen')) {
        $items.Add((New-FCSHardeningItem -Id 'smartscreen' -Name 'SmartScreen' -Value 'Not set (Windows default: on)' -Expected 'on' -Status 'Good' -Why 'SmartScreen stays on when those policies are not set.'))
    } else { Add-FCSBoolItem $items $Values 'SmartScreen' 'smartscreen' 'SmartScreen' 'on' $true 'SmartScreen is on.' 'SmartScreen is off.' }
    Add-FCSBoolItem $items $Values 'AuditOk' 'audit' 'Basic audit policy' 'logging on' $true 'Logon and account-management auditing is on.' 'A basic audit category is set to no auditing.'
    Add-FCSBoolItem $items $Values 'WuPaused' 'wu-pause' 'Windows Update pause' 'not paused' $false 'Windows Update is not paused.' 'Windows Update is paused.'
    Write-Output -NoEnumerate $items
}

function Get-FCSHardeningFindings {
    param($Items)
    foreach ($item in (Copy-FCSListItems $Items)) {
        if ((Get-FCSProp $item 'status') -ne 'Worth a look') { continue }
        $id = [string](Get-FCSProp $item 'id' '')
        if ($id -eq 'uac') { Write-Output 'User Account Control is off.' }
        elseif ($id -eq 'defender-tamper') { Write-Output 'Defender tamper protection is off.' }
        elseif ($id -eq 'lsa-ppl') { Write-Output 'LSA protection (RunAsPPL) is off.' }
        elseif ($id -eq 'sip') { Write-Output 'System Integrity Protection is off.' }
        elseif ($id -eq 'gatekeeper') { Write-Output 'Gatekeeper is off.' }
    }
}

function Test-FCSBroadHost {
    param([string]$Value)
    if ($Value -eq '<all_urls>') { return $true }
    if ($Value -eq '*://*/*') { return $true }
    if ($Value -eq 'http://*/*') { return $true }
    if ($Value -eq 'https://*/*') { return $true }
    return $false
}

function Get-FCSExtensionRisk {
    param(
        [string[]]$Permissions,
        [string[]]$HostPermissions,
        [bool]$FromStore,
        [string]$InstallType,
        [bool]$DeveloperMode,
        [bool]$UnknownPolicy,
        $Installed,
        [datetime]$AsOf = ([datetime]'2026-12-11')
    )
    $reasons = New-Object System.Collections.Generic.List[string]
    $broad = $false
    $clipboard = $false
    $debugger = $false
    $native = $false
    $webRequest = $false
    $proxy = $false
    $management = $false
    $cookies = $false
    foreach ($perm in @($Permissions)) {
        if (Test-FCSBroadHost $perm) { $broad = $true }
        if ($perm -eq 'clipboardRead' -or $perm -eq 'clipboardWrite') { $clipboard = $true }
        if ($perm -eq 'debugger') { $debugger = $true }
        if ($perm -eq 'nativeMessaging') { $native = $true }
        if ($perm -eq 'webRequest' -or $perm -eq 'webRequestBlocking' -or $perm -eq 'declarativeNetRequest') { $webRequest = $true }
        if ($perm -eq 'proxy') { $proxy = $true }
        if ($perm -eq 'management') { $management = $true }
        if ($perm -eq 'cookies') { $cookies = $true }
    }
    foreach ($hostName in @($HostPermissions)) {
        if (Test-FCSBroadHost $hostName) { $broad = $true }
    }
    if ($broad) { $reasons.Add('Can read every website') }
    if ($clipboard) { $reasons.Add('Can read or change the clipboard') }
    if ($debugger) { $reasons.Add('Has the debugger permission') }
    if ($native) { $reasons.Add('Can talk to a program on this PC') }
    if ($webRequest -and $broad) { $reasons.Add('Can watch or change traffic on every website') }
    if ($proxy) { $reasons.Add('Can change the proxy') }
    if ($management) { $reasons.Add('Can manage other extensions') }
    if ($cookies -and $broad) { $reasons.Add('Can read cookies on every website') }
    if (-not $FromStore -or $InstallType -eq 'sideloaded' -or $InstallType -eq 'dev') { $reasons.Add('Not from the browser store') }
    if ($DeveloperMode -or $InstallType -eq 'dev') { $reasons.Add('Developer mode') }
    if ($UnknownPolicy -or $InstallType -eq 'policy') { $reasons.Add('Forced by policy') }
    if ($Installed -is [datetime]) {
        $days = [int][Math]::Floor(($AsOf.Date - $Installed.Date).TotalDays)
        if ($days -ge 0 -and $days -le 14) { $reasons.Add('Installed in the last 14 days') }
    }
    $high = $false
    if ($debugger) { $high = $true }
    if ($broad -and ($clipboard -or $native -or $proxy -or ($webRequest -and $broad))) { $high = $true }
    if (($InstallType -eq 'sideloaded' -or $InstallType -eq 'dev' -or -not $FromStore) -and $broad) { $high = $true }
    $risk = 'Low'
    if ($high) { $risk = 'High' }
    elseif ($reasons.Count -gt 0) { $risk = 'Worth a look' }
    return [ordered]@{ risk = $risk; reasons = $reasons }
}

function Get-FCSExtensionFindings {
    param($Extensions)
    $high = 0
    $look = 0
    foreach ($ext in (Copy-FCSListItems $Extensions)) {
        $risk = [string](Get-FCSProp $ext 'risk' '')
        if ($risk -eq 'High') { $high++ }
        elseif ($risk -eq 'Worth a look') { $look++ }
    }
    if ($high -gt 0 -or $look -gt 0) {
        Write-Output ('Browser extensions: ' + $high + ' high, ' + $look + ' worth a look.')
    }
}

function Test-FCSWalletExtensionId {
    param([string]$Id)
    if (-not $Id) { return $false }
    foreach ($item in (Get-FCSWalletExtensionCatalog)) {
        if ($item.Id -eq $Id) { return $true }
    }
    return $false
}

function Get-FCSLokiArguments {
    param([string]$Folder, [string]$LogPath, [string]$JsonlPath)
    return '--no-tui --no-procs --no-html --cpu-limit 30 --threads 1 --folder ' + (Format-FCSQuotedArg $Folder) + ' --log ' + (Format-FCSQuotedArg $LogPath) + ' --jsonl ' + (Format-FCSQuotedArg $JsonlPath)
}

function Resolve-FCSLokiTool {
    param([string]$ToolsRoot)
    if (-not $ToolsRoot) { return $null }
    try {
        if (-not (Test-Path -LiteralPath $ToolsRoot)) { return $null }
    } catch { return $null }
    foreach ($name in @('loki.exe', 'loki', 'loki-rs.exe', 'loki-rs')) {
        $candidate = Join-Path $ToolsRoot $name
        try {
            if (Test-Path -LiteralPath $candidate) { return $candidate }
        } catch { }
    }
    return $null
}

function ConvertFrom-FCSLokiJsonl {
    param([string]$Text)
    $hits = New-Object System.Collections.Generic.List[object]
    if (-not $Text) {
        Write-Output -NoEnumerate $hits
        return
    }
    foreach ($line in ($Text -split "`r?`n")) {
        $trim = $line.Trim()
        if (-not $trim -or $trim.Substring(0, 1) -ne '{') { continue }
        $row = $null
        try { $row = $trim | ConvertFrom-Json } catch { continue }
        $path = ''
        foreach ($key in @('path', 'file', 'file_path', 'filepath', 'matched')) {
            $prop = $row.PSObject.Properties[$key]
            if ($prop -and $prop.Value) { $path = [string]$prop.Value; break }
        }
        if (-not $path) { continue }
        $rule = ''
        foreach ($key in @('rule', 'rulename', 'reason', 'message', 'title')) {
            $prop = $row.PSObject.Properties[$key]
            if ($prop -and $prop.Value) { $rule = [string]$prop.Value; break }
        }
        $score = $null
        $scoreProp = $row.PSObject.Properties['score']
        if ($scoreProp) { $score = $scoreProp.Value }
        $level = ''
        $levelProp = $row.PSObject.Properties['level']
        if ($levelProp) { $level = [string]$levelProp.Value }
        $hits.Add([ordered]@{ path = $path; rule = $rule; score = $score; level = $level })
    }
    Write-Output -NoEnumerate $hits
}

function Get-FCSMalwareScanSkipped {
    param([bool]$Requested, [string]$Reason)
    $errorText = ''
    if ($Requested -and $Reason) { $errorText = $Reason }
    return [ordered]@{
        ran = $false
        tool = $null
        toolVersion = $null
        rulesVersion = $null
        scannedPaths = (New-Object System.Collections.Generic.List[string])
        durationSec = $null
        hits = (New-Object System.Collections.Generic.List[object])
        error = $errorText
    }
}

function Get-FCSMalwareFindings {
    param($Scan)
    if ($null -eq $Scan) { return }
    if ((Get-FCSProp $Scan 'ran') -eq $true) {
        $hits = ConvertTo-FCSList (Get-FCSProp $Scan 'hits')
        if ($hits.Count -gt 0) {
            Write-Output ('Malware scan: ' + $hits.Count + ' hit(s). See the malware scan section.')
        }
    } elseif ((Get-FCSProp $Scan 'error') -eq 'Scanner not found on USB, skipped') {
        Write-Output 'Malware scan was skipped: scanner not found on the USB.'
    }
}


# --- JSON and text ----------------------------------------------------------

function ConvertTo-FCSJsonLiteral {
    param([string]$Text)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    foreach ($ch in $Text.ToCharArray()) {
        $code = [int][char]$ch
        if ($code -eq 34) { [void]$sb.Append('\"') }
        elseif ($code -eq 92) { [void]$sb.Append('\\') }
        elseif ($code -eq 8) { [void]$sb.Append('\b') }
        elseif ($code -eq 9) { [void]$sb.Append('\t') }
        elseif ($code -eq 10) { [void]$sb.Append('\n') }
        elseif ($code -eq 12) { [void]$sb.Append('\f') }
        elseif ($code -eq 13) { [void]$sb.Append('\r') }
        elseif ($code -lt 32) { [void]$sb.AppendFormat('\u{0:x4}', $code) }
        else { [void]$sb.Append($ch) }
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function ConvertTo-FCSJsonValue {
    param($Value, [int]$Level = 0)
    $pad = '  ' * $Level
    $padIn = '  ' * ($Level + 1)
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [bool]) { if ($Value) { return 'true' } else { return 'false' } }
    if ($Value -is [byte] -or $Value -is [int] -or $Value -is [long] -or $Value -is [double] -or $Value -is [decimal]) {
        return ([string]$Value)
    }
    if ($Value -is [string]) { return (ConvertTo-FCSJsonLiteral $Value) }
    if ($Value -is [datetime]) { return (ConvertTo-FCSJsonLiteral $Value.ToString('yyyy-MM-ddTHH:mm:ss')) }
    if ($Value -is [System.Collections.IDictionary]) {
        $keys = Get-FCSDictionaryKeys $Value
        if ($keys.Count -eq 0) { return '{}' }
        $parts = New-Object System.Collections.Generic.List[string]
        foreach ($key in $keys) {
            $parts.Add($padIn + (ConvertTo-FCSJsonLiteral ([string]$key)) + ': ' + (ConvertTo-FCSJsonValue -Value $Value[$key] -Level ($Level + 1)))
        }
        return "{`n" + ([string]::Join(",`n", $parts.ToArray())) + "`n" + $pad + '}'
    }
    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        $bag = [ordered]@{}
        foreach ($prop in $Value.PSObject.Properties) { $bag[$prop.Name] = $prop.Value }
        return (ConvertTo-FCSJsonValue -Value $bag -Level $Level)
    }
    if ($Value -is [System.Collections.IList]) {
        if ($Value.Count -eq 0) { return '[]' }
        $parts = New-Object System.Collections.Generic.List[string]
        $itemEnum = $Value.GetEnumerator()
        while ($itemEnum.MoveNext()) {
            $parts.Add($padIn + (ConvertTo-FCSJsonValue -Value $itemEnum.Current -Level ($Level + 1)))
        }
        return "[`n" + ([string]::Join(",`n", $parts.ToArray())) + "`n" + $pad + ']'
    }
    return (ConvertTo-FCSJsonLiteral ([string]$Value))
}

function ConvertTo-FCSJson {
    param($Value)
    return ((ConvertTo-FCSJsonValue -Value $Value -Level 0) + "`n")
}

function Get-FCSPublication {
    param($Assessment)
    $redacted = [bool](Get-FCSProp $Assessment 'redacted' $false)
    $intake = Get-FCSProp $Assessment 'intake'
    $header = [ordered]@{}
    $headerElevated = $false
    if ($intake -is [System.Collections.IDictionary] -and $intake.Contains('Elevated')) {
        $headerElevated = [bool]$intake['Elevated']
    }
    if ($redacted) {
        $header.deviceLabel = [string](Get-FCSProp $intake 'DeviceLabel' '')
        $header.generated = [string](Get-FCSProp $intake 'GeneratedText' '')
        $header.signedInUser = [string](Get-FCSProp $intake 'SignedInUser' '')
        $header.elevatedAs = [string](Get-FCSProp $intake 'ElevatedAs' '')
        $header.elevated = $headerElevated
    } else {
        $header.clientName = [string](Get-FCSProp $intake 'ClientName' '')
        $header.contactPerson = [string](Get-FCSProp $intake 'ContactPerson' '')
        $header.contactInfo = [string](Get-FCSProp $intake 'ContactInfo' '')
        $header.deviceLabel = [string](Get-FCSProp $intake 'DeviceLabel' '')
        $header.deviceUser = [string](Get-FCSProp $intake 'DeviceUser' '')
        $header.location = [string](Get-FCSProp $intake 'Location' '')
        $header.authorizationOnFile = $true
        $header.concern = [string](Get-FCSProp $intake 'Concern' '')
        $header.technician = [string](Get-FCSProp $intake 'Technician' '')
        $header.generated = [string](Get-FCSProp $intake 'GeneratedText' '')
        $header.signedInUser = [string](Get-FCSProp $intake 'SignedInUser' '')
        $header.elevatedAs = [string](Get-FCSProp $intake 'ElevatedAs' '')
        $header.elevated = $headerElevated
    }
    $pub = [ordered]@{
        schema = 'folsom-cyber-shield.assessment.v1'
        product = 'Folsom Cyber Shield'
        readOnly = $true
        platform = 'windows'
        redacted = $redacted
        sample = [bool](Get-FCSProp $Assessment 'sample' $false)
        deviceLabel = [string]$header.deviceLabel
        header = $header
        saveNote = [string](Get-FCSProp $Assessment 'saveNote' '')
        supportTableAsOf = $script:FCSSupportTableAsOf
        findings = (ConvertTo-FCSList (Get-FCSProp $Assessment 'findings' @()))
        log = (ConvertTo-FCSList (Get-FCSProp $Assessment 'log' @()))
        os = Get-FCSProp $Assessment 'os'
        updates = Get-FCSProp $Assessment 'updates'
        software = Get-FCSProp $Assessment 'software'
        softwareFlags = Get-FCSProp $Assessment 'softwareFlags'
        antivirus = Get-FCSProp $Assessment 'antivirus'
        firewall = Get-FCSProp $Assessment 'firewall'
        bitlocker = Get-FCSProp $Assessment 'bitlocker'
        administrators = Get-FCSProp $Assessment 'administrators'
        screenLock = Get-FCSProp $Assessment 'screenLock'
        remoteTools = (ConvertTo-FCSList (Get-FCSProp $Assessment 'remoteTools' @()))
        smb1 = Get-FCSProp $Assessment 'smb1'
        rdp = Get-FCSProp $Assessment 'rdp'
        secureBoot = Get-FCSProp $Assessment 'secureBoot'
        tpm = Get-FCSProp $Assessment 'tpm'
        startup = Get-FCSProp $Assessment 'startup'
        passwordManagers = Get-FCSProp $Assessment 'passwordManagers'
        backup = Get-FCSProp $Assessment 'backup'
        softwareSupportAsOf = $script:FCSSoftwareSupportAsOf
        accounts = Get-FCSProp $Assessment 'accounts'
        deviceHistory = Get-FCSProp $Assessment 'deviceHistory'
        scheduledTasks = Get-FCSProp $Assessment 'scheduledTasks'
        confirmations = (Get-FCSReportConfirmations $Assessment)
        cryptoWallets = Get-FCSProp $Assessment 'cryptoWallets'
        hardening = Get-FCSProp $Assessment 'hardening'
        browserExtensions = Get-FCSProp $Assessment 'browserExtensions'
        malwareScan = Get-FCSProp $Assessment 'malwareScan'
    }
    return $pub
}

function Format-FCSLogLines {
    param($Assessment)
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($entry in (ConvertTo-FCSList (Get-FCSProp $Assessment 'log' @()))) {
        $name = [string](Get-FCSProp $entry 'Name' 'Check')
        $status = [string](Get-FCSProp $entry 'Status' 'ok')
        $message = [string](Get-FCSProp $entry 'Message' '')
        if ($message) { $lines.Add(('[{0}] {1} | {2}' -f $status, $name, $message)) }
        else { $lines.Add(('[{0}] {1}' -f $status, $name)) }
    }
    if ($lines.Count -eq 0) { return '(no checks recorded)' }
    return [string]::Join("`n", $lines.ToArray())
}

function Format-FCSRestoreLine {
    param($Restore)
    $status = [string](Get-FCSProp $Restore 'CheckStatus' '')
    if ($status -eq 'needs admin') { return 'System Restore: needs admin' }
    $count = Get-FCSProp $Restore 'Count'
    if ($status -eq 'ok' -and $null -ne $count -and "$count" -ne '' -and [int]$count -eq 0) {
        return 'System Restore: no restore points'
    }
    return 'System Restore: ' + $status + ' count=' + [string]$count
}

function Format-FCSSignInLines {
    param($SignIns, [string]$Note)
    if ($Note -match 'needs an administrator window|could not be read') { return }
    $ok = ConvertTo-FCSList (Get-FCSProp $SignIns 'successful')
    $bad = ConvertTo-FCSList (Get-FCSProp $SignIns 'failed')
    $changes = ConvertTo-FCSList (Get-FCSProp $SignIns 'changes')
    $readable = (Get-FCSProp $SignIns 'readable') -eq $true
    if (-not $readable -and -not $Note) { return }
    if ($readable -and $ok.Count -eq 0 -and $bad.Count -eq 0 -and $changes.Count -eq 0) {
        Write-Output 'Sign-in history: none in last 30 days.'
        return
    }
    Write-Output 'Sign-in history (last 30 days):'
    foreach ($row in $ok) {
        $types = ''
        foreach ($kind in (ConvertTo-FCSList (Get-FCSProp $row 'logonTypes'))) {
            if ($types) { $types = $types + ', ' }
            $types = $types + [string]$kind
        }
        Write-Output ('  ' + [string](Get-FCSProp $row 'account' '') + ': ' + [string](Get-FCSProp $row 'count' '') + ' successful, first ' + [string](Get-FCSProp $row 'first' '') + ', last ' + [string](Get-FCSProp $row 'last' '') + ', types ' + $types)
        foreach ($src in (ConvertTo-FCSList (Get-FCSProp $row 'sources'))) {
            Write-Output ('    type ' + [string](Get-FCSProp $src 'logonType' '') + ' from ' + [string](Get-FCSProp $src 'ip' '') + ' ' + [string](Get-FCSProp $src 'workstation' '') + ' (' + [string](Get-FCSProp $src 'count' '') + ')')
        }
    }
    foreach ($row in $bad) {
        Write-Output ('  ' + [string](Get-FCSProp $row 'account' '') + ': ' + [string](Get-FCSProp $row 'count' '') + ' failed')
        foreach ($src in (ConvertTo-FCSList (Get-FCSProp $row 'sources'))) {
            Write-Output ('    ' + [string](Get-FCSProp $src 'count' '') + ' on ' + [string](Get-FCSProp $src 'day' '') + ' from ' + [string](Get-FCSProp $src 'ip' '') + ' ' + [string](Get-FCSProp $src 'workstation' ''))
        }
    }
    foreach ($row in $changes) {
        Write-Output ('  ' + [string](Get-FCSProp $row 'time' '') + ' ' + [string](Get-FCSProp $row 'account' '') + ' ' + [string](Get-FCSProp $row 'detail' '') + ' (' + [string](Get-FCSProp $row 'eventId' '') + ')')
    }
}

function Format-FCSSecuritySections {
    param($Assessment)
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add('')
    $lines.Add('------------------------------------------------------------')
    $lines.Add('Security settings')
    $lines.Add('------------------------------------------------------------')
    $items = ConvertTo-FCSList (Get-FCSProp (Get-FCSProp $Assessment 'hardening') 'items')
    if ($items.Count -eq 0) { $lines.Add('This check did not return data. See the check log.') }
    foreach ($item in $items) {
        $lines.Add([string](Get-FCSProp $item 'name' '') + ' | ' + [string](Get-FCSProp $item 'status' '') + ' | ' + [string](Get-FCSProp $item 'value' '') + ' | ' + [string](Get-FCSProp $item 'why' ''))
    }
    $lines.Add('')
    $lines.Add('------------------------------------------------------------')
    $lines.Add('Browser extensions')
    $lines.Add('------------------------------------------------------------')
    $browserBag = Get-FCSProp $Assessment 'browserExtensions'
    $exts = ConvertTo-FCSList (Get-FCSProp $browserBag 'extensions')
    if ([string](Get-FCSProp $browserBag 'CheckStatus' '') -eq 'error') { $lines.Add('Could not be checked (error)') }
    elseif ($exts.Count -eq 0) { $lines.Add('No browser extensions were read.') }
    foreach ($ext in $exts) {
        $wallet = ''
        if ((Get-FCSProp $ext 'walletExtension') -eq $true) { $wallet = ' wallet' }
        $lines.Add([string](Get-FCSProp $ext 'browser' '') + ' ' + [string](Get-FCSProp $ext 'name' '') + ' | ' + [string](Get-FCSProp $ext 'risk' '') + $wallet)
    }
    $lines.Add('')
    $lines.Add('------------------------------------------------------------')
    $lines.Add('Malware scan')
    $lines.Add('------------------------------------------------------------')
    $scan = Get-FCSProp $Assessment 'malwareScan'
    if (-not $scan) { $lines.Add('Malware scan was not requested.') }
    elseif ((Get-FCSProp $scan 'ran') -ne $true) {
        $err = [string](Get-FCSProp $scan 'error' '')
        if (-not $err) { $err = 'Malware scan was not requested. Pass -MalwareScan to run Loki-RS from the USB Tools folder.' }
        $lines.Add($err)
    } else {
        $lines.Add('Tool: ' + [string](Get-FCSProp $scan 'tool' '') + ' ' + [string](Get-FCSProp $scan 'toolVersion' ''))
        $lines.Add('Rules: ' + [string](Get-FCSProp $scan 'rulesVersion' ''))
        $lines.Add('Duration seconds: ' + [string](Get-FCSProp $scan 'durationSec' ''))
        $err = [string](Get-FCSProp $scan 'error' '')
        if ($err) { $lines.Add($err) }
        $hits = ConvertTo-FCSList (Get-FCSProp $scan 'hits')
        $lines.Add('Hits: ' + $hits.Count)
        foreach ($hit in $hits) {
            $lines.Add('  ' + [string](Get-FCSProp $hit 'level' '') + ' ' + [string](Get-FCSProp $hit 'rule' '') + ' ' + [string](Get-FCSProp $hit 'path' ''))
        }
    }
    $lines.Add('The scanner is not downloaded by this script. Nothing is quarantined or deleted.')
    foreach ($line in $lines) { Write-Output $line }
}

function Format-FCSTextReport {
    param($Assessment)
    $redacted = [bool](Get-FCSProp $Assessment 'redacted' $false)
    $lines = New-Object System.Collections.Generic.List[string]
    if ((Get-FCSProp $Assessment 'sample') -eq $true) {
        $lines.Add('*** SAMPLE REPORT - FAKE DATA - NOT A REAL PC ***')
        $lines.Add('Names, serial numbers, and addresses in this file were invented.')
        $lines.Add('')
    }
    $header = Format-FCSHeaderText -Intake (Get-FCSProp $Assessment 'intake') -Redacted:$redacted -SaveNote ([string](Get-FCSProp $Assessment 'saveNote' ''))
    $lines.Add($header)
    $lines.Add('')
    $lines.Add('This script is read-only. It does not change settings, install software, start or stop services, or send this report anywhere.')
    $lines.Add('Run this only with the client''s signed authorization.')
    $lines.Add('Nothing in this report is sent off this PC.')
    if ($redacted) {
        $lines.Add('Client and contact details were left out. The device label and the date were kept.')
        $lines.Add('Other names are placeholders such as USER1, PC1, CLIENT1, and CONTACT1.')
        $lines.Add('Local account names are kept. Sign-in source addresses and other computer names are placeholders.')
    }
    $lines.Add('Collected: Windows version and support date, pending updates, installed programs, password managers, antivirus, firewall, BitLocker, backup, local administrators, accounts and sign-ins, device history, scheduled tasks, crypto wallets, security settings, browser extensions, screen lock, remote-access tools, SMBv1, Remote Desktop, Secure Boot, TPM, and startup programs.')
    $lines.Add('Support table date: ' + $script:FCSSupportTableAsOf + '. Network queries: ' + $(if ((Get-FCSProp $Assessment 'noNetwork') -eq $false) { 'on' } else { 'off (default)' }) + '.')
    $section = {
        param($title)
        $lines.Add('')
        $lines.Add('------------------------------------------------------------')
        $lines.Add($title)
        $lines.Add('------------------------------------------------------------')
    }
    & $section 'Findings'
    foreach ($item in (ConvertTo-FCSList (Get-FCSProp $Assessment 'findings' @()))) { $lines.Add('- ' + [string]$item) }
    & $section 'Check log'
    $lines.Add((Format-FCSLogLines $Assessment))
    & $section 'Operating system'
    $os = Get-FCSProp $Assessment 'os'
    if (-not $os) { $lines.Add('This check did not return data. See the check log.') }
    else {
        $lines.Add('Computer: ' + [string](Get-FCSProp $os 'ComputerName' ''))
        $lines.Add('User running the script: ' + [string](Get-FCSProp $os 'UserName' ''))
        $domainLabel = 'Workgroup'
        if ((Get-FCSProp $os 'PartOfDomain') -eq $true) { $domainLabel = 'Domain' }
        $lines.Add($domainLabel + ': ' + [string](Get-FCSProp $os 'Domain' ''))
        $lines.Add('Registered owner: ' + [string](Get-FCSProp $os 'RegisteredOwner' ''))
        $lines.Add('Product: ' + [string](Get-FCSProp $os 'Caption' ''))
        $lines.Add('Edition id: ' + [string](Get-FCSProp $os 'EditionId' ''))
        $lines.Add('Display version: ' + [string](Get-FCSProp $os 'DisplayVersion' ''))
        $lines.Add('Build: ' + [string](Get-FCSProp $os 'Build' ''))
        $lines.Add('BIOS serial: ' + [string](Get-FCSProp $os 'BiosSerial' ''))
        $lines.Add('Support: ' + [string](Get-FCSProp $os 'Summary' ''))
        $lines.Add('')
        $lines.Add((Get-FCSSupportTableText))
        $lines.Add('')
        $lines.Add('Network adapters (read so addresses can be removed from a redacted copy):')
        $nics = (ConvertTo-FCSList (Get-FCSProp $os 'Adapters' @()))
        if ($nics.Count -eq 0) { $lines.Add('  (none listed)') }
        foreach ($nic in $nics) {
            $ips = (ConvertTo-FCSList (Get-FCSProp $nic 'IPs' @()))
            $lines.Add('  ' + [string](Get-FCSProp $nic 'Description' 'Adapter') + '  MAC ' + [string](Get-FCSProp $nic 'Mac' '') + '  IP ' + ([string]::Join(', ', [string[]]$ips)))
        }
    }
    & $section 'Pending Windows updates'
    $updates = Get-FCSProp $Assessment 'updates'
    if (-not $updates) { $lines.Add('This check did not return data. See the check log.') }
    else {
        $lines.Add('Mode: ' + [string](Get-FCSProp $updates 'Mode' ''))
        $lines.Add('Count: ' + [string](Get-FCSProp $updates 'Count' '0'))
        $note = [string](Get-FCSProp $updates 'Note' '')
        if ($note) { $lines.Add($note) }
        foreach ($u in (ConvertTo-FCSList (Get-FCSProp $updates 'Updates' @()))) {
            $kb = [string](Get-FCSProp $u 'KB' '')
            $kbText = ''
            if ($kb) { $kbText = ' [' + $kb + ']' }
            $lines.Add('  - ' + [string](Get-FCSProp $u 'Title' '') + $kbText)
        }
    }
    & $section 'Installed software'
    $software = Get-FCSProp $Assessment 'software'
    if (-not $software) { $lines.Add('This check did not return data. See the check log.') }
    else {
        $lines.Add('Flagged products:')
        $flags = Get-FCSProp $Assessment 'softwareFlags'
        $anyFlag = $false
        foreach ($item in (ConvertTo-FCSList (Get-FCSProp $flags 'Notable' @()))) {
            $anyFlag = $true
            $lines.Add('  ' + [string](Get-FCSProp $item 'Label' '') + ': ' + [string](Get-FCSProp $item 'Name' '') + ' ' + [string](Get-FCSProp $item 'Version' ''))
        }
        foreach ($item in (ConvertTo-FCSList (Get-FCSProp $flags 'Remote' @()))) {
            $anyFlag = $true
            $lines.Add('  ' + [string](Get-FCSProp $item 'Name' '') + ' present: ' + [string](Get-FCSProp $item 'Version' ''))
        }
        if (-not $anyFlag) { $lines.Add('  (none of the watched products)') }
        $eolGroups = Get-FCSEndOfLifeReport (Get-FCSProp $software 'Products')
        if ($eolGroups.Count -gt 0) {
            $lines.Add('Out of support (table copied ' + $script:FCSSoftwareSupportAsOf + '):')
            foreach ($group in $eolGroups) {
                $ended = [string]$group.Ended
                $title = [string]$group.Family
                if ($ended) { $title = $title + ' ended ' + $ended }
                $lines.Add('  ' + $title)
                foreach ($itemName in $group.Items) { $lines.Add('    ' + [string]$itemName) }
            }
        }
        $lines.Add('Applications:')
        $shown = 0
        foreach ($app in (ConvertTo-FCSList (Get-FCSProp $software 'Products' @()))) {
            if ((Get-FCSProp $app 'SystemComponent') -eq $true) { continue }
            $shown++
            if ($shown -gt 300) { continue }
            $lines.Add('  ' + [string](Get-FCSProp $app 'Name' '') + '  ' + [string](Get-FCSProp $app 'Version' '') + '  ' + [string](Get-FCSProp $app 'Publisher' ''))
        }
        if ($shown -eq 0) { $lines.Add('  (none)') }
        if ($shown -gt 300) { $lines.Add('  (list trimmed to 300 in this text file; the JSON has the rest)') }
        $winget = Get-FCSProp $software 'Winget'
        if ($winget) {
            $lines.Add('winget: ' + [string](Get-FCSProp $winget 'CheckStatus' '') + ' ' + [string](Get-FCSProp $winget 'CheckMessage' ''))
        }
    }
    & $section 'Antivirus'
    $av = Get-FCSProp $Assessment 'antivirus'
    if (-not $av) { $lines.Add('This check did not return data. See the check log.') }
    else {
        $lines.Add('Real-time protection: ' + [string](Get-FCSProp $av 'RealTimeProtection' ''))
        $lines.Add('Signature age (days): ' + [string](Get-FCSProp $av 'SignatureAgeDays' ''))
        $lines.Add('Signatures updated: ' + [string](Get-FCSProp $av 'SignatureLastUpdated' ''))
        $lines.Add('Security Center products:')
        foreach ($p in (ConvertTo-FCSList (Get-FCSProp $av 'Products' @()))) { $lines.Add('  ' + [string]$p) }
        $msg = [string](Get-FCSProp $av 'CheckMessage' '')
        if ($msg) { $lines.Add($msg) }
    }
    & $section 'Firewall'
    $fw = Get-FCSProp $Assessment 'firewall'
    if (-not $fw) { $lines.Add('This check did not return data. See the check log.') }
    else {
        foreach ($p in (ConvertTo-FCSList (Get-FCSProp $fw 'Profiles' @()))) {
            $lines.Add(([string](Get-FCSProp $p 'Name' '') + ': enabled=' + [string](Get-FCSProp $p 'Enabled' '') + ' defaultInbound=' + [string](Get-FCSProp $p 'DefaultInbound' '')))
        }
        $lines.Add('Source: ' + [string](Get-FCSProp $fw 'Source' ''))
    }
    & $section 'BitLocker'
    $bl = Get-FCSProp $Assessment 'bitlocker'
    if (-not $bl) { $lines.Add('This check did not return data. See the check log.') }
    else {
        $msg = [string](Get-FCSProp $bl 'CheckMessage' '')
        if ($msg) { $lines.Add($msg) }
        foreach ($v in (ConvertTo-FCSList (Get-FCSProp $bl 'Volumes' @()))) {
            $lines.Add(([string](Get-FCSProp $v 'Mount' '') + ' protection=' + [string](Get-FCSProp $v 'Protection' '') + ' status=' + [string](Get-FCSProp $v 'VolumeStatus' '')))
        }
    }
    & $section 'Local administrators'
    $admins = Get-FCSProp $Assessment 'administrators'
    if (-not $admins) { $lines.Add('This check did not return data. See the check log.') }
    else {
        foreach ($m in (ConvertTo-FCSList (Get-FCSProp $admins 'Members' @()))) {
            $enabledText = [string](Get-FCSProp $m 'Enabled' '')
            $ridText = [string](Get-FCSProp $m 'Rid' '')
            $detail = [string](Get-FCSProp $m 'Name' '') + ' (' + [string](Get-FCSProp $m 'Class' '') + ')'
            if ($enabledText -ne '') { $detail = $detail + ' enabled=' + $enabledText }
            if ($ridText -ne '') { $detail = $detail + ' rid=' + $ridText }
            $lines.Add('  ' + $detail)
        }
    }
    & $section 'Screen lock'
    $screen = Get-FCSProp $Assessment 'screenLock'
    if (-not $screen) { $lines.Add('This check did not return data. See the check log.') }
    else {
        $lines.Add('Screensaver active: ' + (Format-FCSSetOrNot (Get-FCSProp $screen 'ScreenSaveActive' $null)))
        $lines.Add('Screensaver timeout seconds: ' + (Format-FCSSetOrNot (Get-FCSProp $screen 'TimeoutSeconds' $null)))
        $lines.Add('Screensaver requires password: ' + (Format-FCSSetOrNot (Get-FCSProp $screen 'SaverSecure' $null)))
        $lines.Add('InactivityTimeoutSecs: ' + [string](Get-FCSProp $screen 'InactivityTimeoutSeconds' ''))
        $lines.Add('Display off AC minutes: ' + [string](Get-FCSProp $screen 'AcDisplayOffMinutes' ''))
        $lines.Add('Display off DC minutes: ' + [string](Get-FCSProp $screen 'DcDisplayOffMinutes' ''))
        $scheme = [string](Get-FCSProp $screen 'ActiveScheme' '')
        if ($scheme) { $lines.Add('Power scheme: ' + $scheme.Trim()) }
        $lockIdle = Get-FCSProp $screen 'InactivityTimeoutSeconds'
        $lockDisplay = Get-FCSProp $screen 'DcDisplayOffMinutes'
        if ($null -eq $lockDisplay -or "$lockDisplay" -eq '') { $lockDisplay = Get-FCSProp $screen 'AcDisplayOffMinutes' }
        $lockOn = Test-FCSScreenLockConfigured -IdleSeconds $lockIdle -SaverSecure (Get-FCSProp $screen 'SaverSecure') -TimeoutSeconds (Get-FCSProp $screen 'EffectiveTimeoutSeconds') -DisplayOffMinutes $lockDisplay
        if ($lockOn) { $lines.Add('Screen lock: configured. An inactivity limit, a password-protected screensaver, or the Windows lock-on-wake default plus a display timeout counts as configured.') }
        else { $lines.Add('Screen lock: not configured.') }
    }
    & $section 'Remote-access tools'
    $tools = (ConvertTo-FCSList (Get-FCSProp $Assessment 'remoteTools' @()))
    if ($tools.Count -eq 0) { $lines.Add('None of the watched remote-access tools were found.') }
    foreach ($t in $tools) {
        $lines.Add(([string](Get-FCSProp $t 'Name' '') + ' installed=' + [string](Get-FCSProp $t 'Installed' '') + ' running=' + [string](Get-FCSProp $t 'Running' '')))
    }
    & $section 'SMBv1'
    $smb = Get-FCSProp $Assessment 'smb1'
    if (-not $smb) { $lines.Add('This check did not return data. See the check log.') }
    else {
        $lines.Add('Enabled: ' + [string](Get-FCSProp $smb 'Enabled' ''))
        foreach ($e in (ConvertTo-FCSList (Get-FCSProp $smb 'Evidence' @()))) { $lines.Add('  ' + [string]$e) }
        $note = [string](Get-FCSProp $smb 'Note' '')
        if ($note) { $lines.Add($note) }
    }
    & $section 'Remote Desktop'
    $rdp = Get-FCSProp $Assessment 'rdp'
    if (-not $rdp) { $lines.Add('This check did not return data. See the check log.') }
    else {
        $lines.Add('Enabled: ' + [string](Get-FCSProp $rdp 'Enabled' ''))
        $lines.Add('Network Level Authentication required: ' + [string](Get-FCSProp $rdp 'Nla' ''))
    }
    & $section 'Secure Boot'
    $sb = Get-FCSProp $Assessment 'secureBoot'
    if (-not $sb) { $lines.Add('This check did not return data. See the check log.') }
    else {
        $lines.Add('Enabled: ' + [string](Get-FCSProp $sb 'Enabled' ''))
        $note = [string](Get-FCSProp $sb 'Note' '')
        if ($note) { $lines.Add($note) }
        $msg = [string](Get-FCSProp $sb 'CheckMessage' '')
        if ($msg) { $lines.Add($msg) }
    }
    & $section 'TPM'
    $tpm = Get-FCSProp $Assessment 'tpm'
    if (-not $tpm) { $lines.Add('This check did not return data. See the check log.') }
    else {
        $lines.Add('Present: ' + [string](Get-FCSProp $tpm 'Present' ''))
        $lines.Add('Ready: ' + [string](Get-FCSProp $tpm 'Ready' ''))
        $lines.Add('Enabled: ' + [string](Get-FCSProp $tpm 'Enabled' ''))
        $msg = [string](Get-FCSProp $tpm 'CheckMessage' '')
        if ($msg) { $lines.Add($msg) }
    }
    & $section 'Startup programs'
    $startup = Get-FCSProp $Assessment 'startup'
    if (-not $startup) { $lines.Add('This check did not return data. See the check log.') }
    else {
        $lines.Add('Run keys (listed only):')
        foreach ($r in (ConvertTo-FCSList (Get-FCSProp $startup 'RunKeys' @()))) {
            $lines.Add('  ' + [string](Get-FCSProp $r 'Location' '') + ' | ' + [string](Get-FCSProp $r 'Name' '') + ' | ' + [string](Get-FCSProp $r 'Command' ''))
        }
        $lines.Add('Startup folder (listed only, shortcuts are not saved):')
        foreach ($r in (ConvertTo-FCSList (Get-FCSProp $startup 'StartupFolder' @()))) {
            $lines.Add('  ' + [string](Get-FCSProp $r 'Name' '') + ' | ' + [string](Get-FCSProp $r 'Target' ''))
        }
        $lines.Add('Scheduled tasks that run at sign-in (listed only, Microsoft\Windows tasks skipped):')
        foreach ($r in (ConvertTo-FCSList (Get-FCSProp $startup 'LogonTasks' @()))) {
            $lines.Add('  ' + [string](Get-FCSProp $r 'Name' '') + ' | ' + [string](Get-FCSProp $r 'Command' ''))
        }
        $taskSids = @{}
        foreach ($acct in (ConvertTo-FCSList (Get-FCSProp (Get-FCSProp $Assessment 'accounts') 'Accounts'))) {
            $acctSid = [string](Get-FCSProp $acct 'sid' '')
            if ($acctSid) { $taskSids[$acctSid] = $true }
        }
        foreach ($line in (Get-FCSRemovedAccountTaskFindings -Tasks (Get-FCSProp $startup 'PerUserTasks') -AccountSids $taskSids)) {
            $lines.Add($line)
        }
    }
    & $section 'Password managers'
    $managers = Get-FCSProp $Assessment 'passwordManagers'
    $managerHits = ConvertTo-FCSList (Get-FCSProp $managers 'Found')
    if ($managerHits.Count -eq 0) { $lines.Add('No password manager was found.') }
    foreach ($hit in $managerHits) {
        $lines.Add([string](Get-FCSProp $hit 'Name' '') + ' ' + [string](Get-FCSProp $hit 'Version' ''))
    }
    & $section 'Backup'
    $backup = Get-FCSProp $Assessment 'backup'
    if (-not $backup) { $lines.Add('This check did not return data. See the check log.') }
    else {
        $lines.Add('File History: ' + [string](Get-FCSProp $backup 'FileHistory' ''))
        $lines.Add('OneDrive folder backup: ' + [string](Get-FCSProp $backup 'OneDriveKfm' ''))
        $lines.Add('Windows Backup: ' + [string](Get-FCSProp $backup 'WindowsBackup' ''))
        foreach ($tool in (ConvertTo-FCSList (Get-FCSProp $backup 'ThirdParty'))) {
            $lines.Add('  ' + [string](Get-FCSProp $tool 'Name' '') + ' ' + [string](Get-FCSProp $tool 'Version' ''))
        }
        $restore = Get-FCSProp $backup 'SystemRestore'
        $lines.Add((Format-FCSRestoreLine $restore))
    }
    & $section 'Accounts and sign-ins'
    $lines.Add('Each account has a verdict of Looks normal or Worth a look.')
    $accountBlock = Get-FCSProp $Assessment 'accounts'
    $signNote = [string](Get-FCSProp $accountBlock 'SignInNote' '')
    if ($signNote) { $lines.Add($signNote) }
    foreach ($line in (Format-FCSSignInLines -SignIns (Get-FCSProp $accountBlock 'SignIns') -Note $signNote)) {
        $lines.Add($line)
    }
    foreach ($account in (ConvertTo-FCSList (Get-FCSProp $accountBlock 'Accounts'))) {
        $reasonText = ''
        foreach ($reason in (ConvertTo-FCSList (Get-FCSProp $account 'reasons'))) {
            if ($reasonText) { $reasonText = $reasonText + '; ' }
            $reasonText = $reasonText + [string]$reason
        }
        $lines.Add([string](Get-FCSProp $account 'name' '') + ' | enabled=' + [string](Get-FCSProp $account 'enabled' '') + ' | admin=' + [string](Get-FCSProp $account 'admin' '') + ' | rid=' + [string](Get-FCSProp $account 'rid' '') + ' | ' + [string](Get-FCSProp $account 'verdict' ''))
        if ($reasonText) { $lines.Add('  Reasons: ' + $reasonText) }
    }
    $lines.Add('User profiles:')
    $profileCount = 0
    foreach ($profile in (ConvertTo-FCSList (Get-FCSProp $accountBlock 'Profiles'))) {
        if (Test-FCSSkipProfile -Path ([string](Get-FCSProp $profile 'path' '')) -Sid ([string](Get-FCSProp $profile 'sid' '')) -Special (Get-FCSProp $profile 'special')) { continue }
        $profileCount++
        $lines.Add('  ' + [string](Get-FCSProp $profile 'path' '') + ' temporary=' + [string](Get-FCSProp $profile 'temporary' '') + ' orphan=' + [string](Get-FCSProp $profile 'orphan' ''))
    }
    if ($profileCount -eq 0) { $lines.Add('  (none)') }
    foreach ($line in (Format-FCSExtraReportSections $Assessment)) { $lines.Add($line) }
    foreach ($line in (Format-FCSSecuritySections $Assessment)) { $lines.Add($line) }
    $lines.Add('')
    $lines.Add('Folsom Cyber Shield. This report stayed on this PC.')
    $lines.Add('Support tables were copied on ' + $script:FCSSupportTableAsOf + ' and need a periodic update.')
    return (([string]::Join("`n", $lines.ToArray())) + "`n")
}

function Format-FCSLog {
    param($Assessment)
    $redacted = [bool](Get-FCSProp $Assessment 'redacted' $false)
    $header = Format-FCSHeaderText -Intake (Get-FCSProp $Assessment 'intake') -Redacted:$redacted -SaveNote ''
    $body = "Folsom Cyber Shield assessment log`nA failing check is recorded here and the run continues.`n`n"
    return ($header + "`n" + $body + (Format-FCSLogLines $Assessment) + "`n")
}

function Export-FCSReportContent {
    param($Assessment, [bool]$Redact)
    $source = $Assessment
    if ($Redact) {
        $seed = Get-FCSRedactionSeed -Assessment $Assessment
        $map = New-FCSRedactionMap -UserNames $seed.UserNames -ComputerName $seed.ComputerName -Domain $seed.Domain -SerialNumbers $seed.SerialNumbers -MacAddresses $seed.MacAddresses -IpAddresses $seed.IpAddresses -ClientNames $seed.ClientNames -ContactValues $seed.ContactValues -Technician $seed.Technician -PreserveNames $seed.PreserveNames -WorkstationNames $seed.WorkstationNames
        $label = [string](Get-FCSProp (Get-FCSProp $Assessment 'intake') 'DeviceLabel' '')
        $source = Update-FCSRedactedValue -Value $Assessment -Map $map -DeviceLabel $label
        $source['redacted'] = $true
        Hide-FCSWalletSecretNames $source
    }
    $pub = Get-FCSPublication $source
    return [pscustomobject]@{
        Text = (Format-FCSTextReport $source)
        Json = (ConvertTo-FCSJson $pub)
        Log = (Format-FCSLog $source)
        Assessment = $source
    }
}

# --- Check runner -----------------------------------------------------------

function Test-FCSNeedsAdminMessage {
    param([string]$Message)
    if (-not $Message) { return $false }
        return [bool]($Message -match 'Access is denied|Access was denied|0x80070005|0x80041003|requires elevation|elevated process|UnauthorizedAccess|privilege not held|proper privileges|Run as administrator')
}

function Invoke-FCSCheckList {
    param([array]$Checks, [bool]$IsAdmin = $false, [switch]$Quiet)
    $log = New-Object System.Collections.Generic.List[object]
    $results = [ordered]@{}
    $total = @($Checks).Count
    $index = 0
    foreach ($check in @($Checks)) {
        $index++
        $name = [string]$check.Name
        if (-not $Quiet) {
            Write-Host ''
            Write-Host ('Step {0} of {1}: {2}' -f $index, $total, $name)
            if ($check.About) { Write-Host ('  ' + [string]$check.About) }
            Write-Host '  Reading only. Nothing is changed.'
        }
        $status = 'ok'
        $message = ''
        $console = ''
        $output = $null
        $requires = $false
        if ($check.ContainsKey('RequiresAdmin') -and $check.RequiresAdmin) { $requires = $true }
        if ($requires -and -not $IsAdmin) {
            $status = 'needs admin'
            if ($check.ContainsKey('AdminMessage')) { $message = [string]$check.AdminMessage }
            else { $message = 'This check needs an elevated PowerShell window.' }
            $console = 'needs admin'
        } else {
            try {
                $output = & $check.Script
                if ($null -ne $output -and $output -is [System.Collections.IDictionary]) {
                    if ($output.Contains('CheckStatus') -and $output['CheckStatus']) { $status = [string]$output['CheckStatus'] }
                    if ($output.Contains('CheckMessage') -and $output['CheckMessage']) { $message = [string]$output['CheckMessage'] }
                    if ($output.Contains('ConsoleResult') -and $output['ConsoleResult']) { $console = [string]$output['ConsoleResult'] }
                }
            } catch {
                $message = $_.Exception.Message
                if (Test-FCSNeedsAdminMessage $message) { $status = 'needs admin' } else { $status = 'error' }
                $output = [ordered]@{ CheckStatus = $status; CheckMessage = $message }
            }
        }
        if (-not $console) {
            if ($status -eq 'ok') { $console = 'done' }
            elseif ($status -eq 'skipped') { $console = 'skipped' }
            elseif ($status -eq 'needs admin') { $console = 'needs admin' }
            elseif ($status -eq 'error') { $console = 'error (recorded, continuing)' }
            else { $console = $status }
        }
        if (-not $Quiet) {
            $shown = $console
            if ($message -and $status -ne 'ok') {
                $extra = $message
                if ($extra.Length -gt 140) { $extra = $extra.Substring(0, 140) }
                $shown = $shown + '. ' + $extra
            }
            Write-Host ('  Result: ' + $shown)
        }
        $log.Add([ordered]@{ Name = $name; Status = $status; Message = $message })
        $results[$name] = $output
    }
    return [pscustomobject]@{ Log = $log; Results = $results }
}

function Write-FCSReportFile {
    # The only file write in this script. The path is always a report file.
    param([string]$Path, [string]$Content)
    $Content | Out-File -FilePath $Path -Encoding utf8 -Force -ErrorAction Stop
}

function Write-FCSBanner {
    param([bool]$NoNetwork, [bool]$Redact)
    Write-Host '============================================================'
    Write-Host 'Folsom Cyber Shield - read-only assessment'
    Write-Host '============================================================'
    Write-Host 'This script is read-only. It does not change settings,'
    Write-Host 'install software, start or stop services, or send this'
    Write-Host 'report anywhere.'
    Write-Host ''
    Write-Host 'Run this only with the client''s signed authorization.'
    Write-Host 'If that authorization is not on file, the script stops'
    Write-Host 'before it reads the computer.'
    Write-Host ''
    Write-Host 'Reports are saved next to this script, under Reports\'
    Write-Host '(on the USB drive, if that is where the script is running).'
    Write-Host 'If that folder cannot be written, the report is saved on'
    Write-Host 'the Desktop instead, and the script says so.'
    if ($Redact) {
        Write-Host ''
        Write-Host 'Redacted report: client and contact details are left out.'
        Write-Host 'The file is stored under Reports\redacted so the folder'
        Write-Host 'name does not contain the client name. The device label'
        Write-Host 'and the date are kept.'
    }
    if ($NoNetwork) {
        Write-Host ''
        Write-Host 'Network queries are OFF (the default). winget will not run.'
        Write-Host 'Windows Update is asked for a local list only.'
    } else {
        Write-Host ''
        Write-Host 'Network queries are ON. Windows Update and winget may be'
        Write-Host 'contacted for a list. Nothing is installed or uploaded.'
    }
    Write-Host '============================================================'
}

# --- Windows collectors (read only) -----------------------------------------

function Test-FCSIsAdmin {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Get-FCSOsInfo {
    $cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    $biosSerial = ''
    try {
        $bios = Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop
        if ($bios.SerialNumber) { $biosSerial = [string]$bios.SerialNumber }
    } catch { }
    $boardSerial = ''
    try {
        $board = Get-CimInstance -ClassName Win32_BaseBoard -ErrorAction Stop
        if ($board.SerialNumber) { $boardSerial = [string]$board.SerialNumber }
    } catch { }
    $build = [string]$cv.CurrentBuild
    if ($null -ne $cv.UBR -and "$($cv.UBR)" -ne '') { $build = '{0}.{1}' -f $cv.CurrentBuild, $cv.UBR }
    $display = [string]$cv.DisplayVersion
    if (-not $display) { $display = [string]$cv.ReleaseId }
    $caption = [string]$os.Caption
    $edition = [string]$cv.EditionID
    $support = Get-FCSWindowsSupportStatus -Caption $caption -DisplayVersion $display -Build $build -EditionId $edition -AsOf (Get-Date)
    $adapters = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($nic in @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -ErrorAction Stop)) {
            if (-not $nic.IPEnabled) { continue }
            $ips = New-Object System.Collections.Generic.List[string]
            foreach ($ip in @($nic.IPAddress)) { if ($ip) { $ips.Add([string]$ip) } }
            $adapters.Add([ordered]@{
                Description = [string]$nic.Description
                Mac = [string]$nic.MACAddress
                IPs = $ips
            })
        }
    } catch { }
    $tail = 'Support status is in the report.'
    if ($support.Status -eq 'Supported') { $tail = 'Still in support (last day ' + $support.EndDate + ').' }
    elseif ($support.Status -eq 'EndingSoon') { $tail = 'Support ends soon (last day ' + $support.EndDate + ').' }
    elseif ($support.Status -eq 'Ended') { $tail = 'Past its end of updates (' + $support.EndDate + ').' }
    return [ordered]@{
        ComputerName = [string]$env:COMPUTERNAME
        UserName = [string]$env:USERNAME
        Domain = [string]$cs.Domain
        PartOfDomain = [bool]$cs.PartOfDomain
        RegisteredOwner = [string]$cv.RegisteredOwner
        Caption = $caption
        EditionId = $edition
        DisplayVersion = $display
        Build = $build
        BiosSerial = $biosSerial
        BoardSerial = $boardSerial
        Status = [string]$support.Status
        Summary = [string]$support.Summary
        EndDate = [string]$support.EndDate
        Adapters = $adapters
        ConsoleResult = ($caption + ', version ' + $display + ', build ' + $build + '. ' + $tail)
    }
}

function Get-FCSPendingUpdates {
    param([bool]$NoNetwork)
    # In-memory search only. Online is a property of this search, not a PC setting.
    # Do not start the Windows Update service. Do not download or install.
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $mode = 'online'
    if ($NoNetwork) {
        $searcher.Online = $false
        $mode = 'offline'
    } else {
        $searcher.Online = $true
    }
    $result = $searcher.Search("IsInstalled=0 and IsHidden=0")
    $list = New-Object System.Collections.Generic.List[object]
    $total = 0
    if ($result -and $result.Updates) { $total = [int]$result.Updates.Count }
    for ($n = 0; $n -lt $total -and $list.Count -lt 100; $n++) {
        $item = $result.Updates.Item($n)
        $kb = ''
        if ($item.KBArticleIDs) { $kb = [string]::Join(', ', @($item.KBArticleIDs)) }
        $list.Add([ordered]@{ Title = [string]$item.Title; KB = $kb; Severity = [string]$item.MsrcSeverity })
    }
    $note = 'Offline search only. It may be empty. Pass -AllowNetwork for a live list. That still does not install updates.'
    if (-not $NoNetwork) { $note = 'Live list only. Nothing was downloaded or installed.' }
    return [ordered]@{
        Mode = $mode
        Count = $total
        Note = $note
        Updates = $list
        ConsoleResult = ('{0} pending ({1} list).' -f $total, $mode)
    }
}

function Get-FCSInstalledSoftware {
    $roots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        ((Get-FCSUserRegRoot) + '\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')
    )
    $products = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    foreach ($root in $roots) {
        $apps = @()
        try { $apps = @(Get-ItemProperty -Path $root -ErrorAction Stop) } catch { continue }
        foreach ($app in $apps) {
            $name = [string]$app.DisplayName
            if ([string]::IsNullOrWhiteSpace($name)) { continue }
            $version = [string]$app.DisplayVersion
            $key = ($name + '|' + $version).ToLower()
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            $installed = [string]$app.InstallDate
            if ($installed -match '^\d{8}$') {
                $installed = $installed.Substring(0, 4) + '-' + $installed.Substring(4, 2) + '-' + $installed.Substring(6, 2)
            }
            $products.Add([ordered]@{
                Name = $name
                Version = $version
                Publisher = [string]$app.Publisher
                InstallDate = $installed
                SystemComponent = [bool]($app.SystemComponent -eq 1)
            })
        }
    }
    return [ordered]@{
        Products = $products
        ConsoleResult = ('{0} uninstall entries read.' -f $products.Count)
    }
}

function Get-FCSWingetList {
    param([bool]$NoNetwork)
    if ($NoNetwork) {
        return [ordered]@{
            CheckStatus = 'skipped'
            CheckMessage = 'winget was not run. Network queries are off by default. Re-run with -AllowNetwork to allow a winget list query. It does not install anything.'
            ConsoleResult = 'skipped (network is off by default)'
            Packages = (New-Object System.Collections.Generic.List[object])
        }
    }
    $cmd = Get-Command -Name winget -ErrorAction SilentlyContinue
    if (-not $cmd) {
        return [ordered]@{
            CheckStatus = 'skipped'
            CheckMessage = 'winget is not installed on this PC.'
            ConsoleResult = 'skipped (winget is not installed)'
            Packages = (New-Object System.Collections.Generic.List[object])
        }
    }
    $raw = & $cmd.Source list --disable-interactivity 2>&1 | Out-String
    $packages = New-Object System.Collections.Generic.List[object]
    $started = $false
    foreach ($line in ($raw -split "`r?`n")) {
        if ($line -match '^-+(\s+-+)+') { $started = $true; continue }
        if (-not $started -or [string]::IsNullOrWhiteSpace($line)) { continue }
        $parts = @($line -split '\s{2,}')
        if ($parts.Count -ge 2) {
            $ver = ''
            if ($parts.Count -ge 3) { $ver = $parts[2] }
            $packages.Add([ordered]@{ Name = $parts[0]; Id = $parts[1]; Version = $ver })
        }
    }
    return [ordered]@{
        Packages = $packages
        ConsoleResult = ('{0} winget packages listed.' -f $packages.Count)
    }
}

function Get-FCSAntivirus {
    $defender = $null
    $message = ''
    $status = ''
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        $updated = ''
        if ($mp.AntivirusSignatureLastUpdated) { $updated = $mp.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd') }
        $defender = [ordered]@{
            RealTimeProtection = [bool]$mp.RealTimeProtectionEnabled
            SignatureAgeDays = $mp.AntivirusSignatureAge
            SignatureLastUpdated = $updated
            AntivirusEnabled = [bool]$mp.AntivirusEnabled
        }
    } catch {
        $message = $_.Exception.Message
        if (Test-FCSNeedsAdminMessage $message) { $status = 'needs admin' }
    }
    $products = New-Object System.Collections.Generic.List[string]
    try {
        foreach ($p in @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop)) {
            if ($p.displayName) { $products.Add([string]$p.displayName) }
        }
    } catch {
        if (-not $message) { $message = $_.Exception.Message }
    }
    $result = [ordered]@{
        Products = $products
        CheckMessage = $message
    }
    if ($status) { $result.CheckStatus = $status }
    $console = 'See the report.'
    if ($defender) {
        $result.RealTimeProtection = $defender.RealTimeProtection
        $result.SignatureAgeDays = $defender.SignatureAgeDays
        $result.SignatureLastUpdated = $defender.SignatureLastUpdated
        $state = 'off'
        if ($defender.RealTimeProtection) { $state = 'on' }
        $console = ('Real-time protection {0}. Signature age {1} days.' -f $state, $defender.SignatureAgeDays)
    } elseif ($status -eq 'needs admin') {
        $console = 'needs admin'
    }
    $result.ConsoleResult = $console
    return $result
}

function Convert-FCSInboundAction {
    # Get-NetFirewallProfile uses 0/NotConfigured for the built-in default, which is Block.
    # A bare if ($value) drops NotConfigured because the enum value is 0.
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return 'Block (default)' }
    $text = [string]$Value
    if ($text -eq 'NotConfigured' -or $text -eq '0') { return 'Block (default)' }
    if ($text -eq 'Allow' -or $text -eq '2') { return 'Allow' }
    if ($text -eq 'Block' -or $text -eq '4') { return 'Block' }
    return $text
}

function Get-FCSFirewall {
    try {
        $profiles = New-Object System.Collections.Generic.List[object]
        foreach ($p in @(Get-NetFirewallProfile -ErrorAction Stop)) {
            $inbound = Convert-FCSInboundAction $p.DefaultInboundAction
            $profiles.Add([ordered]@{ Name = [string]$p.Name; Enabled = [bool]$p.Enabled; DefaultInbound = $inbound })
        }
        return [ordered]@{
            Profiles = $profiles
            Source = 'Get-NetFirewallProfile'
            ConsoleResult = (Get-FCSFirewallConsole $profiles)
        }
    } catch { }
    $map = [ordered]@{
        Domain = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile'
        Private = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile'
        Public = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile'
    }
    $profiles = New-Object System.Collections.Generic.List[object]
    foreach ($name in (Get-FCSDictionaryKeys $map)) {
        $value = Get-ItemProperty -Path $map[$name] -Name EnableFirewall -ErrorAction Stop
        $inbound = 'Block (default)'
        try {
            $action = Get-ItemProperty -Path $map[$name] -Name DefaultInboundAction -ErrorAction Stop
            $inbound = Convert-FCSInboundAction $action.DefaultInboundAction
        } catch { }
        $profiles.Add([ordered]@{ Name = [string]$name; Enabled = [bool]($value.EnableFirewall -eq 1); DefaultInbound = $inbound })
    }
    return [ordered]@{ Profiles = $profiles; Source = 'registry'; ConsoleResult = (Get-FCSFirewallConsole $profiles) }
}

function Get-FCSFirewallConsole {
    param($Profiles)
    $bits = New-Object System.Collections.Generic.List[string]
    foreach ($p in (Copy-FCSListItems $Profiles)) {
        $state = 'off'
        if ((Get-FCSProp $p 'Enabled') -eq $true) { $state = 'on' }
        $bits.Add(([string](Get-FCSProp $p 'Name' '') + ' ' + $state))
    }
    return [string]::Join(', ', $bits.ToArray())
}

function ConvertTo-FCSProtection {
    param($Value)
    $text = [string]$Value
    if ($text -eq '1' -or $text -eq 'On') { return 'On' }
    if ($text -eq '0' -or $text -eq 'Off') { return 'Off' }
    return 'Unknown'
}

function Get-FCSBitLocker {
    $volumes = New-Object System.Collections.Generic.List[object]
    foreach ($vol in @(Get-BitLockerVolume -ErrorAction Stop)) {
        $volumes.Add([ordered]@{
            Mount = [string]$vol.MountPoint
            Protection = (ConvertTo-FCSProtection $vol.ProtectionStatus)
            VolumeStatus = [string]$vol.VolumeStatus
        })
    }
    $off = 0
    foreach ($v in $volumes) { if ($v.Protection -eq 'Off') { $off++ } }
    return [ordered]@{
        Volumes = $volumes
        ConsoleResult = ('{0} volume(s) read, {1} with BitLocker off.' -f $volumes.Count, $off)
    }
}

function Get-FCSAdsiGroupMembers {
    param([string]$GroupName)
    $members = New-Object System.Collections.Generic.List[object]
    $adsi = [ADSI]('WinNT://./' + $GroupName + ',group')
    foreach ($m in @($adsi.Invoke('Members'))) {
        $name = ''
        $class = ''
        $sid = ''
        try { $name = [string]$m.GetType().InvokeMember('Name', [System.Reflection.BindingFlags]::GetProperty, $null, $m, $null) } catch { }
        try { $class = [string]$m.GetType().InvokeMember('Class', [System.Reflection.BindingFlags]::GetProperty, $null, $m, $null) } catch { }
        try {
            $bytes = $m.GetType().InvokeMember('objectSID', [System.Reflection.BindingFlags]::GetProperty, $null, $m, $null)
            if ($bytes) { $sid = (New-Object System.Security.Principal.SecurityIdentifier($bytes, 0)).Value }
        } catch { }
        $members.Add([ordered]@{ Name = $name; Sid = $sid; Class = $class; Enabled = $null; Rid = (Get-FCSSidRid $sid) })
    }
    Write-Output -NoEnumerate $members
}

function Get-FCSLocalAdministrators {
    $members = New-Object System.Collections.Generic.List[object]
    $source = ''
    try {
        # -SID still fails when the group contains an orphaned SID. Fall back below.
        foreach ($m in @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)) {
            $sid = ''
            if ($m.SID) { $sid = [string]$m.SID.Value }
            if (-not $sid -and $m.SID) { $sid = [string]$m.SID }
            $members.Add([ordered]@{
                Name = [string]$m.Name
                Sid = $sid
                Class = [string]$m.ObjectClass
                Enabled = $null
                Rid = (Get-FCSSidRid $sid)
            })
        }
        $source = 'local group'
    } catch {
        $members = New-Object System.Collections.Generic.List[object]
        try {
            $groupName = 'Administrators'
            try {
                $group = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop
                if ($group.Name) { $groupName = [string]$group.Name }
            } catch { }
            $members = Get-FCSAdsiGroupMembers -GroupName $groupName
            $source = 'directory read'
        } catch {
            $raw = & net.exe localgroup Administrators 2>&1 | Out-String
            $members = Get-FCSNetLocalGroupMembers -Text $raw
            $source = 'net localgroup'
        }
    }
    try {
        $users = New-Object System.Collections.Generic.List[object]
        foreach ($user in @(Get-LocalUser -ErrorAction Stop)) {
            $users.Add([ordered]@{
                name = [string]$user.Name
                sid = [string]$user.SID
                enabled = [bool]$user.Enabled
                rid = (Get-FCSSidRid ([string]$user.SID))
            })
        }
        Add-FCSMemberAccountDetails -Members $members -Accounts $users
    } catch { }
    return [ordered]@{
        Members = $members
        Source = $source
        ConsoleResult = ('{0} accounts in the local Administrators group.' -f $members.Count)
    }
}

function Get-FCSPowerIndexMinutes {
    param([string]$Text, [string]$Which)
    $pattern = 'Current ' + $Which + ' Power Setting Index:\s*0x([0-9A-Fa-f]+)'
    if ($Text -match $pattern) {
        $seconds = [Convert]::ToInt32($Matches[1], 16)
        return [int][Math]::Floor($seconds / 60)
    }
    return $null
}

function Get-FCSRegNumber {
    param([string]$Path, [string]$Name)
    try {
        $item = Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop
        $raw = $item.$Name
        if ($null -eq $raw -or "$raw" -eq '') { return $null }
        return [int]$raw
    } catch {
        return $null
    }
}

function Get-FCSScreenLock {
    $active = $null
    $timeout = $null
    $secure = $null
    try {
        $desk = Get-ItemProperty -Path ((Get-FCSUserRegRoot) + '\Control Panel\Desktop') -ErrorAction Stop
        if ($null -ne $desk.ScreenSaveActive -and "$($desk.ScreenSaveActive)" -ne '') {
            $active = [bool]("$($desk.ScreenSaveActive)" -eq '1')
        }
        if ($desk.ScreenSaveTimeOut -match '^\d+$') { $timeout = [int]$desk.ScreenSaveTimeOut }
        if ($null -ne $desk.ScreenSaverIsSecure -and "$($desk.ScreenSaverIsSecure)" -ne '') {
            $secure = [bool]("$($desk.ScreenSaverIsSecure)" -eq '1')
        }
    } catch { }
    $policyTimeout = Get-FCSRegNumber -Path ((Get-FCSUserRegRoot) + '\SOFTWARE\Policies\Microsoft\Windows\Control Panel\Desktop') -Name 'ScreenSaveTimeOut'
    if ($null -eq $policyTimeout) {
        $policyTimeout = Get-FCSRegNumber -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Control Panel\Desktop' -Name 'ScreenSaveTimeOut'
    }
    $effective = $timeout
    if ($null -ne $policyTimeout) { $effective = $policyTimeout }
    $idle = Get-FCSRegNumber -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'InactivityTimeoutSecs'
    $ac = $null
    $dc = $null
    $scheme = ''
    try {
        $video = & powercfg.exe /q SCHEME_CURRENT SUB_VIDEO VIDEOIDLE 2>&1 | Out-String
        $ac = Get-FCSPowerIndexMinutes -Text $video -Which 'AC'
        $dc = Get-FCSPowerIndexMinutes -Text $video -Which 'DC'
        $scheme = & powercfg.exe /getactivescheme 2>&1 | Out-String
    } catch { }
    $console = 'See the report.'
    if ($secure -eq $true) { $console = 'Screensaver asks for a password.' }
    elseif ($null -ne $effective) { $console = ('Screensaver timeout {0} seconds, password flag is not on.' -f $effective) }
    return [ordered]@{
        ScreenSaveActive = $active
        TimeoutSeconds = $timeout
        EffectiveTimeoutSeconds = $effective
        SaverSecure = $secure
        InactivityTimeoutSeconds = $idle
        AcDisplayOffMinutes = $ac
        DcDisplayOffMinutes = $dc
        ActiveScheme = $scheme.Trim()
        ConsoleResult = $console
    }
}

function Get-FCSRemoteHits {
    param([string]$Text)
    $hits = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    foreach ($pat in (Get-FCSFlagPatterns).Remote) {
        if ($Text -match $pat.Pattern -and -not $seen.ContainsKey($pat.Key)) {
            $seen[$pat.Key] = $true
            $hits.Add([ordered]@{ Key = $pat.Key; Name = $pat.Name })
        }
    }
    return $hits
}

function Get-FCSRemoteAccess {
    $chunks = New-Object System.Collections.Generic.List[string]
    try {
        foreach ($p in @(Get-Process -ErrorAction Stop)) { if ($p.ProcessName) { $chunks.Add([string]$p.ProcessName) } }
    } catch { }
    try {
        foreach ($s in @(Get-Service -ErrorAction Stop)) {
            if ($s.Name) { $chunks.Add([string]$s.Name) }
            if ($s.DisplayName) { $chunks.Add([string]$s.DisplayName) }
        }
    } catch { }
    $hits = Get-FCSRemoteHits -Text ([string]::Join("`n", $chunks.ToArray()))
    $names = New-Object System.Collections.Generic.List[string]
    foreach ($h in $hits) { $names.Add([string]$h.Name) }
    $console = 'No watched remote-access tool is running.'
    if ($names.Count -gt 0) { $console = ('Running or installed as a service: ' + ([string]::Join(', ', $names.ToArray()))) }
    return [ordered]@{ Hits = $hits; ConsoleResult = $console }
}

function Get-FCSSmb1 {
    $enabled = $false
    $evidence = New-Object System.Collections.Generic.List[string]
    try {
        $reg = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -Name 'SMB1' -ErrorAction Stop
        $evidence.Add(('LanmanServer SMB1 registry value is {0}.' -f $reg.SMB1))
        if ([int]$reg.SMB1 -eq 1) { $enabled = $true }
    } catch {
        $evidence.Add('LanmanServer SMB1 registry value is not set.')
    }
    try {
        $svc = Get-Service -Name 'mrxsmb10' -ErrorAction Stop
        $evidence.Add(('mrxsmb10 service status is {0}, start type {1}.' -f $svc.Status, $svc.StartType))
        if ([string]$svc.Status -eq 'Running' -or [string]$svc.StartType -eq 'Automatic') { $enabled = $true }
    } catch {
        $evidence.Add('The mrxsmb10 service is not installed.')
    }
    $console = 'SMBv1 was not enabled by the registry or the mrxsmb10 service.'
    if ($enabled) { $console = 'SMBv1 looks enabled.' }
    return [ordered]@{
        Enabled = $enabled
        Evidence = $evidence
        Note = 'The Windows optional-feature store was not queried. The registry and the service above are the read-only signals used here.'
        ConsoleResult = $console
    }
}

function Get-FCSRemoteDesktop {
    $ts = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop
    $rdp = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction Stop
    $enabled = $false
    if ($null -ne $ts.fDenyTSConnections -and [int]$ts.fDenyTSConnections -eq 0) { $enabled = $true }
    $nla = $null
    if ($null -ne $rdp.UserAuthentication) { $nla = [bool]([int]$rdp.UserAuthentication -eq 1) }
    $console = 'Remote Desktop is off.'
    if ($enabled -and $nla -eq $false) { $console = 'Remote Desktop is on and Network Level Authentication is off.' }
    elseif ($enabled) { $console = 'Remote Desktop is on.' }
    return [ordered]@{ Enabled = $enabled; Nla = $nla; ConsoleResult = $console }
}

function Get-FCSSecureBoot {
    try {
        $on = Confirm-SecureBootUEFI -ErrorAction Stop
        $console = 'Secure Boot is off.'
        if ($on) { $console = 'Secure Boot is on.' }
        return [ordered]@{ Enabled = [bool]$on; ConsoleResult = $console }
    } catch {
        $message = $_.Exception.Message
        if ($message -match 'not support|Unsupported') {
            return [ordered]@{
                Enabled = $null
                Note = 'Secure Boot is not available on this firmware.'
                ConsoleResult = 'Secure Boot is not available on this firmware.'
            }
        }
        if (Test-FCSNeedsAdminMessage $message) {
            return [ordered]@{ CheckStatus = 'needs admin'; CheckMessage = $message; Enabled = $null; ConsoleResult = 'needs admin' }
        }
        throw
    }
}

function Get-FCSTpm {
    try {
        $tpm = Get-Tpm -ErrorAction Stop
    } catch {
        $message = $_.Exception.Message
        if (Test-FCSNeedsAdminMessage $message) {
            return [ordered]@{
                CheckStatus = 'needs admin'
                CheckMessage = $message
                Present = $null
                Ready = $null
                Enabled = $null
                ConsoleResult = 'needs admin'
            }
        }
        throw
    }
    $console = 'TPM is missing or not ready.'
    if ($tpm.TpmPresent -and $tpm.TpmReady) { $console = 'TPM is present and ready.' }
    return [ordered]@{
        Present = [bool]$tpm.TpmPresent
        Ready = [bool]$tpm.TpmReady
        Enabled = [bool]$tpm.TpmEnabled
        Activated = [bool]$tpm.TpmActivated
        ConsoleResult = $console
    }
}

function Get-FCSStartupPrograms {
    $runKeys = New-Object System.Collections.Generic.List[object]
    $paths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        ((Get-FCSUserRegRoot) + '\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'),
        ((Get-FCSUserRegRoot) + '\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce')
    )
    foreach ($path in $paths) {
        if (-not (Test-Path -LiteralPath $path)) { continue }
        $item = Get-ItemProperty -Path $path -ErrorAction SilentlyContinue
        if (-not $item) { continue }
        foreach ($prop in $item.PSObject.Properties) {
            if ($prop.Name -like 'PS*') { continue }
            if ($null -eq $prop.Value) { continue }
            $runKeys.Add([ordered]@{ Location = $path; Name = [string]$prop.Name; Command = [string]$prop.Value })
        }
    }
    $folderItems = New-Object System.Collections.Generic.List[object]
    $shell = $null
    try { $shell = New-Object -ComObject WScript.Shell } catch { }
    $userStartup = ''
    $roamingStartup = Get-FCSProfileRoaming
    if ($roamingStartup) { $userStartup = Join-Path $roamingStartup 'Microsoft\Windows\Start Menu\Programs\Startup' }
    foreach ($folder in @($userStartup, [Environment]::GetFolderPath('CommonStartup'))) {
        if (-not $folder -or -not (Test-Path -LiteralPath $folder)) { continue }
        foreach ($file in @(Get-ChildItem -LiteralPath $folder -Force -ErrorAction SilentlyContinue)) {
            if ($file.Name -eq 'desktop.ini') { continue }
            $target = ''
            if ($shell -and $file.Extension -eq '.lnk') {
                try {
                    # Read the shortcut. Do not save it.
                    $link = $shell.CreateShortcut($file.FullName)
                    $target = [string]$link.TargetPath
                    if ($link.Arguments) { $target = $target + ' ' + [string]$link.Arguments }
                } catch { }
            }
            $folderItems.Add([ordered]@{ Name = [string]$file.Name; Target = $target })
        }
    }
    $tasks = New-Object System.Collections.Generic.List[object]
    $perUser = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($task in @(Get-ScheduledTask -ErrorAction Stop)) {
            $taskName = [string]$task.TaskName
            $taskPath = [string]$task.TaskPath
            $cmd = ''
            foreach ($action in @($task.Actions)) {
                if ($action.Execute) {
                    $cmd = [string]$action.Execute
                    if ($action.Arguments) { $cmd = $cmd + ' ' + [string]$action.Arguments }
                }
            }
            $sid = Get-FCSTaskAccountSid ($taskName + ' ' + $taskPath + ' ' + $cmd)
            if ($sid -and $perUser.Count -lt 200) {
                $perUser.Add([ordered]@{ Name = $taskName; Command = $cmd; Sid = $sid })
            }
            if ($taskPath -like '\Microsoft\Windows\*') { continue }
            $logon = $false
            foreach ($trigger in @($task.Triggers)) {
                $className = ''
                if ($trigger -and $trigger.CimClass) { $className = [string]$trigger.CimClass.CimClassName }
                if ($className -eq 'MSFT_TaskLogonTrigger') { $logon = $true }
            }
            if (-not $logon) { continue }
            if ($tasks.Count -ge 80) { continue }
            $tasks.Add([ordered]@{ Name = $taskName; Command = $cmd; Sid = $sid })
        }
    } catch { }
    $startupResult = [ordered]@{
        RunKeys = $runKeys
        StartupFolder = $folderItems
        LogonTasks = $tasks
        PerUserTasks = $perUser
        ConsoleResult = ('{0} Run entries, {1} Startup folder items, {2} sign-in tasks.' -f $runKeys.Count, $folderItems.Count, $tasks.Count)
    }
    $script:FCSStartupSnapshot = $startupResult
    return $startupResult
}


function Get-FCSScheduledTaskReview {
    $accountSids = @{}
    $accountNames = @{}
    if ($script:FCSKnownAccountSids) {
        foreach ($key in $script:FCSKnownAccountSids.Keys) { $accountSids[[string]$key] = $true }
    }
    if ($script:FCSKnownAccountNames) {
        foreach ($key in $script:FCSKnownAccountNames.Keys) { $accountNames[[string]$key] = $true }
    }
    try {
        foreach ($user in @(Get-LocalUser -ErrorAction Stop)) {
            $accountSids[[string]$user.SID] = $true
            $shortName = (Get-FCSShortName ([string]$user.Name)).ToLower()
            if ($shortName) { $accountNames[$shortName] = $true }
        }
    } catch { }
    $tasks = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($task in @(Get-ScheduledTask -ErrorAction Stop)) {
            $taskPath = [string]$task.TaskPath
            if ($taskPath -like '\Microsoft\Windows\*') { continue }
            if ($tasks.Count -ge 400) { break }
            $clues = New-Object System.Collections.Generic.List[string]
            $author = [string]$task.Author
            if ($author) { $clues.Add($author) }
            $runAs = ''
            $sid = ''
            if ($task.Principal) {
                $runAs = [string]$task.Principal.UserId
                if ($runAs) { $clues.Add($runAs) }
            }
            $actions = New-Object System.Collections.Generic.List[object]
            foreach ($action in @($task.Actions)) {
                if (-not $action) { continue }
                $exe = [string]$action.Execute
                $args = [string]$action.Arguments
                $comHandler = $false
                try { if ($action.ClassId -and -not $action.Execute) { $comHandler = $true } } catch { }
                $resolved = Resolve-FCSTaskProgram -Execute $exe -Arguments $args -ComHandler $comHandler
                $exe = [string]$resolved.exe
                $args = [string]$resolved.arguments
                $exists = [bool]$resolved.exists
                if ($resolved.comHandler) { $comHandler = $true }
                $status = ''
                $signer = ''
                if ($exists -and -not $comHandler) {
                    try {
                        $sig = Get-AuthenticodeSignature -LiteralPath $exe -ErrorAction Stop
                        $status = [string]$sig.Status
                        if ($sig.SignerCertificate) { $signer = [string]$sig.SignerCertificate.Subject }
                    } catch { $status = 'Error' }
                }
                $actions.Add([ordered]@{ exe = $exe; arguments = $args; exists = $exists; signatureStatus = $status; signer = $signer; comHandler = $comHandler })
            }
            $triggers = New-Object System.Collections.Generic.List[string]
            foreach ($trigger in @($task.Triggers)) {
                if (-not $trigger) { continue }
                $text = ''
                if ($trigger.CimClass) { $text = [string]$trigger.CimClass.CimClassName }
                $userId = ''
                try { $userId = [string]$trigger.UserId } catch { }
                if ($userId) {
                    $text = $text + ' ' + $userId
                    $clues.Add($userId)
                }
                if ($text) { $triggers.Add($text.Trim()) }
            }
            $lastRun = $null
            $lastResult = $null
            try {
                $info = Get-ScheduledTaskInfo -InputObject $task -ErrorAction Stop
                $lastRun = ConvertTo-FCSIso $info.LastRunTime
                $lastResult = $info.LastTaskResult
            } catch { }
            $record = [ordered]@{
                name = [string]$task.TaskName
                path = $taskPath
                state = [string]$task.State
                author = $author
                runAs = $runAs
                sid = $sid
                actions = $actions
                triggers = $triggers
                clues = $clues
                lastRun = $lastRun
                lastResult = $lastResult
            }
            if ($runAs -match '(?i)^S-1-5-21-') { $record.sid = $runAs }
            $sidFromName = Get-FCSTaskAccountSid ($record.name + ' ' + $taskPath + ' ' + $runAs)
            if ($sidFromName) { $record.sid = $sidFromName }
            $verdict = Get-FCSTaskVerdict -Task $record -AccountSids $accountSids -AccountNames $accountNames
            $record['verdict'] = [string]$verdict.verdict
            $record['reasons'] = $verdict.reasons
            $record['label'] = [string]$verdict.label
            $tasks.Add($record)
        }
    } catch { }
    $script:FCSReviewedTasks = $tasks
    $worth = 0
    foreach ($row in $tasks) { if ($row.verdict -eq 'Worth a look') { $worth++ } }
    return [ordered]@{
        Tasks = $tasks
        ConsoleResult = ($tasks.Count.ToString() + ' tasks outside Microsoft Windows, ' + $worth.ToString() + ' worth a look.')
    }
}

function Get-FCSDeviceHistory {
    $install = $null
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $install = ConvertTo-FCSIso $os.InstallDate
    } catch { }
    $keyNames = New-Object System.Collections.Generic.List[string]
    try {
        foreach ($key in @(Get-ChildItem -LiteralPath 'HKLM:\SYSTEM\Setup' -ErrorAction Stop)) {
            if ($key.PSChildName -like 'Source OS*') { $keyNames.Add([string]$key.PSChildName) }
        }
    } catch { }
    $dates = Get-FCSSourceOsDates -KeyNames @($keyNames.ToArray())
    $clues = New-Object System.Collections.Generic.List[object]
    foreach ($task in (Copy-FCSListItems $script:FCSReviewedTasks)) {
        foreach ($clueText in (ConvertTo-FCSList (Get-FCSProp $task 'clues'))) {
            foreach ($clue in (Get-FCSHistoryClues -Text ([string]$clueText) -Source 'scheduled task')) {
                $clues.Add($clue)
            }
        }
    }
    try {
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 6011 } -MaxEvents 30 -ErrorAction Stop)
        foreach ($event in $events) {
            foreach ($clue in (Get-FCSHistoryClues -Text ([string]$event.Message) -Source 'System log 6011')) {
                $clues.Add($clue)
            }
        }
    } catch { }
    $users = New-Object System.Collections.Generic.List[string]
    try {
        foreach ($user in @(Get-LocalUser -ErrorAction Stop)) { $users.Add([string]$user.Name) }
    } catch { }
    if ($script:FCSSignedInUser) { $users.Add([string]$script:FCSSignedInUser) }
    if ($env:USERNAME) { $users.Add([string]$env:USERNAME) }
    $history = Merge-FCSDeviceHistory -Clues $clues -CurrentComputer ([string]$env:COMPUTERNAME) -CurrentUsers $users -InstallDate $install -EarlierDates $dates
    $console = 'Install date was read.'
    if ($history.earlierComputers.Count -gt 0 -or $history.earlierUsers.Count -gt 0) {
        $console = 'Earlier computer or account names were found.'
    }
    $history['ConsoleResult'] = $console
    return $history
}

function Get-FCSManifestValue {
    param([string]$Path, [string]$Field)
    $raw = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
    $pattern = '"' + $Field + '"\s*:\s*"([^"\\]*)"'
    if ($raw -match $pattern) { return $Matches[1] }
    return ''
}

function Get-FCSCryptoWallets {
    $products = $null
    try { $products = Get-FCSProp (Get-FCSInstalledSoftware) 'Products' } catch { }
    $apps = Get-FCSWalletAppHits -Products $products
    $extensions = New-Object System.Collections.Generic.List[object]
    $catalog = @{}
    foreach ($item in (Get-FCSWalletExtensionCatalog)) { $catalog[$item.Id] = $item.Name }
    $localData = Get-FCSProfileLocal
    $roots = @(
        @{ Browser = 'Chrome'; Root = (Join-Path $localData 'Google\Chrome\User Data') }
        @{ Browser = 'Edge'; Root = (Join-Path $localData 'Microsoft\Edge\User Data') }
        @{ Browser = 'Brave'; Root = (Join-Path $localData 'BraveSoftware\Brave-Browser\User Data') }
    )
    foreach ($root in $roots) {
        if (-not $root.Root -or -not (Test-Path -LiteralPath $root.Root)) { continue }
        $profiles = @(Get-ChildItem -LiteralPath $root.Root -Directory -ErrorAction SilentlyContinue | Where-Object { Test-FCSBrowserProfileName $_.Name })
        foreach ($profile in $profiles) {
            $extRoot = Join-Path $profile.FullName 'Extensions'
            if (-not (Test-Path -LiteralPath $extRoot)) { continue }
            foreach ($idDir in @(Get-ChildItem -LiteralPath $extRoot -Directory -ErrorAction SilentlyContinue)) {
                if (-not $catalog.ContainsKey($idDir.Name)) { continue }
                $version = ''
                $manifestName = ''
                $verDir = @(Get-ChildItem -LiteralPath $idDir.FullName -Directory -ErrorAction SilentlyContinue) | Select-Object -First 1
                if ($verDir) {
                    $manifest = Join-Path $verDir.FullName 'manifest.json'
                    if (Test-Path -LiteralPath $manifest) {
                        try {
                            $version = Get-FCSManifestValue -Path $manifest -Field 'version'
                            $manifestName = Get-FCSManifestValue -Path $manifest -Field 'name'
                        } catch { }
                    }
                }
                $shown = $catalog[$idDir.Name]
                if ($manifestName -and $manifestName -notlike '__MSG_*') { $shown = $manifestName }
                $extensions.Add([ordered]@{ browser = $root.Browser; profile = $profile.Name; id = $idDir.Name; name = $shown; version = $version })
            }
        }
    }
    $secrets = New-Object System.Collections.Generic.List[object]
    $seenFiles = @{}
    $profileRoot = [string]$env:USERPROFILE
    if ($script:FCSUserProfile) { $profileRoot = [string]$script:FCSUserProfile }
    $scanRoots = New-Object System.Collections.Generic.List[string]
    foreach ($leaf in @('Desktop','Documents','Downloads','OneDrive')) {
        if ($profileRoot) { $scanRoots.Add((Join-Path $profileRoot $leaf)) }
    }
    $oneDrive = Join-Path (Get-FCSProfileLocal) 'Microsoft\OneDrive'
    if ($oneDrive) { $scanRoots.Add($oneDrive) }
    foreach ($scan in $scanRoots) {
        if (-not (Test-Path -LiteralPath $scan)) { continue }
        foreach ($file in @(Get-ChildItem -LiteralPath $scan -Force -File -Depth 1 -ErrorAction SilentlyContinue)) {
            if (-not (Test-FCSWalletSecretName $file.Name)) { continue }
            $key = $file.FullName.ToLower()
            if ($seenFiles.ContainsKey($key)) { continue }
            $seenFiles[$key] = $true
            $secrets.Add([ordered]@{ path = $file.FullName; name = $file.Name; kind = (Get-FCSWalletSecretKind $file.Name) })
        }
    }
    $flags = New-Object System.Collections.Generic.List[object]
    $startup = $script:FCSStartupSnapshot
    foreach ($run in (ConvertTo-FCSList (Get-FCSProp $startup 'RunKeys'))) {
        $blob = [string](Get-FCSProp $run 'Name' '') + ' ' + [string](Get-FCSProp $run 'Command' '')
        $writable = Test-FCSUserWritablePath ([string](Get-FCSProp $run 'Command' ''))
        $random = Test-FCSRandomTaskName ([string](Get-FCSProp $run 'Name' ''))
        if ((Test-FCSClipboardHint $blob) -or ($random -and $writable)) {
            $flags.Add([ordered]@{ name = [string](Get-FCSProp $run 'Name' ''); location = 'startup'; reason = 'clipboard or random name from a user-writable path' })
        }
    }
    $console = ($apps.Count.ToString() + ' wallet apps, ' + $extensions.Count.ToString() + ' extensions, ' + $secrets.Count.ToString() + ' secret file names')
    return [ordered]@{
        apps = $apps
        extensions = $extensions
        secretFiles = $secrets
        secretFileCount = $secrets.Count
        filesOpened = $false
        clipboardNote = 'Clipboard-swap risk is covered by the scheduled task review and the startup review, which flag clipboard-related or random names running from AppData.'
        clipboardFlags = $flags
        ConsoleResult = $console
    }
}



function Read-FCSTextShare {
    # Open for read only. Share the file so a locked browser profile can still be read.
    param([string]$Path)
    $stream = $null
    $reader = $null
    try {
        $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $reader = New-Object System.IO.StreamReader($stream)
        return $reader.ReadToEnd()
    } finally {
        if ($reader) { $reader.Dispose() }
        elseif ($stream) { $stream.Dispose() }
    }
}

function Get-FCSSecuritySettings {
    $commands = New-Object System.Collections.Generic.List[string]
    $values = @{}
    $policy = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $commands.Add('Read ' + $policy + ' (no changes)')
    $lua = Get-FCSRegNumber -Path $policy -Name 'EnableLUA'
    $consent = Get-FCSRegNumber -Path $policy -Name 'ConsentPromptBehaviorAdmin'
    $secureDesk = Get-FCSRegNumber -Path $policy -Name 'PromptOnSecureDesktop'
    if ($null -ne $lua) { $values['EnableLUA'] = $lua }
    if ($null -ne $consent) { $values['Consent'] = $consent }
    if ($null -ne $secureDesk) { $values['SecureDesktop'] = ([int]$secureDesk -eq 1) }
    $commands.Add('Get-MpComputerStatus')
    $commands.Add('Get-MpPreference')
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        if ($null -ne $mp.RealTimeProtectionEnabled) { $values['Realtime'] = [bool]$mp.RealTimeProtectionEnabled }
        if ($mp.PSObject.Properties['IsTamperProtected']) { $values['Tamper'] = [bool]$mp.IsTamperProtected }
    } catch { }
    try {
        $pref = Get-MpPreference -ErrorAction Stop
        if ($null -ne $pref.MAPSReporting) { $values['Maps'] = ([int]$pref.MAPSReporting -gt 0) }
        if ($null -ne $pref.SubmitSamplesConsent) { $values['Samples'] = ([int]$pref.SubmitSamplesConsent -ne 0) }
        if ($null -ne $pref.PUAProtection) { $values['Pua'] = ([int]$pref.PUAProtection -ne 0) }
        if ($null -ne $pref.EnableControlledFolderAccess) { $values['Cfa'] = ([int]$pref.EnableControlledFolderAccess -ne 0) }
        if ($null -ne $pref.EnableNetworkProtection) { $values['Network'] = ([int]$pref.EnableNetworkProtection -ne 0) }
        $asr = $pref.AttackSurfaceReductionRules_Ids
        if ($null -eq $asr) { $values['AsrCount'] = 0 }
        elseif ($asr -is [System.Array]) { $values['AsrCount'] = $asr.Length }
        else { $values['AsrCount'] = 1 }
    } catch { }
    $ppl = Get-FCSRegNumber -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'RunAsPPL'
    $commands.Add('Read HKLM:\SYSTEM\CurrentControlSet\Control\Lsa RunAsPPL (no changes)')
    if ($null -ne $ppl) { $values['RunAsPPL'] = ([int]$ppl -ge 1) }
    $commands.Add('Get-CimInstance Win32_DeviceGuard')
    try {
        $guard = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
        $vbs = 0
        if ($null -ne $guard.VirtualizationBasedSecurityStatus) { $vbs = [int]$guard.VirtualizationBasedSecurityStatus }
        $values['Vbs'] = ($vbs -ge 2)
        $running = @()
        if ($guard.SecurityServicesRunning) { $running = @($guard.SecurityServicesRunning) }
        $cg = $false
        $hvci = $false
        foreach ($code in $running) {
            if ([int]$code -eq 1) { $cg = $true }
            if ([int]$code -eq 2) { $hvci = $true }
        }
        $values['CredentialGuard'] = $cg
        $values['Hvci'] = $hvci
    } catch { }
    $scriptLog = Get-FCSRegNumber -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Name 'EnableScriptBlockLogging'
    $moduleLog = Get-FCSRegNumber -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging' -Name 'EnableModuleLogging'
    if ($null -ne $scriptLog) { $values['ScriptBlock'] = ([int]$scriptLog -eq 1) }
    if ($null -ne $moduleLog) { $values['ModuleLog'] = ([int]$moduleLog -eq 1) }
    $commands.Add('Get-WindowsOptionalFeature MicrosoftWindowsPowerShellV2 (read only)')
    try {
        $feature = Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2 -ErrorAction Stop
        $values['PsV2'] = ([string]$feature.State -eq 'Enabled')
    } catch { }
    $auto = Get-FCSRegNumber -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name 'NoDriveTypeAutoRun'
    if ($null -ne $auto) { $values['AutoRunBlocked'] = ([int]$auto -eq 255) }
    try {
        $smb = Get-FCSSmb1
        $values['Smb1'] = [bool]$smb.Enabled
    } catch { }
    try {
        $rdp = Get-FCSRemoteDesktop
        $values['Rdp'] = [bool]$rdp.Enabled
        if ($null -ne $rdp.Nla) { $values['RdpNla'] = [bool]$rdp.Nla }
    } catch { }
    $assist = Get-FCSRegNumber -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' -Name 'fAllowToGetHelp'
    if ($null -ne $assist) { $values['RemoteAssist'] = ([int]$assist -eq 1) }
    $wsh = Get-FCSRegNumber -Path 'HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings' -Name 'Enabled'
    if ($null -ne $wsh) { $values['Wsh'] = ([int]$wsh -ne 0) }
    else { $values['Wsh'] = $true }
    $llmnr = Get-FCSRegNumber -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name 'EnableMulticast'
    if ($null -ne $llmnr) { $values['Llmnr'] = ([int]$llmnr -ne 0) }
    else { $values['Llmnr'] = $true }
    $netOn = $false
    $netSeen = $false
    try {
        $root = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces'
        foreach ($key in @(Get-ChildItem -LiteralPath $root -ErrorAction Stop)) {
            $opt = Get-FCSRegNumber -Path $key.PSPath -Name 'NetbiosOptions'
            if ($null -eq $opt) { continue }
            $netSeen = $true
            if ([int]$opt -ne 2) { $netOn = $true }
        }
    } catch { }
    if ($netSeen) { $values['Netbios'] = $netOn }
    try {
        $guest = Get-LocalUser -Name 'Guest' -ErrorAction Stop
        $values['Guest'] = [bool]$guest.Enabled
    } catch { $values['GuestReadError'] = $true }
    try {
        $screen = Get-FCSScreenLock
        $timeout = $screen.EffectiveTimeoutSeconds
        $secure = $screen.SaverSecure
        $displayOff = $screen.DcDisplayOffMinutes
        if ($null -eq $displayOff -or "$displayOff" -eq '') { $displayOff = $screen.AcDisplayOffMinutes }
        $values['ScreenLock'] = (Test-FCSScreenLockConfigured -IdleSeconds $screen.InactivityTimeoutSeconds -SaverSecure $secure -TimeoutSeconds $timeout -DisplayOffMinutes $displayOff)
    } catch { }
    $policySmart = Get-FCSRegNumber -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' -Name 'EnableSmartScreen'
    if ($null -ne $policySmart) { $values['SmartScreen'] = ([int]$policySmart -ne 0) }
    $smart = $null
    try {
        $item = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' -Name 'SmartScreenEnabled' -ErrorAction Stop
        $smart = [string]$item.SmartScreenEnabled
    } catch { }
    if (-not (Test-FCSHasKey $values 'SmartScreen') -and $smart) {
        $values['SmartScreen'] = ($smart -ne 'Off')
    }
    $commands.Add('auditpol /get /category:*')
    try {
        $audit = & auditpol.exe /get /category:* 2>&1 | Out-String
        $weak = $false
        foreach ($line in ($audit -split "`r?`n")) {
            if ($line -match 'Logon/Logoff|Account Logon|Account Management|Policy Change') {
                if ($line -match 'No Auditing') { $weak = $true }
            }
        }
        $values['AuditOk'] = (-not $weak)
    } catch { }
    $pause = ''
    try {
        $ux = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' -ErrorAction Stop
        if ($ux.PauseUpdatesExpiryTime) { $pause = [string]$ux.PauseUpdatesExpiryTime }
    } catch { }
    if ($pause) {
        $paused = $false
        try { if ([datetime]$pause -gt (Get-Date)) { $paused = $true } } catch { }
        $values['WuPaused'] = $paused
    } else {
        $values['WuPaused'] = $false
    }
    $items = Get-FCSHardeningItems -Values $values
    $look = 0
    foreach ($item in $items) { if ($item.status -eq 'Worth a look') { $look++ } }
    return [ordered]@{
        items = $items
        commands = $commands
        ConsoleResult = ($items.Count.ToString() + ' settings, ' + $look.ToString() + ' worth a look.')
    }
}

function Get-FCSExtensionRecord {
    param([string]$Browser, [string]$Profile, [string]$Id, [string]$Name, [string]$Version, [bool]$Enabled, [bool]$FromStore, [string]$InstallType, [string[]]$Permissions, [string[]]$HostPermissions, $Installed, [bool]$DeveloperMode, [bool]$UnknownPolicy)
    $risk = Get-FCSExtensionRisk -Permissions $Permissions -HostPermissions $HostPermissions -FromStore $FromStore -InstallType $InstallType -DeveloperMode $DeveloperMode -UnknownPolicy $UnknownPolicy -Installed $Installed
    return [ordered]@{
        browser = $Browser
        profile = $Profile
        id = $Id
        name = $Name
        version = $Version
        enabled = $Enabled
        fromStore = $FromStore
        installType = $InstallType
        permissions = $Permissions
        hostPermissions = $HostPermissions
        risk = [string]$risk.risk
        reasons = $risk.reasons
        walletExtension = (Test-FCSWalletExtensionId $Id)
    }
}

function Add-FCSManifestExtensions {
    # Fallback when Preferences cannot be parsed. Reads manifest.json only.
    param($Rows, [string]$Browser, [string]$ProfilePath)
    $extRoot = Join-Path $ProfilePath 'Extensions'
    if (-not (Test-Path -LiteralPath $extRoot)) { return }
    $profileName = Split-Path -Leaf $ProfilePath
    $seen = @{}
    foreach ($row in (Copy-FCSListItems $Rows)) {
        if ([string](Get-FCSProp $row 'browser' '') -eq $Browser -and [string](Get-FCSProp $row 'profile' '') -eq $profileName) {
            $seen[[string](Get-FCSProp $row 'id' '')] = $true
        }
    }
    foreach ($idDir in @(Get-ChildItem -LiteralPath $extRoot -Directory -ErrorAction SilentlyContinue)) {
        $id = [string]$idDir.Name
        if ($seen.ContainsKey($id)) { continue }
        $verDir = $null
        foreach ($child in @(Get-ChildItem -LiteralPath $idDir.FullName -Directory -ErrorAction SilentlyContinue)) { $verDir = $child; break }
        if (-not $verDir) { continue }
        $manifestPath = Join-Path $verDir.FullName 'manifest.json'
        if (-not (Test-Path -LiteralPath $manifestPath)) { continue }
        $name = $id
        $version = ''
        $updateUrl = ''
        try {
            $nameValue = Get-FCSManifestValue -Path $manifestPath -Field 'name'
            if ($nameValue -and $nameValue -notlike '__MSG_*') { $name = $nameValue }
            $version = Get-FCSManifestValue -Path $manifestPath -Field 'version'
            $updateUrl = Get-FCSManifestValue -Path $manifestPath -Field 'update_url'
        } catch { continue }
        $fromStore = $false
        if ($updateUrl -match '(?i)google\.com|microsoft\.com|brave\.com') { $fromStore = $true }
        $installType = 'sideloaded'
        if ($fromStore) { $installType = 'normal' }
        $Rows.Add((Get-FCSExtensionRecord -Browser $Browser -Profile $profileName -Id $id -Name $name -Version $version -Enabled $true -FromStore $fromStore -InstallType $installType -Permissions @() -HostPermissions @() -Installed $null -DeveloperMode $false -UnknownPolicy $false))
    }
}

function Get-FCSBrowserExtensions {
    $commands = New-Object System.Collections.Generic.List[string]
    $rows = New-Object System.Collections.Generic.List[object]
    $commands.Add('Read browser Preferences and manifest.json (read only, no copies)')
    $localData = Get-FCSProfileLocal
    $roamingData = Get-FCSProfileRoaming
    $browsers = @(
        @{ Name = 'Chrome'; Root = (Join-Path $localData 'Google\Chrome\User Data') }
        @{ Name = 'Edge'; Root = (Join-Path $localData 'Microsoft\Edge\User Data') }
        @{ Name = 'Brave'; Root = (Join-Path $localData 'BraveSoftware\Brave-Browser\User Data') }
        @{ Name = 'Vivaldi'; Root = (Join-Path $localData 'Vivaldi\User Data') }
        @{ Name = 'Opera'; Root = (Join-Path $roamingData 'Opera Software\Opera Stable') }
    )
    foreach ($browser in $browsers) {
        if (-not $browser.Root -or -not (Test-Path -LiteralPath $browser.Root)) { continue }
        $profiles = New-Object System.Collections.Generic.List[string]
        foreach ($dir in @(Get-ChildItem -LiteralPath $browser.Root -Directory -ErrorAction SilentlyContinue)) {
            if (Test-FCSBrowserProfileName $dir.Name) { $profiles.Add($dir.FullName) }
        }
        if ($browser.Name -eq 'Opera') { $profiles.Add($browser.Root) }
        foreach ($profilePath in $profiles) {
            $prefPath = Join-Path $profilePath 'Preferences'
            if (-not (Test-Path -LiteralPath $prefPath)) { $prefPath = Join-Path $profilePath 'Secure Preferences' }
            if (-not (Test-Path -LiteralPath $prefPath)) {
                Add-FCSManifestExtensions -Rows $rows -Browser $browser.Name -ProfilePath $profilePath
                continue
            }
            $raw = ''
            try { $raw = Read-FCSTextShare -Path $prefPath } catch {
                Add-FCSManifestExtensions -Rows $rows -Browser $browser.Name -ProfilePath $profilePath
                continue
            }
            $json = $null
            try { $json = $raw | ConvertFrom-Json } catch {
                Add-FCSManifestExtensions -Rows $rows -Browser $browser.Name -ProfilePath $profilePath
                continue
            }
            $settings = $null
            try { $settings = $json.extensions.settings } catch { }
            if (-not $settings) {
                Add-FCSManifestExtensions -Rows $rows -Browser $browser.Name -ProfilePath $profilePath
                continue
            }
            $profileName = Split-Path -Leaf $profilePath
            foreach ($prop in $settings.PSObject.Properties) {
                $id = [string]$prop.Name
                if ($id -eq 'last_chrome_version') { continue }
                $setting = $prop.Value
                $enabled = $true
                if ($null -ne $setting.state -and [int]$setting.state -eq 0) { $enabled = $false }
                $fromStore = $false
                if ($setting.from_webstore -eq $true) { $fromStore = $true }
                $location = 0
                if ($null -ne $setting.location) { $location = [int]$setting.location }
                $installType = 'normal'
                if ($location -eq 4) { $installType = 'dev' }
                elseif ($location -eq 5 -or $location -eq 6) { $installType = 'policy' }
                elseif (-not $fromStore) { $installType = 'sideloaded' }
                $perms = New-Object System.Collections.Generic.List[string]
                $hosts = New-Object System.Collections.Generic.List[string]
                $manifest = $null
                try { $manifest = $setting.manifest } catch { }
                if ($manifest) {
                    if ($manifest.permissions) {
                        foreach ($perm in @($manifest.permissions)) { if ($perm) { $perms.Add([string]$perm) } }
                    }
                    if ($manifest.host_permissions) {
                        foreach ($perm in @($manifest.host_permissions)) { if ($perm) { $hosts.Add([string]$perm) } }
                    }
                }
                $name = $id
                $version = ''
                try { if ($manifest.name) { $name = [string]$manifest.name } } catch { }
                try { if ($manifest.version) { $version = [string]$manifest.version } } catch { }
                if ($name -like '__MSG_*' -or -not $version) {
                    $extRoot = Join-Path (Join-Path $profilePath 'Extensions') $id
                    if (Test-Path -LiteralPath $extRoot) {
                        $verDir = $null
                        foreach ($child in @(Get-ChildItem -LiteralPath $extRoot -Directory -ErrorAction SilentlyContinue)) { $verDir = $child; break }
                        if ($verDir) {
                            $manifestPath = Join-Path $verDir.FullName 'manifest.json'
                            if (Test-Path -LiteralPath $manifestPath) {
                                try {
                                    if (-not $version) { $version = Get-FCSManifestValue -Path $manifestPath -Field 'version' }
                                    $manifestName = Get-FCSManifestValue -Path $manifestPath -Field 'name'
                                    if ($manifestName -and $manifestName -notlike '__MSG_*') { $name = $manifestName }
                                } catch { }
                            }
                        }
                    }
                }
                $installed = $null
                if ($setting.install_time) {
                    try {
                        $installed = ([datetime]'1601-01-01Z').AddMilliseconds([double]$setting.install_time / 1000)
                    } catch { }
                }
                $rows.Add((Get-FCSExtensionRecord -Browser $browser.Name -Profile $profileName -Id $id -Name $name -Version $version -Enabled $enabled -FromStore $fromStore -InstallType $installType -Permissions @($perms.ToArray()) -HostPermissions @($hosts.ToArray()) -Installed $installed -DeveloperMode ($installType -eq 'dev') -UnknownPolicy ($installType -eq 'policy')))
            }
        }
    }
    $firefoxRoot = Join-Path (Get-FCSProfileRoaming) 'Mozilla\Firefox\Profiles'
    $commands.Add('Read Firefox extensions.json (read only)')
    if ($firefoxRoot -and (Test-Path -LiteralPath $firefoxRoot)) {
        foreach ($profile in @(Get-ChildItem -LiteralPath $firefoxRoot -Directory -ErrorAction SilentlyContinue)) {
            $extFile = Join-Path $profile.FullName 'extensions.json'
            if (-not (Test-Path -LiteralPath $extFile)) { continue }
            $raw = ''
            try { $raw = Read-FCSTextShare -Path $extFile } catch { continue }
            $json = $null
            try { $json = $raw | ConvertFrom-Json } catch { continue }
            if (-not $json.addons) { continue }
            foreach ($addon in @($json.addons)) {
                if ([string]$addon.type -ne 'extension') { continue }
                $id = [string]$addon.id
                $name = $id
                try { if ($addon.defaultLocale.name) { $name = [string]$addon.defaultLocale.name } } catch { }
                $version = [string]$addon.version
                $enabled = $true
                if ($addon.active -eq $false) { $enabled = $false }
                $source = ''
                try { $source = [string]$addon.sourceURI } catch { }
                $fromStore = $false
                if ($source -match 'addons\.mozilla\.org') { $fromStore = $true }
                $installType = 'sideloaded'
                if ($fromStore) { $installType = 'normal' }
                $perms = New-Object System.Collections.Generic.List[string]
                try {
                    if ($addon.userPermissions.permissions) {
                        foreach ($perm in @($addon.userPermissions.permissions)) { if ($perm) { $perms.Add([string]$perm) } }
                    }
                } catch { }
                $rows.Add((Get-FCSExtensionRecord -Browser 'Firefox' -Profile $profile.Name -Id $id -Name $name -Version $version -Enabled $enabled -FromStore $fromStore -InstallType $installType -Permissions @($perms.ToArray()) -HostPermissions @() -Installed $null -DeveloperMode $false -UnknownPolicy $false))
            }
        }
    }
    $high = 0
    foreach ($row in $rows) { if ($row.risk -eq 'High') { $high++ } }
    return [ordered]@{
        extensions = $rows
        commands = $commands
        ConsoleResult = ($rows.Count.ToString() + ' extensions, ' + $high.ToString() + ' high.')
    }
}

function Get-FCSMalwareScanPaths {
    $paths = New-Object System.Collections.Generic.List[string]
    $profileRoot = [string]$env:USERPROFILE
    if ($script:FCSUserProfile) { $profileRoot = [string]$script:FCSUserProfile }
    if ($profileRoot) {
        $paths.Add((Join-Path $profileRoot 'Downloads'))
        $paths.Add((Join-Path $profileRoot 'Desktop'))
    }
    $roamingData = Get-FCSProfileRoaming
    $localData = Get-FCSProfileLocal
    if ($roamingData) { $paths.Add($roamingData) }
    if ($localData) { $paths.Add((Join-Path $localData 'Temp')) }
    $userStartup = ''
    if ($roamingData) { $userStartup = Join-Path $roamingData 'Microsoft\Windows\Start Menu\Programs\Startup' }
    foreach ($folder in @($userStartup, [Environment]::GetFolderPath('CommonStartup'))) {
        if ($folder) { $paths.Add($folder) }
    }
    Write-Output -NoEnumerate $paths
}

function Invoke-FCSTimedProcess {
    param([string]$File, [string]$Arguments, [int]$TimeoutSec)
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo.FileName = $File
    $proc.StartInfo.Arguments = $Arguments
    $proc.StartInfo.UseShellExecute = $false
    $proc.StartInfo.CreateNoWindow = $true
    [void]$proc.Start()
    $finished = $proc.WaitForExit($TimeoutSec * 1000)
    if (-not $finished) {
        try { $proc.Kill() } catch { }
        return [ordered]@{ timedOut = $true; exitCode = $null }
    }
    return [ordered]@{ timedOut = $false; exitCode = $proc.ExitCode }
}

function Get-FCSMalwareScan {
    param([bool]$Requested, [int]$Minutes, [string]$ScriptRoot, [string]$ReportFolder)
    if (-not $Requested) { return (Get-FCSMalwareScanSkipped -Requested $false -Reason '') }
    $tools = Join-Path $ScriptRoot 'Tools'
    $tool = Resolve-FCSLokiTool -ToolsRoot $tools
    if (-not $tool) {
        return (Get-FCSMalwareScanSkipped -Requested $true -Reason 'Scanner not found on USB, skipped')
    }
    $paths = Get-FCSMalwareScanPaths
    $existing = New-Object System.Collections.Generic.List[string]
    foreach ($path in $paths) {
        if ($path -and (Test-Path -LiteralPath $path)) { $existing.Add($path) }
    }
    $started = Get-Date
    $deadline = $started.AddMinutes($Minutes)
    $hits = New-Object System.Collections.Generic.List[object]
    $timedOut = $false
    $commands = New-Object System.Collections.Generic.List[string]
    $version = ''
    try {
        $version = (& $tool --version 2>&1 | Out-String).Trim()
        $commands.Add((Format-FCSQuotedArg $tool) + ' --version')
    } catch { }
    $rules = $null
    foreach ($rel in @('signatures\VERSION', 'signature-base\VERSION')) {
        $verFile = Join-Path $tools $rel
        if (Test-Path -LiteralPath $verFile) {
            try { $rules = (Read-FCSTextShare -Path $verFile).Trim(); break } catch { }
        }
    }
    foreach ($folder in $existing) {
        if ((Get-Date) -ge $deadline) { $timedOut = $true; break }
        $remain = [int](($deadline - (Get-Date)).TotalSeconds)
        if ($remain -lt 5) { $timedOut = $true; break }
        $logPath = Join-Path $ReportFolder ('loki-' + ($existing.IndexOf($folder) + 1) + '.log')
        $jsonl = Join-Path $ReportFolder ('loki-' + ($existing.IndexOf($folder) + 1) + '.jsonl')
        $args = Get-FCSLokiArguments -Folder $folder -LogPath $logPath -JsonlPath $jsonl
        $commands.Add((Format-FCSQuotedArg $tool) + ' ' + $args)
        $run = Invoke-FCSTimedProcess -File $tool -Arguments $args -TimeoutSec $remain
        if ($run.timedOut) { $timedOut = $true }
        if (Test-Path -LiteralPath $jsonl) {
            try {
                $text = Read-FCSTextShare -Path $jsonl
                foreach ($hit in (ConvertFrom-FCSLokiJsonl -Text $text)) { $hits.Add($hit) }
            } catch { }
        }
        if ($timedOut) { break }
    }
    $errorText = ''
    if ($timedOut) { $errorText = 'Scan stopped after the time cap.' }
    $elapsed = [int]((Get-Date) - $started).TotalSeconds
    return [ordered]@{
        ran = $true
        tool = 'Loki-RS'
        toolVersion = $version
        rulesVersion = $rules
        scannedPaths = $existing
        durationSec = $elapsed
        hits = $hits
        error = $errorText
        commands = $commands
        ConsoleResult = ($hits.Count.ToString() + ' hit(s).')
    }
}


function Complete-FCSRun {
    param([int]$Code)
    if ($script:FCSPauseOnExit) {
        Write-Host ''
        Write-Host 'Press Enter to close.'
        [void](Read-Host)
    }
    return $Code
}

function Invoke-FCSAssessment {
    # Do not write -Name:[bool]$var. Windows PowerShell 5.1 treats that as a string.
    # Do not store this in $NoNetwork. That parameter is a [string], and a bool
    # $false assigned back into it becomes the text "False", which is still true.
    $script:FCSNoNetwork = Convert-FCSFileBool $NoNetwork $true
    if ($AllowNetwork) { $script:FCSNoNetwork = $false }
    if ($ParameterCheck) {
        # Write-Host, not Write-Output. The script assigns this function to $exitCode,
        # which would swallow pipeline output. The host stream is what a caller reads.
        Write-Host ('PARAMCHECK NoNetwork=' + $(if ($script:FCSNoNetwork) { 'true' } else { 'false' }))
        Write-Host ('PARAMCHECK AllowNetwork=' + $(if ($AllowNetwork) { 'true' } else { 'false' }))
        Write-Host ('PARAMCHECK ReportRoot=' + [string]$ReportRoot)
        Write-Host ('PARAMCHECK ClientName=' + [string]$ClientName)
        return 0
    }
    Write-FCSBanner -NoNetwork ([bool]$script:FCSNoNetwork) -Redact ([bool]$Redact)
    if (-not [string]::IsNullOrWhiteSpace($Authorized)) {
        $earlyAuth = Convert-FCSYesNo $Authorized
        if ($earlyAuth -eq $false) {
            Write-Host ''
            Write-Host $script:FCSAuthRefusal
            return 2
        }
    }
    if (-not (Test-FCSIsWindows)) {
        Write-Host 'This script is for Windows. On a Mac, run fcs-assessment.sh from the checks/mac folder.'
        return 2
    }
    $os64 = $false
    $proc64 = $true
    try { $os64 = [bool][Environment]::Is64BitOperatingSystem } catch { }
    try { $proc64 = [bool][Environment]::Is64BitProcess } catch { }
    if (Test-FCSNeeds64BitRelaunch -RunningOnWindows $true -Is64BitOperatingSystem $os64 -Is64BitProcess $proc64) {
        Write-Host ''
        Write-Host 'This window is 32-bit PowerShell on 64-bit Windows.'
        Write-Host 'Registry and Program Files would be the 32-bit view, so the report would be wrong.'
        Write-Host 'Opening 64-bit Windows PowerShell and waiting for it.'
        try {
            $argLine = Get-FCSRelaunchArguments -ScriptPath $PSCommandPath -Bound $script:FCSBoundParameters
            $code = Start-FCS64BitRelaunch -ArgumentList $argLine
            $stamp = Join-Path $PSScriptRoot 'fcs-last-report.path'
            if (Test-Path -LiteralPath $stamp) {
                foreach ($stampLine in @(Get-Content -LiteralPath $stamp -ErrorAction SilentlyContinue)) {
                    if ($stampLine) { Write-Host $stampLine }
                }
            }
            return $code
        } catch {
            Write-Host 'The 64-bit Windows PowerShell could not be started. Close this x86 window and open Windows PowerShell (the one that is not labeled x86). No report was written.'
            return 2
        }
    }
    $admin = Test-FCSIsAdmin
    $script:FCSIsAdmin = [bool]$admin
    $script:FCSPauseOnExit = $false
    if ($admin -and -not $NonInteractive) { $script:FCSPauseOnExit = $true }
    Write-Host ''
    Write-Host 'Answer a few questions before any checks. Ctrl+C stops here.'
    Write-Host ''
    $resolved = Resolve-FCSIntake -ClientName $ClientName -ContactPerson $ContactPerson -ContactInfo $ContactInfo -DeviceLabel $DeviceLabel -DeviceUser $DeviceUser -Location $Location -Authorized $Authorized -Concern $Concern -Technician $Technician -NonInteractive:$NonInteractive
    if (-not $resolved.Ok) {
        Write-Host ''
        Write-Host $resolved.Message
        return (Complete-FCSRun 2)
    }
    $intake = $resolved.Intake
    $decision = Get-FCSElevationDecision -IsElevated ([bool]$admin) -NonInteractive ([bool]$NonInteractive) -NoElevate ([bool]$NoElevate)
    if ($decision -eq 'prompt' -or $decision -eq 'relaunch') {
        $elevateNow = $false
        if ($decision -eq 'relaunch') {
            Write-Host 'This window is not elevated. Opening an administrator window and waiting for it. No setting is changed.'
            $elevateNow = $true
        } else {
            Write-Host ''
            Write-Host 'BitLocker, Secure Boot, TPM, and sign-in history need an administrator window.'
            Write-Host 'Restarting does not change any setting. It opens this same read-only script elevated.'
            $answer = Read-Host 'Restart as administrator? (Y/N)'
            if ($answer -match '^(?i)\s*y(es)?\s*$') { $elevateNow = $true }
            else { Write-Host 'Continuing without administrator rights. These checks will be marked needs admin: BitLocker, Secure Boot, TPM, and sign-in history.' }
        }
        if ($elevateNow) {
            try {
                $forward = Get-FCSForwardedParameters -Intake $intake -Bound $script:FCSBoundParameters -ReportRoot $ReportRoot
                $argLine = Get-FCSRelaunchArguments -ScriptPath $PSCommandPath -Bound $forward
                $code = Start-FCSElevatedRelaunch -ArgumentList $argLine
                $stamp = Join-Path $PSScriptRoot 'fcs-last-report.path'
                if (Test-Path -LiteralPath $stamp) {
                    foreach ($stampLine in @(Get-Content -LiteralPath $stamp -ErrorAction SilentlyContinue)) {
                        if ($stampLine) { Write-Host $stampLine }
                    }
                }
                return $code
            } catch {
                if ($decision -eq 'relaunch') {
                    Write-Host 'The administrator window was not opened. No report was written.'
                    return 2
                }
                Write-Host 'The administrator window was not opened. User Account Control was cancelled or denied. Continuing without administrator rights.'
            }
        }
    }
    Read-FCSInteractiveSession
    $intake['SignedInUser'] = [string]$script:FCSSignedInUser
    $intake['ElevatedAs'] = [string]$script:FCSElevatedUser
    if (-not $admin) { $intake['ElevatedAs'] = 'not elevated' }
    $intake['Elevated'] = [bool]$admin
    Write-Host ''
    Write-Host ('Signed authorization is on file. Starting read-only checks for device ' + $intake.DeviceLabel + '.')
    if ($admin) { Write-Host 'This window is elevated.' }
    else { Write-Host 'This window is not elevated. BitLocker, Secure Boot, TPM, and sign-in history will be reported as needs admin.' }

    $noNet = [bool]$script:FCSNoNetwork
    $checks = @(
        @{ Name = 'Operating system'; About = 'Windows edition, version, build, and the end-of-support date from the built-in table.'; Script = { Get-FCSOsInfo } }
        @{ Name = 'Pending Windows updates'; About = 'A read-only Windows Update search. Nothing is downloaded or installed.'; Script = { Get-FCSPendingUpdates -NoNetwork ([bool]$script:FCSNoNetwork) } }
        @{ Name = 'Installed software'; About = 'Names and versions from the uninstall registry (64-bit, 32-bit, and this user).'; Script = { Get-FCSInstalledSoftware } }
        @{ Name = 'Password managers'; About = 'Looks for Proton Pass, Bitwarden, 1Password, and similar programs.'; Script = { Get-FCSPasswordManagers } }
        @{ Name = 'Backup'; About = 'File History, OneDrive folder backup, System Restore if readable, and common backup programs.'; Script = { Get-FCSBackupStatus -Products (Get-FCSProp (Get-FCSInstalledSoftware) 'Products') -IsAdmin ([bool]$script:FCSIsAdmin) } }
        @{ Name = 'winget'; About = 'Optional package list. Skipped unless network queries are turned on.'; Script = { Get-FCSWingetList -NoNetwork ([bool]$script:FCSNoNetwork) } }
        @{ Name = 'Antivirus'; About = 'Microsoft Defender and the Security Center list of antivirus products.'; Script = { Get-FCSAntivirus } }
        @{ Name = 'Firewall'; About = 'Whether the Domain, Private, and Public firewall profiles are on.'; Script = { Get-FCSFirewall } }
        @{ Name = 'BitLocker'; About = 'Whether each drive is encrypted. Windows only answers this in an administrator window.'; RequiresAdmin = $true; AdminMessage = 'BitLocker status is only available in an elevated PowerShell window.'; Script = { Get-FCSBitLocker } }
        @{ Name = 'Local administrators'; About = 'Who is in the local Administrators group.'; Script = { Get-FCSLocalAdministrators } }
        @{ Name = 'Accounts and sign-ins'; About = 'Local accounts, profiles, and (in an administrator window) recent sign-ins.'; Script = { Get-FCSAccountsAndSignIns -IsAdmin ([bool]$script:FCSIsAdmin) -MainUser ([string]$env:USERNAME) } }
        @{ Name = 'Screen lock'; About = 'Screensaver, inactivity lock, and when the display turns off.'; Script = { Get-FCSScreenLock } }
        @{ Name = 'Remote-access tools'; About = 'Looks for TeamViewer, AnyDesk, ScreenConnect, and similar tools.'; Script = { Get-FCSRemoteAccess } }
        @{ Name = 'SMBv1'; About = 'Whether the old SMB version 1 file-sharing protocol is enabled.'; Script = { Get-FCSSmb1 } }
        @{ Name = 'Remote Desktop'; About = 'Whether Remote Desktop is on, and whether Network Level Authentication is required.'; Script = { Get-FCSRemoteDesktop } }
        @{ Name = 'Secure Boot'; About = 'Whether the PC boots with Secure Boot.'; RequiresAdmin = $true; AdminMessage = 'Secure Boot status needs an administrator window.'; Script = { Get-FCSSecureBoot } }
        @{ Name = 'TPM'; About = 'Whether a Trusted Platform Module is present and ready.'; RequiresAdmin = $true; AdminMessage = 'TPM status needs an administrator window.'; Script = { Get-FCSTpm } }
        @{ Name = 'Startup programs'; About = 'Run keys, Startup folder items, and scheduled tasks that run at sign-in. Listed only.'; Script = { Get-FCSStartupPrograms } }
        @{ Name = 'Scheduled task review'; About = 'Tasks outside Microsoft Windows, with a verdict for each. Signatures are read only.'; Script = { Get-FCSScheduledTaskReview } }
        @{ Name = 'Device history'; About = 'Install date, earlier upgrade dates, and earlier computer or account names.'; Script = { Get-FCSDeviceHistory } }
        @{ Name = 'Crypto wallets'; About = 'Wallet apps and extensions by name. Secret files are matched by file name only and are not opened.'; Script = { Get-FCSCryptoWallets } }
        @{ Name = 'Security settings'; About = 'UAC, Defender, LSA, credential protection, script logging, and related settings. Read only.'; Script = { Get-FCSSecuritySettings } }
        @{ Name = 'Browser extensions'; About = 'Chrome, Edge, Brave, Vivaldi, Opera, and Firefox extensions. Preferences and manifests are read only.'; Script = { Get-FCSBrowserExtensions } }
    )
    $ran = Invoke-FCSCheckList -Checks $checks -IsAdmin $admin
    $byName = $ran.Results
    $software = $byName['Installed software']
    $winget = $byName['winget']
    # Products is a Generic.List stored on an ordered dictionary. @($list) throws
    # "Argument types do not match" on Windows PowerShell 5.1. Read by key and
    # walk GetEnumerator().
    $swList = Get-FCSDictionaryList -Object $software -Name 'Products'
    $pkgList = Get-FCSDictionaryList -Object $winget -Name 'Packages'
    $products = New-Object System.Collections.Generic.List[object]
    $productEnum = $swList.GetEnumerator()
    while ($productEnum.MoveNext()) { $products.Add($productEnum.Current) }
    $packageEnum = $pkgList.GetEnumerator()
    while ($packageEnum.MoveNext()) {
        $p = $packageEnum.Current
        $products.Add([ordered]@{
            Name = [string](Get-FCSProp $p 'Name' '')
            Version = [string](Get-FCSProp $p 'Version' '')
            Publisher = 'winget'
            SystemComponent = $false
        })
    }
    $flags = Get-FCSSoftwareFlags -Products $products.ToArray()
    $hits = @()
    if ($byName['Remote-access tools']) { $hits = $byName['Remote-access tools'].Hits }
    $remoteTools = Merge-FCSRemoteTools -Installed $flags.Remote -Hits $hits

    $assessment = [ordered]@{
        sample = $false
        redacted = $false
        noNetwork = $noNet
        saveNote = ''
        intake = $intake
        log = $ran.Log
        os = $byName['Operating system']
        updates = $byName['Pending Windows updates']
        software = [ordered]@{ Products = $swList; Winget = $winget }
        softwareFlags = $flags
        antivirus = $byName['Antivirus']
        firewall = $byName['Firewall']
        bitlocker = $byName['BitLocker']
        administrators = $byName['Local administrators']
        screenLock = $byName['Screen lock']
        remoteTools = $remoteTools
        smb1 = $byName['SMBv1']
        rdp = $byName['Remote Desktop']
        secureBoot = $byName['Secure Boot']
        tpm = $byName['TPM']
        startup = $byName['Startup programs']
        passwordManagers = $byName['Password managers']
        backup = $byName['Backup']
        accounts = $byName['Accounts and sign-ins']
        scheduledTasks = $byName['Scheduled task review']
        deviceHistory = $byName['Device history']
        cryptoWallets = $byName['Crypto wallets']
        hardening = $byName['Security settings']
        browserExtensions = $byName['Browser extensions']
    }
    $assessment.confirmations = Get-FCSReportConfirmations $assessment

    $clientFolder = Get-FCSSafeClientFolder $intake.ClientName
    if (-not $clientFolder) {
        Write-Host 'The client name could not be turned into a safe folder name. No report was written.'
        return (Complete-FCSRun 2)
    }
    $desktop = [Environment]::GetFolderPath('Desktop')
    if ([string]::IsNullOrWhiteSpace($desktop)) { $desktop = Join-Path $env:USERPROFILE 'Desktop' }
    $reportBase = $PSScriptRoot
    if (-not [string]::IsNullOrWhiteSpace($ReportRoot)) { $reportBase = $ReportRoot }
    $folder = Get-FCSOutputFolder -ScriptRoot $reportBase -ClientFolder $clientFolder -Day $intake.Day -Redact ([bool]$Redact) -Desktop $desktop
    if (-not $folder.Path) {
        Write-Host $folder.Note
        return (Complete-FCSRun 2)
    }
    if ($folder.FellBack) { Write-Host $folder.Note }
    $assessment.saveNote = [string]$folder.Note
    $minutes = 20
    if ($MalwareScanMinutes -ge 1) { $minutes = $MalwareScanMinutes }
    $scan = Get-FCSMalwareScan -Requested ([bool]$MalwareScan) -Minutes $minutes -ScriptRoot $PSScriptRoot -ReportFolder $folder.Path
    $assessment.malwareScan = $scan
    $scanMessage = [string]$scan.error
    if (-not $scanMessage) { $scanMessage = [string]$scan.ConsoleResult }
    if (-not $MalwareScan) { $scanMessage = 'Not requested. Pass -MalwareScan to run Loki-RS from the USB Tools folder.' }
    $ran.Log.Add([ordered]@{ Name = 'Malware scan'; Status = 'ok'; Message = $scanMessage })
    $assessment.findings = @(Get-FCSFindings $assessment)
    $content = Export-FCSReportContent -Assessment $assessment -Redact ([bool]$Redact)
    $paths = Get-FCSReportPaths -Folder $folder.Path -DeviceLabel $intake.DeviceLabel -Stamp $intake.Stamp
    Write-FCSReportFile -Path $paths.Text -Content $content.Text
    Write-FCSReportFile -Path $paths.Json -Content $content.Json
    Write-FCSReportFile -Path $paths.Log -Content $content.Log
    Write-Host ''
    Write-Host 'Report written:'
    Write-Host ('  ' + $paths.Text)
    Write-Host ('  ' + $paths.Json)
    Write-Host ('  ' + $paths.Log)
    Write-Host ''
    Write-Host 'Findings:'
    $showFindings = $false
    $pastFindingRule = $false
    foreach ($line in ($content.Text -split "`n")) {
        if (-not $showFindings) {
            if ($line -eq 'Findings') { $showFindings = $true }
            continue
        }
        if ($line -like '----*') {
            if ($pastFindingRule) { break }
            $pastFindingRule = $true
            continue
        }
        if ($line) { Write-Host $line }
    }
    $reportLine = 'REPORT_JSON=' + $paths.Json
    Write-FCSReportFile -Path (Join-Path $PSScriptRoot 'fcs-last-report.path') -Content $reportLine
    Write-Host $reportLine
    return (Complete-FCSRun 0)
}

if ($MyInvocation.InvocationName -ne '.') {
    $script:FCSBoundParameters = $PSBoundParameters
    $script:FCSPauseOnExit = $false
    $exitCode = Invoke-FCSAssessment
    if ($null -eq $exitCode) { $exitCode = 0 }
    exit $exitCode
}
