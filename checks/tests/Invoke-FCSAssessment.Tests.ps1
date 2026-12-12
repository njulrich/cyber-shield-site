BeforeAll {
    $script:Root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
    if (-not (Test-Path (Join-Path $PSScriptRoot '..\windows\Invoke-FCSAssessment.ps1'))) {
        $script:Root = Split-Path $PSScriptRoot -Parent
    }
    $script:WinScript = Join-Path $PSScriptRoot '..\windows\Invoke-FCSAssessment.ps1'
    $script:WinScript = (Resolve-Path $script:WinScript).Path
    . $script:WinScript
    . (Join-Path $PSScriptRoot 'SampleAssessment.ps1')
}

Describe 'labels and client folder names' {
    It 'accepts a normal device label' {
        Test-FCSDeviceLabel 'PC-1' | Should -Be $true
        Test-FCSDeviceLabel 'Laptop-1' | Should -Be $true
        Test-FCSDeviceLabel 'Mac-1' | Should -Be $true
    }

    It 'rejects path tricks and one-character labels' {
        Test-FCSDeviceLabel '../PC' | Should -Be $false
        Test-FCSDeviceLabel 'PC 1' | Should -Be $false
        Test-FCSDeviceLabel 'A' | Should -Be $false
        Test-FCSDeviceLabel '' | Should -Be $false
    }

    It 'turns a client name into a single safe folder name' {
        Get-FCSSafeClientFolder 'Hale Family' | Should -Be 'Hale-Family'
        $tricky = Get-FCSSafeClientFolder '../Windows\System'
        $tricky | Should -Not -Match '[\\/]'
        $tricky | Should -Not -Match '\.\.'
        Get-FCSSafeClientFolder '   ' | Should -Be $null
    }
}

Describe 'intake and authorization' {
    It 'stops before any check when authorization is N' {
        $result = Resolve-FCSIntake -Authorized 'N' -NonInteractive
        $result.Ok | Should -Be $false
        $result.StopReason | Should -Be 'authorization'
        $result.Message | Should -Be $script:FCSAuthRefusal
        $result.Intake | Should -Be $null
    }

    It 'accepts Y and keeps every answer' {
        $result = Resolve-FCSIntake -NonInteractive -Authorized 'Y' -ClientName 'Hale Family Workshop' -ContactPerson 'Jordan Hale' -ContactInfo '916-555-0142' -DeviceLabel 'PC-1' -DeviceUser 'Sam Rivera' -Location 'home-office' -Concern 'Browser popups and a slow computer' -Technician 'Nick Ulrich' -Generated ([datetime]'2026-12-11T15:30:00')
        $result.Ok | Should -Be $true
        $result.Intake.Location | Should -Be 'home office'
        $result.Intake.DeviceLabel | Should -Be 'PC-1'
        $result.Intake.Technician | Should -Be 'Nick Ulrich'
        $result.Intake.GeneratedText | Should -Be '2026-12-11 15:30'
        $result.Intake.AuthorizationOnFile | Should -Be $true
    }

    It 'defaults the technician when the field is left blank' {
        $result = Resolve-FCSIntake -NonInteractive -Authorized 'yes' -ClientName 'Acme' -ContactPerson 'Pat' -DeviceLabel 'Laptop-1' -DeviceUser 'Pat' -Location 'office' -Concern 'Email' 
        $result.Ok | Should -Be $true
        $result.Intake.Technician | Should -Be 'Nick Ulrich'
        $result.Intake.ContactInfo | Should -Be ''
    }

    It 'does not prompt or continue when a required answer is missing' {
        $result = Resolve-FCSIntake -NonInteractive -Authorized 'Y' -ClientName 'Acme'
        $result.Ok | Should -Be $false
        $result.StopReason | Should -Be 'missing'
    }
}

Describe 'report header' {
    It 'prints every answer when the report is not redacted' {
        $intake = (Resolve-FCSIntake -NonInteractive -Authorized 'Y' -ClientName 'Hale Family Workshop' -ContactPerson 'Jordan Hale' -ContactInfo '916-555-0142' -DeviceLabel 'PC-1' -DeviceUser 'Sam Rivera' -Location 'home' -Concern 'Browser popups and a slow computer' -Technician 'Nick Ulrich' -Generated ([datetime]'2026-12-11T15:30:00')).Intake
        $text = Format-FCSHeaderText -Intake $intake -Redacted:$false
        $text | Should -Match 'Client: Hale Family Workshop'
        $text | Should -Match 'Contact: Jordan Hale'
        $text | Should -Match '916-555-0142'
        $text | Should -Match 'Device label: PC-1'
        $text | Should -Match 'Who uses this device: Sam Rivera'
        $text | Should -Match 'Location: home'
        $text | Should -Match 'Signed authorization on file: Yes'
        $text | Should -Match 'Browser popups and a slow computer'
        $text | Should -Match 'Technician: Nick Ulrich'
        $text | Should -Match 'Date: 2026-12-11 15:30'
    }

    It 'keeps only the device label and the date when redacted' {
        $intake = (Resolve-FCSIntake -NonInteractive -Authorized 'Y' -ClientName 'Hale Family Workshop' -ContactPerson 'Jordan Hale' -ContactInfo 'jordan.hale@example.com' -DeviceLabel 'PC-1' -DeviceUser 'Sam Rivera' -Location 'home office' -Concern 'Browser popups and a slow computer' -Technician 'Nick Ulrich' -Generated ([datetime]'2026-12-11T15:30:00')).Intake
        $text = Format-FCSHeaderText -Intake $intake -Redacted:$true
        $text | Should -Match 'Device label: PC-1'
        $text | Should -Match 'Date: 2026-12-11 15:30'
        foreach ($secret in @('Hale','Jordan','Sam','Rivera','916','example.com','popup','Nick','Ulrich','home office','authorization')) {
            $text | Should -Not -Match $secret
        }
    }
}

Describe 'report folder' {
    It 'uses the client folder when the report is not redacted' {
        $rel = Get-FCSReportRelative -ClientFolder 'Hale-Family' -Day '2026-12-11' -Redact:$false
        $rel | Should -Be (Join-Path (Join-Path 'Reports' 'Hale-Family') '2026-12-11')
    }

    It 'uses a neutral redacted folder so the client name is not in the path' {
        $rel = Get-FCSReportRelative -ClientFolder 'Hale-Family' -Day '2026-12-11' -Redact:$true
        $rel | Should -Be (Join-Path (Join-Path 'Reports' 'redacted') '2026-12-11')
        $rel | Should -Not -Match 'Hale'
    }

    It 'names the file with the device label and the minute' {
        Get-FCSReportBaseName -DeviceLabel 'PC-1' -Stamp '2026-12-11_1530' | Should -Be 'FCS-Report_PC-1_2026-12-11_1530'
    }

    It 'falls back to the Desktop when the script folder cannot be written' {
        $seen = New-Object System.Collections.Generic.List[string]
        $create = {
            param($Path)
            $seen.Add($Path)
            return ($Path -like '*Desktop*')
        }.GetNewClosure()
        $result = Get-FCSOutputFolder -ScriptRoot '/tmp/usb' -ClientFolder 'Hale-Family' -Day '2026-12-11' -Redact:$false -Desktop '/tmp/Desktop' -CreateDirectory $create
        $result.FellBack | Should -Be $true
        $result.Path | Should -Be (Join-Path '/tmp/Desktop' (Join-Path (Join-Path 'Reports' 'Hale-Family') '2026-12-11'))
        $result.Note | Should -Match 'Desktop'
    }
}

Describe 'redaction' {
    It 'replaces names, serials, addresses, and paths and keeps the device label' {
        $map = New-FCSRedactionMap -UserNames @('Jordan','Annette','Ann') -ComputerName 'HALE-OFFICE' -Domain 'HALEFAMILY' -SerialNumbers @('5CG1234ABC','To Be Filled By O.E.M.') -MacAddresses @('3C-22-FB-1A-09-44') -IpAddresses @('192.168.1.42') -ClientNames @('Hale Family') -ContactValues @('916-555-0142') -Technician 'Nick Ulrich'
        $text = 'Device label: PC-1 Jordan on HALE-OFFICE in HALEFAMILY path C:\Users\Jordan serial 5CG1234ABC oem To Be Filled By O.E.M. mac 3c:22:fb:1a:09:44 ip 192.168.1.42 build 10.0.22631.6199 client Hale Family phone 916-555-0142 tech Nick Ulrich Annette and Ann'
        $out = Invoke-FCSRedact -Text $text -Map $map -DeviceLabel 'PC-1'
        $out | Should -Be 'Device label: PC-1 USER1 on PC1 in DOMAIN1 path C:\Users\USER1 serial SERIAL1 oem To Be Filled By O.E.M. mac MAC1 ip IP1 build 10.0.22631.6199 client CLIENT1 phone CONTACT1 tech TECH1 USER2 and USER3'
    }

    It 'is stable when run a second time and does not redact WORKGROUP' {
        $map = New-FCSRedactionMap -UserNames @('Jordan') -ComputerName 'HALE-OFFICE' -Domain 'WORKGROUP'
        $once = Invoke-FCSRedact -Text 'Jordan WORKGROUP HALE-OFFICE' -Map $map -DeviceLabel 'PC-1'
        $twice = Invoke-FCSRedact -Text $once -Map $map -DeviceLabel 'PC-1'
        $once | Should -Match 'WORKGROUP'
        $once | Should -Not -Match 'Jordan'
        $twice | Should -Be $once
    }

    It 'uses PC1 when the domain is the computer name' {
        $map = New-FCSRedactionMap -ComputerName 'DESKTOP-ABC' -Domain 'DESKTOP-ABC' -UserNames @('Sam')
        Invoke-FCSRedact -Text 'DESKTOP-ABC\Sam' -Map $map -DeviceLabel 'PC-1' | Should -Be 'PC1\USER1'
    }
}

Describe 'Windows support table' {
    It 'marks Windows 10 22H2 past regular support and mentions ESU' {
        $s = Get-FCSWindowsSupportStatus -Caption 'Microsoft Windows 10 Pro' -DisplayVersion '22H2' -Build '19045.6456' -EditionId 'Professional' -AsOf ([datetime]'2026-12-11')
        $s.Status | Should -Be 'Ended'
        $s.Summary | Should -Match '2025-10-14'
        $s.Summary | Should -Match 'ESU'
        $s.Summary | Should -Match '2027-10-12'
        $s.TableAsOf | Should -Be '2026-12-11'
    }

    It 'uses the Home/Pro date for Pro and the Enterprise date for Education' {
        $pro = Get-FCSWindowsSupportStatus -Caption 'Microsoft Windows 11 Pro' -DisplayVersion '24H2' -Build '26100.1' -EditionId 'Professional' -AsOf ([datetime]'2026-12-11')
        $proEd = Get-FCSWindowsSupportStatus -Caption 'Microsoft Windows 11 Pro Education' -DisplayVersion '24H2' -Build '26100.1' -EditionId 'ProfessionalEducation' -AsOf ([datetime]'2026-12-11')
        $edu = Get-FCSWindowsSupportStatus -Caption 'Microsoft Windows 11 Education' -DisplayVersion '24H2' -Build '26100.1' -EditionId 'Education' -AsOf ([datetime]'2026-12-11')
        $pro.Status | Should -Be 'Ended'
        $proEd.Status | Should -Be 'Ended'
        $edu.Status | Should -Be 'Supported'
        $edu.EndDate | Should -Be '2027-10-12'
    }

    It 'treats the last update day as still in the ending window' {
        $last = Get-FCSWindowsSupportStatus -DisplayVersion '24H2' -Build '26100' -EditionId 'Professional' -AsOf ([datetime]'2026-10-13')
        $next = Get-FCSWindowsSupportStatus -DisplayVersion '24H2' -Build '26100' -EditionId 'Professional' -AsOf ([datetime]'2026-10-14')
        $last.Status | Should -Be 'EndingSoon'
        $next.Status | Should -Be 'Ended'
    }

    It 'keeps current Home and Enterprise releases and flags 26H1' {
        $winHome = Get-FCSWindowsSupportStatus -DisplayVersion '25H2' -Build '26200.10251' -EditionId 'Core' -AsOf ([datetime]'2026-12-11')
        $winHome.Status | Should -Be 'Supported'
        $winHome.EndDate | Should -Be '2027-10-12'
        $h1 = Get-FCSWindowsSupportStatus -DisplayVersion '26H1' -Build '28000.3782' -EditionId 'Professional' -AsOf ([datetime]'2026-12-11')
        $h1.Summary | Should -Match 'new devices'
        $old = Get-FCSWindowsSupportStatus -Caption 'Microsoft Windows 11 Enterprise' -DisplayVersion '23H2' -Build '22631.6199' -EditionId 'Enterprise' -AsOf ([datetime]'2026-12-11')
        $old.Status | Should -Be 'Ended'
    }

    It 'does not pretend to date LTSC or an unknown release' {
        $ltsc = Get-FCSWindowsSupportStatus -Caption 'Windows 11 Enterprise LTSC' -DisplayVersion '24H2' -Build '26100' -EditionId 'EnterpriseS' -AsOf ([datetime]'2026-12-11')
        $ltsc.Status | Should -Be 'Unknown'
        $ltsc.Summary | Should -Match 'LTSC'
        $unknown = Get-FCSWindowsSupportStatus -DisplayVersion '99H2' -Build '99999' -EditionId 'Professional' -AsOf ([datetime]'2026-12-11')
        $unknown.Status | Should -Be 'Unknown'
        $unknown.Summary | Should -Match '2026-12-11'
    }
}

Describe 'software flags and findings' {
    It 'flags watched programs and does not flag JavaScript or LibreOffice' {
        $flags = Get-FCSSoftwareFlags -Products @(
            @{ Name = 'Java 8 Update 421'; Version = '8.0.4210.10' }
            @{ Name = 'JavaScript Extension'; Version = '1.0' }
            @{ Name = 'LibreOffice'; Version = '24.8' }
            @{ Name = 'Google Chrome'; Version = '131' }
            @{ Name = 'Chrome Remote Desktop Host'; Version = '1' }
            @{ Name = 'TeamViewer'; Version = '15.58.4' }
        )
        $keys = @($flags.Notable | ForEach-Object { $_.Key })
        $keys | Should -Contain 'Java'
        $keys | Should -Contain 'Chrome'
        $keys | Should -Not -Contain 'Office'
        @($flags.Remote | ForEach-Object { $_.Key }) | Should -Contain 'TeamViewer'
        @($flags.Remote | ForEach-Object { $_.Key }) | Should -Contain 'ChromeRemoteDesktop'
    }

    It 'writes plain-English findings' {
        $findings = @(Get-FCSFindings ([ordered]@{
            os = @{ Status = 'Ended'; Summary = 'Windows 11 23H2 (Home/Pro) is past its end of updates (2025-11-11).' }
            updates = @{ Count = 2; Mode = 'offline' }
            softwareFlags = @{ Notable = @(@{ Label = 'Java installed'; Name = 'Java 8 Update 421'; Version = '8.0.4210.10' }) }
            remoteTools = @(@{ Name = 'TeamViewer'; Installed = $true; Running = $true; Version = '15.58.4' })
            antivirus = @{ RealTimeProtection = $true; SignatureAgeDays = 12; Products = @('Windows Defender') }
            firewall = @{ Profiles = @(@{ Name = 'Public'; Enabled = $true; DefaultInbound = 'Block' }) }
            bitlocker = @{ Volumes = @(@{ Mount = 'C:'; Protection = 'Off' }) }
            smb1 = @{ Enabled = $false }
            rdp = @{ Enabled = $true; Nla = $false }
            secureBoot = @{ Enabled = $true }
            tpm = @{ Present = $true; Ready = $true }
            screenLock = @{ EffectiveTimeoutSeconds = 600; SaverSecure = $false; InactivityTimeoutSeconds = $null }
        }))
        $findings -join "`n" | Should -Match 'past its end of updates'
        $findings -join "`n" | Should -Match 'pending Windows updates'
        $findings -join "`n" | Should -Match 'Java installed'
        $findings -join "`n" | Should -Match 'TeamViewer present'
        $findings -join "`n" | Should -Match 'Defender signatures are 12 days old'
        $findings -join "`n" | Should -Match 'BitLocker off on C:'
        $findings -join "`n" | Should -Match 'Network Level Authentication is off'
        $findings -join "`n" | Should -Match 'Screensaver is not set to require a password'
    }
}

Describe 'check runner' {
    It 'records a failure and still runs the next check' {
        $script:ran = $false
        $result = Invoke-FCSCheckList -Quiet -IsAdmin $false -Checks @(
            @{ Name = 'BitLocker'; RequiresAdmin = $true; AdminMessage = 'BitLocker needs an administrator window.'; Script = { $script:ran = $true } }
            @{ Name = 'Denied'; Script = { throw 'Access is denied.' } }
            @{ Name = 'Broken'; Script = { throw 'disk on fire' } }
            @{ Name = 'Ok'; Script = { 'value' } }
        )
        $script:ran | Should -Be $false
        $result.Log[0].Status | Should -Be 'needs admin'
        $result.Log[1].Status | Should -Be 'needs admin'
        $result.Log[2].Status | Should -Be 'error'
        $result.Log[3].Status | Should -Be 'ok'
    }
}

Describe 'published sample report' {
    It 'drops client details from the redacted text, json, and log' {
        $sample = Get-FCSSampleAssessment
        $open = Export-FCSReportContent -Assessment $sample -Redact:$false
        $shut = Export-FCSReportContent -Assessment $sample -Redact:$true
        $open.Text | Should -Match 'Client: Hale Family Workshop'
        $open.Text | Should -Match 'Nick Ulrich'
        $open.Text | Should -Match 'BitLocker off on C:'
        foreach ($blob in @($shut.Text, $shut.Log)) {
            $blob | Should -Match 'Device label: PC-1'
            $blob | Should -Match '2026-12-11 15:30'
        }
        $shut.Json | Should -Match '"deviceLabel": "PC-1"'
        $shut.Json | Should -Match '"generated": "2026-12-11 15:30"'
        foreach ($blob in @($shut.Text, $shut.Json, $shut.Log)) {
            foreach ($secret in @('Hale Family','Jordan Hale','Sam Rivera','916-555-0142','Nick Ulrich','Browser popups','HALE-OFFICE','5CG1234ABC','3C-22-FB-1A-09-44','192.168.1.42','203.0.113.9','198.51.100.20','OTHER-PC')) {
                $blob | Should -Not -Match ([regex]::Escape($secret))
            }
            $blob | Should -Not -Match 'compromised'
            $blob | Should -Not -Match 'hacked'
            $blob | Should -Not -Match 'wallet\.dat'
        }
        $open.Text | Should -Match 'wallet\.dat'
        $open.Text | Should -Match 'Please confirm with the client'
        $open.Text | Should -Match 'DESKTOP-RGNHQSD'
        $open.Text | Should -Match 'No wallet file was opened or copied'
        $shut.Text | Should -Match 'Names are omitted from this copy'
        $shut.Json | Should -Match 'WALLETFILE1'
        $shut.Json | Should -Match '"secretFileCount": 1'
        $shut.Json | Should -Match '"filesOpened": false'
        $shut.Text | Should -Match 'Jordan'
        $shut.Json | Should -Match 'Jordan'
        $shut.Text | Should -Match 'Looks normal'
        $shut.Text | Should -Match 'Worth a look'
        $shut.Json | Should -Match '"verdict": "Worth a look"'
        $shut.Json | Should -Match 'Admin account other than the main user'
        $shut.Json | Should -Match 'WORKSTATION1'
        $parsed = $shut.Json | ConvertFrom-Json
        @($parsed.header.PSObject.Properties.Name) | Should -Be @('deviceLabel','generated','signedInUser','elevatedAs','elevated')
        $parsed.header.deviceLabel | Should -Be 'PC-1'
    }
}

Describe 'the script file stays read-only' {
    It 'declares read-only behavior, a device label, and network off by default' {
        $raw = Get-Content -LiteralPath $script:WinScript -Raw
        $raw | Should -Match 'This script is read-only'
        $raw | Should -Match 'signed authorization'
        $raw | Should -Match '\$NoNetwork = ''true'''
        $raw | Should -Match 'IsInstalled=0'
        $raw | Should -Match 'disable-interactivity'
        $raw | Should -Not -Match 'accept-source-agreements'
    }

    It 'has no state-changing commands outside comments' {
        $raw = Get-Content -LiteralPath $script:WinScript -Raw
        $code = [regex]::Replace($raw, '(?s)<#.*?#>', '')
        $kept = New-Object System.Collections.Generic.List[string]
        foreach ($line in ($code -split "`r?`n")) {
            if ($line -match '^\s*#') { continue }
            $kept.Add($line)
        }
        $code = [string]::Join("`n", $kept.ToArray())
        $forbidden = @(
            '(?im)(?<![\w-])Set-[A-Za-z]'
            '(?im)(?<![\w-])New-Item(Property)?\b'
            '(?im)(?<![\w-])Remove-[A-Za-z]'
            '(?im)(?<![\w-])Start-Service\b'
            '(?im)(?<![\w-])Stop-Service\b'
            '(?im)(?<![\w-])Restart-Service\b'
            '(?im)(?<![\w-])Start-Process\b(?! -FilePath powershell\.exe -Verb RunAs)(?! -FilePath \$fcs64BitHost)'
            '(?im)(?<![\w-])Stop-Process\b'
            '(?im)(?<![\w-])Enable-[A-Za-z]'
            '(?im)(?<![\w-])Disable-[A-Za-z]'
            '(?im)(?<![\w-])Invoke-Expression\b'
            '(?im)(?<![\w-])Invoke-WebRequest\b'
            '(?im)(?<![\w-])Invoke-RestMethod\b'
            '(?im)(?<![\w-])Start-MpScan\b'
            '(?im)(?<![\w-])Update-MpSignature\b'
            '(?im)\breg(\.exe)?\s+add\b'
            '(?im)\bnetsh\b[^\r\n]*\bset\b'
            '(?im)\bwinget(\.exe)?\s+(install|upgrade|uninstall)\b'
            '(?im)\bcurl\b'
            '(?im)\bwget\b'
        )
        foreach ($pattern in $forbidden) {
            $code | Should -Not -Match $pattern
        }
        @($kept | Where-Object { $_ -match 'Out-File' }).Count | Should -Be 1
        @($kept | Where-Object { $_ -match 'Start-Process' }).Count | Should -Be 2
        $code | Should -Not -Match '-NoNetwork:\[bool\]'
        $code | Should -Not -Match '-Redact:\[bool\]'
        $code | Should -Not -Match '@\(\$software\.Products\)'
        $code | Should -Not -Match '@\(\$winget\.Packages\)'
        $code | Should -Not -Match '@\(\$Value\.Keys\)'
    }

    It 'matches the published SHA256' {
        $sums = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\SHA256SUMS') -Raw
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $script:WinScript).Hash.ToLower()
        $sums | Should -Match $hash
        $readme = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\README.md') -Raw
        $readme | Should -Match $hash
    }
}

Describe 'PowerShell 5.1 list and banner binding' {
    It 'copies a Generic.List stored on an ordered dictionary without @()' {
        $list = New-Object System.Collections.Generic.List[object]
        $list.Add([ordered]@{ Name = 'Java 8 Update 421'; Version = '8.0.4210.10'; Publisher = 'Oracle'; SystemComponent = $false })
        $list.Add([ordered]@{ Name = 'TeamViewer'; Version = '15.58.4'; Publisher = 'TeamViewer'; SystemComponent = $false })
        $software = [ordered]@{ Products = $list }
        $packages = New-Object System.Collections.Generic.List[object]
        $packages.Add([ordered]@{ Name = 'Zoom'; Version = '6.2.3'; Id = 'Zoom.Zoom' })
        $winget = [ordered]@{ Packages = $packages }
        { foreach ($p in @($software.Products)) { } } | Should -Throw
        $installed = Get-FCSDictionaryList -Object $software -Name 'Products'
        $fromWinget = Get-FCSDictionaryList -Object $winget -Name 'Packages'
        $installed.Count | Should -Be 2
        $fromWinget.Count | Should -Be 1
        $fromWinget[0].Name | Should -Be 'Zoom'
        $flags = Get-FCSSoftwareFlags -Products $installed
        @($flags.Notable | ForEach-Object { $_.Key }) | Should -Contain 'Java'
        $assessment = [ordered]@{
            redacted = $false
            sample = $false
            noNetwork = $true
            saveNote = ''
            intake = [ordered]@{
                ClientName = 'Hale Family Workshop'
                ContactPerson = 'Jordan Hale'
                ContactInfo = '916-555-0142'
                DeviceLabel = 'PC-1'
                DeviceUser = 'Sam Rivera'
                Location = 'home'
                Concern = 'Browser popups'
                Technician = 'Nick Ulrich'
                GeneratedText = '2026-12-11 15:30'
            }
            findings = @('Java installed.')
            log = @([ordered]@{ Name = 'Installed software'; Status = 'ok'; Message = '' })
            software = [ordered]@{ Products = $installed; Winget = $winget }
            softwareFlags = $flags
        }
        $open = Export-FCSReportContent -Assessment $assessment -Redact:$false
        $shut = Export-FCSReportContent -Assessment $assessment -Redact:$true
        $open.Text | Should -Match 'Java 8 Update 421'
        $open.Json | Should -Match 'Java 8 Update 421'
        $shut.Text | Should -Match 'Device label: PC-1'
        $shut.Text | Should -Not -Match 'Hale Family'
        $shut.Json | Should -Match '"deviceLabel": "PC-1"'
        $shut.Json | Should -Not -Match 'Hale Family'
    }

    It 'prints the banner without a cast-in-argument-mode binding error' {
        $banner = Write-FCSBanner -NoNetwork $true -Redact $false *>&1 | Out-String
        $banner | Should -Match 'This script is read-only'
        $banner | Should -Not -Match 'Cannot convert value'
    }
}

Describe 'running the script' {
    It 'exits before checks when authorization is N and writes nothing' {
        $before = Test-Path (Join-Path (Split-Path $script:WinScript -Parent) 'Reports')
        $output = & pwsh -NoProfile -File $script:WinScript -NonInteractive -Authorized N *>&1 | Out-String
        $LASTEXITCODE | Should -Be 2
        $output | Should -Match 'This script is read-only'
        $output | Should -Match 'signed client authorization'
        $output | Should -Not -Match 'Cannot convert value'
        $output | Should -Not -Match 'Argument types do not match'
        $output | Should -Not -Match 'Step 1 of'
        $after = Test-Path (Join-Path (Split-Path $script:WinScript -Parent) 'Reports')
        $after | Should -Be $before
    }

    It 'does not write a report on a non-Windows host even when authorization is Y' {
        $onWindows = $false
        if ($PSVersionTable.PSVersion.Major -ge 6) { $onWindows = [bool]$IsWindows }
        if ($onWindows) { return }
        $output = & pwsh -NoProfile -File $script:WinScript -NonInteractive -Authorized Y -ClientName 'Hale Family' -ContactPerson 'Jordan Hale' -DeviceLabel 'PC-1' -DeviceUser 'Sam Rivera' -Location home -Concern 'popups' *>&1 | Out-String
        $LASTEXITCODE | Should -Be 2
        $output | Should -Match 'This script is for Windows'
        $output | Should -Not -Match 'Step 1 of'
        Test-Path (Join-Path (Split-Path $script:WinScript -Parent) 'Reports') | Should -Be $false
    }
}

Describe 'account verdicts' {
    It 'uses the same plain reasons for the verdict and the findings' {
        $asOf = [datetime]'2026-12-11T15:30:00'
        $accounts = @(
            [ordered]@{ name = 'Jordan'; enabled = $true; admin = $true; builtInAdministrator = $false; guest = $false; created = $null; lastLogon = '2026-12-11T09:00:00'; passwordNeverExpires = $false; passwordRequired = $true }
            [ordered]@{ name = 'OldAdmin'; enabled = $true; admin = $true; builtInAdministrator = $false; guest = $false; created = $null; lastLogon = '2026-07-21T09:00:00'; passwordNeverExpires = $false; passwordRequired = $true }
            [ordered]@{ name = 'NewUser'; enabled = $true; admin = $false; builtInAdministrator = $false; guest = $false; created = '2026-12-08T09:00:00'; lastLogon = '2026-12-10T09:00:00'; passwordNeverExpires = $false; passwordRequired = $true }
            [ordered]@{ name = 'Quiet'; enabled = $true; admin = $false; builtInAdministrator = $false; guest = $false; created = $null; lastLogon = '2026-12-11T08:00:00'; passwordNeverExpires = $false; passwordRequired = $true }
            [ordered]@{ name = 'Guest'; enabled = $true; admin = $false; builtInAdministrator = $false; guest = $true; created = $null; lastLogon = $null; passwordNeverExpires = $false; passwordRequired = $true }
            [ordered]@{ name = 'Administrator'; enabled = $true; admin = $true; builtInAdministrator = $true; guest = $false; created = $null; lastLogon = '2026-12-10T08:00:00'; passwordNeverExpires = $true; passwordRequired = $false }
        )
        $signIns = [ordered]@{
            successful = @([ordered]@{ account = 'Jordan'; sources = @([ordered]@{ logonType = 10; ip = '203.0.113.9'; workstation = 'OTHER-PC'; count = 1 }) })
            failed = @([ordered]@{ account = 'NewUser'; sources = @([ordered]@{ count = 12; day = '2026-12-09'; ip = '198.51.100.20'; workstation = 'OTHER-PC' }) })
            changes = @([ordered]@{ eventId = 4732; account = 'OldAdmin' })
        }
        $profiles = @([ordered]@{ path = 'C:\Users\TEMP.HALE-OFFICE'; accountName = $null; temporary = $true; orphan = $true })
        $lines = @(Get-FCSAccountFindings -Accounts $accounts -Profiles $profiles -SignIns $signIns -MainUser 'Jordan' -AsOf $asOf)
        ($accounts | Where-Object { $_.name -eq 'Quiet' }).verdict | Should -Be 'Looks normal'
        ($accounts | Where-Object { $_.name -eq 'Quiet' }).reasons.Count | Should -Be 0
        ($accounts | Where-Object { $_.name -eq 'OldAdmin' }).verdict | Should -Be 'Worth a look'
        ($accounts | Where-Object { $_.name -eq 'OldAdmin' }).reasons | Should -Contain 'Admin account other than the main user'
        ($accounts | Where-Object { $_.name -eq 'OldAdmin' }).reasons | Should -Contain 'Enabled but unused for 143 days'
        ($accounts | Where-Object { $_.name -eq 'OldAdmin' }).reasons | Should -Contain 'Added to Administrators'
        ($accounts | Where-Object { $_.name -eq 'NewUser' }).reasons | Should -Contain 'Created 3 days ago'
        ($accounts | Where-Object { $_.name -eq 'NewUser' }).reasons | Should -Contain '12 failed sign-ins on 2026-12-09'
        ($accounts | Where-Object { $_.name -eq 'Jordan' }).reasons | Should -Contain 'Remote Desktop sign-in from another computer'
        ($accounts | Where-Object { $_.name -eq 'Jordan' }).reasons | Should -Not -Contain 'Admin account other than the main user'
        ($accounts | Where-Object { $_.name -eq 'Guest' }).reasons | Should -Contain 'Guest account is enabled'
        ($accounts | Where-Object { $_.name -eq 'Administrator' }).reasons | Should -Contain 'Built-in Administrator account is enabled'
        ($accounts | Where-Object { $_.name -eq 'Administrator' }).reasons | Should -Contain 'Password never expires'
        ($accounts | Where-Object { $_.name -eq 'Administrator' }).reasons | Should -Contain 'Password is not required'
        ($lines -join "`n") | Should -Match 'OldAdmin: Enabled but unused for 143 days'
        ($lines -join "`n") | Should -Match 'temporary profile'
        ($lines -join "`n") | Should -Not -Match 'compromised|hacked'
    }
}

Describe 'password managers, backup, and end of life' {
    It 'detects Proton Pass 1.37.0 and does not treat JavaScript as Java' {
        $products = @(
            [ordered]@{ Name = 'Proton Pass'; Version = '1.37.0' }
            [ordered]@{ Name = 'JavaScript Extension Sample'; Version = '1.0.0' }
            [ordered]@{ Name = 'KeePassXC'; Version = '2.7.9' }
        )
        $hits = Get-FCSPasswordManagerHits -Products $products
        @($hits | ForEach-Object { $_.Name }) | Should -Contain 'Proton Pass'
        @($hits | ForEach-Object { $_.Name }) | Should -Contain 'KeePassXC'
        @($hits | ForEach-Object { $_.Name }) | Should -Not -Contain 'KeePass'
        $flags = Get-FCSSoftwareFlags -Products $products
        @($flags.Notable | ForEach-Object { $_.Key }) | Should -Not -Contain 'Java'
    }

    It 'groups end-of-life runtimes and leaves the 2015-2022 redistributable alone' {
        $products = @(
            [ordered]@{ Name = 'Microsoft Windows Desktop Runtime - 6.0.36'; Version = '6.0.36' }
            [ordered]@{ Name = 'Microsoft Windows Desktop Runtime - 8.0.11'; Version = '8.0.11' }
            [ordered]@{ Name = 'Microsoft .NET Runtime - 8.0.11'; Version = '8.0.11' }
            [ordered]@{ Name = 'Microsoft ASP.NET Core 8.0.11'; Version = '8.0.11' }
            [ordered]@{ Name = 'Microsoft .NET SDK 8.0.11'; Version = '8.0.11' }
            [ordered]@{ Name = 'Microsoft .NET Targeting Pack - 8.0.11'; Version = '8.0.11' }
            [ordered]@{ Name = 'Microsoft ASP.NET Core 8.0 Diagnostic Pack'; Version = '8.0.11' }
            [ordered]@{ Name = '.NET Host FX Resolver'; Version = '8.0.11' }
            [ordered]@{ Name = 'Microsoft Windows Desktop Runtime - 8.0.10'; Version = '8.0.10' }
            [ordered]@{ Name = 'Microsoft .NET Runtime - 9.0.0'; Version = '9.0.0' }
            [ordered]@{ Name = 'Microsoft Visual C++ 2010 x64 Redistributable'; Version = '10.0.40219' }
            [ordered]@{ Name = 'Microsoft Visual C++ 2015-2022 Redistributable'; Version = '14.40.33810' }
            [ordered]@{ Name = 'Python 3.10.11'; Version = '3.10.11' }
            [ordered]@{ Name = 'Microsoft .NET Framework 4.8'; Version = '4.8.0' }
        )
        $lines = @(Get-FCSEndOfLifeFindings $products)
        $text = $lines -join "`n"
        $text | Should -Match 'Out-of-support runtimes: '
        $text | Should -Match '\.NET 6'
        $text | Should -Match '\.NET 8'
        $text | Should -Match '\.NET 9'
        $text | Should -Not -Match '2026-05-12'
        $text | Should -Not -Match 'Framework 4.8'
        $text | Should -Match '2010'
        $text | Should -Match 'Python 3.10'
        $text | Should -Not -Match '2015-2022'
        $text | Should -Not -Match 'SDK'
        $text | Should -Not -Match 'Targeting Pack'
        $text | Should -Not -Match 'Diagnostic Pack'
        $text | Should -Not -Match 'FX Resolver'
        @($lines | Where-Object { $_ -match 'Out-of-support runtimes' }).Count | Should -Be 1
        $text | Should -Not -Match 'Desktop Runtime - 8'
    }

    It 'says no backup was evident when nothing was found' {
        $lines = @(Get-FCSBackupFindings ([ordered]@{
            FileHistory = 'off'
            OneDriveKfm = 'off'
            WindowsBackup = 'not found'
            ThirdParty = @()
            SystemRestore = [ordered]@{ CheckStatus = 'needs admin'; Count = $null }
        }))
        ($lines -join "`n") | Should -Match 'No backup was evident'
        ($lines -join "`n") | Should -Not -Match 'no restore points'
    }

    It 'says there are no restore points when the count is zero' {
        $lines = @(Get-FCSBackupFindings ([ordered]@{
            FileHistory = 'on'
            OneDriveKfm = 'off'
            WindowsBackup = 'not found'
            ThirdParty = @()
            SystemRestore = [ordered]@{ CheckStatus = 'ok'; Count = 0 }
        }))
        ($lines -join "`n") | Should -Be 'System Restore has no restore points.'
        Format-FCSRestoreLine ([ordered]@{ CheckStatus = 'ok'; Count = 0 }) | Should -Be 'System Restore: no restore points'
    }
}

Describe 'elevation' {
    It 'prompts only when the window is interactive and not already elevated' {
        Get-FCSElevationDecision -IsElevated $false -NonInteractive $false -NoElevate $false | Should -Be 'prompt'
        Get-FCSElevationDecision -IsElevated $true -NonInteractive $false -NoElevate $false | Should -Be 'continue'
        Get-FCSElevationDecision -IsElevated $false -NonInteractive $true -NoElevate $false | Should -Be 'relaunch'
        Get-FCSElevationDecision -IsElevated $false -NonInteractive $true -NoElevate $true | Should -Be 'continue'
        Get-FCSElevationDecision -IsElevated $false -NonInteractive $false -NoElevate $true | Should -Be 'continue'
    }

    It 'forwards bound parameters without a cast glued to the parameter name' {
        $bound = @{ ClientName = 'Hale Family'; Redact = [switch]$true; NoNetwork = $false }
        $line = Get-FCSRelaunchArguments -ScriptPath 'C:\Checks\Invoke-FCSAssessment.ps1' -Bound $bound
        $line | Should -Match '-NoProfile -ExecutionPolicy Bypass -File'
        $line | Should -Match 'Invoke-FCSAssessment.ps1'
        $line | Should -Match '-ClientName "Hale Family"'
        $line | Should -Match '-Redact'
        $line | Should -Match '-NoNetwork false'
        $line | Should -Not -Match '-NoNetwork:\$'
        $line | Should -Not -Match '-NoNetwork:\[bool\]'
    }

    It 'does not turn an unelevated TPM or Secure Boot into a missing-device finding' {
        $assessment = [ordered]@{
            secureBoot = [ordered]@{ CheckStatus = 'needs admin'; Enabled = $null }
            tpm = [ordered]@{ CheckStatus = 'needs admin'; Present = $null; Ready = $null }
        }
        $lines = @(Get-FCSFindings $assessment)
        ($lines -join "`n") | Should -Not -Match 'TPM is missing'
        ($lines -join "`n") | Should -Not -Match 'Secure Boot is off'
    }

    It 'treats access-was-denied and proper-privileges as needs admin' {
        (Test-FCSNeedsAdminMessage 'Unable to set proper privileges. Access was denied.') | Should -Be $true
    }
}

Describe 'names, firewall list, and preserved account names' {
    It 'tidies stray capitals and leaves labels and email alone' {
        Format-FCSPersonName 'NIck' | Should -Be 'Nick'
        Format-FCSPersonName 'ALl' | Should -Be 'All'
        Format-FCSPersonName 'PC-1' | Should -Be 'PC-1'
        Format-FCSPersonName 'sam@example.com' | Should -Be 'sam@example.com'
    }

    It 'prints firewall profiles from a Generic.List' {
        $profiles = New-Object System.Collections.Generic.List[object]
        $profiles.Add([ordered]@{ Name = 'Public'; Enabled = $true })
        Get-FCSFirewallConsole -Profiles $profiles | Should -Be 'Public on'
    }

    It 'keeps an account name and redacts the sign-in workstation' {
        $map = New-FCSRedactionMap -ComputerName 'HALE-OFFICE' -PreserveNames @('Jordan') -WorkstationNames @('OTHER-PC') -IpAddresses @('203.0.113.9')
        $out = Invoke-FCSRedact -Text 'Jordan on OTHER-PC from 203.0.113.9 path C:\Users\Jordan' -Map $map -DeviceLabel 'PC-1'
        $out | Should -Match 'Jordan'
        $out | Should -Match 'C:\\Users\\Jordan'
        $out | Should -Not -Match 'OTHER-PC'
        $out | Should -Match 'WORKSTATION1'
        $out | Should -Not -Match '203.0.113.9'
    }
}

Describe 'real PC fixes' {
    It 'matches administrators by SID when the group name is not the local name' {
        $nick = 'S-1-5-21-1-2-3-1001'
        $adminSid = 'S-1-5-21-1-2-3-500'
        $accounts = @(
            [ordered]@{ name = 'nickm'; sid = $nick; enabled = $true; rid = 1001; admin = $false; accountKind = 'microsoft'; passwordNeverExpires = $true; lastLogon = $null; guest = $false; builtInAdministrator = $false }
            [ordered]@{ name = 'Administrator'; sid = $adminSid; enabled = $true; rid = 500; admin = $false; accountKind = 'local'; passwordNeverExpires = $true; lastLogon = '2026-12-10T08:00:00'; guest = $false; builtInAdministrator = $true }
        )
        $members = @(
            [ordered]@{ Name = 'MicrosoftAccount\nickm@outlook.com'; Sid = $nick; Class = 'User' }
            [ordered]@{ Name = 'NICKSLAPTOP\Administrator'; Sid = $adminSid; Class = 'User' }
        )
        Resolve-FCSAdminAccounts -Accounts $accounts -Members $members
        Add-FCSMemberAccountDetails -Members $members -Accounts $accounts
        $accounts[0].admin | Should -Be $true
        $accounts[1].admin | Should -Be $true
        $members[0].Enabled | Should -Be $true
        $members[0].Rid | Should -Be 1001
        $members[1].Rid | Should -Be 500
        $asOf = [datetime]'2026-12-11T15:30:00'
        $profiles = @([ordered]@{ path = 'C:\Users\nickm'; sid = $nick; accountName = 'nickm'; lastUseTime = '2026-12-11T15:00:00'; loaded = $true; special = $false; orphan = $false; temporary = $false })
        $signIns = [ordered]@{ readable = $true; successful = @([ordered]@{ account = 'someone-else'; sid = $nick; last = '2026-12-11T14:00:00'; sources = @() }); failed = @(); changes = @() }
        $lines = @(Get-FCSAccountFindings -Accounts $accounts -Profiles $profiles -SignIns $signIns -MainUser 'nickm' -AsOf $asOf)
        $text = $lines -join "`n"
        $text | Should -Match 'nickm: Signed-in user is a local administrator'
        $text | Should -Not -Match 'nickm: Enabled but never used'
        $text | Should -Not -Match 'nickm: Password never expires'
        $accounts[0].lastLogon | Should -Be '2026-12-11T15:30:00'
        $text | Should -Match 'Administrator: Built-in Administrator account is enabled'
        $text | Should -Match 'Administrator: Password never expires'
    }

    It 'does not call the signed-in user unused when LastLogon is null' {
        $accounts = @([ordered]@{ name = 'nickm'; sid = 'S-1-5-21-9'; enabled = $true; admin = $false; accountKind = 'microsoft'; lastLogon = $null; passwordNeverExpires = $true; guest = $false; builtInAdministrator = $false })
        $lines = @(Get-FCSAccountFindings -Accounts $accounts -Profiles @() -SignIns $null -MainUser 'nickm' -AsOf ([datetime]'2026-12-11T15:30:00'))
        ($lines -join "`n") | Should -Not -Match 'never used'
        $accounts[0].lastLogon | Should -Be '2026-12-11T15:30:00'
    }

    It 'skips service profiles and flags a task for a removed account' {
        Test-FCSSkipProfile -Path 'C:\WINDOWS\ServiceProfiles\MSSQLSERVER' -Sid 'S-1-5-80-123' -Special $false | Should -Be $true
        Test-FCSSkipProfile -Path 'C:\Users\Darrin DeYoung' -Sid 'S-1-5-21-1-2-3-1002' -Special $false | Should -Be $false
        Test-FCSSkipProfile -Path 'C:\Users\nickm' -Sid 'S-1-5-18' -Special $false | Should -Be $true
        $tasks = @([ordered]@{ Name = 'OneDrive Startup Task-S-1-5-21-1-2-3-1002'; Command = 'C:\Users\Darrin DeYoung\AppData\OneDrive.exe'; Sid = 'S-1-5-21-1-2-3-1002' })
        $known = @{ 'S-1-5-21-1-2-3-1001' = $true }
        $lines = @(Get-FCSRemovedAccountTaskFindings -Tasks $tasks -AccountSids $known)
        ($lines -join "`n") | Should -Match 'removed account'
        $known['S-1-5-21-1-2-3-1002'] = $true
        @(Get-FCSRemovedAccountTaskFindings -Tasks $tasks -AccountSids $known).Count | Should -Be 0
    }

    It 'prints sign-in history, including an empty window' {
        $empty = @(Format-FCSSignInLines -SignIns ([ordered]@{ readable = $true; successful = @(); failed = @(); changes = @() }) -Note '')
        ($empty -join "`n") | Should -Be 'Sign-in history: none in last 30 days.'
        $rows = @(Format-FCSSignInLines -SignIns ([ordered]@{
            readable = $true
            successful = @([ordered]@{ account = 'nickm'; count = 2; first = '2026-12-01T09:00:00'; last = '2026-12-11T09:00:00'; logonTypes = @(2); sources = @() })
            failed = @()
            changes = @()
        }) -Note '')
        ($rows -join "`n") | Should -Match 'nickm: 2 successful'
    }

    It 'treats firewall NotConfigured as Block and keeps Chrome out of findings' {
        Convert-FCSInboundAction 'NotConfigured' | Should -Be 'Block (default)'
        Convert-FCSInboundAction 0 | Should -Be 'Block (default)'
        Convert-FCSInboundAction 'Allow' | Should -Be 'Allow'
        $parsed = Get-FCSNetLocalGroupMembers -Text "Alias name     Administrators`r`n-------------------------------------------------------------------------------`r`nnickm`r`nThe command completed successfully.`r`n"
        @($parsed | ForEach-Object { $_.Name }) | Should -Be @('nickm')
        $findings = @(Get-FCSFindings ([ordered]@{
            softwareFlags = @{ Notable = @(
                @{ Label = 'Google Chrome installed'; Name = 'Google Chrome'; Version = '131' }
                @{ Label = 'Microsoft Edge installed'; Name = 'Microsoft Edge'; Version = '131' }
                @{ Label = 'Zoom installed'; Name = 'Zoom'; Version = '6' }
                @{ Label = 'Java installed'; Name = 'Java 8'; Version = '8' }
            ) }
        }))
        $text = $findings -join "`n"
        $text | Should -Match 'Java installed'
        $text | Should -Not -Match 'Google Chrome'
        $text | Should -Not -Match 'Microsoft Edge'
        $text | Should -Not -Match 'Zoom installed'
    }
}

Describe 'device history, task review, and wallets' {
    It 'finds an earlier computer and user from a task principal' {
        $clues = Get-FCSHistoryClues -Text 'At log on of DESKTOP-RGNHQSD\Darrin DeYoung' -Source 'scheduled task'
        $more = Get-FCSHistoryClues -Text 'The name changed from OLD-PC to NICKSLAPTOP.' -Source 'System log 6011'
        $all = New-Object System.Collections.Generic.List[object]
        foreach ($clue in $clues) { $all.Add($clue) }
        foreach ($clue in $more) { $all.Add($clue) }
        $history = Merge-FCSDeviceHistory -Clues $all -CurrentComputer 'NICKSLAPTOP' -CurrentUsers @('nickm') -InstallDate '2024-01-01' -EarlierDates @('2023-11-02')
        @($history.earlierComputers | ForEach-Object { $_.name }) | Should -Contain 'DESKTOP-RGNHQSD'
        @($history.earlierUsers | ForEach-Object { $_.name }) | Should -Contain 'Darrin DeYoung'
        @(Get-FCSDeviceHistoryFindings $history) | Should -Contain 'This PC was set up before under another name/account; confirm with the client.'
        $dates = Get-FCSSourceOsDates -KeyNames @('Source OS (Updated on 2025-04-26)')
        $dates.Contains('2025-04-26') | Should -Be $true
    }

    It 'keeps a signed vendor updater and flags a removed-account task' {
        $sids = @{ 'S-1-5-21-1-1001' = $true }
        $good = Get-FCSTaskVerdict -Task ([ordered]@{
            name = 'GoogleUpdateTaskMachine'
            runAs = 'SYSTEM'
            sid = 'S-1-5-18'
            exe = 'C:\Program Files\Google\Update\GoogleUpdate.exe'
            exists = $true
            signatureStatus = 'Valid'
            signer = 'CN=Google LLC'
        }) -AccountSids $sids
        $good.verdict | Should -Be 'Looks normal'
        $good.label | Should -Be 'updater - keep'
        $bad = Get-FCSTaskVerdict -Task ([ordered]@{
            name = 'A1B2C3D4-E5F6-7890-ABCD-EF1234567890'
            runAs = 'DESKTOP-RGNHQSD\Darrin DeYoung'
            sid = 'S-1-5-21-9-1002'
            exe = 'C:\Users\Darrin DeYoung\AppData\Roaming\clipper.exe'
            arguments = ''
            exists = $false
            signatureStatus = ''
            signer = ''
        }) -AccountSids $sids
        $bad.verdict | Should -Be 'Worth a look'
        $bad.reasons | Should -Contain 'Task name is only a GUID or random'
        $bad.reasons | Should -Contain 'Target program is missing'
        $bad.reasons | Should -Contain 'Task is for an account that is not on this PC'
        $bad.reasons | Should -Contain 'Clipboard-related name or command running from a user-writable path'
        $encoded = Get-FCSTaskVerdict -Task ([ordered]@{
            name = 'Quiet task'
            exe = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
            arguments = '-enc AAA'
            exists = $true
            signatureStatus = 'Valid'
            signer = 'CN=Microsoft Corporation'
        }) -AccountSids $sids
        $encoded.verdict | Should -Be 'Worth a look'
        $encoded.reasons | Should -Contain 'Runs a script host with encoded or download-style arguments'
    }

    It 'matches wallet secret names and does not open them' {
        Test-FCSWalletSecretName 'wallet.dat' | Should -Be $true
        Test-FCSWalletSecretName 'my seed phrase.txt' | Should -Be $true
        Test-FCSWalletSecretName 'UTC--2024-01-01' | Should -Be $true
        Test-FCSWalletSecretName 'notes.txt' | Should -Be $false
        $hits = Get-FCSWalletAppHits -Products @([ordered]@{ Name = 'Exodus'; Version = '25.1.0' })
        $hits[0].name | Should -Be 'Exodus'
        $lines = @(Get-FCSWalletFindings ([ordered]@{ secretFileCount = 1 }))
        $lines[0] | Should -Match 'Possible wallet secret stored as a plain file'
        $lines[0] | Should -Not -Match 'wallet.dat'
    }
}

Describe 'security settings, extensions, and malware scan' {
    It 'puts only the short list of hardening problems into findings' {
        $items = Get-FCSHardeningItems -Values @{
            EnableLUA = 0
            Tamper = $false
            RunAsPPL = $false
            Smb1 = $true
            Sip = $false
            Gatekeeper = $true
        }
        ($items | Where-Object { $_.id -eq 'uac' }).status | Should -Be 'Worth a look'
        ($items | Where-Object { $_.id -eq 'defender-tamper' }).status | Should -Be 'Worth a look'
        ($items | Where-Object { $_.id -eq 'smb1' }).status | Should -Be 'Worth a look'
        @($items | Where-Object { $_.id -eq 'sip' -or $_.id -eq 'gatekeeper' }).Count | Should -Be 0
        $lines = @(Get-FCSHardeningFindings $items)
        $text = $lines -join "`n"
        $text | Should -Match 'User Account Control is off'
        $text | Should -Match 'tamper protection is off'
        $text | Should -Match 'RunAsPPL'
        $text | Should -Not -Match 'System Integrity Protection'
        $text | Should -Not -Match 'SMBv1'
        $text | Should -Not -Match 'Gatekeeper'
    }

    It 'rates a debugger extension high and a store extension low' {
        $high = Get-FCSExtensionRisk -Permissions @('debugger') -HostPermissions @() -FromStore $true -InstallType 'normal' -DeveloperMode $false -UnknownPolicy $false
        $high.risk | Should -Be 'High'
        $low = Get-FCSExtensionRisk -Permissions @('storage') -HostPermissions @() -FromStore $true -InstallType 'normal' -DeveloperMode $false -UnknownPolicy $false
        $low.risk | Should -Be 'Low'
        $wallet = Test-FCSWalletExtensionId 'nkbihfbeogaeaoehlefnkodbefgpgknn'
        $wallet | Should -Be $true
        $rows = @(
            [ordered]@{ risk = 'High' }
            [ordered]@{ risk = 'Worth a look' }
            [ordered]@{ risk = 'Low' }
        )
        @(Get-FCSExtensionFindings $rows) | Should -Be 'Browser extensions: 1 high, 1 worth a look.'
    }

    It 'builds a read-only Loki command and skips a missing scanner' {
        $args = Get-FCSLokiArguments -Folder 'C:\Users\Jordan\Downloads' -LogPath 'C:\Reports\loki.log' -JsonlPath 'C:\Reports\loki.jsonl'
        $args | Should -Match '--no-tui'
        $args | Should -Match '--no-procs'
        $args | Should -Match '--no-html'
        $args | Should -Not -Match 'update'
        $skipped = Get-FCSMalwareScanSkipped -Requested $true -Reason 'Scanner not found on USB, skipped'
        $skipped.ran | Should -Be $false
        $skipped.error | Should -Be 'Scanner not found on USB, skipped'
        $hits = ConvertFrom-FCSLokiJsonl -Text '{"path":"C:\\Users\\Jordan\\Downloads\\a.exe","rule":"Demo_Rule","score":80,"level":"ALERT"}'
        $hits[0].rule | Should -Be 'Demo_Rule'
        $hits[0].score | Should -Be 80
        Resolve-FCSLokiTool -ToolsRoot 'C:\missing-tools' | Should -Be $null
    }
}

Describe 'regressions from the Windows 11 Home 26H2 run' {
    It 'does not assign the read-only HOME variable' {
        $raw = Get-Content -LiteralPath $script:WinScript -Raw
        $code = [regex]::Replace($raw, '(?s)<#.*?#>', '')
        $code | Should -Not -Match '(?m)^\s*\$home\s*='
        $code | Should -Not -Match '(?m)^\s*\$HOME\s*='
    }

    It 'says a failed wallet check could not be checked' {
        $text = @(Format-FCSExtraReportSections -Assessment ([ordered]@{
            cryptoWallets = [ordered]@{ CheckStatus = 'error'; CheckMessage = 'Cannot overwrite variable HOME' }
        })) -join "`n"
        $text | Should -Match 'Could not be checked \(error\)'
        $text | Should -Not -Match 'Wallet apps: none found'
    }

    It 'resolves quoted paths, arguments, and environment variables before calling a task missing' {
        $seen = @{
            'C:\Program Files (x86)\BraveSoftware\Update\BraveUpdate.exe' = $true
            'C:\Program Files\Common Files\Microsoft Shared\ClickToRun\OfficeC2RClient.exe' = $true
            'C:\Windows\System32\rundll32.exe' = $true
        }
        $exists = { param($Path) return [bool]$seen.ContainsKey($Path) }
        $quoted = Resolve-FCSTaskProgram -Execute '"C:\Program Files (x86)\BraveSoftware\Update\BraveUpdate.exe" /c' -Arguments '' -ComHandler $false -PathExists $exists
        $quoted.exists | Should -Be $true
        $quoted.exe | Should -Be 'C:\Program Files (x86)\BraveSoftware\Update\BraveUpdate.exe'
        $env:CommonProgramFiles = 'C:\Program Files (x86)\Common Files'
        $office = Resolve-FCSTaskProgram -Execute '%CommonProgramFiles%\Microsoft Shared\ClickToRun\OfficeC2RClient.exe' -Arguments '' -ComHandler $false -PathExists $exists
        $office.exists | Should -Be $true
        $com = Resolve-FCSTaskProgram -Execute '' -Arguments '' -ComHandler $true -PathExists $exists
        $com.exists | Should -Be $true
        $com.comHandler | Should -Be $true
        $bare = Resolve-FCSTaskProgram -Execute 'rundll32.exe' -Arguments '' -ComHandler $false -PathExists $exists
        $bare.exists | Should -Be $true
        $missing = Resolve-FCSTaskProgram -Execute 'C:\no-such\missing.exe' -Arguments '' -ComHandler $false -PathExists $exists
        $missing.exists | Should -Be $false
    }

    It 'keeps the signed-in user by SID and by name' {
        $sids = @{ 'S-1-5-21-1-1004' = $true }
        $names = @{ 'nickm' = $true }
        $bySid = Test-FCSRemovedRunAs -Sid 'S-1-5-21-1-1004' -RunAs '' -AccountSids $sids -AccountNames $names
        $bySid | Should -Be $false
        $byName = Test-FCSRemovedRunAs -Sid '' -RunAs 'nickm' -AccountSids $sids -AccountNames $names
        $byName | Should -Be $false
        $byDomain = Test-FCSRemovedRunAs -Sid '' -RunAs 'NICKSLAPTOP\nickm' -AccountSids $sids -AccountNames $names
        $byDomain | Should -Be $false
        $blank = Test-FCSRemovedRunAs -Sid '' -RunAs '' -AccountSids $sids -AccountNames $names
        $blank | Should -Be $false
        $gone = Test-FCSRemovedRunAs -Sid 'S-1-5-21-9-1002' -RunAs 'olduser' -AccountSids $sids -AccountNames $names
        $gone | Should -Be $true
    }

    It 'drops NT AUTHORITY and the current user from device history' {
        $clues = Get-FCSHistoryClues -Text 'NT AUTHORITY\SYSTEM and NICKSLAPTOP\nickm and OLDPC\olduser' -Source 'scheduled task'
        $history = Merge-FCSDeviceHistory -Clues $clues -CurrentComputer 'NICKSLAPTOP' -CurrentUsers @('nickm') -InstallDate $null -EarlierDates @()
        @($history.earlierComputers | ForEach-Object { $_.name }) | Should -Not -Contain 'AUTHORITY'
        @($history.earlierComputers | ForEach-Object { $_.name }) | Should -Not -Contain 'NT AUTHORITY'
        @($history.earlierComputers | ForEach-Object { $_.name }) | Should -Not -Contain 'NICKSLAPTOP'
        @($history.earlierUsers | ForEach-Object { $_.name }) | Should -Not -Contain 'nickm'
        @($history.earlierUsers | ForEach-Object { $_.name }) | Should -Contain 'olduser'
    }

    It 'accepts Default and Profile folders and skips Guest' {
        Test-FCSBrowserProfileName 'Default' | Should -Be $true
        Test-FCSBrowserProfileName 'Profile 1' | Should -Be $true
        Test-FCSBrowserProfileName 'Guest Profile' | Should -Be $false
        Test-FCSBrowserProfileName 'System Profile' | Should -Be $false
    }

    It 'uses the Windows default when a security setting is simply not set' {
        $items = Get-FCSHardeningItems -Values @{}
        ($items | Where-Object { $_.id -eq 'ps-scriptblock' }).value | Should -Be 'Not set (Windows default: off)'
        ($items | Where-Object { $_.id -eq 'ps-scriptblock' }).status | Should -Be 'Worth a look'
        ($items | Where-Object { $_.id -eq 'smartscreen' }).value | Should -Be 'Not set (Windows default: on)'
        ($items | Where-Object { $_.id -eq 'smartscreen' }).status | Should -Be 'Good'
        ($items | Where-Object { $_.id -eq 'guest' }).status | Should -Be 'Good'
        $failed = Get-FCSHardeningItems -Values @{ GuestReadError = $true }
        ($failed | Where-Object { $_.id -eq 'guest' }).status | Should -Be 'Unknown'
        @($items | Where-Object { $_.id -eq 'sip' }).Count | Should -Be 0
    }

    It 'treats an inactivity limit or a display timeout as a configured screen lock' {
        Test-FCSScreenLockConfigured -IdleSeconds 600 -SaverSecure $false -TimeoutSeconds 0 -DisplayOffMinutes $null | Should -Be $true
        Test-FCSScreenLockConfigured -IdleSeconds $null -SaverSecure $false -TimeoutSeconds 0 -DisplayOffMinutes 5 | Should -Be $true
        Test-FCSScreenLockConfigured -IdleSeconds $null -SaverSecure $false -TimeoutSeconds 0 -DisplayOffMinutes $null | Should -Be $false
    }

    It 'puts end-of-life and task issues on one findings line each' {
        $products = @(
            [ordered]@{ Name = 'Microsoft Windows Desktop Runtime - 6.0.36'; Version = '6.0.36' }
            [ordered]@{ Name = 'Microsoft Visual C++ 2008 Redistributable'; Version = '9.0' }
        )
        $eol = @(Get-FCSEndOfLifeFindings $products)
        $eol.Count | Should -Be 1
        $eol[0] | Should -Match 'Out-of-support runtimes:'
        $tasks = @(
            [ordered]@{ name = 'One'; verdict = 'Worth a look'; reasons = @('Target program is missing') }
            [ordered]@{ name = 'Two'; verdict = 'Worth a look'; reasons = @('Task is for an account that is not on this PC') }
            [ordered]@{ name = 'Three'; verdict = 'Looks normal'; reasons = @() }
        )
        $lines = @(Get-FCSTaskReviewFindings $tasks)
        $lines.Count | Should -Be 1
        $lines[0] | Should -Match 'Scheduled tasks worth a look: 2'
    }

    It 'treats a valid signature from any publisher as normal and formats task times' {
        $hp = Get-FCSTaskVerdict -Task ([ordered]@{
            name = 'HPPrinterHealthMonitor'
            runAs = 'SYSTEM'
            sid = 'S-1-5-18'
            exe = 'C:\Program Files\HP\HPPrinterHealthMonitor.exe'
            exists = $true
            signatureStatus = 'Valid'
            signer = 'CN=HP Inc.'
        }) -AccountSids @{} -AccountNames @{}
        $hp.verdict | Should -Be 'Looks normal'
        $hp.reasons | Should -Not -Contain 'Signer is not a well-known vendor'
        Format-FCSTaskLastRun '1999-11-30T00:00:00' | Should -Be 'never'
        Format-FCSTaskResult 0x80070002 | Should -Match 'file not found'
        Format-FCSTaskResult 0x41303 | Should -Match 'never run'
        Format-FCSTaskResult 0x41325 | Should -Match 'queued'
    }

    It 'fills an administrator enabled flag from the matching account name' {
        $members = New-Object System.Collections.Generic.List[object]
        $members.Add([ordered]@{ Name = 'MicrosoftAccount\nickm@outlook.com'; Sid = ''; Class = 'User'; Enabled = $null; Rid = $null })
        $accounts = @(
            [ordered]@{ name = 'nickm'; sid = 'S-1-5-21-1-1004'; enabled = $true; rid = 1004 }
        )
        Add-FCSMemberAccountDetails -Members $members -Accounts $accounts
        $members[0].Enabled | Should -Be $true
        $members[0].Rid | Should -Be 1004
    }

    It 'relaunches 32-bit PowerShell on 64-bit Windows and stops a second blank answer' {
        Test-FCSNeeds64BitRelaunch -RunningOnWindows $true -Is64BitOperatingSystem $true -Is64BitProcess $false | Should -Be $true
        Test-FCSNeeds64BitRelaunch -RunningOnWindows $true -Is64BitOperatingSystem $true -Is64BitProcess $true | Should -Be $false
        Test-FCSNeeds64BitRelaunch -RunningOnWindows $false -Is64BitOperatingSystem $false -Is64BitProcess $false | Should -Be $false
        $script:FCSInputQueue = New-Object System.Collections.Generic.List[string]
        $script:FCSInputQueue.Add('')
        $script:FCSInputQueue.Add('')
        $script:FCSInputQueue.Add('')
        $stopped = Resolve-FCSIntake -NonInteractive:$false -Authorized 'Y' -ClientName 'Hale Family Workshop' -ContactPerson 'Jordan Hale' -DeviceLabel 'PC-1' -DeviceUser 'Sam Rivera' -Concern 'popups'
        $stopped.Ok | Should -Be $false
        $stopped.Message | Should -Be 'Stopped, no report written.'
        $script:FCSInputQueue = New-Object System.Collections.Generic.List[string]
        $script:FCSInputQueue.Add('')
        $script:FCSInputQueue.Add('hom')
        $script:FCSInputQueue.Add('home')
        $script:FCSInputQueue.Add('')
        $retried = Resolve-FCSIntake -NonInteractive:$false -Authorized 'Y' -ClientName 'Hale Family Workshop' -ContactPerson 'Jordan Hale' -DeviceLabel 'PC-1' -DeviceUser 'Sam Rivera' -Concern 'popups'
        $retried.Ok | Should -Be $true
        $retried.Intake.Location | Should -Be 'home'
    }

    It 'uses the interactive user instead of the elevated account' {
        $choice = Resolve-FCSSignedInChoice -ComputerSystemUser 'NICKSLAPTOP\nickm' -ExplorerOwner 'NICKSLAPTOP\nickm' -QuserName 'nickm' -ElevatedUser 'NickAdmin'
        $choice.SignedInUser | Should -Be 'nickm'
        $choice.ElevatedAs | Should -Be 'NickAdmin'
        $path = Resolve-FCSProfilePath -SignedInUser 'nickm' -ProfileImagePath 'C:\Users\nickm' -ElevatedProfile 'C:\Users\NickAdmin'
        $path | Should -Be 'C:\Users\nickm'
        $q = Get-FCSQuserName -Text "USERNAME              SESSIONNAME`n nickm                 console"
        $q | Should -Be 'nickm'
    }

    It 'quotes a path with spaces and forwards the report folder' {
        $bound = Get-FCSForwardedParameters -Intake ([ordered]@{
            ClientName = 'Hale'
            ContactPerson = 'Jordan'
            ContactInfo = ''
            DeviceLabel = 'PC-1'
            DeviceUser = 'Sam'
            Location = 'home'
            Concern = 'popups'
            Technician = 'Nick Ulrich'
        }) -Bound @{} -ReportRoot 'D:\Folsom Cyber Shield\Windows'
        $line = Get-FCSRelaunchArguments -ScriptPath 'D:\Folsom Cyber Shield\Windows\Invoke-FCSAssessment.ps1' -Bound $bound
        $line | Should -Match '"D:\\Folsom Cyber Shield\\Windows\\Invoke-FCSAssessment.ps1"'
        $line | Should -Match '"D:\\Folsom Cyber Shield\\Windows"'
        $line | Should -Match '-ReportRoot'
        $line | Should -Match '-Authorized'
    }
}

Describe 'powershell -File parameter binding' {
    It 'turns the accepted words into a real bool and ignores junk' {
        Convert-FCSFileBool $true $true | Should -Be $true
        Convert-FCSFileBool $false $true | Should -Be $false
        Convert-FCSFileBool 'true' $true | Should -Be $true
        Convert-FCSFileBool 'false' $true | Should -Be $false
        Convert-FCSFileBool '$true' $true | Should -Be $true
        Convert-FCSFileBool '$false' $true | Should -Be $false
        Convert-FCSFileBool '1' $false | Should -Be $true
        Convert-FCSFileBool '0' $true | Should -Be $false
        Convert-FCSFileBool 'maybe' $true | Should -Be $true
    }

    It 'binds a relaunch line through pwsh -File when the path has spaces' {
        $folder = Join-Path ([System.IO.Path]::GetTempPath()) 'Folsom Cyber Shield'
        New-Item -ItemType Directory -Force -Path $folder | Out-Null
        $copy = Join-Path $folder 'Invoke-FCSAssessment.ps1'
        Copy-Item -LiteralPath $script:WinScript -Destination $copy -Force
        $bound = @{
            ParameterCheck = [switch]$true
            ClientName = 'Hale Family'
            NoNetwork = $false
            ReportRoot = 'D:\Folsom Cyber Shield\Windows'
            Authorized = 'Y'
            DeviceLabel = 'PC-1'
        }
        $line = Get-FCSRelaunchArguments -ScriptPath $copy -Bound $bound
        $line | Should -Not -Match ':\$true'
        $line | Should -Not -Match ':\$false'
        $line | Should -Match '-NoNetwork false'
        $line | Should -Match '"D:\\Folsom Cyber Shield\\Windows"'
        $hosts = @()
        foreach ($name in @('pwsh', 'powershell')) {
            $cmd = Get-Command $name -ErrorAction SilentlyContinue
            if ($cmd) { $hosts += $cmd.Source }
        }
        $hosts.Count | Should -BeGreaterThan 0
        $words = New-Object System.Collections.Generic.List[string]
        $current = New-Object System.Text.StringBuilder
        $quoted = $false
        for ($i = 0; $i -lt $line.Length; $i++) {
            $ch = $line[$i]
            if ($ch -eq '"') {
                if ($quoted -and ($i + 1) -lt $line.Length -and $line[$i + 1] -eq '"') {
                    [void]$current.Append('"')
                    $i++
                } else { $quoted = -not $quoted }
                continue
            }
            if ($ch -eq ' ' -and -not $quoted) {
                if ($current.Length -gt 0) { $words.Add($current.ToString()); [void]$current.Clear() }
                continue
            }
            [void]$current.Append($ch)
        }
        if ($current.Length -gt 0) { $words.Add($current.ToString()) }
        foreach ($hostExe in $hosts) {
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $hostExe
            $psi.UseShellExecute = $false
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true
            foreach ($word in $words) { [void]$psi.ArgumentList.Add($word) }
            $proc = [System.Diagnostics.Process]::Start($psi)
            $stdout = $proc.StandardOutput.ReadToEnd()
            $stderr = $proc.StandardError.ReadToEnd()
            $proc.WaitForExit()
            $combined = $stdout + "`n" + $stderr
            $proc.ExitCode | Should -Be 0
            $combined | Should -Match 'PARAMCHECK NoNetwork=false'
            $combined | Should -Match 'PARAMCHECK ReportRoot=D:\\Folsom Cyber Shield\\Windows'
            $combined | Should -Match 'PARAMCHECK ClientName=Hale Family'
            $combined | Should -Not -Match 'ParameterArgumentTransformationError'
            $combined | Should -Not -Match 'Cannot convert value'
        }
        $direct = New-Object System.Diagnostics.ProcessStartInfo
        $direct.FileName = $hosts[0]
        $direct.UseShellExecute = $false
        $direct.RedirectStandardOutput = $true
        $direct.RedirectStandardError = $true
        foreach ($arg in @(
            '-NoProfile', '-File', $copy, '-ParameterCheck', '-NoNetwork:$true',
            '-ReportRoot', 'D:\Folsom Cyber Shield\Windows'
        )) { [void]$direct.ArgumentList.Add($arg) }
        $again = [System.Diagnostics.Process]::Start($direct)
        $out2 = $again.StandardOutput.ReadToEnd()
        $err2 = $again.StandardError.ReadToEnd()
        $again.WaitForExit()
        $again.ExitCode | Should -Be 0
        ($out2 + $err2) | Should -Match 'PARAMCHECK NoNetwork=true'
        foreach ($word in @('false', '$false', '0', 'true', '$true', '1')) {
            $one = New-Object System.Diagnostics.ProcessStartInfo
            $one.FileName = $hosts[0]
            $one.UseShellExecute = $false
            $one.RedirectStandardOutput = $true
            $one.RedirectStandardError = $true
            foreach ($arg in @('-NoProfile', '-File', $copy, '-ParameterCheck', '-NoNetwork', $word)) {
                [void]$one.ArgumentList.Add($arg)
            }
            $run = [System.Diagnostics.Process]::Start($one)
            $text = $run.StandardOutput.ReadToEnd() + $run.StandardError.ReadToEnd()
            $run.WaitForExit()
            $run.ExitCode | Should -Be 0
            $expect = 'false'
            if ($word -match 'true|1') { $expect = 'true' }
            $text | Should -Match ('PARAMCHECK NoNetwork=' + $expect)
        }
        $allow = New-Object System.Diagnostics.ProcessStartInfo
        $allow.FileName = $hosts[0]
        $allow.UseShellExecute = $false
        $allow.RedirectStandardOutput = $true
        $allow.RedirectStandardError = $true
        foreach ($arg in @('-NoProfile', '-File', $copy, '-ParameterCheck', '-AllowNetwork', '-NoNetwork', 'true')) {
            [void]$allow.ArgumentList.Add($arg)
        }
        $allowed = [System.Diagnostics.Process]::Start($allow)
        $allowText = $allowed.StandardOutput.ReadToEnd()
        $allowed.WaitForExit()
        $allowed.ExitCode | Should -Be 0
        $allowText | Should -Match 'PARAMCHECK NoNetwork=false'
        Remove-Item -LiteralPath $copy -Force
    }
}
