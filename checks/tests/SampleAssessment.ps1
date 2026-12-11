# Fake intake and check results used to render the sample reports.
# Dot-source Invoke-FCSAssessment.ps1 first.

function Get-FCSSampleAssessment {
    $when = [datetime]'2026-12-11T15:30:00'
    $support = Get-FCSWindowsSupportStatus -Caption 'Microsoft Windows 11 Pro' -DisplayVersion '23H2' -Build '22631.6199' -EditionId 'Professional' -AsOf $when
    $products = @(
        [ordered]@{ Name = 'Java 8 Update 421'; Version = '8.0.4210.10'; Publisher = 'Oracle'; InstallDate = '2024-06-02'; SystemComponent = $false }
        [ordered]@{ Name = 'Adobe Acrobat Reader'; Version = '24.002.20857'; Publisher = 'Adobe'; InstallDate = '2024-08-11'; SystemComponent = $false }
        [ordered]@{ Name = 'Google Chrome'; Version = '131.0.6778.204'; Publisher = 'Google'; InstallDate = '2026-11-02'; SystemComponent = $false }
        [ordered]@{ Name = 'Microsoft Edge'; Version = '131.0.2903.112'; Publisher = 'Microsoft'; InstallDate = '2026-11-02'; SystemComponent = $true }
        [ordered]@{ Name = 'Mozilla Firefox'; Version = '133.0'; Publisher = 'Mozilla'; InstallDate = '2026-10-01'; SystemComponent = $false }
        [ordered]@{ Name = 'Microsoft 365 Apps for business'; Version = '16.0.18227.20162'; Publisher = 'Microsoft'; InstallDate = '2025-03-14'; SystemComponent = $false }
        [ordered]@{ Name = 'Zoom'; Version = '6.2.3'; Publisher = 'Zoom'; InstallDate = '2026-09-18'; SystemComponent = $false }
        [ordered]@{ Name = '7-Zip 24.08'; Version = '24.08'; Publisher = 'Igor Pavlov'; InstallDate = '2024-11-20'; SystemComponent = $false }
        [ordered]@{ Name = 'TeamViewer'; Version = '15.58.4'; Publisher = 'TeamViewer'; InstallDate = '2023-02-09'; SystemComponent = $false }
        [ordered]@{ Name = 'JavaScript Extension Sample'; Version = '1.0.0'; Publisher = 'Sample'; InstallDate = '2024-01-01'; SystemComponent = $false }
    )
    $flags = Get-FCSSoftwareFlags -Products $products
    $hits = @([ordered]@{ Key = 'TeamViewer'; Name = 'TeamViewer' })
    $remote = Merge-FCSRemoteTools -Installed $flags.Remote -Hits $hits
    $assessment = [ordered]@{
        sample = $true
        redacted = $false
        noNetwork = $true
        saveNote = ''
        intake = [ordered]@{
            ClientName = 'Hale Family Workshop'
            ContactPerson = 'Jordan Hale'
            ContactInfo = '916-555-0142'
            DeviceLabel = 'PC-1'
            DeviceUser = 'Sam Rivera'
            Location = 'home office'
            AuthorizationOnFile = $true
            Concern = 'Browser popups and a slow computer'
            Technician = 'Nick Ulrich'
            Generated = '2026-12-11T15:30:00'
            GeneratedText = '2026-12-11 15:30'
            Day = '2026-12-11'
            Stamp = '2026-12-11_1530'
        }
        log = @(
            [ordered]@{ Name = 'Operating system'; Status = 'ok'; Message = '' }
            [ordered]@{ Name = 'Pending Windows updates'; Status = 'ok'; Message = '' }
            [ordered]@{ Name = 'Installed software'; Status = 'ok'; Message = '' }
            [ordered]@{ Name = 'winget'; Status = 'skipped'; Message = 'winget was not run. Network queries are off by default.' }
            [ordered]@{ Name = 'Antivirus'; Status = 'ok'; Message = '' }
            [ordered]@{ Name = 'Firewall'; Status = 'ok'; Message = '' }
            [ordered]@{ Name = 'BitLocker'; Status = 'ok'; Message = '' }
            [ordered]@{ Name = 'Local administrators'; Status = 'ok'; Message = '' }
            [ordered]@{ Name = 'Screen lock'; Status = 'ok'; Message = '' }
            [ordered]@{ Name = 'Remote-access tools'; Status = 'ok'; Message = '' }
            [ordered]@{ Name = 'SMBv1'; Status = 'ok'; Message = '' }
            [ordered]@{ Name = 'Remote Desktop'; Status = 'ok'; Message = '' }
            [ordered]@{ Name = 'Secure Boot'; Status = 'ok'; Message = '' }
            [ordered]@{ Name = 'TPM'; Status = 'ok'; Message = '' }
            [ordered]@{ Name = 'Startup programs'; Status = 'ok'; Message = '' }
        )
        os = [ordered]@{
            ComputerName = 'HALE-OFFICE'
            UserName = 'Jordan'
            Domain = 'WORKGROUP'
            PartOfDomain = $false
            RegisteredOwner = 'Jordan Hale'
            Caption = 'Microsoft Windows 11 Pro'
            EditionId = 'Professional'
            DisplayVersion = '23H2'
            Build = '22631.6199'
            BiosSerial = '5CG1234ABC'
            BoardSerial = ''
            Status = [string]$support.Status
            Summary = [string]$support.Summary
            EndDate = [string]$support.EndDate
            Adapters = @(
                [ordered]@{ Description = 'Realtek USB GbE'; Mac = '3C-22-FB-1A-09-44'; IPs = @('192.168.1.42') }
            )
        }
        updates = [ordered]@{
            Mode = 'offline'
            Count = 2
            Note = 'Offline search only. Sample data, not a live PC.'
            Updates = @(
                [ordered]@{ Title = 'Sample cumulative update for Windows 11 Version 23H2'; KB = 'KB1000001'; Severity = 'Important' }
                [ordered]@{ Title = 'Sample security intelligence update'; KB = ''; Severity = '' }
            )
        }
        software = [ordered]@{ Products = $products; Winget = [ordered]@{ CheckStatus = 'skipped'; CheckMessage = 'winget was not run. Network queries are off by default.'; Packages = @() } }
        softwareFlags = $flags
        antivirus = [ordered]@{
            RealTimeProtection = $true
            SignatureAgeDays = 12
            SignatureLastUpdated = '2026-11-29'
            Products = @('Windows Defender')
        }
        firewall = [ordered]@{
            Source = 'registry'
            Profiles = @(
                [ordered]@{ Name = 'Domain'; Enabled = $true; DefaultInbound = 'Block' }
                [ordered]@{ Name = 'Private'; Enabled = $true; DefaultInbound = 'Block' }
                [ordered]@{ Name = 'Public'; Enabled = $true; DefaultInbound = 'Block' }
            )
        }
        bitlocker = [ordered]@{
            Volumes = @([ordered]@{ Mount = 'C:'; Protection = 'Off'; VolumeStatus = 'FullyDecrypted' })
        }
        administrators = [ordered]@{
            Members = @(
                [ordered]@{ Name = 'HALE-OFFICE\Jordan'; Class = 'User' }
                [ordered]@{ Name = 'HALE-OFFICE\Administrator'; Class = 'User' }
            )
        }
        screenLock = [ordered]@{
            ScreenSaveActive = $true
            TimeoutSeconds = 600
            EffectiveTimeoutSeconds = 600
            SaverSecure = $false
            InactivityTimeoutSeconds = $null
            AcDisplayOffMinutes = 10
            DcDisplayOffMinutes = 5
            ActiveScheme = 'Balanced'
        }
        remoteTools = $remote
        smb1 = [ordered]@{
            Enabled = $false
            Evidence = @('LanmanServer SMB1 registry value is not set.', 'The mrxsmb10 service is not installed.')
            Note = 'Sample data.'
        }
        rdp = [ordered]@{ Enabled = $false; Nla = $true }
        secureBoot = [ordered]@{ Enabled = $true }
        tpm = [ordered]@{ Present = $true; Ready = $true; Enabled = $true; Activated = $true }
        startup = [ordered]@{
            RunKeys = @(
                [ordered]@{ Location = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Name = 'OneDrive'; Command = 'C:\Users\Jordan\AppData\Local\Microsoft\OneDrive\OneDrive.exe' }
                [ordered]@{ Location = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Name = 'TeamViewer'; Command = 'C:\Users\Jordan\AppData\Roaming\TeamViewer\TeamViewer.exe' }
            )
            StartupFolder = @([ordered]@{ Name = 'TeamViewer.lnk'; Target = 'C:\Users\Jordan\AppData\Roaming\TeamViewer\TeamViewer.exe' })
            LogonTasks = @([ordered]@{ Name = 'Sample Vendor Updater'; Command = 'C:\Program Files\Sample Vendor\updater.exe' })
        }
    }
    $assessment.findings = @(Get-FCSFindings $assessment)
    return $assessment
}
