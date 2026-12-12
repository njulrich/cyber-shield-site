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
        [ordered]@{ Name = 'Proton Pass'; Version = '1.37.0'; Publisher = 'Proton'; InstallDate = '2026-11-02'; SystemComponent = $false }
        [ordered]@{ Name = 'Microsoft Visual C++ 2010 x64 Redistributable'; Version = '10.0.40219'; Publisher = 'Microsoft'; InstallDate = '2016-04-01'; SystemComponent = $false }
        [ordered]@{ Name = 'Microsoft Visual C++ 2015-2022 Redistributable'; Version = '14.40.33810'; Publisher = 'Microsoft'; InstallDate = '2026-01-04'; SystemComponent = $false }
        [ordered]@{ Name = 'Microsoft Windows Desktop Runtime - 6.0.36'; Version = '6.0.36'; Publisher = 'Microsoft'; InstallDate = '2024-10-01'; SystemComponent = $false }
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
            SignedInUser = 'Jordan'
            ElevatedAs = 'not elevated'
            Elevated = $false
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
                [ordered]@{ Name = 'HALE-OFFICE\Jordan'; Class = 'User'; Enabled = $true; Rid = 1001 }
                [ordered]@{ Name = 'HALE-OFFICE\Administrator'; Class = 'User'; Enabled = $true; Rid = 500 }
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
        passwordManagers = [ordered]@{
            Found = @([ordered]@{ Name = 'Proton Pass'; Version = '1.37.0'; Source = 'installed program' })
        }
        backup = [ordered]@{
            FileHistory = 'off'
            OneDriveKfm = 'off'
            WindowsBackup = 'not found'
            SystemRestore = [ordered]@{ CheckStatus = 'needs admin'; Count = $null; Latest = $null }
            ThirdParty = @()
        }
        accounts = [ordered]@{
            SignInNote = ''
            Accounts = @(
                [ordered]@{ name = 'Jordan'; enabled = $true; admin = $true; sid = 'S-1-5-21-1-2-3-1001'; rid = 1001; created = $null; lastLogon = '2026-12-11T09:00:00'; passwordLastSet = '2024-01-01T00:00:00'; passwordNeverExpires = $true; passwordExpires = $null; passwordRequired = $true; accountKind = 'local'; builtInAdministrator = $false; guest = $false }
                [ordered]@{ name = 'Administrator'; enabled = $true; admin = $true; sid = 'S-1-5-21-1-2-3-500'; rid = 500; created = $null; lastLogon = '2026-12-01T09:00:00'; passwordLastSet = '2020-01-01T00:00:00'; passwordNeverExpires = $true; passwordExpires = $null; passwordRequired = $true; accountKind = 'local'; builtInAdministrator = $true; guest = $false }
                [ordered]@{ name = 'OldAdmin'; enabled = $true; admin = $true; sid = 'S-1-5-21-1-2-3-1002'; rid = 1002; created = $null; lastLogon = '2026-07-21T09:00:00'; passwordLastSet = '2021-01-01T00:00:00'; passwordNeverExpires = $true; passwordExpires = $null; passwordRequired = $true; accountKind = 'local'; builtInAdministrator = $false; guest = $false }
                [ordered]@{ name = 'NewUser'; enabled = $true; admin = $false; sid = 'S-1-5-21-1-2-3-1003'; rid = 1003; created = '2026-12-08T09:00:00'; lastLogon = '2026-12-10T09:00:00'; passwordLastSet = '2026-12-08T09:00:00'; passwordNeverExpires = $false; passwordExpires = '2027-03-08T09:00:00'; passwordRequired = $true; accountKind = 'local'; builtInAdministrator = $false; guest = $false }
                [ordered]@{ name = 'Quiet'; enabled = $true; admin = $false; sid = 'S-1-5-21-1-2-3-1004'; rid = 1004; created = $null; lastLogon = '2026-12-11T08:00:00'; passwordLastSet = '2026-06-01T00:00:00'; passwordNeverExpires = $false; passwordExpires = '2026-12-30T00:00:00'; passwordRequired = $true; accountKind = 'local'; builtInAdministrator = $false; guest = $false }
                [ordered]@{ name = 'Guest'; enabled = $true; admin = $false; sid = 'S-1-5-21-1-2-3-501'; rid = 501; created = $null; lastLogon = $null; passwordLastSet = $null; passwordNeverExpires = $false; passwordExpires = $null; passwordRequired = $true; accountKind = 'local'; builtInAdministrator = $false; guest = $true }
            )
            Profiles = @(
                [ordered]@{ path = 'C:\Users\Jordan'; sid = 'S-1-5-21-1-2-3-1001'; lastUseTime = '2026-12-11T09:00:00'; special = $false; loaded = $true; accountName = 'Jordan'; orphan = $false; temporary = $false }
                [ordered]@{ path = 'C:\Users\TEMP.HALE-OFFICE'; sid = 'S-1-5-21-9-9-9-9999'; lastUseTime = '2026-12-09T01:00:00'; special = $false; loaded = $false; accountName = $null; orphan = $true; temporary = $true }
            )
            SignIns = [ordered]@{
                readable = $true
                windowDays = 30
                successful = @(
                    [ordered]@{
                        account = 'Jordan'
                        count = 4
                        first = '2026-12-01T09:00:00'
                        last = '2026-12-11T09:00:00'
                        logonTypes = @(2, 10)
                        sources = @([ordered]@{ logonType = 10; ip = '203.0.113.9'; workstation = 'OTHER-PC'; count = 1 })
                    }
                )
                failed = @(
                    [ordered]@{
                        account = 'NewUser'
                        count = 12
                        sources = @([ordered]@{ ip = '198.51.100.20'; workstation = 'OTHER-PC'; count = 12; day = '2026-12-09' })
                    }
                )
                changes = @(
                    [ordered]@{ eventId = 4732; time = '2026-12-08T09:05:00'; account = 'OldAdmin'; detail = 'added to Administrators' }
                )
            }
        }
        deviceHistory = [ordered]@{
            installDate = '2024-02-01T00:00:00'
            earlierInstallDates = @('2023-11-02')
            earlierComputers = @([ordered]@{ name = 'DESKTOP-RGNHQSD'; source = 'scheduled task' })
            earlierUsers = @([ordered]@{ name = 'Darrin DeYoung'; source = 'scheduled task' })
            currentComputer = 'HALE-OFFICE'
        }
        scheduledTasks = [ordered]@{
            Tasks = @(
                [ordered]@{
                    name = 'GoogleUpdateTaskMachine'
                    path = '\'
                    state = 'Ready'
                    author = 'Google LLC'
                    runAs = 'Jordan'
                    sid = 'S-1-5-21-1-2-3-1001'
                    actions = @([ordered]@{ exe = 'C:\Program Files\Google\Update\GoogleUpdate.exe'; arguments = ''; exists = $true; signatureStatus = 'Valid'; signer = 'CN=Google LLC' })
                    triggers = @('daily')
                    lastRun = '2026-12-11T09:00:00'
                    lastResult = 0
                    verdict = 'Looks normal'
                    reasons = @()
                    label = 'updater - keep'
                }
                [ordered]@{
                    name = 'A1B2C3D4-E5F6-7890-ABCD-EF1234567890'
                    path = '\'
                    state = 'Ready'
                    author = 'DESKTOP-RGNHQSD\Darrin DeYoung'
                    runAs = 'DESKTOP-RGNHQSD\Darrin DeYoung'
                    sid = 'S-1-5-21-9-9-9-1002'
                    actions = @([ordered]@{ exe = 'C:\Users\Darrin DeYoung\AppData\Roaming\clipper.exe'; arguments = ''; exists = $false; signatureStatus = ''; signer = '' })
                    triggers = @('At log on of DESKTOP-RGNHQSD\Darrin DeYoung')
                    lastRun = '2025-04-26T08:00:00'
                    lastResult = 0
                    verdict = 'Worth a look'
                    reasons = @('Task name is only a GUID or random', 'Target program is missing', 'Task is for an account that is not on this PC')
                    label = ''
                }
            )
        }
        hardening = [ordered]@{
            items = @(
                [ordered]@{ id = 'uac'; name = 'User Account Control'; value = 'off'; expected = 'on'; status = 'Worth a look'; why = 'User Account Control is off.' }
                [ordered]@{ id = 'defender-tamper'; name = 'Defender tamper protection'; value = 'on'; expected = 'on'; status = 'Good'; why = 'Tamper protection is on.' }
            )
        }
        browserExtensions = [ordered]@{
            extensions = @(
                [ordered]@{
                    browser = 'Chrome'
                    profile = 'Default'
                    id = 'nkbihfbeogaeaoehlefnkodbefgpgknn'
                    name = 'MetaMask'
                    version = '12.0.0'
                    enabled = $true
                    fromStore = $true
                    installType = 'normal'
                    permissions = @('storage')
                    hostPermissions = @()
                    risk = 'Low'
                    reasons = @()
                    walletExtension = $true
                }
            )
        }
        malwareScan = [ordered]@{
            ran = $false
            tool = $null
            toolVersion = $null
            rulesVersion = $null
            scannedPaths = @()
            durationSec = $null
            hits = @()
            error = ''
        }
        cryptoWallets = [ordered]@{
            apps = @([ordered]@{ name = 'Exodus'; version = '25.1.0'; source = 'installed program' })
            extensions = @([ordered]@{ browser = 'Chrome'; profile = 'Default'; id = 'nkbihfbeogaeaoehlefnkodbefgpgknn'; name = 'MetaMask'; version = '12.0.0' })
            secretFiles = @([ordered]@{ path = 'C:\Users\Jordan\Desktop\wallet.dat'; name = 'wallet.dat'; kind = 'wallet file' })
            secretFileCount = 1
            filesOpened = $false
            clipboardNote = 'Clipboard-swap risk is covered by the scheduled task review and the startup review, which flag clipboard-related or random names running from AppData.'
            clipboardFlags = @()
        }
    }
    $assessment.confirmations = Get-FCSReportConfirmations $assessment
    $assessment.findings = @(Get-FCSFindings $assessment)
    return $assessment
}
