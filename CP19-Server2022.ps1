$ErrorActionPreference = 'Continue'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host 'Please run this script in PowerShell as Administrator.' -ForegroundColor Red
    exit 1
}

$Desktop   = [Environment]::GetFolderPath('Desktop')
$Stamp     = Get-Date -Format 'yyyyMMdd_HHmmss'
$LogFile   = Join-Path $Desktop "CP_Log_$Stamp.txt"
$Report    = Join-Path $Desktop "CP_Report_$Stamp.txt"
Start-Transcript -Path $LogFile -Append | Out-Null

$CurrentUser = $env:USERNAME
$IsDC        = (Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4
$BuiltIn     = @('Administrator','Guest','DefaultAccount','WDAGUtilityAccount','krbtgt')

$script:AuthAdmins = $null
$script:AuthUsers  = $null

function Write-Section([string]$Text) {
    Write-Host ''
    Write-Host ('=' * 60) -ForegroundColor Cyan
    Write-Host "  $Text" -ForegroundColor Cyan
    Write-Host ('=' * 60) -ForegroundColor Cyan
}

function Write-Ok([string]$Text)   { Write-Host "[OK]   $Text" -ForegroundColor Green }
function Write-Warn([string]$Text) { Write-Host "[!]    $Text" -ForegroundColor Yellow }
function Write-Info([string]$Text) { Write-Host "[i]    $Text" }

function Confirm-Step([string]$Message) {
    $answer = Read-Host "$Message [y/N]"
    return ($answer -match '^(y|yes)$')
}

function Read-List([string]$Prompt) {
    $raw = Read-Host $Prompt
    if ([string]::IsNullOrWhiteSpace($raw)) { return @() }
    return @($raw -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
}

function Set-Reg {
    param([string]$Path, [string]$Name, $Value, [string]$Type = 'DWord')
    try {
        if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
        New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
        Write-Ok "$Path\$Name = $Value"
    } catch {
        Write-Warn "Could not set $Path\$Name : $($_.Exception.Message)"
    }
}

function Add-Report([string]$Title, $Lines) {
    Add-Content -Path $Report -Value ''
    Add-Content -Path $Report -Value "===== $Title ====="
    if ($null -eq $Lines -or @($Lines).Count -eq 0) {
        Add-Content -Path $Report -Value '(nothing found)'
    } else {
        $Lines | Out-String -Width 250 | Add-Content -Path $Report
    }
}

function Get-AuthLists {
    if ($null -ne $script:AuthAdmins) { return }
    Write-Section 'Enter info from the README'
    Write-Info "You are logged in as: $CurrentUser (this account is never changed)."
    $script:AuthAdmins = Read-List 'AUTHORIZED ADMINISTRATORS (comma-separated, e.g. alice,bob)'
    $script:AuthUsers  = Read-List 'AUTHORIZED STANDARD USERS (comma-separated)'
    if ($script:AuthAdmins -notcontains $CurrentUser) { $script:AuthAdmins += $CurrentUser }
    Write-Info "Admins: $($script:AuthAdmins -join ', ')"
    Write-Info "Users : $($script:AuthUsers -join ', ')"
    if (-not (Confirm-Step 'Are these lists correct?')) {
        $script:AuthAdmins = $null
        $script:AuthUsers  = $null
        Get-AuthLists
    }
}

function Read-NewPassword {
    Write-Info 'Enter ONE strong password to give every other user (12+ chars, upper, lower, number, symbol).'
    Write-Info 'Example style: CyberP@triot2026!   Write it down for your team.'
    while ($true) {
        $p1 = Read-Host 'New password' -AsSecureString
        $p2 = Read-Host 'Type it again' -AsSecureString
        $s1 = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($p1))
        $s2 = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($p2))
        if ($s1 -ne $s2) { Write-Warn 'Passwords do not match. Try again.'; continue }
        if ($s1.Length -lt 12) { Write-Warn 'Use at least 12 characters.'; continue }
        return $p1
    }
}

function Invoke-Users {
    Write-Section '1. Users and groups'
    Get-AuthLists
    $allowed = @($script:AuthAdmins + $script:AuthUsers + $CurrentUser)

    if ($IsDC) {
        Write-Info 'This server is a DOMAIN CONTROLLER - using Active Directory.'
        Import-Module ActiveDirectory -ErrorAction Stop

        foreach ($u in Get-ADUser -Filter * -Properties Enabled) {
            $name = $u.SamAccountName
            if ($BuiltIn -contains $name -or $allowed -contains $name) { continue }
            Write-Warn "User '$name' is NOT in the README."
            if (Confirm-Step "  Delete AD user '$name'?") {
                Remove-ADUser -Identity $u -Confirm:$false; Write-Ok "Deleted $name"
            }
        }

        $privGroups = 'Domain Admins','Enterprise Admins','Schema Admins','Administrators',
                      'Account Operators','Backup Operators','Server Operators','Print Operators',
                      'Group Policy Creator Owners','DnsAdmins'
        foreach ($g in $privGroups) {
            $members = Get-ADGroupMember -Identity $g -ErrorAction SilentlyContinue | Where-Object objectClass -eq 'user'
            foreach ($m in $members) {
                $name = $m.SamAccountName
                if ($name -eq 'Administrator' -or $name -eq $CurrentUser) { continue }
                if ($script:AuthAdmins -contains $name -and $g -in 'Domain Admins','Administrators') { continue }
                Write-Warn "'$name' is in privileged group '$g'."
                if (Confirm-Step "  Remove '$name' from '$g'?") {
                    Remove-ADGroupMember -Identity $g -Members $m -Confirm:$false; Write-Ok "Removed $name from $g"
                }
            }
        }

        $da = @(Get-ADGroupMember 'Domain Admins' | Select-Object -ExpandProperty SamAccountName)
        foreach ($a in $script:AuthAdmins) {
            if ($da -contains $a) { continue }
            if (Get-ADUser -Filter "SamAccountName -eq '$a'") {
                if (Confirm-Step "README admin '$a' is not in Domain Admins. Add?") {
                    Add-ADGroupMember 'Domain Admins' -Members $a; Write-Ok "Added $a to Domain Admins"
                }
            } else { Write-Warn "README user '$a' does not exist. Create it in dsa.msc if the README asks." }
        }

        foreach ($u in Get-ADUser -Filter * -Properties PasswordNeverExpires,AllowReversiblePasswordEncryption,DoesNotRequirePreAuth) {
            if ($u.SamAccountName -eq 'krbtgt') { continue }
            Set-ADAccountControl -Identity $u -PasswordNeverExpires $false -AllowReversiblePasswordEncryption $false -DoesNotRequirePreAuth $false
        }
        Write-Ok 'Cleared "password never expires", "reversible encryption" and "no Kerberos preauth" on all users.'

        Disable-ADAccount -Identity 'Guest' -ErrorAction SilentlyContinue; Write-Ok 'Guest disabled.'

        if (Confirm-Step 'Set a new password for every user except you?') {
            $pw = Read-NewPassword
            foreach ($u in Get-ADUser -Filter *) {
                if ($u.SamAccountName -in @($CurrentUser,'krbtgt','Guest')) { continue }
                try { Set-ADAccountPassword -Identity $u -Reset -NewPassword $pw; Write-Ok "Password set: $($u.SamAccountName)" }
                catch { Write-Warn "Could not set password for $($u.SamAccountName): $($_.Exception.Message)" }
            }
        }
    }
    else {
        Write-Info 'This server is NOT a domain controller - using local users.'

        foreach ($u in Get-LocalUser) {
            if ($BuiltIn -contains $u.Name -or $allowed -contains $u.Name) { continue }
            Write-Warn "User '$($u.Name)' is NOT in the README."
            if (Confirm-Step "  Delete local user '$($u.Name)'?") {
                Remove-LocalUser -Name $u.Name; Write-Ok "Deleted $($u.Name)"
            }
        }

        foreach ($n in ($script:AuthAdmins + $script:AuthUsers)) {
            if (-not (Get-LocalUser -Name $n -ErrorAction SilentlyContinue)) {
                Write-Warn "README user '$n' does not exist."
                if (Confirm-Step "  Create '$n'?") {
                    $pw = Read-NewPassword
                    New-LocalUser -Name $n -Password $pw | Out-Null; Write-Ok "Created $n"
                }
            }
        }

        try {
            $members = Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop
            foreach ($m in $members) {
                $short = ($m.Name -split '\\')[-1]
                if ($m.ObjectClass -ne 'User') { continue }
                if ($short -eq 'Administrator' -or $short -eq $CurrentUser -or $script:AuthAdmins -contains $short) { continue }
                Write-Warn "'$short' is an administrator but the README does not say so."
                if (Confirm-Step "  Remove '$short' from Administrators?") {
                    Remove-LocalGroupMember -Group 'Administrators' -Member $m.Name; Write-Ok "Removed $short"
                }
            }
            $adminNames = @((Get-LocalGroupMember -Group 'Administrators') | ForEach-Object { ($_.Name -split '\\')[-1] })
            foreach ($a in $script:AuthAdmins) {
                if ($adminNames -notcontains $a -and (Get-LocalUser -Name $a -ErrorAction SilentlyContinue)) {
                    if (Confirm-Step "README admin '$a' is not an administrator. Add?") {
                        Add-LocalGroupMember -Group 'Administrators' -Member $a; Write-Ok "Added $a"
                    }
                }
            }
        } catch { Write-Warn "Could not read Administrators group: $($_.Exception.Message). Check it in lusrmgr.msc." }

        foreach ($g in 'Remote Desktop Users','Backup Operators','Power Users','Remote Management Users') {
            $gm = Get-LocalGroupMember -Group $g -ErrorAction SilentlyContinue
            foreach ($m in $gm) {
                $short = ($m.Name -split '\\')[-1]
                Write-Warn "'$short' is in '$g'."
                if (Confirm-Step "  Remove '$short' from '$g'?") {
                    Remove-LocalGroupMember -Group $g -Member $m.Name; Write-Ok "Removed $short from $g"
                }
            }
        }

        Disable-LocalUser -Name 'Guest' -ErrorAction SilentlyContinue; Write-Ok 'Guest disabled.'
        if ($CurrentUser -ne 'Administrator' -and (Confirm-Step 'Disable the built-in Administrator account?')) {
            Disable-LocalUser -Name 'Administrator' -ErrorAction SilentlyContinue; Write-Ok 'Built-in Administrator disabled.'
        }

        foreach ($u in Get-LocalUser) {
            if ($u.Name -in @('Guest','DefaultAccount','WDAGUtilityAccount')) { continue }
            Set-LocalUser -Name $u.Name -PasswordNeverExpires $false -UserMayChangePassword $true -ErrorAction SilentlyContinue
        }
        Write-Ok 'Turned off "password never expires" for all users.'

        if (Confirm-Step 'Set a new password for every user except you?') {
            $pw = Read-NewPassword
            foreach ($u in Get-LocalUser) {
                if ($u.Name -in @($CurrentUser,'Guest','DefaultAccount','WDAGUtilityAccount')) { continue }
                try { Set-LocalUser -Name $u.Name -Password $pw; Write-Ok "Password set: $($u.Name)" }
                catch { Write-Warn "Could not set password for $($u.Name): $($_.Exception.Message)" }
            }
        }
    }
}

function Invoke-Policies {
    Write-Section '2. Password, lockout and audit policy'

    if ($IsDC) {
        Import-Module ActiveDirectory -ErrorAction Stop
        $domain = (Get-ADDomain).DNSRoot
        Set-ADDefaultDomainPasswordPolicy -Identity $domain `
            -MinPasswordLength 12 -PasswordHistoryCount 24 `
            -MaxPasswordAge (New-TimeSpan -Days 60) -MinPasswordAge (New-TimeSpan -Days 1) `
            -ComplexityEnabled $true -ReversibleEncryptionEnabled $false `
            -LockoutThreshold 5 -LockoutDuration (New-TimeSpan -Minutes 30) `
            -LockoutObservationWindow (New-TimeSpan -Minutes 30)
        Write-Ok "Domain password and lockout policy set for $domain."
        Write-Warn 'IMPORTANT on a domain controller: the Default Domain Policy GPO can overwrite this.'
        Write-Warn 'Set the same values in gpmc.msc > Default Domain Policy > Edit >'
        Write-Warn '  Computer Configuration > Policies > Windows Settings > Security Settings > Account Policies.'
        Write-Warn 'Set audit policy in Default Domain Controllers Policy (same path > Local Policies > Audit Policy).'
        Start-Process gpmc.msc -ErrorAction SilentlyContinue
    }

    $cfg = Join-Path $env:TEMP 'cp_secpol.inf'
    $db  = Join-Path $env:windir 'security\local.sdb'
    secedit /export /cfg $cfg /quiet | Out-Null
    $text = Get-Content $cfg
    $map = [ordered]@{
        'MinimumPasswordAge'    = '1'
        'MaximumPasswordAge'    = '60'
        'MinimumPasswordLength' = '12'
        'PasswordComplexity'    = '1'
        'PasswordHistorySize'   = '24'
        'ClearTextPassword'     = '0'
        'LockoutBadCount'       = '5'
        'ResetLockoutCount'     = '30'
        'LockoutDuration'       = '30'
        'AuditSystemEvents'     = '3'
        'AuditLogonEvents'      = '3'
        'AuditObjectAccess'     = '3'
        'AuditPrivilegeUse'     = '3'
        'AuditPolicyChange'     = '3'
        'AuditAccountManage'    = '3'
        'AuditProcessTracking'  = '3'
        'AuditDSAccess'         = '3'
        'AuditAccountLogon'     = '3'
    }
    foreach ($key in $map.Keys) {
        if ($text -match "^$key\s*=") {
            $text = $text -replace "^$key\s*=.*$", "$key = $($map[$key])"
        } else {
            $section = if ($key -like 'Audit*') { '\[Event Audit\]' } else { '\[System Access\]' }
            $idx = [array]::FindIndex([string[]]$text, [Predicate[string]]{ param($l) $l -match "^$section" })
            if ($idx -ge 0) {
                $list = [System.Collections.Generic.List[string]]$text
                $list.Insert($idx + 1, "$key = $($map[$key])")
                $text = $list.ToArray()
            }
        }
    }
    $text | Set-Content -Path $cfg -Encoding Unicode
    secedit /configure /db $db /cfg $cfg /areas SECURITYPOLICY /quiet | Out-Null
    Write-Ok 'Local password, lockout and audit policy applied (secpol.msc).'

    auditpol /set /category:* /success:enable /failure:enable | Out-Null
    Write-Ok 'Advanced audit policy: Success and Failure on for all categories.'

    if ($IsDC) {
        Write-Info 'Run "gpupdate /force" yourself AFTER you finish editing the GPOs in gpmc.msc.'
    } else {
        gpupdate /force | Out-Null
        Write-Ok 'gpupdate /force done.'
    }
}

function Invoke-SecurityOptions {
    Write-Section '3. Security options, UAC, SMB, AutoPlay, screen lock'

    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    Set-Reg $lsa 'LimitBlankPasswordUse' 1
    Set-Reg $lsa 'RestrictAnonymous' 1
    Set-Reg $lsa 'RestrictAnonymousSAM' 1
    Set-Reg $lsa 'EveryoneIncludesAnonymous' 0
    Set-Reg $lsa 'LmCompatibilityLevel' 5
    Set-Reg $lsa 'NoLMHash' 1

    $sys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    Set-Reg $sys 'EnableLUA' 1
    Set-Reg $sys 'ConsentPromptBehaviorAdmin' 2
    Set-Reg $sys 'PromptOnSecureDesktop' 1
    Set-Reg $sys 'FilterAdministratorToken' 1
    Set-Reg $sys 'EnableInstallerDetection' 1
    Set-Reg $sys 'DisableCAD' 0
    Set-Reg $sys 'DontDisplayLastUserName' 1
    Set-Reg $sys 'ShutdownWithoutLogon' 0

    $srv = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    Set-Reg $srv 'RequireSecuritySignature' 1
    Set-Reg $srv 'EnableSecuritySignature' 1
    Set-Reg $srv 'RestrictNullSessAccess' 1
    $wks = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
    Set-Reg $wks 'RequireSecuritySignature' 1
    Set-Reg $wks 'EnableSecuritySignature' 1
    Set-Reg $wks 'EnablePlainTextPassword' 0

    try {
        Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
        Write-Ok 'SMBv1 server protocol disabled.'
    } catch { Write-Warn "SMBv1: $($_.Exception.Message)" }

    if ($IsDC) {
        Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LDAPServerIntegrity' 2
    }

    $exp = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
    Set-Reg $exp 'NoDriveTypeAutoRun' 255
    Set-Reg $exp 'NoAutorun' 1

    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp' 0

    $desk = 'HKCU:\Control Panel\Desktop'
    Set-Reg $desk 'ScreenSaveActive' '1' 'String'
    Set-Reg $desk 'ScreenSaverIsSecure' '1' 'String'
    Set-Reg $desk 'ScreenSaveTimeOut' '600' 'String'
    Set-Reg $desk 'SCRNSAVE.EXE' 'C:\Windows\System32\scrnsave.scr' 'String'

    Write-Info 'Some of these take effect after sign-out or restart.'
}

function Invoke-FirewallDefender {
    Write-Section '4. Firewall and Microsoft Defender'

    Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow
    Write-Ok 'Firewall ON for Domain, Private and Public (inbound blocked by default).'

    $svc = Get-Service -Name 'MpsSvc' -ErrorAction SilentlyContinue
    if ($svc) { Set-Service MpsSvc -StartupType Automatic; Start-Service MpsSvc -ErrorAction SilentlyContinue }

    $defPol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
    foreach ($pair in @(@($defPol,'DisableAntiSpyware'), @($defPol,'DisableAntiVirus'),
                        @("$defPol\Real-Time Protection",'DisableRealtimeMonitoring'),
                        @("$defPol\Real-Time Protection",'DisableBehaviorMonitoring'))) {
        if (Get-ItemProperty -Path $pair[0] -Name $pair[1] -ErrorAction SilentlyContinue) {
            Remove-ItemProperty -Path $pair[0] -Name $pair[1] -Force
            Write-Ok "Removed policy $($pair[0])\$($pair[1])"
        }
    }

    if (-not (Get-Command Set-MpPreference -ErrorAction SilentlyContinue)) {
        Write-Warn 'Defender is not installed. Server Manager > Add Roles and Features > Features > Microsoft Defender Antivirus.'
        return
    }

    Set-Service WinDefend -StartupType Automatic -ErrorAction SilentlyContinue
    Start-Service WinDefend -ErrorAction SilentlyContinue

    Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false `
        -DisableIOAVProtection $false -DisableScriptScanning $false `
        -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples -PUAProtection Enabled
    Write-Ok 'Defender real-time, behavior, cloud and PUA protection ON.'

    $p = Get-MpPreference
    foreach ($path in @($p.ExclusionPath))      { if ($path -and (Confirm-Step "Remove Defender path exclusion '$path'?"))      { Remove-MpPreference -ExclusionPath $path;      Write-Ok "Removed $path" } }
    foreach ($ext  in @($p.ExclusionExtension)) { if ($ext  -and (Confirm-Step "Remove Defender extension exclusion '$ext'?")) { Remove-MpPreference -ExclusionExtension $ext;  Write-Ok "Removed $ext" } }
    foreach ($proc in @($p.ExclusionProcess))   { if ($proc -and (Confirm-Step "Remove Defender process exclusion '$proc'?"))  { Remove-MpPreference -ExclusionProcess $proc;   Write-Ok "Removed $proc" } }

    try { Update-MpSignature -ErrorAction Stop; Write-Ok 'Defender signatures updated.' }
    catch { Write-Warn 'Signature update failed (no internet?). Try again later.' }

    if (Confirm-Step 'Run a Defender quick scan now (takes a few minutes)?') {
        Start-MpScan -ScanType QuickScan; Write-Ok 'Quick scan finished.'
    }
}

function Invoke-Services {
    Write-Section '5. Services, Remote Desktop, roles/features, shares'
    Write-Warn 'Say NO to anything the README says is required!'

    $badServices = [ordered]@{
        'RemoteRegistry' = 'Remote Registry'
        'TlntSvr'        = 'Telnet'
        'simptcp'        = 'Simple TCP/IP Services'
        'FTPSVC'         = 'Microsoft FTP Service'
        'SNMP'           = 'SNMP Service'
        'SNMPTRAP'       = 'SNMP Trap'
        'W3SVC'          = 'World Wide Web Publishing (IIS)'
        'Spooler'        = 'Print Spooler'
        'upnphost'       = 'UPnP Device Host'
        'SSDPSRV'        = 'SSDP Discovery'
        'RemoteAccess'   = 'Routing and Remote Access'
        'TermService'    = 'Remote Desktop Services'
    }
    foreach ($name in $badServices.Keys) {
        $s = Get-Service -Name $name -ErrorAction SilentlyContinue
        if (-not $s) { continue }
        $start = (Get-CimInstance Win32_Service -Filter "Name='$name'").StartMode
        if ($s.Status -eq 'Stopped' -and $start -eq 'Disabled') { continue }
        if (Confirm-Step "Disable service '$($badServices[$name])' ($name) - currently $($s.Status)/$start?") {
            Stop-Service -Name $name -Force -ErrorAction SilentlyContinue
            Set-Service -Name $name -StartupType Disabled
            Write-Ok "Disabled $name"
        }
    }

    $ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    if (Confirm-Step 'Does the README say Remote Desktop is REQUIRED?') {
        Set-Reg $ts 'fDenyTSConnections' 0
        Set-Reg "$ts\WinStations\RDP-Tcp" 'UserAuthentication' 1
        Set-Reg "$ts\WinStations\RDP-Tcp" 'SecurityLayer' 2
        Write-Ok 'Remote Desktop kept ON with Network Level Authentication.'
    } elseif (Confirm-Step 'Turn Remote Desktop OFF?') {
        Set-Reg $ts 'fDenyTSConnections' 1
        Disable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue
        Write-Ok 'Remote Desktop OFF.'
    }

    $badFeatures = [ordered]@{
        'Telnet-Client'  = 'Telnet Client'
        'TFTP-Client'    = 'TFTP Client'
        'FS-SMB1'        = 'SMB 1.0/CIFS'
        'Simple-TCPIP'   = 'Simple TCP/IP Services'
        'Web-Ftp-Server' = 'FTP Server (IIS)'
        'SNMP-Service'   = 'SNMP Service'
        'Fax'            = 'Fax Server'
        'Web-Server'     = 'Web Server (IIS) - ONLY if README does not need a website'
    }
    $restart = $false
    foreach ($f in $badFeatures.Keys) {
        $feat = Get-WindowsFeature -Name $f -ErrorAction SilentlyContinue
        if ($feat -and $feat.Installed) {
            if (Confirm-Step "Uninstall feature '$($badFeatures[$f])'?") {
                $r = Uninstall-WindowsFeature -Name $f
                if ($r.RestartNeeded -eq 'Yes') { $restart = $true }
                Write-Ok "Removed $f"
            }
        }
    }
    if ($restart) { Write-Warn 'A restart is needed to finish removing features. Restart near the end of the round.' }

    $defaultShares = @('ADMIN$','IPC$','NETLOGON','SYSVOL','print$')
    foreach ($sh in Get-SmbShare) {
        if ($defaultShares -contains $sh.Name -or $sh.Name -match '^[A-Za-z]\$$') { continue }
        Write-Warn "Share '$($sh.Name)' -> $($sh.Path)"
        if (Confirm-Step "  Stop sharing '$($sh.Name)'?") {
            Remove-SmbShare -Name $sh.Name -Force; Write-Ok "Removed share $($sh.Name)"
        } else {
            $everyone = Get-SmbShareAccess -Name $sh.Name | Where-Object { $_.AccountName -match 'Everyone' -and $_.AccessRight -eq 'Full' }
            if ($everyone -and (Confirm-Step "  Remove 'Everyone: Full Control' from '$($sh.Name)'?")) {
                Revoke-SmbShareAccess -Name $sh.Name -AccountName 'Everyone' -Force | Out-Null; Write-Ok 'Removed Everyone access.'
            }
        }
    }

    foreach ($keep in 'MpsSvc','EventLog','WinDefend') {
        if (Get-Service $keep -ErrorAction SilentlyContinue) {
            Set-Service $keep -StartupType Automatic -ErrorAction SilentlyContinue
            Start-Service $keep -ErrorAction SilentlyContinue
        }
    }
    Write-Ok 'Firewall, Event Log and Defender services set to Automatic.'
}

function Invoke-Updates {
    Write-Section '6. Windows Update'
    $au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    if (Get-ItemProperty -Path $au -Name 'NoAutoUpdate' -ErrorAction SilentlyContinue) {
        Remove-ItemProperty -Path $au -Name 'NoAutoUpdate' -Force; Write-Ok 'Removed NoAutoUpdate policy.'
    }
    Set-Reg $au 'AUOptions' 4
    Set-Service wuauserv -StartupType Manual
    Start-Service wuauserv -ErrorAction SilentlyContinue
    Write-Ok 'Windows Update service enabled and started. Automatic updates set to auto-install.'
    Start-Process 'ms-settings:windowsupdate-action'
    Write-Info 'Settings opened - click "Check for updates" / "Install" and let it run in the background.'
}

function Invoke-AuditReport {
    Write-Section '7. Findings report (READ-ONLY - review it, then fix by hand)'
    Set-Content -Path $Report -Value "CyberPatriot findings report - $(Get-Date)"

    $bad = 'wireshark','nmap','zenmap','cain','john','netcat','ncat','teamviewer','vnc','torrent',
           'ccleaner','angry ip','hashcat','metasploit','ophcrack','mimikatz','npcap','winpcap',
           'putty','filezilla server','burp','hydra','l0phtcrack','game','steam','minecraft'
    $uninstallKeys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                     'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    $programs = Get-ItemProperty $uninstallKeys -ErrorAction SilentlyContinue |
                Where-Object DisplayName | Select-Object DisplayName, DisplayVersion, Publisher | Sort-Object DisplayName
    $flagged = $programs | Where-Object { $n = $_.DisplayName.ToLower(); $bad | Where-Object { $n -like "*$_*" } }
    Add-Report 'SUSPICIOUS PROGRAMS (uninstall in appwiz.cpl if README does not need them)' $flagged
    Add-Report 'ALL INSTALLED PROGRAMS' $programs

    Write-Info 'Searching for media and hacking files (can take a minute)...'
    $roots = @('C:\Users') + @(Get-ChildItem C:\ -Directory -Force -ErrorAction SilentlyContinue |
             Where-Object { $_.Name -notin 'Windows','Program Files','Program Files (x86)','ProgramData','Users','$Recycle.Bin','System Volume Information' } |
             Select-Object -ExpandProperty FullName)
    $mediaExt = '*.mp3','*.mp4','*.wav','*.avi','*.mov','*.flac','*.wma','*.wmv','*.m4a','*.mkv','*.ogg','*.aac'
    $media = foreach ($r in $roots) {
        Get-ChildItem -Path $r -Recurse -File -Force -Include $mediaExt -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -notmatch '\\AppData\\' }
    }
    Add-Report 'MEDIA FILES (delete if README bans them)' ($media | Select-Object FullName, Length)

    $hackNames = 'nc.exe','ncat.exe','netcat*','mimikatz*','*password*','*passwd*','*.ps1','*.bat','*.vbs','*shell*.php','*cmd*.aspx'
    $hack = foreach ($r in $roots) {
        Get-ChildItem -Path $r -Recurse -File -Force -Include $hackNames -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -notmatch '\\AppData\\Local\\(Microsoft|Packages)' }
    }
    Add-Report 'POSSIBLE HACKING TOOLS / PASSWORD FILES / SCRIPTS (check each one)' ($hack | Select-Object FullName)

    $runKeys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
               'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
               'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
               'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
               'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
    $runs = foreach ($k in $runKeys) {
        $props = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
        if ($props) {
            $props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } |
                ForEach-Object { [pscustomobject]@{ Key = $k; Name = $_.Name; Command = $_.Value } }
        }
    }
    Add-Report 'STARTUP REGISTRY ENTRIES (regedit)' $runs

    $startupFolders = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
                      "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
    Add-Report 'STARTUP FOLDER ITEMS' (Get-ChildItem $startupFolders -Force -ErrorAction SilentlyContinue | Select-Object FullName)

    $tasks = Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } |
             ForEach-Object { [pscustomobject]@{ Task = "$($_.TaskPath)$($_.TaskName)"; State = $_.State; Runs = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' ; ' } }
    Add-Report 'NON-MICROSOFT SCHEDULED TASKS (taskschd.msc)' $tasks

    $ports = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Sort-Object LocalPort -Unique |
             ForEach-Object { [pscustomobject]@{ Port = $_.LocalPort; PID = $_.OwningProcess; Process = (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName } }
    Add-Report 'LISTENING TCP PORTS (anything odd like 4444, 1337, 31337?)' $ports

    $hosts = Get-Content "$env:windir\System32\drivers\etc\hosts" -ErrorAction SilentlyContinue |
             Where-Object { $_ -notmatch '^\s*#' -and $_.Trim() -ne '' }
    Add-Report 'HOSTS FILE ENTRIES (should normally be empty)' $hosts

    Add-Report 'SMB SHARES' (Get-SmbShare | Select-Object Name, Path, Description)
    if (-not $IsDC) {
        Add-Report 'LOCAL USERS' (Get-LocalUser | Select-Object Name, Enabled, PasswordRequired, PasswordExpires)
        Add-Report 'ADMINISTRATORS GROUP' (Get-LocalGroupMember Administrators -ErrorAction SilentlyContinue | Select-Object Name, ObjectClass)
    }

    Write-Ok "Report saved: $Report"
    Start-Process notepad.exe $Report

    if ($media -and (Confirm-Step "Delete ALL $(@($media).Count) media files found? (Only if README bans media and forensics are done)")) {
        $media | ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue; Write-Ok "Deleted $($_.FullName)" }
    }
}

function Show-Menu {
    Write-Host ''
    Write-Host 'CyberPatriot 19 - Windows Server 2022 helper' -ForegroundColor Cyan
    Write-Host ("Server type: " + $(if ($IsDC) { 'DOMAIN CONTROLLER' } else { 'Member / standalone server' }))
    Write-Host ' 1  Users and groups'
    Write-Host ' 2  Password, lockout and audit policy'
    Write-Host ' 3  Security options, UAC, SMB, AutoPlay, screen lock'
    Write-Host ' 4  Firewall and Defender'
    Write-Host ' 5  Services, Remote Desktop, roles/features, shares'
    Write-Host ' 6  Windows Update'
    Write-Host ' 7  Findings report (read-only: programs, media, startup, tasks, ports, hosts)'
    Write-Host ' A  Run 1-7 in order (still asks before risky changes)'
    Write-Host ' Q  Quit'
}

do {
    Show-Menu
    $choice = (Read-Host 'Choose').Trim().ToUpper()
    switch ($choice) {
        '1' { Invoke-Users }
        '2' { Invoke-Policies }
        '3' { Invoke-SecurityOptions }
        '4' { Invoke-FirewallDefender }
        '5' { Invoke-Services }
        '6' { Invoke-Updates }
        '7' { Invoke-AuditReport }
        'A' { Invoke-Users; Invoke-Policies; Invoke-SecurityOptions; Invoke-FirewallDefender; Invoke-Services; Invoke-Updates; Invoke-AuditReport }
        'Q' { break }
        default { Write-Warn 'Pick 1-7, A or Q.' }
    }
    if ($choice -ne 'Q') { Write-Info 'Now refresh the Scoring Report to check for gains or penalties.' }
} while ($choice -ne 'Q')

Stop-Transcript | Out-Null
Write-Host "Log saved to $LogFile" -ForegroundColor Cyan
