$ErrorActionPreference = 'Continue'
$Stamp   = Get-Date -Format 'yyyyMMdd_HHmmss'
$Root    = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$LogFile = Join-Path $Root "CPHarden_$Stamp.log"
$BakDir  = Join-Path $Root "backup_$Stamp"

function Log($msg, $color = 'White') {
    Write-Host $msg -ForegroundColor $color
    Add-Content -Path $LogFile -Value "[$(Get-Date -Format 'HH:mm:ss')] $msg" -ErrorAction SilentlyContinue
}

function Ask($question) {
    $a = Read-Host "$question [y/N]"
    return ($a -match '^(y|yes)$')
}

function Ensure-Backup {
    if (-not (Test-Path $BakDir)) { New-Item -ItemType Directory -Path $BakDir | Out-Null }
}

function Set-Reg($path, $name, $value, $type = 'DWord') {
    try {
        if (-not (Test-Path $path)) { New-Item -Path $path -Force | Out-Null }
        $old = (Get-ItemProperty -Path $path -Name $name -ErrorAction SilentlyContinue).$name
        if ("$old" -eq "$value") { Log "    OK already: $name = $value" DarkGray; return }
        Set-ItemProperty -Path $path -Name $name -Value $value -Type $type -Force
        Log "    SET $path\$name : '$old' -> '$value'" Green
    } catch {
        Log "    FAILED $path\$name : $($_.Exception.Message)" Red
    }
}

function Run-Module($name, [scriptblock]$body) {
    Log ""
    Log "===== $name =====" Cyan
    try { & $body } catch { Log "  Module error (skipped rest of module): $($_.Exception.Message)" Red }
}

function M-PasswordPolicy {
    Run-Module 'Password and lockout policy' {
        Log "  Will set: min length 10, max age 90, min age 1, history 24, complexity on,"
        Log "            reversible encryption off, lockout 5 tries / 30 min"
        if (-not (Ask '  Apply password and lockout policy?')) { Log '  Skipped' DarkGray; return }
        Ensure-Backup
        $cfg = Join-Path $BakDir 'secpol_before.inf'
        secedit /export /cfg $cfg /areas SECURITYPOLICY | Out-Null
        Log "  Backup saved: $cfg"

        net accounts /minpwlen:10 /maxpwage:90 /minpwage:1 /uniquepw:24 | Out-Null
        net accounts /lockoutthreshold:5 /lockoutduration:30 /lockoutwindow:30 | Out-Null
        Log '  net accounts settings applied' Green

        $new = Join-Path $env:TEMP "secpol_new_$Stamp.inf"
        $db  = Join-Path $env:TEMP "secpol_$Stamp.sdb"
        $c = Get-Content $cfg
        $c = $c -replace '^PasswordComplexity\s*=.*', 'PasswordComplexity = 1'
        $c = $c -replace '^ClearTextPassword\s*=.*',  'ClearTextPassword = 0'
        $c | Set-Content $new -Encoding Unicode
        secedit /configure /db $db /cfg $new /areas SECURITYPOLICY /quiet | Out-Null
        Remove-Item $new, $db -ErrorAction SilentlyContinue
        Log '  Complexity on, reversible encryption off' Green
        Log '  Undo: secedit /configure /db undo.sdb /cfg <backup file> /areas SECURITYPOLICY' DarkGray
    }
}

function M-AuditPolicy {
    Run-Module 'Audit policy' {
        if (-not (Ask '  Turn on success and failure auditing for all categories?')) { Log '  Skipped' DarkGray; return }
        Ensure-Backup
        $bak = Join-Path $BakDir 'auditpol_before.csv'
        auditpol /backup /file:"$bak" | Out-Null
        auditpol /set /category:* /success:enable /failure:enable | Out-Null
        Log "  Auditing on. Backup: $bak" Green
        Log "  Undo: auditpol /restore /file:`"$bak`"" DarkGray
    }
}

function M-Firewall {
    Run-Module 'Windows Firewall' {
        Get-NetFirewallProfile | ForEach-Object { Log "  $($_.Name): Enabled=$($_.Enabled) Inbound=$($_.DefaultInboundAction)" }
        if (-not (Ask '  Turn firewall on for all profiles (block inbound by default)?')) { Log '  Skipped' DarkGray; return }
        Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow
        Log '  Firewall on for Domain, Private, Public' Green
    }
}

function M-Defender {
    Run-Module 'Microsoft Defender' {
        if (-not (Ask '  Turn on Defender real-time protection and update signatures?')) { Log '  Skipped' DarkGray; return }
        $settings = @{
            DisableRealtimeMonitoring = $false
            DisableBehaviorMonitoring = $false
            DisableIOAVProtection     = $false
            DisableScriptScanning     = $false
            PUAProtection             = 1
        }
        foreach ($k in $settings.Keys) {
            try {
                $p = @{ $k = $settings[$k]; ErrorAction = 'Stop' }
                Set-MpPreference @p
                Log "    $k = $($settings[$k])" Green
            } catch { Log "    Could not set $k (tamper protection or 3rd-party AV?): $($_.Exception.Message)" Yellow }
        }
        Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' 'DisableAntiSpyware' 0
        Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection' 'DisableRealtimeMonitoring' 0
        try { Update-MpSignature -ErrorAction Stop; Log '  Signatures updated' Green }
        catch { Log "  Signature update failed (no internet?): $($_.Exception.Message)" Yellow }
        if (Ask '  Start a quick scan in the background?') {
            Start-Job { Start-MpScan -ScanType QuickScan } | Out-Null
            Log '  Quick scan started' Green
        }
    }
}

function M-Updates {
    Run-Module 'Windows Update' {
        if (-not (Ask '  Set Windows Update service to automatic and start a scan?')) { Log '  Skipped' DarkGray; return }
        Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate' 0
        Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'AUOptions' 4
        foreach ($s in 'wuauserv','BITS','UsoSvc') {
            try {
                Set-Service -Name $s -StartupType Automatic -ErrorAction Stop
                Start-Service -Name $s -ErrorAction SilentlyContinue
                Log "    $s set to Automatic and started" Green
            } catch { Log "    $s : $($_.Exception.Message)" Yellow }
        }
        Start-Process -FilePath "$env:SystemRoot\System32\UsoClient.exe" -ArgumentList 'StartScan' -WindowStyle Hidden -ErrorAction SilentlyContinue
        Log '  Update scan started. Finish installing from Settings > Windows Update.' Green
    }
}

function M-SecuritySettings {
    Run-Module 'Security settings (registry)' {
        $sys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'

        if (Ask '  UAC: turn on and set to always notify on secure desktop?') {
            Set-Reg $sys 'EnableLUA' 1
            Set-Reg $sys 'ConsentPromptBehaviorAdmin' 2
            Set-Reg $sys 'ConsentPromptBehaviorUser' 0
            Set-Reg $sys 'PromptOnSecureDesktop' 1
            Log '    (UAC changes need a restart to fully apply)' DarkGray
        }
        if (Ask '  Logon: hide last username, require Ctrl+Alt+Del?') {
            Set-Reg $sys 'DontDisplayLastUserName' 1
            Set-Reg $sys 'DisableCAD' 0
        }
        if (Ask '  Turn off AutoPlay / AutoRun for all drives?') {
            Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255
            Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoAutorun' 1
        }
        if (Ask '  Block anonymous access and blank-password network logons?') {
            Set-Reg $lsa 'RestrictAnonymous' 1
            Set-Reg $lsa 'RestrictAnonymousSAM' 1
            Set-Reg $lsa 'EveryoneIncludesAnonymous' 0
            Set-Reg $lsa 'LimitBlankPasswordUse' 1
            Set-Reg $lsa 'NoLMHash' 1
        }
        if (Ask '  Turn off SMBv1?') {
            try {
                Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -ErrorAction Stop
                Log '    SMBv1 server off' Green
            } catch { Log "    SMBv1: $($_.Exception.Message)" Yellow }
            Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1' 0
        }
        if (Ask '  Turn on SMB signing?') {
            Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'RequireSecuritySignature' 1
            Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'EnableSecuritySignature' 1
            Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' 'RequireSecuritySignature' 1
        }
        if (Ask '  Turn off Remote Assistance?') {
            Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp' 0
        }
        if (Ask '  Turn on SmartScreen?') {
            Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen' 1
            Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'ShellSmartScreenLevel' 'Block' 'String'
        }
    }
}

function M-Services {
    Run-Module 'Risky services' {
        Log '  CHECK THE README FIRST. Skip any service it says is required.' Yellow
        $list = [ordered]@{
            'RemoteRegistry' = 'Remote Registry'
            'TlntSvr'        = 'Telnet server'
            'ftpsvc'         = 'FTP server (IIS)'
            'SNMP'           = 'SNMP'
            'SNMPTRAP'       = 'SNMP Trap'
            'SSDPSRV'        = 'SSDP Discovery'
            'upnphost'       = 'UPnP Device Host'
            'SharedAccess'   = 'Internet Connection Sharing'
            'RemoteAccess'   = 'Routing and Remote Access'
            'W3SVC'          = 'IIS web server  (README may need this!)'
            'TermService'    = 'Remote Desktop  (README may need this!)'
            'SessionEnv'     = 'Remote Desktop Configuration'
            'UmRdpService'   = 'Remote Desktop port redirector'
            'Fax'            = 'Fax'
            'XblGameSave'    = 'Xbox Live Game Save'
            'XboxNetApiSvc'  = 'Xbox Live Networking'
        }
        foreach ($svc in $list.Keys) {
            $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
            if (-not $s) { continue }
            $mode = (Get-CimInstance Win32_Service -Filter "Name='$svc'" -ErrorAction SilentlyContinue).StartMode
            if ($s.Status -eq 'Stopped' -and $mode -eq 'Disabled') {
                Log "    $($list[$svc]) ($svc): already stopped and disabled" DarkGray
                continue
            }
            Log "  $($list[$svc]) ($svc): Status=$($s.Status) Start=$mode" Magenta
            if (Ask "    Stop and disable ${svc}?") {
                try {
                    Stop-Service -Name $svc -Force -ErrorAction Stop
                    Set-Service -Name $svc -StartupType Disabled -ErrorAction Stop
                    Log "    -> $svc stopped and disabled (was $mode)" Green
                } catch { Log "    -> $svc : $($_.Exception.Message)" Yellow }
            }
        }
        if (Ask '  Turn off Remote Desktop connections in settings too?') {
            Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections' 1
        }
    }
}

function M-ProhibitedFiles {
    Run-Module 'Prohibited files' {
        $ext = '*.mp3','*.mp4','*.wav','*.flac','*.aac','*.ogg','*.wma','*.m4a',
               '*.avi','*.mov','*.mkv','*.wmv','*.flv','*.m4v','*.mpg','*.mpeg',
               '*.jpg','*.jpeg','*.png','*.gif','*.bmp',
               '*.torrent','*.zip','*.rar','*.7z','*.exe','*.msi','*.bat','*.ps1','*.vbs'
        $skip = 'AppData\\Local\\(Microsoft|Packages|Temp)|\\AppData\\Roaming\\Microsoft|\\Default\\|\\Public\\Desktop\\desktop\.ini'
        Log '  Searching C:\Users (this can take a minute)...'
        $found = Get-ChildItem -Path 'C:\Users' -Recurse -Force -File -Include $ext -ErrorAction SilentlyContinue |
                 Where-Object { $_.FullName -notmatch $skip -and $_.FullName -notlike "$Root*" }
        if (-not $found) { Log '  Nothing found' Green; return }
        Ensure-Backup
        $rep = Join-Path $BakDir 'files_found.txt'
        $found | Select-Object FullName, Length, LastWriteTime | Format-Table -AutoSize | Out-String -Width 400 | Set-Content $rep
        Log "  Found $($found.Count) file(s). Full list: $rep" Yellow
        $found | Select-Object -First 60 | ForEach-Object { Log "    $($_.FullName)" }
        if ($found.Count -gt 60) { Log "    ...and $($found.Count - 60) more in the list file" }
        Log '  Pictures and installers are often fine. Media and hacking tools usually are not.' DarkGray
        Log '  Answer forensics questions BEFORE deleting anything.' Yellow
        if (-not (Ask '  Go through the files one at a time to delete?')) { return }
        foreach ($f in $found) {
            $a = Read-Host "    Delete $($f.FullName)? [y/N/q=stop]"
            if ($a -eq 'q') { break }
            if ($a -match '^(y|yes)$') {
                try { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop; Log "    -> deleted $($f.FullName)" Green }
                catch { Log "    -> $($_.Exception.Message)" Yellow }
            }
        }
    }
}

function M-Programs {
    Run-Module 'Installed programs' {
        $bad = 'wireshark','nmap','zenmap','npcap','winpcap','cain','abel','john','hashcat','ophcrack',
               'metasploit','netcat','ncat','burp','aircrack','angry ip','advanced ip scanner','putty',
               'ccleaner','utorrent','bittorrent','qbittorrent','vuze','limewire','frostwire',
               'teamviewer','anydesk','vnc','logmein','ammyy','steam','epic games','minecraft','roblox',
               'shareaza','kazaa','bearshare','itunes','spotify','tor browser','proxy','vpn','keylogger','crack'
        $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
                'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
        $apps = Get-ItemProperty $keys -ErrorAction SilentlyContinue |
                Where-Object { $_.DisplayName } |
                Sort-Object DisplayName -Unique
        Ensure-Backup
        $rep = Join-Path $BakDir 'installed_programs.txt'
        $apps | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate |
            Format-Table -AutoSize | Out-String -Width 400 | Set-Content $rep
        Log "  $($apps.Count) programs. Full list: $rep"
        foreach ($a in $apps) {
            $hit = $bad | Where-Object { $a.DisplayName -like "*$_*" } | Select-Object -First 1
            if ($hit) { Log "  SUSPICIOUS: $($a.DisplayName) $($a.DisplayVersion)" Red }
        }
        Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue |
            Where-Object { $n = $_.Name; $bad | Where-Object { $n -like "*$_*" } } |
            ForEach-Object { Log "  SUSPICIOUS (Store app): $($_.Name)" Red }
        Log '  Uninstall from Settings > Apps > Installed apps, unless the README says to keep it.' DarkGray
    }
}

function M-Report {
    Run-Module 'System report (read only)' {
        Ensure-Backup
        $rep = Join-Path $BakDir 'system_report.txt'
        $out = @()
        $out += '==== Shares ===='
        $out += (Get-SmbShare -ErrorAction SilentlyContinue | Format-Table Name, Path, Description -AutoSize | Out-String -Width 300)
        $out += '==== Non-Microsoft scheduled tasks ===='
        $out += (Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } |
                 ForEach-Object { [pscustomobject]@{ Task = "$($_.TaskPath)$($_.TaskName)"; State = $_.State; Runs = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join '; ' } } |
                 Format-Table -AutoSize -Wrap | Out-String -Width 400)
        $out += '==== Startup programs ===='
        $out += (Get-CimInstance Win32_StartupCommand -ErrorAction SilentlyContinue | Format-Table Name, Command, Location -AutoSize | Out-String -Width 400)
        $out += '==== Listening ports ===='
        $out += (Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Sort-Object LocalPort |
                 Select-Object LocalAddress, LocalPort, OwningProcess,
                     @{n = 'Process'; e = { (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName } } |
                 Format-Table -AutoSize | Out-String -Width 300)
        $out += '==== Hosts file (non-comment lines) ===='
        $out += (Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" -ErrorAction SilentlyContinue | Where-Object { $_ -notmatch '^\s*#' -and $_.Trim() })
        $out | Set-Content $rep
        $out | ForEach-Object { Write-Host $_ }
        Log "  Report saved: $rep" Green
        Log '  Look for: extra shares, odd tasks/startup items, unknown listening programs, hosts file entries.' DarkGray
    }
}

function UA-Ask($question) {
    if (-not $script:UAFix) { return $false }
    return (Ask $question)
}

function UA-Do($okMsg, [scriptblock]$action) {
    try {
        $ErrorActionPreference = 'Stop'
        & $action
        Log "    -> $okMsg" Green
    } catch {
        Log "    -> FAILED: $($_.Exception.Message)" Red
    }
}

function UA-GroupMembers($group) {
    try {
        Get-LocalGroupMember -Group $group -ErrorAction Stop |
            Where-Object { $_.ObjectClass -eq 'User' } |
            ForEach-Object { ($_.Name -split '\\')[-1] }
    } catch {
        $out = @(net localgroup $group 2>$null)
        $start = [array]::IndexOf($out, ($out | Where-Object { $_ -match '^-+$' } | Select-Object -First 1))
        if ($start -lt 0) { return @() }
        $out[($start + 1)..($out.Count - 1)] |
            Where-Object { $_ -and $_ -notmatch 'command completed' } |
            ForEach-Object { ($_.Trim() -split '\\')[-1] }
    }
}

function M-UserAudit {
    Run-Module 'User audit' {
        $authFile = Join-Path $Root 'authorized.txt'
        $me       = $env:USERNAME
        $builtIn  = @('Administrator','Guest','DefaultAccount','WDAGUtilityAccount')

        if (-not (Test-Path $authFile)) {
            Log "  Can't find $authFile" Red
            Log "  Paste the README's 'Authorized Administrators' and 'Authorized Users' lists into it." Yellow
            return
        }

        $authAdmins = @()
        $authUsers  = @()
        $section    = $null
        foreach ($raw in Get-Content $authFile) {
            $line = $raw.Trim()
            if ($line -eq '') { continue }
            if ($line -match 'administrators?\s*:?\s*$') { $section = 'admin'; continue }
            if ($line -match 'users?\s*:?\s*$')          { $section = 'user';  continue }
            if ($line -match '^password\s*:')            { continue }
            $name = ($line -replace '\(.*?\)', '').Trim().Split(' ')[0]
            if (-not $name) { continue }
            switch ($section) {
                'admin' { $authAdmins += $name }
                'user'  { $authUsers  += $name }
            }
        }
        $authAll = @($authAdmins + $authUsers | Sort-Object -Unique)
        if ($authAll.Count -eq 0) {
            Log "  No names found in $authFile. Check the section headers." Red
            return
        }

        Log "  Authorized admins: $($authAdmins -join ', ')"
        Log "  Authorized users : $($authUsers -join ', ')"
        Log "  Running as       : $me (never changed by this script)"
        Log '  Answer forensics questions about users BEFORE fixing.' Yellow
        $script:UAFix = Ask '  Fix problems as they are found? (n = report only)'
        Log "  Mode: $(if ($script:UAFix) {'FIX (asks before each change)'} else {'REPORT ONLY'})" Cyan

        $local         = @(Get-LocalUser)
        $currentAdmins = @(UA-GroupMembers 'Administrators')
        $issues        = 0

        Log '  --- Accounts not on the README ---' Yellow
        foreach ($u in $local) {
            if ($builtIn -contains $u.Name -or $u.Name -eq $me) { continue }
            if ($authAll -notcontains $u.Name) {
                $issues++
                Log "  UNAUTHORIZED: $($u.Name) (Enabled=$($u.Enabled))" Red
                $n = $u.Name
                if (UA-Ask "    Disable ${n}?") {
                    UA-Do "disabled $n" { Disable-LocalUser -Name $n }
                    if (UA-Ask "    Also DELETE ${n}? (can't be undone)") {
                        UA-Do "deleted $n" { Remove-LocalUser -Name $n }
                    }
                }
            }
        }

        Log '  --- README accounts missing from the computer ---' Yellow
        foreach ($n in $authAll) {
            if (-not ($local | Where-Object Name -eq $n)) {
                $issues++
                Log "  MISSING: $n" Red
                if (UA-Ask "    Create account ${n}?") {
                    $pw = Read-Host "    Password for $n" -AsSecureString
                    UA-Do "created $n" {
                        New-LocalUser -Name $n -Password $pw | Out-Null
                        Add-LocalGroupMember -Group 'Users' -Member $n -ErrorAction SilentlyContinue
                    }
                }
            }
        }

        Log '  --- Administrators group ---' Yellow
        Log "  Current members: $($currentAdmins -join ', ')"
        foreach ($a in $currentAdmins) {
            if ($a -eq $me -or $a -eq 'Administrator') { continue }
            if ($authAdmins -notcontains $a) {
                $issues++
                Log "  NOT AN AUTHORIZED ADMIN: $a" Red
                if (UA-Ask "    Remove $a from Administrators?") {
                    UA-Do "removed $a from Administrators" { Remove-LocalGroupMember -Group 'Administrators' -Member $a }
                }
            }
        }
        foreach ($a in $authAdmins) {
            if ($a -eq $me) { continue }
            if ($currentAdmins -notcontains $a -and ($local | Where-Object Name -eq $a)) {
                $issues++
                Log "  SHOULD BE ADMIN BUT ISN'T: $a" Red
                if (UA-Ask "    Add $a to Administrators?") {
                    UA-Do "added $a to Administrators" { Add-LocalGroupMember -Group 'Administrators' -Member $a }
                }
            }
        }

        Log '  --- Other privileged groups (check by hand) ---' Yellow
        foreach ($g in 'Remote Desktop Users','Backup Operators','Power Users','Remote Management Users','Hyper-V Administrators') {
            $m = @(UA-GroupMembers $g)
            if ($m.Count -gt 0) {
                Log "  $g : $($m -join ', ')" Magenta
                foreach ($x in $m) {
                    if ($x -eq $me) { continue }
                    if (UA-Ask "    Remove $x from '$g'?") {
                        UA-Do "removed $x from $g" { Remove-LocalGroupMember -Group $g -Member $x }
                    }
                }
            }
        }

        Log '  --- Built-in accounts ---' Yellow
        foreach ($b in 'Guest','Administrator') {
            $acct = $local | Where-Object Name -eq $b
            if ($acct -and $acct.Enabled -and $b -ne $me) {
                $issues++
                Log "  $b is ENABLED" Red
                if (UA-Ask "    Disable ${b}?") { UA-Do "disabled $b" { Disable-LocalUser -Name $b } }
            } elseif ($acct) {
                Log "  $b is disabled (good)" Green
            }
        }

        Log '  --- Password settings on authorized accounts ---' Yellow
        foreach ($u in ($local | Where-Object { $authAll -contains $_.Name })) {
            $n = $u.Name
            if (-not $u.Enabled) {
                $issues++
                Log "  $n is DISABLED but authorized" Red
                if (UA-Ask "    Enable ${n}?") { UA-Do "enabled $n" { Enable-LocalUser -Name $n } }
            }
            if (-not $u.PasswordRequired) {
                $issues++
                Log "  ${n}: password NOT required" Red
                if (UA-Ask "    Require a password for ${n}?") {
                    net user $n /passwordreq:yes | Out-Null
                    Log "    -> password now required for $n" Green
                }
            }
            if ($null -eq $u.PasswordExpires -and $n -ne $me) {
                $issues++
                Log "  ${n}: password NEVER expires" Red
                if (UA-Ask "    Make ${n}'s password expire?") {
                    UA-Do "expiration on for $n" { Set-LocalUser -Name $n -PasswordNeverExpires $false }
                }
            }
            if (-not $u.UserMayChangePassword) {
                $issues++
                Log "  ${n}: user CANNOT change own password" Red
                if (UA-Ask "    Allow $n to change their password?") {
                    UA-Do "fixed for $n" { Set-LocalUser -Name $n -UserMayChangePassword $true }
                }
            }
        }

        Log "  User audit done: $issues issue(s) found." Cyan
        if (-not $script:UAFix -and $issues -gt 0) { Log '  Pick option 1 again and answer y to fix them.' Cyan }
    }
}

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
          ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Run this from an Administrator PowerShell window.' -ForegroundColor Red
    exit 1
}

Log "=== CyberPatriot Windows Hardening  $(Get-Date) ===" Cyan
Log "Log: $LogFile"

$menu = [ordered]@{
    '1'  = @('User audit (needs authorized.txt from README)', { M-UserAudit })
    '2'  = @('Password and lockout policy',      { M-PasswordPolicy })
    '3'  = @('Audit policy',                     { M-AuditPolicy })
    '4'  = @('Firewall',                         { M-Firewall })
    '5'  = @('Microsoft Defender',               { M-Defender })
    '6'  = @('Windows Update',                   { M-Updates })
    '7'  = @('Security settings (UAC, SMB, etc)',{ M-SecuritySettings })
    '8'  = @('Risky services',                   { M-Services })
    '9'  = @('Find prohibited files',            { M-ProhibitedFiles })
    '10' = @('List installed programs',          { M-Programs })
    '11' = @('System report (shares, tasks, ports)', { M-Report })
}

while ($true) {
    Write-Host ''
    Write-Host '------------- MENU -------------' -ForegroundColor Cyan
    foreach ($k in $menu.Keys) { Write-Host ("  {0,2}) {1}" -f $k, $menu[$k][0]) }
    Write-Host '   A) Run 2-8 and 10-11 (each still asks)'
    Write-Host '   Q) Quit'
    $choice = (Read-Host 'Pick').Trim().ToUpper()
    if ($choice -eq 'Q') { break }
    if ($choice -eq 'A') {
        foreach ($k in '2','3','4','5','6','7','8','10','11') { & $menu[$k][1] }
        continue
    }
    if ($menu.Contains($choice)) { & $menu[$choice][1] } else { Write-Host 'Not an option' -ForegroundColor Yellow }
}

Log ''
Log "Done. Log: $LogFile   Backups/reports: $BakDir" Cyan
Log 'Some changes (UAC, SMB) need a restart. Check your score after restarting.' Cyan
