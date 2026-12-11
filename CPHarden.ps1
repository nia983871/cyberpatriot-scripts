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
        $auth = Read-AuthFile
        if (-not $auth) { return }
        $authAdmins = $auth.Admins
        $authUsers  = $auth.Users
        $authAll    = $auth.All
        $me         = $env:USERNAME
        $builtIn    = @('Administrator','Guest','DefaultAccount','WDAGUtilityAccount')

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

function Read-AuthFile {
    $authFile = Join-Path $Root 'authorized.txt'
    if (-not (Test-Path $authFile)) {
        Log "  Can't find $authFile" Red
        Log "  Paste the README's 'Authorized Administrators' and 'Authorized Users' lists into it." Yellow
        return $null
    }
    $admins = @(); $users = @(); $section = $null
    foreach ($raw in Get-Content $authFile) {
        $line = $raw.Trim()
        if ($line -eq '') { continue }
        if ($line -match 'administrators?\s*:?\s*$') { $section = 'admin'; continue }
        if ($line -match 'users?\s*:?\s*$')          { $section = 'user';  continue }
        if ($line -match '^password\s*:')            { continue }
        $name = ($line -replace '\(.*?\)', '').Trim().Split(' ')[0]
        if (-not $name) { continue }
        switch ($section) { 'admin' { $admins += $name } 'user' { $users += $name } }
    }
    $all = @($admins + $users | Sort-Object -Unique)
    if ($all.Count -eq 0) { Log "  No names found in $authFile. Check the section headers." Red; return $null }
    return [pscustomobject]@{ Admins = $admins; Users = $users; All = $all }
}

function M-ChangePasswords {
    Run-Module 'Change user passwords' {
        $auth = Read-AuthFile
        if (-not $auth) { return }
        $me = $env:USERNAME
        $targets = @(Get-LocalUser | Where-Object { $auth.All -contains $_.Name -and $_.Name -ne $me } | ForEach-Object Name)
        if ($targets.Count -eq 0) { Log '  No authorized accounts to change (other than you).' Yellow; return }
        Log "  Will change passwords for: $($targets -join ', ')"
        Log "  Your account ($me) is NOT changed." DarkGray
        Log '  WRITE THE NEW PASSWORD DOWN for your team before continuing.' Yellow
        if (-not (Ask '  Set one new strong password for all of them?')) { Log '  Skipped' DarkGray; return }
        for ($try = 1; $try -le 3; $try++) {
            $p1 = Read-Host '  New password (12+ chars, upper, lower, number, symbol)' -AsSecureString
            $p2 = Read-Host '  Type it again' -AsSecureString
            $plain1 = [System.Net.NetworkCredential]::new('', $p1).Password
            $plain2 = [System.Net.NetworkCredential]::new('', $p2).Password
            if ($plain1 -ne $plain2) { Log '  Passwords did not match. Try again.' Yellow; continue }
            $strong = $plain1.Length -ge 12 -and $plain1 -cmatch '[A-Z]' -and $plain1 -cmatch '[a-z]' -and $plain1 -match '\d' -and $plain1 -match '[^A-Za-z0-9]'
            if (-not $strong) { Log '  Too weak. Needs 12+ chars with upper, lower, number and symbol.' Yellow; continue }
            $plain1 = $null; $plain2 = $null
            foreach ($t in $targets) {
                UA-Do "password changed for $t" { Set-LocalUser -Name $t -Password $p1 }
            }
            Log '  Passwords are not saved in the log.' DarkGray
            return
        }
        Log '  Gave up after 3 tries. No passwords changed.' Yellow
    }
}

function M-UserRights {
    Run-Module 'User rights assignment' {
        $A = '*S-1-5-32-544'; $U = '*S-1-5-32-545'; $G = '*S-1-5-32-546'; $RDU = '*S-1-5-32-555'
        $want = [ordered]@{
            'SeTrustedCredManAccessPrivilege'   = @('', 'Access Credential Manager as trusted caller')
            'SeTcbPrivilege'                    = @('', 'Act as part of the operating system')
            'SeCreateTokenPrivilege'            = @('', 'Create a token object')
            'SeCreatePermanentPrivilege'        = @('', 'Create permanent shared objects')
            'SeLockMemoryPrivilege'             = @('', 'Lock pages in memory')
            'SeNetworkLogonRight'               = @("$A,$U", 'Access this computer from the network')
            'SeInteractiveLogonRight'           = @("$A,$U", 'Allow log on locally')
            'SeRemoteInteractiveLogonRight'     = @("$A,$RDU", 'Allow log on through Remote Desktop')
            'SeBackupPrivilege'                 = @($A, 'Back up files and directories')
            'SeRestorePrivilege'                = @($A, 'Restore files and directories')
            'SeDebugPrivilege'                  = @($A, 'Debug programs')
            'SeTakeOwnershipPrivilege'          = @($A, 'Take ownership of files')
            'SeLoadDriverPrivilege'             = @($A, 'Load and unload device drivers')
            'SeSecurityPrivilege'               = @($A, 'Manage auditing and security log')
            'SeSystemEnvironmentPrivilege'      = @($A, 'Modify firmware environment values')
            'SeRemoteShutdownPrivilege'         = @($A, 'Force shutdown from a remote system')
            'SeShutdownPrivilege'               = @("$A,$U", 'Shut down the system')
            'SeDenyNetworkLogonRight'           = @($G, 'Deny access from the network')
            'SeDenyInteractiveLogonRight'       = @($G, 'Deny log on locally')
            'SeDenyRemoteInteractiveLogonRight' = @($G, 'Deny log on through Remote Desktop')
            'SeDenyBatchLogonRight'             = @($G, 'Deny log on as a batch job')
            'SeDenyServiceLogonRight'           = @($G, 'Deny log on as a service')
        }
        function Show-Sids($v) {
            if (-not $v) { return '(nobody)' }
            ($v -split ',' | ForEach-Object {
                $s = $_.Trim().TrimStart('*')
                try { ([Security.Principal.SecurityIdentifier]$s).Translate([Security.Principal.NTAccount]).Value }
                catch { $s }
            }) -join ', '
        }
        Ensure-Backup
        $cfg = Join-Path $BakDir 'userrights_before.inf'
        secedit /export /cfg $cfg /areas USER_RIGHTS | Out-Null
        if (-not (Test-Path $cfg)) { Log '  Could not export current user rights.' Red; return }
        $current = @{}
        foreach ($l in Get-Content $cfg) {
            if ($l -match '^\s*(Se\w+)\s*=\s*(.*)$') { $current[$matches[1]] = $matches[2].Trim() }
        }
        $changes = @()
        foreach ($k in $want.Keys) {
            $cur = if ($current.ContainsKey($k)) { $current[$k] } else { '' }
            $new = $want[$k][0]
            $norm = { param($x) (($x -split ',') | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Sort-Object) -join ',' }
            if ((& $norm $cur) -ne (& $norm $new)) {
                $changes += $k
                Log "  $($want[$k][1])" Magenta
                Log "      now: $(Show-Sids $cur)"
                Log "      new: $(Show-Sids $new)"
            }
        }
        if ($changes.Count -eq 0) { Log '  All user rights already match.' Green; return }
        Log '  Check the README: if a user/group needs one of these rights, answer n.' Yellow
        if (-not (Ask "  Apply these $($changes.Count) user rights changes?")) { Log '  Skipped' DarkGray; return }
        $inf = @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1', '[Privilege Rights]')
        foreach ($k in $changes) { $inf += "$k = $($want[$k][0])" }
        $new = Join-Path $env:TEMP "userrights_$Stamp.inf"
        $db  = Join-Path $env:TEMP "userrights_$Stamp.sdb"
        $inf | Set-Content $new -Encoding Unicode
        secedit /configure /db $db /cfg $new /areas USER_RIGHTS /quiet | Out-Null
        Remove-Item $new, $db -ErrorAction SilentlyContinue
        Log "  Applied. Backup: $cfg" Green
        Log '  Undo: secedit /configure /db undo.sdb /cfg <backup file> /areas USER_RIGHTS' DarkGray
    }
}

function M-MoreSecurity {
    Run-Module 'More security options' {
        $sys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        $me  = $env:USERNAME
        foreach ($b in 'Guest','Administrator') {
            if ($b -eq $me) { Log "  Skipping rename of $b (you are logged in as it)" Yellow; continue }
            if (-not (Get-LocalUser -Name $b -ErrorAction SilentlyContinue)) { continue }
            if (Ask "  Rename the built-in $b account?") {
                $newName = (Read-Host "    New name for $b").Trim()
                if ($newName) { UA-Do "renamed $b to $newName" { Rename-LocalUser -Name $b -NewName $newName } }
                else { Log '    No name given, skipped' DarkGray }
            }
        }
        if (Ask '  Block shutting down from the login screen without signing in?') {
            Set-Reg $sys 'ShutdownWithoutLogon' 0
        }
        if (Ask '  Use NTLMv2 only (LAN Manager authentication level)?') {
            Set-Reg $lsa 'LmCompatibilityLevel' 5
        }
        if (Ask '  Do not store network passwords, block null sessions, force audit subcategories?') {
            Set-Reg $lsa 'DisableDomainCreds' 1
            Set-Reg $lsa 'SCENoApplyLegacyAuditPolicy' 1
            Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'RestrictNullSessAccess' 1
        }
        if (Ask '  Add a logon warning message?') {
            Set-Reg $sys 'legalnoticecaption' 'Authorized Use Only' 'String'
            Set-Reg $sys 'legalnoticetext' 'This system is for authorized users only. Activity may be monitored and reported.' 'String'
        }
    }
}

function M-DefenderExclusions {
    Run-Module 'Defender exclusions' {
        $found = 0
        try {
            $pref = Get-MpPreference -ErrorAction Stop
            $map = @{ ExclusionPath = 'path'; ExclusionExtension = 'extension'; ExclusionProcess = 'process'; ExclusionIpAddress = 'IP address' }
            foreach ($prop in $map.Keys) {
                foreach ($v in @($pref.$prop)) {
                    if (-not $v -or $v -like 'N/A*') { continue }
                    $found++
                    Log "  EXCLUDED $($map[$prop]): $v" Red
                    if (Ask "    Remove this exclusion?") {
                        $p = @{ $prop = $v; ErrorAction = 'Stop' }
                        UA-Do "removed exclusion $v" { Remove-MpPreference @p }
                    }
                }
            }
        } catch { Log "  Could not read Defender settings: $($_.Exception.Message)" Yellow }
        foreach ($kind in 'Paths','Extensions','Processes','IpAddresses') {
            $key = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\$kind"
            if (-not (Test-Path $key)) { continue }
            $props = (Get-Item $key).Property
            foreach ($v in $props) {
                $found++
                Log "  POLICY EXCLUSION ($kind): $v" Red
                if (Ask "    Remove this policy exclusion?") {
                    UA-Do "removed policy exclusion $v" { Remove-ItemProperty -Path $key -Name $v }
                }
            }
        }
        if ($found -eq 0) { Log '  No exclusions found (good)' Green }
    }
}

function M-Features {
    Run-Module 'Windows features' {
        Log '  CHECK THE README. Skip anything it says is needed.' Yellow
        $features = [ordered]@{
            'TelnetClient'                         = 'Telnet Client'
            'TFTP'                                 = 'TFTP Client'
            'SMB1Protocol'                         = 'SMB 1.0 (all)'
            'SMB1Protocol-Client'                  = 'SMB 1.0 Client'
            'SMB1Protocol-Server'                  = 'SMB 1.0 Server'
            'SimpleTCP'                            = 'Simple TCP/IP services'
            'MicrosoftWindowsPowerShellV2Root'     = 'PowerShell 2.0 (downgrade attacks)'
            'MicrosoftWindowsPowerShellV2'         = 'PowerShell 2.0 engine'
            'Internet-Explorer-Optional-amd64'     = 'Internet Explorer'
            'IIS-WebServerRole'                    = 'IIS web server  (README may need this!)'
            'IIS-FTPServer'                        = 'IIS FTP server  (README may need this!)'
            'TFTPServer'                           = 'TFTP Server'
        }
        try { $all = Get-WindowsOptionalFeature -Online -ErrorAction Stop }
        catch { Log "  Could not list features: $($_.Exception.Message)" Red; return }
        $any = $false
        foreach ($f in $features.Keys) {
            $st = $all | Where-Object FeatureName -eq $f
            if (-not $st -or $st.State -ne 'Enabled') { continue }
            $any = $true
            Log "  ON: $($features[$f]) ($f)" Magenta
            if (Ask "    Turn off $($features[$f])?") {
                UA-Do "turned off $f (restart to finish)" { Disable-WindowsOptionalFeature -Online -FeatureName $f -NoRestart | Out-Null }
            }
        }
        try {
            Get-WindowsCapability -Online -ErrorAction Stop |
                Where-Object { $_.State -eq 'Installed' -and $_.Name -match '^(SNMP|WMI-SNMP|OpenSSH\.Server)' } |
                ForEach-Object {
                    $any = $true
                    $cap = $_.Name
                    Log "  INSTALLED: $cap  (README may need SSH)" Magenta
                    if (Ask "    Remove ${cap}?") { UA-Do "removed $cap" { Remove-WindowsCapability -Online -Name $cap | Out-Null } }
                }
        } catch { Log "  Could not list optional capabilities: $($_.Exception.Message)" Yellow }
        if (-not $any) { Log '  None of the risky features are on (good)' Green }
    }
}

function M-AppUpdates {
    Run-Module 'Update apps (winget)' {
        $wg = Get-Command winget -ErrorAction SilentlyContinue
        if (-not $wg) {
            Log '  winget not found. Update apps by hand (Help > About in each app), or install App Installer from the Store.' Yellow
            return
        }
        Log '  Checking for app updates (needs internet)...'
        $list = & winget upgrade --accept-source-agreements 2>&1 | Out-String
        Write-Host $list
        Add-Content -Path $LogFile -Value $list -ErrorAction SilentlyContinue
        if ($list -match 'No installed package found matching|No applicable upgrade') { Log '  Everything is up to date' Green; return }
        Log '  The README may say to keep an app at a certain version. If so, answer n and update the others by hand.' Yellow
        if (-not (Ask '  Update ALL of these apps now? (can take several minutes)')) { Log '  Skipped' DarkGray; return }
        & winget upgrade --all --silent --accept-package-agreements --accept-source-agreements 2>&1 |
            ForEach-Object { Write-Host $_; Add-Content -Path $LogFile -Value $_ -ErrorAction SilentlyContinue }
        Log '  winget finished. Some apps may need to be closed or the computer restarted.' Green
    }
}

function M-Cleanup {
    Run-Module 'Clean up shares, tasks, startup, hosts, firewall rules' {
        Log '  Everything here asks first. CHECK THE README for shares/programs it needs.' Yellow
        Ensure-Backup

        Log '  --- Shares ---' Yellow
        $shares = @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '^(ADMIN\$|IPC\$|print\$|[A-Z]\$)$' })
        if ($shares.Count -eq 0) { Log '  No extra shares' Green }
        foreach ($s in $shares) {
            Log "  SHARE: $($s.Name) -> $($s.Path)" Magenta
            $sn = $s.Name
            if (Ask "    Remove share ${sn}? (the folder itself is kept)") { UA-Do "removed share $sn" { Remove-SmbShare -Name $sn -Force } }
        }

        Log '  --- Non-Microsoft scheduled tasks ---' Yellow
        $tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\*' })
        if ($tasks.Count -eq 0) { Log '  None' Green }
        foreach ($t in $tasks) {
            $runs = ($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join '; '
            Log "  TASK: $($t.TaskPath)$($t.TaskName)  [$($t.State)]  runs: $runs" Magenta
            $tn = $t.TaskName; $tp = $t.TaskPath
            if (Ask "    Disable task ${tn}?") {
                UA-Do "disabled task $tn" { Disable-ScheduledTask -TaskName $tn -TaskPath $tp | Out-Null }
                if (Ask "    Also DELETE task ${tn}? (can't be undone)") {
                    UA-Do "deleted task $tn" { Unregister-ScheduledTask -TaskName $tn -TaskPath $tp -Confirm:$false }
                }
            }
        }

        Log '  --- Startup programs (Run keys) ---' Yellow
        $runKeys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
                   'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
                   'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
                   'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
                   'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
        $anyRun = $false
        foreach ($k in $runKeys) {
            if (-not (Test-Path $k)) { continue }
            $item = Get-Item $k
            foreach ($v in $item.Property) {
                $anyRun = $true
                $cmd = $item.GetValue($v)
                Log "  STARTUP: $v = $cmd   ($k)" Magenta
                if (Ask "    Remove startup entry ${v}?") {
                    Add-Content -Path (Join-Path $BakDir 'startup_removed.txt') -Value "$k | $v | $cmd"
                    UA-Do "removed startup entry $v (saved in backup folder)" { Remove-ItemProperty -Path $k -Name $v }
                }
            }
        }
        $folders = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
                   "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
        foreach ($f in $folders) {
            if (-not (Test-Path $f)) { continue }
            foreach ($file in Get-ChildItem $f -File -Force -ErrorAction SilentlyContinue | Where-Object Name -ne 'desktop.ini') {
                $anyRun = $true
                Log "  STARTUP FILE: $($file.FullName)" Magenta
                $fp = $file.FullName
                if (Ask "    Move it to the backup folder?") {
                    UA-Do "moved $($file.Name) to backup folder" { Move-Item -LiteralPath $fp -Destination $BakDir -Force }
                }
            }
        }
        if (-not $anyRun) { Log '  No startup entries' Green }

        Log '  --- Hosts file ---' Yellow
        $hosts = "$env:SystemRoot\System32\drivers\etc\hosts"
        $entries = @(Get-Content $hosts -ErrorAction SilentlyContinue | Where-Object { $_ -notmatch '^\s*#' -and $_.Trim() })
        if ($entries.Count -eq 0) { Log '  Hosts file is clean' Green }
        else {
            $entries | ForEach-Object { Log "  HOSTS: $_" Magenta }
            if (Ask '  Reset the hosts file to the Windows default? (a backup is kept)') {
                UA-Do 'hosts file reset' {
                    Copy-Item $hosts (Join-Path $BakDir 'hosts_before') -Force
                    Set-Content -Path $hosts -Value "# Copyright (c) 1993-2009 Microsoft Corp.`r`n#`r`n# localhost name resolution is handled within DNS itself.`r`n#`t127.0.0.1       localhost`r`n#`t::1             localhost" -Encoding ASCII
                }
            }
        }

        Log '  --- Custom inbound firewall ALLOW rules ---' Yellow
        $rules = @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction SilentlyContinue |
                   Where-Object { -not $_.Group })
        if ($rules.Count -eq 0) { Log '  None (only built-in Windows rules)' Green }
        foreach ($r in $rules) {
            $app  = ($r | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue).Program
            $port = ($r | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue)
            Log "  RULE: $($r.DisplayName)  program=$app  port=$($port.Protocol) $($port.LocalPort)" Magenta
            $rn = $r.Name
            if (Ask '    Disable this rule?') { UA-Do "disabled rule $($r.DisplayName)" { Disable-NetFirewallRule -Name $rn } }
        }
    }
}

function M-ScreenLock {
    Run-Module 'Screen lock' {
        if (-not (Ask '  Lock the computer after 15 minutes of no activity (and screen saver with password)?')) { Log '  Skipped' DarkGray; return }
        Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs' 900
        $cp = 'HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop'
        Set-Reg $cp 'ScreenSaveActive' '1' 'String'
        Set-Reg $cp 'ScreenSaverIsSecure' '1' 'String'
        Set-Reg $cp 'ScreenSaveTimeOut' '600' 'String'
        Log '  Applies to everyone after restart (screen saver part is for your account).' DarkGray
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
    '12' = @('Change all user passwords',        { M-ChangePasswords })
    '13' = @('User rights assignment',           { M-UserRights })
    '14' = @('More security options (rename accounts, NTLMv2, logon message)', { M-MoreSecurity })
    '15' = @('Defender exclusions',              { M-DefenderExclusions })
    '16' = @('Turn off risky Windows features',  { M-Features })
    '17' = @('Update all apps (winget)',         { M-AppUpdates })
    '18' = @('Clean up shares, tasks, startup, hosts, firewall rules', { M-Cleanup })
    '19' = @('Screen lock',                      { M-ScreenLock })
}

while ($true) {
    Write-Host ''
    Write-Host '------------- MENU -------------' -ForegroundColor Cyan
    foreach ($k in $menu.Keys) { Write-Host ("  {0,2}) {1}" -f $k, $menu[$k][0]) }
    Write-Host '   A) Run 2-8, 10-11, 13-16, 19 (each still asks)'
    Write-Host '   Q) Quit'
    $choice = (Read-Host 'Pick').Trim().ToUpper()
    if ($choice -eq 'Q') { break }
    if ($choice -eq 'A') {
        foreach ($k in '2','3','4','5','6','7','8','10','11','13','14','15','16','19') { & $menu[$k][1] }
        continue
    }
    if ($menu.Contains($choice)) { & $menu[$choice][1] } else { Write-Host 'Not an option' -ForegroundColor Yellow }
}

Log ''
Log "Done. Log: $LogFile   Backups/reports: $BakDir" Cyan
Log 'Some changes (UAC, SMB) need a restart. Check your score after restarting.' Cyan
