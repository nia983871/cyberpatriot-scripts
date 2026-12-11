$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host 'Please run this script in PowerShell as Administrator.' -ForegroundColor Red
    exit 1
}

$CurrentUser = $env:USERNAME
$IsDC        = (Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4
$BuiltIn     = @('Administrator','Guest','DefaultAccount','WDAGUtilityAccount','krbtgt')
$LogFile     = Join-Path ([Environment]::GetFolderPath('Desktop')) "CP_Users_Log_$(Get-Date -Format 'yyyyMMdd_HHmmss').txt"
Start-Transcript -Path $LogFile -Append | Out-Null

function Confirm-Step([string]$Message) {
    $answer = Read-Host "$Message [y/N]"
    return ($answer -match '^(y|yes)$')
}

function Read-List([string]$Prompt) {
    $raw = Read-Host $Prompt
    if ([string]::IsNullOrWhiteSpace($raw)) { return @() }
    return @($raw -split '[,\s]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
}

Write-Host ''
Write-Host 'CyberPatriot - Unauthorized user cleanup' -ForegroundColor Cyan
Write-Host ("Server type: " + $(if ($IsDC) { 'DOMAIN CONTROLLER (Active Directory)' } else { 'Local users' }))
Write-Host "You are logged in as: $CurrentUser (never changed)"
Write-Host ''

if ($IsDC) {
    Import-Module ActiveDirectory -ErrorAction Stop
    $existing = @(Get-ADUser -Filter * | Select-Object -ExpandProperty SamAccountName)
} else {
    $existing = @(Get-LocalUser | Select-Object -ExpandProperty Name)
}
Write-Host 'Accounts on this machine:' -ForegroundColor Cyan
$existing | Sort-Object | ForEach-Object { Write-Host "  $_" }
Write-Host ''

do {
    $AuthAdmins = Read-List 'Type the AUTHORIZED ADMINISTRATORS from the README (separate with commas or spaces)'
    $AuthUsers  = Read-List 'Type the AUTHORIZED STANDARD USERS from the README (separate with commas or spaces)'
    if ($AuthAdmins -notcontains $CurrentUser) { $AuthAdmins += $CurrentUser }
    Write-Host "Admins: $($AuthAdmins -join ', ')" -ForegroundColor Green
    Write-Host "Users : $($AuthUsers -join ', ')" -ForegroundColor Green
} until (Confirm-Step 'Are these lists correct?')

$Allowed = @($AuthAdmins + $AuthUsers)

foreach ($name in ($Allowed | Select-Object -Unique)) {
    if ($existing -notcontains $name) {
        Write-Host "[!] README user '$name' does not exist on this machine. Check spelling or create it if the README asks." -ForegroundColor Yellow
    }
}

Write-Host ''
Write-Host '--- Step 1: Unauthorized accounts ---' -ForegroundColor Cyan
$found = 0
foreach ($name in $existing) {
    if ($BuiltIn -contains $name -or $Allowed -contains $name -or $name -eq $CurrentUser) { continue }
    $found++
    Write-Host "[!] '$name' is NOT in the README." -ForegroundColor Yellow
    if (Confirm-Step "    Delete '$name'?") {
        try {
            if ($IsDC) { Remove-ADUser -Identity $name -Confirm:$false } else { Remove-LocalUser -Name $name }
            Write-Host "[OK] Deleted $name" -ForegroundColor Green
        } catch {
            Write-Host "[X] Could not delete ${name}: $($_.Exception.Message)" -ForegroundColor Red
        }
    }
}
if ($found -eq 0) { Write-Host '[OK] No unauthorized accounts found.' -ForegroundColor Green }

Write-Host ''
Write-Host '--- Step 2: Unauthorized administrators ---' -ForegroundColor Cyan
if ($IsDC) {
    $groups = 'Domain Admins','Enterprise Admins','Schema Admins','Administrators',
              'Account Operators','Backup Operators','Server Operators','Print Operators',
              'Group Policy Creator Owners','DnsAdmins'
    foreach ($g in $groups) {
        $members = Get-ADGroupMember -Identity $g -ErrorAction SilentlyContinue | Where-Object objectClass -eq 'user'
        foreach ($m in $members) {
            $name = $m.SamAccountName
            if ($name -eq 'Administrator' -or $name -eq $CurrentUser) { continue }
            if ($AuthAdmins -contains $name -and $g -in 'Domain Admins','Administrators') { continue }
            Write-Host "[!] '$name' is in '$g'." -ForegroundColor Yellow
            if (Confirm-Step "    Remove '$name' from '$g'?") {
                Remove-ADGroupMember -Identity $g -Members $m -Confirm:$false
                Write-Host "[OK] Removed $name from $g" -ForegroundColor Green
            }
        }
    }
    $da = @(Get-ADGroupMember 'Domain Admins' | Select-Object -ExpandProperty SamAccountName)
    foreach ($a in $AuthAdmins) {
        if ($da -notcontains $a -and $existing -contains $a) {
            if (Confirm-Step "README admin '$a' is not in Domain Admins. Add?") {
                Add-ADGroupMember 'Domain Admins' -Members $a
                Write-Host "[OK] Added $a to Domain Admins" -ForegroundColor Green
            }
        }
    }
} else {
    try {
        $members = Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop
        foreach ($m in $members) {
            if ($m.ObjectClass -ne 'User') { continue }
            $short = ($m.Name -split '\\')[-1]
            if ($short -eq 'Administrator' -or $short -eq $CurrentUser -or $AuthAdmins -contains $short) { continue }
            Write-Host "[!] '$short' is an administrator but the README does not say so." -ForegroundColor Yellow
            if (Confirm-Step "    Remove '$short' from Administrators?") {
                Remove-LocalGroupMember -Group 'Administrators' -Member $m.Name
                Write-Host "[OK] Removed $short" -ForegroundColor Green
            }
        }
        $adminNames = @(Get-LocalGroupMember -Group 'Administrators' | ForEach-Object { ($_.Name -split '\\')[-1] })
        foreach ($a in $AuthAdmins) {
            if ($adminNames -notcontains $a -and $existing -contains $a) {
                if (Confirm-Step "README admin '$a' is not an administrator. Add?") {
                    Add-LocalGroupMember -Group 'Administrators' -Member $a
                    Write-Host "[OK] Added $a" -ForegroundColor Green
                }
            }
        }
    } catch {
        Write-Host "[X] Could not read the Administrators group: $($_.Exception.Message). Check it in lusrmgr.msc." -ForegroundColor Red
    }
}

Write-Host ''
Write-Host 'Done. Refresh the Scoring Report to check your points.' -ForegroundColor Cyan
Stop-Transcript | Out-Null
Write-Host "Log saved to $LogFile"
