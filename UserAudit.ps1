param(
    [string]$AuthFile = "$PSScriptRoot\authorized.txt",
    [switch]$Fix
)

$ErrorActionPreference = 'Continue'
$LogFile = "$PSScriptRoot\UserAudit_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"
$Me      = $env:USERNAME
$BuiltIn = @('Administrator','Guest','DefaultAccount','WDAGUtilityAccount')

function Log($msg, $color = 'White') {
    Write-Host $msg -ForegroundColor $color
    Add-Content -Path $LogFile -Value "[$(Get-Date -Format 'HH:mm:ss')] $msg"
}

function Confirm($question) {
    if (-not $Fix) { return $false }
    $a = Read-Host "$question [y/N]"
    return ($a -match '^(y|yes)$')
}

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
          ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "Run this from an Administrator PowerShell window." -ForegroundColor Red
    exit 1
}

if (-not (Test-Path $AuthFile)) {
    Write-Host "Can't find $AuthFile. Paste the README's authorized user lists into it." -ForegroundColor Red
    exit 1
}

$AuthAdmins = @()
$AuthUsers  = @()
$section    = $null

foreach ($raw in Get-Content $AuthFile) {
    $line = $raw.Trim()
    if ($line -eq '') { continue }
    if ($line -match 'administrators?\s*:?\s*$') { $section = 'admin'; continue }
    if ($line -match 'users?\s*:?\s*$')          { $section = 'user';  continue }
    if ($line -match '^password\s*:')            { continue }
    $name = ($line -replace '\(.*?\)', '').Trim().Split(' ')[0]
    if (-not $name) { continue }
    switch ($section) {
        'admin' { $AuthAdmins += $name }
        'user'  { $AuthUsers  += $name }
    }
}

$AuthAll = @($AuthAdmins + $AuthUsers | Sort-Object -Unique)

if ($AuthAll.Count -eq 0) {
    Write-Host "No names found in $AuthFile. Check the section headers." -ForegroundColor Red
    exit 1
}

Log "=== CyberPatriot User Audit  $(Get-Date) ===" Cyan
Log "Mode: $(if ($Fix) {'FIX (confirm each change)'} else {'AUDIT ONLY'})" Cyan
Log "Authorized admins: $($AuthAdmins -join ', ')"
Log "Authorized users : $($AuthUsers -join ', ')"
Log "Running as       : $Me (never modified by this script)"
Log ""

$Local = Get-LocalUser

function Get-GroupMembers($group) {
    try {
        Get-LocalGroupMember -Group $group -ErrorAction Stop |
            Where-Object { $_.ObjectClass -eq 'User' } |
            ForEach-Object { ($_.Name -split '\\')[-1] }
    } catch {

        $out = net localgroup $group 2>$null
        $start = [array]::IndexOf($out, ($out | Where-Object { $_ -match '^-+$' } | Select-Object -First 1))
        if ($start -lt 0) { return @() }
        $out[($start + 1)..($out.Count - 1)] |
            Where-Object { $_ -and $_ -notmatch 'command completed' } |
            ForEach-Object { ($_.Trim() -split '\\')[-1] }
    }
}

$CurrentAdmins = @(Get-GroupMembers 'Administrators')
$issues = 0

Log "--- [1] Accounts not on the README ---" Yellow
foreach ($u in $Local) {
    if ($BuiltIn -contains $u.Name -or $u.Name -eq $Me) { continue }
    if ($AuthAll -notcontains $u.Name) {
        $issues++
        Log "  UNAUTHORIZED: $($u.Name) (Enabled=$($u.Enabled))" Red
        if (Confirm "    Disable $($u.Name)?") {
            Disable-LocalUser -Name $u.Name; Log "    -> disabled $($u.Name)" Green
            if (Confirm "    Also DELETE $($u.Name)? (check forensics questions first)") {
                Remove-LocalUser -Name $u.Name; Log "    -> deleted $($u.Name)" Green
            }
        }
    }
}

Log "--- [2] README accounts missing from the machine ---" Yellow
foreach ($name in $AuthAll) {
    if (-not ($Local | Where-Object Name -eq $name)) {
        $issues++
        Log "  MISSING: $name" Red
        if (Confirm "    Create account ${name}?") {
            $pw = Read-Host "    Password for $name" -AsSecureString
            New-LocalUser -Name $name -Password $pw | Out-Null
            Add-LocalGroupMember -Group 'Users' -Member $name -ErrorAction SilentlyContinue
            Log "    -> created $name" Green
        }
    }
}

Log "--- [3] Administrators group ---" Yellow
Log "  Current members: $($CurrentAdmins -join ', ')"
foreach ($a in $CurrentAdmins) {
    if ($a -eq $Me -or $a -eq 'Administrator') { continue }
    if ($AuthAdmins -notcontains $a) {
        $issues++
        Log "  NOT AN AUTHORIZED ADMIN: $a" Red
        if (Confirm "    Remove $a from Administrators?") {
            Remove-LocalGroupMember -Group 'Administrators' -Member $a
            Log "    -> removed $a from Administrators" Green
        }
    }
}
foreach ($a in $AuthAdmins) {
    if ($a -eq $Me) { continue }
    if ($CurrentAdmins -notcontains $a -and ($Local | Where-Object Name -eq $a)) {
        $issues++
        Log "  SHOULD BE ADMIN BUT ISN'T: $a" Red
        if (Confirm "    Add $a to Administrators?") {
            Add-LocalGroupMember -Group 'Administrators' -Member $a
            Log "    -> added $a to Administrators" Green
        }
    }
}

Log "--- [4] Other privileged groups (review by hand) ---" Yellow
foreach ($g in 'Remote Desktop Users','Backup Operators','Power Users','Remote Management Users','Hyper-V Administrators') {
    $m = @(Get-GroupMembers $g)
    if ($m.Count -gt 0) {
        Log "  $g : $($m -join ', ')" Magenta
        foreach ($x in $m) {
            if ($x -eq $Me) { continue }
            if (Confirm "    Remove $x from '$g'?") {
                Remove-LocalGroupMember -Group $g -Member $x
                Log "    -> removed $x from $g" Green
            }
        }
    }
}

Log "--- [5] Built-in accounts ---" Yellow
foreach ($b in 'Guest','Administrator') {
    $acct = $Local | Where-Object Name -eq $b
    if ($acct -and $acct.Enabled -and $b -ne $Me) {
        $issues++
        Log "  $b is ENABLED" Red
        if (Confirm "    Disable ${b}?") { Disable-LocalUser -Name $b; Log "    -> disabled $b" Green }
    } elseif ($acct) {
        Log "  $b is disabled (good)" Green
    }
}

Log "--- [6] Password settings on authorized accounts ---" Yellow
foreach ($u in ($Local | Where-Object { $AuthAll -contains $_.Name })) {
    if (-not $u.Enabled) {
        $issues++
        Log "  $($u.Name) is DISABLED but authorized" Red
        if (Confirm "    Enable $($u.Name)?") { Enable-LocalUser -Name $u.Name; Log "    -> enabled $($u.Name)" Green }
    }
    if (-not $u.PasswordRequired) {
        $issues++
        Log "  $($u.Name): password NOT required" Red
        if (Confirm "    Require a password for $($u.Name)?") {
            net user $u.Name /passwordreq:yes | Out-Null; Log "    -> password now required for $($u.Name)" Green
        }
    }
    if ($null -eq $u.PasswordExpires -and $u.Name -ne $Me) {
        $issues++
        Log "  $($u.Name): password NEVER expires" Red
        if (Confirm "    Make $($u.Name)'s password expire?") {
            Set-LocalUser -Name $u.Name -PasswordNeverExpires $false; Log "    -> expiration on for $($u.Name)" Green
        }
    }
    if (-not $u.UserMayChangePassword) {
        $issues++
        Log "  $($u.Name): user CANNOT change own password" Red
        if (Confirm "    Allow $($u.Name) to change their password?") {
            Set-LocalUser -Name $u.Name -UserMayChangePassword $true; Log "    -> fixed for $($u.Name)" Green
        }
    }
}

Log ""
Log "=== Done. $issues issue(s) found. Log saved to $LogFile ===" Cyan
if (-not $Fix -and $issues -gt 0) { Log "Re-run with -Fix to fix them one at a time." Cyan }
