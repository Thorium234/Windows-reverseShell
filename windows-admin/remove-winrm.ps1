<#
.SYNOPSIS
    Undo the WinRM over HTTPS setup.

.DESCRIPTION
    This script removes what setup-winrm.ps1 added:
      1. the HTTPS listener on port 5986
      2. the certificate of that listener
      3. the firewall rule WinRM-HTTPS-In-TCP
      4. the automatic start of the WinRM service

    It shows the changes first. It asks before it changes anything. Type yes
    to continue. Any other answer changes nothing.

    The script stops the WinRM service and sets its start type to Manual. That
    is the default on Windows 10 and Windows 11. On Windows Server the default
    is Automatic (Delayed Start). To use that, run:
      Set-Service WinRM -StartupType Automatic

    The certificate file (%USERPROFILE%\winrm-<hostname>.cer) stays on the
    machine. Delete it by hand if you do not need it.

    Run this script in an elevated PowerShell window.

.PARAMETER HttpsPort
    The port of the HTTPS listener to remove. The default is 5986.

.EXAMPLE
    .\remove-winrm.ps1

.EXAMPLE
    .\remove-winrm.ps1 -HttpsPort 5986
#>

[CmdletBinding()]
param(
    [int]$HttpsPort = 5986
)

$ErrorActionPreference = 'Stop'

$script:failed = 0

# --- 0. Check that we are elevated -----------------------------------------
$isElevated = $false
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    $isElevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
catch {
    $isElevated = $false
}

if (-not $isElevated) {
    throw "This script must run as Administrator. Open PowerShell with 'Run as Administrator'."
}

function Get-ListenerValue {
    param($Listener, [string]$Key)

    # The Keys property is a list of strings: "Transport=HTTPS", "Port=5986".
    foreach ($item in $Listener.Keys) {
        if ($item -match ('^' + [regex]::Escape($Key) + '=(.*)$')) { return $Matches[1] }
    }
    return $null
}

function Write-Step {
    param([string]$Tag, [string]$Text, [string]$Fix)

    $color = 'Gray'
    if ($Tag -eq 'done') { $color = 'Green' }
    if ($Tag -eq 'FAIL') { $color = 'Red' }
    Write-Host ("  [{0}] {1}" -f $Tag, $Text) -ForegroundColor $color
    if ($Fix) { Write-Host ("         {0}" -f $Fix) }
}

Write-Host ""
Write-Host "=== Remove the WinRM over HTTPS setup ==="
Write-Host ""

# --- 1. Find what exists ---------------------------------------------------
$listenersError = $null
$allListeners = @()
try {
    $allListeners = @(Get-ChildItem -Path WSMan:\localhost\Listener -ErrorAction Stop)
}
catch {
    $listenersError = $_.Exception.Message
}

$httpsListeners = @()
if (-not $listenersError) {
    $httpsListeners = @($allListeners | Where-Object {
            if (($_.Keys -join ';') -notmatch 'Transport=HTTPS') { return $false }
            [string](Get-ListenerValue -Listener $_ -Key 'Port') -eq [string]$HttpsPort
        })
}

$thumbprints = @()
foreach ($listener in $httpsListeners) {
    $thumbprint = [string](Get-ListenerValue -Listener $listener -Key 'CertificateThumbprint')
    if ($thumbprint) { $thumbprints = @($thumbprints) + $thumbprint }
}
$thumbprints = @($thumbprints | Select-Object -Unique)

$ruleName = 'WinRM-HTTPS-In-TCP'
$rule = $null
try { $rule = Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue } catch { $rule = $null }

$service = Get-Service -Name WinRM -ErrorAction SilentlyContinue

# --- 2. Show the changes ---------------------------------------------------
Write-Host "This script will make these changes:"
Write-Host ""

if ($listenersError) {
    Write-Step 'FAIL' ("Cannot read the WinRM listener list: " + $listenersError) `
        'Run the command again in an elevated window.'
}
elseif ($httpsListeners.Count -eq 0) {
    Write-Step 'skip' "No HTTPS listener on port $HttpsPort."
}
else {
    foreach ($listener in $httpsListeners) {
        Write-Step 'plan' ("Remove the HTTPS listener " + $listener.Name + ".")
    }
}

if ($listenersError) {
    Write-Step 'skip' 'The certificate is not known, because the listener list cannot be read.'
}
elseif ($thumbprints.Count -eq 0) {
    Write-Step 'skip' 'No certificate to remove from the listener.'
}
else {
    foreach ($thumbprint in $thumbprints) {
        Write-Step 'plan' "Remove the certificate $thumbprint from the local machine store."
    }
}

if ($null -eq $rule) {
    Write-Step 'skip' "No firewall rule named $ruleName."
}
else {
    Write-Step 'plan' "Remove the firewall rule $ruleName."
}

if ($null -eq $service) {
    Write-Step 'skip' 'The WinRM service is not on this machine.'
}
else {
    Write-Step 'plan' 'Stop the WinRM service and set its start type to Manual.'
}

Write-Host ""
Write-Host "The certificate file in your profile stays on the machine."
Write-Host ""

if ($listenersError) {
    Write-Host "Nothing was changed. Fix the FAIL line above first." -ForegroundColor Red
    if ($MyInvocation.InvocationName -ne '.') { exit 1 }
    return
}

$answer = Read-Host 'Type yes to continue'
if ($answer -notmatch '^\s*(yes|y)\s*$') {
    Write-Host ""
    Write-Host "Nothing was changed." -ForegroundColor Yellow
    return
}

Write-Host ""
Write-Host "Changes:"
Write-Host ""

# --- 3. Remove the HTTPS listeners ----------------------------------------
foreach ($listener in $httpsListeners) {
    try {
        Remove-Item -Path ("WSMan:\localhost\Listener\" + $listener.Name) -Force -Recurse
        Write-Step 'done' ("Removed the HTTPS listener " + $listener.Name + ".")
    }
    catch {
        $script:failed = $script:failed + 1
        Write-Step 'FAIL' ("Could not remove the listener " + $listener.Name + ": " + $_.Exception.Message) `
            ("Remove it by hand: Remove-Item 'WSMan:\localhost\Listener\" + $listener.Name + "'")
    }
}

# --- 4. Remove the certificates -------------------------------------------
if ($thumbprints.Count -gt 0) {
    $leftovers = @()
    try {
        $leftovers = @(Get-ChildItem -Path WSMan:\localhost\Listener -ErrorAction Stop | ForEach-Object {
                [string](Get-ListenerValue -Listener $_ -Key 'CertificateThumbprint')
            } | Where-Object { $_ })
    }
    catch {
        $leftovers = @()
    }

    foreach ($thumbprint in $thumbprints) {
        if ($leftovers -contains $thumbprint) {
            Write-Step 'skip' "Kept the certificate $thumbprint. Another listener uses it."
            continue
        }
        $certPath = "Cert:\LocalMachine\My\" + $thumbprint
        if (-not (Test-Path $certPath)) {
            Write-Step 'skip' "The certificate $thumbprint is not in the machine store."
            continue
        }
        try {
            Remove-Item -Path $certPath -Force
            Write-Step 'done' "Removed the certificate $thumbprint."
        }
        catch {
            $script:failed = $script:failed + 1
            Write-Step 'FAIL' ("Could not remove the certificate " + $thumbprint + ": " + $_.Exception.Message) `
                'Remove it by hand in certlm.msc, in Personal > Certificates.'
        }
    }
}

# --- 5. Remove the firewall rule ------------------------------------------
if ($null -ne $rule) {
    try {
        Remove-NetFirewallRule -Name $ruleName
        Write-Step 'done' "Removed the firewall rule $ruleName."
    }
    catch {
        $script:failed = $script:failed + 1
        Write-Step 'FAIL' ("Could not remove the firewall rule " + $ruleName + ": " + $_.Exception.Message) `
            ("Remove it by hand: Remove-NetFirewallRule -Name '" + $ruleName + "'")
    }
}

# --- 6. Stop the service and set its start type ----------------------------
if ($null -ne $service) {
    try {
        Stop-Service -Name WinRM -Force -ErrorAction Stop
        Write-Step 'done' 'Stopped the WinRM service.'
    }
    catch {
        $script:failed = $script:failed + 1
        Write-Step 'FAIL' ('Could not stop the WinRM service: ' + $_.Exception.Message) `
            'Run the command again in an elevated window.'
    }

    try {
        Set-Service -Name WinRM -StartupType Manual
        Write-Step 'done' 'Start type of the WinRM service: Manual.'
    }
    catch {
        $script:failed = $script:failed + 1
        Write-Step 'FAIL' ('Could not set the start type: ' + $_.Exception.Message) `
            'Set it by hand: Set-Service WinRM -StartupType Manual'
    }
}

Write-Host ""
if ($script:failed -gt 0) {
    Write-Host ("Done, but {0} step(s) failed. Read the FAIL lines." -f $script:failed) -ForegroundColor Red
    if ($MyInvocation.InvocationName -ne '.') { exit 1 }
    return
}

Write-Host "Done. The WinRM HTTPS setup is removed." -ForegroundColor Green
Write-Host "The self-check now shows FAIL for the listener, the certificate and the firewall rule. That is expected: they are gone."
