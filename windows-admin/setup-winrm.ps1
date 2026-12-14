<#
.SYNOPSIS
    Enable WinRM over HTTPS on this Windows machine.

.DESCRIPTION
    Run this script in an elevated PowerShell window (Run as Administrator).
    It enables PowerShell remoting, creates an HTTPS listener with a
    self-signed certificate, opens TCP port 5986 and exports the certificate
    so a client can trust it.

    WinRM is useful when the client is also PowerShell. For simple shell
    access, prefer setup-openssh.ps1.

.EXAMPLE
    .\setup-winrm.ps1

.EXAMPLE
    .\setup-winrm.ps1 -HttpsPort 5986 -RemoveHttpListener
#>

[CmdletBinding()]
param(
    [int]$HttpsPort = 5986,
    [switch]$RemoveHttpListener,
    [switch]$EnableBasicAuth
)

$ErrorActionPreference = 'Stop'

# --- 0. Check that we are elevated -----------------------------------------
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "This script must run as Administrator. Open PowerShell with 'Run as Administrator'."
}

$hostName = [System.Net.Dns]::GetHostName()

# --- 1. Enable PowerShell remoting ----------------------------------------
Write-Host "Enabling PowerShell remoting..."
Enable-PSRemoting -Force -SkipNetworkProfileCheck

# --- 2. Create an HTTPS listener with a self-signed certificate ------------
# The Keys property is a list, not a string. Join it first, then match.
$httpsListener = Get-ChildItem WSMan:\localhost\Listener |
    Where-Object { ($_.Keys -join ';') -match 'Transport=HTTPS' }

if ($null -eq $httpsListener) {
    Write-Host "Creating a self-signed certificate for $hostName..."
    $cert = New-SelfSignedCertificate `
        -DnsName $hostName `
        -CertStoreLocation 'Cert:\LocalMachine\My' `
        -Type SSLServerAuthentication `
        -NotAfter (Get-Date).AddYears(5)

    New-Item -Path WSMan:\localhost\Listener `
        -Transport HTTPS -Address * `
        -CertificateThumbprint $cert.Thumbprint -Force | Out-Null

    $cerPath = Join-Path $env:USERPROFILE "winrm-$hostName.cer"
    Export-Certificate -Cert $cert -FilePath $cerPath | Out-Null
    Write-Host "HTTPS listener created."
    Write-Host "Certificate thumbprint: $($cert.Thumbprint)"
    Write-Host "Certificate file for the client: $cerPath"
}
else {
    Write-Host "An HTTPS listener already exists. No new listener was created."
}

# --- 3. Open the firewall port --------------------------------------------
$ruleName = 'WinRM-HTTPS-In-TCP'
if ($null -eq (Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -Name $ruleName `
        -DisplayName 'WinRM over HTTPS' `
        -Enabled True -Direction Inbound -Protocol TCP `
        -Action Allow -LocalPort $HttpsPort | Out-Null
    Write-Host "Firewall rule created for TCP port $HttpsPort."
}
else {
    Set-NetFirewallRule -Name $ruleName -Enabled True -Action Allow
    Write-Host "Firewall rule for TCP port $HttpsPort is enabled."
}

# --- 4. Remove the plain HTTP listener if asked ---------------------------
if ($RemoveHttpListener) {
    $httpListener = Get-ChildItem WSMan:\localhost\Listener |
        Where-Object { ($_.Keys -join ';') -match 'Transport=HTTP' }
    foreach ($listener in $httpListener) {
        Remove-Item -Path ("WSMan:\localhost\Listener\" + $listener.Name) -Force -Recurse
    }

    # Close the port that Enable-PSRemoting opened, or it stays open for nothing.
    $httpRule = Get-NetFirewallRule -Name 'WINRM-HTTP-In-TCP*' -ErrorAction SilentlyContinue
    foreach ($r in $httpRule) {
        Disable-NetFirewallRule -Name $r.Name
    }
    Write-Host "Plain HTTP listener removed. Only HTTPS is active."
}

# --- 5. Basic authentication (only over HTTPS, only if you need it) -------
if ($EnableBasicAuth) {
    Set-Item -Path WSMan:\localhost\Service\Auth\Basic -Value $true
    Set-Item -Path WSMan:\localhost\Service\AllowUnencrypted -Value $false
    Write-Host "Basic authentication enabled. Traffic stays encrypted by HTTPS."
}

# --- 6. Show the listeners -------------------------------------------------
Write-Host ""
Write-Host "Active listeners:"
Get-ChildItem WSMan:\localhost\Listener |
    Select-Object @{ Name = 'Transport'; Expression = { if (($_.Keys -join ';') -match 'Transport=HTTPS') { 'HTTPS' } else { 'HTTP' } } }, Name |
    Format-Table -AutoSize

Write-Host "Test it from a client with:"
Write-Host "  .\connect.ps1 -ComputerName $hostName -Mode WinRM -TrustCert"
