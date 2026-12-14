<#
.SYNOPSIS
    Enable WinRM over HTTPS on this Windows machine, and check it.

.DESCRIPTION
    Run this script in an elevated PowerShell window (Run as Administrator).
    It enables PowerShell remoting, creates an HTTPS listener with a
    self-signed certificate, opens TCP port 5986 and exports the certificate
    so a client can trust it.

    At the end the script runs a self-check. It prints PASS or FAIL for each
    part: the WinRM service, the listening port, the HTTPS listener, the
    certificate and the firewall rule. A plain HTTP listener on port 5985
    that is still open shows WARN, because this script leaves it open unless
    you use -RemoveHttpListener.

    Use -SelfCheck to run only the checks. It changes nothing on the machine.
    It also runs in a normal PowerShell window. A check that needs
    administrator rights shows SKIP and a short message.

    WinRM is useful when the client is also PowerShell. For simple shell
    access, prefer setup-openssh.ps1.

.PARAMETER SelfCheck
    Run the checks only. Print PASS, FAIL or SKIP for each part and change
    nothing.

.EXAMPLE
    .\setup-winrm.ps1

.EXAMPLE
    .\setup-winrm.ps1 -SelfCheck

.EXAMPLE
    .\setup-winrm.ps1 -HttpsPort 5986 -RemoveHttpListener
#>

[CmdletBinding()]
param(
    [int]$HttpsPort = 5986,
    [switch]$RemoveHttpListener,
    [switch]$EnableBasicAuth,

    # Run the checks only. Change nothing.
    [switch]$SelfCheck
)

$ErrorActionPreference = 'Stop'

# --- 0. Check that we are elevated -----------------------------------------
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$isElevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# -SelfCheck also runs in a normal window. A check that needs administrator
# rights shows SKIP, so the window never stops with an error.
if (-not $isElevated -and -not $SelfCheck) {
    throw "This script must run as Administrator. Open PowerShell with 'Run as Administrator'."
}

$hostName = [System.Net.Dns]::GetHostName()

$script:checkFailed = 0
$script:checkSkipped = 0
$script:checkNotRun = 0

# Short text for a check that this window cannot run.
$adminOnly = 'Needs an elevated window.'

function Add-CheckResult {
    param(
        [string]$Name,
        [bool]$Pass,
        [string]$Detail,
        [string]$Fix,
        [switch]$Skip,
        [switch]$NotRun,
        [switch]$Warn
    )

    if ($Warn) {
        # A warning is not a failure. It does not change the exit code.
        Write-Host ("  WARN  " + $Name) -ForegroundColor Yellow
        if ($Detail) { Write-Host ("        " + $Detail) }
        if ($Fix) { Write-Host ("        Fix: " + $Fix) }
        return
    }
    if ($Skip) {
        # NotRun: the check cannot run because an earlier check failed. This is
        # not a limit of the window, so do not count it as one.
        if ($NotRun) { $script:checkNotRun = $script:checkNotRun + 1 }
        else { $script:checkSkipped = $script:checkSkipped + 1 }
        Write-Host ("  SKIP  " + $Name) -ForegroundColor Yellow
        if ($Detail) { Write-Host ("        " + $Detail) }
        return
    }
    if ($Pass) {
        Write-Host ("  PASS  " + $Name) -ForegroundColor Green
    }
    else {
        $script:checkFailed = $script:checkFailed + 1
        Write-Host ("  FAIL  " + $Name) -ForegroundColor Red
    }
    if ($Detail) { Write-Host ("        " + $Detail) }
    if (-not $Pass -and $Fix) { Write-Host ("        Fix: " + $Fix) }
}

function Get-ListenerValue {
    param($Listener, [string]$Key)

    # The Keys property is a list of strings: "Transport=HTTPS", "Port=5986".
    foreach ($item in $Listener.Keys) {
        if ($item -match ('^' + [regex]::Escape($Key) + '=(.*)$')) { return $Matches[1] }
    }
    return $null
}

function Invoke-SelfCheck {
    param([int]$HttpsPort)

    $script:checkFailed = 0
    $script:checkSkipped = 0
    $script:checkNotRun = 0
    Write-Host ""
    Write-Host "=== Self-check: WinRM over HTTPS on $env:COMPUTERNAME ==="
    Write-Host ""

    # --- Service ----------------------------------------------------------
    $service = Get-Service -Name WinRM -ErrorAction SilentlyContinue
    if ($null -eq $service) {
        Add-CheckResult -Name 'WinRM service exists' -Pass $false `
            -Detail 'The service is not on this machine.' `
            -Fix 'Run this script again without -SelfCheck.'
    }
    else {
        Add-CheckResult -Name 'WinRM service is running' `
            -Pass ($service.Status -eq 'Running') `
            -Detail ("Status: " + $service.Status + ".") `
            -Fix 'Start-Service WinRM'

        $startType = $null
        try { $startType = $service.StartType } catch { $startType = $null }
        Add-CheckResult -Name 'WinRM service starts automatically' `
            -Pass ($startType -eq 'Automatic') `
            -Detail ("Start type: " + $startType + ".") `
            -Fix 'Set-Service WinRM -StartupType Automatic'
    }

    # --- Listening port ---------------------------------------------------
    $onPort = @(Get-NetTCPConnection -State Listen -LocalPort $HttpsPort -ErrorAction SilentlyContinue)
    if ($onPort.Count -eq 0) {
        Add-CheckResult -Name "A program listens on TCP port $HttpsPort" -Pass $false `
            -Detail 'Nothing listens on this port.' `
            -Fix 'Restart-Service WinRM, then run: winrm enumerate winrm/config/listener'
    }
    else {
        $names = @($onPort | ForEach-Object {
                try { (Get-Process -Id $_.OwningProcess -ErrorAction Stop).ProcessName }
                catch { 'unknown program' }
            } | Select-Object -Unique)
        Add-CheckResult -Name "A program listens on TCP port $HttpsPort" -Pass $true `
            -Detail ("Listening program: " + ($names -join ', ') + ".")
    }

    # --- HTTPS listener ---------------------------------------------------
    $listener = $null
    $thumbprint = ''
    $listenerError = $null
    $allListeners = @()
    try {
        $allListeners = @(Get-ChildItem -Path WSMan:\localhost\Listener -ErrorAction Stop)
        $httpsListeners = @($allListeners | Where-Object { ($_.Keys -join ';') -match 'Transport=HTTPS' })
    }
    catch {
        $allListeners = @()
        $httpsListeners = @()
        $listenerError = $_.Exception.Message
    }

    if ($listenerError) {
        Add-CheckResult -Name 'HTTPS listener exists' -Skip -Detail ($adminOnly + " The listener list could not be read.")
        Add-CheckResult -Name 'HTTPS listener is enabled' -Skip -Detail $adminOnly
        Add-CheckResult -Name "HTTPS listener uses port $HttpsPort" -Skip -Detail $adminOnly
        Add-CheckResult -Name 'HTTPS listener has a certificate' -Skip -Detail $adminOnly
    }
    elseif ($httpsListeners.Count -eq 0) {
        Add-CheckResult -Name 'HTTPS listener exists' -Pass $false `
            -Detail 'No listener with Transport=HTTPS.' `
            -Fix 'Run this script again without -SelfCheck.'
        Add-CheckResult -Name 'HTTPS listener is enabled' -Skip -NotRun -Detail 'There is no HTTPS listener.'
        Add-CheckResult -Name "HTTPS listener uses port $HttpsPort" -Skip -NotRun -Detail 'There is no HTTPS listener.'
        Add-CheckResult -Name 'HTTPS listener has a certificate' -Skip -NotRun -Detail 'There is no HTTPS listener.'
    }
    else {
        $listener = $httpsListeners[0]
        Add-CheckResult -Name 'HTTPS listener exists' -Pass $true -Detail ("Name: " + $listener.Name + ".")

        $enabled = [string](Get-ListenerValue -Listener $listener -Key 'Enabled')
        Add-CheckResult -Name 'HTTPS listener is enabled' `
            -Pass ($enabled -eq 'true') `
            -Detail ("Enabled: " + $enabled + ".") `
            -Fix ("Set-Item -Path 'WSMan:\localhost\Listener\" + $listener.Name + "\Enabled' -Value `$true")

        $listenerPort = [string](Get-ListenerValue -Listener $listener -Key 'Port')
        Add-CheckResult -Name "HTTPS listener uses port $HttpsPort" `
            -Pass ($listenerPort -eq [string]$HttpsPort) `
            -Detail ("Port: " + $listenerPort + ".") `
            -Fix "Re-create the listener with: .\setup-winrm.ps1 -HttpsPort $HttpsPort"

        $thumbprint = [string](Get-ListenerValue -Listener $listener -Key 'CertificateThumbprint')
        Add-CheckResult -Name 'HTTPS listener has a certificate' `
            -Pass ([bool]$thumbprint) `
            -Detail ("Thumbprint: " + $thumbprint + ".") `
            -Fix 'Run this script again without -SelfCheck.'
    }

    # --- Plain HTTP listener ----------------------------------------------
    # The setup leaves the HTTP listener open unless -RemoveHttpListener is used.
    $httpPort = 5985
    $httpListeners = @($allListeners | Where-Object { ($_.Keys -join ';') -match 'Transport=HTTP' })
    $httpOnPort = @($httpListeners | Where-Object {
            [string](Get-ListenerValue -Listener $_ -Key 'Port') -eq [string]$httpPort
        })
    $httpPortOpen = @(Get-NetTCPConnection -State Listen -LocalPort $httpPort -ErrorAction SilentlyContinue)
    if ($httpOnPort.Count -gt 0 -or $httpPortOpen.Count -gt 0) {
        Add-CheckResult -Name "Plain HTTP listener on port $httpPort is open" -Warn `
            -Detail 'WinRM also accepts connections without encryption on this port.' `
            -Fix '.\setup-winrm.ps1 -RemoveHttpListener'
    }
    else {
        Add-CheckResult -Name "Plain HTTP listener on port $httpPort is closed" -Pass $true `
            -Detail 'No plain HTTP listener, and nothing listens on this port.'
    }

    # --- Certificate ------------------------------------------------------
    if (-not $thumbprint) {
        Add-CheckResult -Name 'The certificate is in the machine store' -Skip -NotRun -Detail 'The listener has no certificate.'
        Add-CheckResult -Name 'The certificate has not expired' -Skip -NotRun -Detail 'The listener has no certificate.'
        Add-CheckResult -Name 'The certificate name matches the host' -Skip -NotRun -Detail 'The listener has no certificate.'
    }
    else {
        $cert = $null
        $certError = $null
        try {
            $cert = Get-ChildItem -Path Cert:\LocalMachine\My -ErrorAction Stop |
                Where-Object { $_.Thumbprint -eq $thumbprint } | Select-Object -First 1
        }
        catch {
            $certError = $_.Exception.Message
        }

        if ($certError) {
            Add-CheckResult -Name 'The certificate is in the machine store' -Skip -Detail ($adminOnly + " The store could not be read.")
            Add-CheckResult -Name 'The certificate has not expired' -Skip -Detail $adminOnly
            Add-CheckResult -Name 'The certificate name matches the host' -Skip -Detail $adminOnly
        }
        elseif ($null -eq $cert) {
            Add-CheckResult -Name 'The certificate is in the machine store' -Pass $false `
                -Detail ("No certificate with thumbprint " + $thumbprint + ".") `
                -Fix 'Run this script again without -SelfCheck.'
            Add-CheckResult -Name 'The certificate has not expired' -Skip -NotRun -Detail 'The certificate was not found.'
            Add-CheckResult -Name 'The certificate name matches the host' -Skip -NotRun -Detail 'The certificate was not found.'
        }
        else {
            Add-CheckResult -Name 'The certificate is in the machine store' -Pass $true `
                -Detail ("Subject: " + $cert.Subject + ". Ends: " + $cert.NotAfter.ToString() + ".")
            Add-CheckResult -Name 'The certificate has not expired' `
                -Pass ($cert.NotAfter -gt (Get-Date)) `
                -Detail ("Not after: " + $cert.NotAfter.ToString() + ".") `
                -Fix 'Make a new certificate and listener with: .\setup-winrm.ps1'

            $dnsNames = @()
            if ($null -ne $cert.DnsNameList) {
                $dnsNames = @($cert.DnsNameList | ForEach-Object { [string]$_.Unicode })
            }
            $nameOk = ($dnsNames -contains $hostName)
            if (-not $nameOk) {
                $nameOk = ($cert.Subject -match ('CN=' + [regex]::Escape($hostName) + '($|,)'))
            }
            $nameDetail = $(if ($dnsNames.Count -gt 0) { "Names in the certificate: " + ($dnsNames -join ', ') + "." }
                else { "Subject: " + $cert.Subject + "." }) + " Host name: " + $hostName + "."
            Add-CheckResult -Name 'The certificate name matches the host' `
                -Pass $nameOk -Detail $nameDetail `
                -Fix 'Make the certificate for this host: .\setup-winrm.ps1'
        }
    }

    # --- Firewall rule ----------------------------------------------------
    if (-not $isElevated) {
        Add-CheckResult -Name "Firewall allows TCP port $HttpsPort" -Skip -Detail $adminOnly
    }
    else {
        $rules = @(Get-NetFirewallRule -Name 'WinRM-HTTPS-In-TCP*' -ErrorAction SilentlyContinue)
        $goodRule = $null
        $ruleDetails = New-Object System.Collections.ArrayList
        foreach ($rule in $rules) {
            $portFilter = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule -ErrorAction SilentlyContinue
            $localPorts = @($portFilter.LocalPort)
            $protocol = [string]$portFilter.Protocol
            [void]$ruleDetails.Add(("{0}: Enabled={1}, Direction={2}, Action={3}, Protocol={4}, Port={5}" -f `
                        $rule.Name, [string]$rule.Enabled, [string]$rule.Direction, [string]$rule.Action, $protocol, ($localPorts -join ',')))
            if ([string]$rule.Enabled -eq 'True' -and
                [string]$rule.Direction -eq 'Inbound' -and
                [string]$rule.Action -eq 'Allow' -and
                $protocol -eq 'TCP' -and
                ($localPorts -contains [string]$HttpsPort)) {
                $goodRule = $rule
            }
        }
        if ($null -ne $goodRule) {
            Add-CheckResult -Name "Firewall allows TCP port $HttpsPort" -Pass $true -Detail $goodRule.Name
        }
        elseif ($rules.Count -eq 0) {
            Add-CheckResult -Name "Firewall allows TCP port $HttpsPort" -Pass $false `
                -Detail 'No rule named WinRM-HTTPS-In-TCP exists.' `
                -Fix 'Run this script again without -SelfCheck.'
        }
        else {
            Add-CheckResult -Name "Firewall allows TCP port $HttpsPort" -Pass $false `
                -Detail (@($ruleDetails) -join ' | ') `
                -Fix "New-NetFirewallRule -Name 'WinRM-HTTPS-In-TCP' -DisplayName 'WinRM over HTTPS' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort $HttpsPort"
        }
    }

    Write-Host ""
    if ($script:checkFailed -eq 0 -and $script:checkSkipped -eq 0 -and $script:checkNotRun -eq 0) {
        Write-Host "Result: all checks passed." -ForegroundColor Green
    }
    elseif ($script:checkFailed -eq 0) {
        Write-Host "Result: all checks passed that ran." -ForegroundColor Green
    }
    else {
        Write-Host ("Result: {0} check(s) FAILED." -f $script:checkFailed) -ForegroundColor Red
        Write-Host "Fix the FAIL lines, then run: .\setup-winrm.ps1 -SelfCheck"
    }
    if ($script:checkSkipped -gt 0) {
        Write-Host ("{0} check(s) show SKIP. They need an elevated window." -f $script:checkSkipped) -ForegroundColor Yellow
        Write-Host "Open PowerShell with 'Run as Administrator' and run the same command to check every part."
    }
    return $script:checkFailed
}

# --- Check-only mode -------------------------------------------------------
if ($SelfCheck) {
    $failed = Invoke-SelfCheck -HttpsPort $HttpsPort
    if ($failed -gt 0 -and $MyInvocation.InvocationName -ne '.') { exit 1 }
    return
}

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

# --- 7. Check the result ---------------------------------------------------
$failed = Invoke-SelfCheck -HttpsPort $HttpsPort
if ($failed -gt 0) {
    Write-Host ""
    Write-Host "Setup is done, but some checks failed. Read the FAIL lines above." -ForegroundColor Yellow
    if ($MyInvocation.InvocationName -ne '.') { exit 1 }
}
