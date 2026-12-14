<#
.SYNOPSIS
    Install and configure OpenSSH Server on this Windows machine, and check it.

.DESCRIPTION
    Run this script in an elevated PowerShell window (Run as Administrator).
    It installs the OpenSSH Server feature, starts the service, opens the
    firewall port, optionally installs your public key and disables password
    login.

    The public key goes to the file that sshd reads for the account type:
      - member of the local Administrators group -> administrators_authorized_keys
      - any other account                       -> %USERPROFILE%\.ssh\authorized_keys

    At the end the script runs a self-check. It prints PASS or FAIL for each
    part: the key file, the key file permissions, the sshd service, the
    listening port, the firewall rule and the sshd_config entries.

    Use -SelfCheck to run only the checks. It changes nothing on the machine.
    It also runs in a normal PowerShell window. A check that needs
    administrator rights shows SKIP and a short message.

.PARAMETER SelfCheck
    Run the checks only. Print PASS or FAIL for each part and change nothing.

.EXAMPLE
    .\setup-openssh.ps1 -PublicKeyFile .\id_ed25519.pub -DisablePasswordAuth

.EXAMPLE
    .\setup-openssh.ps1 -SelfCheck

.EXAMPLE
    .\setup-openssh.ps1 -TargetUser "CONTOSO\alice" -PublicKeyFile C:\keys\id_ed25519.pub

.EXAMPLE
    .\setup-openssh.ps1 -Port 2222 -PublicKeyFile C:\keys\id_ed25519.pub
#>

[CmdletBinding()]
param(
    [int]$Port = 22,
    [string]$PublicKeyFile,

    # Account that will log in. Default: the account that runs this script.
    [string]$TargetUser = $env:USERNAME,

    [switch]$DisablePasswordAuth,

    # Write the key to administrators_authorized_keys even when the account is
    # not in the Administrators group.
    [switch]$ForceAdminKeys,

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

$sshdConfig = Join-Path $env:ProgramData 'ssh\sshd_config'
$adminKeysFile = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'

# Any of these rights lets an account change the file or the key lines in it.
$writeRights = [System.Security.AccessControl.FileSystemRights](
    [System.Security.AccessControl.FileSystemRights]::Write -bor
    [System.Security.AccessControl.FileSystemRights]::Modify -bor
    [System.Security.AccessControl.FileSystemRights]::FullControl -bor
    [System.Security.AccessControl.FileSystemRights]::WriteData -bor
    [System.Security.AccessControl.FileSystemRights]::AppendData -bor
    [System.Security.AccessControl.FileSystemRights]::WriteAttributes -bor
    [System.Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor
    [System.Security.AccessControl.FileSystemRights]::Delete -bor
    [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
    [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
    [System.Security.AccessControl.FileSystemRights]::TakeOwnership)

$script:checkFailed = 0
$script:checkSkipped = 0

# Short text for a check that this window cannot run.
$adminOnly = 'Needs an elevated window.'

function Set-SshdOption {
    param([string]$Name, [string]$Value)

    if (-not (Test-Path $sshdConfig)) {
        throw "sshd_config not found: $sshdConfig"
    }

    $lines = @(Get-Content -Path $sshdConfig)
    $pattern = '^\s*#?\s*' + [regex]::Escape($Name) + '\s+'
    $found = $false
    $out = foreach ($line in $lines) {
        if ($line -match $pattern) {
            $found = $true
            "$Name $Value"
        }
        else {
            $line
        }
    }
    if (-not $found) { $out = @("$Name $Value") + $out }
    Set-Content -Path $sshdConfig -Value $out -Encoding ascii
}

function Get-SshdOption {
    param([string]$Name, [string[]]$Lines)

    # The caller can pass the lines that it already read. The self-check then
    # reads the file only one time.
    if ($null -eq $Lines) {
        if (-not (Test-Path $sshdConfig)) { return @() }
        $Lines = @(Get-Content -Path $sshdConfig)
    }
    $pattern = '^\s*' + [regex]::Escape($Name) + '\s+(\S+)'
    $values = foreach ($line in $Lines) {
        if ($line -match $pattern) { $Matches[1] }
    }
    @($values)
}

function Test-IsLocalAdmin {
    param([string]$Sid)

    # The well-known SID works on every language of Windows. The group name
    # "Administrators" is translated on some languages, so do not use it.
    try {
        $members = Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop
        if ($members | Where-Object { $_.SID.Value -eq $Sid }) { return $true }
        return $false
    }
    catch {
        Write-Verbose "Get-LocalGroupMember failed: $($_.Exception.Message)"
    }

    # Get-LocalGroupMember is missing on older builds and can fail on domain
    # accounts. Try ADSI for local accounts, then the token of this process.
    try {
        $computer = $env:COMPUTERNAME
        $group = [ADSI]"WinNT://$computer/Administrators,group"
        $name = $TargetUser -replace '^.*\\', ''
        if ($group.Invoke('IsMember', "WinNT://$computer/$name")) { return $true }
    }
    catch {
        Write-Verbose "ADSI check failed: $($_.Exception.Message)"
    }

    if ($Sid -eq $identity.User.Value) {
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    return $false
}

function Get-KeyTarget {
    param(
        [string]$User,
        [switch]$ForceAdministratorsFile
    )

    try {
        $account = New-Object System.Security.Principal.NTAccount($User)
        $sid = $account.Translate([System.Security.Principal.SecurityIdentifier]).Value
    }
    catch {
        throw "Cannot find the account '$User'. Use the form COMPUTERNAME\User or DOMAIN\User."
    }

    $isAdmin = ([bool]$ForceAdministratorsFile) -or (Test-IsLocalAdmin -Sid $sid)
    $profileKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid"
    $profilePath = $null
    if (Test-Path $profileKey) {
        $profilePath = (Get-ItemProperty -Path $profileKey -Name 'ProfileImagePath').ProfileImagePath
    }

    if ($isAdmin) {
        $keyFile = $adminKeysFile
    }
    elseif ($profilePath) {
        $keyFile = Join-Path $profilePath '.ssh\authorized_keys'
    }
    else {
        $keyFile = $null
    }

    [pscustomobject]@{
        User        = $User
        Sid         = $sid
        IsAdmin     = $isAdmin
        ProfilePath = $profilePath
        KeyFile     = $keyFile
    }
}

function Set-KeyFileAcl {
    param(
        [string]$Path,
        [string]$Sid,
        [switch]$ForAdminFile
    )

    # SIDs, not names: the names "Administrators" and "SYSTEM" are translated.
    # sshd refuses the file when other accounts can write to it.
    if ($ForAdminFile) {
        & icacls.exe $Path /inheritance:r /grant '*S-1-5-32-544:F' /grant '*S-1-5-18:F' | Out-Null
    }
    else {
        & icacls.exe $Path /inheritance:r /grant '*S-1-5-18:F' /grant "*${Sid}:F" | Out-Null
    }
    if ($LASTEXITCODE -ne 0) {
        throw "icacls.exe failed on $Path (exit code $LASTEXITCODE)."
    }
}

function Get-SidString {
    param($Identity)

    if ($null -eq $Identity) { return $null }
    if ($Identity -is [System.Security.Principal.SecurityIdentifier]) { return $Identity.Value }
    try {
        return $Identity.Translate([System.Security.Principal.SecurityIdentifier]).Value
    }
    catch {
        try {
            $account = New-Object System.Security.Principal.NTAccount([string]$Identity)
            return $account.Translate([System.Security.Principal.SecurityIdentifier]).Value
        }
        catch {
            return [string]$Identity
        }
    }
}

function Get-PublicKeys {
    param([string]$Path)

    if (-not (Test-Path $Path)) { return @() }
    $raw = [System.IO.File]::ReadAllText((Resolve-Path -Path $Path).Path)
    $raw = $raw.TrimStart([char]0xFEFF)
    @($raw -split "`r?`n" |
        ForEach-Object { $_.Trim() } |
        Where-Object { $_ -and -not $_.StartsWith('#') -and
            $_ -match '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-|sk-ssh-ed25519|sk-ecdsa-)' })
}

function Test-KeyFileAcl {
    param(
        [string]$Path,
        [string]$UserSid,
        [string[]]$AllowedSids
    )

    $acl = Get-Acl -Path $Path
    $ownerSid = Get-SidString -Identity $acl.Owner
    $ownerOk = ($AllowedSids -contains $ownerSid) -or ($ownerSid -eq $UserSid)
    $bad = New-Object System.Collections.ArrayList
    $canRead = $false

    foreach ($entry in $acl.Access) {
        if ($entry.AccessControlType -ne 'Allow') { continue }
        $sid = Get-SidString -Identity $entry.IdentityReference
        if ($AllowedSids -contains $sid) { $canRead = $true }
        if ((($entry.FileSystemRights -band $writeRights) -ne 0) -and ($AllowedSids -notcontains $sid)) {
            [void]$bad.Add([string]$entry.IdentityReference)
        }
    }

    $grants = (@($AllowedSids | ForEach-Object { "/grant `"*$($_):F`"" }) -join ' ')
    $fix = "icacls `"$Path`" /inheritance:r $grants"
    if (-not $ownerOk) {
        $fix = $fix + " ; icacls `"$Path`" /setowner `"*$UserSid`""
    }

    [pscustomobject]@{
        Pass  = ($bad.Count -eq 0 -and $ownerOk -and $canRead)
        Owner = $ownerSid
        Bad   = @($bad)
        Fix   = $fix
    }
}

function Test-IsOwnProfilePath {
    param([string]$Path)

    # A normal window can tell "missing" from "no access" only in the profile
    # folder of the user who runs the script.
    try {
        $profileDir = [Environment]::GetFolderPath('UserProfile')
        if (-not $profileDir) { return $false }
        $prefix = $profileDir.TrimEnd('\') + '\'
        return ([System.IO.Path]::GetFullPath($Path)).StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)
    }
    catch {
        return $false
    }
}

function Add-CheckResult {
    param(
        [string]$Name,
        [bool]$Pass,
        [string]$Detail,
        [string]$Fix,
        [switch]$Skip
    )

    if ($Skip) {
        $script:checkSkipped = $script:checkSkipped + 1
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

function Invoke-SelfCheck {
    param(
        [int]$Port,
        [string]$User,
        [string]$PublicKeyFile,
        [bool]$ForceAdministratorsFile,
        [bool]$DisablePasswordAuth
    )

    $script:checkFailed = 0
    $script:checkSkipped = 0
    Write-Host ""
    Write-Host "=== Self-check: OpenSSH Server on $env:COMPUTERNAME ==="
    Write-Host ""

    # --- Feature ----------------------------------------------------------
    if (-not $isElevated) {
        Add-CheckResult -Name 'OpenSSH Server feature is installed' -Skip -Detail $adminOnly
    }
    else {
        try {
            $capability = Get-WindowsCapability -Online -Name 'OpenSSH.Server*' -ErrorAction Stop |
                Select-Object -First 1
            if ($capability -and $capability.State -eq 'Installed') {
                Add-CheckResult -Name 'OpenSSH Server feature is installed' -Pass $true -Detail $capability.Name
            }
            else {
                Add-CheckResult -Name 'OpenSSH Server feature is installed' -Pass $false `
                    -Detail 'The feature is not installed.' `
                    -Fix 'Run this script again without -SelfCheck.'
            }
        }
        catch {
            Add-CheckResult -Name 'OpenSSH Server feature is installed' -Pass $false `
                -Detail ("Could not read the feature state: " + $_.Exception.Message) `
                -Fix 'Run this script in an elevated PowerShell window.'
        }
    }

    # --- Service ----------------------------------------------------------
    $service = Get-Service -Name sshd -ErrorAction SilentlyContinue
    if ($null -eq $service) {
        Add-CheckResult -Name 'sshd service exists' -Pass $false `
            -Detail 'The service is not on this machine.' `
            -Fix 'Run this script again without -SelfCheck.'
    }
    else {
        Add-CheckResult -Name 'sshd service is running' `
            -Pass ($service.Status -eq 'Running') `
            -Detail ("Status: " + $service.Status + ".") `
            -Fix 'Start-Service sshd'
        Add-CheckResult -Name 'sshd starts automatically' `
            -Pass ($service.StartType -eq 'Automatic') `
            -Detail ("Start type: " + $service.StartType + ".") `
            -Fix 'Set-Service sshd -StartupType Automatic'
    }

    # --- Listening port ---------------------------------------------------
    $listeners = @(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue)
    if ($listeners.Count -eq 0) {
        Add-CheckResult -Name "sshd listens on TCP port $Port" -Pass $false `
            -Detail 'No program listens on this port.' `
            -Fix 'Restart-Service sshd; then read C:\ProgramData\ssh\logs\sshd.log'
    }
    else {
        $names = @($listeners | ForEach-Object {
                try { (Get-Process -Id $_.OwningProcess -ErrorAction Stop).ProcessName }
                catch { 'unknown program' }
            } | Select-Object -Unique)
        Add-CheckResult -Name "sshd listens on TCP port $Port" `
            -Pass ($names -contains 'sshd') `
            -Detail ("Listening program: " + ($names -join ', ') + ".") `
            -Fix 'Another program uses this port. Pick a free port with -Port.'
    }

    # --- Firewall rule ----------------------------------------------------
    if (-not $isElevated) {
        Add-CheckResult -Name "Firewall allows TCP port $Port" -Skip -Detail $adminOnly
    }
    else {
        $rules = @(Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP*' -ErrorAction SilentlyContinue)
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
                ($localPorts -contains [string]$Port)) {
                $goodRule = $rule
            }
        }
        if ($null -ne $goodRule) {
            Add-CheckResult -Name "Firewall allows TCP port $Port" -Pass $true -Detail $goodRule.Name
        }
        elseif ($rules.Count -eq 0) {
            Add-CheckResult -Name "Firewall allows TCP port $Port" -Pass $false `
                -Detail "No rule named OpenSSH-Server-In-TCP exists." `
                -Fix 'Run this script again without -SelfCheck.'
        }
        else {
            Add-CheckResult -Name "Firewall allows TCP port $Port" -Pass $false `
                -Detail (@($ruleDetails) -join ' | ') `
                -Fix "New-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -DisplayName 'OpenSSH Server (sshd)' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort $Port"
        }
    }

    # --- sshd_config ------------------------------------------------------
    $configLines = @()
    $configReadable = $false
    $configExists = Test-Path $sshdConfig
    if ($configExists) {
        try {
            $configLines = @(Get-Content -Path $sshdConfig -ErrorAction Stop)
            $configReadable = $true
        }
        catch {
            $configReadable = $false
        }
    }

    if ($configExists) {
        Add-CheckResult -Name 'sshd_config file exists' -Pass $true -Detail $sshdConfig
    }
    elseif ($isElevated) {
        Add-CheckResult -Name 'sshd_config file exists' -Pass $false `
            -Detail ("Missing: " + $sshdConfig) `
            -Fix 'Run this script again without -SelfCheck.'
    }
    else {
        Add-CheckResult -Name 'sshd_config file exists' -Skip -Detail $adminOnly
    }

    if (-not $isElevated) {
        # sshd -t reads the host keys, and a normal window cannot read them.
        Add-CheckResult -Name 'sshd_config syntax is valid' -Skip -Detail $adminOnly
    }
    else {
        $sshdExe = Join-Path $env:WINDIR 'System32\OpenSSH\sshd.exe'
        if (-not (Test-Path $sshdExe)) {
            $command = Get-Command -Name sshd.exe -ErrorAction SilentlyContinue
            if ($command) { $sshdExe = $command.Source }
        }
        if (Test-Path $sshdExe) {
            $output = & $sshdExe -t 2>&1
            $syntaxOk = ($LASTEXITCODE -eq 0)
            $syntaxDetail = $(if ($syntaxOk) { 'sshd -t accepted the file.' }
                else { ((@($output | ForEach-Object { [string]$_ }) -join ' ').Trim()) })
            Add-CheckResult -Name 'sshd_config syntax is valid' -Pass $syntaxOk -Detail $syntaxDetail `
                -Fix 'Read the message above. The default file is C:\Windows\System32\OpenSSH\sshd_config_default.'
        }
        else {
            Add-CheckResult -Name 'sshd_config syntax is valid' -Pass $false `
                -Detail 'sshd.exe was not found.' `
                -Fix 'Run this script again without -SelfCheck.'
        }
    }

    if ($configReadable) {
        $portValues = @(Get-SshdOption -Name 'Port' -Lines $configLines | ForEach-Object { $_.Trim('"') })
        if ($portValues.Count -eq 0) { $portValues = @('22') }
        Add-CheckResult -Name "sshd_config listens on port $Port" `
            -Pass ($portValues -contains [string]$Port) `
            -Detail ("Active Port lines: " + ($portValues -join ', ') + ".") `
            -Fix "Add the line 'Port $Port' to $sshdConfig, then run: Restart-Service sshd"

        $pubkeyLines = @(Get-SshdOption -Name 'PubkeyAuthentication' -Lines $configLines)
        $pubkeyValue = $(if ($pubkeyLines.Count -eq 0) { 'yes' } else { $pubkeyLines[-1] })
        Add-CheckResult -Name 'sshd_config allows key login' `
            -Pass ($pubkeyValue -eq 'yes') `
            -Detail ("PubkeyAuthentication: " + $pubkeyValue + ".") `
            -Fix "Set 'PubkeyAuthentication yes' in $sshdConfig, then run: Restart-Service sshd"

        $passwordLines = @(Get-SshdOption -Name 'PasswordAuthentication' -Lines $configLines)
        $passwordValue = $(if ($passwordLines.Count -eq 0) { 'yes' } else { $passwordLines[-1] })
        if ($DisablePasswordAuth) {
            Add-CheckResult -Name 'sshd_config blocks password login' `
                -Pass ($passwordValue -eq 'no') `
                -Detail ("PasswordAuthentication: " + $passwordValue + ".") `
                -Fix "Set 'PasswordAuthentication no' in $sshdConfig, then run: Restart-Service sshd"
        }
        else {
            Add-CheckResult -Name 'sshd_config password login setting' -Pass $true `
                -Detail ("PasswordAuthentication: " + $passwordValue + ". Password login is on.")
        }
    }
    else {
        Add-CheckResult -Name "sshd_config listens on port $Port" -Skip -Detail $adminOnly
        Add-CheckResult -Name 'sshd_config allows key login' -Skip -Detail $adminOnly
        if ($DisablePasswordAuth) {
            Add-CheckResult -Name 'sshd_config blocks password login' -Skip -Detail $adminOnly
        }
        else {
            Add-CheckResult -Name 'sshd_config password login setting' -Skip -Detail $adminOnly
        }
    }

    # --- Account and key file --------------------------------------------
    $target = $null
    try {
        $target = Get-KeyTarget -User $User -ForceAdministratorsFile:$ForceAdministratorsFile
    }
    catch {
        Add-CheckResult -Name "Account $User" -Pass $false `
            -Detail $_.Exception.Message `
            -Fix 'Use the form COMPUTERNAME\User or DOMAIN\User.'
    }

    if ($null -ne $target) {
        Add-CheckResult -Name "Account $User" -Pass $true `
            -Detail ("SID: " + $target.Sid + ". Administrators group: " + $target.IsAdmin + ".")

        if ($target.IsAdmin -and $configReadable) {
            $matchLines = @($configLines | Where-Object { $_ -match '^\s*Match\s+Group\s+administrators' })
            $adminKeyLines = @($configLines | Where-Object { $_ -match '^\s*AuthorizedKeysFile' -and $_ -match 'administrators_authorized_keys' })
            Add-CheckResult -Name 'sshd_config uses administrators_authorized_keys' `
                -Pass (($matchLines.Count -gt 0) -and ($adminKeyLines.Count -gt 0)) `
                -Detail ("'Match Group administrators' lines: {0}. 'AuthorizedKeysFile ... administrators_authorized_keys' lines: {1}." -f $matchLines.Count, $adminKeyLines.Count) `
                -Fix 'Copy C:\Windows\System32\OpenSSH\sshd_config_default to sshd_config, then run: Restart-Service sshd'
        }
        elseif ($target.IsAdmin) {
            Add-CheckResult -Name 'sshd_config uses administrators_authorized_keys' -Skip -Detail $adminOnly
        }

        $keyFile = $target.KeyFile
        if (-not $keyFile) {
            Add-CheckResult -Name 'Public key file exists' -Pass $false `
                -Detail ("The account '" + $User + "' has no profile on this machine.") `
                -Fix 'Log in once as that user, then run this script again.'
        }
        elseif (-not (Test-Path $keyFile)) {
            if ($isElevated -or (Test-IsOwnProfilePath -Path $keyFile)) {
                Add-CheckResult -Name 'Public key file exists' -Pass $false `
                    -Detail ("Missing: " + $keyFile) `
                    -Fix 'Run this script again with -PublicKeyFile.'
            }
            else {
                # A normal window cannot tell "missing" from "no access" here.
                Add-CheckResult -Name 'Public key file exists' -Skip -Detail $adminOnly
                Add-CheckResult -Name 'Public key file holds a valid key' -Skip -Detail $adminOnly
                if ($PublicKeyFile) {
                    Add-CheckResult -Name 'Your key is in the key file' -Skip -Detail $adminOnly
                }
                Add-CheckResult -Name 'Public key file has no byte order mark' -Skip -Detail $adminOnly
                Add-CheckResult -Name 'Key file permissions are safe' -Skip -Detail $adminOnly
            }
        }
        else {
            Add-CheckResult -Name 'Public key file exists' -Pass $true -Detail $keyFile

            $bytes = $null
            try {
                $bytes = [System.IO.File]::ReadAllBytes($keyFile)
            }
            catch {
                $bytes = $null
            }

            if ($null -eq $bytes) {
                Add-CheckResult -Name 'Public key file holds a valid key' -Skip -Detail $adminOnly
                if ($PublicKeyFile) {
                    Add-CheckResult -Name 'Your key is in the key file' -Skip -Detail $adminOnly
                }
                Add-CheckResult -Name 'Public key file has no byte order mark' -Skip -Detail $adminOnly
            }
            else {
                $installed = @(Get-PublicKeys -Path $keyFile)
                Add-CheckResult -Name 'Public key file holds a valid key' `
                    -Pass ($installed.Count -gt 0) `
                    -Detail ("Keys in the file: " + $installed.Count + ".") `
                    -Fix 'Run this script again with -PublicKeyFile.'

                if ($PublicKeyFile -and (Test-Path $PublicKeyFile)) {
                    $wanted = @(Get-PublicKeys -Path $PublicKeyFile)
                    if ($wanted.Count -eq 0) {
                        Add-CheckResult -Name 'Your key is in the key file' -Pass $false `
                            -Detail ("No public key found in " + $PublicKeyFile + ".") `
                            -Fix 'Use the .pub file, not the private key.'
                    }
                    else {
                        $missing = @($wanted | Where-Object { $installed -notcontains $_ })
                        Add-CheckResult -Name 'Your key is in the key file' `
                            -Pass ($missing.Count -eq 0) `
                            -Detail ("Keys missing from the key file: " + $missing.Count + ".") `
                            -Fix 'Run this script again with -PublicKeyFile.'
                    }
                }

                $hasBom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
                Add-CheckResult -Name 'Public key file has no byte order mark' `
                    -Pass (-not $hasBom) `
                    -Detail $(if ($hasBom) { 'A hidden marker starts the file, so sshd cannot read the first key.' } else { 'Encoding: plain ASCII.' }) `
                    -Fix ("Set-Content -Path `"" + $keyFile + "`" -Value (Get-Content `"" + $keyFile + "`") -Encoding ascii")
            }

            try {
                $allowedSids = $(if ($target.IsAdmin) { @('S-1-5-32-544', 'S-1-5-18') } else { @($target.Sid, 'S-1-5-18', 'S-1-5-32-544') })
                $aclResult = Test-KeyFileAcl -Path $keyFile -UserSid $target.Sid -AllowedSids $allowedSids
                $aclDetail = "Owner: " + $aclResult.Owner + "."
                if ($aclResult.Bad.Count -gt 0) {
                    $aclDetail = $aclDetail + " Accounts that can write: " + ($aclResult.Bad -join ', ') + "."
                }
                Add-CheckResult -Name 'Key file permissions are safe' `
                    -Pass $aclResult.Pass -Detail $aclDetail -Fix $aclResult.Fix
            }
            catch {
                Add-CheckResult -Name 'Key file permissions are safe' -Skip -Detail $adminOnly
            }
        }
    }

    # --- Default shell ----------------------------------------------------
    $defaultShell = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name 'DefaultShell' -ErrorAction SilentlyContinue).DefaultShell
    Add-CheckResult -Name 'Default shell is PowerShell' `
        -Pass ([bool]$defaultShell) `
        -Detail $(if ($defaultShell) { [string]$defaultShell } else { 'DefaultShell is not set. SSH logins start cmd.exe.' }) `
        -Fix 'New-ItemProperty -Path HKLM:\SOFTWARE\OpenSSH -Name DefaultShell -Value C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -PropertyType String -Force'

    Write-Host ""
    if ($script:checkFailed -eq 0 -and $script:checkSkipped -eq 0) {
        Write-Host "Result: all checks passed." -ForegroundColor Green
    }
    elseif ($script:checkFailed -eq 0) {
        Write-Host "Result: all checks passed that ran." -ForegroundColor Green
    }
    else {
        Write-Host ("Result: {0} check(s) FAILED." -f $script:checkFailed) -ForegroundColor Red
        Write-Host "Fix the FAIL lines, then run: .\setup-openssh.ps1 -SelfCheck"
    }
    if ($script:checkSkipped -gt 0) {
        Write-Host ("{0} check(s) show SKIP. They need an elevated window." -f $script:checkSkipped) -ForegroundColor Yellow
        Write-Host "Open PowerShell with 'Run as Administrator' and run the same command to check every part."
    }
    return $script:checkFailed
}

# --- Check-only mode -------------------------------------------------------
if ($SelfCheck) {
    $failed = Invoke-SelfCheck -Port $Port -User $TargetUser -PublicKeyFile $PublicKeyFile `
        -ForceAdministratorsFile $ForceAdminKeys -DisablePasswordAuth $DisablePasswordAuth
    if ($failed -gt 0 -and $MyInvocation.InvocationName -ne '.') { exit 1 }
    return
}

# --- 1. Install the OpenSSH Server feature ----------------------------------
Write-Host "Checking OpenSSH Server feature..."
$capability = Get-WindowsCapability -Online -Name 'OpenSSH.Server*' | Select-Object -First 1
if ($null -eq $capability) {
    throw "OpenSSH Server is not available on this Windows version."
}
if ($capability.State -ne 'Installed') {
    Write-Host "Installing $($capability.Name)..."
    Add-WindowsCapability -Online -Name $capability.Name | Out-Null
}
else {
    Write-Host "OpenSSH Server is already installed."
}

# --- 2. Start the service and make it automatic -----------------------------
Set-Service -Name sshd -StartupType Automatic
Start-Service -Name sshd
Write-Host "sshd service started."

# --- 3. Open the firewall port ---------------------------------------------
$ruleName = 'OpenSSH-Server-In-TCP'
$rule = Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue
if ($null -eq $rule) {
    New-NetFirewallRule -Name $ruleName `
        -DisplayName 'OpenSSH Server (sshd)' `
        -Enabled True -Direction Inbound -Protocol TCP `
        -Action Allow -LocalPort $Port | Out-Null
    Write-Host "Firewall rule created for TCP port $Port."
}
else {
    Set-NetFirewallRule -Name $ruleName -Enabled True -Action Allow
    Set-NetFirewallPortFilter -AssociatedNetFirewallRule $rule -LocalPort $Port | Out-Null
    Write-Host "Firewall rule updated for TCP port $Port."
}

# --- 4. Set the port in sshd_config if it is not 22 -------------------------
if ($Port -ne 22) {
    Set-SshdOption -Name 'Port' -Value $Port
    # Make sure no other Port line stays active.
    $filtered = @(Get-Content $sshdConfig | Where-Object { $_ -notmatch '^\s*Port\s+22$' })
    Set-Content -Path $sshdConfig -Value $filtered -Encoding ascii
    Write-Host "sshd_config now listens on port $Port."
}

# --- 5. Install your public key --------------------------------------------
if ($PublicKeyFile) {
    if (-not (Test-Path $PublicKeyFile)) {
        throw "Public key file not found: $PublicKeyFile"
    }

    # A .pub file can hold more than one key. Read it without a BOM.
    $raw = [System.IO.File]::ReadAllText((Resolve-Path -Path $PublicKeyFile).Path)
    $raw = $raw.TrimStart([char]0xFEFF)   # drop a UTF-8 byte order mark
    $keys = @($raw -split "`r?`n" |
            ForEach-Object { $_.Trim() } |
            Where-Object { $_ -and -not $_.StartsWith('#') })
    if ($keys.Count -eq 0) {
        throw "No key found in $PublicKeyFile."
    }
    foreach ($key in $keys) {
        if ($key -notmatch '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-|sk-ssh-ed25519|sk-ecdsa-)') {
            throw "This file is not a public key. Use the .pub file, not the private key."
        }
    }

    # Find the account, its SID and the file that sshd reads for it.
    $target = Get-KeyTarget -User $TargetUser -ForceAdministratorsFile:$ForceAdminKeys
    if (-not $target.KeyFile) {
        throw "The account '$TargetUser' has no profile on this machine. Log in once as that user, then run this script again."
    }

    $keyFile = $target.KeyFile
    if ($target.IsAdmin) {
        # sshd reads this file for every member of the Administrators group.
        if (-not (Test-Path $keyFile)) {
            New-Item -Path $keyFile -ItemType File -Force | Out-Null
        }

        if (-not (Select-String -Path $sshdConfig -Pattern '^\s*Match\s+Group\s+administrators' -Quiet)) {
            Write-Warning "sshd_config has no 'Match Group administrators' block, so $keyFile is ignored. Check the file before you connect."
        }
    }
    else {
        $sshDir = Join-Path $target.ProfilePath '.ssh'
        if (-not (Test-Path $sshDir)) {
            New-Item -Path $sshDir -ItemType Directory -Force | Out-Null
        }
        if (-not (Test-Path $keyFile)) {
            New-Item -Path $keyFile -ItemType File -Force | Out-Null
        }

        # A domain account can be an indirect member of Administrators (for
        # example through Domain Admins). sshd reads the group list, not the
        # name, so tell the user how to correct it.
        if ($TargetUser -match '^(?<domain>[^\\]+)\\' -and $Matches.domain -ne $env:COMPUTERNAME) {
            Write-Warning "If '$TargetUser' is an indirect member of the Administrators group (for example through Domain Admins), sshd reads administrators_authorized_keys instead. Run the script again with -ForceAdminKeys."
        }
    }

    foreach ($key in $keys) {
        if (-not (Select-String -Path $keyFile -SimpleMatch $key -Quiet)) {
            Add-Content -Path $keyFile -Value $key -Encoding ascii
        }
    }

    if ($target.IsAdmin) {
        Set-KeyFileAcl -Path $keyFile -Sid $target.Sid -ForAdminFile
    }
    else {
        Set-KeyFileAcl -Path $keyFile -Sid $target.Sid

        # A file made by an administrator is owned by Administrators. sshd
        # accepts that only for members of the Administrators group.
        if ($target.Sid -ne $identity.User.Value) {
            & icacls.exe $keyFile /setowner "*$($target.Sid)" | Out-Null
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "Could not set the owner of $keyFile to $TargetUser. That user must run 'icacls `"$keyFile`" /setowner `"$TargetUser`"' once, or log in and add the key locally."
            }
        }
    }

    Write-Host "Public key installed in: $keyFile"
    Write-Host "File permission check:"
    & icacls.exe $keyFile
}

# --- 6. Turn off password login if asked -----------------------------------
if ($DisablePasswordAuth) {
    Set-SshdOption -Name 'PubkeyAuthentication' -Value 'yes'
    Set-SshdOption -Name 'PasswordAuthentication' -Value 'no'
    Write-Host "Password login disabled. Only key login is allowed."
}

# --- 7. Use PowerShell as the default shell --------------------------------
$regPath = 'HKLM:\SOFTWARE\OpenSSH'
if (-not (Test-Path $regPath)) {
    New-Item -Path $regPath -Force | Out-Null
}
New-ItemProperty -Path $regPath -Name 'DefaultShell' `
    -Value 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
    -PropertyType String -Force | Out-Null

# --- 8. Restart and show the result ----------------------------------------
Restart-Service -Name sshd
Get-Service -Name sshd | Format-Table Name, Status, StartType -AutoSize

$hostName = [System.Net.Dns]::GetHostName()
Write-Host ""
Write-Host "Ready. Test it from another machine with:"
Write-Host "  ssh -p $Port $TargetUser@$hostName"
Write-Host ""
Write-Host "If key login fails, read the sshd log:"
Write-Host "  Get-Content `$env:ProgramData\ssh\logs\sshd.log -Tail 30"

# --- 9. Check the result ---------------------------------------------------
$failed = Invoke-SelfCheck -Port $Port -User $TargetUser -PublicKeyFile $PublicKeyFile `
    -ForceAdministratorsFile $ForceAdminKeys -DisablePasswordAuth $DisablePasswordAuth
if ($failed -gt 0) {
    Write-Host ""
    Write-Host "Setup is done, but some checks failed. Read the FAIL lines above." -ForegroundColor Yellow
    if ($MyInvocation.InvocationName -ne '.') { exit 1 }
}
