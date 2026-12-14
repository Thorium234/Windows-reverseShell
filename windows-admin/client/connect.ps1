<#
.SYNOPSIS
    Connect to a Windows machine over OpenSSH or WinRM.

.DESCRIPTION
    Runs on Windows (PowerShell 5.1 or 7+). Use -Mode Ssh for a normal shell
    session over OpenSSH, or -Mode WinRM for a PowerShell remoting session.

    Enter-PSSession runs at the top level of this script, not inside a
    function. Remote sessions cannot run Enter-PSSession themselves.

.EXAMPLE
    .\connect.ps1 -ComputerName 192.168.1.20 -UserName Admin -Mode Ssh -KeyFile C:\keys\id_ed25519

.EXAMPLE
    .\connect.ps1 -ComputerName 192.168.1.20 -UserName Admin -Mode WinRM -TrustCert

.EXAMPLE
    .\connect.ps1 -ComputerName 192.168.1.20 -UserName Admin -Mode WinRM -TrustCert -Command "Get-Service sshd"
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ComputerName,

    [string]$UserName = $env:USERNAME,

    [ValidateSet('Ssh', 'WinRM')]
    [string]$Mode = 'Ssh',

    # 0 means the default port: 22 for SSH, 5986 for WinRM over HTTPS.
    [int]$Port = 0,

    [string]$KeyFile,

    [string]$Command,

    # Accept the server certificate without a matching name check.
    # Use this only for the self-signed certificate from setup-winrm.ps1.
    [switch]$TrustCert
)

$ErrorActionPreference = 'Stop'

function Get-SshCommand {
    param(
        [string]$Computer,
        [string]$User,
        [int]$SshPort,
        [string]$PrivateKey
    )

    $ssh = Get-Command ssh.exe -ErrorAction SilentlyContinue
    if ($null -eq $ssh) {
        throw "ssh.exe not found. Install the OpenSSH Client feature, or use -Mode WinRM."
    }

    if ($SshPort -le 0) { $SshPort = 22 }

    $list = @(
        '-p', $SshPort
        '-o', 'ConnectTimeout=10'
        '-o', 'ServerAliveInterval=30'
        '-o', 'ServerAliveCountMax=3'
    )

    if ($PrivateKey) {
        if (-not (Test-Path $PrivateKey)) { throw "Key file not found: $PrivateKey" }
        $list = @('-i', $PrivateKey, '-o', 'IdentitiesOnly=yes', '-o', 'PreferredAuthentications=publickey') + $list
    }

    $list += @("$User@$Computer")

    return [pscustomobject]@{ Exe = $ssh.Source; Args = $list }
}

function Get-WinRMParameter {
    param(
        [string]$Computer,
        [string]$User,
        [int]$WinRMPort,
        [switch]$SkipCheck
    )

    if ($WinRMPort -le 0) { $WinRMPort = 5986 }

    if (-not (Test-NetConnection -ComputerName $Computer -Port $WinRMPort -InformationLevel Quiet -WarningAction SilentlyContinue)) {
        throw "Port $WinRMPort is not reachable on $Computer. Check the firewall rule and the listener."
    }

    $sessionOption = New-PSSessionOption `
        -SkipCNCheck:$SkipCheck `
        -SkipCACheck:$SkipCheck `
        -SkipRevocationCheck:$SkipCheck `
        -OperationTimeout 60000

    return @{
        ComputerName  = $Computer
        Credential    = (Get-Credential -UserName $User -Message "Password for $User on $Computer")
        UseSSL        = $true
        Port          = $WinRMPort
        SessionOption = $sessionOption
    }
}

switch ($Mode) {
    'Ssh' {
        $ssh = Get-SshCommand -Computer $ComputerName -User $UserName -SshPort $Port -PrivateKey $KeyFile
        # Splat a variable. @(...) is an array, not a splat, and passes one object.
        $sshArgs = $ssh.Args
        if ($Command) {
            & $ssh.Exe @sshArgs $Command
        }
        else {
            & $ssh.Exe @sshArgs
        }
        exit $LASTEXITCODE
    }

    'WinRM' {
        $winrm = Get-WinRMParameter -Computer $ComputerName -User $UserName -WinRMPort $Port -SkipCheck:$TrustCert
        if ($Command) {
            Invoke-Command @winrm -ScriptBlock ([scriptblock]::Create($Command))
        }
        else {
            Write-Host "Opening a session to $ComputerName on port $($winrm.Port)..."
            Enter-PSSession @winrm
            # Enter-PSSession leaves the session open. Close it when the user exits.
            Get-PSSession | Where-Object { $_.ComputerName -eq $ComputerName -and $_.State -eq 'Opened' } |
                Remove-PSSession
        }
    }
}
