# Windows remote administration

Two ways to get a remote shell on a Windows machine that you own:

| Option | Best for | Port | Encryption |
|--------|----------|------|------------|
| **OpenSSH Server** | A normal shell from any OS | 22 (or a custom port) | Built in |
| **WinRM over HTTPS** | PowerShell remoting from PowerShell | 5986 | Certificate |

Start with OpenSSH. It is smaller, and it works from Linux, macOS and Windows.

To try both self-checks on your machine, follow [TEST-PLAN.md](TEST-PLAN.md).
It lists the output that you must see for every line.

## 1. Set up the server

Copy the `setup-*.ps1` file that you want to the Windows machine. Open
PowerShell with **Run as Administrator**. Move to the folder of the file.

### Option A: OpenSSH

```powershell
# Make a key pair on the CLIENT machine first:
#   ssh-keygen -t ed25519 -f $HOME/.ssh/id_ed25519
# Then copy id_ed25519.pub to the Windows machine.

Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\setup-openssh.ps1 -PublicKeyFile .\id_ed25519.pub -DisablePasswordAuth
```

The script does these steps:

1. Installs `OpenSSH.Server` with `Add-WindowsCapability`.
2. Sets the `sshd` service to start automatically and starts it.
3. Opens the firewall port.
4. Puts your public key in the correct file for the account type:
   - member of the Administrators group: `C:\ProgramData\ssh\administrators_authorized_keys`
   - any other account: `%USERPROFILE%\.ssh\authorized_keys`
   It then sets the file permissions that sshd requires.
5. Turns off password login (only with `-DisablePasswordAuth`).
6. Sets PowerShell as the default shell.
7. Runs the self-check and prints `PASS`, `FAIL` or `SKIP` for each part.

### Check the setup

Run one command to see what is wrong:

```powershell
.\setup-openssh.ps1 -SelfCheck
```

It changes nothing. You do not need to run it as Administrator. A check that
needs administrator rights shows `SKIP` with a short message. Run the same
command in an elevated window to see those parts.

It prints `PASS`, `FAIL` or `SKIP` for each part:

- the OpenSSH Server feature
- the `sshd` service: running, starts automatically
- the listening TCP port
- the firewall rule: enabled, inbound, allow, TCP, correct port
- `sshd_config`: file exists, syntax check with `sshd -t`, port, key login,
  password login, and the administrators key block
- the account and its SID
- the key file: exists, holds a key, holds your key, no byte order mark
- the key file permissions: the owner and the accounts that can write
- the default shell

Every FAIL line gives the command or the step that fixes it. A SKIP line is
not a failure. The exit code is 1 when a check fails, so another script can
stop on it. A normal window still returns 0 when every check that ran passed.

To use a different port, or to add the key for another account:

```powershell
.\setup-openssh.ps1 -Port 2222 -PublicKeyFile .\id_ed25519.pub
.\setup-openssh.ps1 -TargetUser "CONTOSO\alice" -PublicKeyFile .\id_ed25519.pub
```

The account must have a profile on the machine. Log in once as that user if
it is new. If `icacls` cannot set the owner of the file, that user must run
`icacls <file> /setowner <user>` one time.

### Option B: WinRM over HTTPS

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\setup-winrm.ps1 -RemoveHttpListener
```

The script does these steps:

1. Runs `Enable-PSRemoting`.
2. Makes a self-signed certificate and an HTTPS listener on port 5986.
3. Opens the firewall port 5986.
4. Saves the certificate to `%USERPROFILE%\winrm-<hostname>.cer`.
5. Removes the plain HTTP listener (only with `-RemoveHttpListener`).
6. Runs the self-check and prints `PASS`, `FAIL` or `SKIP` for each part.

#### Check the WinRM setup

Run one command to see what is wrong:

```powershell
.\setup-winrm.ps1 -SelfCheck
```

It changes nothing. You do not need to run it as Administrator. A check that
needs administrator rights shows `SKIP` with a short message. Run the same
command in an elevated window to see those parts.

It prints `PASS`, `FAIL` or `SKIP` for each part:

- the `WinRM` service: running, starts automatically
- a program listens on TCP port 5986
- the HTTPS listener: exists, enabled, port, certificate thumbprint
- the certificate: in the local machine store, not expired, name matches the
  host name
- the firewall rule: enabled, inbound, allow, TCP, correct port
- a plain HTTP listener on port 5985: shows `WARN` when it is still open

Every FAIL line gives the command or the step that fixes it. A SKIP line is
not a failure. A `WARN` line is not a failure either. The setup leaves the
plain HTTP listener open unless you use `-RemoveHttpListener`. The exit code
is 1 when a check fails.

Copy that `.cer` file to the client and import it into **Trusted Root
Certification Authorities**. Without this step, use `-TrustCert` in the client
script.

#### Undo the WinRM setup

```powershell
.\remove-winrm.ps1
```

The script removes the HTTPS listener, the certificate of that listener and the
firewall rule `WinRM-HTTPS-In-TCP`. It stops the WinRM service and sets the
start type to `Manual`, the default on Windows 10 and Windows 11. On Windows
Server the default is `Automatic (Delayed Start)`.

The script shows the changes first and asks before it changes anything. Type
`yes` to continue. Any other answer changes nothing. The `.cer` file in your
profile stays on the machine.

## 2. Connect from a client

### Linux or macOS, OpenSSH

```bash
chmod +x connect.sh

# First connection: check the fingerprint on the server first
#   ssh-keygen -lf C:\ProgramData\ssh\ssh_host_ed25519_key.pub
ACCEPT_NEW_HOST_KEY=1 ./connect.sh -h 192.168.1.20 -u Admin -k ~/.ssh/id_ed25519

# Run one command
./connect.sh -h 192.168.1.20 -u Admin -k ~/.ssh/id_ed25519 -c "Get-Service sshd"
```

`connect.sh` refuses an unknown host key by default. This stops a
man-in-the-middle attack. Use `ACCEPT_NEW_HOST_KEY=1` only on the first
connection, after you check the fingerprint.

### Windows, OpenSSH or WinRM

```powershell
# Shell over SSH
.\connect.ps1 -ComputerName 192.168.1.20 -UserName Admin -Mode Ssh -KeyFile C:\keys\id_ed25519

# PowerShell remoting over HTTPS, self-signed certificate
.\connect.ps1 -ComputerName 192.168.1.20 -UserName Admin -Mode WinRM -TrustCert

# One command over WinRM
.\connect.ps1 -ComputerName 192.168.1.20 -UserName Admin -Mode WinRM -TrustCert -Command "Get-Service sshd"
```

## 3. Make it safer

- **Keep port 22 and 5986 off the public internet.** Use a VPN or a jump host.
  If you must open a port, limit the source address in the firewall rule:
  ```powershell
  Set-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -RemoteAddress 203.0.113.10
  ```
- **Use keys, not passwords.** Run the script with `-DisablePasswordAuth`.
- **Keep the default shell locked down.** The account you log in with should be
  the one you need, not a shared administrator account.
- **Check the logs:**
  ```powershell
  Get-Content C:\ProgramData\ssh\logs\sshd.log -Tail 30 -Wait
  Get-WinEvent -LogName 'Microsoft-Windows-WinRM/Operational' -MaxEvents 20
  ```
- **Remove access when you are done:** `Stop-Service sshd; Set-Service sshd -StartupType Disabled`
  and disable the firewall rule.

## Problems

**`Permission denied (publickey)`**
sshd reads a different file for each account type:

| Account | File sshd reads |
|---------|-----------------|
| In the Administrators group | `C:\ProgramData\ssh\administrators_authorized_keys` |
| All other accounts | `%USERPROFILE%\.ssh\authorized_keys` |

A key in the wrong file is ignored. Check the file and its permissions:
```powershell
# For an administrator account
icacls C:\ProgramData\ssh\administrators_authorized_keys /inheritance:r /grant "*S-1-5-32-544:F" /grant "*S-1-5-18:F"

# For a normal account (replace the SID with the SID of the user)
whoami /user
icacls "$env:USERPROFILE\.ssh\authorized_keys" /inheritance:r /grant "*S-1-5-18:F" /grant "*<SID>:F"
```
The SID form works on every language of Windows. The names "Administrators"
and "SYSTEM" are translated on some languages, and then the command fails.

**Connection refused**
The service is stopped or the firewall blocks the port:
```powershell
Get-Service sshd
Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' | Get-NetFirewallPortFilter
```

**WinRM: "The WinRM client cannot process the request"**
The certificate is not trusted. Import the `.cer` file on the client, or add
`-TrustCert`.
