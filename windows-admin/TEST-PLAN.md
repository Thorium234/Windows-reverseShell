# Test plan for the two self-checks

Follow these steps on the Windows machine that you set up. The test takes about
10 minutes.

You need:

- The `windows-admin` folder on the machine.
- One normal PowerShell window.
- One PowerShell window with **Run as Administrator**.

In each window, run this command first:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
cd <path to the folder>
```

`-SelfCheck` changes nothing on the machine. It is safe to run it many times.
The exit code is 0 when every check passes. The exit code is 1 when one check
fails. To see the exit code, add this after a command:

```powershell
; "Exit code: $LASTEXITCODE"
```

## Test 1: OpenSSH in a normal window

Run:

```powershell
.\setup-openssh.ps1 -SelfCheck; "Exit code: $LASTEXITCODE"
```

The script must not stop with an error. Some lines show SKIP with this text:

```
  SKIP  OpenSSH Server feature is installed
        Needs an elevated window.
  SKIP  Firewall allows TCP port 22
        Needs an elevated window.
  SKIP  sshd_config syntax is valid
        Needs an elevated window.
```

These lines must show PASS:

```
  PASS  sshd service is running
        Status: Running.
  PASS  sshd starts automatically
        Start type: Automatic.
  PASS  sshd listens on TCP port 22
        Listening program: sshd.
  PASS  Default shell is PowerShell
        C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
```

The other lines show PASS, or SKIP with `Needs an elevated window.` A SKIP is
correct here when the file is not under your own profile. The script cannot
read those files in a normal window.

The last lines must look like this:

```
Result: all checks passed that ran.
N check(s) show SKIP. They need an elevated window.
Open PowerShell with 'Run as Administrator' and run the same command to check every part.
Exit code: 0
```

`N` is the number of SKIP lines.

## Test 2: OpenSSH in an elevated window

Open PowerShell with **Run as Administrator**. Run the same command:

```powershell
.\setup-openssh.ps1 -SelfCheck; "Exit code: $LASTEXITCODE"
```

No line may show SKIP or FAIL. Every line must show PASS:

```
  PASS  OpenSSH Server feature is installed
        OpenSSH.Server~~~~0.0.1.0
  PASS  sshd service is running
        Status: Running.
  PASS  sshd starts automatically
        Start type: Automatic.
  PASS  sshd listens on TCP port 22
        Listening program: sshd.
  PASS  Firewall allows TCP port 22
        OpenSSH-Server-In-TCP
  PASS  sshd_config file exists
        C:\ProgramData\ssh\sshd_config
  PASS  sshd_config syntax is valid
        sshd -t accepted the file.
  PASS  sshd_config listens on port 22
        Active Port lines: 22.
  PASS  sshd_config allows key login
        PubkeyAuthentication: yes.
  PASS  sshd_config blocks password login
        PasswordAuthentication: no.
  PASS  Account <you>
        SID: S-1-5-21-.... Administrators group: True.
  PASS  sshd_config uses administrators_authorized_keys
        'Match Group administrators' lines: 1. 'AuthorizedKeysFile ... administrators_authorized_keys' lines: 1.
  PASS  Public key file exists
        C:\ProgramData\ssh\administrators_authorized_keys
  PASS  Public key file holds a valid key
        Keys in the file: 1.
  PASS  Public key file has no byte order mark
        Encoding: plain ASCII.
  PASS  Key file permissions are safe
        Owner: <you>.
  PASS  Default shell is PowerShell
        C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe

Result: all checks passed.
Exit code: 0
```

Notes:

- The line `sshd_config password login setting` replaces `sshd_config blocks
  password login` when you did not use `-DisablePasswordAuth` in the setup. Its
  detail text ends with `Password login is on.` The result is still PASS.
- The line `Your key is in the key file` appears only when you add
  `-PublicKeyFile id_ed25519.pub` to the command.
- The line `sshd_config uses administrators_authorized_keys` appears only for
  an account in the Administrators group.
- `Port 22` is the default. It is different when you set up another port.

## Test 3: WinRM in a normal window

Run:

```powershell
.\setup-winrm.ps1 -SelfCheck; "Exit code: $LASTEXITCODE"
```

These lines must show PASS:

```
  PASS  WinRM service is running
        Status: Running.
  PASS  WinRM service starts automatically
        Start type: Automatic.
  PASS  A program listens on TCP port 5986
        Listening program: svchost.
  PASS  HTTPS listener exists
        Name: Listener_<number>.
  PASS  HTTPS listener is enabled
        Enabled: true.
  PASS  HTTPS listener uses port 5986
        Port: 5986.
  PASS  HTTPS listener has a certificate
        Thumbprint: <40 letters and numbers>.
```

This line must show SKIP:

```
  SKIP  Firewall allows TCP port 5986
        Needs an elevated window.
```

The certificate lines show PASS, or SKIP with `Needs an elevated window.` SKIP
is correct when the window cannot read the certificate store. The port 5985
line shows PASS or WARN. Both are correct here.

The last lines must look like Test 1: `Result: all checks passed that ran.`, the
SKIP count, and `Exit code: 0`.

## Test 4: WinRM in an elevated window

In the elevated window, run the same command:

```powershell
.\setup-winrm.ps1 -SelfCheck; "Exit code: $LASTEXITCODE"
```

No line may show SKIP or FAIL. Every line must show PASS:

```
  PASS  WinRM service is running
        Status: Running.
  PASS  WinRM service starts automatically
        Start type: Automatic.
  PASS  A program listens on TCP port 5986
        Listening program: svchost.
  PASS  HTTPS listener exists
        Name: Listener_<number>.
  PASS  HTTPS listener is enabled
        Enabled: true.
  PASS  HTTPS listener uses port 5986
        Port: 5986.
  PASS  HTTPS listener has a certificate
        Thumbprint: <40 letters and numbers>.
  PASS  Plain HTTP listener on port 5985 is closed
        No plain HTTP listener, and nothing listens on this port.
  PASS  The certificate is in the machine store
        Subject: CN=<host>. Ends: <date and time>.
  PASS  The certificate has not expired
        Not after: <date and time>.
  PASS  The certificate name matches the host
        Names in the certificate: <host>. Host name: <host>.
  PASS  Firewall allows TCP port 5986
        WinRM-HTTPS-In-TCP

Result: all checks passed.
Exit code: 0
```

If you set up WinRM without `-RemoveHttpListener`, the port 5985 line shows
WARN instead of PASS. See Test 6.

## Test 5: a broken part shows FAIL

In the elevated window, stop the SSH service:

```powershell
Stop-Service sshd
.\setup-openssh.ps1 -SelfCheck; "Exit code: $LASTEXITCODE"
```

You must see these lines:

```
  FAIL  sshd service is running
        Status: Stopped.
        Fix: Start-Service sshd
  FAIL  sshd listens on TCP port 22
        No program listens on this port.
        Fix: Restart-Service sshd; then read C:\ProgramData\ssh\logs\sshd.log
```

The last lines must look like this:

```
Result: 2 check(s) FAILED.
Fix the FAIL lines, then run: .\setup-openssh.ps1 -SelfCheck
Exit code: 1
```

The number of FAIL lines can be larger on a machine with other problems. Each
FAIL line gives the command that fixes it.

Now start the service and check again:

```powershell
Start-Service sshd
.\setup-openssh.ps1 -SelfCheck; "Exit code: $LASTEXITCODE"
```

Every line must show PASS again, and the exit code must be 0.

## Test 6: the plain HTTP listener shows a warning

This test is for a machine where you ran `.\setup-winrm.ps1` without
`-RemoveHttpListener`.

In the elevated window, look at the listeners:

```powershell
Get-ChildItem WSMan:\localhost\Listener
.\setup-winrm.ps1 -SelfCheck; "Exit code: $LASTEXITCODE"
```

If a listener shows `Transport = HTTP`, the check prints this line:

```
  WARN  Plain HTTP listener on port 5985 is open
        WinRM also accepts connections without encryption on this port.
        Fix: .\setup-winrm.ps1 -RemoveHttpListener
```

This WARN line does not change the exit code. The result line still says
`Result: all checks passed.` and the exit code is 0.

Now close the listener and check again:

```powershell
.\setup-winrm.ps1 -RemoveHttpListener
.\setup-winrm.ps1 -SelfCheck; "Exit code: $LASTEXITCODE"
```

The line must change to:

```
  PASS  Plain HTTP listener on port 5985 is closed
        No plain HTTP listener, and nothing listens on this port.
```

## The rule

Every line shows PASS. A WARN line for the port 5985 listener is also correct
when the listener is open. The exit code is 0. A FAIL line is a problem: read
its `Fix:` line and run that command.
