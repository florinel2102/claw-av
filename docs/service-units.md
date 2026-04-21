# Claw Service Units

This document captures the first-class service unit templates for the daemon.

The executable contract is:

- `claw-daemon serve --config <path>`
- `claw daemon status`
- `claw daemon health`
- `claw daemon stop`
- `claw daemon restart`

The daemon reads its full config from the supplied TOML file, so service
managers only need to pass the config path and keep the process running.

## Linux: `systemd --user`

```ini
[Unit]
Description=Claw daemon
After=default.target

[Service]
Type=simple
ExecStart=%h/.local/bin/claw-daemon serve --config %h/.config/claw/claw.toml
Restart=on-failure
RestartSec=2

[Install]
WantedBy=default.target
```

## macOS: `launchd`

The plist below is a template. Installers should materialize the active user's
private `Library/Application Support/Claw` config path and keep logs under the
user's private `Library/Logs/Claw` directory. The checked-in wrapper lives in
[deploy/launchd/claw-launchd.sh](../deploy/launchd/claw-launchd.sh).

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
  <dict>
    <key>Label</key>
    <string>com.claw.daemon</string>
    <key>ProgramArguments</key>
    <array>
      <string>/usr/local/bin/claw-launchd</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
  </dict>
</plist>
```

## Windows

Windows service installation is handled by the platform installer or a wrapper
such as `sc.exe`/PowerShell `New-Service`.
The service-owned install root should stay private to the daemon account and
its installer-managed ACLs.
The checked-in installer helper lives in
[deploy/windows/install.ps1](../deploy/windows/install.ps1).

Example:

```powershell
New-Service `
  -Name "ClawDaemon" `
  -BinaryPathName '"C:\Program Files\Claw\claw-daemon.exe" serve --config "C:\ProgramData\Claw\claw.toml"' `
  -DisplayName "Claw Daemon" `
  -StartupType Automatic
```

## Operational Notes

- Keep the runtime directory private to the current user, non-world-writable,
  and free of symlinks or reparse points.
- Keep the socket/pipe path inside the runtime directory.
- Keep the history/quarantine/store roots private to the current user too.
- Use `claw daemon status` for operational state.
- Use `claw daemon health` for a lightweight liveness probe.
- Use `claw daemon stop` and `claw daemon restart` for controlled lifecycle.
