# Windows Service Notes

Claw daemon is launched by the Windows installer or a service wrapper.

Use the same runtime contract as the Unix service units:

- `claw-daemon.exe serve --config <path>`
- runtime directory lives under the current user profile or a dedicated
  application data directory
- the pipe path stays inside the daemon runtime boundary

Example installation command:

```powershell
New-Service `
  -Name "ClawDaemon" `
  -BinaryPathName '"C:\Program Files\Claw\claw-daemon.exe" serve --config "C:\ProgramData\Claw\claw.toml"' `
  -DisplayName "Claw Daemon" `
  -StartupType Automatic
```

Use `claw daemon status` and `claw daemon health` for read-only checks, and
`claw daemon stop` / `claw daemon restart` for lifecycle control.
