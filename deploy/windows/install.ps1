param(
    [string]$InstallRoot = "C:\Program Files\Claw",
    [string]$DataRoot = "C:\ProgramData\Claw",
    [string]$SourceRoot = (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
)

$ErrorActionPreference = "Stop"

$binDir = Join-Path $InstallRoot "bin"
$configPath = Join-Path $DataRoot "claw.toml"
$historyDir = Join-Path $DataRoot "history"
$quarantineDir = Join-Path $DataRoot "quarantine"
$runtimeDir = Join-Path $DataRoot "run"

New-Item -ItemType Directory -Force -Path $InstallRoot | Out-Null
New-Item -ItemType Directory -Force -Path $DataRoot | Out-Null
New-Item -ItemType Directory -Force -Path $binDir | Out-Null
New-Item -ItemType Directory -Force -Path $historyDir | Out-Null
New-Item -ItemType Directory -Force -Path $quarantineDir | Out-Null
New-Item -ItemType Directory -Force -Path $runtimeDir | Out-Null

Copy-Item (Join-Path $SourceRoot "target\release\claw.exe") (Join-Path $binDir "claw.exe") -Force
Copy-Item (Join-Path $SourceRoot "target\release\claw-daemon.exe") (Join-Path $binDir "claw-daemon.exe") -Force

@"
[history]
path = "$historyDir"

[quarantine]
path = "$quarantineDir"

[daemon]
runtime_dir = "$runtimeDir"
max_queue_depth = 64
recent_jobs_limit = 128

[yara]
enabled = false
"@ | Set-Content -Encoding ASCII -Path $configPath

$serviceBinary = '"' + (Join-Path $binDir "claw-daemon.exe") + '" serve --config "' + $configPath + '"'
New-Service `
    -Name "ClawDaemon" `
    -BinaryPathName $serviceBinary `
    -DisplayName "Claw Daemon" `
    -StartupType Automatic
