#Requires -Version 5.1
<#
  callisto-sec installer for Windows 10, Windows Server 2016 and later
  (Windows Filtering Platform, Windows service running as LocalSystem).
  Run from an elevated PowerShell:

    $env:CALLISTO_SEC_ENROLL = 'CSE-...'; powershell -ExecutionPolicy Bypass -File install.ps1
    powershell -ExecutionPolicy Bypass -File install.ps1 -RequireSignature   (refuse to install without cosign)
    powershell -ExecutionPolicy Bypass -File install.ps1 -Uninstall

  The release workflow writes the version and the SHA-256 of both archives
  below. The script installs exactly that version, after checking its
  SHA-256 (and the cosign signature of checksums.txt when cosign is present).
  If a check fails, nothing is installed.
#>
[CmdletBinding()]
param(
    [string]$Enroll = $env:CALLISTO_SEC_ENROLL,
    [switch]$RequireSignature,
    [switch]$Uninstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Version = '__VERSION__'
$Sha256Amd64 = '__SHA256_WINDOWS_AMD64__'
$Sha256Arm64 = '__SHA256_WINDOWS_ARM64__'

$Repo = 'papacandco/callisto-sec'
$ServiceName = 'callisto-sec'
$BinDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Callisto\callisto-sec'
$Exe = Join-Path $BinDir 'callisto-sec.exe'
$Base = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Callisto'
$DataDir = Join-Path $Base 'callisto-sec'
$Identity = '^https://github.com/papacandco/callisto-sec/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$'

function Say([string]$Message) { [Console]::Out.WriteLine($Message) }
function Fail([string]$Message) {
    [Console]::Error.WriteLine("callisto-sec install: $Message")
    exit 1
}

$me = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Fail 'run from an elevated PowerShell (Run as administrator)'
}
if ([Environment]::OSVersion.Version.Major -lt 10) {
    Fail 'Windows 10 or Windows Server 2016 (or later) is required'
}

function Test-ReparsePoint([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    return [bool]($item.Attributes -band [IO.FileAttributes]::ReparsePoint)
}

# Remove-Tree never follows a junction or a symbolic link: it removes the
# link itself.
function Remove-Tree([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    if (Test-ReparsePoint $Path) {
        [IO.Directory]::Delete($Path)
        return
    }
    Remove-Item -LiteralPath $Path -Recurse -Force
}

# Protect-Directory creates a directory if needed, refuses a junction or a
# directory some other user created, then gives it to Administrators with
# access for SYSTEM and Administrators only (ProgramData lets every user
# create files by default).
function Protect-Directory([string]$Path) {
    if (Test-Path -LiteralPath $Path) {
        if (Test-ReparsePoint $Path) { Fail "$Path is a junction or a link: nothing changed" }
        $owner = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
        if (@('S-1-5-18', 'S-1-5-32-544', $me.User.Value) -notcontains $owner) {
            Fail "$Path belongs to $owner, neither SYSTEM nor Administrators: remove it, then run the installer again"
        }
    } else {
        New-Item -ItemType Directory -Path $Path | Out-Null
    }
    & icacls.exe $Path /setowner '*S-1-5-32-544' /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "cannot set the owner of $Path" }
    & icacls.exe $Path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "cannot protect $Path" }
}

if ($Uninstall) {
    if (Test-Path -LiteralPath $Exe) {
        # Removes the agent's WFP filters, tries the revocation (10 s at
        # most), deletes the credential and the state.
        & $Exe uninstall
        if ($LASTEXITCODE -ne 0) { Say 'callisto-sec uninstall reported an error; going on with the removal' }
    }
    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        & sc.exe delete $ServiceName | Out-Null
    }
    if ([Diagnostics.EventLog]::SourceExists($ServiceName)) { Remove-EventLog -Source $ServiceName }
    Remove-Tree $BinDir
    Remove-Tree $DataDir
    Say 'callisto-sec uninstalled'
    exit 0
}

if ("$Version$Sha256Amd64$Sha256Arm64" -match '__') {
    Fail "this install.ps1 was not produced by a release: download it from https://github.com/$Repo/releases"
}

$cpu = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
switch ($cpu) {
    'AMD64' { $Arch = 'amd64'; $Expected = $Sha256Amd64 }
    'ARM64' { $Arch = 'arm64'; $Expected = $Sha256Arm64 }
    default { Fail "unsupported architecture $cpu (amd64 and arm64 only)" }
}

if (-not $Enroll -and -not (Test-Path -LiteralPath (Join-Path $DataDir 'credential'))) {
    Fail 'no enrollment code: set CALLISTO_SEC_ENROLL (Callisto shows the command)'
}

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$Tmp = Join-Path ([IO.Path]::GetTempPath()) ('callisto-sec-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $Tmp | Out-Null

try {
    $Url = "https://github.com/$Repo/releases/download/v$Version"
    $Archive = "callisto-sec_${Version}_windows_${Arch}.zip"

    function Get-Release([string]$Name) {
        try {
            Invoke-WebRequest -UseBasicParsing -Uri "$Url/$Name" -OutFile (Join-Path $Tmp $Name)
        } catch {
            Fail "download of $Name failed: nothing installed"
        }
    }

    Say "downloading callisto-sec $Version (windows $Arch)"
    Get-Release $Archive
    $got = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $Tmp $Archive)).Hash.ToLowerInvariant()
    if ($got -ne $Expected) { Fail "SHA-256 mismatch for $Archive (expected $Expected, got $got): nothing installed" }
    Say 'SHA-256 verified'

    if (Get-Command cosign -ErrorAction SilentlyContinue) {
        foreach ($f in 'checksums.txt', 'checksums.txt.sig', 'checksums.txt.pem') { Get-Release $f }
        & cosign verify-blob `
            --certificate (Join-Path $Tmp 'checksums.txt.pem') `
            --signature (Join-Path $Tmp 'checksums.txt.sig') `
            --certificate-identity-regexp $Identity `
            --certificate-oidc-issuer https://token.actions.githubusercontent.com `
            (Join-Path $Tmp 'checksums.txt') *> $null
        if ($LASTEXITCODE -ne 0) { Fail 'cosign signature of checksums.txt does not verify: nothing installed' }
        if ((Get-Content -LiteralPath (Join-Path $Tmp 'checksums.txt')) -cnotcontains "$Expected  $Archive") {
            Fail "$Archive is not listed in the signed checksums.txt: nothing installed"
        }
        Say 'cosign signature verified'
    } elseif ($RequireSignature) {
        Fail '-RequireSignature: cosign is not installed: nothing installed'
    } else {
        Say 'cosign not found: signature not checked (the pinned SHA-256 was)'
    }

    $x = Join-Path $Tmp 'x'
    Expand-Archive -LiteralPath (Join-Path $Tmp $Archive) -DestinationPath $x
    if (-not (Test-Path -LiteralPath (Join-Path $x 'callisto-sec.exe'))) { Fail 'archive unreadable: nothing installed' }

    # An agent still running with an old identity must not see a new one appear.
    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    }

    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
    Copy-Item -LiteralPath (Join-Path $x 'callisto-sec.exe') -Destination $Exe -Force

    Protect-Directory $Base
    Protect-Directory $DataDir
    $config = Join-Path $DataDir 'config.toml'
    if (-not (Test-Path -LiteralPath $config)) {
        $lines = @(
            '# callisto-sec settings (no secret here)'
            '# Callisto endpoint (https only)'
            'endpoint = "https://logs.callistosignal.com"'
            '# Blocks in place at the same time (5000 at most)'
            'max_active = 500'
            '# New orders accepted per minute (60 at most)'
            'max_per_minute = 60'
        )
        [IO.File]::WriteAllText($config, (($lines -join "`n") + "`n"), (New-Object Text.UTF8Encoding($false)))
    }

    # The agent writes its log to the Application event log.
    if (-not [Diagnostics.EventLog]::SourceExists($ServiceName)) {
        New-EventLog -LogName Application -Source $ServiceName -MessageResourceFile (Join-Path $env:SystemRoot 'System32\EventCreate.exe')
    }

    if ($Enroll) {
        # Passed through the environment, never on a command line or in a log.
        $env:CALLISTO_SEC_ENROLL = $Enroll
        try {
            & $Exe enroll
            if ($LASTEXITCODE -ne 0) { Fail 'enrollment failed' }
        } finally {
            Remove-Item Env:CALLISTO_SEC_ENROLL -ErrorAction SilentlyContinue
            $Enroll = $null
        }
    }

    $binPath = "`"$Exe`" run"
    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
        & sc.exe config $ServiceName binPath= $binPath start= auto obj= LocalSystem | Out-Null
        if ($LASTEXITCODE -ne 0) { Fail 'cannot update the service' }
    } else {
        New-Service -Name $ServiceName -BinaryPathName $binPath -StartupType Automatic `
            -DisplayName 'Callisto remote IP blocking agent (callisto-sec)' `
            -Description 'Blocks or unblocks one IP address for a bounded time, on a command signed by Callisto.' | Out-Null
    }
    # Restart after a failure (a revoked agent stops cleanly and stays stopped).
    & sc.exe failure $ServiceName reset= 86400 actions= restart/10000/restart/10000/restart/60000 | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail 'cannot set the recovery actions' }
    & sc.exe failureflag $ServiceName 1 | Out-Null
    Start-Service -Name $ServiceName
    Say "callisto-sec $Version installed and running (status from an elevated prompt: & '$Exe' status)"
} finally {
    Remove-Tree $Tmp
}
