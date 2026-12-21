# Enterprise rollout of armis-cli and the Armis AppSec MCP server on Windows.
#
# Run it by hand as a developer, or as SYSTEM from Intune (a Win32 app or a
# platform script) or another MDM. As SYSTEM it installs armis-cli for the
# machine and configures every signed-in user; otherwise it configures the
# account running it. It installs armis-cli, signs developers in, registers the
# MCP server in every supported editor and code agent it finds, checks that the
# result works, and reports per endpoint, user and component.
#
# Stages: preflight, cli, auth, mcp, jetbrains, hook, verify, report.
# A component that fails does not stop components that do not depend on it.
# Only a preflight failure or a failed armis-cli install stops the run.
#
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File enterprise-setup.ps1
#       [-DryRun] [-Uninstall] [-NonInteractive] [-Only a,b] [-Skip a,b]
#       [-Report PATH] [-Bundle] [-Verbose] [-Help]
#
#   -DryRun          Print what would change; write nothing.
#   -Uninstall       Remove what this script installed (see docs).
#   -NonInteractive  Never prompt (implied as SYSTEM or when input is redirected).
#   -Only / -Skip    Comma-separated components: cursor, vscode,
#                    vscode-insiders, copilot, codex, claude, antigravity,
#                    junie, windsurf, zed, cline, amazonq, continue, roocode,
#                    claude-desktop, jetbrains, hook.
#   -Report PATH     Write the JSON report to PATH.json.
#   -Bundle          Also write an `armis-cli mcp doctor` support bundle per user.
#   -Verbose         Log every command the script runs.
#
# Exit codes: 0 ok, 1 partial (something needs attention), 2 verification
# failed or armis-cli could not be installed, 3 bad arguments or preflight failure.
#
# Secrets: client credentials come from the environment or a file that only
# the account running this script, SYSTEM and Administrators can read, never
# from arguments. They are not written to logs or reports.
#
# Requirements: Windows 10 1809 or later (x64), Windows PowerShell 5.1 or
# PowerShell 7. Git for Windows, or the script installs it
# (ARMIS_INSTALL_GIT). Python 3.11+ on each developer's PATH, or the script
# installs a private Python 3.12 (ARMIS_INSTALL_PYTHON).
param(
    [switch]$DryRun,
    [switch]$Uninstall,
    [switch]$NonInteractive,
    [string[]]$Only = @(),
    [string[]]$Skip = @(),
    [string]$Report = '',
    [switch]$Bundle,
    [switch]$Verbose,
    [switch]$Help,
    # Internal: run one file operation for Invoke-UserOp and exit.
    [string]$UserOp = ''
)

# Application control (WDAC, AppLocker) runs the scripts it does not trust in
# ConstrainedLanguage mode, where nothing below can run.
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    $why = "PowerShell runs this script in $($ExecutionContext.SessionState.LanguageMode) mode, which application control (WDAC or AppLocker) imposes on scripts it does not trust. Sign enterprise-setup.ps1 with a code-signing certificate the policy trusts, or allow the file by its hash, and run the signed file"
    if ($UserOp) { Write-Error $why -ErrorAction Continue } else { Write-Output "[armis-setup] ERROR: $why" }
    exit 3
}

function Get-Setting {
    param([string]$Name, [string]$Default = '')
    $v = [Environment]::GetEnvironmentVariable($Name)
    if ([string]::IsNullOrEmpty($v)) { return $Default }
    return $v
}

function Read-Config {
    $c = @{}
    # ---- CONFIG BEGIN ----------------------------------------------------------
    # Every value can be set from the environment, or by changing its default
    # (the second argument) here: an Intune platform script takes no
    # parameters, so that is how it is configured.

    # armis-cli release to install, 1.30.0 or later. Required with -NonInteractive
    # unless ARMIS_ALLOW_LATEST=1. The installer script is fetched from the same tag.
    $c.ARMIS_CLI_VERSION = Get-Setting 'ARMIS_CLI_VERSION' ''
    $c.ARMIS_ALLOW_LATEST = Get-Setting 'ARMIS_ALLOW_LATEST' '0'
    # MCP server release to pin, e.g. 1.5.0. Required with -NonInteractive unless
    # ARMIS_ALLOW_LATEST=1: a pinned release downloads without the GitHub API, whose
    # limit of 60 requests an hour is shared by every machine behind one address.
    $c.ARMIS_MCP_VERSION = Get-Setting 'ARMIS_MCP_VERSION' ''

    # Tenant and region. The tenant is required for sso. The region is required:
    # us1, eu1 or au1.
    $c.ARMIS_TENANT_ID = Get-Setting 'ARMIS_TENANT_ID' ''
    $c.ARMIS_REGION = Get-Setting 'ARMIS_REGION' ''

    # client-credentials: ARMIS_CLIENT_ID and ARMIS_CLIENT_SECRET from the
    # environment, or from ARMIS_CREDENTIALS_FILE (KEY=VALUE lines, owned by the
    # account running this script and readable only by it, SYSTEM and Administrators).
    # sso: developers sign in through the browser (see docs/SSO-SETUP.md).
    $c.ARMIS_AUTH_MODE = Get-Setting 'ARMIS_AUTH_MODE' 'client-credentials'
    $c.ARMIS_CREDENTIALS_FILE = Get-Setting 'ARMIS_CREDENTIALS_FILE' ''
    # Browser sign-in: auto (when run by a developer in a terminal), now, or skip.
    $c.ARMIS_SSO_LOGIN = Get-Setting 'ARMIS_SSO_LOGIN' 'auto'
    # 1: also save the client ID and secret as the developer's user environment
    # variables, so armis-cli run in a terminal is signed in; 0 where policy
    # forbids secrets in the environment (only the MCP .env files get them).
    $c.ARMIS_CREDENTIALS_IN_ENV = Get-Setting 'ARMIS_CREDENTIALS_IN_ENV' '1'

    # Clients to configure (space or comma separated).
    $c.ARMIS_CLIENTS = Get-Setting 'ARMIS_CLIENTS' 'cursor vscode vscode-insiders copilot codex claude antigravity junie windsurf zed cline amazonq continue roocode claude-desktop'
    # JetBrains AI Assistant is per project: comma-separated project directories.
    $c.ARMIS_JETBRAINS_PROJECTS = Get-Setting 'ARMIS_JETBRAINS_PROJECTS' ''
    # Commit gate (pre-commit hook) in specific repositories: 1 to enable, plus a
    # comma-separated list of repositories. ARMIS_HOOK_FAIL_OPEN=1 warns instead of blocking.
    $c.ARMIS_HOOK_ENABLE = Get-Setting 'ARMIS_HOOK_ENABLE' '0'
    $c.ARMIS_HOOK_REPOS = Get-Setting 'ARMIS_HOOK_REPOS' ''
    $c.ARMIS_HOOK_FAIL_OPEN = Get-Setting 'ARMIS_HOOK_FAIL_OPEN' '0'
    # Agent hooks (the scan-before-commit/push/PR gate inside Claude Code, Cursor,
    # Codex CLI, Copilot CLI and Cline): on or off. Empty keeps what each user has.
    $c.ARMIS_AGENT_HOOKS = Get-Setting 'ARMIS_AGENT_HOOKS' ''

    # Also install Armis Knowledge (cannot be pinned; not available in eu1).
    $c.ARMIS_WITH_KNOWLEDGE = Get-Setting 'ARMIS_WITH_KNOWLEDGE' '0'
    # Scan a two-line sample through the API to prove the whole path. This uses
    # tenant scan quota. 0 to skip.
    $c.ARMIS_SAMPLE_SCAN = Get-Setting 'ARMIS_SAMPLE_SCAN' '1'

    # Accounts to configure (comma separated). Default: every signed-in user when
    # run as SYSTEM, otherwise the current user. As SYSTEM only signed-in users
    # can be configured.
    $c.ARMIS_TARGET_USERS = Get-Setting 'ARMIS_TARGET_USERS' ''

    # Where armis-cli goes. Default: %ProgramFiles%\armis-cli as SYSTEM,
    # %LOCALAPPDATA%\armis-cli otherwise.
    $c.ARMIS_INSTALL_DIR = Get-Setting 'ARMIS_INSTALL_DIR' ''
    # Internal mirror of scripts/install.ps1, for endpoints that cannot reach GitHub raw.
    $c.ARMIS_INSTALLER_URL = Get-Setting 'ARMIS_INSTALLER_URL' ''
    # SHA-256 of that installer. When set, a downloaded installer that does not match is not run.
    $c.ARMIS_INSTALLER_SHA256 = Get-Setting 'ARMIS_INSTALLER_SHA256' ''
    # 1: fail instead of installing armis-cli when cosign cannot verify the release signature.
    $c.ARMIS_REQUIRE_COSIGN = Get-Setting 'ARMIS_REQUIRE_COSIGN' '0'
    # Extra directories (separated by ;) put first on every user's PATH when looking for Python.
    $c.ARMIS_EXTRA_PATH = Get-Setting 'ARMIS_EXTRA_PATH' ''
    # Python for the MCP server. auto: a user with no Python 3.11+ gets a private
    # CPython 3.12 in %USERPROFILE%\.armis\python (no admin rights needed); 0: report it instead.
    $c.ARMIS_INSTALL_PYTHON = Get-Setting 'ARMIS_INSTALL_PYTHON' 'auto'
    # An internal copy of that Python (a python-build-standalone install_only
    # tarball) and its SHA-256, both required together. Default: the pinned
    # release from GitHub, checked against the checksums below.
    $c.ARMIS_PYTHON_URL = Get-Setting 'ARMIS_PYTHON_URL' ''
    $c.ARMIS_PYTHON_SHA256 = Get-Setting 'ARMIS_PYTHON_SHA256' ''
    # Git for Windows, whose bash.exe runs the agent hooks and Claude Code's MCP
    # server. auto: install it when missing, for the whole PC as SYSTEM and
    # otherwise for this account only (no admin rights needed); 0: report it instead.
    $c.ARMIS_INSTALL_GIT = Get-Setting 'ARMIS_INSTALL_GIT' 'auto'
    # An internal copy of the Git for Windows installer (Git-*-64-bit.exe) and
    # its SHA-256, both required together. Default: the pinned release from GitHub.
    $c.ARMIS_GIT_URL = Get-Setting 'ARMIS_GIT_URL' ''
    $c.ARMIS_GIT_SHA256 = Get-Setting 'ARMIS_GIT_SHA256' ''

    # Logs and reports. Default: %ProgramData%\Armis\Logs as SYSTEM,
    # %LOCALAPPDATA%\Armis\Logs otherwise.
    $c.ARMIS_LOG_DIR = Get-Setting 'ARMIS_LOG_DIR' ''
    $c.ARMIS_REPORT_PATH = Get-Setting 'ARMIS_REPORT_PATH' ''

    # Uninstall: keep credentials / also remove armis-cli (SYSTEM only).
    $c.ARMIS_KEEP_CREDENTIALS = Get-Setting 'ARMIS_KEEP_CREDENTIALS' '0'
    $c.ARMIS_REMOVE_CLI = Get-Setting 'ARMIS_REMOVE_CLI' '0'

    # Proxy. Empty: HTTPS_PROXY from the environment, else the Windows proxy
    # settings of the (first) user: a PAC file, or with automatic detection the
    # one DHCP or wpad.<domain> serves, is evaluated by Windows for the hosts
    # this setup needs (the first listed proxy that answers is used); a static
    # proxy is read as is. A URL such as http://user:password@proxy.example:8080
    # sets the proxy; none means connect directly. The proxy is saved in each user's
    # %USERPROFILE%\.armis\network.env, which armis-cli and the MCP server use
    # only while the proxy can be reached.
    $c.ARMIS_PROXY = Get-Setting 'ARMIS_PROXY' ''
    # Extra hosts that bypass the proxy (comma separated), added to NO_PROXY.
    $c.ARMIS_NO_PROXY = Get-Setting 'ARMIS_NO_PROXY' ''

    # TLS inspection: the corporate root CA, a PEM or DER file. It is added to
    # the Windows certificate store (Local Computer as SYSTEM or an
    # administrator, otherwise the user's, which Windows asks to confirm).
    # Empty: a root that Windows trusts and that is not a public CA, found while
    # testing the setup hosts. Either way PIP_CERT, SSL_CERT_FILE and
    # REQUESTS_CA_BUNDLE name %USERPROFILE%\.armis\ca-bundle.pem (the public CAs
    # plus that root) and NODE_EXTRA_CA_CERTS names corporate-ca.pem.
    $c.ARMIS_CA_FILE = Get-Setting 'ARMIS_CA_FILE' ''
    # ARMIS_API_URL is passed on to every armis-cli command run here, and is not saved.
    $c.ARMIS_API_URL = Get-Setting 'ARMIS_API_URL' ''
    # ---- CONFIG END ------------------------------------------------------------
    $script:Cfg = $c
}

$script:ScriptVersion = '2.0.0'
# --agent-hooks, ~/.armis/network.env, VS Code Insiders, Zed on Windows,
# pinned plugin downloads without the GitHub API, and a plugin venv that Claude
# Code keeps instead of rebuilding.
$script:MinCliVersion = '1.30.0'
$script:Repo = 'ArmisSecurity/armis-cli'
$script:ServerKey = 'armis-appsec'
$script:NetworkEnvMark = '# managed by armis enterprise-setup'
$script:CaBundleName = 'ca-bundle.pem'
$script:CorporateCaName = 'corporate-ca.pem'
$script:PythonBuild = 'cpython-3.12.16+20261210'
$script:PythonReleaseUrl = 'https://github.com/astral-sh/python-build-standalone/releases/download/20261210'
$script:PythonSha256X64 = '5039be67784d9dbe0f4b91bca9a7031d1b0ad3b79cf36ce5798553fbdc3b41bb'
$script:PythonSha256Arm64 = '11508ee8375b8b8381a1fe148b4ee5d07d747c41ea0de78df561ef0cdc502ed0'
$script:PythonMark = '.installed-by-armis-enterprise-setup'
$script:GitBuild = '2.56.1.2'
$script:GitReleaseUrl = 'https://github.com/git-for-windows/git/releases/download/v2.56.1.windows.2'
$script:GitSha256X64 = '4666c08263a3d9e2b2631cc27a4b4b4fac67ce9815470b8fe10219dc09bd8b1f'
$script:GitSha256Arm64 = '5ff5bb442ad5cfead030b4a3e490dc7e7d74b83f3a6b1ed85c8e66529c36cbff'
# armis-cli looks for Python under these names, taking the first match on PATH for each.
$script:PythonCandidates = @('python3.14', 'python3.13', 'python3.12', 'python3.11', 'python3', 'python')
$script:AllClients = @('cursor', 'vscode', 'vscode-insiders', 'copilot', 'codex', 'claude', 'antigravity',
    'junie', 'windsurf', 'zed', 'cline', 'amazonq', 'continue', 'roocode', 'claude-desktop')
$script:ValidNames = $script:AllClients + @('jetbrains', 'hook')
# Passed to armis-cli commands run for another user; any other copy in that
# user's own environment is removed, as sudo's env_reset does on macOS.
$script:PreserveEnv = @('ARMIS_TENANT_ID', 'ARMIS_REGION', 'ARMIS_API_URL', 'ARMIS_DEFAULT_AUTH_METHOD',
    'ARMIS_MCP_VERSION', 'ARMIS_AGENT_HOOKS', 'ARMIS_NO_UPDATE_CHECK', 'ARMIS_NO_SYSTEM_PROXY', 'HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY')
$script:ExitMarker = 'armis-setup-exit'
$script:ScriptPath = $MyInvocation.MyCommand.Path

# ---- state -----------------------------------------------------------------

function Reset-State {
    $script:OnWindows = ($env:OS -eq 'Windows_NT')
    $script:CorporateRoots = @{}
    $script:SeenRoots = @{}
    $script:DryRunMode = $false
    $script:UninstallMode = $false
    $script:NonInteractiveMode = $false
    $script:VerboseMode = $false
    $script:WantBundle = $false
    $script:OnlyList = @()
    $script:SkipList = @()
    $script:IsSystem = $false
    $script:OS = $null
    $script:CredId = ''
    $script:CredSecret = ''
    $script:RedactSecret = ''
    $script:Work = ''
    $script:Results = New-Object System.Collections.Generic.List[object]
    $script:LogLines = New-Object System.Collections.Generic.List[string]
    $script:OutputLines = New-Object System.Collections.Generic.List[string]
    $script:LogFile = ''
    $script:LogDir = ''
    $script:RunTs = (Get-Date).ToString('yyyyMMdd-HHmmss')
    $script:CliDir = ''
    $script:CliBin = ''
    $script:CliCosign = 'unknown'
    $script:GitErr = ''
    $script:GitMachineTried = $false
    $script:ForcedExit = 0
    $script:FinalCode = 0
    $script:SkipReport = $false
    $script:LastOut = ''
    $script:LastRc = 0
    $script:Seq = 0
    $script:Users = @()
    $script:NoPythonUsers = @()
    $script:NoMcpUsers = @()
    $script:ProxyUrl = ''
    $script:ProxySource = 'none'
    $script:ProxyNoProxy = ''
    $script:ProxyReach = @{}
    $script:PythonErr = ''
    $script:CheckMsg = ''
    $script:ClientList = @()
    $script:EnabledExtras = @()
    $script:JetBrainsHintOnly = $false
    $script:WithKnowledge = '0'
    $script:FullUninstall = $true
}

# ---- logging and results ---------------------------------------------------

function Protect-Text {
    param([string]$Text)
    if ($null -eq $Text) { return '' }
    $t = $Text -replace '(ARMIS_CLIENT_SECRET\s*[=:]\s*)\S+', '$1***'
    $t = $t -creplace '([Bb]earer\s+)[A-Za-z0-9._~+/=-]+', '$1***'
    $t = $t -replace '("?client_secret"?\s*[=:]\s*"?)[^\s",}]+', '$1***'
    $t = $t -replace '(://)[^/@\s]*@', '$1***@'
    if ($script:RedactSecret.Length -ge 8) { $t = $t.Replace($script:RedactSecret, '***') }
    return $t
}

function Write-Line {
    param([string]$Line)
    $l = Protect-Text $Line
    [Console]::Error.WriteLine($l)
    $script:LogLines.Add($l)
    if ($script:LogFile) { [IO.File]::AppendAllText($script:LogFile, $l + "`r`n") }
}

function Write-SetupLog { param([string]$Message) Write-Line "[armis-setup] $Message" }
function Write-SetupWarning { param([string]$Message) Write-Line "[armis-setup] WARNING: $Message" }
function Write-SetupVerbose { param([string]$Message) if ($script:VerboseMode) { Write-Line "[armis-setup] + $Message" } }

function Write-Out {
    param([string]$Text)
    [Console]::Out.WriteLine($Text)
    $script:OutputLines.Add($Text)
}

# Show-Output PATH: log a command's captured output, indented.
function Show-Output {
    param([string]$Path)
    $text = Get-FileText $Path
    if ($text.Trim() -eq '') { return }
    foreach ($line in ($text.TrimEnd() -split "`r?`n")) { Write-Line "    $line" }
}

function Get-FileText {
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return '' }
    return [IO.File]::ReadAllText($Path)
}

# Add-Result USER COMPONENT FIELD VALUE: append one fact to the results table.
function Add-Result {
    param([string]$User, [string]$Component, [string]$Field, [string]$Value)
    $v = $Value -replace "[`t`r`n]+", ' '
    $script:Results.Add([pscustomobject]@{ User = $User; Component = $Component; Field = $Field; Value = $v })
}

function Stop-Usage {
    param([string]$Message)
    $line = "[armis-setup] ERROR: $Message"
    [Console]::Error.WriteLine($line)
    [Console]::Error.WriteLine('Run with -Help for usage.')
    $script:LogLines.Add($line)
    $script:FinalCode = 3
    $script:SkipReport = $true
    throw $script:ExitMarker
}

# Stop-Setup CODE MESSAGE: a preflight failure; reports and exits with CODE.
function Stop-Setup {
    param([int]$Code, [string]$Message)
    Write-SetupWarning $Message
    Add-Result '-' preflight installed fail
    Add-Result '-' preflight action $Message
    $script:ForcedExit = $Code
    throw $script:ExitMarker
}

function Complete-Setup { throw $script:ExitMarker }

# ---- small helpers ---------------------------------------------------------

function Split-List {
    param([object]$Value)
    $out = @()
    foreach ($v in @($Value)) {
        if ($null -eq $v) { continue }
        $out += @(([string]$v) -split '[,\s]+' | Where-Object { $_ -ne '' })
    }
    return $out
}

# Split-PathList "a,b c": one entry per comma (paths may contain spaces).
function Split-PathList {
    param([string]$Value)
    return @($Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
}

# Test-VersionLess A B: is release A (prerelease suffix ignored) older than B?
function Test-VersionLess {
    param([string]$A, [string]$B)
    $x = ($A -split '-')[0].Split('.')
    $y = $B.Split('.')
    for ($i = 0; $i -lt 3; $i++) {
        $xi = [int]$x[$i]
        $yi = [int]$y[$i]
        if ($xi -ne $yi) { return ($xi -lt $yi) }
    }
    return $false
}

function Test-ValidVersion { param([string]$Value) return ($Value -cmatch '^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?$') }

function Assert-Ident {
    param([string]$Name, [string]$Value)
    if ($Value -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$') {
        Stop-Usage "$Name has invalid characters or length: '$Value'"
    }
}

function Join-PathPart {
    param([string[]]$Parts)
    return [IO.Path]::Combine([string[]]$Parts)
}

# ConvertTo-CommandLine ARGS: one Windows command line that CommandLineToArgvW
# (and the C runtime) split back into ARGS.
function ConvertTo-CommandLine {
    param([string[]]$Arguments)
    $parts = foreach ($a in @($Arguments)) {
        if ($a -ne '' -and $a -notmatch '[\s"]') { $a; continue }
        $sb = New-Object Text.StringBuilder
        [void]$sb.Append('"')
        $bs = 0
        foreach ($ch in $a.ToCharArray()) {
            if ($ch -eq [char]'\') { $bs++; continue }
            if ($ch -eq [char]'"') {
                [void]$sb.Append('\' * ($bs * 2 + 1))
                [void]$sb.Append('"')
                $bs = 0
                continue
            }
            if ($bs) { [void]$sb.Append('\' * $bs); $bs = 0 }
            [void]$sb.Append($ch)
        }
        [void]$sb.Append('\' * ($bs * 2))
        [void]$sb.Append('"')
        $sb.ToString()
    }
    return (@($parts) -join ' ')
}

function Test-Interactive {
    return (-not [Console]::IsInputRedirected -and [Environment]::UserInteractive)
}

function Test-IsSystem {
    if ($env:OS -ne 'Windows_NT') { return $false }
    return ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq 'S-1-5-18')
}

function Get-OSInfo {
    if ($env:OS -ne 'Windows_NT') {
        return [pscustomobject]@{ Windows = $false; Build = 0; Arch = ''; Caption = '' }
    }
    $arch = $env:PROCESSOR_ARCHITEW6432
    if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
    $caption = 'Windows'
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    if ($os) { $caption = $os.Caption }
    return [pscustomobject]@{ Windows = $true; Build = [Environment]::OSVersion.Version.Build; Arch = $arch; Caption = $caption }
}

function Get-PowerShellExe { return (Get-Process -Id $PID).Path }

function Get-WindowsPowerShellExe {
    return (Join-PathPart @($env:SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'))
}

function Get-TarExe {
    if ($script:OnWindows) { return (Join-PathPart @($env:SystemRoot, 'System32', 'tar.exe')) }
    return 'tar'
}

function Get-ApiBase {
    if ($script:Cfg.ARMIS_API_URL) { return $script:Cfg.ARMIS_API_URL }
    if ($script:Cfg.ARMIS_REGION -eq 'eu1') { return 'https://eu.moose.armis.com' }
    return 'https://moose.armis.com'
}

# ---- native helpers (Windows only, compiled on first use) ------------------

$script:NativeSource = @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

public static class ArmisNative
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct STARTUPINFO
    {
        public int cb; public string lpReserved; public string lpDesktop; public string lpTitle;
        public int dwX; public int dwY; public int dwXSize; public int dwYSize;
        public int dwXCountChars; public int dwYCountChars; public int dwFillAttribute; public int dwFlags;
        public short wShowWindow; public short cbReserved2; public IntPtr lpReserved2;
        public IntPtr hStdInput; public IntPtr hStdOutput; public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct PROCESS_INFORMATION { public IntPtr hProcess; public IntPtr hThread; public int dwProcessId; public int dwThreadId; }

    [StructLayout(LayoutKind.Sequential)]
    struct SECURITY_ATTRIBUTES { public int nLength; public IntPtr lpSecurityDescriptor; public int bInheritHandle; }

    [StructLayout(LayoutKind.Sequential)]
    struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit; public long PerJobUserTimeLimit; public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize; public UIntPtr MaximumWorkingSetSize; public uint ActiveProcessLimit;
        public UIntPtr Affinity; public uint PriorityClass; public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct IO_COUNTERS { public ulong R; public ulong W; public ulong O; public ulong RB; public ulong WB; public ulong OB; }

    [StructLayout(LayoutKind.Sequential)]
    struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation; public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit; public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed; public UIntPtr PeakJobMemoryUsed;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct WINHTTP_AUTOPROXY_OPTIONS
    {
        public uint dwFlags; public uint dwAutoDetectFlags; public string lpszAutoConfigUrl;
        public IntPtr lpvReserved; public uint dwReserved; public int fAutoLogonIfChallenged;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct WINHTTP_PROXY_INFO { public uint dwAccessType; public IntPtr lpszProxy; public IntPtr lpszProxyBypass; }

    [StructLayout(LayoutKind.Sequential)]
    struct WINHTTP_AUTOPROXY_OPTIONS_NATIVE
    {
        public uint dwFlags; public uint dwAutoDetectFlags; public IntPtr lpszAutoConfigUrl;
        public IntPtr lpvReserved; public uint dwReserved; public int fAutoLogonIfChallenged;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct WINHTTP_PROXY_RESULT { public uint cEntries; public IntPtr pEntries; }

    [StructLayout(LayoutKind.Sequential)]
    struct WINHTTP_PROXY_RESULT_ENTRY { public int fProxy; public int fBypass; public int ProxyScheme; public IntPtr pwszProxy; public ushort ProxyPort; }

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate void WinHttpStatusCallback(IntPtr handle, IntPtr context, uint status, IntPtr info, uint length);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    static extern bool WTSQueryUserToken(uint sessionId, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool DuplicateTokenEx(IntPtr existing, uint access, IntPtr attributes, int level, int type, out IntPtr token);
    [DllImport("userenv.dll", SetLastError = true)]
    static extern bool CreateEnvironmentBlock(out IntPtr environment, IntPtr token, bool inherit);
    [DllImport("userenv.dll", SetLastError = true)]
    static extern bool DestroyEnvironmentBlock(IntPtr environment);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool CreateProcessAsUser(IntPtr token, string application, StringBuilder commandLine,
        IntPtr processAttributes, IntPtr threadAttributes, bool inheritHandles, uint flags,
        IntPtr environment, string directory, ref STARTUPINFO startup, out PROCESS_INFORMATION info);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr CreateFile(string name, uint access, uint share, ref SECURITY_ATTRIBUTES attributes,
        uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetExitCodeProcess(IntPtr process, out uint code);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool TerminateProcess(IntPtr process, uint code);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr CreateJobObject(IntPtr attributes, string name);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetInformationJobObject(IntPtr job, int infoClass, ref JOBOBJECT_EXTENDED_LIMIT_INFORMATION info, int length);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool TerminateJobObject(IntPtr job, uint code);
    [DllImport("winhttp.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr WinHttpOpen(string agent, uint accessType, string proxy, string bypass, uint flags);
    [DllImport("winhttp.dll", SetLastError = true)]
    static extern bool WinHttpSetTimeouts(IntPtr handle, int resolve, int connect, int send, int receive);
    [DllImport("winhttp.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool WinHttpGetProxyForUrl(IntPtr session, string url, ref WINHTTP_AUTOPROXY_OPTIONS options, out WINHTTP_PROXY_INFO info);
    [DllImport("winhttp.dll", SetLastError = true)]
    static extern bool WinHttpCloseHandle(IntPtr handle);
    [DllImport("winhttp.dll", SetLastError = true)]
    static extern bool WinHttpDetectAutoProxyConfigUrl(uint flags, out IntPtr url);
    [DllImport("winhttp.dll", SetLastError = true)]
    static extern bool WinHttpGetDefaultProxyConfiguration(out WINHTTP_PROXY_INFO info);
    [DllImport("winhttp.dll")]
    static extern uint WinHttpCreateProxyResolver(IntPtr session, out IntPtr resolver);
    [DllImport("winhttp.dll")]
    static extern uint WinHttpGetProxyForUrlEx(IntPtr resolver, IntPtr url, IntPtr options, IntPtr context);
    [DllImport("winhttp.dll")]
    static extern uint WinHttpGetProxyResult(IntPtr resolver, ref WINHTTP_PROXY_RESULT result);
    [DllImport("winhttp.dll")]
    static extern void WinHttpFreeProxyResult(ref WINHTTP_PROXY_RESULT result);
    [DllImport("winhttp.dll", SetLastError = true)]
    static extern IntPtr WinHttpSetStatusCallback(IntPtr handle, WinHttpStatusCallback callback, uint flags, IntPtr reserved);
    [DllImport("kernel32.dll")]
    static extern IntPtr GlobalFree(IntPtr memory);

    static readonly IntPtr Invalid = new IntPtr(-1);

    static Win32Exception Fail(string what)
    {
        return new Win32Exception(Marshal.GetLastWin32Error(), what);
    }

    static IntPtr OpenInheritable(string path, bool write)
    {
        SECURITY_ATTRIBUTES sa = new SECURITY_ATTRIBUTES();
        sa.nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES));
        sa.bInheritHandle = 1;
        // GENERIC_WRITE + CREATE_ALWAYS, or GENERIC_READ + OPEN_EXISTING; share read and write.
        IntPtr h = CreateFile(path, write ? 0x40000000u : 0x80000000u, 3, ref sa, write ? 2u : 3u, 0x80, IntPtr.Zero);
        if (h == Invalid) throw Fail("CreateFile " + path);
        return h;
    }

    static string BuildEnvironment(IntPtr token, string[] set, string[] unset)
    {
        IntPtr block;
        if (!CreateEnvironmentBlock(out block, token, false)) throw Fail("CreateEnvironmentBlock");
        SortedDictionary<string, string> env = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            IntPtr p = block;
            while (true)
            {
                string entry = Marshal.PtrToStringUni(p);
                if (string.IsNullOrEmpty(entry)) break;
                int eq = entry.IndexOf('=', 1);
                if (eq > 0) env[entry.Substring(0, eq)] = entry.Substring(eq + 1);
                p = new IntPtr(p.ToInt64() + (entry.Length + 1) * 2);
            }
        }
        finally { DestroyEnvironmentBlock(block); }
        foreach (string name in unset) env.Remove(name);
        foreach (string kv in set)
        {
            int eq = kv.IndexOf('=');
            env[kv.Substring(0, eq)] = kv.Substring(eq + 1);
        }
        StringBuilder sb = new StringBuilder();
        foreach (KeyValuePair<string, string> kv in env) sb.Append(kv.Key).Append('=').Append(kv.Value).Append('\0');
        sb.Append('\0');
        return sb.ToString();
    }

    // Runs commandLine as the user signed in to session, with that user's
    // environment plus set and minus unset. Returns the exit code, or 124 when
    // it ran longer than timeoutMs (then it and everything it started is killed).
    public static int RunAsSessionUser(uint session, string commandLine, string directory, string[] set, string[] unset,
        string outPath, string errPath, int timeoutMs)
    {
        IntPtr userToken, primary = IntPtr.Zero, env = IntPtr.Zero, job = IntPtr.Zero;
        IntPtr hIn = IntPtr.Zero, hOut = IntPtr.Zero, hErr = IntPtr.Zero;
        PROCESS_INFORMATION pi = new PROCESS_INFORMATION();
        if (!WTSQueryUserToken(session, out userToken)) throw Fail("WTSQueryUserToken");
        try
        {
            // MAXIMUM_ALLOWED, SecurityImpersonation, TokenPrimary
            if (!DuplicateTokenEx(userToken, 0x02000000, IntPtr.Zero, 2, 1, out primary)) throw Fail("DuplicateTokenEx");
            env = Marshal.StringToHGlobalUni(BuildEnvironment(primary, set, unset));
            hIn = OpenInheritable("NUL", false);
            hOut = OpenInheritable(outPath, true);
            hErr = errPath == outPath ? hOut : OpenInheritable(errPath, true);
            STARTUPINFO si = new STARTUPINFO();
            si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
            si.lpDesktop = "winsta0\\default";
            si.dwFlags = 0x100;
            si.hStdInput = hIn;
            si.hStdOutput = hOut;
            si.hStdError = hErr;
            job = CreateJobObject(IntPtr.Zero, null);
            if (job == IntPtr.Zero) throw Fail("CreateJobObject");
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
            limits.BasicLimitInformation.LimitFlags = 0x2000; // KILL_ON_JOB_CLOSE
            if (!SetInformationJobObject(job, 9, ref limits, Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION))))
                throw Fail("SetInformationJobObject");
            // CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW
            uint flags = 0x4 | 0x400 | 0x08000000;
            if (!CreateProcessAsUser(primary, null, new StringBuilder(commandLine), IntPtr.Zero, IntPtr.Zero, true, flags,
                env, directory, ref si, out pi)) throw Fail("CreateProcessAsUser");
            if (!AssignProcessToJobObject(job, pi.hProcess))
            {
                Win32Exception e = Fail("AssignProcessToJobObject");
                TerminateProcess(pi.hProcess, 1);
                throw e;
            }
            ResumeThread(pi.hThread);
            uint wait = WaitForSingleObject(pi.hProcess, timeoutMs < 0 ? 0xFFFFFFFFu : (uint)timeoutMs);
            if (wait != 0)
            {
                TerminateJobObject(job, 124);
                WaitForSingleObject(pi.hProcess, 5000);
                return 124;
            }
            uint code;
            GetExitCodeProcess(pi.hProcess, out code);
            return (int)code;
        }
        finally
        {
            if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
            if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
            if (job != IntPtr.Zero) CloseHandle(job);
            if (hErr != IntPtr.Zero && hErr != hOut) CloseHandle(hErr);
            if (hOut != IntPtr.Zero) CloseHandle(hOut);
            if (hIn != IntPtr.Zero) CloseHandle(hIn);
            if (env != IntPtr.Zero) Marshal.FreeHGlobal(env);
            if (primary != IntPtr.Zero) CloseHandle(primary);
            CloseHandle(userToken);
        }
    }

    // What Windows' proxy engine answers for url with the PAC file at pacUrl:
    // "DIRECT", the proxy list, or "error <code>". The PAC file itself is
    // fetched without a proxy.
    public static string ProxyForUrl(string pacUrl, string url)
    {
        try { return ProxyForUrlEx(pacUrl, url); }
        catch (EntryPointNotFoundException) { return ProxyForUrlLegacy(pacUrl, url); }
    }

    class ProxyCall { public readonly System.Threading.ManualResetEvent Done = new System.Threading.ManualResetEvent(false); public uint Error; }
    static readonly Dictionary<long, ProxyCall> ProxyCalls = new Dictionary<long, ProxyCall>();
    static long lastProxyCall;
    // Static so the garbage collector never frees it while WinHTTP holds it.
    static readonly WinHttpStatusCallback ProxyCallback = OnProxyStatus;

    static void OnProxyStatus(IntPtr handle, IntPtr context, uint status, IntPtr info, uint length)
    {
        ProxyCall call;
        lock (ProxyCalls) { if (!ProxyCalls.TryGetValue(context.ToInt64(), out call)) return; }
        // WINHTTP_CALLBACK_STATUS_REQUEST_ERROR: WINHTTP_ASYNC_RESULT { DWORD_PTR dwResult; DWORD dwError; }
        if (status == 0x00200000) call.Error = (uint)Marshal.ReadInt32(info, IntPtr.Size);
        call.Done.Set();
    }

    // WinHttpGetProxyForUrl drops DIRECT from a list such as "PROXY a; DIRECT"
    // and answers just "a"; the Ex API (Windows 8+) keeps every entry.
    static string ProxyForUrlEx(string pacUrl, string url)
    {
        IntPtr session = WinHttpOpen("armis-enterprise-setup", 1, null, null, 0x10000000); // WINHTTP_FLAG_ASYNC
        if (session == IntPtr.Zero) return "error " + Marshal.GetLastWin32Error();
        IntPtr resolver = IntPtr.Zero;
        IntPtr pac = Marshal.StringToHGlobalUni(pacUrl);
        IntPtr target = Marshal.StringToHGlobalUni(url);
        IntPtr options = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINHTTP_AUTOPROXY_OPTIONS_NATIVE)));
        long id = System.Threading.Interlocked.Increment(ref lastProxyCall);
        ProxyCall call = new ProxyCall();
        lock (ProxyCalls) { ProxyCalls[id] = call; }
        bool pending = false;
        try
        {
            WinHttpSetTimeouts(session, 10000, 10000, 10000, 20000);
            uint rc = WinHttpCreateProxyResolver(session, out resolver);
            if (rc != 0) return "error " + rc;
            // WINHTTP_CALLBACK_FLAG_GETPROXYFORURL_COMPLETE | WINHTTP_CALLBACK_FLAG_REQUEST_ERROR
            if (WinHttpSetStatusCallback(resolver, ProxyCallback, 0x01200000, IntPtr.Zero) == Invalid) return "error " + Marshal.GetLastWin32Error();
            WINHTTP_AUTOPROXY_OPTIONS_NATIVE o = new WINHTTP_AUTOPROXY_OPTIONS_NATIVE();
            o.dwFlags = 2; // WINHTTP_AUTOPROXY_CONFIG_URL
            o.lpszAutoConfigUrl = pac;
            o.fAutoLogonIfChallenged = 1;
            Marshal.StructureToPtr(o, options, false);
            rc = WinHttpGetProxyForUrlEx(resolver, target, options, new IntPtr(id));
            if (rc != 997) return "error " + rc; // ERROR_IO_PENDING
            pending = true;
            if (!call.Done.WaitOne(60000)) return "error 12002"; // ERROR_WINHTTP_TIMEOUT
            pending = false;
            if (call.Error != 0) return "error " + call.Error;
            WINHTTP_PROXY_RESULT result = new WINHTTP_PROXY_RESULT();
            rc = WinHttpGetProxyResult(resolver, ref result);
            if (rc != 0) return "error " + rc;
            try { return FormatProxyResult(result); }
            finally { WinHttpFreeProxyResult(ref result); }
        }
        finally
        {
            if (resolver != IntPtr.Zero) WinHttpCloseHandle(resolver);
            WinHttpCloseHandle(session);
            lock (ProxyCalls) { ProxyCalls.Remove(id); }
            // A lookup that timed out may still read these.
            if (!pending) { Marshal.FreeHGlobal(options); Marshal.FreeHGlobal(target); Marshal.FreeHGlobal(pac); }
        }
    }

    // The entries in the legacy API's format: host:port, https://host:port,
    // socks=host:port, or DIRECT, separated by ';'.
    static string FormatProxyResult(WINHTTP_PROXY_RESULT result)
    {
        int size = Marshal.SizeOf(typeof(WINHTTP_PROXY_RESULT_ENTRY));
        List<string> parts = new List<string>();
        for (int i = 0; i < result.cEntries; i++)
        {
            WINHTTP_PROXY_RESULT_ENTRY e = (WINHTTP_PROXY_RESULT_ENTRY)Marshal.PtrToStructure(new IntPtr(result.pEntries.ToInt64() + (long)i * size), typeof(WINHTTP_PROXY_RESULT_ENTRY));
            if (e.fProxy == 0 || e.pwszProxy == IntPtr.Zero) { parts.Add("DIRECT"); continue; }
            string hp = Marshal.PtrToStringUni(e.pwszProxy);
            if (e.ProxyPort != 0 && !hp.EndsWith(":" + e.ProxyPort)) hp += ":" + e.ProxyPort;
            if (e.ProxyScheme == 2) hp = "https://" + hp;      // WINHTTP_INTERNET_SCHEME_HTTPS
            else if (e.ProxyScheme == 4) hp = "socks=" + hp;   // WINHTTP_INTERNET_SCHEME_SOCKS
            parts.Add(hp);
        }
        if (parts.Count == 0 || parts.TrueForAll(delegate(string x) { return x == "DIRECT"; })) return "DIRECT";
        return string.Join(";", parts.ToArray());
    }

    static string ProxyForUrlLegacy(string pacUrl, string url)
    {
        IntPtr session = WinHttpOpen("armis-enterprise-setup", 1, null, null, 0);
        if (session == IntPtr.Zero) return "error " + Marshal.GetLastWin32Error();
        try
        {
            WinHttpSetTimeouts(session, 10000, 10000, 10000, 20000);
            WINHTTP_AUTOPROXY_OPTIONS options = new WINHTTP_AUTOPROXY_OPTIONS();
            options.dwFlags = 2; // WINHTTP_AUTOPROXY_CONFIG_URL
            options.lpszAutoConfigUrl = pacUrl;
            options.fAutoLogonIfChallenged = 1;
            WINHTTP_PROXY_INFO info;
            if (!WinHttpGetProxyForUrl(session, url, ref options, out info)) return "error " + Marshal.GetLastWin32Error();
            try
            {
                if (info.dwAccessType == 1 || info.lpszProxy == IntPtr.Zero) return "DIRECT";
                return Marshal.PtrToStringUni(info.lpszProxy);
            }
            finally
            {
                if (info.lpszProxy != IntPtr.Zero) GlobalFree(info.lpszProxy);
                if (info.lpszProxyBypass != IntPtr.Zero) GlobalFree(info.lpszProxyBypass);
            }
        }
        finally { WinHttpCloseHandle(session); }
    }

    // The machine-wide WinHTTP proxy (netsh winhttp set proxy) as
    // { proxy, bypass }, or null when it is direct.
    public static string[] DefaultWinHttpProxy()
    {
        WINHTTP_PROXY_INFO info;
        if (!WinHttpGetDefaultProxyConfiguration(out info)) return null;
        try
        {
            if (info.dwAccessType != 3 || info.lpszProxy == IntPtr.Zero) return null; // WINHTTP_ACCESS_TYPE_NAMED_PROXY
            string bypass = info.lpszProxyBypass == IntPtr.Zero ? "" : Marshal.PtrToStringUni(info.lpszProxyBypass);
            return new string[] { Marshal.PtrToStringUni(info.lpszProxy), bypass };
        }
        finally
        {
            if (info.lpszProxy != IntPtr.Zero) GlobalFree(info.lpszProxy);
            if (info.lpszProxyBypass != IntPtr.Zero) GlobalFree(info.lpszProxyBypass);
        }
    }

    // The PAC URL DHCP hands out (option 252), or null. Only DHCP: Windows'
    // own DNS lookup of wpad.<domain> can reach a shared level such as co.uk.
    public static string DhcpPacUrl()
    {
        IntPtr url;
        if (!WinHttpDetectAutoProxyConfigUrl(1, out url) || url == IntPtr.Zero) return null;
        try { return Marshal.PtrToStringUni(url); }
        finally { GlobalFree(url); }
    }
}
'@

function Initialize-Native {
    if ('ArmisNative' -as [type]) { return }
    try {
        Add-Type -TypeDefinition $script:NativeSource -Language CSharp -ErrorAction Stop
    } catch {
        throw "Windows would not compile or load this script's native helper ($(Get-InnerMessage $_.Exception)); application control (WDAC) may block code compiled at run time. Allow it in the policy, or set ARMIS_PROXY (or none) and run the script as each developer instead of as SYSTEM"
    }
}

# ---- running commands ------------------------------------------------------

function Stop-ProcessTree {
    param([Diagnostics.Process]$Process)
    try {
        if ($PSVersionTable.PSVersion.Major -ge 6) { $Process.Kill($true) }
        elseif ($script:OnWindows) { & taskkill.exe /T /F /PID $Process.Id 2>&1 | Out-Null }
        else { $Process.Kill() }
    } catch {
        Write-SetupVerbose "could not stop process $($Process.Id): $($_.Exception.Message)"
    }
}

# Start-ToolProcess: run FILE with ARGUMENTS as USER (null: this account), with
# ENV applied ($null removes a variable). Stdout goes to OUTPATH and stderr to
# ERRPATH, which may be the same file. Returns the exit code, 124 on timeout and
# 127 when the command could not be started.
function Start-ToolProcess {
    param($User, [string]$File, [string[]]$Arguments, [string]$Cwd, [hashtable]$Env,
        [string]$OutPath, [string]$ErrPath, [int]$TimeoutSec)
    $timeoutMs = -1
    if ($TimeoutSec -gt 0) { $timeoutMs = $TimeoutSec * 1000 }
    if ($script:IsSystem -and $User -and -not $User.Current) {
        $set = @()
        $unset = @()
        foreach ($k in $script:PreserveEnv) {
            $v = [Environment]::GetEnvironmentVariable($k)
            if ($v) { $set += "$k=$v" } else { $unset += $k }
        }
        foreach ($k in $Env.Keys) {
            if ($null -eq $Env[$k]) { $unset += $k } else { $set += "$k=$($Env[$k])" }
        }
        try {
            Initialize-Native
            $cmdLine = ConvertTo-CommandLine (@($File) + @($Arguments))
            return [ArmisNative]::RunAsSessionUser([uint32]$User.Session, $cmdLine, $Cwd, [string[]]$set, [string[]]$unset,
                $OutPath, $ErrPath, $timeoutMs)
        } catch {
            [IO.File]::AppendAllText($ErrPath, "could not run $File as $($User.Name): $($_.Exception.Message)`n")
            return 127
        }
    }
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $File
    $psi.Arguments = ConvertTo-CommandLine $Arguments
    $psi.WorkingDirectory = $Cwd
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    # Windows PowerShell decodes redirected output with the console's OEM code
    # page, which garbles armis-cli's UTF-8 (non-ASCII user names, paths).
    $psi.StandardOutputEncoding = New-Object Text.UTF8Encoding $false
    $psi.StandardErrorEncoding = New-Object Text.UTF8Encoding $false
    foreach ($k in $Env.Keys) {
        if ($null -eq $Env[$k]) { [void]$psi.EnvironmentVariables.Remove($k) } else { $psi.EnvironmentVariables[$k] = [string]$Env[$k] }
    }
    $p = New-Object Diagnostics.Process
    $p.StartInfo = $psi
    try {
        [void]$p.Start()
    } catch {
        [IO.File]::WriteAllText($ErrPath, "could not run ${File}: $($_.Exception.Message)`n")
        return 127
    }
    $p.StandardInput.Close()
    $so = $p.StandardOutput.ReadToEndAsync()
    $se = $p.StandardError.ReadToEndAsync()
    if ($p.WaitForExit($timeoutMs)) {
        $p.WaitForExit()
        $rc = $p.ExitCode
    } else {
        Stop-ProcessTree $p
        $rc = 124
    }
    $outText = ''
    $errText = ''
    if ($so.Wait(5000)) { $outText = $so.Result }
    if ($se.Wait(5000)) { $errText = $se.Result }
    if ($OutPath -eq $ErrPath) {
        [IO.File]::WriteAllText($OutPath, $outText + $errText)
    } else {
        [IO.File]::WriteAllText($OutPath, $outText)
        [IO.File]::WriteAllText($ErrPath, $errText)
    }
    return $rc
}

# Invoke-AsUser: run a command as USER ($null: this account) with captured
# output: stdout and stderr in LastOut, or stdout in OUTFILE and stderr in
# LastOut. The status is in LastRc. Credentials are put in the child's
# environment only, and only with -Creds.
function Invoke-AsUser {
    param($User, [string]$File, [string[]]$Arguments = @(), [switch]$Creds, [string]$Cwd = '',
        [int]$TimeoutSec = 0, [string]$OutFile = '', [hashtable]$Env = @{})
    $script:Seq++
    $script:LastOut = Join-Path $script:Work "out.$($script:Seq)"
    $who = 'self'
    if ($User) { $who = $User.Name }
    Write-SetupVerbose ('as {0}: {1} {2}' -f $who, $File, ($Arguments -join ' '))
    $e = @{}
    foreach ($k in $Env.Keys) { $e[$k] = $Env[$k] }
    if ($User) { $e['PATH'] = Get-ChildPath $User }
    if ($Creds -and $script:CredId) {
        $e['ARMIS_CLIENT_ID'] = $script:CredId
        $e['ARMIS_CLIENT_SECRET'] = $script:CredSecret
    } else {
        $e['ARMIS_CLIENT_ID'] = $null
        $e['ARMIS_CLIENT_SECRET'] = $null
    }
    if (-not $Cwd) {
        if ($User) { $Cwd = $User.Home } else { $Cwd = $script:Work }
    }
    $out = $script:LastOut
    if ($OutFile) { $out = $OutFile }
    $script:LastRc = Start-ToolProcess -User $User -File $File -Arguments $Arguments -Cwd $Cwd -Env $e `
        -OutPath $out -ErrPath $script:LastOut -TimeoutSec $TimeoutSec
}

# File operations in a developer's profile. As SYSTEM they run as that
# developer, never as SYSTEM: the paths are theirs to point anywhere.
$script:UserOps = @{
    'copy'           = {
        param($Src, $Dst)
        Copy-Item -LiteralPath $Src -Destination $Dst -Force -ErrorAction Stop
    }
    'remove'         = {
        param($Path)
        if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop }
    }
    'write-private'  = {
        param($Path, $Content)
        $dir = Split-Path -Parent $Path
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null }
        $tmp = "$Path.tmp"
        [IO.File]::WriteAllText($tmp, $Content, (New-Object Text.UTF8Encoding $false))
        if ($env:OS -eq 'Windows_NT') {
            $acl = New-Object Security.AccessControl.FileSecurity
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($sid in @([Security.Principal.WindowsIdentity]::GetCurrent().User.Value, 'S-1-5-18', 'S-1-5-32-544')) {
                $id = New-Object Security.Principal.SecurityIdentifier $sid
                $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule $id, 'FullControl', 'Allow'))
            }
            Set-Acl -LiteralPath $tmp -AclObject $acl -ErrorAction Stop
        }
        Move-Item -LiteralPath $tmp -Destination $Path -Force -ErrorAction Stop
    }
    'extract-python' = {
        param($ArmisDir, $Archive, $Mark, $Tar)
        $new = Join-Path $ArmisDir '.python-new'
        if (-not (Test-Path -LiteralPath $ArmisDir)) { New-Item -ItemType Directory -Path $ArmisDir -Force -ErrorAction Stop | Out-Null }
        if (Test-Path -LiteralPath $new) { Remove-Item -LiteralPath $new -Recurse -Force -ErrorAction Stop }
        New-Item -ItemType Directory -Path $new -ErrorAction Stop | Out-Null
        & $Tar -xzf $Archive -C $new
        if ($LASTEXITCODE -ne 0) { throw "tar exited $LASTEXITCODE" }
        $py = Join-Path $new 'python'
        if (-not (Test-Path -LiteralPath (Join-Path $py 'python.exe'))) { throw 'the archive has no python\python.exe' }
        New-Item -ItemType File -Path (Join-Path $py $Mark) -ErrorAction Stop | Out-Null
        $dest = Join-Path $ArmisDir 'python'
        if (Test-Path -LiteralPath $dest) { Remove-Item -LiteralPath $dest -Recurse -Force -ErrorAction Stop }
        Move-Item -LiteralPath $py -Destination $dest -ErrorAction Stop
        Remove-Item -LiteralPath $new -Force -ErrorAction Stop
    }
    # The user environment variables (HKCU\Environment) this script manages,
    # recorded in HKCU\Software\Armis\EnterpriseSetup so uninstall removes only those.
    'user-env'       = {
        param($Json)
        $want = $Json | ConvertFrom-Json
        $mk = 'HKCU:\Software\Armis\EnterpriseSetup'
        if (-not (Test-Path $mk)) { New-Item -Path $mk -Force -ErrorAction Stop | Out-Null }
        $state = Get-ItemProperty -Path $mk -ErrorAction SilentlyContinue
        $vars = @()
        $paths = @()
        if ($state -and $state.PSObject.Properties['ManagedVars']) { $vars = @($state.ManagedVars | Where-Object { $_ }) }
        if ($state -and $state.PSObject.Properties['ManagedPath']) { $paths = @($state.ManagedPath | Where-Object { $_ }) }
        $reg = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
        $raw = [string]$reg.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
        $entries = @($raw -split ';' | Where-Object { $_ -ne '' })
        $changed = $false
        foreach ($d in @($want.Prepend | Where-Object { $_ })) {
            if (-not @($entries | Where-Object { $_.TrimEnd('\') -ieq $d.TrimEnd('\') })) {
                $entries = @($d) + $entries
                $changed = $true
                if ($paths -notcontains $d) { $paths += $d }
            }
        }
        foreach ($d in @($want.Append | Where-Object { $_ })) {
            if (-not @($entries | Where-Object { $_.TrimEnd('\') -ieq $d.TrimEnd('\') })) {
                $entries += $d
                $changed = $true
                if ($paths -notcontains $d) { $paths += $d }
            }
        }
        if ($changed) { $reg.SetValue('Path', ($entries -join ';'), [Microsoft.Win32.RegistryValueKind]::ExpandString) }
        $reg.Close()
        foreach ($p in $want.Vars.PSObject.Properties) {
            $old = [Environment]::GetEnvironmentVariable($p.Name, 'User')
            if ($old -and $old -ne $p.Value -and $vars -notcontains $p.Name -and @($want.IfUnset) -contains $p.Name) {
                Write-Output "kept $($p.Name)=$old"
                continue
            }
            if ($old -ne $p.Value) { [Environment]::SetEnvironmentVariable($p.Name, [string]$p.Value, 'User') }
            if ($vars -notcontains $p.Name) { $vars += $p.Name }
        }
        foreach ($name in @($want.Remove | Where-Object { $vars -contains $_ })) {
            [Environment]::SetEnvironmentVariable($name, $null, 'User')
            $vars = @($vars | Where-Object { $_ -ne $name })
        }
        Set-ItemProperty -Path $mk -Name ManagedVars -Value ([string[]]$vars) -Type MultiString -ErrorAction Stop
        Set-ItemProperty -Path $mk -Name ManagedPath -Value ([string[]]$paths) -Type MultiString -ErrorAction Stop
        if ($changed) {
            # Setting a variable tells running programs (Explorer) to reload the environment.
            [Environment]::SetEnvironmentVariable('ARMIS_SETUP_REFRESH', '1', 'User')
            [Environment]::SetEnvironmentVariable('ARMIS_SETUP_REFRESH', $null, 'User')
        }
    }
    'user-env-remove' = {
        param($KeepJson)
        $keepVars = @()
        if ($KeepJson) { $keepVars = @(ConvertFrom-Json -InputObject $KeepJson | ForEach-Object { $_ }) }
        $mk = 'HKCU:\Software\Armis\EnterpriseSetup'
        if (-not (Test-Path $mk)) { return }
        $state = Get-ItemProperty -Path $mk -ErrorAction SilentlyContinue
        $vars = @()
        $paths = @()
        if ($state -and $state.PSObject.Properties['ManagedVars']) { $vars = @($state.ManagedVars | Where-Object { $_ }) }
        if ($state -and $state.PSObject.Properties['ManagedPath']) { $paths = @($state.ManagedPath | Where-Object { $_ }) }
        $reg = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
        $raw = [string]$reg.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
        $keep = @($raw -split ';' | Where-Object { $e = $_; $_ -ne '' -and -not @($paths | Where-Object { $_.TrimEnd('\') -ieq $e.TrimEnd('\') }) })
        if ($keep.Count -ne @($raw -split ';' | Where-Object { $_ -ne '' }).Count) {
            $reg.SetValue('Path', ($keep -join ';'), [Microsoft.Win32.RegistryValueKind]::ExpandString)
        }
        $reg.Close()
        foreach ($n in @($vars | Where-Object { $keepVars -notcontains $_ })) { [Environment]::SetEnvironmentVariable($n, $null, 'User') }
        Remove-Item -Path $mk -Recurse -Force -ErrorAction Stop
        if (-not @(Get-ChildItem 'HKCU:\Software\Armis' -ErrorAction SilentlyContinue).Count -and
            -not @((Get-Item 'HKCU:\Software\Armis' -ErrorAction SilentlyContinue).Property).Count) {
            Remove-Item -Path 'HKCU:\Software\Armis' -Force -ErrorAction SilentlyContinue
        }
    }
    # Adds NAME=VALUE to an .env file unless NAME is set already.
    'env-add-missing' = {
        param($Path, $Name, $Value)
        if (-not (Test-Path -LiteralPath (Split-Path -Parent $Path))) { return 'no-dir' }
        $text = ''
        if (Test-Path -LiteralPath $Path) { $text = [IO.File]::ReadAllText($Path) }
        if ($text -match "(?m)^\s*$([regex]::Escape($Name))\s*=") { return 'kept' }
        if ($text -and -not $text.EndsWith("`n")) { $text += "`n" }
        [IO.File]::WriteAllText($Path, "$text$Name=$Value`n", (New-Object Text.UTF8Encoding $false))
        return 'added'
    }
    # Not a file operation: the TLS check as the developer, whose certificate
    # store can trust CAs that SYSTEM's does not.
    'host-probe'     = {
        param($Url, $ProxyUrl, $NoProxy)
        $script:ProxyUrl = $ProxyUrl
        $script:ProxyNoProxy = $NoProxy
        Invoke-HostProbe $Url | ConvertTo-Json -Compress
    }
    'jb-delserver'   = {
        param($Path, $Top, $Key)
        $o = (Remove-JsonComment ([IO.File]::ReadAllText($Path).TrimStart([char]0xFEFF))) | ConvertFrom-Json -ErrorAction Stop
        $v = $o.$Top
        if ($null -eq $v -or -not $v.PSObject.Properties[$Key]) { return 'absent' }
        $v.PSObject.Properties.Remove($Key)
        [IO.File]::WriteAllText($Path, ($o | ConvertTo-Json -Depth 100) + "`n", (New-Object Text.UTF8Encoding $false))
        return 'removed'
    }
}

# Invoke-UserOp USER NAME ARGS: run one of UserOps as USER. Returns an object
# with Ok and Output.
function Invoke-UserOp {
    param($User, [string]$Name, [object[]]$Arguments = @())
    $sb = $script:UserOps[$Name]
    if (-not ($script:IsSystem -and $User -and -not $User.Current)) {
        try {
            $o = & $sb @Arguments
            return [pscustomobject]@{ Ok = $true; Output = (@($o) -join "`n") }
        } catch {
            Write-SetupVerbose "$Name failed: $($_.Exception.Message)"
            return [pscustomobject]@{ Ok = $false; Output = $_.Exception.Message }
        }
    }
    # The arguments go in the environment, which only the developer and
    # administrators can read, not on the command line.
    $json = ConvertTo-Json -InputObject ([string[]]@($Arguments | ForEach-Object { [string]$_ })) -Compress
    $opEnv = @{ ARMIS_SETUP_OP_ARGS = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json)) }
    $outFile = Join-Path $script:Work "op.$($script:Seq + 1)"
    Invoke-AsUser -User $User -File (Get-WindowsPowerShellExe) -OutFile $outFile -TimeoutSec 300 -Env $opEnv `
        -Arguments @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', (Get-OpScript), '-UserOp', $Name)
    if ($script:LastRc -ne 0) {
        return [pscustomobject]@{ Ok = $false; Output = (Get-FileText $script:LastOut).Trim() }
    }
    return [pscustomobject]@{ Ok = $true; Output = (Get-FileText $outFile) }
}

# Get-OpScript: a copy of this script in the work directory, which signed-in
# users can read but not change. Application control that trusts this file by
# signature or hash trusts the copy; code passed with -EncodedCommand it would
# run in ConstrainedLanguage mode.
function Get-OpScript {
    $f = Join-Path $script:Work 'enterprise-setup.ps1'
    if (-not (Test-Path -LiteralPath $f)) { Copy-Item -LiteralPath $script:ScriptPath -Destination $f -ErrorAction Stop }
    return $f
}

# Invoke-UserOpEntry NAME: run the file operation NAME that Invoke-UserOp
# started, with the arguments it passed in ARMIS_SETUP_OP_ARGS. Writes the
# result to stdout or the error to stderr; returns the exit code.
function Invoke-UserOpEntry {
    param([string]$Name)
    $ErrorActionPreference = 'Stop'
    try {
        if (-not $script:UserOps.ContainsKey($Name)) { throw "unknown file operation '$Name'" }
        $json = '[]'
        if ($env:ARMIS_SETUP_OP_ARGS) { $json = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:ARMIS_SETUP_OP_ARGS)) }
        Remove-Item Env:ARMIS_SETUP_OP_ARGS -ErrorAction SilentlyContinue
        $parsed = ConvertFrom-Json -InputObject $json
        $a = @($parsed | Where-Object { $null -ne $_ })
        $o = & $script:UserOps[$Name] @a
        if ($null -ne $o) { [Console]::Out.Write((@($o) -join "`n")) }
        return 0
    } catch {
        [Console]::Error.Write($_.Exception.Message)
        return 1
    }
}

# ---- JSON ------------------------------------------------------------------

# Remove-JsonComment TEXT: TEXT without comments and trailing commas outside
# strings, as VS Code's mcp.json allows.
function Remove-JsonComment {
    param([string]$Text)
    $s = $Text
    $n = $s.Length
    $out = New-Object Text.StringBuilder
    $i = 0
    $inStr = $false
    while ($i -lt $n) {
        $c = $s[$i]
        if ($inStr) {
            [void]$out.Append($c)
            if ($c -eq [char]'\' -and $i + 1 -lt $n) { [void]$out.Append($s[$i + 1]); $i += 2; continue }
            if ($c -eq [char]'"') { $inStr = $false }
            $i++
            continue
        }
        if ($c -eq [char]'"') { $inStr = $true; [void]$out.Append($c); $i++; continue }
        if ($c -eq [char]'/' -and $i + 1 -lt $n -and $s[$i + 1] -eq [char]'/') {
            while ($i -lt $n -and $s[$i] -ne [char]"`n") { $i++ }
            continue
        }
        if ($c -eq [char]'/' -and $i + 1 -lt $n -and $s[$i + 1] -eq [char]'*') {
            $i += 2
            while ($i -lt $n -and -not ($s[$i] -eq [char]'*' -and $i + 1 -lt $n -and $s[$i + 1] -eq [char]'/')) { $i++ }
            $i += 2
            continue
        }
        [void]$out.Append($c)
        $i++
    }
    $t = $out.ToString()
    $res = New-Object Text.StringBuilder
    $inStr = $false
    for ($i = 0; $i -lt $t.Length; $i++) {
        $c = $t[$i]
        if ($inStr) {
            [void]$res.Append($c)
            if ($c -eq [char]'\' -and $i + 1 -lt $t.Length) { [void]$res.Append($t[$i + 1]); $i++; continue }
            if ($c -eq [char]'"') { $inStr = $false }
            continue
        }
        if ($c -eq [char]'"') { $inStr = $true; [void]$res.Append($c); continue }
        if ($c -eq [char]',') {
            $k = $i + 1
            while ($k -lt $t.Length -and [char]::IsWhiteSpace($t[$k])) { $k++ }
            if ($k -lt $t.Length -and ($t[$k] -eq [char]'}' -or $t[$k] -eq [char]']')) { continue }
        }
        [void]$res.Append($c)
    }
    return $res.ToString()
}

function Read-JsonObject {
    param([string]$Path)
    $t = [IO.File]::ReadAllText($Path).TrimStart([char]0xFEFF)
    if ($t.Trim() -eq '') { return (New-Object psobject) }
    $o = (Remove-JsonComment $t) | ConvertFrom-Json -ErrorAction Stop
    if ($o -isnot [Management.Automation.PSCustomObject]) { throw 'top level is not an object' }
    return $o
}

# Test-JsonOk PATH: true if PATH is absent, empty, or parses as JSON (comments allowed).
function Test-JsonOk {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $true }
    try { $null = Read-JsonObject $Path; return $true } catch { return $false }
}

# Get-JsonKey PATH TOP: the sorted keys of the object TOP in PATH.
function Get-JsonKey {
    param([string]$Path, [string]$Top)
    try { $o = Read-JsonObject $Path } catch { return @() }
    $v = $o.$Top
    if ($v -isnot [Management.Automation.PSCustomObject]) { return @() }
    return @($v.PSObject.Properties | ForEach-Object { $_.Name } | Sort-Object)
}

function Read-JsonFile {
    param([string]$Path)
    try { return ((Get-FileText $Path) | ConvertFrom-Json -ErrorAction Stop) } catch { return $null }
}

# Get-InstallResult PATH: the --format json document of `armis-cli install` or
# `uninstall`, as Clients (name -> status, detail, hook status and detail),
# Credentials, CredentialErrors and Error; $null when it is not JSON.
function Get-InstallResult {
    param([string]$Path)
    $o = Read-JsonFile $Path
    if ($null -eq $o -or $o -isnot [Management.Automation.PSCustomObject]) { return $null }
    $r = [pscustomobject]@{ Clients = @{}; Credentials = ''; CredentialErrors = ''; Error = '' }
    if ($o.PSObject.Properties['clients']) {
        foreach ($c in @($o.clients)) {
            if ($null -eq $c) { continue }
            $hs = ''
            $hd = ''
            if ($c.PSObject.Properties['hook'] -and $c.hook) { $hs = [string]$c.hook.status; $hd = [string]$c.hook.detail }
            $r.Clients[[string]$c.client] = [pscustomobject]@{ Status = [string]$c.status; Detail = [string]$c.detail; HookStatus = $hs; HookDetail = $hd }
        }
    }
    if ($o.PSObject.Properties['credentials'] -and $o.credentials) {
        $r.Credentials = [string]$o.credentials.status
        if ($o.credentials.PSObject.Properties['files']) {
            $r.CredentialErrors = (@($o.credentials.files | Where-Object { $_ -and $_.status -eq 'failed' } |
                    ForEach-Object { "$($_.path): $($_.detail)" }) -join '; ')
        }
    }
    if ($o.PSObject.Properties['error'] -and $o.error) { $r.Error = [string]$o.error }
    return $r
}

# ---- per-client definitions ------------------------------------------------

function Get-ClientLabel {
    param([string]$Client)
    switch ($Client) {
        'cursor' { return 'Cursor' }
        'vscode' { return 'VS Code' }
        'vscode-insiders' { return 'VS Code Insiders' }
        'copilot' { return 'Copilot CLI' }
        'codex' { return 'Codex CLI' }
        'claude' { return 'Claude Code' }
        'antigravity' { return 'Antigravity' }
        'junie' { return 'Junie' }
        'windsurf' { return 'Windsurf' }
        'zed' { return 'Zed' }
        'cline' { return 'Cline' }
        'amazonq' { return 'Amazon Q' }
        'continue' { return 'Continue' }
        'roocode' { return 'Roo Code' }
        'claude-desktop' { return 'Claude Desktop' }
    }
    return ''
}

function Get-ClientFromDoctor {
    param([string]$Label)
    foreach ($c in $script:AllClients) { if ((Get-ClientLabel $c) -eq $Label) { return $c } }
    return ''
}

# Get-ClientDetectDir CLIENT USER: the directory whose presence means
# "installed". For the editors armis-cli detects itself this is the directory
# of the MCP config it writes, as armis-cli checks.
function Get-ClientDetectDir {
    param([string]$Client, $User)
    $h = $User.Home
    $ad = $User.AppData
    switch ($Client) {
        'cursor' { return (Join-PathPart @($h, '.cursor')) }
        'vscode' { return (Join-PathPart @($ad, 'Code', 'User')) }
        'vscode-insiders' { return (Join-PathPart @($ad, 'Code - Insiders', 'User')) }
        'copilot' { return (Join-PathPart @($h, '.copilot')) }
        'codex' { return (Join-PathPart @($h, '.codex')) }
        'claude' { return (Join-PathPart @($h, '.claude')) }
        'antigravity' { return (Join-PathPart @($h, '.gemini', 'config')) }
        'junie' { return (Join-PathPart @($h, '.junie', 'mcp')) }
        'windsurf' { return (Join-PathPart @($h, '.codeium', 'windsurf')) }
        'zed' { return (Join-PathPart @($ad, 'Zed')) }
        'cline' { return (Join-PathPart @($h, '.cline', 'data', 'settings')) }
        'amazonq' { return (Join-PathPart @($h, '.aws', 'amazonq')) }
        'continue' { return (Join-PathPart @($h, '.continue')) }
        'roocode' { return (Join-PathPart @($ad, 'Code', 'User', 'globalStorage', 'rooveterinaryinc.roo-cline', 'settings')) }
        'claude-desktop' { return (Join-PathPart @($ad, 'Claude')) }
    }
    return ''
}

function New-ClientFile {
    param([string]$Kind, [string]$Path, [string]$Top = '')
    return [pscustomobject]@{ Kind = $Kind; Path = $Path; Top = $Top }
}

# Get-ClientFile CLIENT USER: the files armis-cli edits for CLIENT. Kinds: json
# (parsed before and after), toml and yaml (backed up only). Top names the
# object holding servers.
function Get-ClientFile {
    param([string]$Client, $User)
    $h = $User.Home
    $ad = $User.AppData
    switch ($Client) {
        'cursor' { return @((New-ClientFile json (Join-PathPart @($h, '.cursor', 'mcp.json')) mcpServers), (New-ClientFile json (Join-PathPart @($h, '.cursor', 'hooks.json')))) }
        'vscode' { return @(New-ClientFile json (Join-PathPart @($ad, 'Code', 'User', 'mcp.json')) servers) }
        'vscode-insiders' { return @(New-ClientFile json (Join-PathPart @($ad, 'Code - Insiders', 'User', 'mcp.json')) servers) }
        'copilot' { return @((New-ClientFile json (Join-PathPart @($h, '.copilot', 'mcp-config.json')) mcpServers), (New-ClientFile json (Join-PathPart @($h, '.copilot', 'settings.json')))) }
        'codex' { return @((New-ClientFile toml (Join-PathPart @($h, '.codex', 'config.toml'))), (New-ClientFile json (Join-PathPart @($h, '.codex', 'hooks.json')))) }
        'claude' {
            return @((New-ClientFile json (Join-PathPart @($h, '.claude', 'settings.json'))),
                (New-ClientFile json (Join-PathPart @($h, '.claude', 'plugins', 'installed_plugins.json'))),
                (New-ClientFile json (Join-PathPart @($h, '.claude', 'plugins', 'known_marketplaces.json'))))
        }
        'antigravity' { return @(New-ClientFile json (Join-PathPart @($h, '.gemini', 'config', 'mcp_config.json')) mcpServers) }
        'junie' { return @(New-ClientFile json (Join-PathPart @($h, '.junie', 'mcp', 'mcp.json')) mcpServers) }
        'windsurf' { return @(New-ClientFile json (Join-PathPart @($h, '.codeium', 'windsurf', 'mcp_config.json')) mcpServers) }
        'zed' { return @(New-ClientFile json (Join-PathPart @($ad, 'Zed', 'settings.json')) context_servers) }
        'cline' {
            return @((New-ClientFile json (Join-PathPart @($h, '.cline', 'data', 'settings', 'cline_mcp_settings.json')) mcpServers),
                (New-ClientFile json (Join-PathPart @($ad, 'Code', 'User', 'globalStorage', 'saoudrizwan.claude-dev', 'hooks.json'))))
        }
        'amazonq' { return @(New-ClientFile json (Join-PathPart @($h, '.aws', 'amazonq', 'mcp.json')) mcpServers) }
        'continue' { return @(New-ClientFile yaml (Join-PathPart @($h, '.continue', 'config.yaml'))) }
        'roocode' { return @(New-ClientFile json (Join-PathPart @($ad, 'Code', 'User', 'globalStorage', 'rooveterinaryinc.roo-cline', 'settings', 'mcp_settings.json')) mcpServers) }
        'claude-desktop' { return @(New-ClientFile json (Join-PathPart @($ad, 'Claude', 'claude_desktop_config.json')) mcpServers) }
    }
    return @()
}

# Get-UserProcess USER: name and path of the processes in USER's session.
function Get-UserProcess {
    param($User)
    return @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $User.Session } |
            ForEach-Object { [pscustomobject]@{ Name = $_.ProcessName; Path = [string]$_.Path } })
}

function Test-ClientRunning {
    param([string]$Client, $User)
    $procs = @(Get-UserProcess $User)
    $match = {
        param([string]$Name, [string]$PathPattern = '', [string]$NotPattern = '')
        @($procs | Where-Object {
                $_.Name -ieq $Name -and (-not $PathPattern -or $_.Path -match $PathPattern) -and
                (-not $NotPattern -or $_.Path -notmatch $NotPattern)
            }).Count -gt 0
    }
    switch ($Client) {
        'cursor' { return (& $match 'Cursor') }
        { $_ -in @('vscode', 'cline', 'roocode', 'continue') } { return (& $match 'Code') }
        'vscode-insiders' { return (& $match 'Code - Insiders') }
        'windsurf' { return (& $match 'Windsurf') }
        'claude-desktop' { return (& $match 'Claude' '\\AnthropicClaude\\') }
        'antigravity' { return (& $match 'Antigravity') }
        'claude' { return (& $match 'claude' '' '\\AnthropicClaude\\') }
        'codex' { return (& $match 'codex') }
    }
    return $false
}

# ---- backups ---------------------------------------------------------------

# Backup-UserFile USER PATH LIST: copy PATH to PATH.armis-bak.<ts> once per run
# and note it in LIST. A PATH that does not exist yet is noted with Bak '-' so
# a failed install's leftover can be deleted.
function Backup-UserFile {
    param($User, [string]$Path, [System.Collections.Generic.List[object]]$List)
    if (-not (Test-Path -LiteralPath $Path)) {
        $List.Add([pscustomobject]@{ Orig = $Path; Bak = '-' })
        return $true
    }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $true }
    $bak = "$Path.armis-bak.$($script:RunTs)"
    if (-not (Test-Path -LiteralPath $bak)) {
        if ($script:DryRunMode) {
            Write-SetupLog "[dry-run] would back up $Path to $bak"
            return $true
        }
        if (-not (Invoke-UserOp $User 'copy' @($Path, $bak)).Ok) { return $false }
    }
    $List.Add([pscustomobject]@{ Orig = $Path; Bak = $bak })
    return $true
}

# Get-NormalizedHash PATH: checksum ignoring timestamps the installers refresh.
function Get-NormalizedHash {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return 'none' }
    $lines = @([IO.File]::ReadAllLines($Path) | Where-Object { $_ -notmatch '"installedAt"' -and $_ -notmatch '"lastUpdated"' })
    $sha = [Security.Cryptography.SHA256]::Create()
    $bytes = [Text.Encoding]::UTF8.GetBytes(($lines -join "`n"))
    return ([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant()
}

function Get-BackupOf {
    param([string]$Path, [System.Collections.Generic.List[object]]$List)
    $b = ''
    foreach ($e in $List) { if ($e.Orig -eq $Path) { $b = $e.Bak } }
    return $b
}

# Remove-UnchangedBackup USER LIST: delete backups whose original did not change.
function Remove-UnchangedBackup {
    param($User, [System.Collections.Generic.List[object]]$List)
    foreach ($e in $List) {
        if ($e.Bak -eq '-' -or -not (Test-Path -LiteralPath $e.Bak -PathType Leaf)) { continue }
        if ((Test-Path -LiteralPath $e.Orig -PathType Leaf) -and (Get-NormalizedHash $e.Orig) -eq (Get-NormalizedHash $e.Bak)) {
            $null = Invoke-UserOp $User 'remove' @($e.Bak)
        }
    }
}

# ---- credentials -----------------------------------------------------------

# Test-CredentialFileAccess PATH: why PATH may not hold credentials, or ''.
function Test-CredentialFileAccess {
    param([string]$Path)
    if (-not $script:OnWindows) { return '' }
    $acl = Get-Acl -LiteralPath $Path
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $allowed = @($me, 'S-1-5-18', 'S-1-5-32-544')
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($allowed -notcontains $owner) { return 'must be owned by the account running this script (or Administrators)' }
    foreach ($r in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ([string]$r.AccessControlType -ne 'Allow' -or $allowed -contains $r.IdentityReference.Value) { continue }
        if (($r.FileSystemRights -band [Security.AccessControl.FileSystemRights]::ReadData) -eq 0) { continue }
        $who = $r.IdentityReference.Value
        try { $who = $r.IdentityReference.Translate([Security.Principal.NTAccount]).Value } catch { Write-SetupVerbose "no name for $who" }
        return "is readable by $who; only the account running this script, SYSTEM and Administrators may read it"
    }
    return ''
}

function Read-Credential {
    $script:CredId = [string]$env:ARMIS_CLIENT_ID
    $script:CredSecret = [string]$env:ARMIS_CLIENT_SECRET
    Remove-Item Env:ARMIS_CLIENT_ID, Env:ARMIS_CLIENT_SECRET -ErrorAction SilentlyContinue
    $f = $script:Cfg.ARMIS_CREDENTIALS_FILE
    if ($f -and (-not $script:CredId -or -not $script:CredSecret)) {
        if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { Stop-Usage "ARMIS_CREDENTIALS_FILE not found: $f" }
        $problem = Test-CredentialFileAccess $f
        if ($problem) { Stop-Usage "credentials file $f $problem" }
        $id = ''
        $secret = ''
        foreach ($line in [IO.File]::ReadAllLines($f)) {
            if (-not $id -and $line.StartsWith('ARMIS_CLIENT_ID=')) { $id = $line.Substring(16) }
            if (-not $secret -and $line.StartsWith('ARMIS_CLIENT_SECRET=')) { $secret = $line.Substring(20) }
        }
        if (-not $script:CredId) { $script:CredId = $id }
        if (-not $script:CredSecret) { $script:CredSecret = $secret }
    }
    if (($script:CredId -or $script:CredSecret) -and (-not $script:CredId -or -not $script:CredSecret)) {
        Stop-Usage 'set both ARMIS_CLIENT_ID and ARMIS_CLIENT_SECRET (or neither)'
    }
    if (($script:CredId + $script:CredSecret) -match "[`r`n]") { Stop-Usage 'client credentials must not contain newlines' }
    $script:RedactSecret = $script:CredSecret
}

# Clear-AmbientCredential: for runs that must not authenticate with client
# credentials (sso, uninstall). Credentials in the environment would win over
# SSO in every armis-cli child.
function Clear-AmbientCredential {
    $script:RedactSecret = [string]$env:ARMIS_CLIENT_SECRET
    Remove-Item Env:ARMIS_CLIENT_ID, Env:ARMIS_CLIENT_SECRET -ErrorAction SilentlyContinue
}

# ---- users -----------------------------------------------------------------

function Get-CurrentUserInfo {
    $name = $env:USERNAME
    if (-not $name) { $name = $env:USER }
    $userHome = $env:USERPROFILE
    if (-not $userHome) { $userHome = $HOME }
    $appData = $env:APPDATA
    if (-not $appData) { $appData = Join-PathPart @($userHome, 'AppData', 'Roaming') }
    $local = $env:LOCALAPPDATA
    if (-not $local) { $local = Join-PathPart @($userHome, 'AppData', 'Local') }
    $sid = ''
    if ($script:OnWindows) { $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
    return [pscustomobject]@{
        Name = $name; Domain = [string]$env:USERDOMAIN; Home = $userHome; AppData = $appData; LocalAppData = $local
        Sid = $sid; Session = (Get-Process -Id $PID).SessionId; Current = $true
    }
}

# Get-SignedInUser: the owners of explorer.exe, one per account.
function Get-SignedInUser {
    $seen = @{}
    $out = @()
    foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" -ErrorAction SilentlyContinue)) {
        $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction SilentlyContinue
        if ($null -eq $o -or $o.ReturnValue -ne 0 -or -not $o.User) { continue }
        $key = "$($o.Domain)\$($o.User)".ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $out += [pscustomobject]@{ Name = [string]$o.User; Domain = [string]$o.Domain; Session = [int]$p.SessionId }
    }
    return $out
}

function Expand-UserVariable {
    param([string]$Value, $User)
    $v = $Value
    foreach ($pair in @(@('%USERPROFILE%', $User.Home), @('%APPDATA%', $User.AppData), @('%LOCALAPPDATA%', $User.LocalAppData))) {
        if ($pair[1]) { $v = [regex]::Replace($v, [regex]::Escape($pair[0]), $pair[1].Replace('$', '$$'), 'IgnoreCase') }
    }
    return [Environment]::ExpandEnvironmentVariables($v)
}

function Get-UserShellFolder {
    param([string]$Sid, $User, [string]$Name, [string]$Default)
    $key = [Microsoft.Win32.Registry]::Users.OpenSubKey("$Sid\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders")
    $v = $null
    if ($key) {
        $v = $key.GetValue($Name, $null, 'DoNotExpandEnvironmentNames')
        $key.Close()
    }
    if (-not $v) { return (Join-Path $User.Home $Default) }
    return (Expand-UserVariable $v $User)
}

# Complete-UserInfo USER: add the SID, profile and AppData paths of a signed-in user.
function Complete-UserInfo {
    param($User)
    try {
        $sid = (New-Object Security.Principal.NTAccount($User.Domain, $User.Name)).Translate([Security.Principal.SecurityIdentifier]).Value
    } catch {
        return $null
    }
    $prof = Get-ItemProperty -LiteralPath "Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid" -ErrorAction SilentlyContinue
    if ($null -eq $prof -or -not $prof.ProfileImagePath) { return $null }
    $u = [pscustomobject]@{
        Name = $User.Name; Domain = $User.Domain; Home = [Environment]::ExpandEnvironmentVariables($prof.ProfileImagePath)
        AppData = ''; LocalAppData = ''; Sid = $sid; Session = $User.Session; Current = $false
    }
    $u.AppData = Get-UserShellFolder $sid $u 'AppData' 'AppData\Roaming'
    $u.LocalAppData = Get-UserShellFolder $sid $u 'Local AppData' 'AppData\Local'
    return $u
}

function Resolve-TargetUser {
    $names = @(Split-List $script:Cfg.ARMIS_TARGET_USERS)
    $out = @()
    if (-not $script:IsSystem) {
        $me = Get-CurrentUserInfo
        if (-not $names.Count) { return @($me) }
        foreach ($n in $names) {
            if ($n -ieq $me.Name) { $out += $me; continue }
            Add-Result $n mcp-server installed fail
            Add-Result $n mcp-server action "only SYSTEM can configure another account; run this script as SYSTEM or as $n"
        }
        return $out
    }
    $signed = @(Get-SignedInUser)
    $picked = @()
    if (-not $names.Count) {
        $picked = $signed
    } else {
        foreach ($n in $names) {
            $m = @($signed | Where-Object { $_.Name -ieq $n })
            if ($m.Count) { $picked += $m[0]; continue }
            Add-Result $n mcp-server installed fail
            Add-Result $n mcp-server action "$n is not signed in; as SYSTEM only signed-in users can be configured. Re-run while $n is signed in"
        }
    }
    foreach ($s in $picked) {
        $u = Complete-UserInfo $s
        if ($null -eq $u -or -not (Test-Path -LiteralPath $u.Home -PathType Container)) {
            Add-Result $s.Name mcp-server installed fail
            Add-Result $s.Name mcp-server action "no profile directory for $($s.Name)"
            continue
        }
        $out += $u
    }
    return $out
}

# ---- the developer's PATH --------------------------------------------------

function Get-MachinePathEntry {
    if (-not $script:OnWindows) { return @(([string]$env:PATH) -split [regex]::Escape([string][IO.Path]::PathSeparator) | Where-Object { $_ }) }
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment')
    $raw = ''
    if ($key) { $raw = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames'); $key.Close() }
    return @($raw -split ';' | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) })
}

function Get-UserPathEntry {
    param($User)
    if (-not $script:OnWindows) { return @() }
    if ($User.Current) { $root = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment') }
    else { $root = [Microsoft.Win32.Registry]::Users.OpenSubKey("$($User.Sid)\Environment") }
    $raw = ''
    if ($root) { $raw = [string]$root.GetValue('Path', '', 'DoNotExpandEnvironmentNames'); $root.Close() }
    return @($raw -split ';' | Where-Object { $_ } | ForEach-Object { Expand-UserVariable $_ $User })
}

function Get-PrivatePythonDir { param($User) return (Join-PathPart @($User.Home, '.armis', 'python')) }

# Get-ChildPath USER: the PATH armis-cli commands run with for USER: what a new
# terminal of USER gets, after ARMIS_EXTRA_PATH and this script's Python, then armis-cli.
function Get-ChildPath {
    param($User)
    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($d in @($script:Cfg.ARMIS_EXTRA_PATH -split ';' | Where-Object { $_ })) { $parts.Add($d) }
    $py = Get-PrivatePythonDir $User
    if (Test-Path -LiteralPath (Join-Path $py $script:PythonMark)) { $parts.Add($py) }
    foreach ($d in @(Get-MachinePathEntry) + @(Get-UserPathEntry $User)) { if ($d) { $parts.Add($d) } }
    if ($script:CliDir) { $parts.Add($script:CliDir) }
    return ($parts -join [IO.Path]::PathSeparator)
}

# Find-OnPath DIRS NAME: the first NAME(.exe) in DIRS, as Go's exec.LookPath finds it.
function Find-OnPath {
    param([string[]]$Dirs, [string]$Name)
    $exts = @('')
    if ($script:OnWindows) { $exts = @('.exe', '.cmd', '.bat') }
    foreach ($d in $Dirs) {
        if (-not $d) { continue }
        foreach ($x in $exts) {
            $f = Join-Path $d "$Name$x"
            if (Test-Path -LiteralPath $f -PathType Leaf) { return $f }
        }
    }
    return ''
}

function Get-ChildPathDir { param($User) return @((Get-ChildPath $User) -split [regex]::Escape([string][IO.Path]::PathSeparator)) }

# ---- preflight --------------------------------------------------------------

function Invoke-Preflight {
    Write-SetupLog 'Preflight'
    $os = $script:OS
    if (-not $os.Windows) { Stop-Setup 3 'unsupported OS (this script is for Windows)' }
    if ($os.Build -lt 17763) { Stop-Setup 3 "Windows build $($os.Build) is not supported (Windows 10 1809 or later is required)" }
    Write-SetupLog ('{0} (build {1}) on {2}, PowerShell {3}' -f $os.Caption, $os.Build, $os.Arch, $PSVersionTable.PSVersion)

    if ($script:IsSystem -and @($script:Users | Where-Object { -not $_.Current }).Count) {
        try { Initialize-Native } catch { Stop-Setup 3 $_.Exception.Message }
    }

    # Uninstall downloads nothing and writes nothing new.
    if ($script:UninstallMode) { return }

    $target = $script:CliDir
    while ($target -and -not (Test-Path -LiteralPath $target -PathType Container)) { $target = Split-Path -Parent $target }
    if ($target) {
        $free = [int]((New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($target))).AvailableFreeSpace / 1MB)
        if ($free -lt 500) { Stop-Setup 3 "less than 500 MB free on the volume holding $($script:CliDir) ($free MB)" }
        if (-not $script:DryRunMode) {
            $probe = Join-Path $target ".armis-write-test.$PID"
            try {
                [IO.File]::WriteAllText($probe, '')
                Remove-Item -LiteralPath $probe -Force
            } catch {
                Stop-Setup 3 "$($script:CliDir) is not writable by this account"
            }
        }
    }

    Resolve-Proxy
    Import-CorporateCa
    Test-SetupHost
}

# ---- proxy and network -----------------------------------------------------

# ConvertTo-MaskedUrl URL: URL with any user:password@ replaced by ***@.
function ConvertTo-MaskedUrl { param([string]$Url) return ($Url -replace '://[^/@]*@', '://***@') }

function Get-UrlHost {
    param([string]$Url)
    try { return ([Uri]$Url).Host } catch { return '' }
}

# Get-SetupHost: the hosts this setup and the tools it installs connect to. A
# Required host that fails stops the run. The armis-cli download hosts are
# required only when armis-cli has to be downloaded. ByUser hosts are reached
# only by the tools running as each developer; this script downloads from the
# others itself.
function Get-SetupHost {
    $download = ($script:Cfg.ARMIS_CLI_VERSION -eq 'latest') -or -not (Test-CliVersion)
    $h = @(
        [pscustomobject]@{ Name = 'Armis API'; Url = (Get-ApiBase); Required = $true; ByUser = $true }
        [pscustomobject]@{ Name = 'GitHub releases'; Url = "https://github.com/$($script:Repo)/releases"; Required = $download; ByUser = $false }
        [pscustomobject]@{ Name = 'GitHub release downloads'; Url = 'https://release-assets.githubusercontent.com'; Required = $false; ByUser = $false }
    )
    if ($download -and -not $script:Cfg.ARMIS_INSTALLER_URL) {
        $h += [pscustomobject]@{ Name = 'GitHub raw files'; Url = 'https://raw.githubusercontent.com'; Required = $true; ByUser = $false }
    }
    $h += @(
        [pscustomobject]@{ Name = 'MCP server download'; Url = 'https://codeload.github.com'; Required = $false; ByUser = $true }
        [pscustomobject]@{ Name = 'Python packages'; Url = 'https://pypi.org/simple/'; Required = $false; ByUser = $true }
        [pscustomobject]@{ Name = 'Python package files'; Url = 'https://files.pythonhosted.org'; Required = $false; ByUser = $true }
        [pscustomobject]@{ Name = 'Scan uploads (S3)'; Url = 'https://s3.amazonaws.com'; Required = $false; ByUser = $true }
    )
    return $h
}

# Get-InternetSetting USER: USER's Windows proxy settings, or the machine's when
# Group Policy makes them per machine.
function Get-InternetSetting {
    param($User)
    $r = [pscustomobject]@{ ProxyEnable = 0; ProxyServer = ''; ProxyOverride = ''; AutoConfigURL = ''; AutoDetect = $false }
    if (-not $script:OnWindows) { return $r }
    $path = 'Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $root = $null
    $policy = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings")
    $perMachine = $false
    if ($policy) {
        $perMachine = ($policy.GetValue('ProxySettingsPerUser', 1) -eq 0)
        $policy.Close()
    }
    if ($perMachine) { $root = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($path) }
    elseif ($null -eq $User -or $User.Current) { $root = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($path) }
    else { $root = [Microsoft.Win32.Registry]::Users.OpenSubKey("$($User.Sid)\$path") }
    if ($null -eq $root) { return $r }
    $r.ProxyEnable = [int]$root.GetValue('ProxyEnable', 0)
    $r.ProxyServer = [string]$root.GetValue('ProxyServer', '')
    $r.ProxyOverride = [string]$root.GetValue('ProxyOverride', '')
    $r.AutoConfigURL = [string]$root.GetValue('AutoConfigURL', '')
    $conn = $root.OpenSubKey('Connections')
    if ($conn) {
        $blob = $conn.GetValue('DefaultConnectionSettings', $null)
        if ($blob -and $blob.Length -gt 8) { $r.AutoDetect = (($blob[8] -band 0x08) -ne 0) }
        $conn.Close()
    }
    $root.Close()
    return $r
}

# ConvertFrom-ProxyServer VALUE: the HTTPS proxy in a ProxyServer value
# ("host:port", or "http=host:port;https=host:port").
function ConvertFrom-ProxyServer {
    param([string]$Value)
    $v = $Value.Trim()
    if ($v -notmatch '=') { return $v }
    $byScheme = @{}
    foreach ($part in ($v -split ';')) {
        $kv = $part.Split('=', 2)
        if ($kv.Count -eq 2) { $byScheme[$kv[0].Trim().ToLowerInvariant()] = $kv[1].Trim() }
    }
    if ($byScheme['https']) { return $byScheme['https'] }
    if ($byScheme['http']) { return $byScheme['http'] }
    return ''
}

# ConvertFrom-ProxyOverride VALUE: the bypass list as NO_PROXY entries (*.corp
# becomes .corp; <local> and other wildcards cannot be expressed and are left out).
function ConvertFrom-ProxyOverride {
    param([string]$Value)
    $out = @()
    foreach ($e in ($Value -split '[;,\s]+')) {
        if (-not $e -or $e -eq '<local>') { continue }
        if ($e.StartsWith('*.')) { $e = $e.Substring(1) }
        if ($e -match '\*') { continue }
        $out += $e
    }
    return ($out -join ',')
}

# ConvertFrom-WinHttpProxy ANSWER: what WinHTTP returned, in PAC terms.
function ConvertFrom-WinHttpProxy {
    param([string]$Answer)
    if ($Answer -like 'error *' -or $Answer -eq 'DIRECT') { return $Answer }
    $entries = @($Answer -split '[;\s]+' | Where-Object { $_ })
    if (-not $entries.Count) { return 'DIRECT' }
    $out = foreach ($e in $entries) {
        $x = $e -replace '^(?i)https?=', ''
        if ($x -eq 'DIRECT') { 'DIRECT' }
        elseif ($x -match '^(?i)socks') { "SOCKS $x" }
        elseif ($x -match '^(?i)https://') { 'HTTPS ' + ($x -replace '^(?i)https://', '') }
        else { 'PROXY ' + ($x -replace '^(?i)http://', '') }
    }
    return (@($out) -join '; ')
}

# Get-PacAnswer PACURL HOSTS: what the PAC file at PACURL answers for each
# host, evaluated by Windows.
function Get-PacAnswer {
    param([string]$PacUrl, [string[]]$Hosts)
    Initialize-Native
    $out = [ordered]@{}
    foreach ($h in $Hosts) { $out[$h] = ConvertFrom-WinHttpProxy ([ArmisNative]::ProxyForUrl($PacUrl, "https://$h/")) }
    return $out
}

# Test-TcpPort HOST PORT MS: does a TCP connection to HOST:PORT open within MS?
function Test-TcpPort {
    param([string]$HostName, [int]$Port, [int]$TimeoutMs)
    $client = New-Object Net.Sockets.TcpClient
    try {
        $ar = $client.BeginConnect($HostName, $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs)) { return $false }
        $client.EndConnect($ar)
        return $true
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

# Test-ProxyReachable URL: whether the proxy at URL accepts a connection, asked
# once per host and port for the run.
function Test-ProxyReachable {
    param([string]$Url)
    $u = [Uri]$Url
    $key = "$($u.Host):$($u.Port)"
    if (-not $script:ProxyReach.ContainsKey($key)) {
        $script:ProxyReach[$key] = [bool](Test-TcpPort $u.Host $u.Port 3000)
        Write-SetupVerbose "proxy $key reachable: $($script:ProxyReach[$key])"
    }
    return $script:ProxyReach[$key]
}

# Get-PacChoice ANSWER: what to use for one FindProxyForURL answer: DIRECT, or
# the URL of the first reachable HTTP(S) proxy, whichever comes first. When no
# proxy listed can be reached, the first one, so the network check names the
# problem. SOCKS entries are skipped; '' when nothing else is listed.
function Get-PacChoice {
    param([string]$Answer)
    $fallback = ''
    foreach ($e in ($Answer -split ';')) {
        $e = $e.Trim()
        if ($e -eq 'DIRECT') { return 'DIRECT' }
        if ($e -match '^(PROXY|HTTP) (.+)$') { $url = "http://$($Matches[2].Trim())" }
        elseif ($e -match '^HTTPS (.+)$') { $url = "https://$($Matches[1].Trim())" }
        else { continue }
        if (Test-ProxyReachable $url) { return $url }
        if (-not $fallback) { $fallback = $url }
    }
    return $fallback
}

# Resolve-PacProxy PACURL: set ProxyUrl and ProxyNoProxy from the PAC file's
# answer for each setup host. armis-cli and the MCP server take one proxy: when
# the PAC file names several, the Armis API's is used for every host, and the
# network check shows which hosts it cannot reach. Stops the run when the
# answers cannot be turned into a proxy.
function Resolve-PacProxy {
    param([string]$PacUrl)
    $what = "the PAC file at $PacUrl"
    $hosts = @(Get-SetupHost | ForEach-Object { Get-UrlHost $_.Url } | Sort-Object -Unique)
    try { $answers = Get-PacAnswer -PacUrl $PacUrl -Hosts $hosts } catch { Stop-Setup 3 $_.Exception.Message }
    $proxies = @()
    $direct = @()
    $chosen = ''
    $apiHost = Get-UrlHost (Get-ApiBase)
    foreach ($h in $hosts) {
        $result = [string]$answers[$h]
        if ($result -like 'error *') {
            switch ($result.Substring(6)) {
                '12167' { $err = "could not download $PacUrl" }
                '12166' { $err = "$what could not be evaluated" }
                { $_ -in @('12005', '12006') } { $err = "unsupported PAC URL $PacUrl" }
                default { $err = "$what could not be evaluated (WinHTTP error $_)" }
            }
            Stop-Setup 3 "$err; set ARMIS_PROXY to the proxy to use (or none)"
        }
        $choice = Get-PacChoice $result
        if (-not $choice) { Stop-Setup 3 "$what answers '$result' for $h, which armis-cli cannot use; set ARMIS_PROXY to an HTTP proxy (or none)" }
        if ($choice -eq 'DIRECT') { $direct += $h }
        else {
            $proxies += $choice
            if ($h -eq $apiHost -or -not $chosen) { $chosen = $choice }
        }
        Write-SetupVerbose "PAC: $h -> $result (using $(ConvertTo-MaskedUrl $choice))"
    }
    $proxies = @($proxies | Sort-Object -Unique)
    if ($proxies.Count -gt 1) {
        Write-SetupWarning "$what sends the setup hosts through different proxies ($(@($proxies | ForEach-Object { ConvertTo-MaskedUrl $_ }) -join ',')); armis-cli and the MCP server take one, so $(ConvertTo-MaskedUrl $chosen) is used for all of them. Set ARMIS_PROXY to choose another"
        $proxies = @($chosen)
    }
    if ($proxies.Count -eq 1) {
        $script:ProxyUrl = $proxies[0]
        $script:ProxyNoProxy = ($direct -join ',')
    }
}

# Get-WinHttpDefaultProxy: the machine-wide WinHTTP proxy as @{ Proxy; Bypass },
# or $null when there is none.
function Get-WinHttpDefaultProxy {
    if (-not $script:OnWindows) { return $null }
    Initialize-Native
    $p = [ArmisNative]::DefaultWinHttpProxy()
    if (-not $p) { return $null }
    return @{ Proxy = $p[0]; Bypass = $p[1] }
}

# Use-WinHttpDefaultProxy: take the machine-wide WinHTTP proxy, the one Windows
# services use, when the user has no proxy of their own. Returns whether it did.
function Use-WinHttpDefaultProxy {
    $w = $null
    try { $w = Get-WinHttpDefaultProxy } catch { Write-SetupVerbose "WinHTTP proxy: $($_.Exception.Message)" }
    if (-not $w) { return $false }
    $p = ConvertFrom-ProxyServer $w.Proxy
    if (-not $p) { return $false }
    $script:ProxyUrl = $p
    $script:ProxySource = 'machine WinHTTP proxy'
    $script:ProxyNoProxy = ConvertFrom-ProxyOverride $w.Bypass
    return $true
}

function Get-DhcpPacUrl {
    if (-not $script:OnWindows) { return '' }
    Initialize-Native
    return [string][ArmisNative]::DhcpPacUrl()
}

# Get-DnsSearchDomain: the DNS search list, the primary DNS suffix and each
# connected adapter's suffix, in that order.
function Get-DnsSearchDomain {
    $out = @()
    foreach ($k in @('SOFTWARE\Policies\Microsoft\Windows NT\DNSClient', 'SYSTEM\CurrentControlSet\Services\Tcpip\Parameters')) {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($k)
        if (-not $key) { continue }
        $out += @(([string]$key.GetValue('SearchList', '')) -split '[,\s]+' | Where-Object { $_ })
        $key.Close()
    }
    $out += [string][Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().DomainName
    foreach ($n in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($n.OperationalStatus -eq 'Up') { $out += [string]$n.GetIPProperties().DnsSuffix }
    }
    return @($out | Where-Object { $_ })
}

# Get-WpadCandidate DHCPURL DOMAINS: the PAC URLs proxy auto-discovery tries:
# the DHCP answer, then wpad.<domain> for each domain and its parents. It stops
# at the organisation's domain: never wpad.<tld>, nor a ccTLD's shared level
# such as ac.il or co.uk, which anyone can register under.
function Get-WpadCandidate {
    param([string]$DhcpUrl, [string[]]$Domains)
    $out = New-Object System.Collections.Generic.List[string]
    if ($DhcpUrl -match '^https?://') { $out.Add($DhcpUrl) }
    foreach ($dom in $Domains) {
        $d = $dom.Trim().TrimEnd('.').ToLowerInvariant()
        if ($d -match '(^|\.)(arpa|local)$') { continue }
        while ($d.Contains('.')) {
            $url = "http://wpad.$d/wpad.dat"
            if (-not $out.Contains($url)) { $out.Add($url) }
            $d = $d.Substring($d.IndexOf('.') + 1)
            if (-not $d.Contains('.') -or $d -match '^(ac|co|com|edu|gov|net|org|or|ne|go)\.[a-z]{2}$') { break }
        }
    }
    return @($out)
}

# Find-WpadPacUrl: the first auto-discovery URL that serves a PAC file, or ''.
function Find-WpadPacUrl {
    $dhcp = ''
    try { $dhcp = Get-DhcpPacUrl } catch { Write-SetupVerbose "WPAD: no DHCP answer ($($_.Exception.Message))" }
    $file = Join-Path $script:Work 'wpad.pac'
    foreach ($url in @(Get-WpadCandidate $dhcp @(Get-DnsSearchDomain))) {
        Write-SetupVerbose "WPAD: trying $url"
        if (Invoke-Download $url $file 5) { continue }
        if ((Get-Item -LiteralPath $file).Length -le 1MB -and [IO.File]::ReadAllText($file) -match 'FindProxyForURL') { return $url }
    }
    return ''
}

# Resolve-Proxy: decide the proxy (explicit, environment, or the Windows
# settings) and export it so this run and the armis-cli commands it starts use it.
function Resolve-Proxy {
    $cfgProxy = $script:Cfg.ARMIS_PROXY
    if ($cfgProxy -eq 'none') {
        foreach ($n in @('HTTPS_PROXY', 'HTTP_PROXY', 'ALL_PROXY')) { Remove-Item "Env:$n" -ErrorAction SilentlyContinue }
        $script:ProxySource = 'none'
    } elseif ($cfgProxy) {
        $script:ProxyUrl = $cfgProxy
        $script:ProxySource = 'ARMIS_PROXY'
        $script:ProxyNoProxy = [string]$env:NO_PROXY
    } elseif ($env:HTTPS_PROXY) {
        $script:ProxyUrl = $env:HTTPS_PROXY
        $script:ProxySource = 'HTTPS_PROXY'
        $script:ProxyNoProxy = [string]$env:NO_PROXY
    } elseif ($env:HTTP_PROXY) {
        Write-SetupWarning "only HTTP_PROXY is set, so HTTPS would bypass the proxy; using $(ConvertTo-MaskedUrl $env:HTTP_PROXY) for HTTPS too. Set HTTPS_PROXY or ARMIS_PROXY to choose the HTTPS proxy"
        $script:ProxyUrl = $env:HTTP_PROXY
        $script:ProxySource = 'HTTP_PROXY'
        $script:ProxyNoProxy = [string]$env:NO_PROXY
    } else {
        # As SYSTEM several users can be signed in; a session without a proxy
        # (an admin's, say) must not hide the developer's.
        $from = $null
        if (@($script:Users).Count) { $from = @($script:Users)[0] }
        $s = Get-InternetSetting $from
        foreach ($u in @($script:Users | Select-Object -Skip 1)) {
            if ($s.AutoConfigURL -or ($s.ProxyEnable -eq 1 -and $s.ProxyServer)) { break }
            $t = Get-InternetSetting $u
            if ($t.AutoConfigURL -or ($t.ProxyEnable -eq 1 -and $t.ProxyServer)) {
                $s = $t
                Write-SetupLog "proxy settings read from $($u.Name)"
            }
        }
        if ($s.AutoConfigURL) {
            Resolve-PacProxy $s.AutoConfigURL
            $script:ProxySource = "PAC file $($s.AutoConfigURL)"
            Skip-SystemProxyWhenDirect
        } elseif ($s.ProxyEnable -eq 1 -and $s.ProxyServer) {
            $p = ConvertFrom-ProxyServer $s.ProxyServer
            if ($p) {
                $script:ProxyUrl = $p
                $script:ProxySource = 'Windows proxy settings'
                $script:ProxyNoProxy = ConvertFrom-ProxyOverride $s.ProxyOverride
            }
        } elseif ($s.AutoDetect) {
            $pac = Find-WpadPacUrl
            if ($pac) {
                Resolve-PacProxy $pac
                $script:ProxySource = "WPAD $pac"
                Skip-SystemProxyWhenDirect
            } elseif (-not (Use-WinHttpDefaultProxy)) {
                Write-SetupWarning 'Windows proxy auto-discovery (WPAD) is on, but no PAC file was found through DHCP or wpad.<domain>; set ARMIS_PROXY if the network needs a proxy'
            }
        } else {
            $null = Use-WinHttpDefaultProxy
        }
    }
    if (-not $script:ProxyUrl) {
        Write-SetupLog 'proxy: none (direct connection)'
        return
    }
    if ($script:ProxyUrl -notmatch '://') { $script:ProxyUrl = "http://$($script:ProxyUrl)" }
    if ($script:ProxyUrl -notmatch '^https?://([^/@\s]+@)?[A-Za-z0-9.-]+(:[0-9]{1,5})?/?$') {
        Stop-Setup 3 "the proxy '$(ConvertTo-MaskedUrl $script:ProxyUrl)' from $($script:ProxySource) is not an http(s)://host:port URL"
    }
    $script:ProxyUrl = $script:ProxyUrl.TrimEnd('/')
    $np = @($script:ProxyNoProxy -split ',' | Where-Object { $_ })
    $np += @(Split-PathList $script:Cfg.ARMIS_NO_PROXY)
    if ($np -notcontains 'localhost') { $np += @('localhost', '127.0.0.1') }
    $script:ProxyNoProxy = $np -join ','
    $env:HTTPS_PROXY = $script:ProxyUrl
    $env:HTTP_PROXY = $script:ProxyUrl
    $env:NO_PROXY = $script:ProxyNoProxy
    Write-SetupLog "proxy: $(ConvertTo-MaskedUrl $script:ProxyUrl) from $($script:ProxySource) (NO_PROXY=$($script:ProxyNoProxy))"
}

# Skip-SystemProxyWhenDirect: armis-cli reads the PAC file itself and takes
# only its first proxy, so an answer of 'PROXY down:9; DIRECT' that resolved to
# DIRECT here must turn its own lookup off.
function Skip-SystemProxyWhenDirect {
    if ($script:ProxyUrl) { return }
    $env:ARMIS_NO_SYSTEM_PROXY = '1'
    Write-SetupVerbose "$($script:ProxySource) answers DIRECT for the setup hosts; armis-cli runs with ARMIS_NO_SYSTEM_PROXY=1"
}

# Test-NoProxyMatch HOST: does HOST bypass the proxy (Go's NO_PROXY rules)?
function Test-NoProxyMatch {
    param([string]$HostName)
    foreach ($e in @($script:ProxyNoProxy -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
        if ($e -eq '*') { return $true }
        $d = $e.TrimStart('.')
        if ($HostName -ieq $d -or $HostName.EndsWith(".$d", [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Get-WebProxy {
    param([string]$Url)
    if (-not $script:ProxyUrl -or (Test-NoProxyMatch (Get-UrlHost $Url))) { return $null }
    $u = [Uri]$script:ProxyUrl
    $p = New-Object Net.WebProxy("$($u.Scheme)://$($u.Host):$($u.Port)")
    if ($u.UserInfo) {
        $kv = $u.UserInfo.Split(':', 2)
        $pw = ''
        if ($kv.Count -gt 1) { $pw = [Uri]::UnescapeDataString($kv[1]) }
        $p.Credentials = New-Object Net.NetworkCredential([Uri]::UnescapeDataString($kv[0]), $pw)
    }
    return $p
}

function Get-InnerMessage {
    param([Exception]$Exception)
    $e = $Exception
    while ($e.InnerException) { $e = $e.InnerException }
    return $e.Message
}

# Invoke-Download URL OUTFILE: '' when URL was saved to OUTFILE, else why not.
function Invoke-Download {
    param([string]$Url, [string]$OutFile, [int]$TimeoutSec = 60)
    try {
        $req = [Net.WebRequest]::Create($Url)
        $req.Proxy = Get-WebProxy $Url
        $req.Timeout = $TimeoutSec * 1000
        $req.ReadWriteTimeout = $TimeoutSec * 1000
        $req.UserAgent = "armis-enterprise-setup/$($script:ScriptVersion)"
        $resp = $req.GetResponse()
        try {
            $in = $resp.GetResponseStream()
            $out = [IO.File]::Create($OutFile)
            try { $in.CopyTo($out) } finally { $out.Close(); $in.Close() }
        } finally {
            $resp.Close()
        }
        return ''
    } catch {
        return (Get-InnerMessage $_.Exception)
    }
}

# Get-RedirectTarget URL: where URL redirects to, or ''.
function Get-RedirectTarget {
    param([string]$Url)
    try {
        $req = [Net.WebRequest]::Create($Url)
        $req.Proxy = Get-WebProxy $Url
        $req.Method = 'HEAD'
        $req.Timeout = 30000
        $req.UserAgent = "armis-enterprise-setup/$($script:ScriptVersion)"
        $resp = $req.GetResponse()
        $target = $resp.ResponseUri.AbsoluteUri
        $resp.Close()
        return $target
    } catch {
        return ''
    }
}

function Read-HttpHead {
    param([IO.Stream]$Stream)
    $buf = New-Object Collections.Generic.List[byte]
    while ($buf.Count -lt 16384) {
        $b = $Stream.ReadByte()
        if ($b -lt 0) { break }
        $buf.Add([byte]$b)
        $n = $buf.Count
        if ($n -ge 4 -and $buf[$n - 4] -eq 13 -and $buf[$n - 3] -eq 10 -and $buf[$n - 2] -eq 13 -and $buf[$n - 1] -eq 10) { break }
    }
    $text = [Text.Encoding]::ASCII.GetString($buf.ToArray())
    $lines = $text -split "`r`n"
    if ($lines[0] -notmatch '^HTTP/\d(\.\d)? (\d{3})') { return $null }
    $head = [pscustomobject]@{ Code = [int]$Matches[2]; Headers = @{}; AuthSchemes = @() }
    foreach ($l in ($lines | Select-Object -Skip 1)) {
        $i = $l.IndexOf(':')
        if ($i -le 0) { continue }
        $name = $l.Substring(0, $i).Trim().ToLowerInvariant()
        $value = $l.Substring($i + 1).Trim()
        $head.Headers[$name] = $value
        if ($name -eq 'proxy-authenticate' -and $value) { $head.AuthSchemes += ($value -split '\s+')[0] }
    }
    return $head
}

function Test-TimeoutError {
    param([Exception]$Exception)
    $e = $Exception
    while ($e) {
        if ($e -is [Net.Sockets.SocketException] -and $e.SocketErrorCode -eq 'TimedOut') { return $true }
        if ($e -is [TimeoutException] -or $e.Message -match 'timed out|did not properly respond') { return $true }
        $e = $e.InnerException
    }
    return $false
}

function Get-CommonName {
    param([string]$DistinguishedName)
    if ($DistinguishedName -match '(?:^|,\s*)CN=("[^"]*"|[^,]*)') { return $Matches[1].Trim('"') }
    return $DistinguishedName
}

# Invoke-HostProbe URL: reach URL the way armis-cli does (through the proxy in
# use, trusting the Windows certificate store) and say how far it got. Stage is
# ok, dns, proxy-dns, timeout, refused, connect (the proxy answered CONNECT
# with ConnectCode), tls-timeout, tls-error, tls-untrusted or error.
function Invoke-HostProbe {
    param([string]$Url)
    $r = [pscustomobject]@{ Stage = ''; Code = 0; ConnectCode = 0; ProxyAuth = ''; ContentType = ''; Issuer = ''; Root = ''; Error = '' }
    $u = [Uri]$Url
    $target = $u.Host
    $port = $u.Port
    $proxy = $null
    if ($script:ProxyUrl -and -not (Test-NoProxyMatch $u.Host)) {
        $proxy = [Uri]$script:ProxyUrl
        $target = $proxy.Host
        $port = $proxy.Port
    }
    $client = New-Object Net.Sockets.TcpClient
    try {
        try {
            $null = [Net.Dns]::GetHostAddresses($target)
        } catch {
            if ($proxy) { $r.Stage = 'proxy-dns' } else { $r.Stage = 'dns' }
            $r.Error = Get-InnerMessage $_.Exception
            return $r
        }
        $ar = $client.BeginConnect($target, $port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne(10000)) { $r.Stage = 'timeout'; return $r }
        try {
            $client.EndConnect($ar)
        } catch {
            $r.Stage = 'refused'
            $r.Error = Get-InnerMessage $_.Exception
            return $r
        }
        $stream = $client.GetStream()
        $stream.ReadTimeout = 10000
        $stream.WriteTimeout = 10000
        $io = [IO.Stream]$stream
        if ($proxy) {
            if ($proxy.Scheme -eq 'https') {
                $tunnel = New-Object Net.Security.SslStream($stream, $false)
                $tunnel.AuthenticateAsClient($proxy.Host)
                $io = $tunnel
            }
            $req = "CONNECT $($u.Host):$($u.Port) HTTP/1.1`r`nHost: $($u.Host):$($u.Port)`r`n"
            if ($proxy.UserInfo) {
                $cred = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([Uri]::UnescapeDataString($proxy.UserInfo)))
                $req += "Proxy-Authorization: Basic $cred`r`n"
            }
            $bytes = [Text.Encoding]::ASCII.GetBytes("$req`r`n")
            $io.Write($bytes, 0, $bytes.Length)
            $head = Read-HttpHead $io
            if ($null -eq $head) { $r.Stage = 'connect'; $r.Error = 'the proxy closed the connection'; return $r }
            $r.ConnectCode = $head.Code
            $r.ProxyAuth = (@($head.AuthSchemes | Sort-Object -Unique) -join ',')
            if ($head.Code -ne 200) { $r.Stage = 'connect'; return $r }
        }
        $state = @{ Issuer = ''; Errors = 'None'; Root = '' }
        $callback = {
            param($source, $cert, $chain, $errors)
            $null = $source
            $state.Issuer = $cert.Issuer
            $state.Errors = [string]$errors
            if ($chain -and $chain.ChainElements.Count) {
                $state.Root = [Convert]::ToBase64String($chain.ChainElements[$chain.ChainElements.Count - 1].Certificate.RawData)
            }
            return $true
        }.GetNewClosure()
        $ssl = New-Object Net.Security.SslStream($io, $false, [Net.Security.RemoteCertificateValidationCallback]$callback)
        $protocols = [Security.Authentication.SslProtocols]::None
        if ($PSVersionTable.PSVersion.Major -lt 6) { $protocols = [Security.Authentication.SslProtocols]::Tls12 }
        try {
            $ssl.AuthenticateAsClient($u.Host, $null, $protocols, $false)
        } catch {
            if (Test-TimeoutError $_.Exception) { $r.Stage = 'tls-timeout' } else { $r.Stage = 'tls-error' }
            $r.Error = Get-InnerMessage $_.Exception
            return $r
        }
        $r.Issuer = Get-CommonName $state.Issuer
        $r.Root = $state.Root
        if ($state.Errors -ne 'None') { $r.Stage = 'tls-untrusted'; $r.Error = $state.Errors; return $r }
        $path = $u.PathAndQuery
        $get = [Text.Encoding]::ASCII.GetBytes("GET $path HTTP/1.1`r`nHost: $($u.Host)`r`nUser-Agent: armis-enterprise-setup/$($script:ScriptVersion)`r`nConnection: close`r`n`r`n")
        $ssl.Write($get, 0, $get.Length)
        $head = Read-HttpHead $ssl
        if ($null -eq $head) { $r.Stage = 'error'; $r.Error = 'no HTTP answer'; return $r }
        $r.Code = $head.Code
        if ($head.Headers.ContainsKey('content-type')) { $r.ContentType = $head.Headers['content-type'] }
        $r.Stage = 'ok'
    } catch {
        if (Test-TimeoutError $_.Exception) { $r.Stage = 'timeout' } else { $r.Stage = 'error' }
        $r.Error = Get-InnerMessage $_.Exception
    } finally {
        $client.Close()
    }
    return $r
}

# Get-ProxySigninProblem NAME HOST SCHEMES: what to do about a 407, by the
# sign-in schemes the proxy offers. armis-cli, pip and the MCP server can send
# Basic credentials from the proxy URL only.
function Get-ProxySigninProblem {
    param([string]$Name, [string]$HostName, [string]$Schemes)
    if ($script:ProxyUrl -match '^[a-z]+://[^/]*@') {
        return "the proxy rejected the user name and password in the proxy URL (HTTP 407) for $Name; check them, or ask IT to allow $HostName without proxy sign-in"
    }
    if (@($Schemes -split ',') -contains 'Basic') {
        return "the proxy asks for a user name and password (HTTP 407, Basic) for $Name. Set ARMIS_PROXY=http://USER:PASSWORD@<proxy>:<port> (a service account: it is saved in each developer's %USERPROFILE%\.armis\network.env, readable only by them and administrators), or ask IT to allow $HostName without proxy sign-in"
    }
    $names = 'no scheme named'
    if ($Schemes) { $names = ($Schemes -replace 'Negotiate', 'Negotiate (Kerberos)') -replace ',', ' or ' }
    return "the proxy asks for a sign-in (HTTP 407: $names) for $Name, which armis-cli and the MCP server cannot answer. Ask IT to allow $HostName without proxy sign-in, or run Px (pip install px-proxy), which signs in to the proxy with the developer's Windows login, and set ARMIS_PROXY to it"
}

# Get-HostDiagnosis NAME URL PROBE: '' when PROBE reached URL, else a
# one-line explanation.
function Get-HostDiagnosis {
    param([string]$Name, [string]$Url, $Probe)
    $h = Get-UrlHost $Url
    $via = ''
    $proxied = ($script:ProxyUrl -and -not (Test-NoProxyMatch $h))
    $masked = ConvertTo-MaskedUrl $script:ProxyUrl
    if ($proxied) { $via = " through the proxy $masked" }
    if ($Probe.ConnectCode -eq 407 -or $Probe.Code -eq 407) { return (Get-ProxySigninProblem $Name $h $Probe.ProxyAuth) }
    switch ($Probe.Stage) {
        'ok' {
            if ($Probe.Code -eq 403 -and $Probe.ContentType -like 'text/html*') {
                return "$Name answered HTTP 403 with a web page$via, which usually means a proxy or firewall blocks $h; ask IT to allow it"
            }
            return ''
        }
        'tls-untrusted' {
            $issuer = $Probe.Issuer
            if (-not $issuer) { $issuer = 'unknown' }
            return "the TLS certificate for $h is issued by `"$issuer`", which this PC does not trust$via. If that is your TLS-inspecting proxy, ask IT to deploy its CA to the Windows certificate store (Local Computer, Trusted Root Certification Authorities)"
        }
        'tls-error' { return "the TLS handshake with $h failed$via ($($Probe.Error)); a TLS-inspecting proxy or firewall may be interfering. Ask IT to allow $h" }
        'tls-timeout' { return "the TLS handshake with $h timed out$via; a TLS-inspecting proxy or firewall may be holding it. Ask IT to allow $h" }
        'proxy-dns' { return "cannot resolve the proxy host in $masked; check ARMIS_PROXY or the Windows proxy settings" }
        'dns' { return "cannot resolve $h (DNS)" }
        'refused' {
            if ($proxied) { return "cannot connect to the proxy $masked`: refused or no route; check ARMIS_PROXY or the Windows proxy settings" }
            return "cannot connect to $($h): refused or no route; a firewall may block it"
        }
        'timeout' {
            if ($proxied) { return "connecting to the proxy $masked timed out; check ARMIS_PROXY or the Windows proxy settings" }
            return "connecting to $h timed out; a firewall may be dropping the connection"
        }
        'connect' {
            $code = $Probe.ConnectCode
            if (-not $code) { $code = '?' }
            return "the proxy refused the connection to $h (HTTP $code); ask IT to allow it"
        }
    }
    return "cannot reach $Url$via ($($Probe.Error))"
}

# Test-SetupHost: test every setup host the way the installed tools will reach
# it. Failures are reported per host; a required host that fails stops the run.
function Test-SetupHost {
    $stop = @()
    foreach ($h in @(Get-SetupHost)) {
        $probe = Invoke-HostProbe $h.Url
        Add-SeenRoot $probe
        $problem = Get-HostDiagnosis $h.Name $h.Url $probe
        if ($probe.Stage -eq 'tls-untrusted') { $problem = Get-UserTrustDiagnosis $h $probe $problem }
        if (-not $problem) {
            Write-SetupVerbose "reachable: $($h.Url)"
            continue
        }
        Write-SetupWarning $problem
        if ($h.Required) {
            Add-Result '-' "network: $($h.Name)" installed fail
            $stop += $h.Name
        } else {
            Add-Result '-' "network: $($h.Name)" installed warn
        }
        Add-Result '-' "network: $($h.Name)" action $problem
    }
    if ($stop.Count) {
        $s = $stop -join ', '
        if ($stop -contains 'GitHub raw files') { $s += ' (ARMIS_INSTALLER_URL can point to an internal copy of the installer)' }
        Stop-Setup 3 "cannot continue without $s; see the network rows"
    }
}

# Test-UserTrust USER URL: does URL's TLS certificate chain to a root USER
# trusts? As SYSTEM, Invoke-HostProbe trusts only the machine's roots.
function Test-UserTrust {
    param($User, [string]$Url)
    $r = Invoke-UserOp $User 'host-probe' @($Url, $script:ProxyUrl, $script:ProxyNoProxy)
    $stage = 'not checked'
    if ($r.Ok) {
        try { $stage = [string]($r.Output | ConvertFrom-Json).Stage } catch { $stage = 'unreadable' }
    }
    Write-SetupVerbose "[$($User.Name)] TLS check of ${Url}: $stage"
    return ($stage -eq 'ok')
}

# Get-UserTrustDiagnosis HOST PROBE PROBLEM: PROBLEM, the diagnosis of a
# certificate SYSTEM does not trust, rechecked for the signed-in developers.
# '' when every one of them trusts it and only their tools use HOST.
function Get-UserTrustDiagnosis {
    param($HostInfo, $Probe, [string]$Problem)
    $users = @($script:Users | Where-Object { -not $_.Current })
    if (-not $script:IsSystem -or -not $users.Count) { return $Problem }
    $untrusting = @($users | Where-Object { -not (Test-UserTrust $_ $HostInfo.Url) } | ForEach-Object { $_.Name })
    $h = Get-UrlHost $HostInfo.Url
    $issuer = $Probe.Issuer
    if (-not $issuer) { $issuer = 'unknown' }
    if (-not $untrusting.Count) {
        if ($HostInfo.ByUser) {
            Write-SetupVerbose "the certificate for $h is trusted through the signed-in users' certificate stores"
            return ''
        }
        return "the TLS certificate for $h is issued by `"$issuer`", which the signed-in users trust but this PC (SYSTEM) does not, and this script downloads from $h as SYSTEM. Ask IT to deploy that CA to Local Computer, Trusted Root Certification Authorities, not only to users"
    }
    if ($untrusting.Count -lt $users.Count) { return "$Problem (not trusted for $($untrusting -join ', '))" }
    return $Problem
}

# Write-NetworkEnv USER: save the proxy in %USERPROFILE%\.armis\network.env.
# A run that finds no proxy keeps a file this script wrote earlier: off the
# office network a PAC file answers DIRECT, and the saved proxy is needed again
# back in the office. Only ARMIS_PROXY=none removes it.
function Write-NetworkEnv {
    param($User)
    $f = Join-PathPart @($User.Home, '.armis', 'network.env')
    if (-not $script:ProxyUrl) {
        if (-not (Test-ManagedNetworkEnv $f)) { return }
        if ($script:Cfg.ARMIS_PROXY -eq 'none') {
            if ($script:DryRunMode) { Write-SetupLog "[dry-run] would remove $f"; return }
            if ((Invoke-UserOp $User 'remove' @($f)).Ok) { Write-SetupLog "[$($User.Name)] removed $f (ARMIS_PROXY=none)" }
            return
        }
        Write-SetupLog "[$($User.Name)] kept $f`: no proxy found on this network; set ARMIS_PROXY=none to remove it"
        Add-Result $User.Name network-env installed ok
        return
    }
    $content = (@(
            $script:NetworkEnvMark
            "# Proxy for armis-cli and the Armis MCP server, from $($script:ProxySource)."
            '# They use it only while it can be reached, and connect directly otherwise.'
            "HTTPS_PROXY=$($script:ProxyUrl)"
            "HTTP_PROXY=$($script:ProxyUrl)"
            "NO_PROXY=$($script:ProxyNoProxy)"
        ) -join "`n") + "`n"
    if ($script:DryRunMode) {
        Write-SetupLog "[dry-run] would write $f (HTTPS_PROXY=$(ConvertTo-MaskedUrl $script:ProxyUrl))"
        return
    }
    if ((Invoke-UserOp $User 'write-private' @($f, $content)).Ok) {
        Add-Result $User.Name network-env installed ok
    } else {
        Add-Result $User.Name network-env installed warn
        Add-Result $User.Name network-env action "could not write $f; armis-cli and the MCP server will not use the proxy"
    }
}

function Test-ManagedNetworkEnv {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    return (@([IO.File]::ReadAllLines($Path) | Where-Object { $_ -eq $script:NetworkEnvMark }).Count -gt 0)
}

function Remove-NetworkEnv {
    param($User)
    $f = Join-PathPart @($User.Home, '.armis', 'network.env')
    if (-not (Test-ManagedNetworkEnv $f)) { return }
    if ($script:DryRunMode) { Write-SetupLog "[dry-run] would remove $f"; return }
    $null = Invoke-UserOp $User 'remove' @($f)
}

# ---- armis-cli --------------------------------------------------------------

# Get-FirstVersion TEXT: the first x.y.z in TEXT, without a leading v.
function Get-FirstVersion {
    param([string]$Text)
    foreach ($w in ($Text -split '\s+')) {
        if ($w -match '^v?[0-9]+\.[0-9]+\.[0-9]+') { return ($w -replace '^v', '') }
    }
    return ''
}

# Get-InstalledCliVersion: what CliBin reports; "unknown" for a build without a
# version (dev); empty when there is no binary.
function Get-InstalledCliVersion {
    if (-not (Test-Path -LiteralPath $script:CliBin -PathType Leaf)) { return '' }
    Invoke-AsUser -User $null -File $script:CliBin -Arguments @('--version') -Env @{ ARMIS_NO_UPDATE_CHECK = '1' } -TimeoutSec 60
    $v = Get-FirstVersion (Get-FileText $script:LastOut)
    if (-not $v) { return 'unknown' }
    return $v
}

function Test-CliVersion { return ((Get-InstalledCliVersion) -eq $script:Cfg.ARMIS_CLI_VERSION) }

# Resolve-LatestVersion: the version of the latest release, from the redirect
# of github.com/REPO/releases/latest, so "latest" installs a released tag's installer.
function Resolve-LatestVersion {
    $url = Get-RedirectTarget "https://github.com/$($script:Repo)/releases/latest"
    if ($url -notmatch '/releases/tag/v?([^/]+)$') { return '' }
    $tag = $Matches[1]
    if (-not (Test-ValidVersion $tag)) { return '' }
    return $tag
}

function Test-Cosign { return [bool](Get-Command cosign -ErrorAction SilentlyContinue) }

function Stop-CliInstall {
    param([int]$Code, [string]$Action)
    Add-Result '-' armis-cli installed fail
    if ($Action) { Add-Result '-' armis-cli action $Action }
    $script:ForcedExit = $Code
    Complete-Setup
}

function Install-Cli {
    Write-SetupLog 'armis-cli'
    if ($script:Cfg.ARMIS_CLI_VERSION -eq 'latest') {
        $latest = Resolve-LatestVersion
        if (-not $latest) {
            Stop-CliInstall 2 "could not resolve the latest release from https://github.com/$($script:Repo)/releases/latest; set ARMIS_CLI_VERSION"
        }
        if (Test-VersionLess $latest $script:MinCliVersion) {
            Stop-CliInstall 2 "the latest release $latest is older than $($script:MinCliVersion), which this script needs"
        }
        Write-SetupLog "latest armis-cli release is $latest"
        $script:Cfg.ARMIS_CLI_VERSION = $latest
    }
    $ver = $script:Cfg.ARMIS_CLI_VERSION

    $have = Get-InstalledCliVersion
    if ($have -eq $ver) {
        Write-SetupLog "armis-cli $ver already installed at $($script:CliBin)"
        Add-Result '-' armis-cli detected yes
        Add-Result '-' armis-cli installed ok
        Add-Result '-' armis-cli verified ok
        return
    }
    if ($have) {
        Add-Result '-' armis-cli detected yes
        $plan = "replace armis-cli $have at $($script:CliBin) with $ver"
    } else {
        Add-Result '-' armis-cli detected no
        $plan = "install armis-cli $ver to $($script:CliDir)"
    }

    $installerUrl = $script:Cfg.ARMIS_INSTALLER_URL
    if (-not $installerUrl) { $installerUrl = "https://raw.githubusercontent.com/$($script:Repo)/v$ver/scripts/install.ps1" }

    if ($script:DryRunMode) {
        Write-SetupLog "[dry-run] would download $installerUrl and $plan"
        Add-Result '-' armis-cli installed skip
        Add-Result '-' armis-cli action "dry-run: would $plan"
        return
    }

    if ($script:OS.Arch -eq 'ARM64') { Stop-CliInstall 2 'armis-cli is not released for Windows on Arm (ARM64)' }
    if ($script:Cfg.ARMIS_REQUIRE_COSIGN -eq '1' -and -not (Test-Cosign)) {
        Stop-CliInstall 3 'ARMIS_REQUIRE_COSIGN=1 but cosign is not installed'
    }

    try {
        New-Item -ItemType Directory -Path $script:CliDir -Force -ErrorAction Stop | Out-Null
    } catch {
        Stop-CliInstall 2 "could not create $($script:CliDir)"
    }
    $installer = Join-Path $script:Work 'install.ps1'
    $err = Invoke-Download $installerUrl $installer 60
    if ($err) {
        Write-SetupWarning $err
        Stop-CliInstall 2 "could not download the installer from $installerUrl"
    }
    if ($script:Cfg.ARMIS_INSTALLER_SHA256) {
        $got = (Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($got -ne $script:Cfg.ARMIS_INSTALLER_SHA256) {
            Stop-CliInstall 3 "the installer from $installerUrl has SHA-256 $got, not ARMIS_INSTALLER_SHA256; it was not run"
        }
    }

    Write-SetupLog "Going to $plan"
    # CI=1 keeps the installer from adding its directory to this account's PATH;
    # each developer's PATH is set below.
    Invoke-AsUser -User $null -File (Get-PowerShellExe) -Env @{ CI = '1' } -TimeoutSec 600 -Arguments @(
        '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $installer,
        '-Version', "v$ver", '-InstallDir', $script:CliDir)
    Show-Output $script:LastOut
    $text = Get-FileText $script:LastOut
    if ($text -match 'Signature verification failed|Checksum mismatch|Checksum not found') {
        Stop-CliInstall 3 'checksum or signature verification failed; the download may have been tampered with'
    }
    if ($script:LastRc -ne 0 -or -not (Test-Path -LiteralPath $script:CliBin -PathType Leaf)) {
        Stop-CliInstall 2 'installer failed; see the log'
    }

    if ($text -match 'Verifying signature with cosign' -and $text -notmatch 'verifying checksums only') {
        $script:CliCosign = 'yes'
    } else {
        $script:CliCosign = 'no'
        if ($script:Cfg.ARMIS_REQUIRE_COSIGN -eq '1') {
            # The release had no signature bundle; don't leave an unsigned binary on the PATH.
            Remove-Item -LiteralPath $script:CliBin -Force -ErrorAction SilentlyContinue
            Stop-CliInstall 3 "ARMIS_REQUIRE_COSIGN=1 but the release signature could not be verified; removed $($script:CliBin)"
        }
    }

    Add-Result '-' armis-cli installed ok
    if ($have) { Add-Result '-' armis-cli action "replaced $have with $ver" }
    if (-not (Test-CliVersion)) {
        Add-Result '-' armis-cli verified fail
        Add-Result '-' armis-cli action "installed binary does not report version $ver"
        $script:ForcedExit = 2
        Complete-Setup
    }
    Add-Result '-' armis-cli verified ok
    if ($script:CliCosign -ne 'yes') { Add-Result '-' armis-cli action 'only the checksum was verified; install cosign for signature verification' }
}

# Test-CliPath USER: which armis-cli a new terminal of USER runs. Another copy
# earlier on PATH (scoop, winget, an old install) shadows the one installed here.
function Test-CliPath {
    param($User)
    $n = $User.Name
    $dirs = @(Get-MachinePathEntry) + @(Get-UserPathEntry $User)
    $found = Find-OnPath $dirs 'armis-cli'
    if (-not $found) {
        if ($script:DryRunMode) { return }
        Add-Result $n cli-path installed warn
        Add-Result $n cli-path action "armis-cli is not on $n's PATH in a new terminal; add $($script:CliDir) to PATH"
        return
    }
    if ($found -ieq $script:CliBin) { return }
    Invoke-AsUser -User $User -File $found -Arguments @('--version') -Env @{ ARMIS_NO_UPDATE_CHECK = '1' } -TimeoutSec 60
    $got = Get-FirstVersion (Get-FileText $script:LastOut)
    if ($got -and $got -eq $script:Cfg.ARMIS_CLI_VERSION) { return }
    if (-not $got) { $got = 'unknown' }
    $fix = "remove it or move $($script:CliDir) earlier in PATH"
    if ($found -match '\\scoop\\') { $fix = "run 'scoop uninstall armis-cli' or 'scoop update armis-cli'" }
    elseif ($found -match '\\WinGet\\') { $fix = "run 'winget uninstall armis-cli' or 'winget upgrade armis-cli'" }
    Add-Result $n cli-path installed warn
    Add-Result $n cli-path action "$found ($got) comes before $($script:CliBin) ($($script:Cfg.ARMIS_CLI_VERSION)) on $n's PATH; $fix"
}

# ---- user environment ------------------------------------------------------

# Set-UserEnvironment USER: the user environment variables armis-cli and the
# editors read (tenant, region, sign-in method, client credentials) and the
# PATH entries for armis-cli and the private Python. Programs started
# afterwards see them.
function Set-UserEnvironment {
    param($User)
    $vars = [ordered]@{}
    $remove = @()
    if ($script:Cfg.ARMIS_TENANT_ID) { $vars['ARMIS_TENANT_ID'] = $script:Cfg.ARMIS_TENANT_ID }
    if ($script:Cfg.ARMIS_AUTH_MODE -eq 'sso') { $vars['ARMIS_DEFAULT_AUTH_METHOD'] = 'SSO' }
    if ($script:Cfg.ARMIS_REGION) { $vars['ARMIS_REGION'] = $script:Cfg.ARMIS_REGION }
    if ($script:Cfg.ARMIS_AUTH_MODE -ne 'client-credentials' -or $script:Cfg.ARMIS_CREDENTIALS_IN_ENV -eq '0') {
        $remove = @('ARMIS_CLIENT_ID', 'ARMIS_CLIENT_SECRET')
    } elseif ($script:CredId) {
        $vars['ARMIS_CLIENT_ID'] = $script:CredId
        $vars['ARMIS_CLIENT_SECRET'] = $script:CredSecret
    }
    $prepend = @()
    $py = Get-PrivatePythonDir $User
    # First on PATH: the Microsoft Store python.exe aliases earlier on PATH would
    # otherwise be what armis-cli finds.
    if (Test-Path -LiteralPath (Join-Path $py $script:PythonMark)) { $prepend += $py }
    $append = @()
    $machine = @(Get-MachinePathEntry | ForEach-Object { $_.TrimEnd('\') })
    if ($machine -notcontains $script:CliDir.TrimEnd('\')) { $append += $script:CliDir }
    if (-not $vars.Count -and -not $prepend.Count -and -not $append.Count -and -not $remove.Count) { return }
    if ($script:DryRunMode) {
        Write-SetupLog "[dry-run] would set $(@($vars.Keys) -join ', ') and PATH entries for $($User.Name)"
        return
    }
    $json = ConvertTo-Json -Compress -InputObject @{ Vars = $vars; Prepend = $prepend; Append = $append; Remove = $remove; IfUnset = @() }
    $r = Invoke-UserOp $User 'user-env' @($json)
    if (-not $r.Ok) {
        Write-SetupWarning "[$($User.Name)] could not update the user environment: $($r.Output)"
        Add-Result $User.Name user-env installed warn
        Add-Result $User.Name user-env action "could not set the user environment variables ($($r.Output))"
    }
}

function Remove-UserEnvironment {
    param($User)
    if ($script:DryRunMode) { Write-SetupLog "[dry-run] would remove the user environment variables this script set for $($User.Name)"; return }
    $keep = @()
    if ($script:Cfg.ARMIS_KEEP_CREDENTIALS -eq '1') { $keep = @('ARMIS_CLIENT_ID', 'ARMIS_CLIENT_SECRET') }
    $r = Invoke-UserOp $User 'user-env-remove' @((ConvertTo-Json -Compress -InputObject ([string[]]$keep)))
    if (-not $r.Ok) { Write-SetupWarning "[$($User.Name)] could not remove the user environment variables: $($r.Output)" }
    foreach ($f in @($script:CaBundleName, $script:CorporateCaName)) {
        $null = Invoke-UserOp $User 'remove' @((Join-PathPart @($User.Home, '.armis', $f)))
    }
}

# ---- corporate root CA -----------------------------------------------------

# Read-CertificateFile PATH: the certificates in a PEM (one or more) or DER file.
function Read-CertificateFile {
    param([string]$Path)
    $text = [IO.File]::ReadAllText($Path)
    $blocks = @([regex]::Matches($text, '-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----') |
            ForEach-Object { , [Convert]::FromBase64String(($_.Groups[1].Value -replace '\s', '')) })
    if (-not $blocks.Count) { $blocks = @(, [IO.File]::ReadAllBytes($Path)) }
    return @($blocks | ForEach-Object { New-Object Security.Cryptography.X509Certificates.X509Certificate2 (, [byte[]]$_) })
}

function ConvertTo-Pem {
    param($Cert)
    $b64 = [Convert]::ToBase64String($Cert.RawData) -replace '(.{64})', "`$1`n"
    return "# $($Cert.Subject)`n-----BEGIN CERTIFICATE-----`n$($b64.TrimEnd())`n-----END CERTIFICATE-----`n"
}

function Test-Elevated {
    $p = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-TrustedRoot {
    param([string]$Thumbprint)
    foreach ($loc in @('LocalMachine', 'CurrentUser')) {
        if (Test-Path -LiteralPath "Cert:\$loc\Root\$Thumbprint") { return $true }
    }
    return $false
}

# Import-CorporateCa: trust the roots in ARMIS_CA_FILE before the setup hosts
# are tested, and remember them for the CA bundle.
function Import-CorporateCa {
    $f = $script:Cfg.ARMIS_CA_FILE
    if (-not $f) { return }
    try { $certs = @(Read-CertificateFile $f) } catch { Stop-Setup 3 "ARMIS_CA_FILE $f is not a PEM or DER certificate: $($_.Exception.Message)" }
    $loc = 'CurrentUser'
    if ($script:IsSystem -or (Test-Elevated)) { $loc = 'LocalMachine' }
    foreach ($c in $certs) {
        $script:CorporateRoots[$c.Thumbprint] = $c
        $name = Get-CommonName $c.Subject
        if (Test-TrustedRoot $c.Thumbprint) { Write-SetupVerbose "the CA `"$name`" is already trusted"; continue }
        if ($script:DryRunMode) { Write-SetupLog "[dry-run] would add the CA `"$name`" to $loc\Root"; continue }
        if ($loc -eq 'CurrentUser' -and $script:NonInteractiveMode) {
            Add-Result '-' corporate-ca installed warn
            Add-Result '-' corporate-ca action "the CA `"$name`" is not trusted; Windows asks the user to confirm adding it, so run this script in a terminal, or as SYSTEM or an administrator"
            continue
        }
        $store = New-Object Security.Cryptography.X509Certificates.X509Store 'Root', $loc
        try {
            $store.Open('ReadWrite')
            $store.Add($c)
            Write-SetupLog "added the CA `"$name`" to $loc\Root"
            Add-Result '-' corporate-ca installed ok
        } catch {
            Add-Result '-' corporate-ca installed warn
            Add-Result '-' corporate-ca action "could not add the CA `"$name`" to $loc\Root ($(Get-InnerMessage $_.Exception)); ask IT to deploy it"
        } finally {
            $store.Close()
        }
    }
}

# Add-SeenRoot PROBE: a trusted root that a setup host chains to and that is
# not a public CA is the TLS-inspecting proxy's.
function Add-SeenRoot {
    param($Probe)
    if ($Probe.Stage -ne 'ok' -or -not $Probe.Root) { return }
    $c = New-Object Security.Cryptography.X509Certificates.X509Certificate2 (, [Convert]::FromBase64String($Probe.Root))
    if ($script:SeenRoots.ContainsKey($c.Thumbprint)) { return }
    $script:SeenRoots[$c.Thumbprint] = $c
}

# Get-PublicCaFile USER: the Mozilla CA list (certifi) of the plugin's venv or
# of the user's Python.
function Get-PublicCaFile {
    param($User, [string]$Python)
    $c = @(Join-PathPart @($User.Home, '.armis', 'plugins', 'armis-appsec-mcp', '.venv', 'Lib', 'site-packages', 'certifi', 'cacert.pem'))
    if ($Python) { $c += Join-PathPart @((Split-Path -Parent $Python), 'Lib', 'site-packages', 'pip', '_vendor', 'certifi', 'cacert.pem') }
    $c += Join-PathPart @((Get-PrivatePythonDir $User), 'Lib', 'site-packages', 'pip', '_vendor', 'certifi', 'cacert.pem')
    foreach ($f in $c) { if (Test-Path -LiteralPath $f -PathType Leaf) { return $f } }
    return ''
}

# Set-CaEnvironment USER: when the corporate root CA is known, write the CA
# files and point Python, pip and Node at them. Python and Node do not read
# the Windows certificate store. A run that finds no corporate CA (off the
# office network) keeps what an earlier run set.
function Set-CaEnvironment {
    param($User)
    $n = $User.Name
    if (-not $script:CorporateRoots.Count -and -not $script:SeenRoots.Count) { return }
    $public = Get-PublicCaFile $User ''
    if (-not $public) { $public = Get-PublicCaFile $User (Find-UserPython $User) }
    $roots = @{}
    foreach ($k in $script:CorporateRoots.Keys) { $roots[$k] = $script:CorporateRoots[$k] }
    if ($script:SeenRoots.Count) {
        if (-not $public) {
            Write-SetupVerbose "[$n] no certifi CA list, so the roots of the setup hosts are not checked for a TLS-inspecting CA"
        } else {
            $known = @{}
            foreach ($c in @(Read-CertificateFile $public)) { $known[$c.Thumbprint] = $true }
            foreach ($k in $script:SeenRoots.Keys) { if (-not $known.ContainsKey($k)) { $roots[$k] = $script:SeenRoots[$k] } }
        }
    }
    if (-not $roots.Count) { return }
    $names = (@($roots.Values | ForEach-Object { "`"$(Get-CommonName $_.Subject)`"" }) -join ', ')
    if (-not $public) {
        Add-Result $n corporate-ca installed warn
        Add-Result $n corporate-ca action "no public CA list (certifi) for $n, so PIP_CERT and SSL_CERT_FILE were not set for the CA $names"
        return
    }
    $dir = Join-PathPart @($User.Home, '.armis')
    $bundle = Join-Path $dir $script:CaBundleName
    $corp = Join-Path $dir $script:CorporateCaName
    if ($script:DryRunMode) { Write-SetupLog "[dry-run] would write $bundle with the CA $names"; return }
    $pem = (@($roots.Values | ForEach-Object { ConvertTo-Pem $_ }) -join '')
    $all = ([IO.File]::ReadAllText($public).TrimEnd() + "`n`n" + $pem)
    $ok = (Invoke-UserOp $User 'write-private' @($corp, $pem)).Ok -and (Invoke-UserOp $User 'write-private' @($bundle, $all)).Ok
    if (-not $ok) {
        Add-Result $n corporate-ca installed warn
        Add-Result $n corporate-ca action "could not write $bundle; Python tools will not trust the CA $names"
        return
    }
    $vars = [ordered]@{ PIP_CERT = $bundle; SSL_CERT_FILE = $bundle; REQUESTS_CA_BUNDLE = $bundle; NODE_EXTRA_CA_CERTS = $corp }
    $json = ConvertTo-Json -Compress -InputObject @{ Vars = $vars; Prepend = @(); Append = @(); Remove = @(); IfUnset = @($vars.Keys) }
    $r = Invoke-UserOp $User 'user-env' @($json)
    if (-not $r.Ok) {
        Add-Result $n corporate-ca installed warn
        Add-Result $n corporate-ca action "could not set PIP_CERT and SSL_CERT_FILE ($($r.Output))"
        return
    }
    foreach ($line in @($r.Output -split "`n" | Where-Object { $_ -like 'kept *' })) {
        Write-SetupWarning "[$n] $line (set by someone else); unset it to use $bundle"
    }
    Write-SetupLog "[$n] CA $names saved in $bundle (PIP_CERT, SSL_CERT_FILE, REQUESTS_CA_BUNDLE) and $corp (NODE_EXTRA_CA_CERTS)"
    Add-Result $n corporate-ca installed ok
    foreach ($f in @((Join-PathPart @($dir, 'plugins', 'armis-appsec-mcp', '.env')), (Join-PathPart @($dir, 'plugins', 'armis-knowledge-mcp', 'prod', '.env')))) {
        if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { continue }
        foreach ($k in @('SSL_CERT_FILE', 'REQUESTS_CA_BUNDLE')) { $null = Invoke-UserOp $User 'env-add-missing' @($f, $k, $bundle) }
    }
}

# ---- auth -------------------------------------------------------------------

function Test-SessionPresent {
    param($User)
    $f = Join-PathPart @($User.Home, '.armis', '.sessions')
    return ((Get-FileText $f) -match 'refresh_token')
}

# Invoke-InteractiveLogin ARGS: `armis-cli auth login` in this console, for a
# developer running the script; the exit code.
function Invoke-InteractiveLogin {
    param([string[]]$Arguments)
    $old = $env:ARMIS_DEFAULT_AUTH_METHOD
    $env:ARMIS_DEFAULT_AUTH_METHOD = 'SSO'
    try {
        $p = Start-Process -FilePath $script:CliBin -ArgumentList (ConvertTo-CommandLine $Arguments) -NoNewWindow -PassThru
        if (-not $p.WaitForExit(300000)) { Stop-ProcessTree $p; return 124 }
        return $p.ExitCode
    } finally {
        $env:ARMIS_DEFAULT_AUTH_METHOD = $old
    }
}

function Invoke-AuthStage {
    param($User)
    $n = $User.Name
    Write-SetupLog "[$n] auth ($($script:Cfg.ARMIS_AUTH_MODE))"
    Set-UserEnvironment $User

    if ($script:DryRunMode) {
        Add-Result $n _user auth skip
        return
    }

    if ($script:Cfg.ARMIS_AUTH_MODE -eq 'client-credentials' -and $script:CredId) {
        Invoke-AsUser -User $User -File $script:CliBin -Arguments @('auth', 'whoami') -Creds -TimeoutSec 120
        Show-Output $script:LastOut
        if ($script:LastRc -eq 0) {
            Add-Result $n _user auth ok
        } else {
            Add-Result $n _user auth fail
            Add-Result $n _user action 'client credentials were rejected; check ARMIS_CLIENT_ID/ARMIS_CLIENT_SECRET and ARMIS_REGION'
        }
        return
    }

    # sso, or client-credentials with no credentials supplied
    if (Test-SessionPresent $User) {
        # Unset so a session that doesn't load fails here instead of starting a
        # device-flow sign-in that nobody can approve; armis-cli reads the stored
        # session either way.
        Invoke-AsUser -User $User -File $script:CliBin -Arguments @('auth', 'whoami') -Env @{ ARMIS_DEFAULT_AUTH_METHOD = $null } -TimeoutSec 120
        Show-Output $script:LastOut
        if ($script:LastRc -eq 0) {
            Add-Result $n _user auth ok
            return
        }
    }

    $want = $script:Cfg.ARMIS_SSO_LOGIN
    if ($want -eq 'auto') {
        if (-not $script:IsSystem -and -not $script:NonInteractiveMode) { $want = 'now' } else { $want = 'skip' }
    }
    if ($script:Cfg.ARMIS_AUTH_MODE -eq 'client-credentials' -and $script:NonInteractiveMode -and $script:Cfg.ARMIS_SSO_LOGIN -ne 'now') {
        $want = 'skip'
    }
    if ($want -eq 'now') {
        Write-SetupLog "[$n] starting browser sign-in"
        $loginArgs = @('auth', 'login')
        if ($script:Cfg.ARMIS_TENANT_ID) { $loginArgs += @('--tenant-id', $script:Cfg.ARMIS_TENANT_ID) }
        if ($script:IsSystem) {
            Invoke-AsUser -User $User -File $script:CliBin -Arguments $loginArgs -Env @{ ARMIS_DEFAULT_AUTH_METHOD = 'SSO' } -TimeoutSec 300
            Show-Output $script:LastOut
            $rc = $script:LastRc
        } else {
            $rc = Invoke-InteractiveLogin $loginArgs
        }
        if ($rc -eq 0) {
            Add-Result $n _user auth ok
            return
        }
    }
    Add-Result $n _user auth warn
    Add-Result $n _user action "sign-in pending: run 'armis-cli auth login'"
}

# ---- python -----------------------------------------------------------------

# Find-UserPython USER: the Python 3.11+ armis-cli will use for USER, or ''.
function Find-UserPython {
    param($User)
    $dirs = Get-ChildPathDir $User
    foreach ($name in $script:PythonCandidates) {
        $exe = Find-OnPath $dirs $name
        if (-not $exe) { continue }
        Invoke-AsUser -User $User -File $exe -Arguments @('-c', 'import sys; print(sys.version_info >= (3, 11))') -TimeoutSec 60
        if ($script:LastRc -eq 0 -and (Get-FileText $script:LastOut).Trim() -eq 'True') { return $exe }
    }
    return ''
}

function Get-PythonArch {
    if ($script:OS.Arch -eq 'ARM64') { return 'aarch64' }
    return 'x86_64'
}

# Get-PythonArchive: download the Python tarball to Work\python.tar.gz once per
# run and check its SHA-256; on failure PythonErr says why.
function Get-PythonArchive {
    $tgz = Join-Path $script:Work 'python.tar.gz'
    if (Test-Path -LiteralPath $tgz -PathType Leaf) { return $true }
    $arch = Get-PythonArch
    $url = $script:Cfg.ARMIS_PYTHON_URL
    $sum = $script:Cfg.ARMIS_PYTHON_SHA256
    if (-not $url) {
        $url = "$($script:PythonReleaseUrl)/$($script:PythonBuild)-$arch-pc-windows-msvc-install_only_stripped.tar.gz"
        if ($arch -eq 'aarch64') { $sum = $script:PythonSha256Arm64 } else { $sum = $script:PythonSha256X64 }
    }
    $part = "$tgz.part"
    $err = Invoke-Download $url $part 600
    if ($err) {
        Write-SetupWarning $err
        $script:PythonErr = "could not download Python from $url"
        return $false
    }
    $got = (Get-FileHash -LiteralPath $part -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($got -ne $sum) {
        Remove-Item -LiteralPath $part -Force -ErrorAction SilentlyContinue
        $script:PythonErr = "the Python download from $url has SHA-256 $got, not the expected $sum; it was not installed"
        return $false
    }
    Move-Item -LiteralPath $part -Destination $tgz -Force
    return $true
}

# Install-PrivatePython USER: unpack a private Python into %USERPROFILE%\.armis\python.
function Install-PrivatePython {
    param($User)
    $n = $User.Name
    $dir = Get-PrivatePythonDir $User
    if ($script:DryRunMode) {
        Write-SetupLog "[dry-run] would install Python 3.12 in $dir"
        return
    }
    Write-SetupLog "[$n] no Python 3.11+; installing Python 3.12 in $dir"
    $script:PythonErr = ''
    if (-not (Get-PythonArchive)) {
        Add-Result $n python installed fail
        Add-Result $n python action $script:PythonErr
        return
    }
    $tar = Get-TarExe
    if ($script:OnWindows -and -not (Test-Path -LiteralPath $tar -PathType Leaf)) {
        Add-Result $n python installed fail
        Add-Result $n python action "$tar is missing (Windows 10 1803 and later ship it); install Python 3.11+ for $n"
        return
    }
    $r = Invoke-UserOp $User 'extract-python' @((Join-PathPart @($User.Home, '.armis')), (Join-Path $script:Work 'python.tar.gz'), $script:PythonMark, $tar)
    if (-not $r.Ok) {
        Write-SetupWarning "[$n] $($r.Output)"
        Add-Result $n python installed fail
        Add-Result $n python action "could not unpack Python into $dir"
        return
    }
    Add-Result $n python detected no
    Add-Result $n python installed ok
    Set-UserEnvironment $User
}

# Remove-PrivatePython USER: only a Python this script installed.
function Remove-PrivatePython {
    param($User)
    $dir = Get-PrivatePythonDir $User
    if (-not (Test-Path -LiteralPath (Join-Path $dir $script:PythonMark))) { return }
    if ($script:DryRunMode) { Write-SetupLog "[dry-run] would remove $dir"; return }
    $null = Invoke-UserOp $User 'remove' @($dir)
}

# Get-GitInstaller: download the Git for Windows installer to Work once per run
# and check its SHA-256; '' on failure, with GitErr saying why.
function Get-GitInstaller {
    $exe = Join-Path $script:Work 'git-setup.exe'
    if (Test-Path -LiteralPath $exe -PathType Leaf) { return $exe }
    $url = $script:Cfg.ARMIS_GIT_URL
    $sum = $script:Cfg.ARMIS_GIT_SHA256
    if (-not $url) {
        if ($script:OS.Arch -eq 'ARM64') {
            $url = "$($script:GitReleaseUrl)/Git-$($script:GitBuild)-arm64.exe"
            $sum = $script:GitSha256Arm64
        } else {
            $url = "$($script:GitReleaseUrl)/Git-$($script:GitBuild)-64-bit.exe"
            $sum = $script:GitSha256X64
        }
    }
    $part = "$exe.part"
    $err = Invoke-Download $url $part 600
    if ($err) {
        Write-SetupWarning $err
        $script:GitErr = "could not download Git for Windows from $url"
        return ''
    }
    $got = (Get-FileHash -LiteralPath $part -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($got -ne $sum) {
        Remove-Item -LiteralPath $part -Force -ErrorAction SilentlyContinue
        $script:GitErr = "the Git for Windows download from $url has SHA-256 $got, not the expected $sum; it was not installed"
        return ''
    }
    Move-Item -LiteralPath $part -Destination $exe -Force
    return $exe
}

# Install-GitForWindows USER: run the Git for Windows installer silently. As
# SYSTEM it installs once for the whole PC; otherwise only for this account,
# which needs no admin rights.
function Install-GitForWindows {
    param($User)
    $n = $User.Name
    if ($script:IsSystem) { $scope = '/ALLUSERS' } else { $scope = '/CURRENTUSER' }
    if ($script:DryRunMode) {
        Write-SetupLog "[dry-run] would install Git for Windows $($script:GitBuild) ($scope)"
        Add-Result $n git-bash detected no
        Add-Result $n git-bash installed skip
        return
    }
    if ($script:IsSystem -and $script:GitMachineTried) { return }
    $script:GitMachineTried = $true
    Write-SetupLog "[$n] no Git for Windows; installing Git for Windows $($script:GitBuild) ($scope)"
    $script:GitErr = ''
    $exe = Get-GitInstaller
    if (-not $exe) {
        Add-Result $n git-bash detected no
        Add-Result $n git-bash installed fail
        Add-Result $n git-bash action $script:GitErr
        return
    }
    $log = Join-Path $script:Work 'git-setup.log'
    Invoke-AsUser -User $null -File $exe -TimeoutSec 900 -Arguments @(
        '/VERYSILENT', '/NORESTART', '/NOCANCEL', '/SP-', '/SUPPRESSMSGBOXES', $scope, "/LOG=$log")
    Add-Result $n git-bash detected no
    if ($script:LastRc -ne 0 -or -not (Test-GitBash $User)) {
        Add-Result $n git-bash installed fail
        Add-Result $n git-bash action "the Git for Windows installer exited with $($script:LastRc) (log: $log); install Git for Windows for $n, then re-run"
        return
    }
    Add-Result $n git-bash installed ok
}

# Test-GitBash USER: Git for Windows' bash.exe, found the way the MCP server's
# Windows launcher looks for it.
function Test-GitBash {
    param($User)
    $git = Find-OnPath (Get-ChildPathDir $User) 'git'
    $candidates = @()
    if ($git) { $candidates += (Join-PathPart @((Split-Path -Parent (Split-Path -Parent $git)), 'bin', 'bash.exe')) }
    foreach ($base in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, (Join-Path $User.LocalAppData 'Programs'))) {
        if ($base) { $candidates += (Join-PathPart @($base, 'Git', 'bin', 'bash.exe')) }
    }
    foreach ($c in $candidates) { if (Test-Path -LiteralPath $c -PathType Leaf) { return $true } }
    return $false
}

# ---- mcp --------------------------------------------------------------------

# Test-ServersKept USER CLIENT BEFORE: are the client's configs still valid
# JSON, with every server that was registered before install still there?
function Test-ServersKept {
    param($User, [string]$Client, [hashtable]$Before)
    foreach ($f in @(Get-ClientFile $Client $User)) {
        if ($f.Kind -ne 'json') { continue }
        if (-not (Test-JsonOk $f.Path)) {
            $script:CheckMsg = "$($f.Path) is not valid JSON after install"
            return $false
        }
        if (-not $f.Top -or -not $Before.ContainsKey($f.Path)) { continue }
        $after = @(Get-JsonKey $f.Path $f.Top)
        foreach ($k in $Before[$f.Path]) {
            if ($k -and $after -notcontains $k) {
                $script:CheckMsg = "existing server '$k' disappeared from $($f.Path)"
                return $false
            }
        }
    }
    return $true
}

function Restore-UserFile {
    param($User, [string]$Path, [System.Collections.Generic.List[object]]$List)
    $bak = Get-BackupOf $Path $List
    if ($bak -eq '-') {
        if (Test-Path -LiteralPath $Path) {
            if ((Invoke-UserOp $User 'remove' @($Path)).Ok) { Write-SetupLog "removed $Path (it did not exist before)" }
        }
    } elseif ($bak -and (Test-Path -LiteralPath $bak -PathType Leaf)) {
        if ((Invoke-UserOp $User 'copy' @($bak, $Path)).Ok) { Write-SetupLog "restored $Path from $bak" }
    }
}

function Restore-ClientFile {
    param($User, [string]$Client, [System.Collections.Generic.List[object]]$List)
    foreach ($f in @(Get-ClientFile $Client $User)) { Restore-UserFile $User $f.Path $List }
}

function Test-ConfigChanged {
    param($User, [string]$Client, [System.Collections.Generic.List[object]]$List)
    foreach ($f in @(Get-ClientFile $Client $User)) {
        $bak = Get-BackupOf $f.Path $List
        if (-not $bak -or $bak -eq '-') {
            if (Test-Path -LiteralPath $f.Path -PathType Leaf) { return $true }
            continue
        }
        if ((Get-NormalizedHash $f.Path) -ne (Get-NormalizedHash $bak)) { return $true }
    }
    return $false
}

function Invoke-McpStage {
    param($User)
    $n = $User.Name
    Write-SetupLog "[$n] MCP server"
    $mdir = Join-Path $script:Work "mcp.$($script:Seq)"
    New-Item -ItemType Directory -Path $mdir -Force | Out-Null
    $list = New-Object System.Collections.Generic.List[object]
    $before = @{}
    $targets = @()

    foreach ($client in $script:ClientList) {
        if ($script:AllClients -notcontains $client) { continue }
        $dir = Get-ClientDetectDir $client $User
        if (-not (Test-Path -LiteralPath $dir -PathType Container)) {
            Add-Result $n $client detected no
            Add-Result $n $client installed skip
            continue
        }
        Add-Result $n $client detected yes
        # armis-cli replaces a config it cannot parse, which would delete the
        # user's other servers, so such a client is skipped.
        $files = @(Get-ClientFile $client $User)
        $invalid = ''
        foreach ($f in $files) {
            if ($f.Kind -eq 'json' -and -not (Test-JsonOk $f.Path)) { $invalid = $f.Path; break }
        }
        if ($invalid) {
            Add-Result $n $client installed fail
            Add-Result $n $client action "config at $invalid is not valid JSON; fix or remove it, then re-run"
            continue
        }
        $nobak = ''
        foreach ($f in $files) {
            if ($f.Top -and (Test-Path -LiteralPath $f.Path -PathType Leaf)) { $before[$f.Path] = @(Get-JsonKey $f.Path $f.Top) }
            if (-not (Backup-UserFile $User $f.Path $list)) { $nobak = $f.Path; break }
        }
        if ($nobak) {
            Add-Result $n $client installed fail
            Add-Result $n $client action "could not back up $nobak; left it unchanged"
            continue
        }
        $targets += $client
    }

    if (-not $targets.Count) {
        Write-SetupLog "[$n] no clients to configure"
        $script:NoMcpUsers += $n
        return
    }

    if (-not (Test-GitBash $User)) {
        if ($script:Cfg.ARMIS_INSTALL_GIT -eq 'auto') {
            Install-GitForWindows $User
        } elseif ($targets -contains 'claude') {
            Add-Result $n git-bash detected no
            Add-Result $n git-bash installed warn
            Add-Result $n git-bash action "Git for Windows was not found for ${n}: Claude Code starts the MCP server and runs the agent hooks with its bash.exe. Install Git for Windows, or set ARMIS_INSTALL_GIT=auto"
        }
    }

    $py = Find-UserPython $User
    if (-not $py -and $script:Cfg.ARMIS_INSTALL_PYTHON -eq 'auto') {
        Install-PrivatePython $User
        $py = Find-UserPython $User
    }
    if (-not $py) {
        $script:NoPythonUsers += $n
        $script:NoMcpUsers += $n
        Add-Result $n mcp-server installed warn
        if ($script:DryRunMode -and $script:Cfg.ARMIS_INSTALL_PYTHON -eq 'auto') {
            Add-Result $n mcp-server installed skip
            Add-Result $n mcp-server action 'dry-run: would install Python 3.12 in %USERPROFILE%\.armis\python'
            return
        }
        Add-Result $n mcp-server action 'install Python 3.11+ (python.org installer with "Add to PATH", or winget install Python.Python.3.12), or set ARMIS_INSTALL_PYTHON=auto, then re-run'
        foreach ($client in $targets) {
            Add-Result $n $client installed fail
            Add-Result $n $client action "blocked: Python 3.11+ is missing for $n"
        }
        return
    }

    $flags = @('--format', 'json')
    if ($script:WithKnowledge -eq '1') { $flags += '--with-knowledge' }
    if ($script:Cfg.ARMIS_MCP_VERSION) { $flags += @('--plugin-version', $script:Cfg.ARMIS_MCP_VERSION) }
    # armis-cli keeps an existing .env as is; this brings every one it manages
    # to the configured credentials.
    if ($script:CredId) { $flags += '--rotate-credentials' }

    if ($script:DryRunMode) {
        Write-SetupLog "[dry-run] would run: armis-cli install $($targets -join ' ') $($flags -join ' ')"
        foreach ($client in $targets) {
            Add-Result $n $client installed skip
            Add-Result $n $client action 'dry-run: would register'
        }
        return
    }

    $installJson = Join-Path $mdir 'install.json'
    Invoke-AsUser -User $User -File $script:CliBin -Arguments (@('install') + $targets + $flags) -Creds -OutFile $installJson -TimeoutSec 900
    $installRc = $script:LastRc
    Show-Output $script:LastOut
    $res = Get-InstallResult $installJson
    $installErr = ''
    if ($res) { $installErr = $res.Error }
    else {
        $lines = @((Get-FileText $script:LastOut) -split "`r?`n" | Where-Object { $_.Trim() })
        if ($lines.Count) { $installErr = $lines[-1] }
    }

    foreach ($client in $targets) {
        $c = $null
        if ($res -and $res.Clients.ContainsKey($client)) { $c = $res.Clients[$client] }
        $script:CheckMsg = ''
        if ($null -eq $c -or $c.Status -ne 'ok') {
            $why = 'armis-cli install failed'
            if ($installErr) { $why = $installErr }
            if ($c -and $c.Detail) { $why = $c.Detail }
            Add-Result $n $client installed fail
            Add-Result $n $client action $why
            Restore-ClientFile $User $client $list
            continue
        }
        if (-not (Test-ServersKept $User $client $before)) {
            Add-Result $n $client installed fail
            Add-Result $n $client action "$($script:CheckMsg); restored the previous config"
            Restore-ClientFile $User $client $list
            continue
        }
        Add-Result $n $client installed ok
        if ($c.HookStatus -eq 'warn') {
            Add-Result $n $client installed warn
            Add-Result $n $client action "native hook not installed: $($c.HookDetail)"
        }
        if ((Test-ConfigChanged $User $client $list) -and (Test-ClientRunning $client $User)) {
            Add-Result $n $client action "restart $(Get-ClientLabel $client)"
        }
    }
    Remove-UnchangedBackup $User $list

    if ($res) {
        switch ($res.Credentials) {
            'failed' {
                Add-Result $n _user auth fail
                Add-Result $n mcp-server action "could not rotate credentials ($($res.CredentialErrors)); fix permissions on %USERPROFILE%\.armis\plugins and re-run"
            }
            'rotated' { Add-Result $n mcp-server action 'credentials rotated; restart editors' }
        }
    }

    if ($installRc -ne 0) {
        $msg = "armis-cli install exited $installRc"
        if ($installErr) { $msg += ": $installErr" }
        Add-Result $n mcp-server installed warn
        Add-Result $n mcp-server action $msg
    } else {
        Add-Result $n mcp-server installed ok
    }
    Set-McpApiUrl $User
}

# Set-McpApiUrl USER: MCP server 1.4.2 sends scans to the US API whatever the
# tenant's region, so an eu1 developer's scans fail with 401. Name the regional
# API in every scanner .env, unless one is set already.
function Set-McpApiUrl {
    param($User)
    if ($script:Cfg.ARMIS_REGION -ne 'eu1' -and -not $script:Cfg.ARMIS_API_URL) { return }
    $url = "$(Get-ApiBase)/api/v1"
    $files = @(Join-PathPart @($User.Home, '.armis', 'plugins', 'armis-appsec-mcp', '.env'))
    $cache = Join-PathPart @($User.Home, '.claude', 'plugins', 'cache', 'armis-appsec-mcp', 'armis-appsec')
    if (Test-Path -LiteralPath $cache) {
        $files += @(Get-ChildItem -LiteralPath $cache -Directory -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName '.env' })
    }
    foreach ($f in $files) {
        $r = Invoke-UserOp $User 'env-add-missing' @($f, 'APPSEC_API_URL', $url)
        if (-not $r.Ok) {
            Add-Result $User.Name mcp-server installed warn
            Add-Result $User.Name mcp-server action "could not add APPSEC_API_URL=$url to $f; MCP scans will go to the US API"
        } elseif ($r.Output -eq 'added') {
            Write-SetupVerbose "[$($User.Name)] ${f}: APPSEC_API_URL=$url"
        }
    }
}

# ---- jetbrains --------------------------------------------------------------

function Get-PathOwner {
    param([string]$Path)
    try { return (Get-Acl -LiteralPath $Path).Owner } catch { return '' }
}

function Test-OwnedBy {
    param([string]$Path, $User)
    $o = Get-PathOwner $Path
    if (-not $o) { return $false }
    return ($o -ieq "$($User.Domain)\$($User.Name)" -or $o -ieq $User.Name -or $o -like "*\$($User.Name)")
}

function Invoke-JetBrainsStage {
    param($User)
    if ($script:EnabledExtras -notcontains 'jetbrains') { return }
    $n = $User.Name
    Write-SetupLog "[$n] JetBrains"
    $list = New-Object System.Collections.Generic.List[object]
    $projects = @(Split-PathList $script:Cfg.ARMIS_JETBRAINS_PROJECTS)

    if (-not $projects.Count) {
        $jb = Join-Path $User.AppData 'JetBrains'
        if (@(Get-ChildItem -LiteralPath $jb -Directory -ErrorAction SilentlyContinue).Count) {
            Add-Result $n jetbrains detected yes
            if ($script:JetBrainsHintOnly) { Add-Result $n jetbrains installed skip } else { Add-Result $n jetbrains installed warn }
            Add-Result $n jetbrains action "JetBrains AI Assistant is per project: run 'armis-cli install jetbrains --project <repo>' in each repo, set ARMIS_JETBRAINS_PROJECTS, or use Junie"
        } else {
            Add-Result $n jetbrains detected no
            Add-Result $n jetbrains installed skip
        }
        return
    }

    Add-Result $n jetbrains detected yes
    $found = $false
    $ok = $true
    foreach ($p in $projects) {
        if (-not (Test-OwnedBy $p $User)) { continue }
        $found = $true
        $cfg = Join-Path $p '.jb-mcp.json'
        if (-not (Test-JsonOk $cfg)) {
            Add-Result $n jetbrains action "$cfg is not valid JSON; fix or remove it"
            $ok = $false
            continue
        }
        if (-not (Backup-UserFile $User $cfg $list)) {
            Add-Result $n jetbrains action "could not back up $cfg; left it unchanged"
            $ok = $false
            continue
        }
        if ($script:DryRunMode) {
            Write-SetupLog "[dry-run] would run: armis-cli install jetbrains --project $p"
            continue
        }
        Invoke-AsUser -User $User -File $script:CliBin -Arguments @('install', 'jetbrains', '--project', $p, '--non-interactive') -Creds -TimeoutSec 900
        Show-Output $script:LastOut
        if ($script:LastRc -ne 0 -or (Get-JsonKey $cfg mcpServers) -notcontains $script:ServerKey) {
            Restore-UserFile $User $cfg $list
            Add-Result $n jetbrains action "registration failed for $p"
            $ok = $false
        }
    }
    Remove-UnchangedBackup $User $list
    if (-not $found) {
        Add-Result $n jetbrains installed skip
        Add-Result $n jetbrains action "no configured project belongs to $n"
    } elseif ($script:DryRunMode) {
        Add-Result $n jetbrains installed skip
    } elseif ($ok) {
        Add-Result $n jetbrains installed ok
        Add-Result $n jetbrains action "enable the server in the IDE's AI Assistant MCP settings"
    } else {
        Add-Result $n jetbrains installed fail
    }
}

# ---- hook -------------------------------------------------------------------

function Invoke-HookStage {
    param($User)
    if ($script:EnabledExtras -notcontains 'hook') { return }
    $n = $User.Name
    Write-SetupLog "[$n] commit gate"
    $repos = @(Split-PathList $script:Cfg.ARMIS_HOOK_REPOS)
    if (-not $repos.Count) {
        Add-Result $n hook installed warn
        Add-Result $n hook action "the commit gate is per repository: run 'armis-cli hook init' in each repo, or set ARMIS_HOOK_REPOS"
        return
    }
    $list = New-Object System.Collections.Generic.List[object]
    $flags = @()
    if ($script:Cfg.ARMIS_HOOK_FAIL_OPEN -eq '1') { $flags = @('--fail-open') }
    Add-Result $n hook detected yes
    $git = Find-OnPath (Get-ChildPathDir $User) 'git'
    $found = $false
    $ok = $true
    foreach ($repo in $repos) {
        if (-not (Test-OwnedBy $repo $User)) { continue }
        $found = $true
        if (-not $git) {
            Add-Result $n hook action "git is not installed for $n; install Git for Windows"
            $ok = $false
            break
        }
        Invoke-AsUser -User $User -File $git -Arguments @('-C', $repo, 'rev-parse', '--git-path', 'hooks') -TimeoutSec 60
        if ($script:LastRc -ne 0) {
            Add-Result $n hook action "$repo is not a git repository"
            $ok = $false
            continue
        }
        $hooks = (@((Get-FileText $script:LastOut) -split "`r?`n" | Where-Object { $_.Trim() }))[-1].Trim()
        if (-not [IO.Path]::IsPathRooted($hooks)) { $hooks = Join-Path $repo $hooks }
        $hook = Join-Path $hooks 'pre-commit'
        if (-not (Backup-UserFile $User $hook $list)) {
            Add-Result $n hook action "could not back up $hook; left it unchanged"
            $ok = $false
            continue
        }
        if ($script:DryRunMode) {
            Write-SetupLog "[dry-run] would run: armis-cli hook init $($flags -join ' ') in $repo"
            continue
        }
        Invoke-AsUser -User $User -File $script:CliBin -Arguments (@('hook', 'init') + $flags) -Cwd $repo -TimeoutSec 120
        Show-Output $script:LastOut
        if ($script:LastRc -ne 0 -or -not (Test-Path -LiteralPath $hook -PathType Leaf)) {
            Restore-UserFile $User $hook $list
            Add-Result $n hook action "could not install the hook in $repo"
            $ok = $false
        }
    }
    Remove-UnchangedBackup $User $list
    if (-not $found) {
        Add-Result $n hook installed skip
        Add-Result $n hook action "no configured repository belongs to $n"
    } elseif ($script:DryRunMode) {
        Add-Result $n hook installed skip
    } elseif ($ok) {
        Add-Result $n hook installed ok
    } else {
        Add-Result $n hook installed fail
    }
}

# ---- verify -----------------------------------------------------------------

function Test-SignInPending {
    param([string]$User)
    $a = ''
    foreach ($r in $script:Results) { if ($r.User -eq $User -and $r.Component -eq '_user' -and $r.Field -eq 'auth') { $a = $r.Value } }
    return ($a -eq 'warn')
}

# Format-KnowledgeAction NAME DETAIL REMEDIATION: action text for a failing Knowledge check.
function Format-KnowledgeAction {
    param([string]$Name, [string]$Detail, [string]$Fix)
    if ($Detail -match 'invalid_client_credentials') {
        return 'Armis Knowledge rejected the client ID and secret (invalid_client_credentials): this API client is not enabled for Knowledge. Ask Armis to enable it; armis-appsec does not depend on it'
    }
    return (Format-DoctorAction "Knowledge $Name" $Detail $Fix)
}

# Format-DoctorAction NAME DETAIL REMEDIATION: one-line action text, capped in length.
function Format-DoctorAction {
    param([string]$Name, [string]$Detail, [string]$Fix)
    $t = "${Name}: $Detail"
    if ($Fix) { $t += ". $Fix" }
    if ($t.Length -gt 300) { $t = $t.Substring(0, 297) + '...' }
    return $t
}

function Test-InstallFailed {
    param([string]$User, [string]$Client)
    return (@($script:Results | Where-Object { $_.User -eq $User -and $_.Component -eq $Client -and $_.Field -eq 'installed' -and $_.Value -eq 'fail' }).Count -gt 0)
}

# Test-ClientOk USER CLIENT: installed ok and no verification result yet.
function Test-ClientOk {
    param([string]$User, [string]$Client)
    $i = ''
    $v = $false
    foreach ($r in $script:Results) {
        if ($r.User -ne $User -or $r.Component -ne $Client) { continue }
        if ($r.Field -eq 'installed') { $i = $r.Value }
        if ($r.Field -eq 'verified') { $v = $true }
    }
    return ($i -eq 'ok' -and -not $v)
}

function New-UserWorkDir {
    param($User, [string]$Prefix)
    $d = Join-Path $script:Work "$Prefix.$([guid]::NewGuid().ToString('N').Substring(0, 8))"
    New-Item -ItemType Directory -Path $d -Force | Out-Null
    if ($script:IsSystem -and $User -and -not $User.Current) {
        $acl = Get-Acl -LiteralPath $d
        $id = New-Object Security.Principal.SecurityIdentifier $User.Sid
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule $id, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
        Set-Acl -LiteralPath $d -AclObject $acl
    }
    return $d
}

function Invoke-SampleScan {
    param($User)
    $n = $User.Name
    $dir = New-UserWorkDir $User 'sample'
    [IO.File]::WriteAllText((Join-Path $dir 'sample.py'), "import hashlib`nprint(hashlib.md5(b`"armis-sample`").hexdigest())`n")
    Invoke-AsUser -User $User -File $script:CliBin -Arguments @('scan', 'repo', $dir, '--format', 'json') -Creds -TimeoutSec 600
    # Findings make the scan exit non-zero by design; only a missing result counts as failure.
    if ($script:LastRc -ne 0 -and (Get-FileText $script:LastOut) -notmatch '"findings"') {
        Show-Output $script:LastOut
        Add-Result $n sample-scan verified fail
        Add-Result $n sample-scan action "the sample scan did not complete; check 'armis-cli auth whoami' and the network"
    } else {
        Add-Result $n sample-scan verified ok
    }
    Add-Result $n sample-scan detected yes
    Add-Result $n sample-scan installed ok
}

function Invoke-VerifyStage {
    param($User)
    $n = $User.Name
    Write-SetupLog "[$n] verify"
    if ($script:DryRunMode) { return }

    $scan = $false
    if ($script:Cfg.ARMIS_SAMPLE_SCAN -eq '1') {
        if (Test-SignInPending $n) {
            Add-Result $n sample-scan detected yes
            Add-Result $n sample-scan verified skip
            Add-Result $n sample-scan action "skipped until $n signs in"
        } else {
            $scan = $true
        }
    }

    if ($script:NoMcpUsers -contains $n) {
        if ($script:NoPythonUsers -contains $n) {
            Write-SetupLog "[$n] MCP server not installed (no Python 3.11+); skipping mcp doctor"
        } else {
            Write-SetupLog "[$n] no client was configured; skipping mcp doctor"
        }
        if ($scan) { Invoke-SampleScan $User }
        return
    }

    $doctorArgs = @('mcp', 'doctor', '-f', 'json')
    # --deep is the sample scan, through the MCP server.
    if ($scan) { $doctorArgs += '--deep' }
    $bundleFile = ''
    if ($script:WantBundle) {
        $bdir = New-UserWorkDir $User 'bundle'
        $bundleFile = Join-Path $bdir "doctor-$n-$($script:RunTs).zip"
        $doctorArgs += @('--bundle-path', $bundleFile)
    }
    $reportFile = Join-Path $script:Work "doctor.$($script:Seq).json"
    Invoke-AsUser -User $User -File $script:CliBin -Arguments $doctorArgs -Creds -OutFile $reportFile -TimeoutSec 300
    Show-Output $script:LastOut
    if (Test-Path -LiteralPath $reportFile -PathType Leaf) {
        $keep = Join-Path $script:LogDir "doctor-$n-$($script:RunTs).json"
        Copy-Item -LiteralPath $reportFile -Destination $keep -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $keep) { Write-SetupLog "[$n] mcp doctor report: $keep" }
    }
    if ($bundleFile) {
        $dest = Join-Path $script:LogDir "doctor-$n-$($script:RunTs).zip"
        $item = Get-Item -LiteralPath $bundleFile -Force -ErrorAction SilentlyContinue
        # The bundle directory is the user's: a link planted there must not make
        # this account copy a file the user cannot read.
        if ($item -and -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            Copy-Item -LiteralPath $bundleFile -Destination $dest -Force
            Write-SetupLog "[$n] support bundle: $dest"
        } else {
            Add-Result $n mcp-server action "no support bundle was written; run 'armis-cli mcp doctor --bundle' as $n"
        }
    }

    $doc = Read-JsonFile $reportFile
    if ($null -eq $doc -or $doc -isnot [Management.Automation.PSCustomObject]) {
        Add-Result $n mcp-server verified fail
        Add-Result $n mcp-server action "mcp doctor produced no report; run 'armis-cli mcp doctor' as $n"
    } else {
        $checks = @()
        if ($doc.PSObject.Properties['checks']) { $checks = @($doc.checks | Where-Object { $_ }) }
        # Knowledge is a second server in the same editors: its failures go on a
        # knowledge row so an editor whose armis-appsec works is not marked failed.
        $kSeen = $false
        $kState = 'ok'
        $kAction = ''
        $kRoot = $false
        foreach ($c in $checks) {
            if (-not $c.component) { continue }
            $isKnowledge = ([string]$c.component) -like 'knowledge*'
            if ($isKnowledge) { $kSeen = $true }
            $status = [string]$c.status
            if ($status -in @('ok', 'info')) { continue }
            $editor = ''
            if ($c.PSObject.Properties['editor']) { $editor = [string]$c.editor }
            $client = ''
            if ($editor) { $client = Get-ClientFromDoctor $editor }
            $v = 'warn'
            if ($status -eq 'fail') { $v = 'fail' }
            $fix = ''
            if ($c.PSObject.Properties['remediation']) { $fix = [string]$c.remediation }
            if ($isKnowledge) {
                if ($kState -ne 'fail') { $kState = $v }
                # The editor-less check names the cause; editor checks only point back to it.
                if (-not $kAction -or (-not $editor -and -not $kRoot)) {
                    $kAction = Format-KnowledgeAction ([string]$c.name) ([string]$c.detail) $fix
                    if (-not $editor) { $kRoot = $true }
                }
                continue
            }
            $action = Format-DoctorAction ([string]$c.name) ([string]$c.detail) $fix
            if ($client) {
                if ($script:ClientList -contains $client -and -not (Test-InstallFailed $n $client)) {
                    Add-Result $n $client verified $v
                    Add-Result $n $client action $action
                }
            } else {
                Add-Result $n mcp-server verified $v
                Add-Result $n mcp-server action $action
            }
        }
        if ($kSeen) {
            Add-Result $n knowledge detected yes
            Add-Result $n knowledge installed ok
            Add-Result $n knowledge verified $kState
            if ($kAction) { Add-Result $n knowledge action $kAction }
        }
    }
    foreach ($client in $script:ClientList) {
        if ($script:AllClients -notcontains $client) { continue }
        if (Test-ClientOk $n $client) { Add-Result $n $client verified ok }
    }
    if (-not @($script:Results | Where-Object { $_.User -eq $n -and $_.Component -eq 'mcp-server' -and $_.Field -eq 'verified' }).Count) {
        Add-Result $n mcp-server verified ok
    }
}

# network check once, as the first user
function Invoke-NetworkCheck {
    param($User)
    if ($script:DryRunMode) { return }
    Invoke-AsUser -User $User -File $script:CliBin -Arguments @('mcp', 'doctor', '--network') -TimeoutSec 120
    if ($script:LastRc -ne 0) {
        Show-Output $script:LastOut
        Add-Result '-' armis-cli verified warn
        Add-Result '-' armis-cli action "network check reported problems; run 'armis-cli mcp doctor --network' (proxy, TLS inspection, certificates)"
    }
}

# ---- uninstall --------------------------------------------------------------

function Invoke-UninstallStage {
    param($User)
    $n = $User.Name
    Write-SetupLog "[$n] uninstall"
    $targets = @()
    foreach ($client in $script:ClientList) {
        if ($script:AllClients -notcontains $client) { continue }
        $det = 'no'
        if (Test-Path -LiteralPath (Get-ClientDetectDir $client $User) -PathType Container) { $det = 'yes' }
        Add-Result $n $client detected $det
        $targets += $client
    }
    $flags = @('--force')
    if ($script:Cfg.ARMIS_KEEP_CREDENTIALS -eq '1') { $flags += '--keep-credentials' }
    $haveCli = Test-Path -LiteralPath $script:CliBin -PathType Leaf

    # Before `uninstall --force`, which deletes the plugin directory these hooks exec.
    if ($script:EnabledExtras -contains 'hook' -and $haveCli -and -not $script:DryRunMode) {
        foreach ($repo in @(Split-PathList $script:Cfg.ARMIS_HOOK_REPOS)) {
            if (-not (Test-OwnedBy $repo $User)) { continue }
            Invoke-AsUser -User $User -File $script:CliBin -Arguments @('hook', 'init', '--remove') -Cwd $repo -TimeoutSec 120
            Show-Output $script:LastOut
        }
    }

    $uargs = $targets
    if ($script:FullUninstall) { $uargs = $flags }
    $ran = $false
    $res = $null
    if (-not $script:FullUninstall -and -not $targets.Count) {
        # A bare `armis-cli uninstall` means everything; nothing here was selected.
        Write-SetupVerbose "[$n] no client selected; not running armis-cli uninstall"
    } elseif ($script:DryRunMode) {
        Write-SetupLog "[dry-run] would run: armis-cli uninstall $($uargs -join ' ')"
    } elseif ($haveCli) {
        $resFile = Join-Path $script:Work "uninstall.$($script:Seq).json"
        Invoke-AsUser -User $User -File $script:CliBin -Arguments (@('uninstall') + $uargs + @('--format', 'json')) -OutFile $resFile -TimeoutSec 600
        $ran = $true
        Show-Output $script:LastOut
        $res = Get-InstallResult $resFile
        if ($script:LastRc -ne 0) {
            Add-Result $n mcp-server installed fail
            Add-Result $n mcp-server action "armis-cli uninstall exited $($script:LastRc); see the log"
        } else {
            Add-Result $n mcp-server installed ok
            Add-Result $n mcp-server action 'uninstalled'
        }
    } else {
        Add-Result $n mcp-server installed skip
        Add-Result $n mcp-server action 'armis-cli is not installed; nothing to uninstall through it'
    }

    foreach ($client in $targets) {
        if ($script:DryRunMode) { continue }
        if (-not (Test-Path -LiteralPath (Get-ClientDetectDir $client $User) -PathType Container) -or -not $ran) {
            Add-Result $n $client installed skip
            continue
        }
        $status = ''
        $detail = ''
        if ($res -and $res.Clients.ContainsKey($client)) {
            $status = $res.Clients[$client].Status
            $detail = $res.Clients[$client].Detail
        }
        # A full uninstall lists only the clients it deregistered; a missing one had no entry.
        if (-not $status -and $res -and $script:FullUninstall) {
            $status = 'ok'
            $detail = 'not registered'
        }
        if ($status -in @('fail', 'warn')) {
            if (-not $detail) { $detail = 'could not be removed' }
            Add-Result $n $client installed $status
            Add-Result $n $client action $detail
            continue
        }
        if ($status -ne 'ok') {
            Add-Result $n $client installed fail
            Add-Result $n $client action "armis-cli uninstall reported no result for $client; see the log"
            continue
        }
        $left = ''
        foreach ($f in @(Get-ClientFile $client $User)) {
            if ($f.Kind -ne 'json' -or -not $f.Top -or -not (Test-Path -LiteralPath $f.Path -PathType Leaf)) { continue }
            if (-not (Test-JsonOk $f.Path)) { $left = "$($f.Path) is not valid JSON"; break }
            if ((Get-JsonKey $f.Path $f.Top) -contains $script:ServerKey) { $left = "$($script:ServerKey) is still registered in $($f.Path)"; break }
        }
        Add-Result $n $client installed ok
        if ($left) {
            Add-Result $n $client verified fail
            Add-Result $n $client action $left
        } else {
            if (-not $detail) { $detail = 'removed' }
            Add-Result $n $client verified ok
            Add-Result $n $client action $detail
        }
    }

    # The user environment serves every client: keep it while any client stays registered.
    $keep = $false
    foreach ($client in $script:AllClients) { if ($targets -notcontains $client) { $keep = $true } }
    if ($script:FullUninstall -or -not $keep) {
        Remove-UserEnvironment $User
        Remove-NetworkEnv $User
        if ($script:FullUninstall) { Remove-PrivatePython $User }
    }

    if ($script:EnabledExtras -contains 'jetbrains' -and -not $script:DryRunMode) {
        foreach ($p in @(Split-PathList $script:Cfg.ARMIS_JETBRAINS_PROJECTS)) {
            if (-not (Test-OwnedBy $p $User)) { continue }
            $cfg = Join-Path $p '.jb-mcp.json'
            if (-not (Test-Path -LiteralPath $cfg -PathType Leaf)) { continue }
            $r = Invoke-UserOp $User 'jb-delserver' @($cfg, 'mcpServers', $script:ServerKey)
            if (-not $r.Ok) {
                Add-Result $n jetbrains installed fail
                Add-Result $n jetbrains action "could not remove $($script:ServerKey) from $cfg (invalid JSON or not writable)"
            } elseif ($r.Output.Trim() -eq 'absent') {
                Add-Result $n jetbrains installed ok
                Add-Result $n jetbrains action "not registered in $cfg"
            } else {
                Add-Result $n jetbrains installed ok
                Add-Result $n jetbrains action "removed from $cfg"
            }
        }
    }

    if (-not $script:DryRunMode) {
        foreach ($f in @((Join-PathPart @($User.Home, '.armis', 'plugins', 'armis-appsec-mcp', '.env.bak')),
                (Join-PathPart @($User.Home, '.armis', 'plugins', 'armis-knowledge-mcp', 'prod', '.env.bak')))) {
            if (Test-Path -LiteralPath $f) { $null = Invoke-UserOp $User 'remove' @($f) }
        }
    }
}

# ---- settings that need no user ---------------------------------------------

# Add-SettingNote: report choices that leave something out, once per run.
function Add-SettingNote {
    if ($script:Cfg.ARMIS_WITH_KNOWLEDGE -eq '1' -and $script:WithKnowledge -eq '0') {
        Add-Result '-' knowledge detected yes
        Add-Result '-' knowledge installed skip
        Add-Result '-' knowledge action 'Armis Knowledge is not available in region eu1; not installed'
    }
    if ($script:Cfg.ARMIS_AGENT_HOOKS -eq 'off' -and $script:Cfg.ARMIS_HOOK_ENABLE -ne '1' -and $script:EnabledExtras -notcontains 'hook') {
        Add-Result '-' commit-gate installed warn
        Add-Result '-' commit-gate action 'ARMIS_AGENT_HOOKS=off and ARMIS_HOOK_ENABLE=0: nothing blocks a commit, push or pull request that was not scanned'
    }
}

# ---- report -----------------------------------------------------------------

# Get-ExitCode: 3 > 2 > 1 > 0
function Get-ExitCode {
    if ($script:ForcedExit -ne 0) { return $script:ForcedExit }
    if (@($script:Results | Where-Object { $_.Field -eq 'verified' -and $_.Value -eq 'fail' }).Count) { return 2 }
    if (@($script:Results | Where-Object { $_.Field -in @('installed', 'auth', 'verified') -and $_.Value -in @('fail', 'warn') }).Count) { return 1 }
    return 0
}

# New-ResultTable: one row per (user, component): User Component Detected
# Installed Auth Verified Action.
function New-ResultTable {
    $rank = @{ '' = 0; 'skip' = 1; 'ok' = 2; 'warn' = 3; 'fail' = 4 }
    $auth = @{}
    $uact = @{}
    $order = New-Object System.Collections.Generic.List[string]
    $rows = @{}
    foreach ($r in $script:Results) {
        if ($r.Component -eq '_user') {
            if ($r.Field -eq 'auth') { $auth[$r.User] = $r.Value }
            if ($r.Field -eq 'action') {
                if ($uact[$r.User]) { $uact[$r.User] += "; $($r.Value)" } else { $uact[$r.User] = $r.Value }
            }
            continue
        }
        $k = "$($r.User)`t$($r.Component)"
        if (-not $rows.ContainsKey($k)) {
            $rows[$k] = [pscustomobject]@{ User = $r.User; Component = $r.Component; Detected = ''; Installed = ''; Auth = ''; Verified = ''; Action = '' }
            $order.Add($k)
        }
        $row = $rows[$k]
        $rv = 0
        if ($rank.ContainsKey($r.Value)) { $rv = $rank[$r.Value] }
        switch ($r.Field) {
            'action' { if ($row.Action) { $row.Action += "; $($r.Value)" } else { $row.Action = $r.Value } }
            'detected' { $row.Detected = $r.Value }
            'installed' { if ($rv -ge $rank[$row.Installed]) { $row.Installed = $r.Value } }
            'verified' { if ($rv -ge $rank[$row.Verified]) { $row.Verified = $r.Value } }
        }
    }
    $noAuth = @('armis-cli', 'preflight', 'cli-path', 'user-env', 'network-env', 'corporate-ca', 'python', 'git-bash')
    $out = foreach ($k in $order) {
        $row = $rows[$k]
        if ($auth.ContainsKey($row.User) -and $noAuth -notcontains $row.Component -and $row.Detected -ne 'no') { $row.Auth = $auth[$row.User] }
        if ($row.Component -eq 'mcp-server' -and $uact[$row.User]) {
            if ($row.Action) { $row.Action += "; $($uact[$row.User])" } else { $row.Action = $uact[$row.User] }
        }
        $row
    }
    return @($out)
}

function Show-Matrix {
    param([object[]]$Table, [string]$Endpoint)
    $view = foreach ($r in $Table) {
        $i = $r.Installed
        if ($r.Detected -eq 'no' -and $i -eq 'skip') { $i = 'skip (not installed)' }
        $u = $r.User
        if ($u -eq '-') { $u = '(machine)' }
        $dash = { param($v) if ($v) { $v } else { '-' } }
        [pscustomobject]([ordered]@{
                Endpoint = $Endpoint; User = $u; Component = $r.Component; Detected = (& $dash $r.Detected)
                Installed = (& $dash $i); Auth = (& $dash $r.Auth); Verified = (& $dash $r.Verified); 'Action needed' = (& $dash $r.Action)
            })
    }
    $text = (@($view) | Format-Table -AutoSize -Wrap | Out-String -Width 4096).TrimEnd()
    foreach ($line in ($text -split "`r?`n")) { Write-Out $line }
}

function Write-Report {
    param([object[]]$Table, [string]$Endpoint, [string]$Serial, [int]$Code, [string]$Status)
    $json = ($script:Cfg.ARMIS_REPORT_PATH -replace '\.json$', '') + '.json'
    $dir = Split-Path -Parent $json
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $mode = 'install'
    if ($script:UninstallMode) { $mode = 'uninstall' }
    $mcp = $script:Cfg.ARMIS_MCP_VERSION
    if (-not $mcp) { $mcp = 'latest' }
    $hooks = $script:Cfg.ARMIS_AGENT_HOOKS
    if (-not $hooks) { $hooks = 'unchanged' }
    $proxy = $script:ProxyUrl
    if (-not $proxy) { $proxy = 'none' }
    $components = @($Table | ForEach-Object {
            [ordered]@{ user = $_.User; component = $_.Component; detected = $_.Detected; installed = $_.Installed; auth = $_.Auth; verified = $_.Verified; action = $_.Action }
        })
    $doc = [ordered]@{
        endpoint = $Endpoint; serial = $Serial; timestamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        script_version = $script:ScriptVersion; cli_version = $script:Cfg.ARMIS_CLI_VERSION; mcp_version = $mcp
        region = $script:Cfg.ARMIS_REGION; agent_hooks = $hooks; proxy = (ConvertTo-MaskedUrl $proxy); proxy_source = $script:ProxySource
        cosign_verified = $script:CliCosign; mode = $mode; exit_code = $Code; status = $Status; components = $components
    }
    [IO.File]::WriteAllText($json, (Protect-Text (ConvertTo-Json -InputObject $doc -Depth 5)) + "`n", (New-Object Text.UTF8Encoding $false))
    Write-SetupLog "report: $json"
}

function Get-Serial {
    if (-not $script:OnWindows) { return '' }
    $b = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue
    if ($b) { return [string]$b.SerialNumber }
    return ''
}

function Invoke-ReportStage {
    $table = New-ResultTable
    $code = Get-ExitCode
    switch ($code) {
        0 { $status = 'ok' }
        1 { $status = 'partial' }
        default { $status = 'failed' }
    }
    $endpoint = $env:COMPUTERNAME
    if (-not $endpoint) { $endpoint = [Net.Dns]::GetHostName() }
    Show-Matrix $table $endpoint
    $failing = @($table | Where-Object {
            $_.Installed -in @('fail', 'warn') -or $_.Auth -in @('fail', 'warn') -or $_.Verified -in @('fail', 'warn')
        }).Count
    if ($script:DryRunMode) {
        Write-SetupLog '[dry-run] no report written'
    } elseif ($script:Cfg.ARMIS_REPORT_PATH) {
        try { Write-Report $table $endpoint (Get-Serial) $code $status } catch { Write-SetupWarning "could not write the report to $($script:Cfg.ARMIS_REPORT_PATH)" }
    }
    Write-Out "ARMIS_STATUS=$status components=$($table.Count) failing=$failing"
    $script:FinalCode = $code
}

# ---- work and log directories ---------------------------------------------

# Set-ProtectedAcl DIR READERS: only SYSTEM and Administrators may change DIR;
# READERS (SIDs) may read it. Users can create files in %ProgramData%, which
# this keeps out of the directories SYSTEM works in.
function Set-ProtectedAcl {
    param([string]$Dir, [string[]]$Readers)
    if (-not $script:OnWindows) { return }
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule (New-Object Security.Principal.SecurityIdentifier $sid), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    foreach ($sid in $Readers) {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule (New-Object Security.Principal.SecurityIdentifier $sid), 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    Set-Acl -LiteralPath $Dir -AclObject $acl
}

function New-WorkDir {
    if ($script:IsSystem) {
        $base = Join-Path $env:ProgramData 'Armis'
        if (-not (Test-Path -LiteralPath $base)) { New-Item -ItemType Directory -Path $base -Force | Out-Null }
        $d = Join-Path $base "setup-$([guid]::NewGuid().ToString('N').Substring(0, 12))"
        New-Item -ItemType Directory -Path $d | Out-Null
        Set-ProtectedAcl $d @('S-1-5-32-545')
    } else {
        $d = Join-Path ([IO.Path]::GetTempPath()) "armis-setup.$([guid]::NewGuid().ToString('N').Substring(0, 12))"
        New-Item -ItemType Directory -Path $d | Out-Null
    }
    $script:Work = $d
}

function Remove-WorkDir {
    if ($script:Work -and (Test-Path -LiteralPath $script:Work)) {
        Remove-Item -LiteralPath $script:Work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# ---- arguments ---------------------------------------------------------------

function Show-Usage {
    $lines = [IO.File]::ReadAllLines($script:ScriptPath)
    foreach ($l in ($lines | Select-Object -Skip 1)) {
        if ($l -match '^param\(') { break }
        Write-Out ($l -replace '^# ?', '')
    }
    Write-Out ''
    Write-Out 'Configuration (environment variables):'
    $on = $false
    foreach ($l in $lines) {
        if ($l -match '# ---- CONFIG BEGIN') { $on = $true; continue }
        if ($l -match '# ---- CONFIG END') { break }
        if ($on) { Write-Out ($l -replace '^    ', '') }
    }
}

function Initialize-Run {
    param([switch]$DryRun, [switch]$Uninstall, [switch]$NonInteractive, [string[]]$Only = @(), [string[]]$Skip = @(),
        [string]$Report = '', [switch]$Bundle, [switch]$Verbose, [switch]$Help)
    if ($Help) {
        Show-Usage
        $script:SkipReport = $true
        throw $script:ExitMarker
    }
    Read-Config
    $cfg = $script:Cfg
    $script:DryRunMode = [bool]$DryRun
    $script:UninstallMode = [bool]$Uninstall
    $script:VerboseMode = [bool]$Verbose
    $script:WantBundle = [bool]$Bundle
    $script:OnlyList = @(Split-List $Only)
    $script:SkipList = @(Split-List $Skip)
    if ($Report) { $cfg.ARMIS_REPORT_PATH = $Report }
    $script:IsSystem = Test-IsSystem
    $script:OS = Get-OSInfo
    $script:NonInteractiveMode = ([bool]$NonInteractive -or $script:IsSystem -or -not (Test-Interactive))

    if ($cfg.ARMIS_TENANT_ID) { $env:ARMIS_TENANT_ID = $cfg.ARMIS_TENANT_ID }
    if ($cfg.ARMIS_REGION) { $env:ARMIS_REGION = $cfg.ARMIS_REGION }
    if ($cfg.ARMIS_AGENT_HOOKS) { $env:ARMIS_AGENT_HOOKS = $cfg.ARMIS_AGENT_HOOKS }
    if ($cfg.ARMIS_API_URL) { $env:ARMIS_API_URL = $cfg.ARMIS_API_URL }
    # The release is pinned; a check on every command would also call GitHub.
    $env:ARMIS_NO_UPDATE_CHECK = '1'

    foreach ($n in @($script:OnlyList) + @($script:SkipList)) {
        if ($script:ValidNames -notcontains $n) { Stop-Usage "unknown component '$n' (valid: $($script:ValidNames -join ' '))" }
    }
    $clients = @(Split-List $cfg.ARMIS_CLIENTS)
    foreach ($n in $clients) {
        if ($script:AllClients -notcontains $n) { Stop-Usage "unknown client '$n' in ARMIS_CLIENTS (valid: $($script:AllClients -join ' '))" }
    }

    if ($cfg.ARMIS_AUTH_MODE -notin @('client-credentials', 'sso')) { Stop-Usage 'ARMIS_AUTH_MODE must be client-credentials or sso' }
    if ($cfg.ARMIS_SSO_LOGIN -notin @('auto', 'now', 'skip')) { Stop-Usage 'ARMIS_SSO_LOGIN must be auto, now or skip' }
    if ($cfg.ARMIS_AGENT_HOOKS -notin @('', 'on', 'off')) { Stop-Usage 'ARMIS_AGENT_HOOKS must be on or off' }
    if ($cfg.ARMIS_INSTALL_PYTHON -notin @('auto', '0')) { Stop-Usage 'ARMIS_INSTALL_PYTHON must be auto or 0' }
    if ($cfg.ARMIS_INSTALL_GIT -notin @('auto', '0')) { Stop-Usage 'ARMIS_INSTALL_GIT must be auto or 0' }
    foreach ($mirror in @('PYTHON', 'GIT')) {
        $uk = "ARMIS_${mirror}_URL"
        $sk = "ARMIS_${mirror}_SHA256"
        if (-not $cfg[$uk] -and -not $cfg[$sk]) { continue }
        if (-not $cfg[$uk] -or -not $cfg[$sk]) { Stop-Usage "set $uk and $sk together" }
        if ($cfg[$uk] -notmatch '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?/[A-Za-z0-9._~/%+-]*$') {
            Stop-Usage "$uk must be an https:// URL with no query or credentials"
        }
        $cfg[$sk] = $cfg[$sk].ToLowerInvariant()
        if ($cfg[$sk] -notmatch '^[0-9a-f]{64}$') { Stop-Usage "$sk must be 64 hex characters" }
    }
    foreach ($v in @('ARMIS_ALLOW_LATEST', 'ARMIS_HOOK_ENABLE', 'ARMIS_HOOK_FAIL_OPEN', 'ARMIS_WITH_KNOWLEDGE', 'ARMIS_SAMPLE_SCAN',
            'ARMIS_KEEP_CREDENTIALS', 'ARMIS_REMOVE_CLI', 'ARMIS_REQUIRE_COSIGN', 'ARMIS_CREDENTIALS_IN_ENV')) {
        if ($cfg[$v] -notin @('0', '1')) { Stop-Usage "$v must be 0 or 1" }
    }
    if ($cfg.ARMIS_TENANT_ID) { Assert-Ident ARMIS_TENANT_ID $cfg.ARMIS_TENANT_ID }
    if ($cfg.ARMIS_REGION) { Assert-Ident ARMIS_REGION $cfg.ARMIS_REGION }
    if ($cfg.ARMIS_API_URL -and $cfg.ARMIS_API_URL -notmatch '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$') {
        Stop-Usage "ARMIS_API_URL must be an https:// URL with no query or credentials: '$($cfg.ARMIS_API_URL)'"
    }
    if ($cfg.ARMIS_INSTALLER_SHA256) {
        $cfg.ARMIS_INSTALLER_SHA256 = $cfg.ARMIS_INSTALLER_SHA256.ToLowerInvariant()
        if ($cfg.ARMIS_INSTALLER_SHA256 -notmatch '^[0-9a-f]{64}$') { Stop-Usage 'ARMIS_INSTALLER_SHA256 must be 64 hex characters' }
    }
    if ($cfg.ARMIS_PROXY -and $cfg.ARMIS_PROXY -ne 'none' -and $cfg.ARMIS_PROXY -notmatch '^(https?://)?([^/@\s]+@)?[A-Za-z0-9.-]+(:[0-9]{1,5})?/?$') {
        Stop-Usage "ARMIS_PROXY must be none or an http(s)://host:port URL"
    }
    if ($cfg.ARMIS_CA_FILE -and -not $script:UninstallMode -and -not (Test-Path -LiteralPath $cfg.ARMIS_CA_FILE -PathType Leaf)) {
        Stop-Usage "ARMIS_CA_FILE is not a file: '$($cfg.ARMIS_CA_FILE)'"
    }
    if ($cfg.ARMIS_MCP_VERSION) {
        $cfg.ARMIS_MCP_VERSION = $cfg.ARMIS_MCP_VERSION -replace '^v', ''
        if ($cfg.ARMIS_MCP_VERSION -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$') { Stop-Usage 'ARMIS_MCP_VERSION must look like 1.5.0' }
    }

    if (-not $script:UninstallMode) {
        if (-not $cfg.ARMIS_CLI_VERSION) {
            if ($script:NonInteractiveMode -and $cfg.ARMIS_ALLOW_LATEST -ne '1') {
                Stop-Usage 'ARMIS_CLI_VERSION is required with -NonInteractive (or set ARMIS_ALLOW_LATEST=1)'
            }
            $cfg.ARMIS_CLI_VERSION = 'latest'
        }
        if ($cfg.ARMIS_CLI_VERSION -ne 'latest') {
            $cfg.ARMIS_CLI_VERSION = $cfg.ARMIS_CLI_VERSION -replace '^v', ''
            if (-not (Test-ValidVersion $cfg.ARMIS_CLI_VERSION)) { Stop-Usage 'ARMIS_CLI_VERSION must look like 1.30.0' }
            if (Test-VersionLess $cfg.ARMIS_CLI_VERSION $script:MinCliVersion) {
                Stop-Usage "ARMIS_CLI_VERSION $($cfg.ARMIS_CLI_VERSION) is too old; this script needs $($script:MinCliVersion) or later"
            }
        }
        if ($cfg.ARMIS_AUTH_MODE -eq 'sso' -and -not $cfg.ARMIS_TENANT_ID) { Stop-Usage 'ARMIS_TENANT_ID is required with ARMIS_AUTH_MODE=sso' }
        switch ($cfg.ARMIS_REGION) {
            { $_ -in @('us1', 'eu1', 'au1') } { break }
            '' { Stop-Usage 'ARMIS_REGION is required: us1, eu1 or au1' }
            default { Stop-Usage "ARMIS_REGION must be us1, eu1 or au1, not '$($cfg.ARMIS_REGION)'" }
        }
        if (-not $cfg.ARMIS_MCP_VERSION -and $script:NonInteractiveMode -and $cfg.ARMIS_ALLOW_LATEST -ne '1') {
            Stop-Usage 'ARMIS_MCP_VERSION is required with -NonInteractive (or set ARMIS_ALLOW_LATEST=1)'
        }
        if ($cfg.ARMIS_AUTH_MODE -eq 'client-credentials') { Read-Credential }
    }
    if ($script:UninstallMode -or $cfg.ARMIS_AUTH_MODE -ne 'client-credentials') { Clear-AmbientCredential }

    # The clients and extras this run touches.
    $list = $clients
    if ($script:OnlyList.Count) { $list = @($script:OnlyList | Where-Object { $script:AllClients -contains $_ }) }
    $script:ClientList = @($list | Where-Object { $script:SkipList -notcontains $_ })

    $extras = @()
    foreach ($n in @('jetbrains', 'hook')) {
        if ($script:SkipList -contains $n) { continue }
        if ($script:OnlyList.Count) {
            if ($script:OnlyList -contains $n) { $extras += $n }
        } elseif ($n -eq 'jetbrains' -and $cfg.ARMIS_JETBRAINS_PROJECTS) {
            $extras += $n
        } elseif ($n -eq 'hook' -and ($cfg.ARMIS_HOOK_ENABLE -eq '1' -or ($script:UninstallMode -and $cfg.ARMIS_HOOK_REPOS))) {
            $extras += $n
        }
    }
    # A bare run (no -Only) still reports on JetBrains, as a hint that does not
    # count against the exit code.
    if (-not $script:OnlyList.Count -and $script:SkipList -notcontains 'jetbrains' -and $extras -notcontains 'jetbrains') {
        $extras += 'jetbrains'
        $script:JetBrainsHintOnly = $true
    }
    $script:EnabledExtras = $extras

    $script:WithKnowledge = $cfg.ARMIS_WITH_KNOWLEDGE
    if ($cfg.ARMIS_REGION -eq 'eu1') { $script:WithKnowledge = '0' }

    # A full uninstall (nothing selected) removes everything; -Only, -Skip or an
    # ARMIS_CLIENTS subset narrows it to those clients.
    $script:FullUninstall = -not ($script:OnlyList.Count -or $script:SkipList.Count)
    foreach ($n in $script:AllClients) { if ($clients -notcontains $n) { $script:FullUninstall = $false } }

    if ($script:IsSystem) {
        $script:CliDir = $cfg.ARMIS_INSTALL_DIR
        if (-not $script:CliDir) { $script:CliDir = Join-Path $env:ProgramFiles 'armis-cli' }
        $script:LogDir = $cfg.ARMIS_LOG_DIR
        if (-not $script:LogDir) { $script:LogDir = Join-PathPart @($env:ProgramData, 'Armis', 'Logs') }
    } else {
        $me = Get-CurrentUserInfo
        $script:CliDir = $cfg.ARMIS_INSTALL_DIR
        if (-not $script:CliDir) { $script:CliDir = Join-Path $me.LocalAppData 'armis-cli' }
        $script:LogDir = $cfg.ARMIS_LOG_DIR
        if (-not $script:LogDir) { $script:LogDir = Join-PathPart @($me.LocalAppData, 'Armis', 'Logs') }
    }
    $exe = 'armis-cli'
    if ($script:OnWindows) { $exe = 'armis-cli.exe' }
    $script:CliBin = Join-Path $script:CliDir $exe

    New-WorkDir

    if (-not $script:DryRunMode) {
        try {
            if (-not (Test-Path -LiteralPath $script:LogDir)) { New-Item -ItemType Directory -Path $script:LogDir -Force | Out-Null }
            if ($script:IsSystem -and -not $cfg.ARMIS_LOG_DIR) { Set-ProtectedAcl $script:LogDir @('S-1-5-32-545') }
            $script:LogFile = Join-Path $script:LogDir "enterprise-setup-$($script:RunTs).log"
            [IO.File]::WriteAllText($script:LogFile, '')
        } catch {
            $script:LogFile = ''
        }
        if (-not $cfg.ARMIS_REPORT_PATH -and (Test-Path -LiteralPath $script:LogDir)) {
            $cfg.ARMIS_REPORT_PATH = Join-Path $script:LogDir "enterprise-setup-$($script:RunTs)"
        }
    }

    $suffix = ''
    if ($script:DryRunMode) { $suffix = ' (dry run)' }
    $who = 'as the current user'
    if ($script:IsSystem) { $who = 'as SYSTEM' }
    Write-SetupLog "armis enterprise-setup $($script:ScriptVersion)$suffix, $who"
}

# ---- main -------------------------------------------------------------------

function Invoke-Run {
    # The proxy is read from the first user's settings, so users come first.
    $script:Users = @(Resolve-TargetUser)
    Invoke-Preflight

    if (-not $script:Users.Count) {
        Add-Result '-' users installed warn
        Add-Result '-' users action 'no user account to configure (nobody signed in?); set ARMIS_TARGET_USERS or re-run when a user is signed in'
    }

    if ($script:UninstallMode) {
        foreach ($u in $script:Users) { Invoke-UninstallStage $u }
        if ($script:Cfg.ARMIS_REMOVE_CLI -eq '1' -and $script:IsSystem -and $script:FullUninstall) {
            if ($script:DryRunMode) {
                Write-SetupLog "[dry-run] would remove $($script:CliBin)"
            } elseif (Test-Path -LiteralPath $script:CliBin) {
                Remove-Item -LiteralPath $script:CliBin -Force
                Add-Result '-' armis-cli installed ok
                Add-Result '-' armis-cli action "removed $($script:CliBin)"
            }
        }
        return
    }

    Install-Cli
    Add-SettingNote

    $first = $true
    foreach ($u in $script:Users) {
        if ($first) {
            $first = $false
            Invoke-NetworkCheck $u
        }
        Write-NetworkEnv $u
        Invoke-AuthStage $u
        Test-CliPath $u
        Invoke-McpStage $u
        Set-CaEnvironment $u
        Invoke-JetBrainsStage $u
        Invoke-HookStage $u
        Invoke-VerifyStage $u
    }
}

function Invoke-Main {
    param([switch]$DryRun, [switch]$Uninstall, [switch]$NonInteractive, [string[]]$Only = @(), [string[]]$Skip = @(),
        [string]$Report = '', [switch]$Bundle, [switch]$Verbose, [switch]$Help)
    Set-StrictMode -Version 1
    $ErrorActionPreference = 'Stop'
    Reset-State
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }
    try {
        Initialize-Run @PSBoundParameters
        Invoke-Run
    } catch {
        if ($_.Exception.Message -ne $script:ExitMarker) {
            $msg = "internal error: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
            if ($script:Work) {
                Write-SetupWarning $msg
                Add-Result '-' script installed fail
                Add-Result '-' script action $msg
                $script:ForcedExit = 2
            } else {
                [Console]::Error.WriteLine("[armis-setup] ERROR: $msg")
                $script:FinalCode = 3
                $script:SkipReport = $true
            }
        }
    }
    try {
        if (-not $script:SkipReport) { Invoke-ReportStage }
    } finally {
        Remove-WorkDir
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    # Intune runs scripts in 32-bit PowerShell unless told otherwise, which sees
    # a redirected registry and Program Files: start the 64-bit one instead.
    if ($env:PROCESSOR_ARCHITEW6432 -and [Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        $argv = @()
        foreach ($k in $PSBoundParameters.Keys) {
            $v = $PSBoundParameters[$k]
            if ($v -is [switch]) { if ($v) { $argv += "-$k" } }
            else { $argv += "-$k"; $argv += (@($v) -join ',') }
        }
        & (Join-Path $env:SystemRoot 'Sysnative\WindowsPowerShell\v1.0\powershell.exe') -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath @argv
        exit $LASTEXITCODE
    }
    if ($UserOp) { exit (Invoke-UserOpEntry $UserOp) }
    Invoke-Main @PSBoundParameters
    exit $script:FinalCode
}
