# Hermetic Pester 5 tests for scripts/enterprise-setup.ps1.
#
# The script is dot-sourced, so nothing runs on load, and Invoke-Main is called
# with a temporary profile, install and log directory per test. Everything that
# reaches outside the process (armis-cli and the installer, the network, the
# registry, the Windows proxy settings, other users' sessions) is mocked: the
# fakes below stand in for the bash stubs the .sh tests use. Runs on Windows
# PowerShell 5.1 and PowerShell 7, on Windows and elsewhere.

BeforeAll {
    . "$PSScriptRoot/../../scripts/enterprise-setup.ps1"

    $script:Secret = 'SUPERSECRET_abc123'
    $script:RealUserOp = ${function:Invoke-UserOp}
    $script:RealFindOnPath = ${function:Find-OnPath}
    $script:EnvPattern = '^(ARMIS_|HTTPS?_PROXY$|NO_PROXY$|ALL_PROXY$|CI$)'
    $script:SavedEnv = @{}
    foreach ($e in @(Get-ChildItem Env: | Where-Object { $_.Name -match $script:EnvPattern })) { $script:SavedEnv[$e.Name] = $e.Value }
    $script:Exe = ''
    if ($env:OS -eq 'Windows_NT') { $script:Exe = '.exe' }

    function Set-TestEnv {
        param([hashtable]$Values)
        foreach ($k in $Values.Keys) { [Environment]::SetEnvironmentVariable($k, $Values[$k]) }
    }

    function Clear-TestEnv {
        foreach ($e in @(Get-ChildItem Env: | Where-Object { $_.Name -match $script:EnvPattern })) {
            [Environment]::SetEnvironmentVariable($e.Name, $null)
        }
    }

    function New-TestDir {
        param([string]$Path)
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
        return $Path
    }

    function Write-TestFile {
        param([string]$Path, [string]$Content)
        New-TestDir (Split-Path -Parent $Path) | Out-Null
        [IO.File]::WriteAllText($Path, $Content)
    }

    function New-FakeUser {
        param([string]$Name = 'dev', [string]$UserHome, [bool]$Current = $true)
        return [pscustomobject]@{
            Name = $Name; Domain = 'CORP'; Home = $UserHome
            AppData = (Join-Path $UserHome 'AppData/Roaming'); LocalAppData = (Join-Path $UserHome 'AppData/Local')
            Sid = 'S-1-5-21-1-2-3-1001'; Session = 1; Current = $Current
        }
    }

    function New-Client {
        $u = $script:TestUser
        foreach ($d in @('.cursor', '.codex', '.claude', '.copilot', '.junie/mcp', '.gemini/config')) { New-TestDir (Join-Path $u.Home $d) | Out-Null }
        New-TestDir (Join-Path $u.AppData 'Code/User') | Out-Null
    }

    function Get-Backup { return @(Get-ChildItem -LiteralPath $script:TestUser.Home -Recurse -Force -File | Where-Object { $_.Name -like '*.armis-bak.*' }) }

    function Get-TreeHash {
        param([string]$Path)
        $files = @(Get-ChildItem -LiteralPath $Path -Recurse -Force -File | Sort-Object FullName)
        return (@($files | ForEach-Object { "$($_.FullName) $((Get-FileHash -LiteralPath $_.FullName).Hash)" }) -join "`n")
    }

    function Get-Report {
        $f = @(Get-ChildItem -LiteralPath $script:LogDirT -Filter 'enterprise-setup-*.json' -ErrorAction SilentlyContinue)
        if (-not $f.Count) { return $null }
        return ([IO.File]::ReadAllText($f[0].FullName) | ConvertFrom-Json)
    }

    function Get-Row {
        param([string]$Component, [string]$User = 'dev')
        return @($script:Rows | Where-Object { $_.User -eq $User -and $_.Component -eq $Component })[0]
    }

    function Get-CliCall {
        param([string]$Verb)
        return @($script:Calls | Where-Object { [IO.Path]::GetFileNameWithoutExtension($_.File) -eq 'armis-cli' -and $_.Args[0] -eq $Verb })
    }

    # Invoke-Setup PARAMS: run the script's main with PARAMS; the output, the
    # exit code and the result table are returned and kept for Get-Row.
    function Invoke-Setup {
        param([hashtable]$Params = @{})
        $sw = New-Object IO.StringWriter
        $ew = New-Object IO.StringWriter
        $oldOut = [Console]::Out
        $oldErr = [Console]::Error
        [Console]::SetOut($sw)
        [Console]::SetError($ew)
        try { Invoke-Main @Params } finally {
            [Console]::SetOut($oldOut)
            [Console]::SetError($oldErr)
        }
        $script:Rows = @(New-ResultTable)
        $logText = ''
        foreach ($f in @(Get-ChildItem -LiteralPath $script:LogDirT -Filter '*.log' -ErrorAction SilentlyContinue)) { $logText += [IO.File]::ReadAllText($f.FullName) }
        $r = [pscustomobject]@{ Code = $script:FinalCode; Out = $sw.ToString(); Err = $ew.ToString(); Log = $logText }
        $r | Add-Member All ($r.Out + $r.Err)
        if ($r.Err -match "internal error" -or $env:SETUP_TEST_DEBUG) { Write-Information $r.All -InformationAction Continue }
        return $r
    }

    # ---- fakes ---------------------------------------------------------------

    function Set-FakeServer {
        param([string]$Path, [string]$Top, [switch]$Remove)
        $o = [pscustomobject]@{}
        if (Test-Path -LiteralPath $Path) { $o = Read-JsonObject $Path }
        if (-not $o.PSObject.Properties[$Top]) { $o | Add-Member -NotePropertyName $Top -NotePropertyValue ([pscustomobject]@{}) }
        if ($Remove) { $o.$Top.PSObject.Properties.Remove('armis-appsec') }
        else { $o.$Top | Add-Member -Force -NotePropertyName 'armis-appsec' -NotePropertyValue ([pscustomobject]@{ command = 'python' }) }
        Write-TestFile $Path (ConvertTo-Json -InputObject $o -Depth 10)
    }

    function Get-FakeTarget {
        param([string]$Client, $User)
        return @(Get-ClientFile $Client $User | Where-Object { $_.Top })[0]
    }

    function Write-FakeEnv {
        param([string]$Path, [bool]$Creds)
        if ((Test-Path -LiteralPath $Path) -or -not $Creds -or -not $script:CredId) { return }
        Write-TestFile $Path "ARMIS_CLIENT_ID=$($script:CredId)`nARMIS_CLIENT_SECRET=$($script:CredSecret)`n"
    }

    function Invoke-FakeInstall {
        param($User, [string[]]$A, [bool]$Creds, $So, $Se)
        $s = $script:Stub
        $targets = @()
        $rotate = $false
        $project = ''
        for ($i = 1; $i -lt $A.Count; $i++) {
            $arg = $A[$i]
            if ($arg -eq '--project') { $i++; $project = $A[$i] }
            elseif ($arg -in @('--plugin-version', '--format')) { $i++ }
            elseif ($arg -eq '--rotate-credentials') { $rotate = $true }
            elseif (-not $arg.StartsWith('--')) { $targets += $arg }
        }
        if ($s.PythonFail) {
            [void]$Se.AppendLine('Error: no suitable Python 3.11+ interpreter found')
            [void]$So.Append('{"clients":[],"error":"no suitable Python 3.11+ interpreter found"}')
            return 1
        }
        $envFiles = @((Join-Path $User.Home '.armis/plugins/armis-appsec-mcp/.env'),
            (Join-Path $User.Home '.claude/plugins/cache/armis-appsec-mcp/armis-appsec/latest/.env'))
        Write-FakeEnv $envFiles[0] $Creds
        [void]$Se.AppendLine('MCP server v1.4.2 downloaded.')
        $clients = @()
        $failed = $false
        foreach ($t in $targets) {
            $cfg = Get-FakeTarget $t $User
            if ($s.FailTargets -contains $t) {
                if ($cfg) { Write-TestFile $cfg.Path 'garbage{' }
                $clients += [ordered]@{ client = $t; status = 'fail'; detail = 'boom' }
                $failed = $true
                continue
            }
            if ($t -eq 'continue') {
                Write-TestFile (Join-Path $User.Home '.continue/config.yaml') "mcpServers:`n  - name: armis-appsec`n"
            } elseif ($t -eq 'claude') {
                Write-FakeEnv $envFiles[1] $Creds
                Write-TestFile (Join-Path $User.Home '.claude/plugins/installed_plugins.json') '{"version":2,"plugins":{"armis-appsec@armis-appsec-mcp":[{"version":"1.4.2"}]}}'
            } elseif ($t -eq 'codex') {
                Write-TestFile (Join-Path $User.Home '.codex/config.toml') "[mcp_servers.armis_scanner]`ncommand = `"python`"`n"
            } elseif ($t -eq 'jetbrains') {
                Set-FakeServer (Join-Path $project '.jb-mcp.json') mcpServers
            } else {
                Set-FakeServer $cfg.Path $cfg.Top
                if ($s.WipeServers -eq $t) { Write-TestFile $cfg.Path '{}' }
            }
            if ($s.HookWarn -eq $t) {
                $clients += [ordered]@{ client = $t; status = 'ok'; detail = ''; hook = [ordered]@{ status = 'warn'; detail = 'adapter missing' } }
                $failed = $true
            } else {
                $clients += [ordered]@{ client = $t; status = 'ok'; detail = '' }
            }
        }
        $credStatus = 'none'
        if ($rotate) {
            foreach ($f in $envFiles) {
                if (-not (Test-Path -LiteralPath $f)) { continue }
                # Like armis-cli: the credentials are replaced, every other entry is kept.
                $other = @([IO.File]::ReadAllLines($f) | Where-Object { $_ -notmatch '^ARMIS_CLIENT_(ID|SECRET)=' })
                [IO.File]::WriteAllText($f, ((@("ARMIS_CLIENT_ID=$($script:CredId)", "ARMIS_CLIENT_SECRET=$($script:CredSecret)") + $other) -join "`n") + "`n")
                Remove-Item -LiteralPath "$f.bak" -Force -ErrorAction SilentlyContinue
                $credStatus = 'rotated'
            }
        }
        [void]$So.Append((ConvertTo-Json -Compress -Depth 6 -InputObject ([ordered]@{ clients = $clients; credentials = [ordered]@{ status = $credStatus; files = @() } })))
        if ($failed) { return $s.FailExit }
        return 0
    }

    function Invoke-FakeUninstall {
        param($User, [string[]]$A, $So, $Se)
        $s = $script:Stub
        if ($s.UninstallNoJson) { [void]$Se.AppendLine('panic: boom'); return 2 }
        $targets = @()
        for ($i = 1; $i -lt $A.Count; $i++) {
            if ($A[$i] -eq '--format') { $i++; continue }
            if (-not $A[$i].StartsWith('--')) { $targets += $A[$i] }
        }
        if (-not $targets.Count) {
            $targets = @('cursor', 'vscode', 'vscode-insiders', 'copilot', 'antigravity', 'junie', 'windsurf', 'zed', 'cline', 'amazonq', 'roocode', 'claude-desktop')
        }
        $clients = @()
        foreach ($t in $targets) {
            $cfg = Get-FakeTarget $t $User
            if ($s.UninstallKeep -ne $t -and $cfg -and (Test-Path -LiteralPath $cfg.Path)) { Set-FakeServer $cfg.Path $cfg.Top -Remove }
            $clients += [ordered]@{ client = $t; status = 'ok'; detail = 'removed' }
        }
        [void]$So.Append((ConvertTo-Json -Compress -Depth 5 -InputObject ([ordered]@{ clients = $clients; warnings = @() })))
        return 0
    }

    function Invoke-FakeCli {
        param($User, [string[]]$A, [string]$Cwd, [bool]$Creds, $So, $Se)
        $s = $script:Stub
        switch ($A[0]) {
            '--version' { [void]$So.AppendLine("armis-cli version $($s.CliVersion) (commit: none, built: unknown)"); return 0 }
            'install' { return (Invoke-FakeInstall $User $A $Creds $So $Se) }
            'uninstall' { return (Invoke-FakeUninstall $User $A $So $Se) }
            'auth' {
                if ($A[1] -eq 'whoami') {
                    if ($s.EchoSecret) { [void]$Se.AppendLine("debug: ARMIS_CLIENT_SECRET=$($script:CredSecret)") }
                    if ($s.WhoamiFail) { [void]$Se.AppendLine('Error: unauthorized'); return 1 }
                    [void]$Se.AppendLine('Tenant: acme')
                    return 0
                }
                return $s.LoginRc
            }
            'mcp' {
                if ($A -contains '--network') {
                    if ($s.NetworkFail) { [void]$Se.AppendLine('TLS handshake failed'); return 1 }
                    return 0
                }
                $i = [array]::IndexOf($A, '--bundle-path')
                if ($i -ge 0) { Write-TestFile $A[$i + 1] 'zip' }
                [void]$So.Append($s.DoctorJson)
                return $s.DoctorExit
            }
            'scan' {
                if ($s.ScanFail) { [void]$Se.AppendLine('scan failed'); return 1 }
                [void]$So.Append('{"findings":[]}')
                return 0
            }
            'hook' {
                $hook = Join-Path $Cwd '.git/hooks/pre-commit'
                if ($A -contains '--remove') { Remove-Item -LiteralPath $hook -ErrorAction SilentlyContinue }
                else { Write-TestFile $hook "#!/bin/sh`nexit 0`n" }
                return 0
            }
        }
        return 0
    }

    function Invoke-FakeInstaller {
        param([string[]]$A, $So)
        $s = $script:Stub
        $s.InstallerRuns++
        $ver = $A[[array]::IndexOf($A, '-Version') + 1] -replace '^v', ''
        if ($s.InstallerRc -ne 0) { [void]$So.AppendLine('Installation failed'); return $s.InstallerRc }
        Write-TestFile $script:CliBin ''
        $s.CliVersion = $ver
        [void]$So.AppendLine($s.InstallerOutput)
        return 0
    }

    # A file operation as another user: the script copy really runs it, in a
    # child PowerShell, unless it edits the registry.
    function Invoke-FakeUserOp {
        param([string[]]$A, [hashtable]$OpEnv, [string]$OutFile, [string]$ErrFile)
        if ($A[[array]::IndexOf($A, '-UserOp') + 1] -like 'user-env*') { [IO.File]::WriteAllText($OutFile, ''); return 0 }
        $env:ARMIS_SETUP_OP_ARGS = $OpEnv['ARMIS_SETUP_OP_ARGS']
        try {
            $p = Start-Process -FilePath (Get-Process -Id $PID).Path -ArgumentList (ConvertTo-CommandLine $A) -NoNewWindow -Wait -PassThru `
                -RedirectStandardOutput $OutFile -RedirectStandardError $ErrFile
        } finally {
            $env:ARMIS_SETUP_OP_ARGS = $null
        }
        return $p.ExitCode
    }

    function Invoke-FakeCommand {
        param($User, [string]$File, [string[]]$Arguments, [switch]$Creds, [string]$Cwd, [string]$OutFile, [hashtable]$Env)
        $ErrorActionPreference = 'Continue'
        $script:Seq++
        $script:LastOut = Join-Path $script:Work "out.$($script:Seq)"
        $u = $User
        if (-not $u) { $u = $script:TestUser }
        $A = @($Arguments)
        $copy = @{}
        if ($Env) { foreach ($k in $Env.Keys) { $copy[$k] = $Env[$k] } }
        $script:Calls.Add([pscustomobject]@{
                User = $u.Name; AsSelf = (-not $User); File = $File; Args = $A; Creds = [bool]$Creds; Env = $copy; Cwd = $Cwd
                NoUpdateCheck = $env:ARMIS_NO_UPDATE_CHECK; AgentHooks = $env:ARMIS_AGENT_HOOKS; ApiUrl = $env:ARMIS_API_URL
                Proxy = $env:HTTPS_PROXY; NoSystemProxy = $env:ARMIS_NO_SYSTEM_PROXY; SecretInEnv = [bool]$env:ARMIS_CLIENT_SECRET
            })
        $so = New-Object Text.StringBuilder
        $se = New-Object Text.StringBuilder
        $outPath = $script:LastOut
        if ($OutFile) { $outPath = $OutFile }
        $leaf = [IO.Path]::GetFileNameWithoutExtension($File)
        if ($leaf -eq 'armis-cli') {
            try {
                $ErrorActionPreference = 'Stop'
                $rc = Invoke-FakeCli $u $A $Cwd ([bool]$Creds) $so $se
            } catch {
                [void]$se.AppendLine("fake armis-cli broke: $_ $($_.ScriptStackTrace)")
                $rc = 99
            }
            $ErrorActionPreference = 'Continue'
        } elseif ($leaf -in @('powershell', 'pwsh') -and $A -contains '-UserOp') {
            $rc = Invoke-FakeUserOp $A $copy $outPath "$($script:LastOut).err"
            $errText = Get-FileText "$($script:LastOut).err"
            if ($outPath -eq $script:LastOut) { $errText = (Get-FileText $outPath) + $errText }
            [IO.File]::WriteAllText($script:LastOut, $errText)
            $script:LastRc = $rc
            return
        } elseif ($leaf -in @('powershell', 'pwsh') -and $A -contains '-File') {
            $rc = Invoke-FakeInstaller $A $so
        } elseif ($leaf -eq 'git-setup') {
            $script:Stub.GitRuns += , $A
            $rc = $script:Stub.GitRc
            if ($rc -eq 0) { $script:Stub.GitOk = $true }
        } elseif ($leaf -eq 'git') {
            if (Test-Path -LiteralPath (Join-Path $A[1] '.git')) { [void]$so.AppendLine('.git/hooks'); $rc = 0 }
            else { [void]$se.AppendLine('fatal: not a git repository'); $rc = 128 }
        } else {
            [void]$se.AppendLine("not found: $File")
            $rc = 127
        }
        if ($OutFile) {
            [IO.File]::WriteAllText($OutFile, $so.ToString())
            [IO.File]::WriteAllText($script:LastOut, $se.ToString())
        } else {
            [IO.File]::WriteAllText($script:LastOut, $so.ToString() + $se.ToString())
        }
        $script:LastRc = $rc
    }

    function Get-FakeProbe {
        param([string]$Url)
        $h = ([Uri]$Url).Host
        $p = $script:Stub.Probes[$h]
        if ($p) { return $p }
        return [pscustomobject]@{ Stage = 'ok'; Code = 200; ConnectCode = 0; ContentType = 'text/html'; Issuer = 'DigiCert'; Error = '' }
    }

    function Invoke-FakeDownload {
        param([string]$Url, [string]$OutFile)
        $script:Downloads.Add($Url)
        if ($script:Stub.DownloadFail) { return 'The remote name could not be resolved' }
        if ($script:Stub.Wpad.ContainsKey($Url)) { [IO.File]::WriteAllText($OutFile, $script:Stub.Wpad[$Url]); return '' }
        if ($Url -match 'wpad|\.pac$') { return 'The remote server returned an error: (404) Not Found.' }
        if ($Url -like '*.tar.gz') { [IO.File]::WriteAllBytes($OutFile, $script:Stub.PythonBytes); return '' }
        if ($Url -like '*.exe') { [IO.File]::WriteAllBytes($OutFile, $script:Stub.GitBytes); return '' }
        [IO.File]::WriteAllText($OutFile, $script:Stub.InstallerText)
        return ''
    }

    function New-PythonArchive {
        $src = New-TestDir (Join-Path $script:T 'pysrc/python')
        Write-TestFile (Join-Path $src 'python.exe') 'fake'
        $tgz = Join-Path $script:T 'python.tar.gz'
        & (Get-TarExe) -czf $tgz -C (Split-Path -Parent $src) python
        return [IO.File]::ReadAllBytes($tgz)
    }

    function Get-Sha256 {
        param([byte[]]$Bytes)
        $sha = [Security.Cryptography.SHA256]::Create()
        return ([BitConverter]::ToString($sha.ComputeHash($Bytes)) -replace '-', '').ToLowerInvariant()
    }
}

AfterAll {
    Clear-TestEnv
    Set-TestEnv $script:SavedEnv
}

Describe 'enterprise-setup.ps1' {
    BeforeEach {
        $script:T = New-TestDir (Join-Path $TestDrive ([guid]::NewGuid().ToString('N').Substring(0, 8)))
        $script:BinDir = New-TestDir (Join-Path $script:T 'bin')
        $script:LogDirT = Join-Path $script:T 'logs'
        $script:TestUser = New-FakeUser -UserHome (New-TestDir (Join-Path $script:T 'home'))
        New-TestDir $script:TestUser.LocalAppData | Out-Null
        $script:UserPath = @($script:BinDir)
        $script:MachinePath = @()
        $script:Calls = New-Object System.Collections.Generic.List[object]
        $script:Downloads = New-Object System.Collections.Generic.List[string]
        $script:Dials = New-Object System.Collections.Generic.List[string]
        $script:UserEnvOps = New-Object System.Collections.Generic.List[object]
        $script:Procs = @()
        $script:Stub = @{
            CliVersion = '1.30.0'; PythonFail = $false; FailTargets = @(); WipeServers = ''; HookWarn = ''; FailExit = 1
            UninstallNoJson = $false; UninstallKeep = ''; WhoamiFail = $false; EchoSecret = $false; LoginRc = 1
            NetworkFail = $false; DoctorJson = '{"checks":[{"component":"scanner","name":"python venv","status":"ok","detail":"ok"}]}'
            DoctorExit = 0; ScanFail = $false; InstallerRuns = 0; InstallerRc = 0
            InstallerOutput = "Verifying signature with cosign...`nSignature verified`narmis-cli installed"
            InstallerText = '# install.ps1'; DownloadFail = $false; PythonBytes = [byte[]]@(1, 2, 3)
            GitBytes = [byte[]]@(4, 5, 6); GitRc = 0; GitRuns = @(); GitOk = $false
            Probes = @{}; Pac = $null; NoPython = $false; Cosign = $false; Latest = ''
            TcpDown = @(); DhcpPac = ''; DnsDomains = @(); Wpad = @{}; WinHttp = $null
            Inet = [pscustomobject]@{ ProxyEnable = 0; ProxyServer = ''; ProxyOverride = ''; AutoConfigURL = ''; AutoDetect = $false }
        }

        Clear-TestEnv
        Set-TestEnv @{
            ARMIS_INSTALL_DIR = $script:BinDir; ARMIS_LOG_DIR = $script:LogDirT; ARMIS_CLI_VERSION = '1.30.0'
            ARMIS_SAMPLE_SCAN = '0'; ARMIS_CLIENT_ID = 'test-id'; ARMIS_CLIENT_SECRET = $script:Secret
            ARMIS_REGION = 'us1'; ARMIS_MCP_VERSION = '1.4.2'
        }
        Write-TestFile (Join-Path $script:BinDir "armis-cli$($script:Exe)") ''

        Mock Get-OSInfo { [pscustomobject]@{ Windows = $true; Build = 22631; Arch = 'AMD64'; Caption = 'Microsoft Windows 11 Enterprise' } }
        Mock Test-IsSystem { $false }
        Mock Test-Interactive { $false }
        Mock Get-CurrentUserInfo { $script:TestUser }
        Mock Get-Serial { 'SER123' }
        Mock Get-MachinePathEntry { $script:MachinePath }
        Mock Get-UserPathEntry { $script:UserPath }
        Mock Get-InternetSetting { $script:Stub.Inet }
        Mock Get-WinHttpDefaultProxy { $script:Stub.WinHttp }
        Mock Get-PacAnswer {
            $out = [ordered]@{}
            foreach ($h in $Hosts) { $out[$h] = & $script:Stub.Pac $h }
            $out
        }
        Mock Invoke-HostProbe { Get-FakeProbe $Url }
        Mock Invoke-Download { Invoke-FakeDownload $Url $OutFile }
        Mock Get-RedirectTarget { $script:Stub.Latest }
        Mock Test-Cosign { $script:Stub.Cosign }
        Mock Test-TcpPort {
            $script:Dials.Add("${HostName}:$Port")
            $script:Stub.TcpDown -notcontains "${HostName}:$Port"
        }
        Mock Get-DhcpPacUrl { $script:Stub.DhcpPac }
        Mock Get-DnsSearchDomain { $script:Stub.DnsDomains }
        Mock Get-UserProcess { $script:Procs }
        Mock Initialize-Native { }
        Mock Get-PathOwner { 'CORP\dev' }
        Mock Test-CredentialFileAccess { '' }
        Mock Test-GitBash { $true }
        Mock Find-UserPython {
            if ($script:Stub.NoPython -and -not (Test-Path -LiteralPath (Join-Path (Get-PrivatePythonDir $User) $script:PythonMark))) { return '' }
            return 'C:\Python312\python.exe'
        }
        Mock Invoke-InteractiveLogin { $script:Stub.LoginRc }
        Mock Invoke-AsUser { Invoke-FakeCommand -User $User -File $File -Arguments $Arguments -Creds:$Creds -Cwd $Cwd -OutFile $OutFile -Env $Env }
        Mock Invoke-UserOp { & $script:RealUserOp -User $User -Name $Name -Arguments $Arguments }
        Mock Find-OnPath { & $script:RealFindOnPath -Dirs $Dirs -Name $Name }
        Mock Invoke-UserOp -ParameterFilter { $Name -in @('user-env', 'user-env-remove') } {
            $script:UserEnvOps.Add([pscustomobject]@{ User = $User.Name; Name = $Name; Arguments = $Arguments })
            [pscustomobject]@{ Ok = $true; Output = '' }
        }
    }

    Context 'arguments' {
        It 'an unknown component in -Only exits 3' {
            $r = Invoke-Setup @{ Only = @('bogus') }
            $r.Code | Should -Be 3
            $r.Err | Should -Match "unknown component 'bogus'"
        }

        It 'an unknown client in ARMIS_CLIENTS exits 3' {
            $env:ARMIS_CLIENTS = 'cursor nope'
            (Invoke-Setup).Code | Should -Be 3
        }

        It '-NonInteractive without a CLI version exits 3' {
            $env:ARMIS_CLI_VERSION = $null
            $r = Invoke-Setup @{ NonInteractive = $true }
            $r.Code | Should -Be 3
            $r.Err | Should -Match 'ARMIS_CLI_VERSION is required'
            $script:Calls.Count | Should -Be 0
        }

        It 'ARMIS_ALLOW_LATEST permits an unpinned CLI' {
            $env:ARMIS_CLI_VERSION = $null
            $env:ARMIS_ALLOW_LATEST = '1'
            $script:Stub.Latest = 'https://github.com/ArmisSecurity/armis-cli/releases/tag/v1.30.0'
            (Invoke-Setup).Code | Should -Be 0
        }

        It '-Help prints the usage and the config block' {
            $r = Invoke-Setup @{ Help = $true }
            $r.Code | Should -Be 0
            $r.Out | Should -Match 'Exit codes: 0 ok'
            $r.Out | Should -Match 'ARMIS_PROXY'
            $r.Out | Should -Not -Match 'CONFIG BEGIN'
        }

        It 'a tenant ID with a quote is rejected before anything is written' {
            $env:ARMIS_TENANT_ID = "acme'x"
            (Invoke-Setup).Code | Should -Be 3
            $script:UserEnvOps.Count | Should -Be 0
        }

        It 'ARMIS_API_URL must be https' {
            $env:ARMIS_API_URL = 'http://api.example'
            (Invoke-Setup).Code | Should -Be 3
        }

        It 'an https ARMIS_API_URL with a port and path is accepted and reaches armis-cli' {
            New-Client
            $env:ARMIS_API_URL = 'https://api.example:8443/moose'
            (Invoke-Setup).Code | Should -Be 0
            @(Get-CliCall install)[0].ApiUrl | Should -Be 'https://api.example:8443/moose'
        }

        It 'a CLI version older than the minimum is rejected before any download' {
            $env:ARMIS_CLI_VERSION = '1.29.9'
            (Invoke-Setup).Code | Should -Be 3
            $script:Downloads.Count | Should -Be 0
        }

        It 'an install without ARMIS_REGION exits 3' {
            $env:ARMIS_REGION = $null
            $r = Invoke-Setup
            $r.Code | Should -Be 3
            $r.Err | Should -Match 'ARMIS_REGION is required'
        }

        It 'an unknown ARMIS_REGION exits 3' {
            $env:ARMIS_REGION = 'mars1'
            (Invoke-Setup).Code | Should -Be 3
        }

        It '-NonInteractive without an MCP pin exits 3' {
            $env:ARMIS_MCP_VERSION = $null
            $r = Invoke-Setup @{ NonInteractive = $true }
            $r.Code | Should -Be 3
            $r.Err | Should -Match 'ARMIS_MCP_VERSION is required'
        }

        It 'ARMIS_ALLOW_LATEST permits an unpinned MCP server' {
            New-Client
            $env:ARMIS_MCP_VERSION = $null
            $env:ARMIS_ALLOW_LATEST = '1'
            (Invoke-Setup).Code | Should -Be 0
            (Get-CliCall install)[0].Args | Should -Not -Contain '--plugin-version'
        }

        It 'an invalid ARMIS_AGENT_HOOKS exits 3' {
            $env:ARMIS_AGENT_HOOKS = 'maybe'
            (Invoke-Setup).Code | Should -Be 3
        }

        It 'an invalid ARMIS_PROXY exits 3' {
            $env:ARMIS_PROXY = 'socks5://proxy:1080'
            (Invoke-Setup).Code | Should -Be 3
        }

        It 'ARMIS_PYTHON_URL without its checksum exits 3' {
            $env:ARMIS_PYTHON_URL = 'https://mirror.example/python.tar.gz'
            $r = Invoke-Setup
            $r.Code | Should -Be 3
            $r.Err | Should -Match 'together'
        }

        It 'the usage errors give 1.30.0 and 1.5.0 as version examples' {
            $env:ARMIS_CLI_VERSION = 'one'
            (Invoke-Setup).Err | Should -Match 'ARMIS_CLI_VERSION must look like 1\.30\.0'
            $env:ARMIS_CLI_VERSION = '1.30.0'
            $env:ARMIS_MCP_VERSION = 'two'
            (Invoke-Setup).Err | Should -Match 'ARMIS_MCP_VERSION must look like 1\.5\.0'
        }

        It 'ARMIS_INSTALLER_SHA256 rejects a malformed value' {
            $env:ARMIS_INSTALLER_SHA256 = 'abc'
            (Invoke-Setup).Code | Should -Be 3
        }

        It 'only one of ARMIS_CLIENT_ID and ARMIS_CLIENT_SECRET exits 3' {
            $env:ARMIS_CLIENT_SECRET = $null
            (Invoke-Setup).Code | Should -Be 3
        }
    }

    Context 'preflight and armis-cli' {
        It 'preflight failure (no network) exits 3' {
            $script:Stub.Probes['moose.armis.com'] = [pscustomobject]@{ Stage = 'dns'; Code = 0; ConnectCode = 0; ContentType = ''; Issuer = ''; Error = 'No such host' }
            $r = Invoke-Setup
            $r.Code | Should -Be 3
            (Get-Row 'network: Armis API' '-').Installed | Should -Be 'fail'
            $r.All | Should -Match 'cannot resolve moose.armis.com'
            Get-CliCall install | Should -BeNullOrEmpty
        }

        It 'an old Windows build exits 3' {
            Mock Get-OSInfo { [pscustomobject]@{ Windows = $true; Build = 17134; Arch = 'AMD64'; Caption = 'Windows 10' } }
            (Invoke-Setup).Code | Should -Be 3
        }

        It 'a dry run changes nothing under the profile or the install dir' {
            New-Client
            Remove-Item -LiteralPath (Join-Path $script:BinDir "armis-cli$($script:Exe)")
            $before = (Get-TreeHash $script:TestUser.Home) + (Get-TreeHash $script:BinDir)
            $r = Invoke-Setup @{ DryRun = $true }
            $r.Code | Should -Be 0
            ((Get-TreeHash $script:TestUser.Home) + (Get-TreeHash $script:BinDir)) | Should -Be $before
            Test-Path -LiteralPath $script:LogDirT | Should -BeFalse
            $script:UserEnvOps.Count | Should -Be 0
            $r.Out | Should -Match 'ARMIS_STATUS=ok'
        }

        It 'installs the CLI from the matching tag when missing' {
            Remove-Item -LiteralPath (Join-Path $script:BinDir "armis-cli$($script:Exe)")
            (Invoke-Setup).Code | Should -Be 0
            $script:Downloads | Should -Contain 'https://raw.githubusercontent.com/ArmisSecurity/armis-cli/v1.30.0/scripts/install.ps1'
            $inst = @($script:Calls | Where-Object { $_.Args -contains '-File' })[0]
            $inst.Args | Should -Contain 'v1.30.0'
            $inst.Args[[array]::IndexOf($inst.Args, '-InstallDir') + 1] | Should -Be $script:BinDir
            $inst.Env['CI'] | Should -Be '1'
            (Get-Row armis-cli '-').Installed | Should -Be 'ok'
            (Get-Report).cosign_verified | Should -Be 'yes'
        }

        It 'a checksum failure in the installer exits 3' {
            Remove-Item -LiteralPath (Join-Path $script:BinDir "armis-cli$($script:Exe)")
            $script:Stub.InstallerOutput = 'Checksum mismatch!'
            (Invoke-Setup).Code | Should -Be 3
        }

        It 'a signature failure in the installer exits 3' {
            Remove-Item -LiteralPath (Join-Path $script:BinDir "armis-cli$($script:Exe)")
            $script:Stub.InstallerOutput = 'Signature verification failed'
            (Invoke-Setup).Code | Should -Be 3
        }

        It 'a failing installer exits 2' {
            Remove-Item -LiteralPath (Join-Path $script:BinDir "armis-cli$($script:Exe)")
            $script:Stub.InstallerRc = 1
            (Invoke-Setup).Code | Should -Be 2
        }

        It 'ARMIS_INSTALLER_SHA256 mismatch does not run the installer' {
            Remove-Item -LiteralPath (Join-Path $script:BinDir "armis-cli$($script:Exe)")
            $env:ARMIS_INSTALLER_SHA256 = '0' * 64
            (Invoke-Setup).Code | Should -Be 3
            $script:Stub.InstallerRuns | Should -Be 0
        }

        It 'a matching ARMIS_INSTALLER_SHA256 installs the CLI' {
            Remove-Item -LiteralPath (Join-Path $script:BinDir "armis-cli$($script:Exe)")
            $env:ARMIS_INSTALLER_SHA256 = Get-Sha256 ([Text.Encoding]::UTF8.GetBytes($script:Stub.InstallerText))
            (Invoke-Setup).Code | Should -Be 0
            $script:Stub.InstallerRuns | Should -Be 1
        }

        It 'ARMIS_INSTALLER_URL replaces the GitHub installer and the raw host check' {
            Remove-Item -LiteralPath (Join-Path $script:BinDir "armis-cli$($script:Exe)")
            $env:ARMIS_INSTALLER_URL = 'https://mirror.example/install.ps1'
            (Invoke-Setup).Code | Should -Be 0
            $script:Downloads | Should -Contain 'https://mirror.example/install.ps1'
            Should -Invoke Invoke-HostProbe -Times 0 -ParameterFilter { $Url -like '*raw.githubusercontent.com*' }
        }

        It 'ARMIS_REQUIRE_COSIGN=1 without cosign fails before downloading' {
            Remove-Item -LiteralPath (Join-Path $script:BinDir "armis-cli$($script:Exe)")
            $env:ARMIS_REQUIRE_COSIGN = '1'
            (Invoke-Setup).Code | Should -Be 3
            $script:Downloads.Count | Should -Be 0
        }

        It 'ARMIS_REQUIRE_COSIGN=1 removes a binary verified by checksum only' {
            Remove-Item -LiteralPath (Join-Path $script:BinDir "armis-cli$($script:Exe)")
            $env:ARMIS_REQUIRE_COSIGN = '1'
            $script:Stub.Cosign = $true
            $script:Stub.InstallerOutput = 'cosign not found, verifying checksums only'
            (Invoke-Setup).Code | Should -Be 3
            Test-Path -LiteralPath (Join-Path $script:BinDir "armis-cli$($script:Exe)") | Should -BeFalse
        }

        It 'ARMIS_REQUIRE_COSIGN=1 installs when cosign verifies the signature' {
            Remove-Item -LiteralPath (Join-Path $script:BinDir "armis-cli$($script:Exe)")
            $env:ARMIS_REQUIRE_COSIGN = '1'
            $script:Stub.Cosign = $true
            (Invoke-Setup).Code | Should -Be 0
        }

        It 'Windows on Arm is told armis-cli is not released for it' {
            Mock Get-OSInfo { [pscustomobject]@{ Windows = $true; Build = 22631; Arch = 'ARM64'; Caption = 'Windows 11' } }
            Remove-Item -LiteralPath (Join-Path $script:BinDir "armis-cli$($script:Exe)")
            (Invoke-Setup).Code | Should -Be 2
            (Get-Row armis-cli '-').Action | Should -Match 'Windows on Arm'
        }

        It 'an installed CLI whose version only contains the pin is reinstalled' {
            $script:Stub.CliVersion = '1.30.0-rc1'
            (Invoke-Setup).Code | Should -Be 0
            $script:Stub.InstallerRuns | Should -Be 1
            (Get-Row armis-cli '-').Action | Should -Match 'replaced 1.30.0-rc1 with 1.30.0'
        }

        It 'a dry run with an older CLI reports it as found and to be replaced' {
            $script:Stub.CliVersion = '1.29.0'
            $r = Invoke-Setup @{ DryRun = $true }
            (Get-Row armis-cli '-').Detected | Should -Be 'yes'
            $r.Err | Should -Match 'replace armis-cli 1.29.0'
        }

        It 'an unpinned install uses the installer from the latest release tag' {
            Remove-Item -LiteralPath (Join-Path $script:BinDir "armis-cli$($script:Exe)")
            $env:ARMIS_CLI_VERSION = 'latest'
            $script:Stub.Latest = 'https://github.com/ArmisSecurity/armis-cli/releases/tag/v1.31.2'
            (Invoke-Setup).Code | Should -Be 0
            $script:Downloads | Should -Contain 'https://raw.githubusercontent.com/ArmisSecurity/armis-cli/v1.31.2/scripts/install.ps1'
        }

        It 'an unpinned install fails when the latest release cannot be resolved' {
            $env:ARMIS_CLI_VERSION = 'latest'
            (Invoke-Setup).Code | Should -Be 2
            (Get-Row armis-cli '-').Action | Should -Match 'could not resolve the latest release'
        }

        It 'preflight does not need api.github.com' {
            Invoke-Setup | Out-Null
            Should -Invoke Invoke-HostProbe -Times 0 -ParameterFilter { $Url -like '*api.github.com*' }
        }

        It 'the GitHub download hosts are optional when armis-cli is already at the pin' {
            $bad = [pscustomobject]@{ Stage = 'refused'; Code = 0; ConnectCode = 0; ContentType = ''; Issuer = ''; Error = 'refused' }
            $script:Stub.Probes['github.com'] = $bad
            $script:Stub.Probes['raw.githubusercontent.com'] = $bad
            (Invoke-Setup).Code | Should -Be 1
            (Get-Row 'network: GitHub releases' '-').Installed | Should -Be 'warn'
        }

        It 'the GitHub download hosts are required when armis-cli must be downloaded' {
            Remove-Item -LiteralPath (Join-Path $script:BinDir "armis-cli$($script:Exe)")
            $script:Stub.Probes['raw.githubusercontent.com'] = [pscustomobject]@{ Stage = 'refused'; Code = 0; ConnectCode = 0; ContentType = ''; Issuer = ''; Error = 'refused' }
            $r = Invoke-Setup
            $r.Code | Should -Be 3
            $r.Err | Should -Match 'ARMIS_INSTALLER_URL can point'
        }

        It 'every armis-cli command runs without the update check' {
            New-Client
            Invoke-Setup | Out-Null
            @(Get-CliCall install).Count | Should -Be 1
            @($script:Calls | Where-Object { $_.NoUpdateCheck -ne '1' }).Count | Should -Be 0
        }

        It 'an older armis-cli earlier on the PATH is reported' {
            $other = New-TestDir (Join-Path $script:T 'old')
            Write-TestFile (Join-Path $other "armis-cli$($script:Exe)") ''
            $script:UserPath = @($other, $script:BinDir)
            Mock Invoke-AsUser -ParameterFilter { $File -like "$other*" } {
                $script:Seq++
                $script:LastOut = Join-Path $script:Work "out.$($script:Seq)"
                [IO.File]::WriteAllText($script:LastOut, 'armis-cli version 1.20.0')
                $script:LastRc = 0
            }
            (Invoke-Setup).Code | Should -Be 1
            (Get-Row cli-path).Action | Should -Match '\(1.20.0\) comes before'
        }

        It 'a shadowing scoop armis-cli gets scoop advice' {
            $other = New-TestDir (Join-Path $script:T 'scoop/shims')
            Write-TestFile (Join-Path $other "armis-cli$($script:Exe)") ''
            $script:UserPath = @($other, $script:BinDir)
            Mock Find-OnPath -ParameterFilter { $Name -eq 'armis-cli' } { 'C:\Users\dev\scoop\shims\armis-cli.exe' }
            Mock Invoke-AsUser -ParameterFilter { $File -like '*scoop*' } {
                $script:Seq++
                $script:LastOut = Join-Path $script:Work "out.$($script:Seq)"
                [IO.File]::WriteAllText($script:LastOut, 'armis-cli version 1.20.0')
                $script:LastRc = 0
            }
            Invoke-Setup | Out-Null
            (Get-Row cli-path).Action | Should -Match 'scoop uninstall armis-cli'
        }

        It 'the same armis-cli version earlier on the PATH is not reported' {
            $other = New-TestDir (Join-Path $script:T 'other')
            Write-TestFile (Join-Path $other "armis-cli$($script:Exe)") ''
            $script:UserPath = @($other, $script:BinDir)
            (Invoke-Setup).Code | Should -Be 0
            Get-Row cli-path | Should -BeNullOrEmpty
        }

        It 'armis-cli missing from the PATH is reported' {
            $script:UserPath = @()
            Invoke-Setup | Out-Null
            (Get-Row cli-path).Action | Should -Match 'not on dev''s PATH'
        }
    }

    Context 'MCP registration' {
        It 'registers every detected client and exits 0' {
            New-Client
            $r = Invoke-Setup
            $r.Code | Should -Be 0
            $install = @(Get-CliCall install)
            $install.Count | Should -Be 1
            foreach ($c in @('cursor', 'vscode', 'copilot', 'codex', 'claude', 'antigravity', 'junie')) {
                $install[0].Args | Should -Contain $c
                (Get-Row $c).Installed | Should -Be 'ok'
                (Get-Row $c).Verified | Should -Be 'ok'
            }
            $install[0].Args | Should -Contain '--plugin-version'
            $install[0].Args | Should -Contain '--rotate-credentials'
            $install[0].Creds | Should -BeTrue
            Get-JsonKey (Join-Path $script:TestUser.Home '.cursor/mcp.json') mcpServers | Should -Contain 'armis-appsec'
            $r.Out | Should -Match '(?m)^ARMIS_STATUS=ok components=\d+ failing=0\r?$'
            $r.Out | Should -Match 'Endpoint\s+User\s+Component\s+Detected\s+Installed\s+Auth\s+Verified\s+Action needed'
        }

        It 'clients that are not installed are reported as skipped' {
            $r = Invoke-Setup
            (Get-Row windsurf).Installed | Should -Be 'skip'
            (Get-Row windsurf).Detected | Should -Be 'no'
            $r.Out | Should -Match 'skip \(not installed\)'
            Get-CliCall install | Should -BeNullOrEmpty
        }

        It 'a second run makes no new backups and does not reinstall the CLI' {
            New-Client
            Write-TestFile (Join-Path $script:TestUser.Home '.cursor/mcp.json') '{"mcpServers":{"other":{"command":"x"}}}'
            Invoke-Setup | Out-Null
            $first = @(Get-Backup).Count
            $script:RunTs = 'later'
            Invoke-Setup | Out-Null
            @(Get-Backup).Count | Should -Be $first
            $script:Stub.InstallerRuns | Should -Be 0
        }

        It 'servers already in a config are kept' {
            New-Client
            Write-TestFile (Join-Path $script:TestUser.Home '.cursor/mcp.json') '{"mcpServers":{"other":{"command":"x"}}}'
            (Invoke-Setup).Code | Should -Be 0
            $keys = Get-JsonKey (Join-Path $script:TestUser.Home '.cursor/mcp.json') mcpServers
            $keys | Should -Contain 'other'
            $keys | Should -Contain 'armis-appsec'
        }

        It 'a malformed config is skipped and left untouched' {
            New-Client
            $f = Join-Path $script:TestUser.Home '.cursor/mcp.json'
            Write-TestFile $f '{"mcpServers": {'
            (Invoke-Setup).Code | Should -Be 1
            [IO.File]::ReadAllText($f) | Should -Be '{"mcpServers": {'
            (Get-Row cursor).Action | Should -Match 'not valid JSON'
            (Get-CliCall install)[0].Args | Should -Not -Contain 'cursor'
        }

        It 'a config with comments and trailing commas is accepted' {
            New-Client
            Write-TestFile (Join-Path $script:TestUser.AppData 'Code/User/mcp.json') "// mine`n{`"servers`": {`"x`": {`"command`": `"y`"},}, /* note */}"
            (Invoke-Setup).Code | Should -Be 0
            (Get-Row vscode).Installed | Should -Be 'ok'
        }

        It 'a client failure in the install report is recorded and restored, even with exit 0' {
            New-Client
            $f = Join-Path $script:TestUser.Home '.cursor/mcp.json'
            Write-TestFile $f '{"mcpServers":{"other":{"command":"x"}}}'
            $script:Stub.FailTargets = @('cursor')
            $script:Stub.FailExit = 0
            (Invoke-Setup).Code | Should -Be 1
            (Get-Row cursor).Installed | Should -Be 'fail'
            (Get-Row cursor).Action | Should -Match 'boom'
            [IO.File]::ReadAllText($f) | Should -Be '{"mcpServers":{"other":{"command":"x"}}}'
        }

        It 'a config the failed install created is removed' {
            New-TestDir (Join-Path $script:TestUser.Home '.cursor') | Out-Null
            $script:Stub.FailTargets = @('cursor')
            Invoke-Setup | Out-Null
            Test-Path -LiteralPath (Join-Path $script:TestUser.Home '.cursor/mcp.json') | Should -BeFalse
        }

        It 'a client whose config cannot be backed up is left unchanged' {
            New-Client
            Write-TestFile (Join-Path $script:TestUser.Home '.cursor/mcp.json') '{}'
            Mock Invoke-UserOp -ParameterFilter { $Name -eq 'copy' } { [pscustomobject]@{ Ok = $false; Output = 'denied' } }
            (Invoke-Setup).Code | Should -Be 1
            (Get-Row cursor).Action | Should -Match 'could not back up'
            (Get-CliCall install)[0].Args | Should -Not -Contain 'cursor'
        }

        It 'an install that drops existing servers is restored and reported' {
            New-Client
            $f = Join-Path $script:TestUser.Home '.cursor/mcp.json'
            Write-TestFile $f '{"mcpServers":{"other":{"command":"x"}}}'
            $script:Stub.WipeServers = 'cursor'
            (Invoke-Setup).Code | Should -Be 1
            (Get-Row cursor).Action | Should -Match "existing server 'other' disappeared"
            Get-JsonKey $f mcpServers | Should -Contain 'other'
        }

        It 'a new editor whose config was emptied is restored' {
            New-TestDir (Join-Path $script:TestUser.Home '.codeium/windsurf') | Out-Null
            $f = Join-Path $script:TestUser.Home '.codeium/windsurf/mcp_config.json'
            Write-TestFile $f '{"mcpServers":{"mine":{"command":"x"}}}'
            $script:Stub.WipeServers = 'windsurf'
            Invoke-Setup | Out-Null
            (Get-Row windsurf).Installed | Should -Be 'fail'
            Get-JsonKey $f mcpServers | Should -Contain 'mine'
        }

        It 'the editors armis-cli supports beyond the original seven are configured' {
            foreach ($d in @('.codeium/windsurf', '.cline/data/settings', '.aws/amazonq', '.continue')) { New-TestDir (Join-Path $script:TestUser.Home $d) | Out-Null }
            foreach ($d in @('Code/User/globalStorage/rooveterinaryinc.roo-cline/settings', 'Claude', 'Code - Insiders/User')) { New-TestDir (Join-Path $script:TestUser.AppData $d) | Out-Null }
            (Invoke-Setup).Code | Should -Be 0
            foreach ($c in @('windsurf', 'cline', 'amazonq', 'continue', 'roocode', 'claude-desktop', 'vscode-insiders')) {
                (Get-Row $c).Installed | Should -Be 'ok'
            }
        }

        It 'Zed is configured in %APPDATA%\Zed\settings.json, keeping its settings' {
            $f = Join-Path $script:TestUser.AppData 'Zed/settings.json'
            Write-TestFile $f "// Zed settings`n{`"theme`": `"One Dark`", `"context_servers`": {`"mine`": {`"command`": `"x`"}},}"
            (Invoke-Setup).Code | Should -Be 0
            (Get-CliCall install)[0].Args | Should -Contain 'zed'
            (Get-Row zed).Installed | Should -Be 'ok'
            $keys = Get-JsonKey $f context_servers
            $keys | Should -Contain 'mine'
            $keys | Should -Contain 'armis-appsec'
            @(Get-Backup).Count | Should -Be 1
        }

        It 'Zed is not detected without %APPDATA%\Zed' {
            Invoke-Setup | Out-Null
            (Get-Row zed).Detected | Should -Be 'no'
        }

        It 'missing Python is a warning with exit 1 and no registration' {
            New-Client
            $script:Stub.NoPython = $true
            $env:ARMIS_INSTALL_PYTHON = '0'
            (Invoke-Setup).Code | Should -Be 1
            Get-CliCall install | Should -BeNullOrEmpty
            (Get-Row cursor).Action | Should -Match 'Python 3.11\+ is missing'
        }

        It 'missing Python skips mcp doctor, so a failing doctor does not turn it into exit 2' {
            New-Client
            $script:Stub.NoPython = $true
            $env:ARMIS_INSTALL_PYTHON = '0'
            $script:Stub.DoctorJson = '{"checks":[{"component":"scanner","name":"venv","status":"fail","detail":"x"}]}'
            (Invoke-Setup).Code | Should -Be 1
            @($script:Calls | Where-Object { $_.Args -contains 'doctor' -and $_.Args -notcontains '--network' }).Count | Should -Be 0
        }

        It 'a failing doctor check exits 2' {
            New-Client
            $script:Stub.DoctorJson = '{"checks":[{"component":"editor","editor":"Cursor","name":"config","status":"fail","detail":"broken","remediation":"reinstall"}]}'
            (Invoke-Setup).Code | Should -Be 2
            (Get-Row cursor).Verified | Should -Be 'fail'
            (Get-Row cursor).Action | Should -Match 'config: broken. reinstall'
        }

        It 'a failing Knowledge server fails the knowledge row, not the editors' {
            New-Client
            $script:Stub.DoctorJson = '{"checks":[' +
                '{"component":"editor","editor":"Cursor","name":"config","status":"ok","detail":"ok"},' +
                '{"component":"knowledge","name":"Knowledge server","status":"fail","detail":"Authentication failed: invalid client_id/client_secret (HTTP 401) - body: {\"detail\":\"invalid_client_credentials\"}"},' +
                '{"component":"knowledge","editor":"Cursor","name":"Knowledge in Cursor","status":"fail","detail":"server did not start","remediation":"see the Knowledge server check"}]}'
            (Invoke-Setup).Code | Should -Be 2
            (Get-Row cursor).Verified | Should -Be 'ok'
            (Get-Row knowledge).Verified | Should -Be 'fail'
            (Get-Row knowledge).Action | Should -Match 'not enabled for Knowledge. Ask Armis to enable it'
            @(Get-ChildItem $script:LogDirT -Filter 'doctor-dev-*.json').Count | Should -Be 1
        }

        It 'a passing Knowledge server gets an ok knowledge row' {
            New-Client
            $script:Stub.DoctorJson = '{"checks":[{"component":"knowledge","name":"Knowledge server","status":"ok","detail":"ok"}]}'
            (Invoke-Setup).Code | Should -Be 0
            (Get-Row knowledge).Verified | Should -Be 'ok'
            (Get-Row cursor).Verified | Should -Be 'ok'
        }

        It 'a user with no detected client is not checked by mcp doctor' {
            (Invoke-Setup).Code | Should -Be 0
            @($script:Calls | Where-Object { $_.Args -contains '-f' }).Count | Should -Be 0
        }

        It 'a native hook warning is reported for the client' {
            New-Client
            $script:Stub.HookWarn = 'cursor'
            (Invoke-Setup).Code | Should -Be 1
            (Get-Row cursor).Installed | Should -Be 'warn'
            (Get-Row cursor).Action | Should -Match 'native hook not installed: adapter missing'
        }

        It 'restart hints appear only for running editors whose config changed' {
            New-Client
            $script:Procs = @([pscustomobject]@{ Name = 'Cursor'; Path = 'C:\Users\dev\AppData\Local\Programs\cursor\Cursor.exe' })
            Invoke-Setup | Out-Null
            (Get-Row cursor).Action | Should -Match 'restart Cursor'
            (Get-Row vscode).Action | Should -Not -Match 'restart'
        }

        It 'with ARMIS_INSTALL_GIT=0, Claude Code without Git for Windows is a warning' {
            New-Client
            Mock Test-GitBash { $false }
            $env:ARMIS_INSTALL_GIT = '0'
            (Invoke-Setup).Code | Should -Be 1
            (Get-Row git-bash).Installed | Should -Be 'warn'
            (Get-Row git-bash).Action | Should -Match 'Install Git for Windows, or set ARMIS_INSTALL_GIT=auto'
            $script:Stub.GitRuns.Count | Should -Be 0
        }

        It '-Only and -Skip choose the clients' {
            New-Client
            Invoke-Setup @{ Only = @('cursor,vscode'); Skip = @('vscode') } | Out-Null
            $a = (Get-CliCall install)[0].Args
            $a | Should -Contain 'cursor'
            $a | Should -Not -Contain 'vscode'
            $a | Should -Not -Contain 'codex'
        }

        It 'the MCP version and ARMIS_AGENT_HOOKS reach armis-cli install' {
            New-Client
            $env:ARMIS_AGENT_HOOKS = 'off'
            $env:ARMIS_HOOK_ENABLE = '1'
            $env:ARMIS_HOOK_REPOS = ''
            Invoke-Setup | Out-Null
            $c = (Get-CliCall install)[0]
            $c.Args[[array]::IndexOf($c.Args, '--plugin-version') + 1] | Should -Be '1.4.2'
            $c.AgentHooks | Should -Be 'off'
        }

        It 'agent hooks off without the commit gate is a warning' {
            $env:ARMIS_AGENT_HOOKS = 'off'
            (Invoke-Setup).Code | Should -Be 1
            (Get-Row commit-gate '-').Action | Should -Match 'nothing blocks a commit'
        }

        It 'eu1 skips Knowledge and says why' {
            New-Client
            $env:ARMIS_REGION = 'eu1'
            $env:ARMIS_WITH_KNOWLEDGE = '1'
            Invoke-Setup | Out-Null
            (Get-CliCall install)[0].Args | Should -Not -Contain '--with-knowledge'
            (Get-Row knowledge '-').Action | Should -Match 'not available in region eu1'
            Should -Invoke Invoke-HostProbe -ParameterFilter { $Url -eq 'https://eu.moose.armis.com' }
        }

        It 'eu1 points every scanner .env at the EU API, once' {
            New-Client
            $env:ARMIS_REGION = 'eu1'
            Invoke-Setup | Out-Null
            Invoke-Setup | Out-Null
            foreach ($f in @('.armis/plugins/armis-appsec-mcp/.env', '.claude/plugins/cache/armis-appsec-mcp/armis-appsec/latest/.env')) {
                $text = [IO.File]::ReadAllText((Join-Path $script:TestUser.Home $f))
                $text | Should -Match '(?m)^APPSEC_API_URL=https://eu.moose.armis.com/api/v1$'
                ([regex]::Matches($text, 'APPSEC_API_URL')).Count | Should -Be 1
                $text | Should -Match '(?m)^ARMIS_CLIENT_ID='
            }
        }

        It 'an APPSEC_API_URL the developer set is kept' {
            New-Client
            $env:ARMIS_REGION = 'eu1'
            $f = Join-Path $script:TestUser.Home '.armis/plugins/armis-appsec-mcp/.env'
            Write-TestFile $f "ARMIS_CLIENT_ID=x`nAPPSEC_API_URL=https://moose.internal.example/api/v1"
            Invoke-Setup | Out-Null
            $text = [IO.File]::ReadAllText($f)
            ([regex]::Matches($text, 'APPSEC_API_URL')).Count | Should -Be 1
            $text | Should -Match 'moose.internal.example'
        }

        It 'us1 leaves APPSEC_API_URL unset' {
            New-Client
            Invoke-Setup | Out-Null
            [IO.File]::ReadAllText((Join-Path $script:TestUser.Home '.armis/plugins/armis-appsec-mcp/.env')) | Should -Not -Match 'APPSEC_API_URL'
        }

        It 'us1 installs Knowledge when asked' {
            New-Client
            $env:ARMIS_WITH_KNOWLEDGE = '1'
            Invoke-Setup | Out-Null
            (Get-CliCall install)[0].Args | Should -Contain '--with-knowledge'
        }

        It 'the user environment gets the region and sign-in method, and armis-cli on PATH' {
            $env:ARMIS_AUTH_MODE = 'sso'
            $env:ARMIS_TENANT_ID = 'acme'
            $env:ARMIS_CLIENT_ID = $null
            $env:ARMIS_CLIENT_SECRET = $null
            Invoke-Setup | Out-Null
            $op = @($script:UserEnvOps | Where-Object { $_.Name -eq 'user-env' })[0]
            $want = $op.Arguments[0] | ConvertFrom-Json
            $want.Vars.ARMIS_REGION | Should -Be 'us1'
            $want.Vars.ARMIS_TENANT_ID | Should -Be 'acme'
            $want.Vars.ARMIS_DEFAULT_AUTH_METHOD | Should -Be 'SSO'
            @($want.Append) | Should -Contain $script:BinDir
        }

        It 'the client ID and secret are saved in the user environment, so armis-cli in a terminal is signed in' {
            Invoke-Setup | Out-Null
            $want = @($script:UserEnvOps | Where-Object { $_.Name -eq 'user-env' })[0].Arguments[0] | ConvertFrom-Json
            $want.Vars.ARMIS_CLIENT_ID | Should -Be 'test-id'
            $want.Vars.ARMIS_CLIENT_SECRET | Should -Be $script:Secret
            @($want.Remove).Count | Should -Be 0
        }

        It 'ARMIS_CREDENTIALS_IN_ENV=0 keeps the credentials out of the user environment and removes saved ones' {
            $env:ARMIS_CREDENTIALS_IN_ENV = '0'
            $r = Invoke-Setup
            $want = @($script:UserEnvOps | Where-Object { $_.Name -eq 'user-env' })[0].Arguments[0] | ConvertFrom-Json
            $want.Vars.PSObject.Properties['ARMIS_CLIENT_ID'] | Should -BeNullOrEmpty
            @($want.Remove) | Should -Contain 'ARMIS_CLIENT_SECRET'
            $r.All | Should -Not -Match $script:Secret
        }

        It 'sso removes client credentials an earlier run saved' {
            $env:ARMIS_AUTH_MODE = 'sso'
            $env:ARMIS_TENANT_ID = 'acme'
            $env:ARMIS_CLIENT_ID = $null
            $env:ARMIS_CLIENT_SECRET = $null
            Invoke-Setup | Out-Null
            $want = @($script:UserEnvOps | Where-Object { $_.Name -eq 'user-env' })[0].Arguments[0] | ConvertFrom-Json
            @($want.Remove) | Should -Contain 'ARMIS_CLIENT_ID'
        }
    }

    Context 'corporate root CA' {
        BeforeAll {
            function New-TestCa {
                param([string]$Name)
                $key = [Security.Cryptography.RSA]::Create(2048)
                $req = New-Object Security.Cryptography.X509Certificates.CertificateRequest ("CN=$Name", $key,
                    [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
                $req.CertificateExtensions.Add((New-Object Security.Cryptography.X509Certificates.X509BasicConstraintsExtension ($true, $false, 0, $true)))
                $now = [DateTimeOffset]::UtcNow
                return $req.CreateSelfSigned($now.AddDays(-1), $now.AddDays(30))
            }
            $script:PublicCa = New-TestCa 'Public Root'
            $script:CorpCa = New-TestCa 'Corp Inspection CA'
            function Get-CaEnvOp {
                return @($script:UserEnvOps | Where-Object { $_.Name -eq 'user-env' } | ForEach-Object { $_.Arguments[0] | ConvertFrom-Json } |
                        Where-Object { $_.Vars.PSObject.Properties['PIP_CERT'] })
            }
        }

        BeforeEach {
            New-Client
            $script:CertifiFile = Join-Path $script:TestUser.Home '.armis/plugins/armis-appsec-mcp/.venv/Lib/site-packages/certifi/cacert.pem'
            Write-TestFile $script:CertifiFile (ConvertTo-Pem $script:PublicCa)
            Mock Test-Elevated { $false }
            Mock Test-TrustedRoot { $true }
        }

        It 'a trusted root that is not a public CA (TLS inspection) is saved for pip, Python and Node' {
            $b64 = [Convert]::ToBase64String($script:CorpCa.RawData)
            $script:Stub.Probes['pypi.org'] = [pscustomobject]@{ Stage = 'ok'; Code = 200; ConnectCode = 0; ContentType = 'text/html'; Issuer = 'Corp Inspection CA'; Root = $b64; Error = '' }
            $r = Invoke-Setup
            $r.Code | Should -Be 0
            $op = @(Get-CaEnvOp)[0]
            $bundle = Join-Path $script:TestUser.Home '.armis/ca-bundle.pem'
            $op.Vars.PIP_CERT | Should -Be $bundle
            $op.Vars.SSL_CERT_FILE | Should -Be $bundle
            $op.Vars.NODE_EXTRA_CA_CERTS | Should -Be (Join-Path $script:TestUser.Home '.armis/corporate-ca.pem')
            @($op.IfUnset) | Should -Contain 'SSL_CERT_FILE'
            $thumbs = @(Read-CertificateFile $bundle | ForEach-Object { $_.Thumbprint })
            $thumbs | Should -Contain $script:CorpCa.Thumbprint
            $thumbs | Should -Contain $script:PublicCa.Thumbprint
            (Get-Row corporate-ca).Installed | Should -Be 'ok'
        }

        It 'roots that are public CAs set nothing' {
            $b64 = [Convert]::ToBase64String($script:PublicCa.RawData)
            $script:Stub.Probes['pypi.org'] = [pscustomobject]@{ Stage = 'ok'; Code = 200; ConnectCode = 0; ContentType = 'text/html'; Issuer = 'Public Root'; Root = $b64; Error = '' }
            Invoke-Setup | Out-Null
            @(Get-CaEnvOp).Count | Should -Be 0
            Test-Path -LiteralPath (Join-Path $script:TestUser.Home '.armis/ca-bundle.pem') | Should -BeFalse
        }

        It 'ARMIS_CA_FILE is used even when no setup host shows it' {
            $f = Join-Path $script:T 'corp.cer'
            [IO.File]::WriteAllBytes($f, $script:CorpCa.RawData)
            $env:ARMIS_CA_FILE = $f
            (Invoke-Setup).Code | Should -Be 0
            $thumbs = @(Read-CertificateFile (Join-Path $script:TestUser.Home '.armis/corporate-ca.pem') | ForEach-Object { $_.Thumbprint })
            $thumbs | Should -Be @($script:CorpCa.Thumbprint)
        }

        It 'an untrusted ARMIS_CA_FILE in a run with nobody to confirm is reported, not added' {
            Mock Test-TrustedRoot { $false }
            $f = Join-Path $script:T 'corp.pem'
            Write-TestFile $f (ConvertTo-Pem $script:CorpCa)
            $env:ARMIS_CA_FILE = $f
            Invoke-Setup | Out-Null
            (Get-Row corporate-ca '-').Installed | Should -Be 'warn'
            (Get-Row corporate-ca '-').Action | Should -Match 'confirm'
        }

        It 'a missing ARMIS_CA_FILE exits 3' {
            $env:ARMIS_CA_FILE = Join-Path $script:T 'nope.pem'
            $r = Invoke-Setup
            $r.Code | Should -Be 3
            $r.Err | Should -Match 'ARMIS_CA_FILE is not a file'
        }
    }

    Context 'credentials and auth' {
        It 'the client secret never reaches logs, reports or arguments' {
            New-Client
            $script:Stub.EchoSecret = $true
            $env:ARMIS_SAMPLE_SCAN = '1'
            $r = Invoke-Setup @{ Verbose = $true }
            $r.All | Should -Not -Match $script:Secret
            $r.Log | Should -Not -Match $script:Secret
            $r.Log | Should -Match 'ARMIS_CLIENT_SECRET=\*\*\*'
            foreach ($j in @(Get-ChildItem $script:LogDirT -Filter *.json)) { [IO.File]::ReadAllText($j.FullName) | Should -Not -Match $script:Secret }
            @($script:Calls | Where-Object { ($_.Args -join ' ') -match $script:Secret }).Count | Should -Be 0
            @($script:Calls | Where-Object { $_.SecretInEnv }).Count | Should -Be 0
            @($script:Calls | Where-Object { $_.Creds } | ForEach-Object { $_.Args[0] } | Sort-Object -Unique) | Should -Be @('auth', 'install', 'mcp')
        }

        It 'credentials are written to every .env and rotated' {
            New-Client
            $f = Join-Path $script:TestUser.Home '.armis/plugins/armis-appsec-mcp/.env'
            Write-TestFile $f "ARMIS_CLIENT_ID=old`nARMIS_CLIENT_SECRET=old`n"
            Write-TestFile "$f.bak" 'old'
            Invoke-Setup | Out-Null
            [IO.File]::ReadAllText($f) | Should -Match "ARMIS_CLIENT_SECRET=$($script:Secret)"
            Test-Path -LiteralPath "$f.bak" | Should -BeFalse
            (Get-Row mcp-server).Action | Should -Match 'credentials rotated'
        }

        It 'a dry run leaves .env files and their .bak copies alone' {
            New-Client
            $f = Join-Path $script:TestUser.Home '.armis/plugins/armis-appsec-mcp/.env'
            Write-TestFile $f 'ARMIS_CLIENT_ID=old'
            Write-TestFile "$f.bak" 'old'
            Invoke-Setup @{ DryRun = $true } | Out-Null
            [IO.File]::ReadAllText($f) | Should -Be 'ARMIS_CLIENT_ID=old'
            Test-Path -LiteralPath "$f.bak" | Should -BeTrue
        }

        It 'credentials come from a file' {
            $env:ARMIS_CLIENT_ID = $null
            $env:ARMIS_CLIENT_SECRET = $null
            $cf = Join-Path $script:T 'creds.env'
            Write-TestFile $cf "ARMIS_CLIENT_ID=file-id`nARMIS_CLIENT_SECRET=file-secret-123`n"
            $env:ARMIS_CREDENTIALS_FILE = $cf
            (Invoke-Setup).Code | Should -Be 0
            $script:CredId | Should -Be 'file-id'
            (Get-CliCall auth)[0].Creds | Should -BeTrue
        }

        It 'a credentials file others can read is rejected' {
            $env:ARMIS_CLIENT_ID = $null
            $env:ARMIS_CLIENT_SECRET = $null
            $cf = Join-Path $script:T 'creds.env'
            Write-TestFile $cf "ARMIS_CLIENT_ID=a`nARMIS_CLIENT_SECRET=b`n"
            $env:ARMIS_CREDENTIALS_FILE = $cf
            Mock Test-CredentialFileAccess { 'is readable by BUILTIN\Users; only the account running this script, SYSTEM and Administrators may read it' }
            $r = Invoke-Setup
            $r.Code | Should -Be 3
            $r.Err | Should -Match 'readable by BUILTIN\\Users'
        }

        It 'rejected credentials mark auth as failed' {
            New-Client
            $script:Stub.WhoamiFail = $true
            (Invoke-Setup).Code | Should -Be 1
            (Get-Row cursor).Auth | Should -Be 'fail'
            (Get-Row mcp-server).Action | Should -Match 'client credentials were rejected'
        }

        It 'sso mode without a session reports a pending sign-in' {
            New-Client
            $env:ARMIS_AUTH_MODE = 'sso'
            $env:ARMIS_TENANT_ID = 'acme'
            (Invoke-Setup).Code | Should -Be 1
            (Get-Row cursor).Auth | Should -Be 'warn'
            (Get-Row mcp-server).Action | Should -Match 'sign-in pending'
        }

        It 'sso mode with a pending sign-in skips the sample scan and exits 1' {
            New-Client
            $env:ARMIS_AUTH_MODE = 'sso'
            $env:ARMIS_TENANT_ID = 'acme'
            $env:ARMIS_SAMPLE_SCAN = '1'
            (Invoke-Setup).Code | Should -Be 1
            (Get-Row sample-scan).Verified | Should -Be 'skip'
            @($script:Calls | Where-Object { $_.Args -contains '--deep' }).Count | Should -Be 0
        }

        It 'a stored session is checked without the SSO auto sign-in' {
            $env:ARMIS_AUTH_MODE = 'sso'
            $env:ARMIS_TENANT_ID = 'acme'
            Write-TestFile (Join-Path $script:TestUser.Home '.armis/.sessions') '{"refresh_token":"r"}'
            (Invoke-Setup).Code | Should -Be 0
            $w = (Get-CliCall auth)[0]
            $w.Env.ContainsKey('ARMIS_DEFAULT_AUTH_METHOD') | Should -BeTrue
            $w.Env['ARMIS_DEFAULT_AUTH_METHOD'] | Should -BeNullOrEmpty
            $w.Creds | Should -BeFalse
        }

        It 'a developer in a terminal is signed in through the browser' {
            $env:ARMIS_AUTH_MODE = 'sso'
            $env:ARMIS_TENANT_ID = 'acme'
            Mock Test-Interactive { $true }
            $script:Stub.LoginRc = 0
            (Invoke-Setup).Code | Should -Be 0
            Should -Invoke Invoke-InteractiveLogin -Times 1 -ParameterFilter { ($Arguments -join ' ') -eq 'auth login --tenant-id acme' }
        }

        It 'sso mode and uninstall drop client credentials from the environment' {
            $env:ARMIS_AUTH_MODE = 'sso'
            $env:ARMIS_TENANT_ID = 'acme'
            Invoke-Setup | Out-Null
            $env:ARMIS_CLIENT_SECRET | Should -BeNullOrEmpty
            $script:CredId | Should -BeNullOrEmpty
        }
    }

    Context 'verify' {
        It 'ARMIS_SAMPLE_SCAN=1 scans once, through mcp doctor --deep' {
            New-Client
            $env:ARMIS_SAMPLE_SCAN = '1'
            (Invoke-Setup).Code | Should -Be 0
            @($script:Calls | Where-Object { $_.Args -contains '--deep' }).Count | Should -Be 1
            Get-CliCall scan | Should -BeNullOrEmpty
        }

        It 'ARMIS_SAMPLE_SCAN=0 also leaves out mcp doctor --deep' {
            New-Client
            Invoke-Setup | Out-Null
            @($script:Calls | Where-Object { $_.Args -contains '--deep' }).Count | Should -Be 0
        }

        It 'a user with no client gets the sample scan directly' {
            $env:ARMIS_SAMPLE_SCAN = '1'
            (Invoke-Setup).Code | Should -Be 0
            @(Get-CliCall scan).Count | Should -Be 1
            (Get-Row sample-scan).Verified | Should -Be 'ok'
        }

        It '-Bundle copies the support bundle next to the log' {
            New-Client
            Invoke-Setup @{ Bundle = $true } | Out-Null
            @(Get-ChildItem $script:LogDirT -Filter 'doctor-dev-*.zip').Count | Should -Be 1
        }

        It 'a failing network check is a warning' {
            $script:Stub.NetworkFail = $true
            (Invoke-Setup).Code | Should -Be 1
            (Get-Row armis-cli '-').Action | Should -Match 'mcp doctor --network'
        }

        It '-Report writes the JSON report' {
            New-Client
            $env:ARMIS_PROXY = 'http://u:pw123@proxy.corp:8080'
            $path = Join-Path $script:T 'out/report'
            Invoke-Setup @{ Report = $path } | Out-Null
            $doc = [IO.File]::ReadAllText("$path.json") | ConvertFrom-Json
            $doc.script_version | Should -Be '2.0.0'
            $doc.cli_version | Should -Be '1.30.0'
            $doc.mcp_version | Should -Be '1.4.2'
            $doc.region | Should -Be 'us1'
            $doc.agent_hooks | Should -Be 'unchanged'
            $doc.proxy | Should -Be 'http://***@proxy.corp:8080'
            $doc.proxy_source | Should -Be 'ARMIS_PROXY'
            $doc.mode | Should -Be 'install'
            $doc.exit_code | Should -Be 0
            [IO.File]::ReadAllText("$path.json") | Should -Match '"exit_code":\s+0,'
            $doc.status | Should -Be 'ok'
            $doc.serial | Should -Be 'SER123'
            @($doc.components | Where-Object { $_.component -eq 'cursor' })[0].installed | Should -Be 'ok'
            @($doc.components[0].PSObject.Properties.Name) | Should -Be @('user', 'component', 'detected', 'installed', 'auth', 'verified', 'action')
        }
    }

    Context 'JetBrains and the commit gate' {
        It 'JetBrains projects are registered through install jetbrains --project' {
            $p = New-TestDir (Join-Path $script:T 'proj')
            $env:ARMIS_JETBRAINS_PROJECTS = $p
            (Invoke-Setup).Code | Should -Be 0
            $c = @($script:Calls | Where-Object { $_.Args[0] -eq 'install' -and $_.Args[1] -eq 'jetbrains' })[0]
            $c.Args | Should -Contain $p
            (Get-Row jetbrains).Installed | Should -Be 'ok'
        }

        It 'a JetBrains project of another user is skipped' {
            $p = New-TestDir (Join-Path $script:T 'proj')
            $env:ARMIS_JETBRAINS_PROJECTS = $p
            Mock Get-PathOwner { 'CORP\someone' }
            Invoke-Setup | Out-Null
            (Get-Row jetbrains).Action | Should -Match 'no configured project belongs to dev'
        }

        It 'JetBrains without projects tells the admin what to do' {
            New-TestDir (Join-Path $script:TestUser.AppData 'JetBrains/IntelliJIdea2026.3') | Out-Null
            Invoke-Setup @{ Only = @('jetbrains') } | Out-Null
            (Get-Row jetbrains).Installed | Should -Be 'warn'
            (Get-Row jetbrains).Action | Should -Match 'per project'
        }

        It 'a JetBrains data directory on a bare run is a hint, not a warning' {
            New-TestDir (Join-Path $script:TestUser.AppData 'JetBrains/IntelliJIdea2026.3') | Out-Null
            (Invoke-Setup).Code | Should -Be 0
            (Get-Row jetbrains).Installed | Should -Be 'skip'
        }

        It 'the commit gate is installed in the listed repositories' {
            $repo = New-TestDir (Join-Path $script:T 'repo')
            New-TestDir (Join-Path $repo '.git') | Out-Null
            $gitDir = New-TestDir (Join-Path $script:T 'git/cmd')
            Write-TestFile (Join-Path $gitDir "git$($script:Exe)") ''
            $env:ARMIS_EXTRA_PATH = $gitDir
            $env:ARMIS_HOOK_ENABLE = '1'
            $env:ARMIS_HOOK_REPOS = $repo
            (Invoke-Setup).Code | Should -Be 0
            Test-Path -LiteralPath (Join-Path $repo '.git/hooks/pre-commit') | Should -BeTrue
            (Get-Row hook).Installed | Should -Be 'ok'
        }

        It 'the commit gate without repositories warns that it is per repository' {
            $env:ARMIS_HOOK_ENABLE = '1'
            (Invoke-Setup).Code | Should -Be 1
            (Get-Row hook).Action | Should -Match 'per repository'
        }
    }

    Context 'uninstall' {
        BeforeEach {
            $env:ARMIS_CLIENT_ID = $null
            $env:ARMIS_CLIENT_SECRET = $null
        }

        It 'full uninstall runs armis-cli uninstall --force' {
            New-Client
            Set-FakeServer (Join-Path $script:TestUser.Home '.cursor/mcp.json') mcpServers
            $r = Invoke-Setup @{ Uninstall = $true }
            $r.Code | Should -Be 0
            $a = (Get-CliCall uninstall)[0].Args
            $a | Should -Contain '--force'
            $a | Should -Not -Contain 'cursor'
            (Get-Row cursor).Verified | Should -Be 'ok'
            @($script:UserEnvOps | Where-Object { $_.Name -eq 'user-env-remove' }).Count | Should -Be 1
            (@($script:UserEnvOps | Where-Object { $_.Name -eq 'user-env-remove' })[0].Arguments[0] | ConvertFrom-Json) | Should -BeNullOrEmpty
        }

        It 'ARMIS_KEEP_CREDENTIALS=1 keeps the saved client credentials on uninstall' {
            New-Client
            $env:ARMIS_KEEP_CREDENTIALS = '1'
            Invoke-Setup @{ Uninstall = $true } | Out-Null
            $keep = @(@($script:UserEnvOps | Where-Object { $_.Name -eq 'user-env-remove' })[0].Arguments[0] | ConvertFrom-Json | ForEach-Object { $_ })
            $keep | Should -Contain 'ARMIS_CLIENT_SECRET'
            (Get-Report).mode | Should -Be 'uninstall'
        }

        It 'uninstall needs no region, MCP pin or network' {
            $env:ARMIS_REGION = $null
            $env:ARMIS_MCP_VERSION = $null
            $env:ARMIS_CLI_VERSION = $null
            (Invoke-Setup @{ Uninstall = $true; NonInteractive = $true }).Code | Should -Be 0
            Should -Invoke Invoke-HostProbe -Times 0
        }

        It 'full uninstall removes the commit gate first, without ARMIS_HOOK_ENABLE' {
            $repo = New-TestDir (Join-Path $script:T 'repo')
            Write-TestFile (Join-Path $repo '.git/hooks/pre-commit') 'x'
            $env:ARMIS_HOOK_REPOS = $repo
            Invoke-Setup @{ Uninstall = $true } | Out-Null
            Test-Path -LiteralPath (Join-Path $repo '.git/hooks/pre-commit') | Should -BeFalse
            $verbs = @($script:Calls | Where-Object { [IO.Path]::GetFileNameWithoutExtension($_.File) -eq 'armis-cli' } | ForEach-Object { $_.Args[0] })
            [array]::IndexOf($verbs, 'hook') | Should -BeLessThan ([array]::IndexOf($verbs, 'uninstall'))
        }

        It 'targeted uninstall passes only the chosen targets and keeps the user environment' {
            New-Client
            Invoke-Setup @{ Uninstall = $true; Only = @('cursor') } | Out-Null
            $a = (Get-CliCall uninstall)[0].Args
            $a | Should -Contain 'cursor'
            $a | Should -Not -Contain '--force'
            @($script:UserEnvOps | Where-Object { $_.Name -eq 'user-env-remove' }).Count | Should -Be 0
        }

        It 'uninstall of only the commit gate does not run a bare armis-cli uninstall' {
            Invoke-Setup @{ Uninstall = $true; Only = @('hook') } | Out-Null
            Get-CliCall uninstall | Should -BeNullOrEmpty
        }

        It 'uninstall with an ARMIS_CLIENTS subset removes only those clients' {
            New-Client
            $env:ARMIS_CLIENTS = 'cursor vscode'
            Invoke-Setup @{ Uninstall = $true } | Out-Null
            $a = (Get-CliCall uninstall)[0].Args
            $a | Should -Contain 'vscode'
            $a | Should -Not -Contain '--force'
        }

        It 'uninstall dry run changes nothing' {
            New-Client
            Set-FakeServer (Join-Path $script:TestUser.Home '.cursor/mcp.json') mcpServers
            $before = Get-TreeHash $script:TestUser.Home
            Invoke-Setup @{ Uninstall = $true; DryRun = $true } | Out-Null
            Get-TreeHash $script:TestUser.Home | Should -Be $before
            Get-CliCall uninstall | Should -BeNullOrEmpty
        }

        It 'uninstall without a JSON report marks the clients as failed' {
            New-Client
            $script:Stub.UninstallNoJson = $true
            Invoke-Setup @{ Uninstall = $true } | Out-Null
            (Get-Row cursor).Installed | Should -Be 'fail'
            (Get-Row mcp-server).Installed | Should -Be 'fail'
        }

        It 'uninstall without armis-cli does not report clients as removed' {
            New-Client
            Remove-Item -LiteralPath (Join-Path $script:BinDir "armis-cli$($script:Exe)")
            Invoke-Setup @{ Uninstall = $true } | Out-Null
            (Get-Row cursor).Installed | Should -Be 'skip'
            (Get-Row mcp-server).Action | Should -Match 'not installed'
        }

        It 'a client whose config still has the server after uninstall fails verification' {
            New-Client
            Set-FakeServer (Join-Path $script:TestUser.Home '.cursor/mcp.json') mcpServers
            $script:Stub.UninstallKeep = 'cursor'
            (Invoke-Setup @{ Uninstall = $true }).Code | Should -Be 2
            (Get-Row cursor).Action | Should -Match 'still registered'
        }

        It 'a JetBrains registration is removed and an invalid one is reported' {
            $p1 = New-TestDir (Join-Path $script:T 'p1')
            $p2 = New-TestDir (Join-Path $script:T 'p2')
            Set-FakeServer (Join-Path $p1 '.jb-mcp.json') mcpServers
            Write-TestFile (Join-Path $p2 '.jb-mcp.json') '{oops'
            $env:ARMIS_JETBRAINS_PROJECTS = "$p1,$p2"
            Invoke-Setup @{ Uninstall = $true } | Out-Null
            Get-JsonKey (Join-Path $p1 '.jb-mcp.json') mcpServers | Should -Not -Contain 'armis-appsec'
            (Get-Row jetbrains).Installed | Should -Be 'fail'
            (Get-Row jetbrains).Action | Should -Match 'removed from'
        }

        It 'uninstall removes the .env.bak copies' {
            $f = Join-Path $script:TestUser.Home '.armis/plugins/armis-appsec-mcp/.env.bak'
            Write-TestFile $f 'ARMIS_CLIENT_SECRET=old'
            Invoke-Setup @{ Uninstall = $true } | Out-Null
            Test-Path -LiteralPath $f | Should -BeFalse
        }
    }

    Context 'proxy' {
        It 'without a proxy no network.env is written' {
            (Invoke-Setup).Code | Should -Be 0
            Test-Path -LiteralPath (Join-Path $script:TestUser.Home '.armis/network.env') | Should -BeFalse
            (Get-Report).proxy | Should -Be 'none'
        }

        It 'ARMIS_PROXY is used for the run and saved in network.env' {
            $env:ARMIS_PROXY = 'proxy.corp:8080'
            $env:ARMIS_NO_PROXY = 'git.corp'
            (Invoke-Setup).Code | Should -Be 0
            $text = [IO.File]::ReadAllText((Join-Path $script:TestUser.Home '.armis/network.env'))
            $text | Should -Be ("# managed by armis enterprise-setup`n# Proxy for armis-cli and the Armis MCP server, from ARMIS_PROXY.`n" +
                "# They use it only while it can be reached, and connect directly otherwise.`nHTTPS_PROXY=http://proxy.corp:8080`n" +
                "HTTP_PROXY=http://proxy.corp:8080`nNO_PROXY=git.corp,localhost,127.0.0.1`n")
            (Get-CliCall '--version')[0].Proxy | Should -Be 'http://proxy.corp:8080'
            (Get-Row network-env).Installed | Should -Be 'ok'
        }

        It 'a proxy password is saved but never logged or reported' {
            New-Client
            $env:ARMIS_PROXY = 'http://jdoe:Pr0xyPass@proxy.corp:8080'
            $script:Stub.Probes['pypi.org'] = [pscustomobject]@{ Stage = 'refused'; Code = 0; ConnectCode = 0; ContentType = ''; Issuer = ''; Error = 'refused' }
            $r = Invoke-Setup @{ Verbose = $true }
            [IO.File]::ReadAllText((Join-Path $script:TestUser.Home '.armis/network.env')) | Should -Match '(?m)^HTTPS_PROXY=http://jdoe:Pr0xyPass@proxy.corp:8080$'
            (Get-CliCall install)[0].Proxy | Should -Be 'http://jdoe:Pr0xyPass@proxy.corp:8080'
            (Get-Row 'network: Python packages' '-').Action | Should -Match 'proxy http://\*\*\*@proxy.corp:8080'
            (Get-Report).proxy | Should -Be 'http://***@proxy.corp:8080'
            $r.All | Should -Not -Match 'Pr0xyPass'
            $r.Log | Should -Not -Match 'Pr0xyPass'
            foreach ($j in @(Get-ChildItem $script:LogDirT -Filter *.json)) { [IO.File]::ReadAllText($j.FullName) | Should -Not -Match 'Pr0xyPass' }
        }

        It 'HTTP_PROXY alone is used for HTTPS too, with a warning' {
            New-Client
            $env:HTTP_PROXY = 'http://plain.corp:3128'
            $r = Invoke-Setup
            $r.All | Should -Match 'only HTTP_PROXY is set.*using http://plain.corp:3128 for HTTPS too'
            (Get-CliCall install)[0].Proxy | Should -Be 'http://plain.corp:3128'
            (Get-Report).proxy_source | Should -Be 'HTTP_PROXY'
        }

        It 'HTTPS_PROXY from the environment wins over the Windows settings' {
            $env:HTTPS_PROXY = 'http://envproxy:3128'
            $script:Stub.Inet = [pscustomobject]@{ ProxyEnable = 1; ProxyServer = 'other:1'; ProxyOverride = ''; AutoConfigURL = ''; AutoDetect = $false }
            Invoke-Setup | Out-Null
            [IO.File]::ReadAllText((Join-Path $script:TestUser.Home '.armis/network.env')) | Should -Match 'HTTPS_PROXY=http://envproxy:3128'
            (Get-Report).proxy_source | Should -Be 'HTTPS_PROXY'
        }

        It 'the static Windows proxy and its bypass list are saved' {
            $script:Stub.Inet = [pscustomobject]@{ ProxyEnable = 1; ProxyServer = 'http=old:1;https=proxy.corp:8443'; ProxyOverride = '*.corp.example;<local>;10.*;intranet'; AutoConfigURL = ''; AutoDetect = $false }
            Invoke-Setup | Out-Null
            $text = [IO.File]::ReadAllText((Join-Path $script:TestUser.Home '.armis/network.env'))
            $text | Should -Match 'HTTPS_PROXY=http://proxy.corp:8443'
            $text | Should -Match 'NO_PROXY=.corp.example,intranet,localhost,127.0.0.1'
            (Get-Report).proxy_source | Should -Be 'Windows proxy settings'
        }

        It 'the machine-wide WinHTTP proxy is used when the user has no proxy' {
            $script:Stub.WinHttp = @{ Proxy = 'winhttp.corp:8080'; Bypass = '<local>;*.corp.example' }
            (Invoke-Setup).Code | Should -Be 0
            $text = [IO.File]::ReadAllText((Join-Path $script:TestUser.Home '.armis/network.env'))
            $text | Should -Match 'HTTPS_PROXY=http://winhttp.corp:8080'
            $text | Should -Match 'NO_PROXY=.corp.example'
            (Get-Report).proxy_source | Should -Be 'machine WinHTTP proxy'
        }

        It 'the WinHTTP proxy also answers when WPAD finds no PAC file, without the WPAD warning' {
            $script:Stub.Inet = [pscustomobject]@{ ProxyEnable = 0; ProxyServer = ''; ProxyOverride = ''; AutoConfigURL = ''; AutoDetect = $true }
            $script:Stub.WinHttp = @{ Proxy = 'winhttp.corp:8080'; Bypass = '' }
            $r = Invoke-Setup
            (Get-Report).proxy_source | Should -Be 'machine WinHTTP proxy'
            "$($r.Out)$($r.Err)$($r.Log)" | Should -Not -Match 'no PAC file was found'
        }

        It 'the first target user with a proxy is used, not just the first one' {
            New-Client
            Mock Get-InternetSetting {
                if ($User.Name -eq 'dev') { return [pscustomobject]@{ ProxyEnable = 1; ProxyServer = 'dev.corp:3128'; ProxyOverride = ''; AutoConfigURL = ''; AutoDetect = $false } }
                $script:Stub.Inet
            }
            $null = Invoke-Setup
            Clear-TestEnv
            $script:Users = @([pscustomobject]@{ Name = 'admin' }, [pscustomobject]@{ Name = 'dev' })
            $script:ProxyUrl = ''
            Resolve-Proxy
            $script:ProxyUrl | Should -Be 'http://dev.corp:3128'
            $script:ProxySource | Should -Be 'Windows proxy settings'
        }

        It 'the user''s own Windows proxy wins over the WinHTTP proxy' {
            $script:Stub.Inet = [pscustomobject]@{ ProxyEnable = 1; ProxyServer = 'user.corp:3128'; ProxyOverride = ''; AutoConfigURL = ''; AutoDetect = $false }
            $script:Stub.WinHttp = @{ Proxy = 'winhttp.corp:8080'; Bypass = '' }
            Invoke-Setup | Out-Null
            (Get-Report).proxy_source | Should -Be 'Windows proxy settings'
        }

        It 'a PAC file is evaluated for the setup hosts' {
            $script:Stub.Inet = [pscustomobject]@{ ProxyEnable = 0; ProxyServer = ''; ProxyOverride = ''; AutoConfigURL = 'http://wpad.corp/proxy.pac'; AutoDetect = $false }
            $script:Stub.Pac = { param($h) if ($h -eq 's3.amazonaws.com') { 'DIRECT' } else { 'PROXY pac.corp:8080; DIRECT' } }
            (Invoke-Setup).Code | Should -Be 0
            $text = [IO.File]::ReadAllText((Join-Path $script:TestUser.Home '.armis/network.env'))
            $text | Should -Match 'HTTPS_PROXY=http://pac.corp:8080'
            $text | Should -Match 'NO_PROXY=s3.amazonaws.com,localhost'
            $text | Should -Match 'from PAC file http://wpad.corp/proxy.pac'
            Should -Invoke Get-PacAnswer -ParameterFilter { $PacUrl -eq 'http://wpad.corp/proxy.pac' }
        }

        It 'a PAC file that answers DIRECT for every host means no proxy' {
            New-Client
            $script:Stub.Inet = [pscustomobject]@{ ProxyEnable = 0; ProxyServer = ''; ProxyOverride = ''; AutoConfigURL = 'http://wpad.corp/proxy.pac'; AutoDetect = $false }
            $script:Stub.Pac = { param($h) $null = $h; 'DIRECT' }
            (Invoke-Setup).Code | Should -Be 0
            Test-Path -LiteralPath (Join-Path $script:TestUser.Home '.armis/network.env') | Should -BeFalse
            (Get-CliCall install)[0].NoSystemProxy | Should -Be '1'
        }

        It 'a PAC answer that falls back to DIRECT keeps armis-cli off the dead proxy' {
            New-Client
            $script:Stub.Inet = [pscustomobject]@{ ProxyEnable = 0; ProxyServer = ''; ProxyOverride = ''; AutoConfigURL = 'http://wpad.corp/proxy.pac'; AutoDetect = $false }
            $script:Stub.Pac = { param($h) $null = $h; ConvertFrom-WinHttpProxy 'dead.corp:9;DIRECT' }
            $script:Stub.TcpDown = @('dead.corp:9')
            (Invoke-Setup).Code | Should -Be 0
            (Get-CliCall install)[0].Proxy | Should -BeNullOrEmpty
            (Get-CliCall install)[0].NoSystemProxy | Should -Be '1'
        }

        It 'armis-cli keeps its own Windows proxy lookup when the PAC file names a proxy' {
            New-Client
            $script:Stub.Inet = [pscustomobject]@{ ProxyEnable = 0; ProxyServer = ''; ProxyOverride = ''; AutoConfigURL = 'http://wpad.corp/proxy.pac'; AutoDetect = $false }
            $script:Stub.Pac = { param($h) $null = $h; 'PROXY pac.corp:8080' }
            (Invoke-Setup).Code | Should -Be 0
            (Get-CliCall install)[0].NoSystemProxy | Should -BeNullOrEmpty
        }

        It 'a PAC file that splits the hosts over two proxies uses the Armis API''s' {
            $script:Stub.Inet = [pscustomobject]@{ ProxyEnable = 0; ProxyServer = ''; ProxyOverride = ''; AutoConfigURL = 'http://wpad.corp/proxy.pac'; AutoDetect = $false }
            $script:Stub.Pac = { param($h) if ($h -like '*armis.com') { 'PROXY b.corp:2' } else { 'PROXY a.corp:1' } }
            $r = Invoke-Setup
            $r.Code | Should -Not -Be 3
            $r.All | Should -Match 'different proxies \(http://a.corp:1,http://b.corp:2\).*so http://b.corp:2 is used'
            [IO.File]::ReadAllText((Join-Path $script:TestUser.Home '.armis/network.env')) | Should -Match 'HTTPS_PROXY=http://b.corp:2'
        }

        It 'a PAC file with a SOCKS proxy exits 3' {
            $script:Stub.Inet = [pscustomobject]@{ ProxyEnable = 0; ProxyServer = ''; ProxyOverride = ''; AutoConfigURL = 'http://wpad.corp/proxy.pac'; AutoDetect = $false }
            $script:Stub.Pac = { param($h) $null = $h; ConvertFrom-WinHttpProxy 'socks=socks.corp:1080' }
            $r = Invoke-Setup
            $r.Code | Should -Be 3
            $r.Err | Should -Match 'cannot use'
        }

        It 'a PAC file that cannot be downloaded exits 3' {
            $script:Stub.Inet = [pscustomobject]@{ ProxyEnable = 0; ProxyServer = ''; ProxyOverride = ''; AutoConfigURL = 'http://wpad.corp/proxy.pac'; AutoDetect = $false }
            $script:Stub.Pac = { param($h) $null = $h; 'error 12167' }
            $r = Invoke-Setup
            $r.Code | Should -Be 3
            $r.Err | Should -Match 'could not download http://wpad.corp/proxy.pac'
        }

        It 'a PAC file''s next proxy is used when the first cannot be reached' {
            $script:Stub.Inet = [pscustomobject]@{ ProxyEnable = 0; ProxyServer = ''; ProxyOverride = ''; AutoConfigURL = 'http://wpad.corp/proxy.pac'; AutoDetect = $false }
            $script:Stub.Pac = { param($h) $null = $h; 'PROXY down.corp:8080; PROXY up.corp:3128; DIRECT' }
            $script:Stub.TcpDown = @('down.corp:8080')
            (Invoke-Setup).Code | Should -Be 0
            [IO.File]::ReadAllText((Join-Path $script:TestUser.Home '.armis/network.env')) | Should -Match 'HTTPS_PROXY=http://up.corp:3128'
            @($script:Dials | Where-Object { $_ -eq 'down.corp:8080' }).Count | Should -Be 1
            @($script:Dials | Where-Object { $_ -eq 'up.corp:3128' }).Count | Should -Be 1
        }

        It 'a PAC file''s DIRECT fallback is used when its proxy cannot be reached' {
            $script:Stub.Inet = [pscustomobject]@{ ProxyEnable = 0; ProxyServer = ''; ProxyOverride = ''; AutoConfigURL = 'http://wpad.corp/proxy.pac'; AutoDetect = $false }
            $script:Stub.Pac = { param($h) $null = $h; 'PROXY down.corp:8080; DIRECT' }
            $script:Stub.TcpDown = @('down.corp:8080')
            (Invoke-Setup).Code | Should -Be 0
            Test-Path -LiteralPath (Join-Path $script:TestUser.Home '.armis/network.env') | Should -BeFalse
            (Get-Report).proxy | Should -Be 'none'
        }

        It 'when no proxy a PAC file lists can be reached the first is kept' {
            $script:Stub.Inet = [pscustomobject]@{ ProxyEnable = 0; ProxyServer = ''; ProxyOverride = ''; AutoConfigURL = 'http://wpad.corp/proxy.pac'; AutoDetect = $false }
            $script:Stub.Pac = { param($h) $null = $h; 'PROXY a.corp:8080; PROXY b.corp:8080' }
            $script:Stub.TcpDown = @('a.corp:8080', 'b.corp:8080')
            Invoke-Setup | Out-Null
            (Get-Report).proxy | Should -Be 'http://a.corp:8080'
        }

        It 'a SOCKS entry before an HTTP proxy in a PAC file is skipped' {
            $script:Stub.Inet = [pscustomobject]@{ ProxyEnable = 0; ProxyServer = ''; ProxyOverride = ''; AutoConfigURL = 'http://wpad.corp/proxy.pac'; AutoDetect = $false }
            $script:Stub.Pac = { param($h) $null = $h; ConvertFrom-WinHttpProxy 'socks=s.corp:1080;http.corp:8080' }
            (Invoke-Setup).Code | Should -Be 0
            (Get-Report).proxy | Should -Be 'http://http.corp:8080'
            $script:Dials | Should -Not -Contain 's.corp:1080'
        }

        It 'a PAC answer that is DIRECT for some hosts after a down proxy keeps them off the proxy' {
            $script:Stub.Inet = [pscustomobject]@{ ProxyEnable = 0; ProxyServer = ''; ProxyOverride = ''; AutoConfigURL = 'http://wpad.corp/proxy.pac'; AutoDetect = $false }
            $script:Stub.Pac = { param($h) if ($h -eq 'pypi.org') { 'PROXY down.corp:1; DIRECT' } else { 'PROXY up.corp:8080' } }
            $script:Stub.TcpDown = @('down.corp:1')
            (Invoke-Setup).Code | Should -Be 0
            [IO.File]::ReadAllText((Join-Path $script:TestUser.Home '.armis/network.env')) | Should -Match 'NO_PROXY=pypi.org,localhost'
        }

        It 'with auto-discovery the PAC file at wpad.<domain> is used' {
            $script:Stub.Inet = [pscustomobject]@{ ProxyEnable = 0; ProxyServer = ''; ProxyOverride = ''; AutoConfigURL = ''; AutoDetect = $true }
            $script:Stub.DnsDomains = @('lab.corp.example.com')
            $script:Stub.Wpad = @{ 'http://wpad.corp.example.com/wpad.dat' = 'function FindProxyForURL(url, host) { return "PROXY wpad-proxy:8080"; }' }
            $script:Stub.Pac = { param($h) $null = $h; 'PROXY wpad-proxy:8080' }
            (Invoke-Setup).Code | Should -Be 0
            @($script:Downloads | Where-Object { $_ -like '*wpad*' }) | Should -Be @('http://wpad.lab.corp.example.com/wpad.dat', 'http://wpad.corp.example.com/wpad.dat')
            Should -Invoke Get-PacAnswer -ParameterFilter { $PacUrl -eq 'http://wpad.corp.example.com/wpad.dat' }
            (Get-Report).proxy_source | Should -Be 'WPAD http://wpad.corp.example.com/wpad.dat'
            [IO.File]::ReadAllText((Join-Path $script:TestUser.Home '.armis/network.env')) | Should -Match 'HTTPS_PROXY=http://wpad-proxy:8080'
        }

        It 'with auto-discovery the PAC URL from DHCP comes first' {
            $script:Stub.Inet = [pscustomobject]@{ ProxyEnable = 0; ProxyServer = ''; ProxyOverride = ''; AutoConfigURL = ''; AutoDetect = $true }
            $script:Stub.DhcpPac = 'http://pac.corp.example.com/proxy.pac'
            $script:Stub.DnsDomains = @('corp.example.com')
            $script:Stub.Wpad = @{
                'http://pac.corp.example.com/proxy.pac'   = 'function FindProxyForURL(u, h) { return "PROXY dhcp:1"; }'
                'http://wpad.corp.example.com/wpad.dat' = 'function FindProxyForURL(u, h) { return "PROXY dns:1"; }'
            }
            $script:Stub.Pac = { param($h) $null = $h; 'PROXY dhcp:8080' }
            Invoke-Setup | Out-Null
            (Get-Report).proxy_source | Should -Be 'WPAD http://pac.corp.example.com/proxy.pac'
            $script:Downloads | Should -Not -Contain 'http://wpad.corp.example.com/wpad.dat'
        }

        It 'a wpad.dat that is not a PAC file is passed over' {
            $script:Stub.Inet = [pscustomobject]@{ ProxyEnable = 0; ProxyServer = ''; ProxyOverride = ''; AutoConfigURL = ''; AutoDetect = $true }
            $script:Stub.DnsDomains = @('lab.corp.example.com')
            $script:Stub.Wpad = @{
                'http://wpad.lab.corp.example.com/wpad.dat' = '<html>captive portal</html>'
                'http://wpad.corp.example.com/wpad.dat'     = 'function FindProxyForURL(u, h) { return "DIRECT"; }'
            }
            $script:Stub.Pac = { param($h) $null = $h; 'DIRECT' }
            Invoke-Setup | Out-Null
            Should -Invoke Get-PacAnswer -Times 1 -ParameterFilter { $PacUrl -eq 'http://wpad.corp.example.com/wpad.dat' }
        }

        It 'auto-discovery never asks a domain anyone can register under' {
            $script:Stub.Inet = [pscustomobject]@{ ProxyEnable = 0; ProxyServer = ''; ProxyOverride = ''; AutoConfigURL = ''; AutoDetect = $true }
            $script:Stub.DnsDomains = @('example.ac.il', 'corp.co.uk', 'example.com', 'home.arpa', 'printer.local', 'intranet')
            $r = Invoke-Setup
            $r.Code | Should -Be 0
            $r.Err | Should -Match 'no PAC file was found through DHCP or wpad.<domain>'
            @($script:Downloads | Where-Object { $_ -like '*wpad*' }) | Should -Be @(
                'http://wpad.example.ac.il/wpad.dat', 'http://wpad.corp.co.uk/wpad.dat', 'http://wpad.example.com/wpad.dat')
            Test-Path -LiteralPath (Join-Path $script:TestUser.Home '.armis/network.env') | Should -BeFalse
        }

        It 'a run that finds no proxy keeps a network.env this script wrote' {
            $f = Join-Path $script:TestUser.Home '.armis/network.env'
            $saved = "# managed by armis enterprise-setup`nHTTPS_PROXY=http://office:8080`nHTTP_PROXY=http://office:8080`n"
            Write-TestFile $f $saved
            $r = Invoke-Setup
            $r.Code | Should -Be 0
            [IO.File]::ReadAllText($f) | Should -Be $saved
            $r.Log | Should -Match 'kept .*network.env: no proxy found on this network; set ARMIS_PROXY=none to remove it'
            (Get-Row network-env).Installed | Should -Be 'ok'
            (Get-CliCall '--version')[0].Proxy | Should -BeNullOrEmpty
        }

        It 'a PAC file that answers DIRECT keeps a network.env this script wrote' {
            $f = Join-Path $script:TestUser.Home '.armis/network.env'
            $saved = "# managed by armis enterprise-setup`nHTTPS_PROXY=http://office:8080`n"
            Write-TestFile $f $saved
            $script:Stub.Inet = [pscustomobject]@{ ProxyEnable = 0; ProxyServer = ''; ProxyOverride = ''; AutoConfigURL = 'http://wpad.corp/proxy.pac'; AutoDetect = $false }
            $script:Stub.Pac = { param($h) $null = $h; 'DIRECT' }
            (Invoke-Setup).Code | Should -Be 0
            [IO.File]::ReadAllText($f) | Should -Be $saved
        }

        It 'ARMIS_PROXY=none removes a network.env this script wrote, not someone else''s' {
            $f = Join-Path $script:TestUser.Home '.armis/network.env'
            $env:ARMIS_PROXY = 'none'
            $env:HTTPS_PROXY = 'http://ignored:1'
            Write-TestFile $f "HTTPS_PROXY=http://mine:1`n"
            Invoke-Setup | Out-Null
            Test-Path -LiteralPath $f | Should -BeTrue
            Write-TestFile $f "# managed by armis enterprise-setup`nHTTPS_PROXY=http://old:1`n"
            Invoke-Setup | Out-Null
            Test-Path -LiteralPath $f | Should -BeFalse
            (Get-CliCall '--version')[0].Proxy | Should -BeNullOrEmpty
        }

        It 'a full uninstall removes network.env' {
            $f = Join-Path $script:TestUser.Home '.armis/network.env'
            Write-TestFile $f "# managed by armis enterprise-setup`nHTTPS_PROXY=http://old:1`n"
            Invoke-Setup @{ Uninstall = $true } | Out-Null
            Test-Path -LiteralPath $f | Should -BeFalse
        }

        It 'a dry run does not write network.env' {
            $env:ARMIS_PROXY = 'http://proxy.corp:8080'
            Invoke-Setup @{ DryRun = $true } | Out-Null
            Test-Path -LiteralPath (Join-Path $script:TestUser.Home '.armis/network.env') | Should -BeFalse
        }
    }

    Context 'host diagnosis' {
        It 'an untrusted TLS certificate names its issuer' {
            $script:Stub.Probes['pypi.org'] = [pscustomobject]@{ Stage = 'tls-untrusted'; Code = 0; ConnectCode = 0; ContentType = ''; Issuer = 'Corp Inspection CA'; Error = 'RemoteCertificateChainErrors' }
            (Invoke-Setup).Code | Should -Be 1
            (Get-Row 'network: Python packages' '-').Action | Should -Match 'issued by "Corp Inspection CA".*Trusted Root Certification Authorities'
        }

        It 'an untrusted certificate on the Armis API stops the run' {
            $script:Stub.Probes['moose.armis.com'] = [pscustomobject]@{ Stage = 'tls-untrusted'; Code = 0; ConnectCode = 0; ContentType = ''; Issuer = 'Corp Inspection CA'; Error = '' }
            (Invoke-Setup).Code | Should -Be 3
        }

        It 'a proxy that wants an NTLM or Kerberos sign-in points to Px' {
            $script:ProxyUrl = 'http://proxy.corp:8080'
            $script:ProxyNoProxy = ''
            $d = Get-HostDiagnosis 'Armis API' 'https://moose.armis.com' ([pscustomobject]@{ Stage = 'connect'; Code = 0; ConnectCode = 407; ProxyAuth = 'NTLM,Negotiate'; ContentType = ''; Issuer = ''; Error = '' })
            $d | Should -Match 'sign-in \(HTTP 407: NTLM or Negotiate \(Kerberos\)\)'
            $d | Should -Match "run Px \(pip install px-proxy\), which signs in to the proxy with the developer's Windows login"
            $d | Should -Not -Match 'cntlm'
        }

        It 'a proxy that names no sign-in scheme still points to Px' {
            $script:ProxyUrl = 'http://proxy.corp:8080'
            $script:ProxyNoProxy = ''
            $d = Get-HostDiagnosis 'Armis API' 'https://moose.armis.com' ([pscustomobject]@{ Stage = 'connect'; Code = 0; ConnectCode = 407; ProxyAuth = ''; ContentType = ''; Issuer = ''; Error = '' })
            $d | Should -Match 'HTTP 407: no scheme named'
            $d | Should -Match 'run Px'
        }

        It 'a proxy that wants a Basic sign-in suggests credentials in ARMIS_PROXY' {
            $script:ProxyUrl = 'http://proxy.corp:8080'
            $script:ProxyNoProxy = ''
            $d = Get-HostDiagnosis 'Armis API' 'https://moose.armis.com' ([pscustomobject]@{ Stage = 'connect'; Code = 0; ConnectCode = 407; ProxyAuth = 'Basic'; ContentType = ''; Issuer = ''; Error = '' })
            $d | Should -Match '\(HTTP 407, Basic\)'
            $d | Should -Match 'ARMIS_PROXY=http://USER:PASSWORD@'
            $d | Should -Not -Match 'cntlm'
        }

        It 'a proxy that rejects the credentials in its URL says so' {
            $script:ProxyUrl = 'http://svc:Wr0ng@proxy.corp:8080'
            $script:ProxyNoProxy = ''
            $d = Get-HostDiagnosis 'Armis API' 'https://moose.armis.com' ([pscustomobject]@{ Stage = 'connect'; Code = 0; ConnectCode = 407; ProxyAuth = 'Basic'; ContentType = ''; Issuer = ''; Error = '' })
            $d | Should -Match 'rejected the user name and password in the proxy URL'
            $d | Should -Not -Match 'Wr0ng'
        }

        It 'Read-HttpHead collects every Proxy-Authenticate scheme' {
            $raw = "HTTP/1.1 407 Proxy Authentication Required`r`nProxy-Authenticate: Negotiate`r`nProxy-Authenticate: NTLM`r`nProxy-Authenticate: Basic realm=`"corp`"`r`n`r`n"
            $ms = New-Object IO.MemoryStream (, [Text.Encoding]::ASCII.GetBytes($raw))
            $h = Read-HttpHead $ms
            $h.Code | Should -Be 407
            $h.AuthSchemes | Should -Be @('Negotiate', 'NTLM', 'Basic')
        }

        It 'a block page is reported as a blocked host' {
            $script:ProxyUrl = ''
            $d = Get-HostDiagnosis 'Armis API' 'https://moose.armis.com' ([pscustomobject]@{ Stage = 'ok'; Code = 403; ConnectCode = 0; ContentType = 'text/html; charset=utf-8'; Issuer = ''; Error = '' })
            $d | Should -Match 'HTTP 403 with a web page'
        }

        It 'a refused connection through the proxy names the proxy, masked' {
            $script:ProxyUrl = 'http://u:secretpw@proxy.corp:8080'
            $script:ProxyNoProxy = ''
            $d = Get-HostDiagnosis 'Armis API' 'https://moose.armis.com' ([pscustomobject]@{ Stage = 'refused'; Code = 0; ConnectCode = 0; ContentType = ''; Issuer = ''; Error = '' })
            $d | Should -Match 'cannot connect to the proxy http://\*\*\*@proxy.corp:8080'
        }

        It 'a host on NO_PROXY is diagnosed as a direct connection' {
            $script:ProxyUrl = 'http://proxy.corp:8080'
            $script:ProxyNoProxy = '.armis.com,localhost'
            $d = Get-HostDiagnosis 'Armis API' 'https://moose.armis.com' ([pscustomobject]@{ Stage = 'timeout'; Code = 0; ConnectCode = 0; ContentType = ''; Issuer = ''; Error = '' })
            $d | Should -Be 'connecting to moose.armis.com timed out; a firewall may be dropping the connection'
        }
    }

    Context 'private Python' {
        It 'a user without Python gets a private Python in .armis\python, first on the user PATH' {
            New-Client
            $script:Stub.NoPython = $true
            $script:Stub.PythonBytes = New-PythonArchive
            $env:ARMIS_PYTHON_URL = 'https://mirror.example/python.tar.gz'
            $env:ARMIS_PYTHON_SHA256 = Get-Sha256 $script:Stub.PythonBytes
            (Invoke-Setup).Code | Should -Be 0
            $py = Join-Path $script:TestUser.Home '.armis/python'
            Test-Path -LiteralPath (Join-Path $py 'python.exe') | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $py $script:PythonMark) | Should -BeTrue
            (Get-Row python).Installed | Should -Be 'ok'
            $ops = @($script:UserEnvOps | Where-Object { $_.Name -eq 'user-env' } | ForEach-Object { $_.Arguments[0] | ConvertFrom-Json })
            @($ops | Where-Object { @($_.Prepend) -contains $py }).Count | Should -BeGreaterThan 0
            @(Get-CliCall install).Count | Should -Be 1
        }

        It 'a Python download with the wrong checksum is not installed' {
            New-Client
            $script:Stub.NoPython = $true
            $env:ARMIS_PYTHON_URL = 'https://mirror.example/python.tar.gz'
            $env:ARMIS_PYTHON_SHA256 = 'a' * 64
            (Invoke-Setup).Code | Should -Be 1
            (Get-Row python).Action | Should -Match 'was not installed'
            Test-Path -LiteralPath (Join-Path $script:TestUser.Home '.armis/python') | Should -BeFalse
        }

        It 'the pinned Python checksum is used without a mirror' {
            New-Client
            $script:Stub.NoPython = $true
            Invoke-Setup | Out-Null
            $script:Downloads | Should -Contain "$($script:PythonReleaseUrl)/$($script:PythonBuild)-x86_64-pc-windows-msvc-install_only_stripped.tar.gz"
            (Get-Row python).Action | Should -Match $script:PythonSha256X64
        }

        It 'a full uninstall removes the private Python, not one the user made' {
            $py = Join-Path $script:TestUser.Home '.armis/python'
            Write-TestFile (Join-Path $py $script:PythonMark) ''
            Invoke-Setup @{ Uninstall = $true } | Out-Null
            Test-Path -LiteralPath $py | Should -BeFalse
            Write-TestFile (Join-Path $py 'python.exe') ''
            Invoke-Setup @{ Uninstall = $true } | Out-Null
            Test-Path -LiteralPath $py | Should -BeTrue
        }
    }

    Context 'Git for Windows' {
        BeforeEach {
            Mock Test-GitBash { $script:Stub.GitOk }
            $env:ARMIS_GIT_URL = 'https://mirror.example/Git-64-bit.exe'
            $env:ARMIS_GIT_SHA256 = Get-Sha256 $script:Stub.GitBytes
        }

        It 'a developer without Git for Windows gets it for their account only, silently' {
            New-Client
            (Invoke-Setup).Code | Should -Be 0
            (Get-Row git-bash).Installed | Should -Be 'ok'
            $script:Stub.GitRuns.Count | Should -Be 1
            $a = $script:Stub.GitRuns[0]
            $a | Should -Contain '/CURRENTUSER'
            $a | Should -Not -Contain '/ALLUSERS'
            $a | Should -Contain '/VERYSILENT'
            $a | Should -Contain '/NORESTART'
            @($script:Calls | Where-Object { [IO.Path]::GetFileName($_.File) -eq 'git-setup.exe' -and $_.AsSelf }).Count | Should -Be 1
        }

        It 'Git for Windows is installed before armis-cli registers the MCP server' {
            New-Client
            Invoke-Setup | Out-Null
            $git = -1
            $install = -1
            for ($i = 0; $i -lt $script:Calls.Count; $i++) {
                $c = $script:Calls[$i]
                if ($git -lt 0 -and [IO.Path]::GetFileName($c.File) -eq 'git-setup.exe') { $git = $i }
                if ($install -lt 0 -and [IO.Path]::GetFileNameWithoutExtension($c.File) -eq 'armis-cli' -and $c.Args -contains 'install') { $install = $i }
            }
            $git | Should -BeGreaterThan -1
            $git | Should -BeLessThan $install
        }

        It 'Git for Windows that is already there is left alone' {
            New-Client
            $script:Stub.GitOk = $true
            (Invoke-Setup).Code | Should -Be 0
            $script:Stub.GitRuns.Count | Should -Be 0
            Get-Row git-bash | Should -BeNullOrEmpty
            $script:Downloads | Should -Not -Contain $env:ARMIS_GIT_URL
        }

        It 'a user with no editor gets no Git for Windows' {
            (Invoke-Setup).Code | Should -Be 0
            $script:Stub.GitRuns.Count | Should -Be 0
        }

        It 'a Git for Windows download with the wrong checksum is not run' {
            New-Client
            $env:ARMIS_GIT_SHA256 = 'b' * 64
            (Invoke-Setup).Code | Should -Be 1
            (Get-Row git-bash).Installed | Should -Be 'fail'
            (Get-Row git-bash).Action | Should -Match 'was not installed'
            $script:Stub.GitRuns.Count | Should -Be 0
        }

        It 'the pinned Git for Windows release and checksum are used without a mirror' {
            New-Client
            $env:ARMIS_GIT_URL = $null
            $env:ARMIS_GIT_SHA256 = $null
            Invoke-Setup | Out-Null
            $script:Downloads | Should -Contain "$($script:GitReleaseUrl)/Git-$($script:GitBuild)-64-bit.exe"
            (Get-Row git-bash).Action | Should -Match $script:GitSha256X64
        }

        It 'a failing Git for Windows installer is reported with its log' {
            New-Client
            $script:Stub.GitRc = 1
            (Invoke-Setup).Code | Should -Be 1
            (Get-Row git-bash).Installed | Should -Be 'fail'
            (Get-Row git-bash).Action | Should -Match 'exited with 1 \(log: .*git-setup\.log\)'
        }

        It 'a dry run downloads and installs nothing' {
            New-Client
            Invoke-Setup @{ DryRun = $true } | Out-Null
            $script:Stub.GitRuns.Count | Should -Be 0
            $script:Downloads | Should -Not -Contain $env:ARMIS_GIT_URL
        }

        It 'ARMIS_GIT_URL without its checksum exits 3' {
            $env:ARMIS_GIT_SHA256 = $null
            $r = Invoke-Setup
            $r.Code | Should -Be 3
            $r.Err | Should -Match 'set ARMIS_GIT_URL and ARMIS_GIT_SHA256 together'
        }

        It 'an invalid ARMIS_INSTALL_GIT exits 3' {
            $env:ARMIS_INSTALL_GIT = 'yes'
            (Invoke-Setup).Code | Should -Be 3
        }
    }

    Context 'as SYSTEM' {
        BeforeEach {
            $script:SavedSystemRoot = $env:SystemRoot
            if (-not $env:SystemRoot) { $env:SystemRoot = Join-Path $script:T 'Windows' }
            $odd = "dev O'Brien " + [char]0x2018 + 'x' + [char]0x2019
            $script:TestUser = New-FakeUser -Name 'dev' -UserHome (New-TestDir (Join-Path $script:T $odd)) -Current $false
            Mock Test-IsSystem { $true }
            Mock Get-SignedInUser { @([pscustomobject]@{ Name = 'dev'; Domain = 'CORP'; Session = 1 }) }
            Mock Complete-UserInfo { $script:TestUser }
            Mock New-WorkDir { $script:Work = New-TestDir (Join-Path $script:T 'work') }
        }

        AfterEach { $env:SystemRoot = $script:SavedSystemRoot }

        It 'files in the developer''s profile are written as the developer, not SYSTEM' {
            New-Client
            Write-TestFile (Join-Path $script:TestUser.Home '.cursor/mcp.json') '{"mcpServers":{"other":{"command":"x"}}}'
            $env:ARMIS_PROXY = 'http://jdoe:Pr0xyPass@proxy.corp:8080'
            $r = Invoke-Setup @{ Verbose = $true }
            $r.Code | Should -Be 0
            [IO.File]::ReadAllText((Join-Path $script:TestUser.Home '.armis/network.env')) | Should -Match 'HTTPS_PROXY=http://jdoe:Pr0xyPass@proxy.corp:8080'
            $r.Log | Should -Not -Match 'Pr0xyPass'
            @(Get-Backup).Count | Should -Be 1
            $ops = @($script:Calls | Where-Object { $_.Args -contains '-UserOp' })
            $ops.Count | Should -BeGreaterThan 1
            @($ops | Where-Object { $_.User -ne 'dev' }).Count | Should -Be 0
            @($script:Calls | Where-Object { $_.User -ne 'dev' }).Count | Should -Be 0
            @($script:Calls | Where-Object { ($_.Args -join ' ') -match 'Pr0xyPass' }).Count | Should -Be 0
            @($ops | Where-Object { $_.Args[[array]::IndexOf($_.Args, '-File') + 1] -ne (Join-Path $script:Work 'enterprise-setup.ps1') }).Count | Should -Be 0
        }

        It 'a CA only in the developer''s certificate store passes for the hosts only their tools use' {
            New-Client
            $script:Stub.Probes['pypi.org'] = [pscustomobject]@{ Stage = 'tls-untrusted'; Code = 0; ConnectCode = 0; ContentType = ''; Issuer = 'Corp Inspection CA'; Error = 'RemoteCertificateChainErrors' }
            Mock Invoke-UserOp -ParameterFilter { $Name -eq 'host-probe' } { [pscustomobject]@{ Ok = $true; Output = '{"Stage":"ok"}' } }
            $r = Invoke-Setup
            $r.Code | Should -Be 0
            Get-Row 'network: Python packages' '-' | Should -BeNullOrEmpty
            Should -Invoke Invoke-UserOp -ParameterFilter { $Name -eq 'host-probe' -and $User.Name -eq 'dev' -and $Arguments[0] -eq 'https://pypi.org/simple/' }
        }

        It 'a CA the developers trust but SYSTEM does not is still a problem for the downloads SYSTEM makes' {
            New-Client
            $script:Stub.Probes['release-assets.githubusercontent.com'] = [pscustomobject]@{ Stage = 'tls-untrusted'; Code = 0; ConnectCode = 0; ContentType = ''; Issuer = 'Corp Inspection CA'; Error = '' }
            Mock Invoke-UserOp -ParameterFilter { $Name -eq 'host-probe' } { [pscustomobject]@{ Ok = $true; Output = '{"Stage":"ok"}' } }
            (Invoke-Setup).Code | Should -Be 1
            (Get-Row 'network: GitHub release downloads' '-').Action | Should -Match 'signed-in users trust but this PC \(SYSTEM\) does not.*Local Computer'
        }

        It 'a CA nobody trusts is reported as untrusted' {
            New-Client
            $script:Stub.Probes['pypi.org'] = [pscustomobject]@{ Stage = 'tls-untrusted'; Code = 0; ConnectCode = 0; ContentType = ''; Issuer = 'Corp Inspection CA'; Error = '' }
            Mock Invoke-UserOp -ParameterFilter { $Name -eq 'host-probe' } { [pscustomobject]@{ Ok = $true; Output = '{"Stage":"tls-untrusted"}' } }
            (Invoke-Setup).Code | Should -Be 1
            (Get-Row 'network: Python packages' '-').Action | Should -Match '"Corp Inspection CA", which this PC does not trust'
        }

        It 'the TLS check runs as the developer through a real child PowerShell' {
            New-Client
            $script:Stub.Probes['pypi.org'] = [pscustomobject]@{ Stage = 'tls-untrusted'; Code = 0; ConnectCode = 0; ContentType = ''; Issuer = 'Corp Inspection CA'; Error = '' }
            $env:ARMIS_PROXY = 'http://jdoe:Pr0xyPass@127.0.0.1:9'
            $r = Invoke-Setup @{ Verbose = $true }
            $r.Code | Should -Be 1
            $r.Log | Should -Match '\[dev\] TLS check of https://pypi.org/simple/: refused'
            (Get-Row 'network: Python packages' '-').Action | Should -Match 'Corp Inspection CA'
            $probe = @($script:Calls | Where-Object { $_.Args -contains 'host-probe' })
            $probe.Count | Should -Be 1
            ($probe[0].Args -join ' ') | Should -Not -Match 'Pr0xyPass'
        }

        It 'a native helper that application control blocks stops the run with the reason' {
            Mock Initialize-Native { throw 'Windows would not compile or load this script''s native helper (blocked); application control (WDAC) may block code compiled at run time' }
            $r = Invoke-Setup
            $r.Code | Should -Be 3
            (Get-Row preflight '-').Action | Should -Match 'application control'
        }

        It 'a target user who is not signed in is reported' {
            $env:ARMIS_TARGET_USERS = 'dev,alice'
            (Invoke-Setup).Code | Should -Be 1
            (Get-Row mcp-server 'alice').Action | Should -Match 'alice is not signed in'
        }

        It 'as SYSTEM, Git for Windows is installed once for the whole PC' {
            New-Client
            Mock Test-GitBash { $script:Stub.GitOk }
            $script:Stub.GitBytes = [byte[]]@(7, 8, 9)
            $env:ARMIS_GIT_URL = 'https://mirror.example/Git-64-bit.exe'
            $env:ARMIS_GIT_SHA256 = Get-Sha256 $script:Stub.GitBytes
            (Invoke-Setup).Code | Should -Be 0
            $script:Stub.GitRuns.Count | Should -Be 1
            $script:Stub.GitRuns[0] | Should -Contain '/ALLUSERS'
            @($script:Calls | Where-Object { [IO.Path]::GetFileName($_.File) -eq 'git-setup.exe' -and $_.AsSelf }).Count | Should -Be 1
            (Get-Row git-bash).Installed | Should -Be 'ok'
        }

        It 'nobody signed in is a warning' {
            Mock Get-SignedInUser { @() }
            (Invoke-Setup).Code | Should -Be 1
            (Get-Row users '-').Action | Should -Match 'nobody signed in'
        }

        It 'a JetBrains registration is removed as the developer on uninstall' {
            $env:ARMIS_CLIENT_ID = $null
            $env:ARMIS_CLIENT_SECRET = $null
            $p = New-TestDir (Join-Path $script:T 'proj')
            Set-FakeServer (Join-Path $p '.jb-mcp.json') mcpServers
            $env:ARMIS_JETBRAINS_PROJECTS = $p
            Invoke-Setup @{ Uninstall = $true } | Out-Null
            Get-JsonKey (Join-Path $p '.jb-mcp.json') mcpServers | Should -Not -Contain 'armis-appsec'
            (Get-Row jetbrains).Action | Should -Match 'removed from'
        }
    }
}

Describe 'helpers' {
    It 'ConvertTo-CommandLine quotes the way CommandLineToArgvW splits' {
        ConvertTo-CommandLine @('a', 'b c', '', 'x"y', 'C:\a b\', 'C:\p\q') | Should -Be 'a "b c" "" "x\"y" "C:\a b\\" C:\p\q'
    }

    It 'Start-ToolProcess passes arguments through a real process and captures both streams' {
        $script:OnWindows = ($env:OS -eq 'Windows_NT')
        $script:IsSystem = $false
        $out = Join-Path $TestDrive 'o.txt'
        $err = Join-Path $TestDrive 'e.txt'
        $rc = Start-ToolProcess -User $null -File (Get-Process -Id $PID).Path -Cwd $TestDrive -Env @{ ARMIS_T = 'v 1' } -OutPath $out -ErrPath $err -TimeoutSec 60 `
            -Arguments @('-NoProfile', '-NonInteractive', '-Command', '[Console]::Out.Write($env:ARMIS_T + "|" + ''a "b"''); [Console]::Error.Write(''oops''); exit 3')
        $rc | Should -Be 3
        [IO.File]::ReadAllText($out) | Should -Be 'v 1|a "b"'
        [IO.File]::ReadAllText($err) | Should -Be 'oops'
    }

    It 'Start-ToolProcess stops a command that runs too long' {
        $script:OnWindows = ($env:OS -eq 'Windows_NT')
        $script:IsSystem = $false
        $out = Join-Path $TestDrive 't.txt'
        $rc = Start-ToolProcess -User $null -File (Get-Process -Id $PID).Path -Cwd $TestDrive -Env @{} -OutPath $out -ErrPath $out -TimeoutSec 2 `
            -Arguments @('-NoProfile', '-NonInteractive', '-Command', 'Start-Sleep -Seconds 60')
        $rc | Should -Be 124
    }

    It 'Start-ToolProcess reports a command that cannot start' {
        $script:IsSystem = $false
        $out = Join-Path $TestDrive 'n.txt'
        Start-ToolProcess -User $null -File (Join-Path $TestDrive 'nope.exe') -Cwd $TestDrive -Env @{} -OutPath $out -ErrPath $out -TimeoutSec 5 -Arguments @() | Should -Be 127
    }

    It 'Invoke-UserOpEntry runs an operation with the arguments from the environment' {
        $f = Join-Path $TestDrive "op dir/it's.txt"
        foreach ($case in @(@($f, "a'b" + [char]0x2018 + "`n" + '"c"'), @($f))) {
            $env:ARMIS_SETUP_OP_ARGS = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject ([string[]]$case) -Compress)))
            $name = 'write-private'
            if ($case.Count -eq 1) { $name = 'remove' }
            $old = [Console]::Out
            [Console]::SetOut((New-Object IO.StringWriter))
            try { Invoke-UserOpEntry $name | Should -Be 0 } finally { [Console]::SetOut($old) }
            $env:ARMIS_SETUP_OP_ARGS | Should -BeNullOrEmpty
        }
        Test-Path -LiteralPath $f | Should -BeFalse
    }

    It 'Invoke-UserOpEntry writes what an operation returns and fails an unknown one' {
        $env:ARMIS_SETUP_OP_ARGS = $null
        $out = New-Object IO.StringWriter
        $err = New-Object IO.StringWriter
        $oldOut = [Console]::Out
        $oldErr = [Console]::Error
        [Console]::SetOut($out)
        [Console]::SetError($err)
        try {
            Invoke-UserOpEntry 'nope' | Should -Be 1
            $script:UserOps['echo-test'] = { param($A, $B) "$A|$B" }
            $env:ARMIS_SETUP_OP_ARGS = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('["x",""]'))
            Invoke-UserOpEntry 'echo-test' | Should -Be 0
        } finally {
            [Console]::SetOut($oldOut)
            [Console]::SetError($oldErr)
            $script:UserOps.Remove('echo-test')
        }
        $err.ToString() | Should -Match "unknown file operation 'nope'"
        $out.ToString() | Should -Be 'x|'
    }

    It 'user-env-remove keeps the variables it is given' {
        if ($env:OS -ne 'Windows_NT') { Set-ItResult -Skipped -Because 'it uses the Windows registry'; return }
        if (Test-Path 'HKCU:\Software\Armis') { Set-ItResult -Skipped -Because 'this machine has a real Armis setup'; return }
        $mk = 'HKCU:\Software\Armis\EnterpriseSetup'
        New-Item -Path $mk -Force | Out-Null
        Set-ItemProperty -Path $mk -Name ManagedVars -Value ([string[]]@('ARMIS_TEST_KEEP', 'ARMIS_TEST_DROP')) -Type MultiString
        [Environment]::SetEnvironmentVariable('ARMIS_TEST_KEEP', 'k', 'User')
        [Environment]::SetEnvironmentVariable('ARMIS_TEST_DROP', 'd', 'User')
        try {
            & $script:UserOps['user-env-remove'] '["ARMIS_TEST_KEEP"]'
            [Environment]::GetEnvironmentVariable('ARMIS_TEST_KEEP', 'User') | Should -Be 'k'
            [Environment]::GetEnvironmentVariable('ARMIS_TEST_DROP', 'User') | Should -BeNullOrEmpty
            Test-Path $mk | Should -BeFalse
        } finally {
            [Environment]::SetEnvironmentVariable('ARMIS_TEST_KEEP', $null, 'User')
            [Environment]::SetEnvironmentVariable('ARMIS_TEST_DROP', $null, 'User')
            Remove-Item -Path 'HKCU:\Software\Armis' -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'Initialize-Native names application control when the helper cannot be compiled' {
        if ('ArmisNative' -as [type]) { Set-ItResult -Skipped -Because 'the helper is already loaded'; return }
        Mock Add-Type { throw 'Code integrity blocked it' }
        { Initialize-Native } | Should -Throw '*Code integrity blocked it*application control*'
    }

    It 'the script stops in ConstrainedLanguage mode and says why' {
        $ps = (Get-Process -Id $PID).Path
        $script = (Resolve-Path "$PSScriptRoot/../../scripts/enterprise-setup.ps1").Path
        $cmd = "`$ExecutionContext.SessionState.LanguageMode = 'ConstrainedLanguage'; & '$script' -DryRun; exit `$LASTEXITCODE"
        $out = & $ps -NoProfile -NonInteractive -Command $cmd 2>&1
        $LASTEXITCODE | Should -Be 3
        ($out -join "`n") | Should -Match 'ConstrainedLanguage mode.*Sign enterprise-setup.ps1'
    }

    It 'Protect-Text redacts secrets, bearer tokens and URL credentials' {
        $script:RedactSecret = 'longsecretvalue'
        $t = Protect-Text 'ARMIS_CLIENT_SECRET=abc Bearer eyJ.x.y "client_secret": "zz" http://u:p@h:1 longsecretvalue'
        $t | Should -Be 'ARMIS_CLIENT_SECRET=*** Bearer *** "client_secret": "***" http://***@h:1 ***'
    }

    It 'Remove-JsonComment keeps strings and drops comments and trailing commas' {
        $j = Remove-JsonComment "{`"a`": `"x // not a comment, }`", // c`n `"b`": [1, 2,], /* d */ }"
        ($j | ConvertFrom-Json).a | Should -Be 'x // not a comment, }'
        @(($j | ConvertFrom-Json).b).Count | Should -Be 2
    }

    It 'ConvertFrom-WinHttpProxy turns WinHTTP answers into PAC answers' {
        ConvertFrom-WinHttpProxy 'DIRECT' | Should -Be 'DIRECT'
        ConvertFrom-WinHttpProxy 'p1:8080;p2:8080' | Should -Be 'PROXY p1:8080; PROXY p2:8080'
        ConvertFrom-WinHttpProxy 'https=p:443' | Should -Be 'PROXY p:443'
        ConvertFrom-WinHttpProxy 'socks=s:1080' | Should -Match '^SOCKS'
        ConvertFrom-WinHttpProxy 'error 12180' | Should -Be 'error 12180'
        ConvertFrom-WinHttpProxy 'p:9;DIRECT' | Should -Be 'PROXY p:9; DIRECT'
        ConvertFrom-WinHttpProxy 'https://p:443;socks=s:1080' | Should -Match '^HTTPS p:443; SOCKS'
    }

    It 'falls back to DIRECT when the only proxy a PAC answer lists ahead of DIRECT is down' {
        $script:ProxyReach = @{}
        $script:VerboseMode = $false
        Mock Test-TcpPort { $false }
        Get-PacChoice (ConvertFrom-WinHttpProxy 'dead.corp:9;DIRECT') | Should -Be 'DIRECT'
    }

    It 'ConvertFrom-ProxyServer and ConvertFrom-ProxyOverride read the Windows formats' {
        ConvertFrom-ProxyServer 'proxy:8080' | Should -Be 'proxy:8080'
        ConvertFrom-ProxyServer 'ftp=f:1;http=h:2' | Should -Be 'h:2'
        ConvertFrom-ProxyOverride '*.a.example;<local>;192.168.*;b.example' | Should -Be '.a.example,b.example'
    }

    It 'Get-WpadCandidate walks up to the organisation''s domain and no further' {
        Get-WpadCandidate 'http://dhcp/x.pac' @('a.b.example.com', 'b.example.com.', 'dept.uni.ac.il', 'shop.co.uk', 'x.gov.au', 'example', 'z.local') |
            Should -Be @('http://dhcp/x.pac', 'http://wpad.a.b.example.com/wpad.dat', 'http://wpad.b.example.com/wpad.dat',
                'http://wpad.example.com/wpad.dat', 'http://wpad.dept.uni.ac.il/wpad.dat', 'http://wpad.uni.ac.il/wpad.dat',
                'http://wpad.shop.co.uk/wpad.dat', 'http://wpad.x.gov.au/wpad.dat')
        Get-WpadCandidate 'file://c:/x.pac' @() | Should -BeNullOrEmpty
    }

    It 'Get-PacChoice takes the first DIRECT or reachable proxy, asking each proxy once' {
        $script:ProxyReach = @{}
        $script:VerboseMode = $false
        $script:Dials = New-Object System.Collections.Generic.List[string]
        Mock Test-TcpPort { $script:Dials.Add("${HostName}:$Port"); $HostName -ne 'down' }
        Get-PacChoice 'PROXY down:1; HTTPS up:443' | Should -Be 'https://up:443'
        Get-PacChoice 'PROXY down:1; DIRECT; PROXY up:2' | Should -Be 'DIRECT'
        Get-PacChoice 'SOCKS s:1; PROXY down:1' | Should -Be 'http://down:1'
        Get-PacChoice 'SOCKS s:1; SOCKS5 t:2' | Should -Be ''
        Get-PacChoice 'PROXY up' | Should -Be 'http://up'
        @($script:Dials | Where-Object { $_ -eq 'down:1' }).Count | Should -Be 1
        $script:Dials | Should -Contain 'up:80'
    }

    It 'Test-NoProxyMatch follows the NO_PROXY suffix rules' {
        $script:ProxyNoProxy = '.corp.example,exact.example'
        Test-NoProxyMatch 'git.corp.example' | Should -BeTrue
        Test-NoProxyMatch 'corp.example' | Should -BeTrue
        Test-NoProxyMatch 'exact.example' | Should -BeTrue
        Test-NoProxyMatch 'notexact.example' | Should -BeFalse
    }

    It 'Test-VersionLess compares releases' {
        Test-VersionLess '1.29.9' '1.30.0' | Should -BeTrue
        Test-VersionLess '1.30.0-rc1' '1.30.0' | Should -BeFalse
        Test-VersionLess '2.0.0' '1.30.0' | Should -BeFalse
    }

    It 'the script is ASCII, so Windows PowerShell 5.1 reads it the same without a BOM' {
        $bytes = [IO.File]::ReadAllBytes("$PSScriptRoot/../../scripts/enterprise-setup.ps1")
        @($bytes | Where-Object { $_ -gt 127 }).Count | Should -Be 0
    }
}
