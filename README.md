<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-light.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/logo-dark.svg">
  <img alt="Armis AppSec Logo" src="docs/assets/logo-dark.svg">
</picture>

# Armis CLI

[![Build Status](https://github.com/ArmisSecurity/armis-cli/actions/workflows/release.yml/badge.svg)](https://github.com/ArmisSecurity/armis-cli/actions)
[![Go Version](https://img.shields.io/badge/go-1.27.4+-blue)](https://golang.org/dl/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![SLSA 3](https://slsa.dev/images/gh-badge-level3.svg)](https://slsa.dev)
[![Coverage](https://img.shields.io/badge/coverage-check%20CI-blue)](https://github.com/ArmisSecurity/armis-cli/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://img.shields.io/badge/OpenSSF-Scorecard-blue)](https://securityscorecards.dev/)
[![Go Report Card](https://goreportcard.com/badge/github.com/ArmisSecurity/armis-cli)](https://goreportcard.com/report/github.com/ArmisSecurity/armis-cli)

Enterprise-grade CLI for static application security scanning with Armis Cloud. Integrate security scanning into developer workflows and CI/CD pipelines.

---

## Table of Contents

- [Features](#features)
- [Installation](#installation)
- [Shell Completion](#shell-completion)
- [Quick Start](#quick-start)
- [Verification](#verification)
- [Usage](#usage)
- [Ignoring Files and Suppressing Findings](#ignoring-files-and-suppressing-findings)
- [Supply Chain Protection](#supply-chain-protection)
- [Output Formats](#output-formats)
- [CI/CD Integration](#cicd-integration)
- [Environment Variables](#environment-variables)
- [Security Considerations](#security-considerations)
- [Severity Levels](#severity-levels)
- [Finding Types](#finding-types)
- [Exit Codes](#exit-codes)
- [Releases](#releases)
- [Building from Source](#building-from-source)
- [Development](#development)
- [Contributing](#contributing)
- [Support](#support)
- [License](#license)

---

## Features

- Scan repositories, container images, and pre-existing SBOMs
- Multiple output formats: human, JSON, SARIF, JUnit XML
- **SBOM generation**: Generate a Software Bill of Materials in CycloneDX (default) or SPDX 2.3 format
- **VEX generation**: Generate Vulnerability Exploitability eXchange documents
- **BOMs without a security scan**: `armis-cli bom repo` and `armis-cli bom image` build a software BOM, AI-BOM, CBOM or combined BOM
- **Supply chain protection**: Block packages published too recently (typosquatting, compromised maintainers, dependency confusion) across npm, Python, and Java — no Armis Cloud auth required
- CI/CD ready: GitHub Actions, Jenkins, GitLab, Azure, Bitbucket, CircleCI
- Configurable exit codes and fail-on severity
- Secure authentication, size limits, and best practices

## Installation

### Homebrew (macOS/Linux)

**Prerequisites:** [Homebrew](https://brew.sh) must be installed first.

```bash
brew install armissecurity/tap/armis-cli
```

### Quick Install Script

**Linux/macOS:**

```bash
curl -sSL https://raw.githubusercontent.com/ArmisSecurity/armis-cli/main/scripts/install.sh | bash
```

The script will automatically:

- Install to `~/.local/bin` (no sudo required) or `/usr/local/bin` as fallback
- Verify the installation
- Check if the command is in your PATH

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/ArmisSecurity/armis-cli/main/scripts/install.ps1 | iex
```

### Scoop (Windows) — Coming Soon

> Scoop support is planned. For now, use the PowerShell installer above or [download manually](#manual-download).

### Manual Download

Download the latest release for your platform from the [releases page](https://github.com/ArmisSecurity/armis-cli/releases).

<details>
<summary>Windows manual install steps</summary>

1. Download `armis-cli-windows-amd64.zip` from the [releases page](https://github.com/ArmisSecurity/armis-cli/releases)
2. Extract the ZIP (right-click > **Extract All**, or use PowerShell):

   ```powershell
   Expand-Archive armis-cli-windows-amd64.zip -DestinationPath .
   ```

3. Move `armis-cli.exe` to a directory in your PATH, or add its location:

   ```powershell
   $dir = "C:\Tools\armis-cli"
   New-Item -ItemType Directory -Path $dir -Force
   Move-Item armis-cli.exe $dir\
   $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
   if ([string]::IsNullOrEmpty($userPath)) {
     $newPath = $dir
   } else {
     $newPath = "$userPath;$dir"
   }
   [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
   ```

4. Restart your terminal for PATH changes to take effect.

> **Note:** These instructions use the `windows/amd64` (64-bit Intel/AMD) build. If other Windows architectures (such as ARM64) are available on the releases page, download the archive that matches your system and follow the same steps.

</details>

### Using Go

```bash
go install github.com/ArmisSecurity/armis-cli/cmd/armis-cli@latest
```

### Fleet / MDM deployment (macOS)

To roll out armis-cli and the Armis AppSec MCP server to many Macs, run `scripts/enterprise-setup.sh` by hand or from Jamf, Kandji or another MDM. It installs a pinned armis-cli and MCP server, registers the server in every editor and code agent armis-cli supports that it finds (and JetBrains projects you list), works out the proxy (including a PAC file) and tests every host through it, installs a private Python when a developer has none, checks the result, and writes a JSON report per machine, user and component.

```bash
export ARMIS_CLI_VERSION=1.30.0 ARMIS_MCP_VERSION=1.5.0 ARMIS_REGION=us1
./scripts/enterprise-setup.sh --dry-run                                    # preview
ARMIS_CREDENTIALS_FILE=/var/db/armis/credentials \
    sudo -E ./scripts/enterprise-setup.sh --non-interactive                # roll out
```

It supports `--dry-run`, `--uninstall`, `--only`/`--skip`, backups of every config it changes, and exit codes 0 (ok), 1 (partial), 2 (verification failed) and 3 (bad arguments or preflight failure). See [docs/ENTERPRISE-DEPLOYMENT.md](docs/ENTERPRISE-DEPLOYMENT.md).

### Verify Installation

After installation, verify that the CLI is working:

**Linux/macOS:**

```bash
which armis-cli
armis-cli --version
```

**Windows (PowerShell):**

```powershell
Get-Command armis-cli
armis-cli --version
```

### Troubleshooting: "command not found"

If you see "command not found" after installation:

1. **Check if it's installed:**

   ```bash
   ls -la ~/.local/bin/armis-cli
   # or
   ls -la /usr/local/bin/armis-cli
   ```

2. **Check your PATH:**

   ```bash
   echo $PATH
   ```

3. **Add to PATH if needed:**

   For **zsh** (default on macOS):

   ```bash
   echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
   source ~/.zshrc
   ```

   For **bash**:

   ```bash
   echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bash_profile
   source ~/.bash_profile
   ```

4. **Or open a new terminal window** and try again.

5. **Run directly with full path:**

   ```bash
   ~/.local/bin/armis-cli --help
   ```

#### Windows (PowerShell)

1. **Check if it's installed:**

   ```powershell
   Test-Path "$env:LOCALAPPDATA\armis-cli\armis-cli.exe"
   ```

2. **Check your PATH:**

   ```powershell
   $env:Path -split ';' | Where-Object { $_ -like '*armis*' }
   ```

3. **Add to PATH if needed:**

   ```powershell
   $dir = "$env:LOCALAPPDATA\armis-cli"
   $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
   if ([string]::IsNullOrEmpty($userPath)) {
     $newPath = $dir
   } else {
     $newPath = "$userPath;$dir"
   }
   [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
   ```

   Then restart your terminal.

4. **Run directly with full path:**

   ```powershell
   & "$env:LOCALAPPDATA\armis-cli\armis-cli.exe" --help
   ```

### Troubleshooting: timeouts, "EOF" or TLS errors behind a proxy

If a login or scan fails with `TLS handshake timeout`, `EOF`, or `proxyconnect`, run:

```bash
armis-cli mcp doctor --network
```

This works without any MCP install. It connects to the Armis API the way the CLI does and prints each step with timings: the proxy in use and where that setting comes from, DNS, the TCP connection, the TLS handshake, and who issued the server certificate. When a proxy is in use it also tries a direct connection, so you can see whether the proxy is the problem. No credentials are sent. Plain `armis-cli mcp doctor` runs the same check as its "CLI network" row. Include the output when you ask for help.

How the CLI chooses a proxy:

- If `HTTPS_PROXY` or `HTTP_PROXY` is set, the CLI uses it, and `NO_PROXY` exempts hosts.
- Otherwise, if `~/.armis/network.env` sets `HTTPS_PROXY` (or `HTTP_PROXY`), the CLI first checks it can open a connection to that proxy, waiting at most 1.5 seconds. If it can, the CLI uses the proxy and that file's `NO_PROXY`. If it can't, for example on a laptop away from the office network, the CLI ignores the file and continues as below. The CLI passes these variables on to the programs it starts. The file holds `KEY=VALUE` lines; only `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` are read. `scripts/enterprise-setup.sh` writes it, so the proxy reaches the CLI and the MCP server without being set in the shell profile.
- Otherwise on Windows it uses the system proxy settings, including a PAC file. If a PAC file lists several proxies, only the first one is used. On macOS and Linux it uses only the environment variables. A macOS build compiled with cgo also reads the macOS system proxy settings; the released binaries are built without cgo.

Options:

| Variable | Effect |
|---|---|
| `ARMIS_NO_SYSTEM_PROXY=1` | Ignore the operating system's proxy settings and use only `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY`. It does not bypass a proxy that comes from `HTTPS_PROXY` or `HTTP_PROXY`; to do that, unset them or add the host to `NO_PROXY`. Use it only where a direct connection is allowed. |
| `ARMIS_TLS_HANDSHAKE_TIMEOUT=30s` | Wait longer than the default 10 seconds for the TLS handshake (a Go duration, or a number of seconds, up to 5 minutes; larger values are capped and invalid values are reported and ignored). Useful when a proxy inspects traffic slowly. |

### Shell Completion

`armis-cli` ships tab-completion for commands, subcommands, and flag values (e.g.
`--format <TAB>` offers `human/json/sarif/junit`, and `--bom <TAB>` offers
`sbom/aibom/cbom/all`). Generate the script for your
shell with `armis-cli completion <shell>`; run `armis-cli completion <shell> --help`
for the full instructions.

**Bash** (requires the `bash-completion` package):

```bash
# Current shell session
source <(armis-cli completion bash)

# Every new session (Linux)
armis-cli completion bash > /etc/bash_completion.d/armis-cli

# Every new session (macOS)
armis-cli completion bash > $(brew --prefix)/etc/bash_completion.d/armis-cli
```

**Zsh** (enable completion once with `echo "autoload -U compinit; compinit" >> ~/.zshrc`):

```zsh
# Current shell session
source <(armis-cli completion zsh)

# Every new session (Linux)
armis-cli completion zsh > "${fpath[1]}/_armis-cli"

# Every new session (macOS)
armis-cli completion zsh > $(brew --prefix)/share/zsh/site-functions/_armis-cli
```

**Fish:**

```fish
# Current shell session
armis-cli completion fish | source

# Every new session
armis-cli completion fish > ~/.config/fish/completions/armis-cli.fish
```

**PowerShell:**

```powershell
# Current shell session
armis-cli completion powershell | Out-String | Invoke-Expression

# Every new session: add the output of the above command to your PowerShell profile
```

Start a new shell for the persistent setup to take effect.

---

## Quick Start

### Try it without credentials

No Armis account needed — audit your project's dependencies for supply-chain risk in one command. Run it from a project directory that contains a supported lockfile (e.g. `package-lock.json`, `poetry.lock`, `pom.xml`):

```bash
brew install armissecurity/tap/armis-cli
cd path/to/your/project
armis-cli supply-chain check
```

This checks your lockfile against public registries (npm, PyPI, Maven Central) for recently published packages — a common signal of typosquatting or compromised maintainers. If no lockfile is found, the command reports `no lockfile detected` — point it at a project with `armis-cli supply-chain check <path>` or `--lockfile <file>`. See [Supply Chain Protection](#supply-chain-protection) for details. To scan code for vulnerabilities and secrets, set up authentication below.

### Set up authentication

#### JWT Authentication (Recommended)

Obtain client credentials from the VIPR external API screen in the Armis platform.

```bash
export ARMIS_CLIENT_ID="your-client-id"
export ARMIS_CLIENT_SECRET="your-client-secret"
```

**PowerShell:**

```powershell
$env:ARMIS_CLIENT_ID = "your-client-id"
$env:ARMIS_CLIENT_SECRET = "your-client-secret"
```

The tenant ID is automatically extracted from the JWT token — no need to set it separately.

#### Basic Authentication (Legacy)

```bash
export ARMIS_API_TOKEN="your-api-token"
export ARMIS_TENANT_ID="your-tenant-id"
```

**PowerShell:**

```powershell
$env:ARMIS_API_TOKEN = "your-api-token"
$env:ARMIS_TENANT_ID = "your-tenant-id"
```

### Scan a repository

```bash
armis-cli scan repo ./my-project

# Shorthand for the same scan
armis-cli scan ./my-project
```

To publish CI scans to an Armis project, add `--project <name>`; see [Publish to a Project](#publish-to-a-project).

### Scan a container image

```bash
armis-cli scan image nginx:latest
```

---

## Verification

All releases include cryptographic signatures, SBOMs, and SLSA Level 3 provenance attestations for supply chain security. Verifying them is optional — expand the section below when you need it.

<details>
<summary>Verify release signatures, SLSA provenance &amp; SBOM</summary>

### Verify Checksums (Cosign)

```bash
# Download the binary, checksums, and signature
curl -LO https://github.com/ArmisSecurity/armis-cli/releases/latest/download/armis-cli-linux-amd64.tar.gz
curl -LO https://github.com/ArmisSecurity/armis-cli/releases/latest/download/armis-cli-checksums.txt
curl -LO https://github.com/ArmisSecurity/armis-cli/releases/latest/download/armis-cli-checksums.txt.sig

# Verify the signature
cosign verify-blob \
  --certificate-identity-regexp 'https://github.com/ArmisSecurity/armis-cli/.github/workflows/release.yml@refs/tags/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --signature armis-cli-checksums.txt.sig \
  armis-cli-checksums.txt

# Verify the checksum
sha256sum --ignore-missing -c armis-cli-checksums.txt
```

<details>
<summary>PowerShell equivalent</summary>

```powershell
# Download the binary, checksums, and signature
Invoke-WebRequest -Uri "https://github.com/ArmisSecurity/armis-cli/releases/latest/download/armis-cli-windows-amd64.zip" -OutFile armis-cli-windows-amd64.zip
Invoke-WebRequest -Uri "https://github.com/ArmisSecurity/armis-cli/releases/latest/download/armis-cli-checksums.txt" -OutFile armis-cli-checksums.txt
Invoke-WebRequest -Uri "https://github.com/ArmisSecurity/armis-cli/releases/latest/download/armis-cli-checksums.txt.sig" -OutFile armis-cli-checksums.txt.sig

# Verify the signature (requires cosign: https://docs.sigstore.dev/cosign/installation/)
cosign verify-blob `
  --certificate-identity-regexp 'https://github.com/ArmisSecurity/armis-cli/.github/workflows/release.yml@refs/tags/.*' `
  --certificate-oidc-issuer https://token.actions.githubusercontent.com `
  --signature armis-cli-checksums.txt.sig `
  armis-cli-checksums.txt

# Verify the checksum
$expected = (Get-Content armis-cli-checksums.txt | Select-String "armis-cli-windows-amd64.zip") -replace '\s+.*'
$actual = (Get-FileHash armis-cli-windows-amd64.zip -Algorithm SHA256).Hash.ToLower()
if ($expected -eq $actual) { Write-Host "Checksum OK" -ForegroundColor Green } else { Write-Error "Checksum mismatch" }
```

</details>

### Verify SLSA Provenance (Supply Chain Security)

```bash
# Install slsa-verifier
go install github.com/slsa-framework/slsa-verifier/v2/cli/slsa-verifier@latest

# Download provenance
curl -LO https://github.com/ArmisSecurity/armis-cli/releases/latest/download/armis-cli-linux-amd64.tar.gz.intoto.jsonl

# Verify SLSA Level 3 provenance
slsa-verifier verify-artifact \
  --provenance-path armis-cli-linux-amd64.tar.gz.intoto.jsonl \
  --source-uri github.com/ArmisSecurity/armis-cli \
  armis-cli-linux-amd64.tar.gz
```

### Inspect SBOM (Software Bill of Materials)

```bash
# Download SBOM (CycloneDX JSON format)
curl -LO https://github.com/ArmisSecurity/armis-cli/releases/latest/download/armis-cli-linux-amd64.tar.gz.sbom.cdx.json

# View dependencies
cat armis-cli-linux-amd64.tar.gz.sbom.cdx.json | jq '.components[] | {name: .name, version: .version}'

# Or use CycloneDX CLI tools
npm install -g @cyclonedx/cyclonedx-cli
cyclonedx-cli validate --input-file armis-cli-linux-amd64.tar.gz.sbom.cdx.json
```

<details>
<summary>PowerShell equivalent</summary>

```powershell
# Download SBOM
Invoke-WebRequest -Uri "https://github.com/ArmisSecurity/armis-cli/releases/latest/download/armis-cli-windows-amd64.zip.sbom.cdx.json" -OutFile sbom.cdx.json

# View dependencies
(Get-Content sbom.cdx.json | ConvertFrom-Json).components | Select-Object name, version | Format-Table
```

</details>

**Learn more:**

- [SLSA Framework](https://slsa.dev/)
- [Sigstore Cosign](https://docs.sigstore.dev/cosign/overview/)
- [CycloneDX SBOM](https://cyclonedx.org/)

</details>

---

## Usage

### Global Flags

#### Authentication Flags

```text
--client-id string      Client ID for JWT authentication (env: ARMIS_CLIENT_ID) [recommended]
--client-secret string  Client secret for JWT authentication (env: ARMIS_CLIENT_SECRET) [recommended]
--region string         Armis cloud region: us1, eu1 or au1 (env: ARMIS_REGION)
--token string          API token for Basic authentication (env: ARMIS_API_TOKEN) [legacy]
--tenant-id string      Tenant identifier for Basic auth (env: ARMIS_TENANT_ID) [legacy]
```

#### General Flags

```text
--format string         Output format: human, json, sarif, junit (default: human)
--no-progress           Disable progress indicators
--fail-on strings       Fail build on findings at or above this severity: HIGH fails on HIGH and CRITICAL, a list counts from its lowest level, "" never fails (default: CRITICAL)
--min-severity string   Only display findings at or above this severity (display only: --fail-on still evaluates all findings, and SARIF output always includes them all)
--exit-code int         Exit code to use when failing (default: 1)
--page-limit int        Results page size for pagination (default: 500, range: 1-1000)
--color string          Control colored output: auto, always, never (default: auto)
--theme string          Terminal background theme: auto, dark, light (default: auto)
--no-update-check       Disable automatic update checking
--dev                   Use development environment instead of production
--debug                 Enable debug mode for detailed API responses
```

> The `--sbom`, `--sbom-format`, `--vex`, `--sbom-output`, and `--vex-output` flags are specific to the `scan` commands — see [Scan Repository](#scan-repository). Their meaning differs on [Scan SBOM](#scan-sbom), which takes an SBOM as input rather than generating one.
>
> The `--bom`, `--bom-format`, and `--bom-output` flags apply to `scan repo` and `scan image` — see [BOMs](#boms-ai-bom-cbom-sbom). `scan sbom` and `scan status` ignore them; `--bom` prints a warning there.
>
> `bom repo` and `bom image` take these values as `--type`, `--format` and `--output`, and none of the findings flags — see [BOMs Without a Security Scan](#boms-without-a-security-scan).

### Scan Repository

Scans a local directory, creates a tarball, and uploads to Armis Cloud for analysis.
The directory does not have to be a git repository. A non-git codebase or a
subfolder of a monorepo works too.

```bash
armis-cli scan repo [path]

# Shorthand: `scan <path>` runs the same repository scan, with the same flags
armis-cli scan [path]
```

**Size Limit**: 2GB
**Example**:

```bash
armis-cli scan repo ./my-app --format json --fail-on HIGH,CRITICAL

# Generate SBOM and VEX documents
armis-cli scan repo ./my-app --sbom --vex

# Generate an SPDX 2.3 SBOM instead of the default CycloneDX
armis-cli scan repo ./my-app --sbom --sbom-format spdx

# Download an AI-BOM and a CBOM
armis-cli scan repo ./my-app --bom aibom,cbom

# Also scan up to 20 SBOM files kept in the repository
armis-cli scan repo ./my-app --include-sbom-files 20
```

#### SBOM Format

`--sbom` generates a CycloneDX JSON SBOM by default. Pass `--sbom-format spdx`
to request an SPDX 2.3 JSON document instead:

```bash
# CycloneDX (default) → .armis/<artifact>-sbom.json
armis-cli scan repo ./my-app --sbom

# SPDX 2.3 → .armis/<artifact>-sbom.spdx.json
armis-cli scan repo ./my-app --sbom --sbom-format spdx
```

Notes:

- `--sbom-format` accepts `cyclonedx` (default) or `spdx`; any other value is rejected.
- It only takes effect together with `--sbom`. Passing it on its own prints a warning and is ignored.
- The same flag is available on `scan image`.
- Use `--sbom-output` to override the default output path.

#### BOMs (AI-BOM, CBOM, SBOM)

For the full guide, with formats, output files, warnings, CI examples, how to read the files and the API flow, see the [BOM Guide](docs/BOM.md).

To download the BOMs of the nightly scans of your connected repositories, see [Download the BOMs of your nightly scans](docs/BOM.md#download-the-boms-of-your-nightly-scans).

`--bom` downloads the BOMs (bills of materials) that Armis builds during the
scan, one file per type. BOM generation must be enabled for your tenant; on a
tenant without it, each requested type prints a "not available" warning, and
the exit code does not change.

| Type | Contents |
|------|----------|
| `sbom` | Software BOM: packages |
| `aibom` | AI-BOM: AI models, AI providers, MCP servers and their tools |
| `cbom` | CBOM: cryptographic algorithms, certificates and keys |
| `all` | Combined BOM of all three |

```bash
# AI-BOM and CBOM → .armis/<artifact>-bom-aibom.json and .armis/<artifact>-bom-cbom.json
armis-cli scan repo ./my-app --bom aibom,cbom

# Combined BOM as CycloneDX 1.6 into ./boms
armis-cli scan repo ./my-app --bom all --bom-format cyclonedx-1.6 --bom-output ./boms

# SPDX 2.3 software BOM → .armis/<artifact>-bom-sbom.spdx.json
armis-cli scan repo ./my-app --bom sbom --bom-format spdx

# One BOM to stdout; the findings report then goes to stderr unless --output is set
armis-cli scan repo ./my-app --bom cbom --bom-output - > cbom.json
```

Notes:

- `--bom` takes a comma-separated list and may be repeated: `sbom`, `aibom`, `cbom`, `all`.
- `--bom-format` applies to every requested type: `cyclonedx-1.7` (default),
  `cyclonedx-1.6`, `spdx-2.3`, `spdx-3.0.1`, or the aliases `cyclonedx`
  (CycloneDX 1.7) and `spdx` (SPDX 2.3 for `sbom`, SPDX 3.0.1 for `aibom`).
- A type with no such form is rejected before upload: `aibom` with `spdx-2.3`,
  and `cbom` or `all` with any SPDX value. A format the server does not offer
  for a type fails the scan request after upload, with exit code 1 and
  `the server refused the BOM request (--bom <types> --bom-format <format>): <message> (<code>)`.
- `--bom-output` names a directory (default `.armis`), or `-` to write one type to stdout. The CLI names the files in the directory, so each is written to a temp file and renamed over the old one, and a symlink or a non-regular file at that name is refused, as in `.armis`. The directory itself may be a symlink. In Windows PowerShell 5.1, `>` saves stdout as UTF-16, which many JSON tools reject; use a directory there, or cmd.exe or PowerShell 7.4 or later, which keep the bytes as written.
- Without `--bom`, a non-default `--bom-format` prints `--bom-format is ignored without --bom flag`, any `--bom-output` prints the same for `--bom-output`, and the scan runs as without them.
- Each file holds the stored document, pretty-printed. On Linux and macOS, new files get mode 0600, and so does a replaced file; on Windows, they take the folder's permissions instead. SPDX files end in `.spdx.json`. With `--bom-output -`, stdout gets the document as the server stored it, without pretty-printing.
- `--sbom` is separate and unchanged: it still writes `<artifact>-sbom.json`.
- An empty BOM is still written, and stderr says so, such as
  `No AI components found in ./my-app`. The exit code does not change.
- A type the server did not build, or a BOM too large to store, prints a
  warning and does not change the exit code. The warning says whether the type
  is not supported for this scan, failed on the server (with the tools that
  failed anywhere in the scan, if any), or was too large to store.
- A BOM written while BOM tools failed on the server, such as `generated` or `empty` with `failed_tools` set, prints `BOM tools failed on the server: <tools>; <types> may be incomplete` after the BOM lines; the exit code does not change. `bom repo` and `bom image` do the same.
- A BOM that was built but cannot be downloaded prints a warning and the scan
  exits 2, unless `--fail-on` triggers first (see [Exit Codes](#exit-codes)).
- With `--changed` or `--include-files`, BOMs cover only the uploaded files.
- The same flags are available on `scan image`.
- To build BOMs without the security scan, use [`armis-cli bom`](#boms-without-a-security-scan).

#### Scan Only Changed Files

Speed up PR and pre-commit feedback by scanning only the files that changed,
instead of the whole repository. The `--changed` flag has three modes:

```bash
# All uncommitted changes (staged + unstaged + untracked) vs HEAD
armis-cli scan repo . --changed

# Staged changes only (what `git commit` would include)
armis-cli scan repo . --changed=staged

# Changes relative to a branch, tag, or commit (great for PRs)
armis-cli scan repo . --changed=main
armis-cli scan repo . --changed=origin/main
armis-cli scan repo . --changed=HEAD~3
```

Notes:

- Requires a git repository. If no files changed, the scan exits early with nothing to do.
- `staged` and `uncommitted` are reserved keywords and cannot be used as ref names.
- `--changed` is mutually exclusive with `--include-files` (use one or the other).

See [PR Scanning with Changed Files](docs/CI-INTEGRATION.md#pr-scanning-with-changed-files) for CI usage.

#### Incremental Scan Git Hints

When you scan a repository root that is a git checkout, the CLI automatically
detects a small amount of git context and sends it with the upload so the
backend can reuse a previously computed baseline and re-scan only what changed:

- `repo_name` — the canonical `owner/repo` identity, parsed from the `origin`
  remote URL.
- `git_sha` — the current commit (`HEAD`), sent **only when the working tree is
  clean** (no staged, unstaged, or untracked changes) so the uploaded archive
  faithfully matches that commit.
- `origin_sha` — the merge-base of `HEAD` with the origin default branch, used
  as a read-only fallback when the exact commit isn't in the baseline yet.

This is fully automatic — no new flags are required:

```bash
armis-cli scan repo .
```

Notes:

- Detection is best-effort. If any value can't be determined (no `.git`
  directory, no `origin` remote, a shallow clone with no common ancestor, or a
  dirty working tree), that field is simply omitted and the scan proceeds
  exactly as before.
- Hints are only sent for a full repository-root scan. They are intentionally
  skipped for `--changed` and `--include-files` partial uploads, and for
  subdirectory scans, since those are not faithful whole-repo snapshots.

#### Scan SBOM Files in the Repository

Repositories sometimes keep SBOM documents, for example one per product release.
`--include-sbom-files N` scans them for vulnerabilities alongside the code:

```bash
armis-cli scan repo . --include-sbom-files 20
```

- `N` is required and is the most SBOM files to scan (1 to 1000). The server
  may apply a lower limit for your tenant.
- Only real SBOMs are scanned: CycloneDX (JSON or XML) and SPDX (JSON or
  tag-value), recognized by their format. Other JSON/XML files are scanned as
  regular code.
- If more SBOMs are found than the limit, the first `N` in path order are
  scanned. When any SBOM is skipped (over the limit, too large, timed out), the
  CLI prints a warning naming the skipped files; their findings keep their
  previous state. The exit code is not affected.
- In a very large repository the server may stop looking for SBOMs early; the
  warning then says not every file was checked for SBOMs.
- Some components in a scanned SBOM cannot be reliably checked: no CPE or
  purl, a package type the vulnerability database does not cover, an invalid
  CPE, a Linux package whose distribution is unknown, no version, or an
  operating-system entry. The CLI prints a warning with their count by reason
  and a few examples; their findings may be missing. The exit code is not
  affected.
- A component whose CPEs may not describe it is reported: its CPE field lists
  several products or one product at conflicting versions, a CPE names a
  product unrelated to its package (that CPE is not checked), or a CPE lists
  another version (it is checked at the component's version). The CLI prints
  a warning with their count by kind and a few examples. The exit code is not
  affected.
- Without the flag, SBOM files in the repository are not scanned for
  vulnerabilities.
- Not to be confused with `--sbom`, which *generates* an SBOM of the scanned
  repository.

#### Publish to a Project

By default a scan is **local-only**. It prints findings, `--fail-on` sets the
exit code, and nothing is published to the Armis UI, much like a linter. To
record a scan as a run of an Armis AppSec project, name the project:

```bash
# In CI: creates "checkout-service" on the first run, appends a run afterwards
armis-cli scan . --project checkout-service

# On a developer machine, publishing is opt-in
armis-cli scan . --project checkout-service --report

# Return as soon as the scan is accepted instead of waiting for results
armis-cli scan . --project checkout-service --async
```

Whether a scan is published depends on where it runs:

| Flags                       | In CI                        | On a developer machine                        |
| --------------------------- | ---------------------------- | --------------------------------------------- |
| *(no `--project`)*          | Not published                | Not published                                 |
| `--project <name>`          | Published (trigger `cli_ci`) | Not published (a warning says how to publish) |
| `--project <name> --report` | Published (trigger `cli_ci`) | Published (trigger `cli_dev`)                 |

The CLI detects CI from the variables CI systems set: `CI`,
`CONTINUOUS_INTEGRATION`, and provider markers such as `GITHUB_ACTIONS`,
`GITLAB_CI`, `JENKINS_URL`, `CIRCLECI`, `TRAVIS`, `BITBUCKET_BUILD_NUMBER`,
`TF_BUILD` (Azure Pipelines), `CODEBUILD_BUILD_ID`, `TEAMCITY_VERSION`,
`BUILDKITE`, `bamboo_buildKey`, `DRONE`, `SEMAPHORE`, `APPVEYOR`, `BITRISE_IO`
and `GO_PIPELINE_NAME`. Setting `CI` (or `CONTINUOUS_INTEGRATION`) to `false`,
`0`, `no` or `off` opts out of the generic markers.

**Projects.** The first published scan with a new name creates the project.
Later scans with the same name reuse it and never create a duplicate.
A CLI project has no git integration behind it. It is listed with source
`cli`, whether you scanned a git repository, a plain folder or a monorepo
subfolder. Armis compares project names ignoring case, so a project can't be
created next to one whose name differs from it only by case. When the only
existing project differs from your name by case (`Checkout-Service` vs
`checkout-service`), the scan stops and names the existing spelling to pass to
`--project`. Finding or creating a project needs credentials with the `admin`
or `developer` role.

**Setting up a new project.** Unless you set it up in a terminal (below), a
project the scan creates gets the scan filters of the `.armisignore` at the
root of the scanned folder (the path given to `scan repo`), so the project and
the file agree:

- its path patterns are the project's path excludes;
- its `category:` and `cwe:` lines are the findings it suppresses;
- severity lines that hide everything below a severity are its minimum
  severity (`severity:LOW` and `severity:INFO` are a minimum of Medium), and
  any others are severities it suppresses.

`rule:` lines, and nested `.armisignore` files, have no project setting: they
stay in the files only.

A project created with filters has every kind of filter set: a kind it isn't
given is set to none (no minimum severity, no path excludes, and no
severities, categories or CWEs suppressed), not to the tenant's. So a file that
states any filter overrides all of the tenant's global filters for the project,
and so does *Set up now* (below), which always sets them. A folder without an
`.armisignore`, or with one that states no filter, gets a project with no
filters of its own, which uses all of the tenant's. An admin can change the
project's filters later in the AppSec UI.

A project takes at most 200 path patterns, each at most 256 characters long,
with at most 32 wildcards (`*`, `?`, `[`) and no control, format or
line-separator character. Each must be a gitignore pattern Armis can apply,
which rules out, for example, one that names no path (a lone `!`, `!/`, `/` or
`//`), one that ends in a backslash that escapes nothing, and one with an
unclosed `[` or an unknown `[:class:]`. The CLI checks this before anything is
created. A UTF-16 `.armisignore`, as Windows PowerShell 5.1 writes one with
`>`, is ignored with a warning: save it as UTF-8.

When the project doesn't exist yet and the scan runs in a terminal (a
`--report` run on your machine, not CI), the CLI asks first: *Set up now*, *Use
defaults* or *Cancel*.

*Set up now* asks, one question at a time, what the AppSec UI asks when it
creates a CLI project:

- the minimum severity; findings below it are still scanned, but hidden from
  reports and `--fail-on`;
- path excludes, in gitignore syntax (`!` re-includes); a pattern a project
  can't take is refused with the reason, and the question asks again;
- findings to suppress, by severity, by scanner category and by CWE;
- the project's labels.

Each filter question starts from what your `.armisignore` states, and its
title notes that the answer also goes to `.armisignore`. Without the file, the
minimum severity starts at Medium and the others empty. The labels are stored
on the project only. Enter keeps an answer, and `-` empties it.

A summary shows the settings sent to Armis and the exact changes to
`.armisignore`; then *Create the project*, *Edit* or *Cancel*. On *Create*:

- the project is created with the answers;
- `.armisignore` changes to state the same filters. New ones are appended in a
  marked block. One you took out is commented out in place, after a marker
  that names the project and the date, and never deleted. Path patterns keep
  the order you gave: when it isn't the file's (`*.log, !important.log` over a
  file that has `!important.log`), the ones the file had are commented out as
  moved and appended in that order. Your other lines are kept. The change is
  checked before the project is created, so one the CLI can't make (past the
  file's 1,000 lines or 1 MB, say) creates nothing;
- this scan already applies them. Commit `.armisignore`, so CI scans apply
  them too.

*Use defaults* creates the project with the filters of `.armisignore` as it
is, and leaves the file as it is. *Cancel* (or Ctrl+C in a question) creates
and uploads nothing, and exits `130`.

In CI, without a terminal, or with `--no-input` (or `ARMIS_NO_INPUT=1`), the
CLI asks nothing: the project gets the filters of `.armisignore` as it is, and
the file is left as it is. When the file states path patterns a project can't
take, as above, the run fails before anything is created or uploaded: fix or
trim the file, or set the project up once from a terminal, where you choose
what to keep. A run never changes an existing project.

`--project-label <label>` labels a project the run creates. Repeat it or
separate labels with commas: at most 20, each of up to 64 letters, digits and
`@ # . _ : / + -`, starting with a letter, a digit, `@` or `#`. A label Armis
would refuse fails before anything is uploaded. An existing project keeps its
labels: when the ones you pass differ, the CLI warns and changes nothing.

An Armis server that takes no labels or filters on a new project creates it
without them, and the CLI warns; `.armisignore` still applies its filters to
the CLI's scans.

**Runs.** Once the scan starts, the CLI prints the run Armis recorded it as
(`Recorded as run s_... of project checkout-service`). The run is filed under
the branch of the checkout, or, when the checkout is detached as CI checkouts
often are, the branch the CI variables name (`GITHUB_HEAD_REF`,
`GITHUB_REF_NAME`, `CI_COMMIT_BRANCH`, `BUILD_SOURCEBRANCH` and others). A
tag's build is filed under no branch, also on CIs that then set their branch
variable to the tag (Travis CI, Buildkite, AppVeyor, Semaphore, Drone, Bitrise).
`--branch <name>` files it under that branch instead, for an exported tree, a
folder that isn't a git checkout, or a CI the CLI doesn't know; a name git
would refuse as a branch fails before anything is uploaded. Non-ASCII letters
(`feature/über`) are fine; spaces and invisible characters are not. A paused project
still records the runs that name it. When Armis records no
run, the scan still runs and gates as usual, and the CLI says why (the JSON
`reason`, below):

- the tenant does not record CLI scans as project runs yet (`disabled`);
- AppSec projects are not enabled for the tenant (`disabled`): the CLI can't
  find or create the project, so it warns and runs the scan unpublished. A
  tenant ID no tenant has still fails, at the upload;
- the project is archived (`project_archived`; an admin can resume it with the
  AppSec API's `POST /api/v1/appsec/projects/{project_id}:resume`, so it
  records runs again);
- the project is not a CLI project (`project_not_cli`), such as one bound to a
  repository by a git integration (name a project of its own for CLI scans);
- the project was deleted after the scan found it (`project_not_found`);
- Armis refused the branch name the scan sent (`invalid_branch`): name the
  branch with `--branch`;
- Armis could not record the run (`not_recorded`).

An Armis server that predates project runs records none; the CLI prints a
note saying so.

**A recorded run's findings.** When Armis records the scan as a run, the CLI
reads the run's findings from AppSec once the scan completes, so its output,
`--fail-on` and the Armis UI agree, except on findings the verifier graded low
or medium exploitability: as on an unpublished scan, the output and
`--fail-on` leave them out unless `--include-non-exploitable` is passed, and
the UI counts them as open. The project's Armis scan filters (its own, over the
tenant's global filters for CLI projects) apply on the server:

- a finding they suppress is left out of the output and of `--fail-on`;
- `--show-suppressed` shows it, labeled with the filter that suppressed it,
  and JSON marks it (`suppressed`, and `suppression_info` with `source`
  `tenant` or `project`);
- the summary counts them in one line, such as `Armis scan filters suppressed
  14 findings (12 below the project's LOW threshold, 2 by the tenant's CWEs)`.

The root `.armisignore`'s directives and inline `armis:ignore` comments still
apply on top. The CLI never passes `--fail-on` on findings it couldn't read.
It exits `2` (results incomplete) when:

- Armis recorded the run as failed;
- the run's findings could not be read after retries, or what was read doesn't
  add up to the run's list and counts;
- the run's findings are kept in AppSec, but the legacy read the CLI then falls
  back to is refused (`409 project_run_findings`): AppSec recorded none for the
  run, had not recorded them within the scan timeout, or could not serve them;
- Armis kept only the 50,000 most severe of the run's findings, none of them
  matched `--fail-on`, and a level `--fail-on` names is at or below the least
  severe finding kept, so the dropped findings could hold it;
- Armis recorded the run as partial, because a scanner failed, and the
  findings read pass `--fail-on`, which the failed scanner's could have failed.
  The CLI warns which scanner failed, and the JSON results carry `partial`
  with its `failed_scanners`. A gate the findings read fail fails as usual,
  and `--fail-on ""` only warns.

A server that keeps no findings history for CLI runs, or a run recorded before
it did, is read the way an unpublished scan is. A recorded run's findings hold
what the findings history keeps: no columns or fix proposals, OWASP titles
only from a server that names them, no `is_valid` (whether the verifier held
the finding or its fix valid is left out), and text within the history's caps
(description 16 KiB, details and patch 32 KiB, snippet 8 KiB, 20 URLs). A finding's category is its type's, so one the
normalizer filed under `POLICY_VIOLATION` or `UNKNOWN` gets another SARIF
`ruleId` than on an unpublished scan. `--debug` prints the project's scan
filters, written as an `.armisignore`.

**A recorded run's SBOM and VEX.** The AppSec UI exports a finished run's SBOM
whatever the CLI passed, but its VEX only when the scan ran with `--vex`. The
project's SBOM and VEX are those of its last successful run, so a pipeline
that wants the project's VEX in the UI passes `--vex` on every run.

**Project names** are checked before anything is uploaded. A name that breaks
a rule fails the command with the rule it broke and a valid example. It is
never trimmed, truncated or renamed:

- 1 to 64 characters
- only letters (`A-Z`, `a-z`), digits, `.`, `_`, `-` and `/`
- starts and ends with a letter or digit, which catches a flag swallowed as
  the value (`--project --sync`) and path-like values such as `.`
- not a reserved word (`null`, `nil`, `none`, `undefined`), which usually
  come from an unset CI variable

**`--sync` and `--async`.** `--sync` is the default. The command waits for the
results and exits non-zero when `--fail-on` triggers, so it can gate a
pipeline. `--async` returns as soon as the scan is accepted and always exits
`0` from then on. `--fail-on` is not evaluated, and SBOM/VEX files are not
downloaded. With `--format json` it writes a record of the accepted scan:

```json
{
  "scan_id": "507f1f77bcf86cd799439011",
  "status": "accepted",
  "project": {
    "project_id": "p_507f1f77bcf86cd799439012",
    "name": "checkout-service",
    "created": false,
    "trigger": "cli_ci",
    "recorded": true,
    "run_id": "s_507f1f77bcf86cd799439013"
  }
}
```

When no run was recorded, `recorded` is `false` and `reason` says why
(`disabled`, `project_archived`, `project_not_cli`, `project_not_found`,
`invalid_branch` or `not_recorded`). A server that predates project runs leaves
both out. On a tenant without AppSec projects there is no `project_id`, and
`reason` is `disabled`. A `--sync` scan's `--format json` results carry the
same `project` object next to its findings, so a pipeline can link the run. A
scan that isn't to be published (no `--project`, or `--project` on a developer
machine without `--report`) has none.

Other formats write nothing in async mode. An empty SARIF upload would close
every open code-scanning alert. Follow up on an async scan with
`armis-cli scan status <scan_id>`.

Notes:

- `--changed` and `--include-files` cannot be published. A run covering a few
  files would under-report the project's findings. They still work for local
  gating without `--project`.
- `--project`, `--report`, `--sync`, `--async`, `--project-label`, `--branch`
  and `--no-input` are available on `scan repo` and on the `scan <path>`
  shorthand.

### Scan Container Image

Scans a container image (local or remote) or a tarball.

```bash
armis-cli scan image [image-name]
armis-cli scan image --tarball [path-to-tarball]
```

**Size Limit**: 5GB
**Examples**:

```bash
# Scan remote image
armis-cli scan image nginx:latest
# Scan local image
armis-cli scan image my-app:v1.0.0
# Scan tarball
armis-cli scan image --tarball ./image.tar
# Download the image's SBOM and CBOM (see BOMs under Scan Repository)
armis-cli scan image python:3.12-slim --bom sbom --bom cbom
# Write the CBOM of a tarball to stdout
armis-cli scan image --tarball ./image.tar --bom cbom --bom-output -
```

With `--bom`, an image scan sends the image name with the request so it appears
in its BOMs. For `--tarball`, the name is the first tag in the tarball's
`manifest.json`, as `docker save` writes it; a tarball without one sends none.

The SBOM, VEX and BOM files of an image scanned by name start with the last
part of the repository name and the tag, if one was given:
`ghcr.io/org/app:1.2` gives `app-1.2-sbom.json`, and `python@sha256:...` gives
`python-sbom.json`. A rerun replaces the same files. With `--tarball`, they
start with the tarball's file name.

#### Pull Policy

Control how images are fetched before scanning:

```bash
# Use local image if available, otherwise pull (default)
armis-cli scan image nginx:latest --pull=missing

# Always pull latest from registry (recommended for CI/CD)
armis-cli scan image nginx:latest --pull=always

# Never pull, require local image (for air-gapped environments)
armis-cli scan image nginx:latest --pull=never
```

### Scan SBOM

Scans a **pre-existing** CycloneDX SBOM you already have — instead of generating one from source — and reports the vulnerabilities it exposes. The input may be a single SBOM file (`.json`/`.xml`), a directory of SBOMs, or a pre-built `.tar`/`.tar.gz`/`.tgz`.

```bash
armis-cli scan sbom [path]
```

**Size Limit**: 512MB
**Examples**:

```bash
# Single SBOM file
armis-cli scan sbom ./sbom.json

# Directory of SBOMs
armis-cli scan sbom ./sboms/

# Pre-built tarball
armis-cli scan sbom ./inventory.tar.gz

# Also download the generated OpenVEX document
armis-cli scan sbom ./sbom.json --vex-output ./out/vex.json

# Custom path for the raw-findings JSON dump
armis-cli scan sbom ./sbom.json --sbom-output ./out/findings.json
```

The backend picks the right scanner automatically based on the SBOM's contents — no flags needed:

- **CPE-based SBOMs** (asset/inventory SBOMs like Torizon, whose components carry explicit CPEs) are matched against NVD directly.
- **purl-based SBOMs** (npm/NuGet/PyPI-style application manifests) are matched via Trivy → deps.dev.

Either way, findings are printed as a table (same shape as `scan repo` / `scan image`) and gate on `--fail-on`.

> **`--sbom-output` and `--vex-output` mean something different here.** On `scan repo` / `scan image` they name where a *generated* SBOM/VEX is written. On `scan sbom` the SBOM is the *input*, so:
>
> - `--sbom-output` sets the path for the raw-findings JSON dump (default: `.armis/<artifact>-sbom.json`).
> - `--vex-output` opts into OpenVEX generation and sets its path (default: `.armis/<artifact>-vex.json`). Without it, no VEX is requested.
>
> `--sbom` is a no-op on `scan sbom` (you can't generate an SBOM from an SBOM) and prints a warning if passed.

### BOMs Without a Security Scan

See also the [BOM Guide](docs/BOM.md).

`armis-cli bom` builds the BOMs of a repository or a container image and
downloads them, without running a security scan, so it takes less time than
`scan repo --bom` or `scan image --bom`. It uploads what those commands upload
and writes the same files. BOM generation must be enabled for your tenant;
without it, the server refuses the request before any scan runs, and the
command exits 1 with
`the server refused the BOM request (--type <types> --format <format>): <message> (bom_generation_disabled)`.
(`scan --bom` on such a tenant runs the scan, and each requested type prints a
"not available" warning.)

```bash
armis-cli bom repo [path]
armis-cli bom image [image-name]
armis-cli bom image --tarball [path-to-tarball]
```

**Examples**:

```bash
# Combined BOM (the default) → .armis/<artifact>-bom-all.json
armis-cli bom repo ./my-app

# AI-BOM and CBOM as CycloneDX 1.6 into ./boms
armis-cli bom repo ./my-app --type aibom,cbom --format cyclonedx-1.6 --output ./boms

# SPDX 2.3 software BOM of an image → .armis/python-3.12-slim-bom-sbom.spdx.json
armis-cli bom image python:3.12-slim --type sbom --format spdx

# The CBOM of a tarball to stdout
armis-cli bom image --tarball ./image.tar --type cbom --output - > cbom.json
```

| Flag | Values | Default |
|------|--------|---------|
| `--type` | `sbom`, `aibom`, `cbom`, `all` (the combined BOM), comma-separated or repeated | `all` |
| `--format` | `cyclonedx-1.7`, `cyclonedx-1.6`, `spdx-2.3`, `spdx-3.0.1`, or the aliases `cyclonedx`, `spdx` | `cyclonedx-1.7` |
| `--output` | A directory, or `-` to write one BOM to stdout. A path that does not exist and ends in `.json` is refused, with a hint to use `--output -` (one type) or a directory | `.armis` |

Notes:

- The values and their rules are those of `--bom`, `--bom-format` and
  `--bom-output` (see [BOMs](#boms-ai-bom-cbom-sbom)): `cbom` and `all` have no
  SPDX form, so `--format spdx` needs `--type sbom` or `aibom`; without
  `--type`, the message says `--type all (the default)`. A rejected value exits
  1 before upload.
- In an `--output` directory, as in `.armis`, each file is written to a temp
  file and renamed over the old one, and a symlink or a non-regular file at its
  name is refused. The directory itself may be a symlink.
- `bom repo` also takes `--include-files` and `--include-tests`, and sends the
  git hints `scan repo` sends (see [Incremental Scan Git Hints](#incremental-scan-git-hints)),
  so the BOMs name the repository and commit; `bom image` takes `--pull` and
  `--tarball`, and sends the image name as `scan image` does. Both take
  `--scan-timeout`, `--upload-timeout` and `--no-progress`.
- There is no findings report, and no `--fail-on`. stderr shows the progress
  and one line per file written; stdout gets a BOM only with `--output -`.
- Exit codes: `0` when at least one BOM was written and none failed to download; `2` when no BOM was written or a built BOM could not be downloaded; `1` on errors; `130` on Ctrl+C. A type not offered only warns,
  and `--output -` with nothing to write writes nothing and exits `2`.
- On a server that predates BOM-only scans, the command exits 1 after the
  upload with
  `this Armis server does not support BOM-only scans yet; run: armis-cli scan repo|image <target> [tenant flags] [upload flags] --bom <types> [--bom-format <format>] [--bom-output <dir>]`.
  The command after `run:` is the matching `scan repo` or `scan image` with
  `--bom`, which runs a security scan as well. It names the target, the
  `--tenant-id`, `--region`, `--dev`, `--scan-timeout` and `--upload-timeout`
  flags you typed, `--include-files`,
  `--include-tests` or `--pull`, the format and the directory you gave, and
  single-quotes only the values a shell would read differently: for sh, bash
  and zsh, or for PowerShell on Windows, where a path such as `C:\src\app`
  stays unquoted and a `'` is doubled. cmd.exe is not supported. It leaves
  credentials (`--token`, `--client-id`, `--client-secret`) and values from
  environment variables out of the line, so paste it into a shell where they
  are set, and it uses them from there. A value with a control character is
  shown as a placeholder such as `<path>`, to fill in. A request the server
  refuses exits 1 with
  `the server refused the BOM request (--type <types> --format <format>): <message> (<code>)`.

### Check Scan Status

Fetch the current status of a scan initiated with `scan repo`, `scan image`, `scan sbom`, or `bom`.

```bash
armis-cli scan status [scan_id]
```

The `scan_id` is the 24-character identifier printed when a scan starts (e.g. `507f1f77bcf86cd799439011`).

When no `scan_id` is supplied, the command reuses the most recent scan initiated on this machine for the current tenant. Every successful scan records its `scan_id` locally in `~/.armis/scan-history.json` (created 0600), so re-checking a scan does not require copying an ID.

**Examples:**

```bash
# Look up a specific scan by its 24-character scan_id
armis-cli scan status 507f1f77bcf86cd799439011

# Re-check the most recently initiated scan on this machine
armis-cli scan status

# Machine-readable output
armis-cli scan status --format json
```

`scan status` reports every state the API can return: `PENDING_UPLOAD`, `UPLOADED`, `INITIATED`, `IN_PROGRESS`, `COMPLETED`, `FAILED`, `STOPPED`.

### MCP Server for AI Editors

`armis-cli install` sets up the Armis AppSec MCP server and registers it with the AI editors it detects (VS Code / GitHub Copilot, Cursor, Claude Code, Windsurf, Codex CLI, and others).

```bash
armis-cli install        # install and register with detected editors
armis-cli mcp update     # update the server and re-register editors
armis-cli mcp doctor     # diagnose why an editor doesn't see or can't use the server
```

#### Agent hooks

In Claude Code, Cursor, Codex CLI, Copilot CLI and Cline, `install` also adds agent hooks: the agent is stopped before `git commit`, `git push` or `gh pr create` until it has scanned the change. To install without them, or to remove them from an earlier install:

```bash
armis-cli install --agent-hooks off   # or ARMIS_AGENT_HOOKS=off
armis-cli install --agent-hooks on    # turn them back on
```

The choice is saved, and `mcp update` and `mcp doctor --fix` keep it. Only Armis entries are removed: your own hooks and other plugins' hooks stay. Restart Claude Code after changing it.

Codex CLI runs the hooks only after you approve them in Codex (it asks, or run `/hooks`). It asks again when a reinstall or upgrade changes them. `mcp doctor` shows a `Codex CLI hooks` line until they are approved, and a warning when an earlier version's hooks need `armis-cli install` to run again.

With agent hooks off, nothing stops an agent from committing, pushing or opening a pull request without a scan. The git pre-commit hook (`armis-cli hook init`) is separate and still checks every commit in the repositories where it is installed, whoever makes it.

#### Scripted installs and credential rotation

For CI and device-management rollouts, `install` and `uninstall` can report their result as one JSON document on stdout. Spinners and human text stay on stderr, `--format json` implies `--non-interactive`, and the exit code is the same as without it.

```bash
armis-cli install --format json            # -f json also works
armis-cli uninstall --format json --force  # --force is required to uninstall everything
```

Install output:

```json
{
  "clients": [
    {
      "client": "cursor",
      "label": "Cursor",
      "status": "ok",
      "files": ["/Users/me/.cursor/mcp.json"],
      "hook": {"status": "warn", "detail": "hook adapter not found: ..."}
    },
    {"client": "vscode", "label": "VS Code", "status": "fail", "detail": "writing ...: permission denied"}
  ],
  "plugin": {"name": "armis-appsec-mcp", "version": "1.4.2", "path": "/Users/me/.armis/plugins/armis-appsec-mcp", "already_current": false, "pinned": false},
  "knowledge": null,
  "credentials": {
    "status": "kept",
    "files": [{"path": "/Users/me/.armis/plugins/armis-appsec-mcp/.env", "status": "kept"}]
  }
}
```

`clients[].client` is a stable lowercase id (`cursor`, `vscode`, `copilot`, `codex`, `claude`, `antigravity`, `junie`, `jetbrains`, and so on). `status` is `ok`, `fail`, `warn` (manual setup needed, as for JetBrains) or `skip`. `hook` appears for clients with an agent hook (Claude Code, Cursor, Codex CLI, Copilot CLI, Cline) and is `ok`, `warn`, or `skip` when agent hooks are off. `plugin.version` is the installed release (the pinned one when `--plugin-version` or `ARMIS_MCP_VERSION` is set, and `pinned` is then `true`). A failed client or a hook warning makes the command exit non-zero and is named in `error`; in a full install, Claude Code is `skip` when `~/.claude` does not exist. `uninstall` does the same for clients, hooks, the pre-commit hook and plugin files it could not remove. `knowledge` is `null` unless `--with-knowledge` was given. `credentials.status` is `written`, `kept`, `rotated`, `none` or `failed`. A fatal error adds an `error` field and still exits non-zero.

`install` also tells the MCP server where your tenant lives. In every `.env` it manages (the shared plugin, the Claude Code plugin cache copy and Armis Knowledge) it sets:

- `ARMIS_REGION`, from `--region`/`ARMIS_REGION`, else from the region of the client credentials it was given (it asks the Armis auth service), else from `ARMIS_API_URL` when that is the EU host. An SSO install has no credentials to ask with, so set `ARMIS_REGION` for it.
- `APPSEC_API_URL`, the API the server calls: `<ARMIS_API_URL>/api/v1` when `ARMIS_API_URL` is set, else the region's host, for example `https://eu.moose.armis.com/api/v1`. It is left out for the default host, unless the file points somewhere else.
- `SSL_CERT_FILE`, `SSL_CERT_DIR` and `REQUESTS_CA_BUNDLE`, when they are set in the shell that runs `install`. Proxy variables are not copied: a proxy written into `.env` would stay in use on every network the machine moves to.

These are merged into an existing `.env`: other lines, comments and the client ID and secret stay as they are, and the file keeps its mode (never more open than `0600`). A value from this run replaces a different one already in the file, and `install` prints each setting it changed with the old value. Re-running `install` with nothing new leaves the files untouched. `--region`/`ARMIS_REGION` must be `us1`, `eu1` or `au1`; any other value stops every command with an error.

`install` keeps the client ID and secret already in a `.env`; it adds `ARMIS_CLIENT_ID` and `ARMIS_CLIENT_SECRET` from its environment only to a file that has none. To replace them, set `ARMIS_CLIENT_ID` and `ARMIS_CLIENT_SECRET` and pass `--rotate-credentials`:

```bash
ARMIS_CLIENT_ID=... ARMIS_CLIENT_SECRET=... armis-cli install --rotate-credentials
```

This overwrites the two values in every `.env` the run manages: the shared plugin (`~/.armis/plugins/armis-appsec-mcp/.env`), the Claude Code plugin cache copy, and Armis Knowledge when it is installed. Other keys such as `HTTPS_PROXY` are kept, the file is replaced atomically with mode `0600`, and no `.env.bak` is left (an old one is deleted). A file that already holds the values is not rewritten. The secret is never printed. If the variables are not both set, the command fails before installing anything. A failed write makes the command exit non-zero.

#### Troubleshooting with `mcp doctor`

`mcp doctor` checks the whole path from install to a working tool call, and prints a `→` line with the fix under every check that fails:

- the plugin version against the latest release, plugin files, the Python venv (including a base Python that was uninstalled or upgraded), and credentials
- every editor config: the entry still exists, its command and envFile exist, and the server starts **exactly as that editor launches it** and answers `initialize`, `tools/list`, and a diagnostic tool call, each timed separately, so a server that starts fine but hangs in a tool call isn't reported as a slow start
- the scanner's `server.log`: tool calls from real editor sessions that never finished or were unusually slow
- which API the server calls (`APPSEC_API_URL`, else `APPSEC_ENV=dev`, else `ARMIS_REGION` on releases after 1.4.2, else the default host) and which setting chose it. On releases after 1.4.2 an `ARMIS_REGION` that is not `us1`, `eu1` or `au1` fails here, because the server then fails every scan
- that the credentials are accepted, and that the server's own Python runtime and the CLI can reach the API the server calls (proxy and TLS-inspection problems often affect it and not the CLI)
- that your tenant's region (from the token, or from the `armis-cli auth login` session) is served by that API. An EU tenant whose server is pinned to `https://moose.armis.com`, or runs plugin 1.4.2 or older, fails here with the fix: set `APPSEC_API_URL=https://eu.moose.armis.com/api/v1` in the server's `.env`. On releases after 1.4.2 with nothing pinning the host, the server follows the token's region, so this passes and the network checks use that region's host
- without client credentials in `.env`, that `~/.armis/.sessions` has a login for the host the server calls; a login for another host fails. On releases after 1.4.2 with nothing pinning the host, a login for `https://moose.armis.com` or `https://eu.moose.armis.com` will do, chosen as the server chooses it
- VS Code / Copilot: VS Code Insiders and VSCodium, per-profile and workspace configs, duplicate or stale entries, settings and Windows Group Policy that disable MCP or Agent mode, and the last error in VS Code's own MCP log for the server

```bash
# Diagnose, then repair what can be repaired automatically: re-register
# editors, rebuild a broken venv, and configure the system proxy for the
# server when it works but the server isn't using it
armis-cli mcp doctor --fix

# Write a zip for Armis support (report, server stderr and logs, VS Code MCP
# log, settings excerpts). Credential values are never included.
armis-cli mcp doctor --bundle
armis-cli mcp doctor --bundle-path C:\Users\me\Desktop\armis-doctor.zip

# Structural checks only (don't start servers or make network calls)
armis-cli mcp doctor --no-handshake

# Only the connection check: the CLI's API, and the MCP server's API when it
# is a different one
armis-cli mcp doctor --network
```

Run it from your project folder to include that workspace's `.vscode/mcp.json` and `.vscode/settings.json`. If every check passes but Copilot still doesn't call the tools, the report ends with the remaining manual checks: Agent mode, the tools picker, **MCP: List Servers → Start Server**, and your GitHub organization's "MCP servers in Copilot" policy.

The server reads extra environment variables from `~/.armis/plugins/armis-appsec-mcp/.env`. Behind a corporate proxy or TLS inspection, `HTTPS_PROXY` and `SSL_CERT_FILE` there apply to the server only; restart the editor after changing them. `install` copies `SSL_CERT_FILE` there from its own environment (see above), but not `HTTPS_PROXY`.

### Other Commands

```bash
# Detect AI coding agents (Claude Code, Cursor, Copilot, ...) and whether
# the Armis AppSec MCP is enabled. Run with sudo to scan all user profiles.
armis-cli agent-detection

# Install a git pre-commit hook that blocks commits with HIGH/CRITICAL findings.
# A commit the scan can't check (offline, no credentials) goes through with a
# warning; APPSEC_HOOK_STRICT=1 blocks it. Use --fail-open to warn about
# findings instead of blocking, or --remove to uninstall.
armis-cli hook init

# Generate a shell completion script (bash, zsh, fish, PowerShell).
armis-cli completion zsh > "${fpath[1]}/_armis-cli"
```

Run `armis-cli <command> --help` for the full flag reference of any command.

---

## Ignoring Files and Suppressing Findings

A `.armisignore` file at the root of the scanned folder (the path given to `scan repo`) controls two things: which files are excluded from the scan upload, and which findings are suppressed from results.

### Path exclusion (gitignore syntax)

Standard gitignore-style patterns exclude files and directories **before** the upload archive is created. Nested `.armisignore` files are supported and apply relative to their directory.

```gitignore
# Exclude directories
node_modules/
vendor/
**/dist/

# Exclude file patterns
*.generated.go
*.log

# Re-include a specific file
!important.config.json
```

### Finding suppression directives

Directives in the **root** `.armisignore` suppress matched findings post-scan. They are excluded from `--fail-on` evaluation and from human/JUnit output, left out of SARIF (so GitHub code scanning closes their alerts), and marked as suppressed in JSON. Use `--show-suppressed` to include them in output; on a scan Armis records as a project run, it also shows the findings the project's Armis scan filters suppressed (see [Publish to a Project](#publish-to-a-project)). Unlike `.armisignore` severity directives, `--min-severity` only hides active findings from human, JSON and JUnit output: hidden findings still count toward `--fail-on`, and the CLI warns when they fail the scan. SARIF output always includes every finding, so adding the flag never closes GitHub alerts.

Format: `<type>:<value> -- <optional reason>`

| Directive | Accepted values | Example |
|-----------|-----------------|---------|
| `rule:` | Any rule ID (free-form string) | `rule:G304 -- path validated upstream` |
| `category:` | `sast`, `secrets`, `iac`, `sca`, `license` | `category:license` |
| `severity:` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` | `severity:LOW` |
| `cwe:` | Any non-negative integer, bare or as `CWE-73` | `cwe:73 -- intentional, sanitized` |

A `category:` directive names the finding's category, as the Armis scan filters do: `sca` is a dependency vulnerability, with or without a CVE; `sast` is a finding a code scanner reported, a hard-coded credential included; `secrets` is a leaked secret; `iac` is a misconfiguration or policy violation; `license` is a license finding.

Example `.armisignore`:

```gitignore
# Path patterns
node_modules/
test/fixtures/

# Suppression directives (root .armisignore only)
severity:LOW
category:license
cwe:73 -- file path is sanitized via SanitizePath
rule:G304 -- false positive, internal path
```

**Notes:**

- Suppression directives are only honored in the **root** `.armisignore`. In nested files they are treated as path patterns.
- Lines starting with `#` are comments.
- Maximum file size: 1 MB. Maximum 1000 lines and 100 directives per type.
- For in-code suppression of a single finding, use inline `armis:ignore` comments (e.g., `// armis:ignore cwe:73 reason:...`) in the source itself.

---

## Supply Chain Protection

The `supply-chain` command enforces a minimum **release age** on your dependencies. Packages published more recently than the threshold (default 72h) are flagged or blocked — a cheap, effective defense against typosquatting, compromised maintainer accounts, and dependency-confusion attacks, which almost always rely on a freshly published malicious version.

No Armis Cloud authentication is required: `supply-chain` queries public registries (npm, PyPI, Maven Central) directly.

**Supported ecosystems:** npm, npx, pnpm, bun, yarn (Node); pip, uv, uvx, poetry, pipenv, pdm (Python); Maven, Gradle (Java).

### Audit a lockfile (CI)

```bash
# Audit the lockfile in the current directory (auto-detected)
armis-cli supply-chain check

# Custom threshold, exclude your own scoped packages, fail the build on findings
armis-cli supply-chain check --min-age 7d --exclude "@myorg/*" --fail-on medium

# Machine-readable output for CI
armis-cli supply-chain check --format sarif --fail-on high

# Write results to a file (format auto-detected from the extension)
armis-cli supply-chain check -o supply-chain.sarif --fail-on high
```

By default `check` only reports packages that are **new** versus the base branch lockfile (auto-detected from `origin/main`). Use `--all` to audit every package, and `--fail-open` to pass when the registry is unreachable.

> **Fail the build:** `check` reports findings as MEDIUM/HIGH severity. Its `--fail-on` defaults to `medium`, which fails the build on both; pass `--fail-on high` to fail on HIGH findings only.

### Enforce locally during installs

```bash
# Wrap your package managers in ~/.bashrc / ~/.zshrc (interactive)
armis-cli supply-chain init

# Preview changes without writing
armis-cli supply-chain init --dry-run

# Generate a committable policy file (.armis-supply-chain.yaml)
armis-cli supply-chain init --mode config

# Show the active policy, detected ecosystems, and shell status
armis-cli supply-chain status

# Remove the shell wrappers
armis-cli supply-chain uninit
```

### Configuration

Commit a `.armis-supply-chain.yaml` to share policy with your team:

```yaml
version: 1
min-age: 72h
exclusions:
  - "@myorg/*"
# ecosystems:          # optional: restrict to specific ecosystems (default: all detected)
#   - npm
#   - pip
# transitive-policy: warn   # optional: let young TRANSITIVE deps through with a warning
#                           # (direct deps still blocked); default: block
# registries:               # optional: route age checks through a private artifactory
#   npm: https://nexus.corp/repository/npm-group/
#   pypi: https://nexus.corp/repository/pypi-group/simple/
# registry-ca-bundle: /etc/armis/nexus-ca.pem   # optional: trust a private CA
fail-open: false
```

### Unblocking a build (most surgical → most blunt)

When a brand-new release is blocking you, prefer the most reviewable option:

1. **Allow one package** (persists in this env, exempts its future versions): `ARMIS_SUPPLY_CHAIN_SKIP=<pkg> npm install`
2. **Permanent team exception**: add `<pkg>` to `exclusions:` in `.armis-supply-chain.yaml`
3. **Relax the window for all packages**: edit `min-age:` in `.armis-supply-chain.yaml`
4. **Emergency kill switch**: `ARMIS_SUPPLY_CHAIN=off npm install`

Because the age proxy is graph-blind, a withheld young version can make a transitive dependency unsatisfiable and fail an install. On the npm family Armis names the culprit (and who required it); you can also opt into `transitive-policy: warn` to let young *transitive* deps through while still blocking young *direct* ones. Generate an audit trail with `ARMIS_SUPPLY_CHAIN_REPORT=<path>` (wrapped installs) or `--report <path>` (`check`). Route age checks through a private artifactory instead of the public registries with `registries:` (see **[docs/FEATURES.md → Custom approved registry](docs/FEATURES.md#supply-chain-custom-registry)**). See **[docs/FEATURES.md → Supply Chain Enforcement](docs/FEATURES.md#-supply-chain-enforcement)** for the full model, limitations, and residual-risk notes.

---

## Output Formats

### Human-Readable (Default)

Colorful, formatted output with tables and summaries.

```bash
armis-cli scan repo ./my-app
```

### JSON

Machine-readable JSON output.

```bash
armis-cli scan repo ./my-app --format json
```

### SARIF

Static Analysis Results Interchange Format for tool integration.

```bash
armis-cli scan repo ./my-app --format sarif > results.sarif
```

### JUnit XML

Test report format for CI/CD integration.

```bash
armis-cli scan repo ./my-app --format junit > results.xml
```

---

## CI/CD Integration

For advanced patterns (PR scanning with changed files, scheduled scans, container image scanning) and other CI platforms, see the **[CI Integration Guide](docs/CI-INTEGRATION.md)**.

### GitHub Actions

#### Option 1: Reusable Workflow (Recommended)

The simplest way to integrate Armis scanning. This reusable workflow handles everything: scanning, PR comments, SARIF uploads, and artifact storage.

```yaml
name: Security Scan
on:
  pull_request:
    branches: [main, develop]

permissions:
  contents: read
  actions: read
  security-events: write
  pull-requests: write

jobs:
  security-scan:
    uses: ArmisSecurity/armis-cli/.github/workflows/reusable-security-scan.yml@main
    with:
      fail-on: CRITICAL,HIGH
    secrets:
      client-id: ${{ secrets.ARMIS_CLIENT_ID }}
      client-secret: ${{ secrets.ARMIS_CLIENT_SECRET }}
```

**Available inputs:**

| Input | Type | Default | Description |
|-------|------|---------|-------------|
| `scan-type` | string | `repo` | Type of scan: `repo` or `image` |
| `scan-target` | string | `.` | Path for repo scan, image name for image scan |
| `fail-on` | string | `CRITICAL` | Severity to fail on, with every level above it (e.g., `HIGH` fails on HIGH and CRITICAL). An empty string never fails |
| `pr-comment` | boolean | `true` | Post scan results as PR comment |
| `upload-artifact` | boolean | `true` | Upload SARIF results as artifact |
| `artifact-retention-days` | number | `30` | Days to retain artifacts |
| `image-tarball` | string | | Path to image tarball (for image scans) |
| `scan-timeout` | number | `60` | Scan timeout in minutes |
| `include-files` | string | | Comma-separated file paths to scan (for targeted scanning). Not with `project`: a scan of only some files can't be published, so the scan fails |
| `project` | string | | Publish the scan to this Armis AppSec project, created on first use (repo scans only; see [Publish to a Project](#publish-to-a-project)). Empty leaves the scan unpublished |
| `project-labels` | string | | Comma-separated labels for a project this run creates (needs `project`). An existing project keeps its labels |
| `category` | string | `armis-security-scan` | The GitHub Code Scanning category of the SARIF upload; give each workflow its own, so one's upload doesn't close another's alerts |
| `region` | string | | Armis cloud region (overrides auto-discovery) |

A scan that ends in an error, with incomplete results (exit `2`) or cancelled fails the job whatever `fail-on` is, and uploads nothing: only the SARIF report of a completed scan is uploaded to Code Scanning, kept as an artifact and posted as the PR comment. A pull request from a fork gets no secrets, so its scan fails too.

**Required secrets:**

- `client-id`: Client ID for JWT authentication (from VIPR external API screen)
- `client-secret`: Client secret for JWT authentication

> **Legacy:** For backward compatibility, `api-token` and `tenant-id` secrets are also accepted.

#### Option 2: GitHub Action

Use the action directly for more control over your workflow. Pin to the major version tag
(`@v1`) to receive non-breaking updates automatically, or pin to an exact tag (`@v1.10.2`) or
commit SHA to freeze the action definition. Note that the action installs the latest released
CLI binary by default, so pinning the action ref alone does not pin the CLI version itself:

```yaml
name: Security Scan
on: [push, pull_request]
jobs:
  security-scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      actions: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: ArmisSecurity/armis-cli@v1
        with:
          scan-type: repo
          client-id: ${{ secrets.ARMIS_CLIENT_ID }}
          client-secret: ${{ secrets.ARMIS_CLIENT_SECRET }}
          format: sarif
          output-file: results.sarif
          fail-on: HIGH,CRITICAL
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: results.sarif
```

#### Option 3: Manual Installation

For full control, install and run the CLI directly:

```yaml
name: Security Scan
on: [push, pull_request]
jobs:
  security-scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      actions: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - name: Install Armis CLI
        run: |
          curl -sSL https://raw.githubusercontent.com/ArmisSecurity/armis-cli/main/scripts/install.sh | bash
      - name: Scan Repository
        env:
          ARMIS_CLIENT_ID: ${{ secrets.ARMIS_CLIENT_ID }}
          ARMIS_CLIENT_SECRET: ${{ secrets.ARMIS_CLIENT_SECRET }}
        run: |
          armis-cli scan repo . \
            --format sarif \
            --fail-on HIGH,CRITICAL \
            > results.sarif
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: results.sarif
```

The examples below publish each scan as a run of the AppSec project
`my-service`, which the first run creates, and gate on HIGH and CRITICAL
findings. Drop `--project` to gate without publishing (see
[Publish to a Project](#publish-to-a-project)).

### GitLab CI

```yaml
security-scan:
  stage: test
  image: alpine:latest
  before_script:
    - apk add --no-cache curl bash
    - curl -sSL https://raw.githubusercontent.com/ArmisSecurity/armis-cli/main/scripts/install.sh | bash
  script:
    - armis-cli scan repo . --project my-service --format json --fail-on HIGH,CRITICAL
  variables:
    ARMIS_CLIENT_ID: $ARMIS_CLIENT_ID
    ARMIS_CLIENT_SECRET: $ARMIS_CLIENT_SECRET
```

### Jenkins

```groovy
pipeline {
    agent any
    environment {
        ARMIS_CLIENT_ID = credentials('armis-client-id')
        ARMIS_CLIENT_SECRET = credentials('armis-client-secret')
    }
    stages {
        stage('Security Scan') {
            steps {
                sh '''
                    curl -sSL https://raw.githubusercontent.com/ArmisSecurity/armis-cli/main/scripts/install.sh | bash
                    armis-cli scan repo . --project my-service --format junit --fail-on HIGH,CRITICAL > scan-results.xml
                '''
                junit 'scan-results.xml'
            }
        }
    }
}
```

### Azure DevOps

```yaml
trigger:
  - main
pool:
  vmImage: 'ubuntu-latest'
steps:
- script: |
    curl -sSL https://raw.githubusercontent.com/ArmisSecurity/armis-cli/main/scripts/install.sh | bash
  displayName: 'Install Armis CLI'
- script: |
    armis-cli scan repo . --project my-service --format junit --fail-on HIGH,CRITICAL > $(Build.ArtifactStagingDirectory)/scan-results.xml
  env:
    ARMIS_CLIENT_ID: $(ARMIS_CLIENT_ID)
    ARMIS_CLIENT_SECRET: $(ARMIS_CLIENT_SECRET)
  displayName: 'Run Security Scan'
- task: PublishTestResults@2
  inputs:
    testResultsFormat: 'JUnit'
    testResultsFiles: '**/scan-results.xml'
```

### CircleCI

```yaml
version: 2.1
jobs:
  security-scan:
    docker:
      - image: cimg/base:stable
    steps:
      - checkout
      - run:
          name: Install Armis CLI
          command: |
            curl -sSL https://raw.githubusercontent.com/ArmisSecurity/armis-cli/main/scripts/install.sh | bash
      - run:
          name: Run Security Scan
          command: |
            armis-cli scan repo . --project my-service --format json --fail-on HIGH,CRITICAL
workflows:
  version: 2
  scan:
    jobs:
      - security-scan:
          context: armis-credentials
```

### BitBucket Pipelines

```yaml
pipelines:
  default:
    - step:
        name: Security Scan
        image: alpine:latest
        script:
          - apk add --no-cache curl bash
          - curl -sSL https://raw.githubusercontent.com/ArmisSecurity/armis-cli/main/scripts/install.sh | bash
          - armis-cli scan repo . --project my-service --format json --fail-on HIGH,CRITICAL
```

---

## Environment Variables

Pick the authentication method that matches the environment:

- **CI/CD and other non-interactive environments** — use client credentials (`ARMIS_CLIENT_ID` / `ARMIS_CLIENT_SECRET`). They authenticate without a browser, which is what automated pipelines need.
- **Developer machines and other interactive environments** — use SSO (`ARMIS_DEFAULT_AUTH_METHOD=SSO`). The CLI signs in through your company's identity provider in the browser, so no long-lived secret has to be stored on the machine.

**Client Credentials (recommended for CI/CD):**

| Variable | Description |
|----------|-------------|
| `ARMIS_CLIENT_ID` | Client ID for JWT authentication (from VIPR external API screen) |
| `ARMIS_CLIENT_SECRET` | Client secret for JWT authentication |
| `ARMIS_REGION` | Armis cloud region: `us1`, `eu1` or `au1` (equivalent to `--region` flag). `install` writes it into the MCP server's `.env` |

When using client credentials, the tenant ID is automatically extracted from the token.

Client credentials need no login step: every command signs in with them. In CI, set the two variables and run the scan. `armis-cli auth login --client-id … --client-secret …`, or `auth login` in a CI job with the variables set, checks them and exits; `auth whoami` shows the identity they resolve to. In CI without them, `auth login` fails at once instead of waiting for a browser sign-in nobody can complete.

**SSO (recommended for interactive use):**

| Variable | Description |
|----------|-------------|
| `ARMIS_DEFAULT_AUTH_METHOD` | Set to `SSO` to sign in through your company's configured identity provider when no other credentials are present (requires `ARMIS_TENANT_ID` or `--tenant-id`) |

You can also sign in explicitly at any time with `armis-cli auth login`; setting `ARMIS_DEFAULT_AUTH_METHOD=SSO` just triggers that sign-in automatically on the first command that needs credentials.

Before users can sign in with SSO, an IT admin registers the tenant's identity provider once with `armis-cli auth setup`. See the **[SSO Setup Guide](docs/SSO-SETUP.md)** for the full end-to-end walkthrough (IdP registration for Okta / Entra ID / Keycloak, group-to-role mapping, and MDM deployment).

**Basic Authentication (Legacy):**

| Variable | Description |
|----------|-------------|
| `ARMIS_API_TOKEN` | API token for Basic authentication |
| `ARMIS_TENANT_ID` | Tenant identifier (required with Basic auth or SSO) |

**General:**

| Variable | Description |
|----------|-------------|
| `ARMIS_FORMAT` | Default output format |
| `ARMIS_PAGE_LIMIT` | Results pagination size (default: 500) |
| `ARMIS_THEME` | Terminal background theme: auto, dark, light (default: auto) |
| `ARMIS_NO_UPDATE_CHECK` | Disable automatic update checking |
| `ARMIS_NO_INPUT` | Never ask questions, as `--no-input` does: set to `1` (any value but empty, `0`, `false`, `no` or `off`) |
| `ARMIS_NO_SYSTEM_PROXY` | Ignore the operating system's proxy settings (see [timeouts behind a proxy](#troubleshooting-timeouts-eof-or-tls-errors-behind-a-proxy)) |
| `ARMIS_TLS_HANDSHAKE_TIMEOUT` | TLS handshake limit, default 10s (Go duration or seconds) |

---

## Security Considerations

- **Size Limits**: Enforced to prevent resource exhaustion
  - Repositories: 2GB
  - Container Images: 5GB
- **Authentication Security**:
  - Client credentials and API tokens should be stored securely and never committed to version control
  - Use JWT authentication (client ID/secret) for production — it supports automatic token refresh and does not require a separate tenant ID
  - Rotate credentials periodically
  - Credentials are never logged or exposed in output
  - SSO session tokens (`armis-cli auth login`) are stored per-user in `~/.armis/.sessions` — owner-only (`0600`) on macOS/Linux, protected by the user-profile ACL on Windows
- **Secure Transport**: All API communication uses HTTPS
- **Automatic Cleanup**: Temporary files are cleaned up after use
- **CI Detection**: Progress bars automatically disabled in CI environments

---

## Severity Levels

- `CRITICAL` - Critical vulnerabilities requiring immediate attention
- `HIGH` - High-severity vulnerabilities
- `MEDIUM` - Medium-severity vulnerabilities
- `LOW` - Low-severity vulnerabilities
- `INFO` - Informational findings

---

## Finding Types

- `VULNERABILITY` – Code vulnerabilities (SAST), and any finding with a CVE, such as a vulnerable dependency or container image package
- `SCA` – Software Composition Analysis: dependency vulnerabilities without a CVE, and findings of a category the CLI doesn't know
- `SECRET` – Exposed secrets and credentials
- `LICENSE` – License compliance risks
- `MISCONFIG` – Infrastructure-as-code and CI/CD misconfigurations, and policy violations

An `.armisignore` `category:` directive matches a finding's category, not its type; see [Finding suppression directives](#finding-suppression-directives).

---

## Exit Codes

- `0` - Scan completed with no blocking findings, or an `--async` scan was accepted
- `--exit-code` value (default `1`) - Scan found findings at or above the `--fail-on` severity
- `1` - Error: invalid flags (such as an invalid `--project` name), authentication, upload, timeout, or a failed scan
- `2` - Results incomplete: the scan completed, but its results could not be downloaded, a recorded run's findings could not all be read or the run is partial (see [Publish to a Project](#publish-to-a-project)), a requested BOM could not be downloaded, or `bom` wrote no BOM
- `130` - Scan cancelled with Ctrl+C or SIGTERM, or a new project's setup cancelled (nothing was created or uploaded). A cancel while the CLI finds or creates the project uploads nothing

With the default `--exit-code 1`, findings and errors share exit code `1`; set
`--exit-code` to another value to tell them apart.

---

## Releases

New versions are automatically built and published when version tags are pushed. Each release includes:

- Pre-built binaries for macOS and Linux (amd64 and arm64) and Windows (amd64)
- SHA256 checksums for verification
- Automated changelog generation

Visit the [releases page](https://github.com/ArmisSecurity/armis-cli/releases) to download specific versions.

---

## Building from Source

```bash
git clone https://github.com/ArmisSecurity/armis-cli.git
cd armis-cli
make build
```

The binary will be in `bin/armis-cli`.

**Windows (without Make):**

```powershell
git clone https://github.com/ArmisSecurity/armis-cli.git
cd armis-cli
go build -o bin\armis-cli.exe ./cmd/armis-cli
```

---

## Development

```bash
# Run tests
make test
# Run linters
make lint
# Build for all platforms
make release
```

---

## Contributing

We welcome contributions! Please see:

- [CONTRIBUTING.md](.github/CONTRIBUTING.md) for contribution guidelines
- [CODE_OF_CONDUCT.md](.github/CODE_OF_CONDUCT.md) for community standards
- [Issue Templates](.github/ISSUE_TEMPLATE/) for reporting bugs or requesting features

---

## Support

- For issues, open a [GitHub Issue](https://github.com/ArmisSecurity/armis-cli/issues)
- For security concerns, see [SECURITY.md](.github/SECURITY.md)
- For questions, contact <support@armis.com>

---

## License

This CLI is open source software licensed under the Apache License 2.0.
It is intended to be used as a client for interacting with the Armis cloud platform APIs. The CLI itself does not contain any proprietary detection logic or security analysis engines.
Use of the CLI is subject to the terms of service of the corresponding cloud APIs.
