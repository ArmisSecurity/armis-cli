# Enterprise deployment

This guide covers rolling out armis-cli and the Armis AppSec MCP server to developer machines from an MDM or by hand. Everything up to [Windows](#windows) is about macOS and `scripts/enterprise-setup.sh`; [Windows](#windows) covers what is different with `scripts/enterprise-setup.ps1`. In deployment order:

1. [Before you start](#before-you-start): what IT prepares (network, proxy, TLS inspection, versions, credentials).
2. [Run it](#run-it): by hand, then from Jamf, Kandji or Intune for macOS.
3. [What the script does](#what-the-script-does), including the proxy, agent hooks, `eu1` and the private Python.
4. [Results and exit codes](#results-and-exit-codes): the matrix and the JSON report.
5. [Uninstall and rollback](#uninstall-and-rollback).
6. [Troubleshooting](#troubleshooting), by symptom.
7. [Windows](#windows): Intune, the Windows proxy settings, TLS inspection, application control.

Reference: [Flags](#flags), [Configuration](#configuration), [Supported clients](#supported-clients), [What changes on disk](#what-changes-on-disk).

`scripts/enterprise-setup.sh` installs armis-cli and the Armis AppSec MCP server, signs developers in, and registers the server in every editor and code agent it finds. It then checks the result and reports per machine, user and component.

## Before you start

### Machines

- macOS 12 or later, on Apple silicon or Intel. The script runs on the stock `/bin/bash` (3.2). You can start it from zsh.
- `curl`, `git` and `osascript`, which ship with macOS. As root it also needs `dscl`, `launchctl` and `sudo`.
- 500 MB free on the volume that holds `ARMIS_INSTALL_DIR`.
- Python 3.11 or later for the MCP server. A developer who has none gets a private Python 3.12 without admin rights (see [Python](#python)).

### Network

Each machine needs to reach these hosts, directly or through the proxy. The script tests every one before it installs anything, and says what is wrong (see [Proxy and TLS inspection](#proxy-and-tls-inspection)).

| Host | Used for | Required |
|---|---|---|
| `moose.armis.com` (`eu.moose.armis.com` for `eu1`, or the `ARMIS_API_URL` host) | the Armis API | yes: a failure stops the run |
| `github.com` | the armis-cli release, and the private Python download | only when armis-cli must be downloaded. The Python download also starts here |
| `raw.githubusercontent.com` | the armis-cli installer | only when armis-cli must be downloaded and `ARMIS_INSTALLER_URL` is not set |
| `release-assets.githubusercontent.com` | release downloads (armis-cli, Python) | no: a failure is reported |
| `codeload.github.com` | the pinned MCP server | no: a failure is reported |
| `pypi.org`, `files.pythonhosted.org` | the MCP server's Python packages | no: a failure is reported |
| `s3.amazonaws.com` | scan uploads | no: a failure is reported |

"Only when armis-cli must be downloaded" means the installed `armis-cli` does not already report `ARMIS_CLI_VERSION`.

Two hosts are used but not tested:

- `api.github.com` is used only when `ARMIS_MCP_VERSION` is not set, or with `ARMIS_WITH_KNOWLEDGE=1` (see [Pinned versions](#pinned-versions)).
- The Armis Knowledge hosts are used only with `ARMIS_WITH_KNOWLEDGE=1`.

### Proxy

Find out how the machines reach the internet:

- **No proxy, a PAC file, a static proxy, or proxy auto-discovery (WPAD) in the macOS network settings.** No setting is needed. The script reads the macOS settings, evaluates a PAC file, and finds a WPAD PAC file through DHCP or `wpad.<domain>`.
- **A PAC file that answers only `SOCKS` for these hosts.** Set `ARMIS_PROXY=http://<proxy>:<port>`.
- **A PAC file that sends these hosts through different proxies.** armis-cli and the MCP server take one proxy, so the script uses the one the PAC file gives for the Armis API, warns, and checks every host through it. Set `ARMIS_PROXY` if another proxy should carry them.
- **Only a Web (HTTP) proxy in the macOS settings, with no Secure Web (HTTPS) proxy.** macOS then sends HTTPS directly, and so does the script. If that proxy also carries HTTPS, set `ARMIS_PROXY` to it; the script's warning names it.
- **A proxy that asks for a user name and password (HTTP 407, Basic).** Put a service account in the URL: `ARMIS_PROXY=http://USER:PASSWORD@<proxy>:<port>`. It is masked in the log and the report, and saved in each developer's `network.env` (mode 0600). Or allow the hosts above without proxy authentication.
- **A proxy that asks for a Windows-domain sign-in (HTTP 407, NTLM or Negotiate).** armis-cli and the MCP server cannot answer it. Allow the hosts above without proxy authentication, or run a local proxy on the Mac that signs in for them, and set `ARMIS_PROXY` to it (for example `ARMIS_PROXY=http://127.0.0.1:3128`):
  - **NTLM:** cntlm (`brew install cntlm`), with a domain account in its configuration. Store the account's password hash (`cntlm -H`), not the password, and keep the file readable only by its owner.
  - **Kerberos (Negotiate) only:** Px (`pip install px-proxy`), which uses the Mac's Kerberos ticket. Its macOS build has no NTLM.

  The script's message names the one that fits the schemes the proxy offers.

### TLS inspection

If the proxy inspects TLS, its root CA must be trusted on the Mac. Either IT deploys it before the script runs, usually as an MDM certificate payload, or you give the script the CA in `ARMIS_CA_FILE` and it trusts it (see [Corporate root CA](#corporate-root-ca)). The script checks TLS to every host and names any issuer it does not trust. Alternatively, exempt the hosts above from inspection.

### Versions

Pin both releases:

- `ARMIS_CLI_VERSION`: armis-cli 1.30.0 or later.
- `ARMIS_MCP_VERSION`: the MCP server, for example `1.5.0`.

`--non-interactive` (and any run without a terminal, as from an MDM) requires both, unless `ARMIS_ALLOW_LATEST=1`. See [Pinned versions](#pinned-versions) for why.

### Credentials and region

- `ARMIS_REGION`: `us1`, `eu1` or `au1`. Required.
- Client credentials (`ARMIS_CLIENT_ID`, `ARMIS_CLIENT_SECRET`), or `ARMIS_AUTH_MODE=sso` with `ARMIS_TENANT_ID`. See [Credentials](#credentials).

## Run it

### By hand

```bash
# See what would change; writes nothing
ARMIS_CLI_VERSION=1.30.0 ARMIS_MCP_VERSION=1.5.0 ARMIS_REGION=eu1 \
    ./scripts/enterprise-setup.sh --dry-run

# Install, as the developer
ARMIS_CLI_VERSION=1.30.0 ARMIS_MCP_VERSION=1.5.0 ARMIS_REGION=eu1 \
    ARMIS_CLIENT_ID=... ARMIS_CLIENT_SECRET=... ./scripts/enterprise-setup.sh
```

Run as a developer, armis-cli goes to `~/.local/bin`, and logs go to `~/Library/Logs/Armis`. Run `./scripts/enterprise-setup.sh --help` to see every setting.

### From an MDM

An MDM runs the script as root. The script then configures the user logged in at the console, or the accounts in `ARMIS_TARGET_USERS`. Each step under a home directory runs as that user. armis-cli goes to `/usr/local/bin`, and logs and reports go to `/Library/Logs/Armis`.

Run it while a user is logged in, for example at login or on a recurring check-in. With nobody logged in, the run reports a `users` warning (exit 1) and configures nobody. Run it again later.

The script reads its settings from the environment, which an MDM does not set. Use one of these:

- **Set the defaults in the script.** Every setting between `# ---- CONFIG BEGIN` and `# ---- CONFIG END` is `NAME="${NAME:-default}"`. Edit the defaults in your copy, then upload it as the MDM script. Do not put the client secret there (see [Credentials](#credentials)).
- **A wrapper** that exports the settings and runs the script. Jamf passes script parameters as `$4` to `$11`, so a wrapper can map them:

  ```bash
  #!/bin/bash
  export ARMIS_CLI_VERSION="$4" ARMIS_MCP_VERSION="$5" ARMIS_REGION="$6"
  export ARMIS_CREDENTIALS_FILE=/var/db/armis/credentials
  exec /path/to/enterprise-setup.sh --non-interactive
  ```

The command line itself is:

```bash
ARMIS_CLI_VERSION=1.30.0 ARMIS_MCP_VERSION=1.5.0 ARMIS_REGION=eu1 \
    ARMIS_CREDENTIALS_FILE=/var/db/armis/credentials \
    ./scripts/enterprise-setup.sh --non-interactive
```

In Intune for macOS, add it as a shell script that is not run as the signed-in user, so it runs as root.

Try it first on one machine with `--dry-run`. Then read the report (see [Results and exit codes](#results-and-exit-codes)) before rolling out more widely.

## Flags

| Flag | Effect |
|---|---|
| `--dry-run` | Prints what would change and writes nothing: no files, no backups, no logs, no reports. Read-only probes, including the host checks, still run. |
| `--uninstall` | Removes what the script installed. See [Uninstall](#uninstall-and-rollback). |
| `--non-interactive` | Never prompts. Implied when stdin is not a terminal. Requires `ARMIS_CLI_VERSION` and `ARMIS_MCP_VERSION` unless `ARMIS_ALLOW_LATEST=1`. |
| `--only a,b` | Only these components: any client name from [Supported clients](#supported-clients), `jetbrains`, `hook`. |
| `--skip a,b` | Everything except these. |
| `--report PATH` | Writes the JSON report to `PATH.json` (a `.json` extension is ignored). Default: `ARMIS_LOG_DIR/enterprise-setup-<timestamp>.json`. |
| `--bundle` | Also writes an `armis-cli mcp doctor` support bundle per user to `ARMIS_LOG_DIR/doctor-<user>-<timestamp>.zip`. It contains no credentials. |
| `--verbose` | Logs every command the script runs. |
| `--help` | Usage and the configuration block. |

An unknown flag or component exits 3.

## Configuration

Every value can come from the environment, or from the defaults in the script's configuration block.

| Variable | Default | Meaning |
|---|---|---|
| `ARMIS_CLI_VERSION` | none | armis-cli release to install, `1.30.0` or later. The installer is fetched from the same tag. Unset in an interactive run, or `latest`, means the latest release. |
| `ARMIS_ALLOW_LATEST` | `0` | `1` allows unpinned armis-cli and MCP server installs with `--non-interactive`. The script resolves the latest release tag and downloads the installer from that tag, never from `main`. |
| `ARMIS_MCP_VERSION` | none | MCP server release to pin, for example `1.5.0`. Required with `--non-interactive` unless `ARMIS_ALLOW_LATEST=1`. See [Pinned versions](#pinned-versions). |
| `ARMIS_REGION` | none | Required for installs: `us1`, `eu1` or `au1`. armis-cli install writes it, with the matching `APPSEC_API_URL`, into every MCP `.env`. |
| `ARMIS_TENANT_ID` | none | Tenant. Required for `sso`. |
| `ARMIS_AUTH_MODE` | `client-credentials` | `client-credentials` or `sso`. |
| `ARMIS_CLIENT_ID`, `ARMIS_CLIENT_SECRET` | none | Client credentials. |
| `ARMIS_CREDENTIALS_IN_ENV` | `1` | With client credentials, also save the client ID and secret so that armis-cli run in a terminal is signed in. `0` where policy forbids it: only the MCP `.env` files get them. See [Credentials](#credentials). |
| `ARMIS_CREDENTIALS_FILE` | none | A file with `ARMIS_CLIENT_ID=` and `ARMIS_CLIENT_SECRET=` lines, owned by the user running the script, mode `0600` or `0400`. Used when the variables are not set. |
| `ARMIS_SSO_LOGIN` | `auto` | `now` opens the sign-in page, `skip` leaves it, `auto` signs in when a developer runs the script in a terminal. |
| `ARMIS_CLIENTS` | every client in [Supported clients](#supported-clients) | Which clients to configure (space or comma separated). |
| `ARMIS_JETBRAINS_PROJECTS` | none | Comma-separated project directories for JetBrains AI Assistant. |
| `ARMIS_HOOK_ENABLE`, `ARMIS_HOOK_REPOS` | `0`, none | Install the commit gate in these repositories (comma-separated). |
| `ARMIS_HOOK_FAIL_OPEN` | `0` | `1` makes the gate warn instead of block. |
| `ARMIS_AGENT_HOOKS` | unset: each user's setting is kept | `on` or `off`. See [Agent hooks](#agent-hooks). |
| `ARMIS_WITH_KNOWLEDGE` | `0` | Also install Armis Knowledge. It cannot be pinned. Not available in `eu1`, where it is skipped and reported. |
| `ARMIS_PROXY` | from the environment or macOS | The proxy to use and save, such as `http://proxy.example:8080`, or `none` for a direct connection. See [Proxy and TLS inspection](#proxy-and-tls-inspection). |
| `ARMIS_NO_PROXY` | none | Extra hosts that bypass the proxy (comma-separated), added to `NO_PROXY`. |
| `ARMIS_CA_FILE` | none | The TLS-inspecting proxy's root CA, a PEM (one or more certificates) or DER file. See [Corporate root CA](#corporate-root-ca). |
| `ARMIS_INSTALL_PYTHON` | `auto` | `auto` installs a private Python 3.12 for a user who has no Python 3.11+. `0` reports it instead. |
| `ARMIS_PYTHON_URL`, `ARMIS_PYTHON_SHA256` | the pinned release | An internal copy of the python-build-standalone `install_only` tarball and its SHA-256, set together. The URL must be `https://` with no query or credentials. A download that does not match is not installed. |
| `ARMIS_SAMPLE_SCAN` | `1` | Scan a two-line sample once per user to prove the whole path. This uses tenant scan quota. `0` skips it, including `mcp doctor --deep`. |
| `ARMIS_TARGET_USERS` | the console user as root, otherwise the current user | Comma-separated accounts to configure. |
| `ARMIS_INSTALL_DIR` | `/usr/local/bin` as root, `~/.local/bin` otherwise | Where armis-cli goes. |
| `ARMIS_INSTALLER_URL` | GitHub raw | Internal mirror of `scripts/install.sh`. |
| `ARMIS_INSTALLER_SHA256` | unset | SHA-256 of the installer. A download that does not match is not run (exit 3). Recommended with `ARMIS_INSTALLER_URL`. |
| `ARMIS_REQUIRE_COSIGN` | `0` | `1` fails the install (exit 3) when cosign is missing or the release signature cannot be verified, so a checksum alone is not enough. |
| `ARMIS_EXTRA_PATH` | none | Extra directories to search for Python, put before the usual `PATH`. |
| `ARMIS_LOG_DIR` | `/Library/Logs/Armis` as root, `~/Library/Logs/Armis` otherwise | Log and report location. |
| `ARMIS_REPORT_PATH` | next to the log | Same as `--report`. |
| `ARMIS_KEEP_CREDENTIALS`, `ARMIS_REMOVE_CLI` | `0`, `0` | Uninstall options. |
| `ARMIS_API_URL`, `SSL_CERT_FILE` | unset | Passed on to curl and to every armis-cli command the script runs, and not saved. `ARMIS_API_URL` must be `https://`. |

The script sets `ARMIS_NO_UPDATE_CHECK=1` for every armis-cli command it runs. The release is pinned, and an update check would also call GitHub.

## What the script does

It runs these stages in order, and each stage checks its own result:

1. **preflight**: checks the macOS version, the tools and disk space. Picks the proxy (see [Proxy and TLS inspection](#proxy-and-tls-inspection)) and tests every host in [Network](#network) through it.
2. **cli**: installs the pinned armis-cli, verified with the release checksum, and with cosign when it is installed. It skips the download when that version is already installed.
3. For each user:
   - The first user runs `armis-cli mcp doctor --network`. Problems are reported on the `armis-cli` row.
   - The proxy is saved in `~/.armis/network.env`.
   - **auth**: writes the [managed profile block](#what-changes-on-disk), then checks client credentials, or signs in through the browser (SSO).
   - Checks that the developer's login shell finds this armis-cli and not another copy.
   - **mcp**: installs a private Python 3.12 if the user has none. Then registers the MCP server in each detected client with `armis-cli install`.
   - **jetbrains**: JetBrains AI Assistant projects you list.
   - **hook**: the commit gate in repositories you list (off by default).
   - **verify**: `armis-cli mcp doctor`. With `ARMIS_SAMPLE_SCAN=1` it adds `--deep`, which scans a sample through the MCP server. A user without the MCP server (no Python, or no client) gets a CLI sample scan instead. The scan is skipped while a user's sign-in is pending.
4. **report**: a table on stdout and a JSON file.

A component that fails does not stop the others. Only a preflight failure or a failed armis-cli install stops the run.

### Supported clients

| Client name | What gets configured | Detected by |
|---|---|---|
| `cursor` | `~/.cursor/mcp.json`, `~/.cursor/hooks.json` | `~/.cursor` exists |
| `vscode` | `~/Library/Application Support/Code/User/mcp.json` (VS Code with GitHub Copilot Chat) | the `Code/User` directory exists |
| `vscode-insiders` | `~/Library/Application Support/Code - Insiders/User/mcp.json` | the `Code - Insiders/User` directory exists |
| `copilot` | `~/.copilot/mcp-config.json`, `~/.copilot/settings.json` (GitHub Copilot CLI) | `~/.copilot` exists |
| `codex` | `~/.codex/config.toml`, `~/.codex/hooks.json` | `~/.codex` exists |
| `claude` | the Claude Code plugin (`~/.claude/plugins/...`, `~/.claude/settings.json`) | `~/.claude` exists |
| `antigravity` | `~/.gemini/config/mcp_config.json` | `~/.gemini/config` exists |
| `junie` | `~/.junie/mcp/mcp.json` (JetBrains Junie) | `~/.junie/mcp` exists |
| `windsurf` | `~/.codeium/windsurf/mcp_config.json` | `~/.codeium/windsurf` exists |
| `zed` | `~/.config/zed/settings.json` (`context_servers`) | `~/.config/zed` exists |
| `cline` | `~/.cline/data/settings/cline_mcp_settings.json`, Cline's `hooks.json` in VS Code's `globalStorage` | `~/.cline/data/settings` exists |
| `amazonq` | `~/.aws/amazonq/mcp.json` | `~/.aws/amazonq` exists |
| `continue` | `~/.continue/config.yaml` (backed up, not parsed) | `~/.continue` exists |
| `roocode` | Roo Code's `mcp_settings.json` in VS Code's `globalStorage` | its `settings` directory exists |
| `claude-desktop` | `~/Library/Application Support/Claude/claude_desktop_config.json` | the `Claude` directory exists |
| `jetbrains` | `<project>/.jb-mcp.json` for each project you list (JetBrains AI Assistant) | see [JetBrains](#jetbrains) |

A client that is not installed is reported as `skip (not installed)`, which is not an error.

### Proxy and TLS inspection

The script picks one proxy, in this order:

1. `ARMIS_PROXY` (`none` means a direct connection).
2. `HTTPS_PROXY` in the script's environment.
3. The macOS proxy settings (`scutil --proxy`):
   - **A PAC file** is downloaded directly, not through a proxy. It must be an `http://`, `https://` or `file://` URL. It is run for each host in [Network](#network). From each answer, such as `PROXY a:8080; PROXY b:8080; DIRECT`, the script takes the first entry that is `DIRECT` or a proxy that accepts a connection within 3 seconds. `SOCKS` entries are skipped. If no listed proxy answers, the first one is kept, so the network check names the problem.
     - Hosts it sends `DIRECT` go into `NO_PROXY`.
     - If the hosts end up on more than one proxy, the script uses the Armis API's for all of them and warns. The host checks show any host that proxy cannot reach.
     - If an answer lists only `SOCKS` entries, the script stops (exit 3) and asks for `ARMIS_PROXY`.

     The PAC file runs in macOS's JavaScript engine (`jsc`) under `sandbox-exec`, with no network access, no file writes and no reads outside the system and the script's work folder, under a 15-second limit, and as `nobody` when the script runs as root. If the script itself runs inside a sandbox, `sandbox-exec` cannot be used: a root run then evaluates the PAC file as `nobody` only, and a run as the user stops and asks for `ARMIS_PROXY`. `dnsResolve` answers only for those hosts, and `myIpAddress` is the address of the default interface.
   - **A static HTTPS proxy** is used as it is. Its bypass list becomes `NO_PROXY`. Entries such as `*.corp` become `.corp`, and partial IP ranges are left out. A Web (HTTP) proxy alone is not used, because macOS sends HTTPS directly then; the script warns and names it.
   - **Auto-discovery (WPAD)**: the script looks for the PAC file as macOS does. It tries the URL from DHCP (option 252) first, then `http://wpad.<domain>/wpad.dat` for each DNS search domain and its parent domains. It never tries a top-level domain, or a country's shared level such as `ac.il` or `co.uk`. The first PAC file found is used as above, and the report shows it as `WPAD <url>`. If none is found, the script warns and connects directly.

The proxy must be an `http(s)://host:port` URL. Credentials in it are masked in the log and the report. `localhost,127.0.0.1` and `ARMIS_NO_PROXY` are added to `NO_PROXY`.

The proxy applies to the script's own downloads and to every armis-cli command it runs. It is saved for each user in `~/.armis/network.env` (`HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`; mode 0600; the first line is `# managed by armis enterprise-setup`). armis-cli and the MCP server read that file. A later run that finds no proxy keeps it, because a PAC file answers `DIRECT` off site and the office proxy must survive an MDM re-run there. `ARMIS_PROXY=none` or a full uninstall removes a `network.env` the script wrote; one it didn't write is left alone.

**Laptops that leave the office.** armis-cli checks the proxy in `network.env` each time it starts, and the MCP server checks it when it starts. Each waits at most 1.5 seconds for a connection to the proxy. If the proxy can't be reached, for example at home, they connect directly. The MCP server checks again before scans, at most every 30 seconds, so it switches back and forth without a restart. A proxy set in the user's own environment takes precedence over the file. This is why the script installs no LaunchAgent, and sets no system-wide or `launchctl` proxy variables.

**Editors started from the Dock** do not read shell profiles, so the proxy is never put in one. The MCP server reads it from `network.env` however the editor was started. It reads credentials from its `.env` (see [Credentials](#credentials)). Other programs on the machine are unaffected.

**TLS inspection.** The inspecting proxy's CA must be trusted in the macOS Keychain. IT deploys it, usually through MDM, or the script trusts the CA given in `ARMIS_CA_FILE` (see [Corporate root CA](#corporate-root-ca)). curl, armis-cli and the MCP server all use the Keychain. When a host's certificate is not trusted, the host check names the issuer, so IT knows which CA to deploy. For example:

```text
the TLS certificate for pypi.org is issued by "Corp Inspection CA", which this Mac does not trust
```

`SSL_CERT_FILE` is passed to curl and armis-cli during the run, but it is not saved.

**What the host checks report.** Each failing host gets a `network: <name>` row, such as `network: Armis API`:

| Report | Meaning |
|---|---|
| `the proxy asks for a user name and password (HTTP 407, Basic)` | Set `ARMIS_PROXY=http://USER:PASSWORD@<proxy>:<port>` with a service account, or allow the host without proxy authentication. |
| `the proxy asks for a sign-in (HTTP 407: ...)` | NTLM or Negotiate (Kerberos), which armis-cli and the MCP server cannot answer. Allow the host without proxy authentication, or run cntlm (NTLM) or Px (Kerberos) and set `ARMIS_PROXY` to it; see [Proxy](#proxy). |
| `the proxy rejected the user name and password in the proxy URL` | The credentials in `ARMIS_PROXY` are wrong or expired. |
| `macOS has a Web (HTTP) proxy, ..., but no Secure Web (HTTPS) proxy` | If that proxy carries HTTPS too, set `ARMIS_PROXY` to it. Otherwise ask IT how HTTPS leaves the network. |
| `the TLS certificate for <host> is issued by "...", which this Mac does not trust` | Set `ARMIS_CA_FILE` to that CA, deploy it to the Keychain, or exempt the host from inspection. |
| `the TLS handshake with <host> timed out` | A TLS-inspecting proxy or firewall is holding the connection. Allow the host. |
| `answered HTTP 403 with a web page` | A block page: a proxy or firewall blocks the host. |
| `cannot resolve the proxy host` | The proxy's name does not resolve. Check `ARMIS_PROXY` or the macOS proxy settings. |
| `cannot resolve <host> (DNS)` | DNS cannot resolve the host. |
| `cannot connect to <host>: refused or no route` | A firewall may block it. |
| `connecting to <host> timed out` | A firewall may be dropping the connection. |
| `the proxy refused the connection to <host> (HTTP <code>)` | The proxy blocks the host. |
| `cannot reach <url> (curl exit <n>: ...)` | Anything else; the curl error is included. |

A required host that fails stops the run with `cannot continue without <hosts>; see the network rows` (exit 3). The other hosts are reported (exit 1).

### Corporate root CA

armis-cli, the MCP server and recent pip releases trust the CAs in the macOS Keychain. Other Python tools, such as Knowledge, and Node use their own CA lists, so they also need the CA in a file.

**`ARMIS_CA_FILE`.** Before the host checks, the script trusts each root in the file that the Mac does not trust yet. macOS asks a person to approve a trust change, even from root:

- **A developer runs the script in a terminal:** the CA goes to their login keychain, and macOS asks for their password or Touch ID. If they approve, the run continues with the CA trusted.
- **As root:** the CA goes to the System keychain, for every user. With nobody at the Mac to approve it, as from an MDM, macOS refuses.
- **With `--non-interactive`, as a developer:** the script does not try.

When the CA is not trusted, the `corporate-ca` row is a warning with what to do, usually: deploy the CA with an MDM certificate profile, which needs no approval. The host checks then name the CA as untrusted.

**Without `ARMIS_CA_FILE`**, the script looks for a CA that the Mac already trusts: the root of the Armis API's certificate chain, when it is in the System keychain or the developer's login keychain. Apple's own roots are in neither, so a root found there was added by IT or the user, typically a TLS-inspecting proxy's.

**When a corporate root is known**, either way, the script writes for each developer:

- `~/.armis/ca-bundle.pem`: the public CAs (`/etc/ssl/cert.pem`) plus the corporate root.
- `~/.armis/corporate-ca.pem`: the corporate root alone.

The managed profile block then sets `PIP_CERT`, `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE` to the bundle, and `NODE_EXTRA_CA_CERTS` to `corporate-ca.pem`. A variable that is already set is left alone. The MCP server's and Knowledge's `.env` files get `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE` when they have no value for them. A later run that finds no corporate CA, such as off the office network, keeps the files.

### Pinned versions

Set `ARMIS_MCP_VERSION`. A pinned MCP server downloads from `codeload.github.com` without calling the GitHub API. Unauthenticated, that API allows 60 requests an hour, and every machine behind one office address shares that limit. An unpinned install, and Armis Knowledge, call `api.github.com`. On a large rollout they can hit the limit and fail.

The pin is saved, and `armis-cli mcp update` and `armis-cli mcp doctor --fix` keep it. The armis-cli release is pinned too (`ARMIS_CLI_VERSION`). Its installer is fetched from that release's tag.

### Agent hooks

The Armis agent hooks block an agent's `git commit`, `git push` and `gh pr create` until the change was scanned. They run in Claude Code, Cursor, Codex CLI, Copilot CLI and Cline.

- `ARMIS_AGENT_HOOKS=off` removes them, and `on` turns them on. Unset keeps each user's current setting, and the report shows `unchanged`.
- Only Armis entries are removed. The user's other hooks, the MCP server and its tools stay.
- The choice is kept by `armis-cli mcp update` and `mcp doctor --fix`.
- Codex CLI runs them only after the user approves them in Codex (it asks, or `/hooks`), and again after an upgrade changes them. The script can't approve them for the user. Until then `mcp doctor` shows `Codex CLI hooks` as info, which doesn't change the exit code, and the [commit gate](#commit-gate) is the only check on Codex commits. The commit hook written by CLI 1.30.0 and earlier never runs in Codex, even when approved: `mcp doctor` warns about it until the script or `armis-cli install` runs again.

A commit goes ahead when the agent scanned the staged changes first. Otherwise, with MCP server 1.5.0 or later, the hook scans them itself, so the rules are the same as for the [commit gate](#commit-gate): HIGH or CRITICAL findings block the commit, and the agent sees them; a clean scan lets it through. When the scan cannot run (no network, credentials missing or rejected, the MCP server does not start), the commit goes through with a warning. With `APPSEC_HOOK_STRICT=1` in the environment the editor starts with, it is blocked. A push or pull request still needs an earlier scan. With MCP server 1.4.2 and earlier, an unscanned commit is always blocked until the agent scans.

With agent hooks off and no [commit gate](#commit-gate), nothing blocks an unscanned commit. The script then reports a `commit-gate` warning (exit 1): `ARMIS_AGENT_HOOKS=off and ARMIS_HOOK_ENABLE=0: nothing blocks a commit, push or pull request that was not scanned`. Set `ARMIS_HOOK_ENABLE=1` with `ARMIS_HOOK_REPOS` to keep a gate in Git itself.

### Region eu1

Set `ARMIS_REGION=eu1`. The script then tests `eu.moose.armis.com` instead of `moose.armis.com`, and writes `ARMIS_REGION` to the managed profile block.

MCP server 1.4.2 sends scans to `moose.armis.com` whatever the tenant's region, so an `eu1` tenant's scans fail there with 401. After installing, the script adds `APPSEC_API_URL=https://eu.moose.armis.com/api/v1` to each scanner `.env` it manages (the shared plugin and the Claude Code plugin cache). A file that already sets `APPSEC_API_URL` is left alone. With `ARMIS_API_URL` set, that URL plus `/api/v1` is written instead, in any region.

Armis Knowledge is not available in `eu1`. With `ARMIS_WITH_KNOWLEDGE=1`, it is not installed, and a `knowledge` row says `Armis Knowledge is not available in region eu1; not installed`. That row does not change the exit code.

Elsewhere, Knowledge signs in with the same client ID and secret, which must be enabled for Knowledge. `mcp doctor` checks it, and its result goes on the user's `knowledge` row, not on the editors' rows: armis-appsec keeps working when Knowledge does not. A client that is not enabled shows `Armis Knowledge rejected the client ID and secret (invalid_client_credentials)`.

### Python

The MCP server needs Python 3.11 or later. The script looks for it on the user's `PATH`, plus `ARMIS_EXTRA_PATH`. Apple's `/usr/bin/python3` stub counts only when the developer tools are installed.

A user who has none gets a private CPython 3.12 (python-build-standalone, pinned, SHA-256 checked) in `~/.armis/python`:

- It is installed as that user, so no admin rights are needed.
- It is downloaded once per run, and only for users who need it.
- The managed profile block adds `~/.armis/python/bin` to the end of `PATH`, so it never shadows another Python.
- A full uninstall removes it. A Python the script did not install is never touched.

To use an internal copy, set `ARMIS_PYTHON_URL` and `ARMIS_PYTHON_SHA256`. With `ARMIS_INSTALL_PYTHON=0`, a missing Python is reported for each user instead (exit 1), and that user's clients are not configured.

### Credentials

Do not pass credentials as MDM policy parameters, because Jamf and Kandji show parameters in their logs and consoles. Use one of:

- Secret variables that your MDM injects into the script's environment at run time.
- A credentials file owned by the user running the script (root, from an MDM), with mode `0600` or `0400`, for example `/var/db/armis/credentials`. The script refuses a file with another owner or wider permissions.

The script never puts credentials in command-line arguments, so they do not appear in `ps`. They reach armis-cli only through the process environment. They are not written to the log or the report, and a masking filter also hides the secret value if a command echoes it.

Each editor starts the MCP server without your shell environment, so credentials and the region must also be in the `.env` files that armis-cli writes. armis-cli merges the region (`ARMIS_REGION`, `APPSEC_API_URL`) and the CA variables into those files on every run, keeping their other lines. It does not replace the credentials in an existing `.env` on its own. With client credentials, the script therefore runs `armis-cli install --rotate-credentials`, which:

- rewrites every `.env` armis-cli manages (the shared plugin, the Claude Code plugin cache and Knowledge) at mode `0600`;
- keeps other keys;
- deletes the `.env.bak` copies that hold the old secret.

To rotate a credential, re-run with the new value.

**Terminals.** With `ARMIS_CREDENTIALS_IN_ENV=1` (the default), the script also writes the client ID and secret to `~/.armis/credentials.env` (mode `0600`). The managed profile block loads it, so `armis-cli scan` in a new terminal is signed in. The secret is not put in the profile files themselves, which other accounts on the Mac can read. `ARMIS_CREDENTIALS_IN_ENV=0` and `ARMIS_AUTH_MODE=sso` remove the file. A run without client credentials leaves it alone.

With `ARMIS_AUTH_MODE=sso`, developers sign in through the identity provider you registered (see [SSO-SETUP.md](SSO-SETUP.md)):

- Under `--non-interactive` the script does not open a browser unless `ARMIS_SSO_LOGIN=now`.
- A user who has not signed in is reported as `sign-in pending: run 'armis-cli auth login'`.
- When run as root, a browser sign-in only works for the user logged in at the console.
- In `sso` mode and during `--uninstall`, `ARMIS_CLIENT_ID` and `ARMIS_CLIENT_SECRET` are removed from the environment before any armis-cli command runs, so they cannot take precedence over the SSO session.

### What changes on disk

For each user (the home directory is that user's):

| Path | Change |
|---|---|
| `ARMIS_INSTALL_DIR/armis-cli` | The binary. |
| `~/.armis/plugins/armis-appsec-mcp/` | The MCP server, its Python environment and `.env` (mode 0600). |
| `~/.armis/network.env` | The proxy (mode 0600), only when one is in use. See [Proxy and TLS inspection](#proxy-and-tls-inspection). |
| `~/.armis/credentials.env` | The client ID and secret for terminals (mode 0600), unless `ARMIS_CREDENTIALS_IN_ENV=0`. See [Credentials](#credentials). |
| `~/.armis/ca-bundle.pem`, `~/.armis/corporate-ca.pem` | Only when a corporate root CA is known. See [Corporate root CA](#corporate-root-ca). |
| The login or System keychain | The `ARMIS_CA_FILE` root, when someone approved it. |
| `~/.armis/python/` | A private Python 3.12, only for a user who had no Python 3.11+. |
| The client files in [Supported clients](#supported-clients) | One `armis-appsec` entry added. Other servers are kept. |
| `~/.zshenv`, `~/.profile` or `~/.bash_profile`, `~/.bashrc` (if it exists) | The managed profile block (see below). |
| `<project>/.jb-mcp.json`, `<repo>/.git/hooks/pre-commit` | Only for the projects and repositories you list. |
| `ARMIS_LOG_DIR` | `enterprise-setup-<timestamp>.log` and `.json`, `doctor-<user>-<timestamp>.json` (the `mcp doctor` report), and `doctor-<user>-<timestamp>.zip` with `--bundle`. |

The managed profile block sits between `# >>> armis-cli (managed) >>>` and `# <<< armis-cli (managed) <<<`:

- It holds `ARMIS_TENANT_ID`, `ARMIS_REGION`, `ARMIS_DEFAULT_AUTH_METHOD` (sso) and `PATH`. `PATH` gets `~/.local/bin` when a developer installs to it, and `~/.armis/python/bin` when the script installed Python.
- It loads `~/.armis/credentials.env`, and sets the CA variables when `~/.armis/ca-bundle.pem` exists.
- The proxy is never written there.
- It is written only when it has content, and everything outside the markers is untouched.
- A file with the begin marker but no end marker is left unchanged and reported, so a hand-edited block cannot truncate it.

The script also reads, but never edits, VS Code's `settings.json` to check that Copilot Agent mode and MCP are not switched off.

#### Backups and safety

Before changing a file, the script copies it to `<file>.armis-bak.<timestamp>`, owned by the user, with the original's permissions. Then:

- A config that does not parse as JSON is **skipped** and left byte-for-byte as it was. armis-cli would otherwise replace it and delete the user's other servers. Comments and trailing commas (as VS Code allows) are accepted.
- After the install, the script checks that armis-cli reported the client as done, that the file still parses, and that every earlier server is still there. If not, it restores the backup for that client and reports it as failed. Other clients are not affected.
- A backup whose original did not change is deleted, so re-running the script does not pile up backups.
- VS Code's `mcp.json` loses its comments the first time armis-cli rewrites it. The backup keeps them.

### Idempotent re-runs

A second run with the same settings makes no new backups, does not download armis-cli again (the installed version matches the pin) and, when `ARMIS_MCP_VERSION` is set, does not call GitHub or rebuild the Python environment. A private Python that is already installed is found and reused.

### JetBrains

Junie is automatic (`junie` above). JetBrains AI Assistant reads a `.jb-mcp.json` in each project, so list the projects:

```bash
ARMIS_JETBRAINS_PROJECTS="$HOME/code/api,$HOME/code/web" ./scripts/enterprise-setup.sh --only jetbrains
```

The script runs `armis-cli install jetbrains --project <path>` for each project that belongs to the user. The developer then enables the server in the IDE's AI Assistant MCP settings.

Without a project list, the report says: `JetBrains AI Assistant is per project: run 'armis-cli install jetbrains --project <repo>' in each repo, set ARMIS_JETBRAINS_PROJECTS, or use Junie`. On a run without `--only`, this is a hint and does not change the exit code. With `--only jetbrains`, it is a warning (exit 1).

### Commit gate

`armis-cli hook init` installs a pre-commit hook in one repository, so the gate is per repository. Set `ARMIS_HOOK_ENABLE=1` and `ARMIS_HOOK_REPOS` to the repositories to cover. The script then:

- backs up an existing `pre-commit`;
- installs the hook where Git resolves the hooks directory (`core.hooksPath` is honoured);
- checks that the hook is executable;
- updates the Armis part of a hook that an earlier run, or an older armis-cli, installed, and keeps the rest of the hook.

The hook runs the MCP server's own pre-commit script. A commit goes ahead when the staged changes were already scanned, for example by the AI assistant before it committed. Otherwise, with MCP server 1.5.0 or later, the hook scans the staged changes:

| Result | Commit |
|---|---|
| HIGH or CRITICAL findings | Blocked, with the findings listed. Fix them, or mark accepted ones with `armis:ignore`, and commit again. |
| No HIGH or CRITICAL findings | Allowed. |
| The scan cannot run (no network, credentials missing or rejected) | Allowed, with a warning. With `APPSEC_HOOK_STRICT=1` in the developer's environment, blocked. |
| The MCP server is no longer installed (for example after an uninstall that did not remove the hook) | Allowed, with a warning that names `armis-cli hook init --remove`. With `APPSEC_HOOK_STRICT=1`, blocked. |

MCP server 1.4.2 and earlier only warn when the changes were not scanned. `ARMIS_HOOK_FAIL_OPEN=1` makes the hook warn about findings instead of blocking. `git commit --no-verify` skips the hook, as for any Git hook.

When the MCP server is missing at `hook init` time, the hook runs `armis-cli scan repo . --changed=staged --fail-on HIGH` instead, with the same results. With armis-cli 1.29 and earlier, that hook also blocks when the scan cannot run; run `armis-cli hook init` again in the repository after upgrading.

## Results and exit codes

The matrix has one row per endpoint, user and component, with these columns: Endpoint, User, Component, Detected, Installed, Auth, Verified, Action needed.

- Statuses are `ok`, `warn` (needs attention), `fail` and `skip`; `-` means not applicable.
- Machine-wide rows have the user `(machine)`: `armis-cli`, `preflight`, `network: <host>`, `knowledge`, `commit-gate` and `users`.
- Per-user rows: one per client, plus `mcp-server`, `knowledge`, `network-env`, `corporate-ca`, `python`, `profile`, `cli-path`, `jetbrains`, `hook` and `sample-scan`. `corporate-ca` is also a machine-wide row for `ARMIS_CA_FILE`.
- The last line is `ARMIS_STATUS=<ok|partial|failed> components=<n> failing=<n>`.

| Exit code | Meaning |
|---|---|
| 0 | Everything succeeded. |
| 1 | Partial: something needs attention. For example: a client failed; Python is missing or could not be installed; sign-in is pending; a JetBrains project is not set up; an optional host failed its check; `mcp doctor --network` reported problems; agent hooks are off without a commit gate; nobody was logged in; or the developer's login shell runs a different `armis-cli` than the one installed. |
| 2 | A verification failed (`mcp doctor`, the sample scan). Or armis-cli could not be installed: the installer download failed, the installer failed, or the latest release could not be resolved or is older than 1.30.0. |
| 3 | Bad arguments or settings, an unreadable credentials file, a checksum or signature mismatch, or a preflight failure. Preflight failures include an unsupported macOS, a missing tool, low disk space, a PAC file that cannot be used, an invalid proxy URL, or a required host that failed. |

The JSON report has these fields:

- `endpoint`, `serial`, `timestamp`
- `script_version`, `cli_version`, `mcp_version` (`latest` when not pinned)
- `region`, `agent_hooks` (`on`, `off` or `unchanged`)
- `proxy` (`none`, or the URL with credentials masked), `proxy_source` (`none`, `ARMIS_PROXY`, `HTTPS_PROXY`, `PAC file <url>`, `WPAD <url>` or `macOS proxy settings`)
- `cosign_verified` (`yes`, `no` or `unknown`)
- `mode` (`install` or `uninstall`)
- `exit_code`, `status`
- a `components` list, each with `user`, `component`, `detected`, `installed`, `auth`, `verified` and `action`

### Jamf Extension Attribute

```bash
#!/bin/bash
last=$(ls -t /Library/Logs/Armis/enterprise-setup-*.json 2>/dev/null | head -n 1)
[ -n "$last" ] || { echo "<result>not run</result>"; exit 0; }
status=$(sed -n 's/.*"status": "\(.*\)",/\1/p' "$last" | head -n 1)
echo "<result>$status</result>"
```

## Uninstall and rollback

```bash
./scripts/enterprise-setup.sh --uninstall --non-interactive
```

Uninstall needs no version, region or credentials. It skips the network and disk-space checks, so it also works offline.

- **Without `--only`, `--skip` or an `ARMIS_CLIENTS` subset.** Runs `armis-cli uninstall --force`, which removes the MCP server from every client and deletes the plugin directory and its `.env`. Add `ARMIS_KEEP_CREDENTIALS=1` to keep credentials.
- **With `--only`, `--skip`, or `ARMIS_CLIENTS` naming fewer than all clients.** Runs `armis-cli uninstall <clients>`. This removes only those registrations and leaves the shared plugin directory and `.env` in place. When the selection names no client (for example `--only hook`), armis-cli is not called.
- **Profile blocks, `network.env`, credentials, CA files and Python.** A full uninstall, or one whose selection covers every client, removes the managed profile blocks, `~/.armis/network.env`, `~/.armis/credentials.env` (kept, and still loaded by the profile, with `ARMIS_KEEP_CREDENTIALS=1`) and the two CA files. A CA added to a keychain stays. A full uninstall also removes the private Python in `~/.armis/python`, if the script installed it. A partial uninstall keeps them, because the remaining clients need `ARMIS_TENANT_ID`, `ARMIS_REGION` and the sign-in method.
- **Also removed:**
  - the hooks in `ARMIS_HOOK_REPOS` (`hook init --remove`, run before the plugin directory is deleted; `ARMIS_HOOK_ENABLE` is not needed). A hook in a repository not listed, such as one a developer added with `armis-cli hook init`, stays. It then lets commits through with a warning; remove it with `armis-cli hook init --remove` in that repository;
  - the `armis-appsec` entry in `.jb-mcp.json` of the listed JetBrains projects;
  - the `.env.bak` files;
  - with `ARMIS_REMOVE_CLI=1`, as root, on a full uninstall: `ARMIS_INSTALL_DIR/armis-cli`.
- **The result is checked.** A client is reported as failed when armis-cli reports it as failed, when it is missing from armis-cli's report, or when its JSON config still has the `armis-appsec` entry.

The script never restores `*.armis-bak.*` files by itself, because that could undo changes the developer made later. To roll a file back by hand, copy the backup over the original, then restart the editor:

```bash
cp -p ~/.cursor/mcp.json.armis-bak.20260101-120000 ~/.cursor/mcp.json
```

## Troubleshooting

Find the row's Action text in this table. The log is at `ARMIS_LOG_DIR/enterprise-setup-<timestamp>.log`; add `--verbose` to see every command.

| Symptom | What to do |
|---|---|
| Exits 3 at once with `ERROR: ... Run with --help for usage.` | A setting is missing or invalid. Typical causes: `ARMIS_REGION is required: us1, eu1 or au1`; `ARMIS_MCP_VERSION is required with --non-interactive`; `ARMIS_CLI_VERSION ... is too old`; a credentials file with the wrong owner or mode. |
| A `network: <host>` row | See [what the host checks report](#proxy-and-tls-inspection). Run `armis-cli mcp doctor --network` as the user for a step-by-step report (proxy, DNS, TLS, certificate issuer). |
| `cannot continue without GitHub raw files ...` | Allow `raw.githubusercontent.com`, or set `ARMIS_INSTALLER_URL` (and `ARMIS_INSTALLER_SHA256`) to an internal copy of the installer. |
| `the PAC file answers '...'`, `could not be evaluated`, `could not download` or `unsupported PAC URL` | Set `ARMIS_PROXY` to the HTTP proxy to use, or `none`. |
| `the PAC file sends the setup hosts through different proxies` (warning) | The Armis API's proxy is used for every host. Set `ARMIS_PROXY` if another one should be used. |
| `macOS proxy auto-discovery (WPAD) is on, but no PAC file was found` | Neither DHCP nor `wpad.<domain>` served a PAC file, so the script connected directly. Set `ARMIS_PROXY` if the network needs a proxy. |
| `network check reported problems` on the `armis-cli` row | Run `armis-cli mcp doctor --network` as the user. |
| `could not write .../network.env` | armis-cli and the MCP server will not use the proxy. Check that the user owns `~/.armis`. |
| `could not download Python from ...` or `the Python download ... has SHA-256 ...` | Allow `github.com` and `release-assets.githubusercontent.com`, or set `ARMIS_PYTHON_URL` and `ARMIS_PYTHON_SHA256` to an internal copy. |
| `blocked: Python 3.11+ is missing` | With `ARMIS_INSTALL_PYTHON=0`, or after the private Python failed (see its `python` row). Install Python 3.11+ (`brew install python@3.12`, or the python.org installer), or set `ARMIS_INSTALL_PYTHON=auto`, then re-run. If Python is in an unusual place, add it to `ARMIS_EXTRA_PATH`. |
| `client credentials were rejected` | Check `ARMIS_CLIENT_ID`, `ARMIS_CLIENT_SECRET` and `ARMIS_REGION`. Run `armis-cli auth whoami` as the user. |
| `sign-in pending` | The user runs `armis-cli auth login`, or you re-run with `ARMIS_SSO_LOGIN=now` while they are logged in. |
| `no user account to configure` | Nobody was logged in. Re-run when a user is, or set `ARMIS_TARGET_USERS`. |
| `config at ... is not valid JSON` | The file was left untouched. Fix or remove it and re-run. |
| `armis-cli is not on <user>'s PATH`, or `... comes before ...` | The developer's shell runs no armis-cli, or another copy (often Homebrew's). Follow the row's advice. |
| `has an unterminated armis-cli managed block` | Fix the markers in that file by hand, then re-run. |
| `corporate-ca`: `the CA "..." is not trusted, and macOS asks the user to approve trusting it` or `could not trust the CA` | Run the script in a terminal on the Mac and approve the macOS prompt, or deploy the CA with an MDM certificate profile. |
| `armis-cli scan` in a terminal says `not authenticated` | Open a new terminal: the profile block loads `~/.armis/credentials.env`. With `ARMIS_CREDENTIALS_IN_ENV=0`, set the credentials yourself or run `armis-cli auth login`. |
| `commit-gate`: `nothing blocks a commit ...` | Expected with `ARMIS_AGENT_HOOKS=off`. Set `ARMIS_HOOK_ENABLE=1` and `ARMIS_HOOK_REPOS` to keep a gate. |
| The editor does not show the Armis tools | Restart the editor (the matrix says `restart <editor>` when it was running). For VS Code, open "MCP: List Servers". |
| An editor reports `UNABLE_TO_VERIFY_LEAF_SIGNATURE` or another certificate error after the proxy or the corporate CA changed | Editors read the proxy settings and the trusted CAs when they start, and keep them until they exit. Quit the editor completely and reopen it. Claude Desktop keeps running in the system tray (Windows) or menu bar (macOS) after its window closes: quit it from there, or end every `claude.exe` in Task Manager. |
| VS Code: `chat.mcp.enabled`, `chat.mcp.access` or `chat.agent.enabled` in an `mcp doctor` failure | A VS Code setting or a GitHub organization policy turns MCP or Agent mode off. The script only reports this and never edits settings. |
| `mcp doctor` failures | The full report is `ARMIS_LOG_DIR/doctor-<user>-<timestamp>.json`. Run `armis-cli mcp doctor` as the user. Use `--bundle` here, or `armis-cli mcp doctor --bundle`, to produce a support bundle. In an editor, call the `debug_config` tool. |
| `knowledge`: `Armis Knowledge rejected the client ID and secret (invalid_client_credentials)` | The API client is not enabled for Knowledge. Ask Armis to enable it. armis-appsec does not depend on it. |
| `appsec: commit blocked` | The hook found HIGH or CRITICAL findings in the staged changes. Fix them, or mark accepted ones with `armis:ignore`. |
| The sample scan fails | Check `armis-cli auth whoami` and the network. Set `ARMIS_SAMPLE_SCAN=0` to skip it. |
| `only the checksum was verified` | Install [cosign](https://docs.sigstore.dev/cosign/installation/) to also verify the release signature. This is advice and does not change the exit code, unless `ARMIS_REQUIRE_COSIGN=1`. |

A missing Python exits 1 on purpose: armis-cli itself installed correctly, so the run is partial rather than failed.

## Example output

A re-run on a machine where the CLI is already installed, with one malformed Junie config. The endpoint and paths are shortened, and the rows for other clients that are not installed are left out.

```text
[armis-setup] armis enterprise-setup 2.0.0
[armis-setup] Preflight
[armis-setup] macOS 26.7.1 on arm64
[armis-setup] proxy: none (direct connection)
[armis-setup] armis-cli
[armis-setup] armis-cli 1.30.0 already installed at ~/.local/bin/armis-cli
[armis-setup] [alice] auth (client-credentials)
[armis-setup] [alice] MCP server
[armis-setup] [alice] JetBrains
[armis-setup] [alice] verify
Endpoint  User       Component    Detected  Installed             Auth  Verified  Action needed
MBP-0042  (machine)  armis-cli    yes       ok                    -     ok        -
MBP-0042  alice      cursor       yes       ok                    ok    ok        -
MBP-0042  alice      vscode       yes       ok                    ok    ok        -
MBP-0042  alice      copilot      no        skip (not installed)  -     -         -
MBP-0042  alice      codex        yes       ok                    ok    ok        -
MBP-0042  alice      claude       yes       ok                    ok    ok        restart Claude Code
MBP-0042  alice      antigravity  no        skip (not installed)  -     -         -
MBP-0042  alice      junie        yes       fail                  ok    -         config at ~/.junie/mcp/mcp.json is not valid JSON; fix or remove it, then re-run
MBP-0042  alice      mcp-server   -         ok                    ok    ok        -
MBP-0042  alice      jetbrains    no        skip (not installed)  -     -         -
MBP-0042  alice      sample-scan  yes       ok                    ok    ok        -
ARMIS_STATUS=partial components=11 failing=1
```

The exit code of that run is 1. Fixing the Junie file and re-running turns the row green and the exit code to 0.

## Windows

`scripts/enterprise-setup.ps1` is the Windows version. It takes the same settings, runs the same stages, and writes the same matrix, JSON report and exit codes as the macOS script. This section covers only what is different.

### Before you start on Windows

- **Machines.**
  - Windows 10 1809 (build 17763) or later, or Windows 11, on x64. armis-cli is not released for Windows on Arm, so on ARM64 the script reports that it cannot install armis-cli (exit 2).
  - Windows PowerShell 5.1, which ships with Windows, or PowerShell 7.
  - 500 MB free on the volume that holds `ARMIS_INSTALL_DIR`.
  - Python 3.11 or later, or the script installs a private one (see [Python](#python)).
- **Git for Windows.** Claude Code starts the MCP server and runs the agent hooks with Git's `bash.exe`. When it is missing, the script installs the pinned Git for Windows release: for the whole PC as SYSTEM, otherwise for the developer only, without admin rights. `ARMIS_INSTALL_GIT=0` reports a `git-bash` warning (exit 1) instead. `ARMIS_GIT_URL` and `ARMIS_GIT_SHA256`, set together, point it at an internal copy of the installer (`Git-*-64-bit.exe`).
- **Network.** The same hosts as in [Network](#network). As SYSTEM, the script downloads armis-cli and the private Python itself (`github.com`, `raw.githubusercontent.com`, `release-assets.githubusercontent.com`). Everything else is reached by armis-cli and the MCP server, running as each developer.
- **Proxy.** The script reads the Windows proxy settings (Settings > Network & internet > Proxy) of the first user it configures who has a proxy set, so a signed-in account without one does not hide a developer's. When Group Policy makes proxy settings per machine (`ProxySettingsPerUser=0`), it reads the machine's settings instead. When no user has a proxy, it uses the machine-wide WinHTTP proxy (`netsh winhttp set proxy`). See [Proxy on Windows](#proxy-on-windows).
- **TLS inspection.** Deploy the inspecting CA to **Local Computer > Trusted Root Certification Authorities**, for example with an Intune trusted certificate profile for the device, or give it to the script in `ARMIS_CA_FILE`. armis-cli and the MCP server use the Windows certificate store. A CA deployed only to each user's store is enough for them, but not for the downloads the script makes as SYSTEM (see [TLS inspection on Windows](#tls-inspection-on-windows)).
- **Application control.** If WDAC or AppLocker enforce script rules, see [Application control](#application-control).

### Run it on Windows

By hand, as the developer, from PowerShell:

```powershell
# See what would change; writes nothing
$env:ARMIS_CLI_VERSION = '1.30.0'; $env:ARMIS_MCP_VERSION = '1.5.0'; $env:ARMIS_REGION = 'eu1'
powershell -NoProfile -ExecutionPolicy Bypass -File .\enterprise-setup.ps1 -DryRun

# Install
$env:ARMIS_CREDENTIALS_FILE = "$HOME\armis-setup\credentials"
powershell -NoProfile -ExecutionPolicy Bypass -File .\enterprise-setup.ps1
```

Run as a developer, armis-cli goes to `%LOCALAPPDATA%\armis-cli`, and logs go to `%LOCALAPPDATA%\Armis\Logs`. Only that account is configured. `-Help` shows every setting.

The flags are the ones in [Flags](#flags), written PowerShell's way: `-DryRun`, `-Uninstall`, `-NonInteractive`, `-Only a,b`, `-Skip a,b`, `-Report PATH`, `-Bundle`, `-Verbose`, `-Help`.

**From Intune**, the script runs as SYSTEM:

- It configures every user signed in to the PC, or the signed-in accounts among `ARMIS_TARGET_USERS`. A listed user who is not signed in is reported, because as SYSTEM the script can only act for a user who has a session. Run it while developers are signed in.
- Each step in a developer's profile runs as that developer, in their session.
- armis-cli goes to `%ProgramFiles%\armis-cli`, and logs and reports go to `%ProgramData%\Armis\Logs`.
- **Settings.** An Intune platform script takes no parameters, so edit the defaults in the configuration block of your copy. Every setting is `$c.NAME = Get-Setting 'NAME' '<default>'`. For example: `$c.ARMIS_REGION = Get-Setting 'ARMIS_REGION' 'eu1'`. Do not put the client secret there.
- **Add it as a platform script** (Devices > Scripts and remediations > Platform scripts):
  - Run this script using the logged on credentials: **No**, so it runs as SYSTEM.
  - Run script in 64-bit PowerShell host: **Yes**. The script restarts itself in 64-bit PowerShell if it is started in 32-bit.
  - Enforce script signature check: **Yes** only if you sign the script (see [Application control](#application-control)).
- Intune reports any exit code other than 0 as a failure. Read the JSON report for the reason. To run the script again later, for example after new developers sign in, use it as the remediation script of an Intune remediation.

### Proxy on Windows

The order is the one in [Proxy and TLS inspection](#proxy-and-tls-inspection), with the Windows proxy settings in place of the macOS ones:

- **A PAC file** (the "Use setup script" address) is evaluated by Windows' own proxy engine (WinHTTP) for each host in [Network](#network). The fallback rules are the same: the first `DIRECT` entry, or the first proxy that accepts a connection within 3 seconds.
- **A static proxy** ("Use a proxy server"): the `https=` entry of a per-protocol value, otherwise the `http=` entry or the single address. The bypass list becomes `NO_PROXY`. `*.corp` becomes `.corp`, and `<local>` and other wildcards are left out.
- **Automatically detect settings (WPAD)**: the PAC file from DHCP (option 252), then `http://wpad.<domain>/wpad.dat` for the DNS search domains, the primary DNS suffix and each adapter's suffix, with the same limits as on macOS.

- **`HTTP_PROXY` alone**, with no `HTTPS_PROXY`: the script warns and uses it for HTTPS too, since armis-cli and the MCP server would otherwise send HTTPS directly.

When the PAC file answers `DIRECT` for the hosts, for example `PROXY a:8080; DIRECT` with `a` down, the script runs armis-cli with `ARMIS_NO_SYSTEM_PROXY=1`. armis-cli reads the PAC file itself and takes only its first proxy. A developer running armis-cli by hand on such a network needs the same setting.

`proxy_source` in the report is `Windows proxy settings` for a static proxy, `machine WinHTTP proxy` for the `netsh winhttp` one and `HTTP_PROXY` for `HTTP_PROXY` alone. The proxy is saved in `%USERPROFILE%\.armis\network.env`, readable only by the developer, SYSTEM and Administrators. armis-cli and the MCP server use it only while it can be reached, as on macOS.

A proxy that asks for a Windows-domain sign-in (HTTP 407, NTLM or Negotiate) cannot be answered by armis-cli or the MCP server. Allow the hosts without proxy authentication, or run Px (`pip install px-proxy`) on the PC. Px signs in to the proxy with the developer's Windows login, for both NTLM and Kerberos. Then set `ARMIS_PROXY` to it, for example `ARMIS_PROXY=http://127.0.0.1:3128`.

### TLS inspection on Windows

As SYSTEM, the script trusts only the machine's root CAs. armis-cli and the MCP server run as each developer, so they also trust the CAs in that developer's own store. When SYSTEM does not trust a host's certificate, the script checks it again as each signed-in developer:

- **Every developer trusts it, and only their tools use the host** (the Armis API, `codeload.github.com`, `pypi.org`, `files.pythonhosted.org`, `s3.amazonaws.com`): the host passes.
- **Every developer trusts it, but the script downloads from the host as SYSTEM** (the GitHub hosts): `the TLS certificate for <host> is issued by "<CA>", which the signed-in users trust but this PC (SYSTEM) does not`. Deploy the CA to Local Computer, not only to users.
- **Nobody trusts it**: `... which this PC does not trust`, as on macOS. If only some developers trust it, the row names the others.

[Corporate root CA](#corporate-root-ca) works as on macOS, with the Windows certificate store in place of the Keychain:

- **`ARMIS_CA_FILE`** goes to **Local Computer > Trusted Root Certification Authorities** as SYSTEM or an administrator, which needs no confirmation. As a developer it goes to their own store, where Windows asks them to confirm, so a `-NonInteractive` run only reports it on the `corporate-ca` row.
- **Without it**, the corporate root is a root that Windows trusts, that a setup host chains to, and that is not in the public CA list (certifi).
- **The bundle** is `%USERPROFILE%\.armis\ca-bundle.pem` (certifi plus the corporate root), next to `corporate-ca.pem`. `PIP_CERT`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` and `NODE_EXTRA_CA_CERTS` are user environment variables, set only when they are not set already.

### Application control

When WDAC or AppLocker enforce script rules, PowerShell runs untrusted scripts in ConstrainedLanguage mode. The script cannot work in that mode. It stops at once with exit 3 and says so:

```text
[armis-setup] ERROR: PowerShell runs this script in ConstrainedLanguage mode, which application control (WDAC or AppLocker) imposes on scripts it does not trust. ...
```

To run it under application control:

- **Sign `enterprise-setup.ps1`** with a code-signing certificate your policy trusts, after you edit its settings. Then upload the signed file to Intune.
- **Or allow it by publisher or hash, not by path.** The script runs a copy of itself from `%ProgramData%\Armis\setup-<id>` for the steps it carries out as each developer. A path rule would not cover that copy.
- At start, the script also compiles a small C# helper. It uses the helper to run commands in each developer's session and to evaluate PAC files. If the policy blocks code compiled at run time, the script stops with exit 3 and names the cause. Allow it in the policy. Or set `ARMIS_PROXY`, or `none`, and run the script as each developer instead of as SYSTEM, which needs no helper.

### What is different on disk

- **No shell profile.** The script sets **user environment variables** instead:
  - `ARMIS_TENANT_ID`, `ARMIS_REGION`, and `ARMIS_DEFAULT_AUTH_METHOD` (sso).
  - `ARMIS_CLIENT_ID` and `ARMIS_CLIENT_SECRET` in `HKCU\Environment`, which only that developer, SYSTEM and Administrators can read, unless `ARMIS_CREDENTIALS_IN_ENV=0`. PowerShell, cmd and Git Bash started afterwards are signed in. `sso` and `ARMIS_CREDENTIALS_IN_ENV=0` remove them.
  - `PIP_CERT`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` and `NODE_EXTRA_CA_CERTS`, when a corporate root CA is known and they are not set already.
  - In the user's `PATH`: `%ProgramFiles%\armis-cli` at the end, when it is not on the machine `PATH`. The private Python at the front, when the script installed one, so that the Microsoft Store `python.exe` aliases do not take its place.
  - What it set is recorded in `HKCU\Software\Armis\EnterpriseSetup`, so uninstall removes only that.
  - Programs started afterwards see the new values; running editors need a restart. The proxy is never put there.
- **Client files.** As in [Supported clients](#supported-clients), with `%APPDATA%` in place of `~/Library/Application Support`:
  - VS Code: `%APPDATA%\Code\User\mcp.json`, and Insiders: `%APPDATA%\Code - Insiders\User\mcp.json`.
  - Zed: `%APPDATA%\Zed\settings.json`.
  - Claude Desktop: `%APPDATA%\Claude\claude_desktop_config.json`.
  - Roo Code, and Cline's hooks: under `%APPDATA%\Code\User\globalStorage`.
  - Every other client: the same path under `%USERPROFILE%`, such as `%USERPROFILE%\.cursor\mcp.json`.
- **Private Python:** `%USERPROFILE%\.armis\python`.
- **CA files:** `%USERPROFILE%\.armis\ca-bundle.pem` and `corporate-ca.pem`, only when a corporate root CA is known. The `ARMIS_CA_FILE` root goes to the Local Computer or the developer's certificate store.
- **Credentials file.** Instead of mode `0600`, the file must be owned by the account running the script, SYSTEM or Administrators, and be readable only by that account, SYSTEM and Administrators. For example, `C:\ProgramData\Armis\credentials`, created by an administrator:

  ```powershell
  icacls C:\ProgramData\Armis\credentials /setowner "*S-1-5-32-544"
  icacls C:\ProgramData\Armis\credentials /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F"
  ```

  A file that another account can read is refused: `... is readable by <account>; only the account running this script, SYSTEM and Administrators may read it`.
- **Uninstall** (`-Uninstall -NonInteractive`) also removes the user environment variables and `PATH` entries the script set (the credentials stay with `ARMIS_KEEP_CREDENTIALS=1`), and the two CA files. A CA added to a certificate store stays. `ARMIS_REMOVE_CLI=1`, as SYSTEM, deletes `%ProgramFiles%\armis-cli\armis-cli.exe`.

### Troubleshooting on Windows

| Symptom | What to do |
|---|---|
| `PowerShell runs this script in ConstrainedLanguage mode ...` (exit 3) | Application control does not trust the script. See [Application control](#application-control). |
| `Windows would not compile or load this script's native helper ...` (exit 3) | Application control blocks code compiled at run time. See [Application control](#application-control). |
| `<user> is not signed in; as SYSTEM only signed-in users can be configured` | Re-run while that user is signed in. |
| `only SYSTEM can configure another account` | Run as SYSTEM, or as that user. |
| `Git for Windows was not found for <user>` | Install Git for Windows. Claude Code needs it for the MCP server and the agent hooks. |
| `... which the signed-in users trust but this PC (SYSTEM) does not` | The CA is in the users' certificate stores only. Deploy it to Local Computer > Trusted Root Certification Authorities. |
| `Windows proxy auto-discovery (WPAD) is on, but no PAC file was found` | As on macOS: set `ARMIS_PROXY` if the network needs a proxy. |
| `armis-cli is not released for Windows on Arm (ARM64)` | Not supported. |
| `... comes before ... on <user>'s PATH` | Another armis-cli (often from Scoop or WinGet) comes first. Follow the row. |
| `could not set the user environment variables` | Check that the developer can write `HKCU\Environment`, then re-run. |
| `corporate-ca`: `the CA "..." is not trusted; Windows asks the user to confirm adding it ...` | Run the script as SYSTEM or an administrator, or in a terminal as the developer, or deploy the CA with an Intune trusted certificate profile. |

The other messages are the same as in [Troubleshooting](#troubleshooting).
