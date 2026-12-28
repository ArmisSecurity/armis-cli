# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

### Changed

### Deprecated

### Removed

### Fixed

### Security

---

## [1.31.0] - 2026-12-28

### Added

- `mcp doctor` reports whether Codex CLI runs the Armis agent hooks. Codex runs a user's hook only once the user approved its current definition; until then, or after an upgrade changed it, a pinned `Codex CLI hooks` info line says to approve it in Codex (`/hooks`). Hooks turned off in Codex, or written by an earlier version with a matcher Codex never matches, are a warning. (#411)

### Fixed

- The Codex CLI agent hook now runs before shell commands: it matched the tool name `shell`, but Codex calls every shell tool `Bash`, so an agent's `git commit` was never checked. Reinstalling replaces the old entry, and Codex asks the user to approve the changed hook. (#410)

---

## [1.30.0] - 2026-12-21

### Added

- The CLI reads the proxy from `~/.armis/network.env` when `HTTPS_PROXY` and `HTTP_PROXY` are not set, and only if the proxy can be reached; otherwise it connects as before, so a laptop away from the office network keeps working. `mcp doctor --network` names the file, or the unreachable proxy. With scanner plugin 1.5.0 or later, `mcp doctor --fix` saves a working system proxy in this file instead of the plugin's `.env`, so it no longer breaks the laptop off site. (PPSC-2209)
- `install` and `uninstall` support VS Code Insiders (`vscode-insiders`), which keeps its MCP config in `Code - Insiders/User/mcp.json`. It is registered when detected, and `mcp doctor` suggests `armis-cli install` for it. (PPSC-2209)
- `install --agent-hooks on|off` (or `ARMIS_AGENT_HOOKS`) turns the scan-before-commit/push/PR agent hooks on or off in Claude Code, Cursor, Codex CLI, Copilot CLI and Cline. Off removes only Armis entries; the choice is kept by `mcp update` and `mcp doctor --fix`. (PPSC-2209)
- `scripts/enterprise-setup.sh` 2.0.0: works out the proxy from `ARMIS_PROXY`, `HTTPS_PROXY` or the macOS settings (a PAC file is evaluated, also one found by WPAD auto-discovery, and the first proxy it lists that answers is used) and saves it in `~/.armis/network.env`; tests every host the tools need and names the problem (proxy sign-in, an untrusted TLS-inspection CA and its issuer, a block page, DNS, a firewall); configures every editor armis-cli supports; installs a private Python 3.12 without admin rights when a developer has none; passes `ARMIS_AGENT_HOOKS` through and warns when no commit gate is left; skips Knowledge in `eu1`. (PPSC-2209)
- `scan repo --include-sbom-files` warns when SBOM components could not be reliably checked for vulnerabilities, so their findings may be missing: no CPE or purl, an unsupported package type, an invalid CPE, a Linux package without a known distribution, or no version. The warning counts them by reason and names up to five. A second warning names components whose CPEs may not describe them: several products or conflicting versions (checked against every CPE), a CPE unrelated to the package (not checked), or a CPE at another version (checked at the component's version). The exit code is unchanged, and an older server sends nothing, so nothing is printed. (#389, #390)
- `scripts/enterprise-setup.ps1` 2.0.0, the Windows counterpart of `enterprise-setup.sh`, with the same settings, checks, JSON report and exit codes. A developer runs it without admin rights; run as SYSTEM from Intune, it configures every signed-in user. It takes the proxy from `ARMIS_PROXY`, `HTTPS_PROXY` or the Windows proxy settings (PAC files and WPAD evaluated by WinHTTP) and saves it in `%USERPROFILE%\.armis\network.env`, and it detects TLS-inspection CAs and writes a CA bundle for the tools. (#405)

### Changed

- A pinned plugin install (`ARMIS_MCP_VERSION` / `--plugin-version`) downloads from `codeload.github.com` without calling the GitHub API, so many machines behind one IP no longer hit its 60-requests-an-hour limit. A reached limit is now named in the error, with the reset time. (PPSC-2209)
- `scripts/enterprise-setup.sh` now requires `ARMIS_REGION` and, with `--non-interactive`, `ARMIS_MCP_VERSION` (unless `ARMIS_ALLOW_LATEST=1`), and armis-cli 1.30.0 or later. (PPSC-2209)
- `--region` and `ARMIS_REGION` are trimmed and lowercased and must be `us1`, `eu1` or `au1` for every command. Before, an unknown value such as `eu` or `EU1` silently used the US region. (#395)
- `docs/ENTERPRISE-DEPLOYMENT.md` is rewritten for enterprise setup 2.0.0 on macOS and Windows. (#406)

### Fixed

- EU tenants' MCP servers called the US API, so every scan failed with 401 and the per-IP lockout then blocked the office. `install` and `mcp update` now write `ARMIS_REGION`, `APPSEC_API_URL` and the installer's CA variables into the plugin, Claude Code cache and Knowledge `.env` files, also when the plugin is already current, and keep the file's other lines and credentials. The region comes from `--region` / `ARMIS_REGION`, else the token exchange, else an EU `ARMIS_API_URL`, so re-running `install` fixes an existing EU laptop. (#395)
- `mcp doctor` checks the host the MCP server calls, read from its `.env`, instead of the CLI's own host. A new "API endpoint" row names the host, the region check fails when the token's region doesn't match it, and the session check needs a session for that host. Before, it reported green on laptops whose MCP server called the wrong region. (#396)
- VS Code and VS Code Insiders start the MCP server for developers who sign in with SSO or have not added client credentials yet: install creates the empty `.env` the entry's `envFile` names, since VS Code refuses to start a server whose `envFile` is missing. Credentials given later are added to that file. (PPSC-2209)
- Zed gets the MCP server: `install` wrote it to `~/Library/Application Support/Zed/settings.json` on macOS and `~/.config/Zed/settings.json` on Linux, which Zed does not read. It now writes `~/.config/zed/settings.json` (Linux: `$XDG_CONFIG_HOME/zed`), and on Windows, where Zed was skipped, `%APPDATA%\Zed\settings.json`. (PPSC-2209)
- Claude Code no longer rebuilds the MCP server's Python environment the first time it starts it. `install` now marks the environment it built as complete, so the plugin keeps it instead of downloading the dependencies again, which failed behind a proxy set only in `~/.armis/network.env`. (PPSC-2209)
- A symlinked editor or agent config (for example one kept in a dotfiles repository) stays a symlink when install, hooks or uninstall rewrite it; the change goes to the file it points at. (PPSC-2209)
- A pre-commit hook from `hook init` no longer blocks every commit once the plugin or armis-cli it calls has been removed (for example by an uninstall that did not remove the hook): it warns and lets the commit through, or blocks with `APPSEC_HOOK_STRICT=1`. Run `hook init` again in a repository to get the new hook. (PPSC-2209)
- The direct-scan pre-commit hook (written by `hook init` when the plugin is not installed) now blocks only on findings. When the scan cannot run (no credentials, no network, a server error) it warns and lets the commit through, or blocks with `APPSEC_HOOK_STRICT=1`. Before, any scan error blocked the commit. (PPSC-2209)
- The agent commit-gate hooks written for Cursor, Codex CLI, Copilot CLI and Cline get a 120-second time limit instead of 10, because plugin v1.5.0's gate scans the staged changes itself when the agent has not. (PPSC-2209)
- `hook init` in a repository that already has the Armis pre-commit section now updates it (keeping the rest of the hook) instead of leaving it as it was, so a hook from an older armis-cli, or a switch to or from `--fail-open`, takes effect. (PPSC-2209)

---

## [1.29.0] - 2026-12-08

### Added

- `scan repo --project <name>` publishes the scan as a run of an Armis AppSec project. The project is created on first use as a CLI project (source `cli`) with no git integration, so any folder works, including a non-git codebase or a monorepo subfolder. Re-runs reuse the same project. Armis records the scan as a run of the project, filed under the checkout's branch, or the branch the CI variables name when the checkout is detached, and the CLI prints the run's id once the scan starts. When Armis records no run, the CLI says why: the tenant does not record CLI scans as runs yet, the project is archived or is not a CLI project, or it was deleted. A paused project still records the runs that name it. An Armis server that predates project runs records none, and the CLI prints a note saying so. CI runs publish automatically. On a developer machine publishing needs `--report`. Without `--project` a scan stays local-only, as before. (PPSC-1589)
- `--project` names are checked before anything is uploaded: 1-64 characters, letters, digits, `.`, `_`, `-` and `/`, starting and ending with a letter or digit, and not `null`, `nil`, `none` or `undefined`. An invalid name fails with the rule it broke and a valid example. It is never trimmed or renamed. (PPSC-1589)
- `--sync` (the default) waits for results and gates on `--fail-on`. `--async` returns once the scan is accepted and exits 0. With `--format json` it writes the scan ID and project, with the run's id, or why no run was recorded. (PPSC-1589)
- `armis-cli scan <path>` is a shorthand for `armis-cli scan repo <path>` and takes the same flags. (PPSC-1589)
- The GitHub Action has a `project` input. (PPSC-1589)
- A published scan that Armis records as a project run reads its findings from the run in AppSec, so the output, `--fail-on` and the Armis UI agree, except on findings the verifier graded low or medium exploitability: as on an unpublished scan, the output and `--fail-on` leave them out unless `--include-non-exploitable` is passed, and the UI counts them as open. The project's Armis scan filters, its own over the tenant's global filters, apply on the server: a finding they suppress is left out of the output and of `--fail-on`, `--show-suppressed` shows it with its filter, JSON marks it (`suppression_info.source` `tenant` or `project`), and the human summary counts them by filter. The root `.armisignore` and inline `armis:ignore` comments still apply on top. A server that keeps no findings history for CLI runs is read as before. A recorded run's findings hold what the findings history keeps: no columns or fix proposals, OWASP titles only from a server that names them, no `is_valid` (left out of the JSON and SARIF, as the history doesn't keep it), and text within its caps. A finding's category is its type's, so one the normalizer filed under `POLICY_VIOLATION` or `UNKNOWN` gets another SARIF `ruleId` than on an unpublished scan. (PPSC-2006)
- A recorded run never passes `--fail-on` on findings the CLI couldn't read: a failed run, a read that fails after retries or doesn't add up to the run's list and counts, and the legacy read's `409 project_run_findings` exit 2. A run whose findings are still not recorded at the scan timeout is read the legacy way once, which that 409 refuses on a server that keeps them in AppSec. When Armis kept only the 50,000 most severe of a run's findings and none matched `--fail-on`, the CLI exits 2 if a `--fail-on` level is at or below the least severe finding kept. (PPSC-2006)
- When Armis records a published scan's run as partial, because a scanner failed, the CLI warns `Armis recorded run s_… of project p_… as partial: opengrep failed, so the findings it would have reported are missing`, and the JSON results carry `"partial": {"failed_scanners": [...]}`, with the scanners Armis names. A partial run never passes `--fail-on`: when the findings read pass it, the command exits 2 (`the scan is partial: opengrep failed, so it is not reported as passing --fail-on`). A gate the findings read fail still exits with `--exit-code`, and `--fail-on ""` only warns. Its SARIF marks the run's execution as unsuccessful (`invocations[].executionSuccessful` `false`, with a notification that names the failed scanners), and the reusable workflow then fails the job without uploading the report, whose missing findings would close their code-scanning alerts. (PPSC-2006)
- `--debug` prints a recorded run's project scan filters, written as an `.armisignore`. (PPSC-2006)
- A project a published scan creates gets the scan filters the scanned folder's root `.armisignore` states, so the project and the file agree: its path patterns as path excludes, its `category:` and `cwe:` lines as suppressions, and its severity lines as a minimum severity (`severity:LOW` and `severity:INFO` are a minimum of Medium) and severities to suppress. CI, `--no-input`, runs without a terminal and Use defaults leave the file as it is. Without the file, or with one that states no filter, the project uses the tenant's filters. A file that states any filter sets every kind of filter on the project: a kind it doesn't state is set to none (no minimum severity, no path excludes, nothing suppressed), not left to the tenant's. Filters a project can't take fail the run before anything is created or uploaded: more than 200 path patterns, or a pattern longer than 256 characters, with more than 32 wildcards (`*`, `?`, `[`), with a control, format or line-separator character, or one Armis can't apply as a gitignore pattern, such as one that names no path (a lone `!`, `!/`, `/` or `//`) or ends in a backslash that escapes nothing. The setup's path excludes question refuses such a pattern and asks again. An Armis server that takes no filters on a new project creates it without them, with a warning. (PPSC-2006)
- When `--project` names a project that doesn't exist and the scan runs in a terminal (`--report`, not CI), the CLI asks first: Set up now, Use defaults or Cancel. Set up now asks, one question at a time, what the AppSec UI asks when it creates a CLI project: the minimum severity, path excludes, and findings to suppress by severity, scanner category and CWE, then the project's labels. Each filter question starts from the scanned folder's `.armisignore` (without one, the minimum severity starts at Medium), and its title notes that the answer also goes there; the labels are stored on the project only. A summary shows the settings sent to Armis and the exact changes to `.armisignore`. On Create, the project gets the answers, and `.armisignore` changes to state them: new filters appended in a marked block, filters taken out commented out in place with a marker, never deleted, and the rest of the file kept. This scan already applies them. Cancel, or Ctrl+C in a question, creates and uploads nothing and exits 130. (PPSC-2006)
- A published scan's `--format json` results carry `project` (`project_id`, `name`, `created`, `labels`, `trigger`, `recorded`, `run_id`, `reason`), as the `--async` record does, so a pipeline can link the run. An unpublished scan's JSON is unchanged. (PPSC-2006)
- `--branch <name>` files a published run under that branch instead of the detected one: for an exported tree, a folder that isn't a git checkout, or a CI whose variables the CLI doesn't know. It needs `--project`, and a name git would refuse as a branch fails before anything is uploaded, since Armis would refuse it. (PPSC-2006)
- `--project-label` labels a project the run creates: repeatable or comma-separated, at most 20, each of up to 64 letters, digits and `@ # . _ : / + -`, starting with a letter, a digit, `@` or `#`, as Armis takes them. A label Armis would refuse fails before anything is uploaded, and the setup's labels question asks again. An existing project keeps its labels, and the CLI warns when the ones passed differ. `--no-input`, or `ARMIS_NO_INPUT=1`, never asks. The GitHub Action has a `project-labels` input. (PPSC-2006)
- The reusable workflow has `project` and `project-labels` inputs, which it passes to the Action, so it can publish its scans. (PPSC-2006)
- `scan repo --include-sbom-files N` scans up to N CycloneDX/SPDX files kept in the repository for vulnerabilities, alongside the code, and warns (without changing the exit code) when some SBOM files were skipped (#370)

### Changed

- `armis-cli scan <path>` now scans the folder. It used to print help and exit 0 without scanning, which passed CI steps silently. `armis-cli scan` given flags but no path now fails instead of exiting 0. (PPSC-1589)
- CI detection now recognizes Azure Pipelines (`TF_BUILD`), AWS CodeBuild, TeamCity, Buildkite, Bamboo, Drone, Semaphore, AppVeyor, Bitrise and GoCD, and treats `CI` set to `false`, `0`, `no` or `off` as not CI. `AZURE_PIPELINES` no longer marks a CI run: no runner sets it, and Azure Pipelines is detected through `TF_BUILD`. (PPSC-1589)
- Spinners and the upload progress bar animate only when stderr is a terminal. Otherwise each step is printed once, as in CI, instead of filling a redirected log with redraws. (PPSC-1589)
- **`--fail-on` is a threshold.** A level now fails on itself and every level above it: `--fail-on HIGH` fails on HIGH and CRITICAL findings, where it used to fail on HIGH ones only and let CRITICAL ones pass. A list counts from its lowest level, so `HIGH,CRITICAL` and the default `CRITICAL` gate as before, and a gate can only get stricter. This applies to `scan repo`, `scan image`, `scan sbom`, `supply-chain check` (whose default `medium` now also fails on HIGH violations) and the GitHub Action. (PPSC-2006)
- A `--project` scan on a tenant without AppSec projects, whose projects lookup answers 404, no longer fails. It warns `--project <name>: AppSec projects are not enabled for this tenant, so this scan is not published. It still runs and gates as usual.`, then runs and gates unpublished. Its JSON, with `--sync` or `--async`, carries `project` with the name and trigger, `recorded` `false`, `reason` `disabled`, and no `project_id`. It used to fail before the upload, with exit code 1. A tenant ID no tenant has still fails, at the upload. (PPSC-2006)

### Fixed

- A scan that fails its `--fail-on` gate with stdout piped no longer warns `failed to flush stdout before exit: sync /dev/stdout: bad file descriptor` on macOS, where flushing a pipe fails that way. (PPSC-2006)
- `.armisignore` reads a CWE directive written as `cwe:CWE-79`, as the AppSec UI's generated `.armisignore` writes it, as well as `cwe:79`. It used to ignore such a line with a warning. (PPSC-2006)
- `auth login` in a CI job no longer starts a browser sign-in that waits until its code expires. With client credentials set (`ARMIS_CLIENT_ID`, `ARMIS_CLIENT_SECRET`), it checks them and exits 0; without them, it fails at once and says to set them. Given `--client-id` and `--client-secret` anywhere, it checks those credentials too, instead of opening the browser with `--client-id` as the sign-in's OAuth client. A pipeline needs no login step. (PPSC-2006)
- A scan Armis did not record as a run because it refused the branch name now says so, and that `--branch` names another, instead of printing the raw reason `invalid_branch`. (PPSC-2006)
- A scan Armis stops (`STOPPED`) ends the command at once, with an error that says so and the server's reason. It used to be polled until `--scan-timeout` (60 minutes by default), which held a CI job for that long. (PPSC-2006)
- The GitHub Action's `fail-on: ''` never fails, as documented. The Action used to leave an empty `fail-on` out, so the CLI gated on its default, CRITICAL. The input's default is now `CRITICAL`, so a workflow that doesn't set it gates as before. (PPSC-2006)
- The reusable workflow's `fail-on` input defaults to `CRITICAL`, as documented and as the Action's does. It defaulted to `''`, which never fails, so a workflow that doesn't set `fail-on` passed with CRITICAL findings; it now fails on them. `fail-on: ''` still never fails on findings. (PPSC-2006)
- The reusable workflow fails the job, whatever `fail-on` is, when the scan ends in an error (exit 1: authentication, a timeout, an API error), with incomplete results (exit 2) or cancelled, and then uploads nothing. Only the SARIF report of a scan that completed, passing `fail-on` or failing it, is uploaded to GitHub Code Scanning, kept as an artifact and posted as the PR comment. The workflow used to write an empty report in place of a missing one, which passed the job and, once uploaded, closed every open code-scanning alert; a report of incomplete results was uploaded too. A pull request from a fork, which gets no secrets, now fails the job too, instead of passing unscanned. To tell a failed gate from an error, the workflow runs the scan with `exit-code` 3. (PPSC-2006)
- A `429 Too Many Requests` from the Armis API, whose ingest endpoints are rate-limited per client IP, is retried after the wait its `Retry-After` asks for (5 seconds when it names none), kept between 1 and 60 seconds, up to 6 times. While it waits, the CLI warns `Armis is rate-limiting requests from this machine; retrying in 30s`. The command used to fail at once, with `Rate limit exceeded` and exit code 1. (PPSC-2006)
- Ctrl+C, or SIGTERM, while the CLI finds or creates the project `--project` names exits 130 with `Cancelled: nothing was uploaded.`, as a cancel at any other step does. It used to exit 1 with a `context canceled` error. (PPSC-2006)
- A first-time setup keeps the path excludes in the order you give them: a pattern the root `.armisignore` already has is commented out and appended in the setup's block when that order needs it, as `*.log, !important.log` over a file that has `!important.log` does, and a repeated pattern keeps its last place, as gitignore applies it. The setup used to keep the file's lines first, so `!important.log` came before `*.log` and stopped re-including the file, and a repeat kept its first place. (PPSC-2006)
- A first-time setup checks the change to `.armisignore` (its 1,000-line and 1 MB limits, a symlink, a file changed meanwhile) before it creates the project. A change it can't make used to be found after the project was created, leaving the project and the file apart. (PPSC-2006)
- A path exclude is refused, by the setup's question and before a non-interactive create, when Armis can't compile its `[...]`: an unclosed `[`, or an unknown `[:class:]`. The create used to fail with the API's 422, and the setup lost its answers. (PPSC-2006)
- A UTF-16 `.armisignore`, as Windows PowerShell 5.1 writes one with `>`, is ignored with a warning to save it as UTF-8, and a setup won't change it. It used to be read as lines full of NUL characters: a non-interactive publish failed, and a setup corrupted the file. (PPSC-2006)
- `.armisignore` lines, and their `-- reasons`, reach the terminal without control characters, so a line can't hold a terminal escape. (PPSC-2006)
- A create whose answer was lost after it took effect (a server error or a timeout, retried into a `409`) is this run's own when the project holds exactly the labels and filters it asked for: the CLI says it created the project, applies the setup's change to `.armisignore`, and no longer warns that the labels and filters were not applied. (PPSC-2006)
- Branch names with non-ASCII letters, which git and Armis take (`feature/über`), are taken by `--branch` and from the checkout or the CI variables. They used to be refused, or the run was filed under no branch. Spaces, format characters and variation selectors are still refused. (PPSC-2006)
- A tag's build is filed under no branch on CIs whose branch variable names the tag or another branch then: Travis CI, Buildkite, AppVeyor, Semaphore, Drone, Bitrise, CircleCI, Bitbucket and GitLab (`TRAVIS_TAG`, `BUILDKITE_TAG`, `APPVEYOR_REPO_TAG_NAME`, `SEMAPHORE_GIT_TAG_NAME`, `DRONE_TAG`, `BITRISE_GIT_TAG`, `CIRCLE_TAG`, `BITBUCKET_TAG`, `CI_COMMIT_TAG`). Such a run used to be filed under a branch named like the tag. (PPSC-2006)
- A completed scan whose results come back with no entry for it is no longer reported as clean. It exits 2 (results incomplete) with an explanation. The API does this when another scan of the same folder and files finishes at about the same time, as two CI jobs on one commit can, and `--fail-on` used to pass on zero findings. (PPSC-1589)
- A slow or failed status poll no longer fails a scan that the server completes. After a transient failure (a network error, a timeout, a server error or a 429), the CLI polls again; the fifth such failure in a row fails the command. (PPSC-1589)
- On a server error, the error message quotes at most 1 KiB of the response body instead of up to 1 MB. (PPSC-1589)
- `scan sbom` reports a finished scan as `completed`. Its status line was empty. (PPSC-1589)
- When the server fails after it has started a scan, for example because it could not dispatch the scan, the CLI reports that failure and the server's reason. It used to retry, and reported the retry's refusal instead: `409 Conflict … already in status INITIATED`. When the answer to the start request is lost, the CLI says the scan may still run. (PPSC-1589)
- When the server refuses to record a published scan as a run of its project (`invalid_project_scan`), the CLI shows the server's reason instead of its raw JSON answer. (PPSC-1589)
- Infrastructure-as-code findings (`INFRA_AS_CODE_MISCONFIGURATION`, `POLICY_VIOLATION`) now have type `MISCONFIG`, license findings (`LICENSE_COMPLIANCE`) type `LICENSE`, and `SECRET_EXPOSURE` findings type `SECRET`. They used to come out as `SCA`, because the CLI didn't know the categories Armis serves. The `.armisignore` directives `category:iac`, `category:license` and `category:secrets` now match them, and `category:sca` no longer does. A `category:` directive now names the finding's category, as the Armis scan filters' `category` directive does: `category:sca` matches a dependency vulnerability, with or without a CVE, and `category:sast` a finding a code scanner reported, a hard-coded credential included. It used to match the CLI's own type, so `category:sast` hid dependency CVEs and `category:secrets` a code scanner's credential, which the scan filters don't (a dependency vulnerability with a CVE is still typed `VULNERABILITY`). (PPSC-2006)

### Security

- `--debug` no longer prints the credentials of the presigned S3 URLs the results API returns (access key id, signature, session token). It also masks secrets in the API bodies and finding JSON it dumps, as the regular output does. (PPSC-1589)
- The GitHub Action writes its multi-line `results` output with a random delimiter. A line of scan output that read `EOF` used to end the value early, so the lines after it could set other outputs of the step. (PPSC-2006)

---

## [1.28.0] - 2026-11-19

### Added

- `scan repo`/`scan image`/`bom repo`/`bom image`: a BOM written while BOM tools failed on the server (`bom_summary.failed_tools`) now prints `BOM tools failed on the server: <tools>; <types> may be incomplete` after the BOM lines, instead of passing silently. The exit code does not change.
- `bom repo`/`bom image`: new commands build BOMs without a security scan and download them, which takes less time than `scan repo|image --bom`. The upload, file names and `.armis` default are those of `--bom`; there is no findings report and no `--fail-on`. BOM generation must be enabled for the tenant: without it, the server refuses the request (`bom_generation_disabled`) and the command exits 1, while `scan --bom` keeps running the scan and warning per type. The ingest request carries `scan_type: "bom"`.
- `bom repo`/`bom image`: new `--type` flag takes `sbom`, `aibom`, `cbom` or `all`, comma-separated or repeated; the default is `all`, the combined BOM. A refused pair with the default says `--type all (the default)`.
- `bom repo`/`bom image`: new `--format` and `--output` flags take the values of `--bom-format` and `--bom-output`. A missing `--output` path that ends in `.json` is refused before upload, with a hint to use `--output -` (for one type) or a directory.
- `bom repo`/`bom image`: exit codes are 0 when at least one BOM was written and none failed to download, 2 when no BOM was written or a built BOM could not be downloaded, 1 on errors and 130 on Ctrl+C.
- `bom repo`/`bom image`: a server without BOM-only scans, which rejects `scan_type` with a list of values that leaves out `bom`, exits 1 with `run: armis-cli scan repo|image <target> ... --bom <types> ...`, the matching `scan --bom` command, which runs a security scan as well. It names the target, the `--tenant-id`, `--region`, `--dev`, `--scan-timeout` and `--upload-timeout` flags typed, `--include-files`, `--include-tests` or `--pull`, the format and the output directory given, and single-quotes only values a shell would read differently, for sh, bash and zsh, or for PowerShell on Windows (cmd.exe is not supported). Credentials and values from the environment are left out of the line, so it uses those of the shell it is pasted into; a value with a control character is shown as a placeholder such as `<path>`. A `scan_type` refusal whose message names `bom` exits 1 with that message instead.
- `bom repo`: takes `--include-files` and `--include-tests`, and sends the git hints `scan repo` sends (`repo_name`, `git_sha`, `origin_sha` for a full upload of a checkout), so the BOMs name the repository and commit. `bom image`: takes `--pull` and `--tarball`, and sends `image_ref` as `scan image --bom` does.

### Fixed

- `scan repo`/`bom repo`: the `repo_name` git hint drops the query and fragment of an `http` or `https` origin URL, so a remote such as `https://github.com/org/repo.git?access_token=...` gives `org/repo`, not `org/repo.git?access_token=...`. Other remotes keep `?` and `#`, which git reads as part of their path.

### Security

- `scan repo`/`scan image`/`scan status`/`bom`: control characters, such as terminal escapes, are stripped from server text the CLI prints: an unknown scan status in the progress line, a failed scan's error, a scanner-skip reason, and every field of `scan status`. Line breaks, tabs, vertical tabs, form feeds and NEL in server text now become one space, so a multi-line error no longer runs its words together.
- `scan repo`/`scan image` `--bom-output` and `bom repo`/`bom image` `--output`: BOM files written into the directory are now written to a temp file and renamed over the old one, as in the default `.armis`, and a symlink or non-regular file at the BOM's file name is refused, so a link committed in a scanned repository cannot redirect the write. The directory itself is still used as given, a symlinked one included. File paths given in `--sbom-output`, `--vex-output` and `--bom-output -` are written in place as before.

---

## [1.27.0] - 2026-11-17

### Added

- `scan repo`/`scan image`: new `--bom` flag downloads the BOMs Armis builds during the scan, one file per type: `sbom`, `aibom`, `cbom`, or `all` (combined), comma-separated or repeated. Files go to `.armis/<artifact>-bom-<type>.json` (`.spdx.json` for SPDX). BOM generation must be enabled for the tenant. A type the server did not build only warns; a built BOM that cannot be downloaded exits 2 unless `--fail-on` triggers first. The types are sent in the ingest API's `bom_types` field. (#358)
- `scan repo`/`scan image`: new `--bom-format` flag selects the BOM format: `cyclonedx-1.7` (default), `cyclonedx-1.6`, `spdx-2.3`, `spdx-3.0.1`, or the aliases `cyclonedx` and `spdx`. A type with no such form, such as `cbom` with SPDX, is rejected before upload. The value is sent as typed in the ingest API's `bom_format` field. (#358)
- `scan repo`/`scan image`: new `--bom-output` flag sets the BOM directory (default `.armis`), or `-` to write one BOM to stdout; the findings report then goes to stderr unless `--output` is set. (#358)
- `scan image`: with `--bom`, the ingest request carries `image_ref`, the image name, or the first `RepoTags` entry of a `--tarball`'s `manifest.json`, so the BOMs name the image. (#358)
- `install --plugin-version <x.y.z|latest>` and `ARMIS_MCP_VERSION` pin the MCP server to one release. The pin is stored in the manifest, so `mcp update` and `mcp doctor --fix` keep it until `latest` clears it. An install already at the pinned version skips the download and rewrites unless `--force` is set, and `mcp doctor` warns when the plugin is outside its pin (#363)
- `install jetbrains --project <dir>` merges the MCP server into `<dir>/.jb-mcp.json`. A symlinked or non-regular `.jb-mcp.json` is refused (#363)
- `install` and `uninstall` take `-f/--format json` and write one JSON document to stdout (clients, plugin, knowledge, credentials); human output stays on stderr. JSON mode implies `--non-interactive` for `install` and `--force` for `uninstall`, so CI and MDM rollouts need no prompt (#365)
- `install --rotate-credentials` overwrites `ARMIS_CLIENT_ID` and `ARMIS_CLIENT_SECRET` from the environment in every `.env` the run manages. Other keys are kept, the write is atomic with mode 0600, and no `.env.bak` is left (#365)

### Changed

- `install` and `uninstall` now try every target and exit non-zero with one error naming each target, hook or plugin step that failed, instead of looking like success on a partial failure (#363, #365)
- Build with Go 1.27.4 (pinned in `go.mod`, CI, release and lint workflows). Go 1.27.0-1.27.3 offer ML-DSA signature schemes that a Palo Alto IPS rule (threat ID 58033) drops, which made the CLI hang at the TLS handshake behind those firewalls (#364)
- `mcp doctor --network` retries a failed handshake limited to TLS 1.2 and, if that works, reports that a middlebox is dropping the TLS 1.3 ClientHello (#364)
- Docs: the README, FEATURES and CHANGELOG now note that BOM files are written with mode 0600 on Linux and macOS only, and that Windows PowerShell 5.1 saves redirected `--bom-output -` output as UTF-16 (#367)

### Fixed

- `scan image <name>`: SBOM, VEX and BOM files are now named after the image, such as `.armis/app-1.2-sbom.json` for `ghcr.io/org/app:1.2`, not after a random temporary file, so a rerun replaces them. `--tarball` still names them after the tarball file. (#358)
- README and CI guide: the exit codes now match the CLI: `1` on an error, the `--exit-code` value (default `1`) on findings, `2` when results or a requested BOM cannot be downloaded, and `130` on Ctrl+C. (#358)

### Security

- `scan repo`/`scan image`: files written to the default `.armis` directory by `--sbom`, `--vex` and `--bom` are refused when `.armis` is not a plain directory, such as a symlink committed in the scanned repository, or when the file there is not a regular file. The directory is checked before upload, so no scan is created, and again at write time. Files there are written to a temp file and renamed over the old one, with mode 0600 on Linux and macOS. Paths given in `--sbom-output`, `--vex-output` and `--bom-output` are written in place. (#358)

---

## [1.26.0] - 2026-11-04

### Added

- `mcp doctor --network` reports the proxy in use and where it comes from, DNS, TCP connect, TLS handshake and the certificate issuer. When a proxy is in use it also tries a direct connection to show whether the proxy is the cause. No credentials are sent. The regular `mcp doctor` gains a "CLI network" row running the same check (#355)
- `ARMIS_NO_SYSTEM_PROXY` ignores OS proxy settings, and `ARMIS_TLS_HANDSHAKE_TIMEOUT` raises the 10s TLS handshake limit (capped at 5m) for slow inspecting proxies (#355)

### Changed

- Auth, device and IdP call errors now explain "TLS handshake timeout", "proxyconnect", untrusted certificate and client-certificate-required failures. Each message names the proxy and its source and gives the matching fix, such as installing the organization's root CA, `NO_PROXY`, or asking the network team for an exemption (#355)

### Security

- The supply-chain proxy no longer passes an unparseable package index through. A PyPI index that is not valid JSON, or has no `files` array, now returns 502 unless fail-open is set (#354)

---

## [1.25.2] - 2026-11-01

### Changed

- Build with Go 1.27 and bump `golang.org/x/net` to 0.62.0 and `golang.org/x/text` to 0.41.0 (#351, #350)
- Dependabot waits out a cooldown period before proposing dependency updates (#350)
- Bumped `anchore/sbom-action/download-syft` and `actions/upload-artifact` to 7.0.2 in CI workflows (#330, #340)

### Fixed

- `hook init` no longer trusts a relative plugin directory when installing the pre-commit hook. A relative path would resolve inside the repository being hooked, so the repository could supply the script the hook runs; the hook now falls back to the direct `armis-cli` scan instead (#352)
- `armis:ignore` directives in the hook installer and `install.sh` use the supported multi-CWE syntax and cover the CWEs the scanner reports (#352)
- Lockfile normalization for the supply-chain proxy reads the file through a single open handle, so the size check and the read always see the same file, and it rejects non-regular files and files that grow past the size limit while being read (#352)

---

## [1.25.1] - 2026-10-25

### Added

- `mcp doctor` compares the scanner plugin version to the latest release, flags known bugs for the installed version (the Windows tool-call hang before plugin v1.4.2), and reads the scanner's `server.log` for tool calls from real editor sessions that never finished or were slow (#346)
- `mcp doctor --deep` also calls the scanner's `scan_file` on a throwaway file to test the real scan path, and records the child processes (and, for Python servers on macOS and Linux, a thread dump) when a call stops answering (#346)
- `mcp doctor --watch` follows the scanner's `server.log`, prints each tool call, and reports calls that stay open longer than `--watch-stuck-after` along with the processes the server is waiting on (#346)

### Changed

- `install.ps1` and `install.sh` verify signatures with the cosign bundle file and abort the install if verification fails instead of falling back to a checksum-only check; a missing bundle still falls back. `install.ps1` matches the checksum by exact filename, renames a running `armis-cli.exe` aside so upgrades work while an editor-launched MCP server holds the binary, and throws instead of calling `exit` so a failure under `irm | iex` no longer closes the caller's shell. CI now tests `install.ps1` on Windows PowerShell 5.1 and 7 (#345)
- Bumped `github.com/mattn/go-runewidth` to 0.0.31 and `goreleaser/goreleaser-action` to 7.3.0 (#338, #342)

### Fixed

- `mcp doctor` no longer reports a server that hangs in a tool call as a "slow start" with antivirus advice: startup, `tools/list`, and the diagnostic tool call are timed and time-limited separately, and a hung or slow tool call gets its own diagnosis (#346)
- `mcp doctor` shows the scanner plugin's version instead of the MCP SDK's, says why a launch shared with another editor fails, and doesn't validate client credentials the server ignores under `ARMIS_DEFAULT_AUTH_METHOD=sso` (#346)
- `mcp doctor --deep` commits its probe file in the scratch repo so the scanner's `git diff HEAD` no longer fails with "bad revision 'HEAD'" and the changed-line scan path is exercised (#347)

---

## [1.25.0] - 2026-10-20

### Added

- `scan repo`, `scan image` and `scan sbom` accept `--min-severity` to hide findings below a severity from human, JSON and JUnit output. The filter is display-only: `--fail-on` still evaluates every finding, the summary reports how many were hidden, and a stderr warning appears when hidden findings still trip `--fail-on`. SARIF output always includes every finding and prints a stderr note, because dropping findings would make GitHub code scanning close their alerts as fixed. (#333)

### Fixed

- `scan repo`/`scan image`/`scan sbom`: downloaded SBOM and VEX files are now pretty-printed (2-space indent) instead of written as the backend's minified single-line JSON. Non-JSON payloads are written unchanged. (#343)

---

## [1.24.1] - 2026-10-07

### Changed

- `mcp install` now seeds the knowledge server's `.env` credentials from the scanner's `.env` (only when neither value is already set), since editors don't inherit shell exports, and prints a summary of servers, config paths, and verify steps. (#331)
- `mcp update` reports per-server status and exits non-zero only when re-registering a supported agent fails. Knowledge failures and unsupported editors in the manifest no longer fail every later update. (#331)
- `mcp doctor` falls back to the `armis-cli` login for credentials, checks knowledge API reachability with its own CA hint, and notes in compact output that a VS Code "registered" server may not be loaded. The support bundle now includes the scanner `server.log`, redacted. (#331)

### Fixed

- `mcp update` rebuilds the plugin venv at its final path after moving the old one to `.venv.old`, and restores it on failure or after an interrupted run. Errors are step-numbered with hints for Windows copy failures and TLS-inspection pip errors; failed copies of `pythonw.exe` and `venvwlauncher.exe` are ignored. (#331)
- Added `python3.14` to the interpreter candidates for the plugin venv. (#331)

---

## [1.24.0] - 2026-09-23

### Added

- `mcp doctor` now runs a full MCP session (initialize, tools/list, a diagnostic tool call) using each editor's own config entry, checks credentials against the API, and checks that the server's Python runtime can reach the Armis API through the local proxy and TLS setup. Every failing check prints a remediation.
- `mcp doctor` VS Code / Copilot checks: VS Code Insiders and VSCodium, profile and workspace configs, duplicate and stale entries, `chat.mcp.*` / `chat.agent.enabled` settings, Windows Group Policy (ChatMCP, ChatAgentMode), and the last error from VS Code's MCP server log.
- `mcp doctor` Windows diagnostics: a venv whose base Python was removed, antivirus or AppLocker blocking the interpreter, slow starts, and output on stdout that corrupts the MCP stream.
- `mcp doctor --fix`: re-registers editors, rebuilds a broken venv, and writes the system proxy to the server's `.env` when the doctor has verified it works.
- `mcp doctor --bundle` / `--bundle-path`: writes a support zip with the report, server stderr and logs, and VS Code's MCP log. Credential values are excluded and scrubbed. (#326)

### Changed

- `mcp doctor`'s default output is now compact: one line per component, and one line for all healthy editors, expanding only failing or warning checks with their hints. `--verbose` restores the full per-check listing. (#327)
- Writing credentials to the MCP server's `.env` (interactive `install`) now keeps other variables in the file, such as `HTTPS_PROXY` and `SSL_CERT_FILE`. (#326)

### Fixed

- `install` and `mcp doctor` parse VS Code's `mcp.json` / `settings.json` as JSONC. A file with comments, trailing commas, or a UTF-8 BOM was treated as empty, so `install` dropped the user's other MCP servers and `mcp doctor` reported the file as invalid. (#326)

---

## [1.23.0] - 2026-09-23

### Added

- `mcp doctor`: new subcommand diagnoses a broken or missing MCP setup by inspecting plugin files, credentials, editor registrations, Claude Code's plugin registry, and Codex's `config.toml`, optionally performing a live initialize handshake against each server. `install` now points users at it when credentials are configured or warnings occur. (#324)
- `mcp update`: new subcommand reads the install manifest to update the plugin and re-register it across all previously configured editors, without requiring the user to re-specify editor names. (#324)

---

## [1.22.2] - 2026-09-16

### Fixed

- CI action: SARIF finding locations reported relative to a scanned subdirectory now match GitHub's repo-root-relative PR diff paths by path suffix instead of exact string, so findings under a subdirectory scan are no longer silently dropped from PR annotations. (#321)
- CI action: skip the Coverage Comment and Security Scan comment-posting steps on fork PRs, where the read-only `GITHUB_TOKEN` caused them to 403 and fail otherwise-passing jobs. (#316)

---

## [1.22.1] - 2026-09-08

### Fixed

- `scan repo`/`scan image`: backend scanner-skip warnings (e.g. AI scan skipped for exceeding a file-count threshold) are now surfaced to users instead of being silently swallowed — artifact results are always fetched and the skip reason is shown both as a warning and in the scan summary. (#311)

---

## [1.22.0] - 2026-08-20

### Added

- `scan status [scan_id]`: new subcommand reporting the current state of an initiated scan via `GET /api/v1/ingest/status/`, covering every `ArtifactScanStatus` value (PENDING_UPLOAD, UPLOADED, INITIATED, IN_PROGRESS, COMPLETED, FAILED, STOPPED) with a state-specific hint line. Called without a `scan_id` it falls back to the most recent scan initiated locally for the current API URL + tenant pair — every `scan repo`/`scan image`/`scan sbom` now records its scan ID in `~/.armis/scan-history.json` (mode 0600, atomic writes, capped at 20 entries, scoped per tenant so one environment's history never leaks into another). `--format` is restricted to `human`/`json`. (#286)
- `scan repo`: automatically detects git context from the local checkout and sends `repo_name`, `git_sha`, and `origin_sha` with the upload so the backend can resolve an incremental-scan baseline. Detection is best-effort — no new required flags — and only runs for a full repository-root scan (not `--changed` or `--include-files` partial uploads). `git_sha` is sent only when the working tree is clean, so the uploaded archive faithfully matches the commit; `repo_name` comes from the `origin` remote URL, and `origin_sha` from the merge-base with the detected default branch. Any value that can't be determined (no `.git`, no `origin`, shallow clone, dirty tree) is omitted, and the upload proceeds unchanged. (PPSC-1215)
- `install`: Armis Knowledge can now be installed alongside the security scanner for every supported editor, not just Claude Code. The interactive wizard asks before you pick editors; non-interactive runs opt in with `--with-knowledge`. Knowledge registers the plugin's local stdio bridge, which exchanges `ARMIS_CLIENT_ID`/`ARMIS_CLIENT_SECRET` for a short-lived JWT and refreshes it itself — so there is no static token to keep fresh. Knowledge installs only for editors where the scanner registration succeeded, and a knowledge failure never fails the install. `uninstall` removes knowledge along with the scanner. The standalone `install knowledge` subcommand remains, including `--variant skills` for Claude-Code-only setups without Python. (PPSC-1224)

### Changed

- Documentation: the README now documents the `--sbom-format` flag (`cyclonedx`|`spdx`) on `scan repo`/`scan image`, including the SPDX default output path. The flag shipped in v1.21.0 but was only mentioned in the changelog. (#301)

### Removed

- `install`/`uninstall`: dropped support for Gemini CLI, which Google has deprecated in favor of Antigravity. This removes the `gemini` install target, its MCP registration in `~/.gemini/settings.json`, its native pre-tool-use hook (`gemini_pre_tool.py`), and its agent detector. Existing `~/.gemini/settings.json` entries are left untouched — remove them manually if you no longer use Gemini CLI. Note that Antigravity exposes no hook API, so it registers an MCP server only; users relying on Gemini CLI's pre-tool-use hook lose scan-on-edit enforcement for that agent. (#296)

### Fixed

- `install`/`uninstall`: corrected the MCP config paths for three editors that were being written to locations the editors never read, so registration silently reached no agent and — because detection keys on the same path — the editor went undetected even when installed. Continue now uses its inline `~/.continue/config.yaml` instead of a `mcpServers/` JSON directory it never creates; Cline moved to its standalone `~/.cline/data/settings/` (out of VS Code's `globalStorage`); and Roo Code is registered in VS Code's `globalStorage` rather than a `~/.roo-cline` home directory. (PPSC-1263)
- `install`/`uninstall`: Antigravity is now configured at `~/.gemini/config/mcp_config.json` instead of `~/.gemini/antigravity/mcp_config.json`, which current versions never create. Because agent detection and registration share one path, the stale location meant Antigravity went undetected and — when selected explicitly — the MCP server was written to a file no agent reads. The one config is shared by Antigravity 2.0, the CLI (`agy`), and the IDE, so a single registration covers all three. (#296)

### Security

- Supply chain: pinned every previously floating GitHub Action to a commit SHA — in the shipped composite `action.yml`, the documented CI examples, and the repo's own workflows — and moved `reusable-security-scan.yml` from the floating `@main` ref to the documented `@v1` policy (CWE-1357). The build-from-source path in `action.yml` now reads its Go toolchain from `go.mod` instead of a pinned 1.23 that no longer satisfied the module requirement, so `--build-from-source` no longer fails. (#300)

---

## [1.21.0] - 2026-08-12

### Added

- `scan repo`/`scan image`: new `--sbom-format` flag selects the generated SBOM serialization — `cyclonedx` (default) or `spdx` (SPDX 2.3 JSON). Requires `--sbom`; the value is sent to the ingest API's `sbom_format` field and the SPDX document is downloaded from the backend's `sbom_spdx_results` artifact (default path `.armis/<artifact>-sbom.spdx.json`). Omitting the flag preserves the existing CycloneDX behavior. (#285)

### Changed

- Documentation: the SSO Setup Guide (`docs/SSO-SETUP.md`) no longer lists the non-standard `groups` OIDC scope — requesting it causes Okta to reject the authorization with `invalid_scope`. Group membership arrives as an ID-token claim configured on the IdP, and the Okta note now clarifies that the claim must be set to emit "Always" rather than being gated on a scope. (#290)
- Documentation: the README now covers scanning pre-existing SBOM artifacts with `scan sbom`. (#291)
- Updated dependencies: `github.com/go-git/go-git/v5` to v5.19.2 (#292), `github.com/mattn/go-runewidth` to v0.0.27 (#287), and `tj-actions/changed-files` to v47.0.6 (#275).

### Fixed

- `supply-chain init`/wrap: a present-but-broken `.armis-supply-chain.yml` (YAML syntax error, invalid `min-age`, bad registry URL) silently fell back to the default 72h policy on the install-gating path, relaxing a stricter configured min-age without any warning — while `check`/`status` rejected the identical file outright. Wrap now hard-fails on a broken config (naming the file and the `ARMIS_SUPPLY_CHAIN=off` escape hatch); `init` and dry-run report it without failing. (#298)
- `auth setup`: the post-setup hint printed the IdP configuration slug as `ARMIS_TENANT_ID` instead of the actual tenant ID, so admins copying the suggested environment variables onto developer machines deployed a value that could not authenticate. The hint now prints the tenant ID detected from your Armis credentials across all setup paths (interactive create/update and `--config`). (#294)

---

## [1.20.0] - 2026-07-16

### Fixed

- `scan image`: on Windows, `docker save`/`podman save` could exit `0` while writing an empty tarball, because the CLI held its own handle open on the temp file for the entire export duration. The handle now closes immediately after the temp path is created, and export failures are caught by an explicit post-export empty-file check with an actionable error. (#281)

### Security

- Updated dependencies: `golang.org/x/net` and `golang.org/x/text` to their latest available versions as hygiene against CVE-2026-46600 and CVE-2026-56852, though neither advisory currently lists a fully patched release. (#280)

---

## [1.19.0] - 2026-07-15

### Added

- `install knowledge`/`uninstall knowledge`: install the Armis Knowledge plugin for Claude Code, driving the official `claude` CLI (marketplace add + install) instead of hand-writing registry JSON. Two variants via `--variant`: `skills` (default, no Python) and `mcp` (registers the MCP bridge, adds the agentic `/ask` command). Installing one variant automatically swaps out the other, since both register identical slash commands and cannot coexist. (#278)
- `scan sbom <path>`: uploads a pre-existing SBOM artifact (a single `.json`/`.xml` file, a directory of SBOMs, or a pre-built `.tar`/`.tar.gz`/`.tgz`) and downloads the OpenVEX document the backend generates from it. (#269)
- Documentation: an SSO Setup Guide for IT admins (`docs/SSO-SETUP.md`) covering the end-to-end workflow — registering `armis-cli` as an OIDC app in IdP, and deploying to developer machines via MDM. (#268)

### Changed

- `auth setup`: now auto-detects your tenant ID and region from your Armis credentials — the detected tenant seeds the interactive prompt, and the region routes the registration request to the correct regional host. On success the command prints the exact environment variables to deploy to developer machines. (#268)
- Updated dependencies: `github.com/schollz/progressbar/v3` to v3.19.1. (#264)

### Fixed

- `ARMIS_LOCAL_S3_ENDPOINT`: local development against mock S3 services (e.g. LocalStack) can now use plain HTTP, restricted to an explicit allowlist and only when the API URL itself is localhost or an RFC 1918 private address. (#267)
- CI: the Armis AppSec logo in scan-result PR comments no longer 404s. It was pinned to the ephemeral `refs/pull/N/merge` ref on `pull_request`-triggered runs, which `raw.githubusercontent.com` can't serve; the logo URL now points at `main`. (#270)

### Security

- `scan repo --changed`: fixed a scan-scope bypass where a changed file whose name contains control characters (newline, tab, etc.) could be silently omitted from the upload archive while other changed files were still scanned. Git change detection now uses NUL-delimited output (`-z`), so pathnames — including those with control characters that git would otherwise quote onto a single line — round-trip verbatim and resolve on disk like any other changed file. (#277)

---

## [1.18.0] - 2026-07-07

### Added

- `auth` commands for browser-based SSO: `auth login`/`auth logout`/`auth whoami` sign in via your organization's identity provider using the OAuth2 device flow; `ARMIS_DEFAULT_LOGIN_METHOD` can trigger the login sequence automatically. (#257)
- `auth setup`: a guided command for IT admins to register (or update) their tenant's identity-provider configuration for SSO. (#258)
- `supply-chain`: custom/private package registry support (npm, PyPI) with authentication and TLS trust. Configurable via `registries`, `registry-enforcement`, and `registry-ca-bundle` in `.armis-supply-chain.yaml`, plus the `ARMIS_REGISTRY_CA_BUNDLE` env var. Credentials are resolved from `.npmrc`/`PIP_INDEX_URL`/`UV_INDEX_URL`, upstream URLs are validated against SSRF (https-only, no embedded userinfo, no loopback/RFC1918/link-local), and a new `supply-chain registry` subcommand reports coverage. (#261)

### Changed

- Updated dependencies: `golang.org/x/term` to v0.44.0 (#223), `github.com/Masterminds/semver/v3` to v3.5.0 (#263), `golang.org/x/sys` to v0.46.0 (#224), `github.com/alecthomas/chroma/v2` to v2.27.0 (#234), `golang.org/x/net` to v0.55.0 (#259), `github.com/mattn/go-runewidth` to v0.0.24 (#208), and `actions/checkout` to v7 (#235).

### Fixed

- `supply-chain`: raised the yarn classic lockfile parser's buffer cap to match pip/gradle, so a `yarn.lock` line with a long resolved URL or integrity hash no longer hard-fails parsing. (#265)
- `supply-chain`: uninstall-family commands (`npm uninstall`, `pnpm remove`, `yarn remove`, etc.) now report accurate wording ("kept" instead of "installed") in the filter summary. (#260)

### Security

- CI: pinned every third-party GitHub Actions `uses:` reference to a commit SHA instead of a mutable tag, closing a supply-chain foothold where a moved tag could be repointed to malicious code in internet-reachable, PR-triggered workflows. (#262)

---

## [1.17.0] - 2026-06-30

### Added

- `supply-chain init`: PowerShell profile injection is now supported. On machines where PowerShell (`pwsh`) is detected, `init` writes wrapper functions into the `CurrentUserAllHosts` profile (`~/.config/powershell/profile.ps1` on Unix/macOS, `Documents\PowerShell\profile.ps1` for pwsh on Windows, or `Documents\WindowsPowerShell\profile.ps1` for Windows PowerShell 5.1). Package managers with dotted names (e.g. `pip3.12`) are skipped in the PowerShell profile — PowerShell function names may not contain dots — and a muted note explains the skip, listing any non-dotted alternatives that are still wrapped. (#255)
- `supply-chain`: a wrapped install that fails right after the age filter now names the likely culprit instead of a generic note. The proxy is graph-blind — when it withholds a brand-new release and repoints `latest` to an older version, that older version may no longer satisfy a dependent's range, and npm/pnpm/bun/yarn then reject the install. On the npm family a deterministic post-install, one-hop constraint check reports exactly which dependency became unsatisfiable and which package required it (e.g. `scheduler has no version older than the 3-day policy that satisfies ^0.24.0 (required by react-dom)`). The check reads dependency ranges npm already embeds in the metadata the proxy fetched — it is one hop, advisory, and recover-guarded so it can never affect the finished install; multi-hop chains and full resolution are out of scope. pip/uv get the blocked-package name plus a pointer to `uv tree`/`pipdeptree` (PyPI's Simple API carries no dependency ranges). The failure note leads with the protection rationale and lays out remediation surgical-first (allow one package → team exception → relax window), deliberately omitting the global kill switch so a frustrated developer isn't nudged to the blunt instrument. (#246)
- `supply-chain`: a machine-readable compliance report for audit trails ("prove no young package entered this build"). Set `ARMIS_SUPPLY_CHAIN_REPORT=<path>` for a wrapped install (`-` writes to stderr), or pass `--report <path>` to `supply-chain check`. The JSON carries the effective policy, the enforcement mode (`proxy`/`pre-install`/`check`), and the `checked`/`blocked`/`resolved`/`warned_through`/`conflicts` sets plus `install_status`, so CI can gate with `jq`. A wrap report uses an env var, not a flag, because the wrapped command forwards every flag verbatim to the underlying package manager. (#246)
- `supply-chain`: an opt-in `transitive-policy: warn` config key (and `ARMIS_SUPPLY_CHAIN_TRANSITIVE=warn` env override for the wrap path) that lets a young **transitive** dependency through with a warning instead of failing the build, while still hard-blocking young **direct** dependencies. The default stays `block` — no posture change without opt-in. Direct vs. transitive is determined by reading the root `package.json` (npm family only); if the direct set can't be determined the proxy fails safe and treats every package as direct (blocks). Each warned-through package is printed and marked in the compliance report so security teams can audit exactly which freshly-published packages entered the build. Residual risk and scope are documented in `docs/FEATURES.md`. (#246)
- `agent-detection`: CLI ergonomics improvements for more intuitive detection workflow and output. (#253)

### Changed

- Command help is no longer cluttered with scan-only flags. The output flags `--format`, `--no-progress`, `--fail-on`, `--exit-code`, and `--page-limit` were registered as root persistent flags, so they appeared in the `--help` of every command — including non-scan commands like `hook`, `supply-chain`, `install`, and `agent-detection`, where they have no effect. They are now scoped to the `scan` command subtree where they belong. `supply-chain check`, a sibling of `scan` that does use `--format`/`--fail-on`/`--exit-code`, re-registers exactly those three locally (mirroring its existing `--output` handling), so its behavior is unchanged. (#250)
- Upload now uses a presigned S3 URL flow: the CLI requests a presigned URL from the API, uploads the archive directly to S3, then notifies the API to begin scanning. This improves reliability and reduces upload latency for large repositories. (#225)
- Documentation updated to cover `.armisignore` path patterns and suppression directives in depth. (#248)

### Fixed

- `hook init` no longer refuses to install a pre-commit hook when the Armis MCP plugin is absent. It previously hard-errored with "Armis MCP server not installed — run 'armis-cli install' first", even though the hook installer already falls back to a direct `armis-cli scan repo . --changed=staged --no-progress --fail-on HIGH` hook when the plugin's own pre-commit script is missing. The redundant gate is removed, so `hook init` installs the direct-scan hook and prints a one-line advisory ("Armis MCP plugin not found; installing direct-scan hook…") instead of blocking. (#250)
- `supply-chain check`: polished check gate behavior, uninit cleanup, and npmrc handling edge cases. (#254)
- `install`: pip now uses `--prefer-binary` when creating the virtual environment to avoid source-building the `cryptography` package behind a TLS-inspecting proxy (e.g. Zscaler), which previously caused `rustup` to fail when downloading its toolchain through the proxy certificate. (#252)
- `install`/`uninstall`: hardened lifecycle handling for more reliable installation and removal. (#251)

---

## [1.16.0] - 2026-06-25

### Added

- Shell completion now suggests values for enumerated flags: `--format`, `--fail-on`, `--color`, `--theme`, and `--group-by` offer their accepted values (with descriptions in zsh/fish) instead of falling back to file-path completion. The candidate lists reuse the same slices the flag validators read, so completions cannot drift from what is actually accepted. The README documents the per-shell setup for `armis-cli completion <shell>` (bash/zsh/fish/PowerShell). (#245)

### Changed

- Update notification now links to the release notes for the available version, so breaking changes can be reviewed before upgrading. (#243)
- Documentation now covers previously-undocumented surface area: the `--changed` flag (all three modes, with a CI-INTEGRATION cross-link), the `.armisignore` file, and the `agent-detection`, `hook init`, and `completion` commands. CI setup examples use the correct binary name (`armis-cli`) and explain `.armisignore` instead of a stale `--exclude` snippet, and the SBOM/VEX examples drop `--tenant-id` (JWT auto-extracts it). (#242)
- Contributor first-run experience is cleaner: `make test` no longer reports 8 phantom failures (the upload spinner's ANSI frames and the `[y/N]` confirm prompt were corrupting gotestsum's JSON parser), a new `make lint-clean` target clears the golangci-lint cache that bleeds across sibling worktrees, and the README Go-version badge matches `go.mod` (1.25+). (#244)

### Deprecated

- Legacy Basic auth `--token` / `-t` (env: `ARMIS_API_TOKEN`) now emits a runtime deprecation warning and is hidden from `--help`; use JWT auth (`--client-id` / `--client-secret`, env: `ARMIS_CLIENT_ID` / `ARMIS_CLIENT_SECRET`) instead. The flag still functions — auth behavior is unchanged. (#243)

### Fixed

- `auth`/`scan`: the CLI now honors the operating system's proxy configuration instead of only the `HTTP_PROXY`/`HTTPS_PROXY` environment variables. On Windows this resolves the WinINET settings — including a PAC script referenced by `AutoConfigURL` (e.g. Zscaler) — that browsers and PowerShell already use. Previously the binary attempted a direct connection that a corporate proxy silently dropped, so authentication failed on the first request with an opaque `Post "https://…/api/v1/auth/token": EOF` even though the same machine could reach the endpoint in a browser. macOS and Linux behavior is unchanged (the release binaries are built with `CGO_ENABLED=0` and continue to read proxy settings from the environment). The `EOF` failure also now carries actionable guidance pointing at the proxy/`HTTPS_PROXY`, and `--debug` logs transport-level errors (DNS/connect/TLS/EOF), not just non-2xx HTTP responses. (#247)
- `scan`: invalid flags now fail fast as flag errors instead of hiding behind an auth failure. `--fail-on`, `--pull`, and SBOM/VEX flag misuse are validated and normalized *before* authentication and any network call, so a typo no longer surfaces as an opaque auth error (or silently defaults once auth succeeds). `scan repo` also accepts zero arguments again (path defaults to `.`), and `--pull` validation is skipped when `--tarball` is set, matching the flag's documented "ignored with `--tarball`" contract. (#240)
- `scan`/`auth`: error messages now follow a problem → cause → fix structure. Auth failures list the `--client-id`/`--client-secret` flags alongside the env vars; unknown-flag errors append a `Run <cmd> --help` hint; `scan image` checks for a missing container runtime *before* authenticating and points to the `--tarball` escape hatch (with Docker/Podman install URLs); and the agent-detection output suggests `armis-cli install` when an agent is missing MCP configuration. (#238)

### Security

---

## [1.15.0] - 2026-06-23

### Changed

- First-run onboarding now reaches a working command faster. The README leads with a "Try it without credentials" Quick Start that runs `supply-chain check` against public registries with no Armis account, and the Quick Start section now precedes the release-verification material (the SLSA/cosign/SBOM steps are collapsed into an expandable block) so an install-to-scan reader is no longer interrupted by 96 lines of signature verification. The credential-setup steps now link to where the VIPR client credentials live, and the auth `401` error message points to the same place ("get credentials from the VIPR external API screen in the Armis Platform") instead of saying only "invalid credentials". The README "General Flags" table and environment-variable table now document the previously-missing `--color`, `--theme`, `--no-update-check`, and `--dev` flags and the `ARMIS_THEME` / `ARMIS_NO_UPDATE_CHECK` variables. (#236)
- `auth`: the Armis cloud region is now auto-detected from your credentials, so non-US customers no longer need to pass `--region` on every scan. The token exchange already discovers the region server-side and returns it in the JWT (with a response-body fallback for older tokens); the CLI now reads that region and routes the region-pinned data plane (upload, status polling, results) to the matching host automatically. Explicit configuration still wins — `ARMIS_API_URL`, `--dev`, and `--region`/`ARMIS_REGION` are honored ahead of the discovered region, and legacy Basic auth or tokens without a region claim fall back to the primary host. (PPSC-1018)

### Fixed

- `scan`: the `--include-non-exploitable` filter now correctly hides low/medium exploitability findings. The backend's exploitability label schema changed from a boolean (`Exploitable: true/false`) to a graded one (`Exploitability Level: low/medium/high`), which left the old filter matching nothing — the flag was effectively a no-op. Findings graded low or medium are now hidden by default, while high-exploitability and ungraded findings (SCA, container CVEs, false positives) are always shown. Pass `--include-non-exploitable` to restore the previous behavior of showing every finding (PPSC-1015)

---

## [1.14.0] - 2026-06-21

### Added

- `supply-chain status` now leads with a one-line protection verdict answering the only question the command exists to answer — "is protection on right now?". The headline is computed from the same gate the wrapper uses: `ARMIS_SUPPLY_CHAIN=off` reads as **Disabled**, no installed wrappers reads as **Not active** (with the `init` command to fix it), and otherwise **Protected** with a count and the wrapped commands named (green ✓ when protected, ⚠ otherwise). Ecosystem detection now walks upward to find lockfiles the way enforcement does, so running `status` from a project subdirectory no longer reports `(none detected)` when a parent-directory lockfile would in fact be enforced; the empty-lockfile state now explains its scope rather than reading as "nothing is protected". Each active shell also reports which package managers it actually wraps (`wraps: npm, pip, …`), with the dozen `pip3.x` variants collapsed to `pip (+N variants)` in the human view. `--json` gains a `verdict` object (`{state, headline, wrapped_count}`) and per-shell `wraps` arrays so CI can gate with `jq -e '.verdict.state == "protected"'`. (#231)
- `supply-chain check` now accepts `-o`/`--output` to write results to a file, reusing the same pipeline as `scan repo`/`scan image` with extension-based format auto-detection (`.json`, `.sarif`, `.xml`). As a sibling of `scan` in the command tree, `supply-chain check` did not inherit `scan`'s persistent `--output` flag, so the flag is now registered locally on the subcommand. (#229)

### Fixed

- `auth`: region-pinned uploads now reach the correct data plane. The data plane (`/api/v1/ingest/*`) is physically region-pinned, but only the token exchange was region-aware — a region-scoped JWT was being presented to the primary host on upload and rejected with a 401 (the `eu1` upload bug). A new explicit region→host allowlist feeds the upload endpoint so it matches the JWT's region; this also replaces the old string-interpolated host in `install/validate.go`, which produced the wrong `eu1` URL format and built a host from unvalidated input (CWE-918). (#228)
- PR scan comments: the alert count in the PR comment now matches the inline Code Scanning annotations. Findings are filtered against the PR diff so a finding outside the changed lines is no longer counted in the comment summary while being absent from the inline annotations. Diff parsing also skips `\ No newline at end of file` sentinel lines to prevent line-number misalignment, uses a null-prototype map to avoid prototype pollution from adversarial filenames, and passes findings through unfiltered for files whose patch is missing (large or binary diffs) to avoid silent under-reporting. (#221)
- `supply-chain`: the filter summary for PyPI installs no longer mislabels withheld stable releases as prereleases. A PyPI package filename (e.g. `filelock-3.29.2.tar.gz`) was being split on the first `-` and read as a prerelease, which printed the misleading `withheld N prereleases; a default install was unaffected` line for stable versions the proxy actually downgraded. Classification now runs on a normalized version (semver/PEP 440 parsed from the filename) and recognizes dash-less PEP 440 markers (`1.0.0rc1`, `1.0.0b2`, `1.0.0.dev1`); the SemVer `-` branch now requires a numeric dotted core so hyphenated project names like `4ti2-1.0.tar.gz` are not misread. The per-line summary now leads with the installed safe version and its age, with the skipped version as a trailing clause, and omits a false age for undatable files. (#222)

### Security

---

## [1.13.0] - 2026-06-16

### Added

- `supply-chain`: `uvx` (uv's on-demand tool runner) is now wrapped alongside `uv`, the PyPI analogue of how `npx` is paired with `npm`. `uvx <tool>` fetches a tool from PyPI and runs it — exactly the supply-chain vector the proxy guards — so wherever `uv` is enforced, `uvx` is too. It shares uv's resolver and config, so it routes through the same transparent PyPI proxy (`UV_INDEX_URL`) and inherits uv's `ecosystems`-scope decision. Enforcement applies to tools `uvx` fetches from the registry; a tool already in the uv tool cache runs without a registry round-trip and is not re-checked. Re-run `armis-cli supply-chain init` to wrap `uvx` on machines where it is installed. (#219)
  > **Action required:** Re-run `armis-cli supply-chain init` to wrap `uvx` on machines where it is installed.
- `supply-chain check` now warns when the audited lockfile references a loopback registry (`127.0.0.1`, `localhost`, `[::1]`). The wrap's residue sweep can only remove the proxy origin of the run that just finished — a wrapper killed mid-install leaves a stale port behind, and versions before the sweep existed left residue routinely — so this gives CI a way to catch a corrupted lockfile before it breaks builds that resolve outside the wrapper. The warning is advisory: a deliberate local registry (e.g. Verdaccio) also matches. (#226)

### Fixed

- `supply-chain`: wrapped `uv` commands that write `uv.lock` (`uv sync`, `uv lock`, `uv add`, `uv run`, …) no longer corrupt the lockfile. uv records the configured index URL as each package's `source.registry` in `uv.lock`, and an index differing from the recorded one triggers a full re-lock — so routing these commands through the transparent proxy stamped the ephemeral `http://127.0.0.1:<port>/simple/` proxy address into every package entry, breaking any subsequent sync outside the wrapper (Docker builds, CI, teammates). Lockfile-writing `uv` invocations now use the same pre-install lockfile audit as poetry/pipenv/pdm: `uv.lock` is checked for too-young packages and the build is blocked before it runs, while uv itself resolves against the real index so the lockfile stays pristine. `uv pip …` and `uv tool …` (which never touch `uv.lock`) and `uvx` keep the transparent proxy. A lockfile already corrupted by an earlier version can be repaired by re-running `uv lock` outside the wrapper (or with `ARMIS_SUPPLY_CHAIN=off`). (#226)
  > **Action required:** A `uv.lock` corrupted by an earlier version is repaired by re-running `uv lock` outside the wrapper (or with `ARMIS_SUPPLY_CHAIN=off`).
- `supply-chain`: a wrapped `bun update` no longer leaves the ephemeral proxy address in `bun.lock`. bun records the full tarball URL it fetched from when re-resolving, so the proxy's `http://127.0.0.1:<port>/…` origin was persisted into the lockfile (verified on bun 1.3; `bun add`/`bun install` are unaffected — they record registry-relative entries). After every proxied run the wrapper now sweeps the project's lockfiles and rewrites any occurrence of the proxy origin back to the real upstream registry; the rewrite is atomic and produces exactly the URLs an unwrapped run would have recorded (the proxy forwards tarball paths to the upstream 1:1). The sweep also covers `package-lock.json`, `yarn.lock`, and `pnpm-lock.yaml` defensively — current npm/yarn/pnpm record upstream URLs (verified on npm 10, yarn 1.22, pnpm 10), but older releases recorded the configured registry. A legacy binary `bun.lockb` cannot be rewritten in place; if proxy residue is detected there, a warning explains how to repair (`ARMIS_SUPPLY_CHAIN=off bun install --save-text-lockfile`). (#226)
  > **Action required:** A legacy binary `bun.lockb` with proxy residue is repaired with `ARMIS_SUPPLY_CHAIN=off bun install --save-text-lockfile`.
- `supply-chain`: a wrapped `uv tool install` no longer breaks subsequent `uv tool upgrade` runs. uv records the index it was invoked with as `index-url` in the tool's `uv-receipt.toml`, so upgrades would target the dead ephemeral proxy address; the post-run sweep now restores `https://pypi.org/simple/` in tool receipts. Receipts already poisoned by an earlier version can be repaired by re-running `uv tool install <tool> --force` through the wrapper, or editing the receipt's `index-url` by hand. (#226)
  > **Action required:** A poisoned `uv-receipt.toml` is repaired by re-running `uv tool install <tool> --force` through the wrapper, or editing the receipt's `index-url` by hand.
- `supply-chain`: a wrapped `uv pip compile --emit-index-url -o FILE` no longer writes the ephemeral proxy URL as the `--index-url` of the generated requirements file; the post-run sweep restores `https://pypi.org/simple/` in the output file. Output redirected to stdout by the shell happens outside the wrapper and cannot be intercepted — the new `supply-chain check` loopback warning covers that case. (#226)
- `supply-chain`: wrapped Yarn Berry (2+) installs no longer fail with `YN0081: Unsafe http requests must be explicitly whitelisted`. Berry honors the wrap's registry override but refuses plain-http registries — and the filtering proxy is necessarily plain http on loopback — so every wrapped Berry install errored out with no mention of the wrapper. The wrap now sets `YARN_UNSAFE_HTTP_WHITELIST=127.0.0.1` alongside the registry override (Yarn classic ignores the variable). Verified on Berry 4.16: wrapped installs are filtered by the age policy and Berry's registry-agnostic `yarn.lock` stays clean. (#226)
- `supply-chain`: the residue sweep also covers `npm-shrinkwrap.json` (package-lock.json's publishable twin), and rewrites symlinked lockfiles through to their target instead of replacing the link with a regular file. (#226)

### Security

---

## [1.12.0] - 2026-06-10

### Added

- Release pipeline now maintains floating major (`v1`) and minor (`v1.12`) version tags, so the GitHub Action can be consumed via `uses: ArmisSecurity/armis-cli@v1` and receive non-breaking updates automatically (#213)
- Documented the one-time GitHub Marketplace publishing steps for the Armis CLI Action in `docs/DISTRIBUTION-SETUP.md` (#213)

### Changed

- CI/CD documentation and example workflows now recommend pinning the GitHub Action to `@v1` instead of `@main` (#213)
- Marketplace sample workflow now references the repository's own `ArmisSecurity/armis-cli@v1` action with structured inputs (#213)

### Deprecated

- The local composite action at `.github/actions/armis-cli-action/` is deprecated in favor of the top-level `action.yml` (`ArmisSecurity/armis-cli@v1`) (#213)

---

## [1.11.1] - 2026-06-08

### Fixed

- `supply-chain init`: the injected shell wrappers no longer break after an `armis-cli` upgrade. The wrapper now references `armis-cli` by bare name (resolved from `PATH` on every call) when it is on `PATH`, falling back to the stable symlink path otherwise — previously it embedded the fully symlink-resolved binary path, which on Homebrew was the version-pinned Cellar directory (e.g. `…/Cellar/armis-cli/1.11.0/…`). After `brew upgrade armis-cli` deleted that directory, every wrapped package manager (npm, pnpm, bun, pip, uv, poetry, npx) failed to run in new shells. The wrappers are also now fail-closed: if `armis-cli` cannot be found at invocation time, the wrapper prints a loud warning to stderr that enforcement has lapsed and runs the real package manager un-wrapped, so installs never silently break. The fish guard now uses fish-native `command -q` (POSIX `command -v` errored under fish and silently disabled enforcement), and the guard adds an executable-path check so an absolute fallback path is detected reliably across shells. Wrappers injected before this fix must be refreshed by re-running `armis-cli supply-chain init` once. (#216)
  > **Action required:** Re-run `armis-cli supply-chain init` once to refresh shell wrappers injected before v1.11.1.

---

## [1.11.0] - 2026-06-08

### Added

- `supply-chain` command for enforcing package release-age policies, defending against supply-chain attacks (typosquatting, compromised maintainers, dependency confusion) by flagging or blocking packages published more recently than a configurable threshold (default 72h). No Armis Cloud authentication required — queries public registries directly. (#206, #210, #211)
  - Supports 12 package managers across three ecosystems: npm, npx, pnpm, bun, yarn (Node); pip, uv, poetry, pipenv, pdm (Python); Maven, Gradle (Java).
  - Node package managers and pip/uv use a transparent registry proxy that filters out too-young versions during install; poetry, pipenv, pdm, Maven, and Gradle use a pre-install lockfile audit that blocks the build before execution.
  - `npx` is wrapped alongside `npm` (it ships with npm and resolves from the same registry), so ad-hoc `npx <pkg>` runs are filtered through the same proxy. Enforcement applies to packages npx fetches from the registry; a package already in the npx cache or a binary already in `node_modules/.bin` runs without a registry round-trip and is not re-checked. The sibling runners `pnpm dlx` and `yarn dlx` are already covered as subcommands of the existing pnpm/yarn wrappers; `bunx` (a separate binary) is not yet wrapped.
  - `supply-chain check` audits lockfiles in CI; `supply-chain init`/`uninit` set up local shell enforcement; `supply-chain status` reports the active policy and detected ecosystems.
  - Configurable via `.armis-supply-chain.yaml` (`min-age`, `exclusions`, `ecosystems`, `fail-open`); per-invocation bypass via `ARMIS_SUPPLY_CHAIN_SKIP`; master kill switch via `ARMIS_SUPPLY_CHAIN=off`.
  - Gradle lockfile staleness detection (warns when `build.gradle` is newer than `gradle.lockfile`), Maven `pom.xml` partial-coverage notice (direct dependencies only), and a warning for unrecognized ecosystem names in the config.
  - The `ecosystems` config field accepts both `pipenv` (the tool name shown in `--help`) and `pipfile` (the internal name) so either spelling works.
  - The install summary reports each filtered package on one line showing the too-new version, its age, and the older version installed in its place (e.g. `axios 1.17.0 (1 day old) → 1.16.1 installed`). When every package resolves to a safe version it reads as a success; packages with no older safe version are called out individually. If the package manager itself does not complete (for example a dependency pins a version that only the filtered release satisfies), the summary reports the safe version as "available" rather than claiming it was installed, and explains how to relax or exclude the constraint. A one-time explanation of why fresh releases are withheld is shown on the first filtered install in an interactive terminal (suppressed thereafter and in CI).

### Changed

- `supply-chain init`: now wraps every supported package manager found on your `PATH` instead of only the ones with a lockfile in the current directory. The injected shell functions are global (they apply in every directory), so detecting from the current project's lockfiles left gaps — e.g. running `init` in a Go repo wrapped only `npm`/`npx`, so a later `pip install` in a Python project ran unenforced. Detection is now machine-wide; per-project enforcement is still decided dynamically at install time from the nearest `.armis-supply-chain.yaml` (the `ecosystems` scope and policy are re-read on each install), so wrapping a package manager never forces enforcement where the project hasn't opted in. When no supported package manager is on `PATH`, `init` still falls back to wrapping `npm`/`npx`.

### Fixed

- `supply-chain check`: `--fail-on` now accepts lowercase severities (e.g. `--fail-on medium`) and validates the value, matching `scan repo`/`scan image`. Previously a lowercase or invalid value was silently ignored, so the CI gate never fired and a real violation exited 0.
- `supply-chain`: an unknown subcommand (e.g. a typo like `chekc`) now exits non-zero with a "Did you mean" suggestion instead of printing help and exiting 0.
- `supply-chain check`: `--min-age` parse errors no longer print the duration twice; the message now suggests valid formats (`72h`, `3d`, `1w`). Output reads "1 package" (not "1 packages"), and the empty "Scan ID:" line is omitted for the local audit.
- `supply-chain check`: base-lockfile auto-detection now bounds its `git` subprocesses with a timeout (and honors cancellation), so a wedged or misconfigured `git` invocation can no longer hang the command indefinitely.
- `supply-chain`: the config `ecosystems` field now actually scopes enforcement. Previously it was parsed and typo-checked but ignored, so `ecosystems: [npm]` still enforced every ecosystem. `check` now skips an out-of-scope lockfile, `wrap` passes an out-of-scope package manager straight through, and `init` only wraps in-scope package managers. The gate fails safe: an empty list (or a list of only unrecognized names) enforces everything, so a typo cannot silently disable the control.

### Security

- `supply-chain wrap` (pip/uv): age enforcement now actually filters. The local-enforcement proxy previously only understood the npm registry format, so pip and uv installs were pointed at the proxy but their PyPI Simple API requests passed through unfiltered — young packages installed silently. The proxy now speaks the PyPI Simple API (PEP 691/700 JSON), removing distribution files published more recently than the policy threshold; a file with no upload timestamp is removed (fail-closed) rather than allowed.

---

## [1.10.2] - 2026-05-28

### Fixed

- Gemini CLI hook now uses the correct timeout unit (seconds instead of milliseconds) preventing premature request timeouts (#204)

---

## [1.10.1] - 2026-05-27

### Fixed

- Copilot CLI hook now installs to the correct path (`~/.copilot/settings.json`) instead of the VS Code extension directory (#202)
- Separated Copilot CLI hook target from VS Code extension target to prevent cross-contamination during install (#201)

---

## [1.10.0] - 2026-05-27

### Added

- Interactive MCP install wizard with hook-based integration for seamless plugin setup (#199)

### Fixed

- Added inline suppression directives for remaining CI findings (#198)

---

## [1.9.4] - 2026-05-25

### Fixed

- Added inline suppression directives for remaining CI findings (#194)

---

## [1.9.3] - 2026-05-25

### Fixed

- Suppression directives updated for compatibility with the new inline matching engine (#192)

### Changed

- Added comprehensive unit tests for install, uninstall, scan, and inline suppression flows (#191)

---

## [1.9.2] - 2026-05-25

### Fixed

- Inline suppression now matches directives by applicability (CWE, category, rule) before accepting, preventing false suppressions from stacked comments and ensuring fall-through to the correct directive (#189)

---

## [1.9.1] - 2026-05-24

### Fixed

- Inline suppression now correctly sees through function signatures, matching findings inside annotated functions regardless of signature length (#187)

### Changed

- Updated go-git/go-git to v5.19.1 (#183)
- Updated golang.org/x/sys to v0.44.0, golang.org/x/term to v0.43.0 (#167, #168)
- Updated alecthomas/chroma to v2.24.1 (#156)
- Updated mattn/go-runewidth to v0.0.23 (#139)
- Updated sigstore/cosign-installer to v4.1.2 (#165)

---

## [1.9.0] - 2026-05-21

### Added

- `uninstall` command for cleanly removing installed plugins, with manifest tracking and upgrade detection (#182)

### Fixed

- Suppressed findings are now excluded from SARIF output, allowing GitHub Code Scanning alerts to auto-close when findings are suppressed via `.armisignore` or inline directives (#185)
- Python binary discovery now probes versioned names (`python3.11`, `python3.12`, etc.) in addition to `python3` and `python`, resolving install failures on systems without a generic `python3` symlink (#184)

---

## [1.8.4] - 2026-05-18

### Added

- Claude Desktop app as an install target for the `install` command (#179)

### Fixed

- Secrets no longer leak in `--help` output when default values contain credentials (#180)

---

## [1.8.3] - 2026-05-13

### Changed

- Inline suppression now matches findings within a 5-line window around the directive, improving coverage for multi-line code patterns (#175)

---

## [1.8.2] - 2026-05-13

### Added

- Inline `armis:ignore` comment suppression — suppress findings directly in source code with parameterized matching by category, rule, CWE, or severity; supports all major comment syntaxes with security-hardened parsing (#170)

### Fixed

- Recurring findings no longer reopen on the GitHub Code Scanning tab — separated PR and scheduled scan SARIF categories (#171)
- `PrintWarning` now masks secrets consistently with `PrintError` (#172)
- HTTP client disallows redirects to strengthen SSRF protection (#172)
- Inline suppression file handle errors properly propagated instead of suppressed (#172)
- Stale Code Scanning alerts now close correctly when findings are suppressed via inline directives (#173)

---

## [1.8.1] - 2026-05-11

### Added

- Client-side finding suppression via `.armisignore` directives — findings matching severity, category, CWE, or rule patterns are excluded from `--fail-on` evaluation and human/JUnit output, with proper suppression metadata in SARIF and JSON (#162)
- `--show-suppressed` flag to include suppressed findings in output (#162)

### Changed

- GitHub Action updated to use JWT authentication as default, removing unused Basic auth secrets from scan workflows (#164)

### Fixed

- `LICENSE_COMPLIANCE_RISK` findings now correctly classified as LICENSE type (#162)

---

## [1.8.0] - 2026-05-11

### Added

- JWT authentication support for the GitHub Action with `client-id`, `client-secret`, and `region` inputs as the recommended auth method (#155)
- Suppression directive parsing in `.armisignore` for finding-level filtering by rule, category, severity, and CWE (#157)

---

## [1.7.0] - 2026-05-05

### Added

- Agent detection `collect` subcommand for reporting detected AI coding agents to Armis Cloud inventory (#153)
- Local AI agent discovery capability for detecting installed coding assistants

### Fixed

- SARIF rule IDs normalized to stable CWE/CVE identifiers, removing unstable fingerprints for consistent GitHub Code Scanning deduplication (#154)
- Install script now surfaces credential write failures instead of silently swallowing errors (#151)
- Release pipeline fixed by upgrading cosign-installer to v4 (v3 bootstrap binary was delisted) (#149)

---

## [1.6.1] - 2026-04-28

### Fixed

- Upgraded go-git to v5.18.0 to remediate CVE-2026-41506 (#148)
- SARIF rule IDs stabilized to prevent recurring false-positive GitHub Code Scanning alerts (#147)

---

## [1.6.0] - 2026-04-22

### Added

- `install claude` command for registering the Armis MCP plugin with Claude (#143)

---

## [1.5.0] - 2026-04-13

### Added

- Graceful degradation when result fetching fails: partial results are surfaced instead of aborting the scan (#141)

### Fixed

- Security hardening from the PPSC-602 code-scanning sweep: `.armisignore` size limit with go-git CVE remediation (#136), upper bounds on scan and upload timeouts to bound resource use (CWE-770, #122), install aborts when checksum-verification tools are unavailable (CWE-494, #124), integer-overflow guard in file-size calculation (CWE-190, #105), and reduced debug-info exposure in auth (CWE-215, #109) (#135)

---

## [1.4.0] - 2026-03-15

### Added

- JWT authentication via `--client-id` / `--client-secret` is now the recommended authentication method, taking priority over `--token` when both are provided (#95)

### Changed

- Removed `--auth-endpoint` flag — JWT endpoint is now derived automatically from the API URL and region (#98)
- Documentation updated to establish JWT as the recommended authentication method over Basic auth (#99)

---

## [1.3.0] - 2026-03-08

### Added

- `--changed` flag for scanning only git-changed files, enabling faster incremental scans (#93)
- `--output` flag for specifying output file path with improved CI detection and progress display (#92)
- Streaming multipart uploads for improved memory efficiency on large repositories (#91)

### Fixed

- Update notification now displays consistently after all commands (#94)

### Changed

- Updated go-git to v5.17.0 (#88)
- Updated GitHub Actions: upload-artifact v7 (#87), download-artifact v8 (#89), sbom-action v0.23.0 (#90)

---

## [1.2.1] - 2026-02-26

### Changed

- Updated golang.org/x/term to v0.40.0 (#76)
- Updated github.com/mattn/go-runewidth to v0.0.20 (#82)
- Updated goreleaser/goreleaser-action to v7 (#83)
- Optimized CI testing workflow (#85)
- Improved GitHub theme-aware markdown for AppSec logo (#84)

---

## [1.2.0] - 2026-02-23

### Added

- Smart local image detection - automatically detects whether an image exists locally (docker/podman) before attempting remote pull, improving scan speed for local images
- AppSec logo branding in CI security scan results

### Fixed

- Support empty `--fail-on` flag for informational-only scans that should never fail the build

### Security

- Defense-in-depth secret masking prevents accidental secret exposure in scan output, proposed fixes, and debug logs

---

## [1.1.0] - 2026-02-16

### Added

- JWT/VIPR token authentication with `--client-id`, `--client-secret`, `--auth-endpoint` flags (or `ARMIS_CLIENT_ID`, `ARMIS_CLIENT_SECRET`, `ARMIS_AUTH_ENDPOINT` env vars)
- Automatic JWT token refresh (5 minutes before expiry) with tenant ID auto-extraction from token
- `auth` command for testing authentication and obtaining raw JWT tokens
- Colored terminal output with `--color` flag (`auto`/`always`/`never`) respecting `NO_COLOR` and TTY detection
- `--theme` flag (`auto`/`dark`/`light`) for terminal background override with `ARMIS_THEME` env var
- Background version update checking with 24-hour cache (disable with `--no-update-check` or `ARMIS_NO_UPDATE_CHECK`)
- `--summary-top` flag to display summary dashboard before findings
- Lipgloss-based styling with ~50 styles using Tailwind CSS color palette and adaptive light/dark themes
- Chroma-based syntax highlighting with language auto-detection and vulnerable line highlighting
- LCS-based inline diff change detection with context limiting (3 lines around changes)
- Unicode severity indicators with colored styling
- Styled help output with colored commands and flags
- Short flag aliases: `-f` for `--format`, `-t` for `--token`
- `ARMIS_API_URL` environment variable for API base URL override

### Changed

- Case-insensitive `--fail-on` values (e.g., `--fail-on high` now works)
- JUnit formatter respects `--fail-on` severities instead of hardcoding CRITICAL/HIGH
- Diff display limited to 25 lines per hunk with "lines omitted" markers
- Summary dashboard only shows severity levels with findings (count > 0)
- Clean Ctrl+C handling with exit code 130 (standard Unix SIGINT)
- `--include-files` flag now repo-only (moved from scan-level)
- JWT authentication flags hidden from `--help` until backend support available

### Fixed

- **CRITICAL**: FAILED scan status now returns error instead of success
- **CRITICAL**: Reject `--exit-code 0` (must be 1-255 to work with `--fail-on`)
- API response limit increased to 50MB for large scan results
- Docker pull/save output redirected to stderr (prevents JSON/SARIF corruption)
- CommitSHA bounds check prevents panic on short commit hashes
- Timeout validation requires >= 1 minute for `--scan-timeout` and `--upload-timeout`
- Unicode text wrapping uses proper visual width calculation
- Rune-based column highlighting for multi-byte characters
- Path/tarball existence validation before network calls
- Warning when both `--tarball` and image name provided
- Warning when `--sbom-output`/`--vex-output` specified without `--sbom`/`--vex`
- SARIF schema URL updated to valid `main` branch location
- Syntax highlighting skipped for redacted code snippets (prevents colored keywords in redaction messages)

### Security

- Secret masking in SARIF output (patches, proposed fixes, patch files)
- Secret masking in proposed fixes and debug output
- Response body limits: 1MB for auth, 50MB for API, 1MB for HTTP errors
- Snippet loading limits: 10KB per line, 100KB total
- LCS token limit (500) prevents memory exhaustion
- Diff size limits: 100KB max, 2000 lines max
- Highlight code size limit: 100KB
- JSON parsing limit in error messages: 4KB
- Symlink detection fix using `os.Lstat` instead of `os.Stat`
- go-git updated to v5.16.5 (CVE-2026-25934 fix)
- HTTPS enforcement for authentication endpoints

---

## [1.0.7] - 2026-02-02

### Added

- SARIF standard `fixes` array for actionable fix suggestions with `ProposedFixes` and `PatchFiles` support
- Enhanced SARIF rule information with `fullDescription`, `helpUri`, and `help` fields
- Improved finding title generation (priority: CVE+package for SCA > OWASP category > secret type > description)

### Changed

- Separated spinner cleanup from result messages for cleaner progress output
- Only include `Help.Markdown` when it differs from `Help.Text` to avoid redundancy
- Added `stripMarkdown()` utility for SARIF `Help.Text` field per SARIF 2.1.0 spec
- Updated `anchore/sbom-action` from 0.21.1 to 0.22.1
- Updated `tj-actions/changed-files` from 46 to 47
- Updated `actions/checkout` from 4 to 6

### Fixed

- CWE URL validation (validate numeric before generating URL, fallback for invalid CWEs)
- SARIF line number validation (prevent invalid `DeletedRegion` with StartLine/EndLine = 0)
- Description truncation edge cases (period handling at position 80, trailing periods)

### Security

- Path traversal protection: skip paths when `util.SanitizePath` fails instead of falling back to original
- Command injection prevention: defense-in-depth image name validation in `exportImage`

---

## [1.0.6] - 2025-02-01

### Added

- SBOM (Software Bill of Materials) generation in CycloneDX format via `--sbom` flag
- VEX (Vulnerability Exploitability eXchange) document generation via `--vex` flag
- Custom output paths for SBOM/VEX via `--sbom-output` and `--vex-output` flags
- Proposed fix support with AI validation for vulnerability remediation
- Hybrid scan summary with brief status at top of output
- Theme-aware logo support for documentation
- Comprehensive CI integration guide
- OSS best practices and developer tooling documentation

### Changed

- Improved test coverage to 81.1%

### Fixed

- Workflow condition handling to avoid duplicated titles in scan output
- Missing permissions in security-scan workflow

---

## [1.0.5] - Initial Public Release

### Added

- Initial public release
- Repository scanning for security vulnerabilities
- Container image scanning
- CI/CD integration support (GitHub Actions, GitLab CI, Jenkins, CircleCI, Azure DevOps)
- Multiple output formats (JSON, SARIF, table)
- Configurable ignore patterns via .armisignore
- Multi-platform binaries (Linux, macOS, Windows)
- Docker image support
- Cosign signature verification

### Security

- Added SSRF protection for pre-signed URL downloads (only AWS S3 endpoints allowed)
- Added response size limits (100MB for downloads, 5GB for uploads, 1MB for API responses)
- HTTPS enforcement for credential transmission (except localhost for testing)
- Path traversal protection for artifact names and output paths
- Credential exposure prevention in debug output

---

## Release History

<!--
Release notes are automatically generated by GoReleaser.
See: https://github.com/ArmisSecurity/armis-cli/releases

Manual entries for significant releases:
-->

<!-- Example format for future releases:

## [1.0.0] - 2025-01-15

### Added
- Feature description

### Fixed
- Bug fix description

[1.0.0]: https://github.com/ArmisSecurity/armis-cli/compare/v0.9.0...v1.0.0

-->

[Unreleased]: https://github.com/ArmisSecurity/armis-cli/compare/v1.31.0...HEAD
[1.31.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.30.0...v1.31.0
[1.30.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.29.0...v1.30.0
[1.29.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.28.0...v1.29.0
[1.28.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.27.0...v1.28.0
[1.27.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.26.0...v1.27.0
[1.26.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.25.2...v1.26.0
[1.25.2]: https://github.com/ArmisSecurity/armis-cli/compare/v1.25.1...v1.25.2
[1.25.1]: https://github.com/ArmisSecurity/armis-cli/compare/v1.25.0...v1.25.1
[1.25.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.24.1...v1.25.0
[1.24.1]: https://github.com/ArmisSecurity/armis-cli/compare/v1.24.0...v1.24.1
[1.24.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.23.0...v1.24.0
[1.23.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.22.2...v1.23.0
[1.22.2]: https://github.com/ArmisSecurity/armis-cli/compare/v1.22.1...v1.22.2
[1.22.1]: https://github.com/ArmisSecurity/armis-cli/compare/v1.22.0...v1.22.1
[1.22.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.21.0...v1.22.0
[1.21.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.20.0...v1.21.0
[1.20.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.19.0...v1.20.0
[1.19.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.18.0...v1.19.0
[1.18.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.17.0...v1.18.0
[1.17.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.16.0...v1.17.0
[1.16.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.15.0...v1.16.0
[1.15.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.14.0...v1.15.0
[1.14.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.13.0...v1.14.0
[1.13.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.12.0...v1.13.0
[1.12.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.11.1...v1.12.0
[1.11.1]: https://github.com/ArmisSecurity/armis-cli/compare/v1.11.0...v1.11.1
[1.11.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.10.2...v1.11.0
[1.10.2]: https://github.com/ArmisSecurity/armis-cli/compare/v1.10.1...v1.10.2
[1.10.1]: https://github.com/ArmisSecurity/armis-cli/compare/v1.10.0...v1.10.1
[1.10.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.9.4...v1.10.0
[1.9.4]: https://github.com/ArmisSecurity/armis-cli/compare/v1.9.3...v1.9.4
[1.9.3]: https://github.com/ArmisSecurity/armis-cli/compare/v1.9.2...v1.9.3
[1.9.2]: https://github.com/ArmisSecurity/armis-cli/compare/v1.9.1...v1.9.2
[1.9.1]: https://github.com/ArmisSecurity/armis-cli/compare/v1.9.0...v1.9.1
[1.9.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.8.4...v1.9.0
[1.8.4]: https://github.com/ArmisSecurity/armis-cli/compare/v1.8.3...v1.8.4
[1.8.3]: https://github.com/ArmisSecurity/armis-cli/compare/v1.8.2...v1.8.3
[1.8.2]: https://github.com/ArmisSecurity/armis-cli/compare/v1.8.1...v1.8.2
[1.8.1]: https://github.com/ArmisSecurity/armis-cli/compare/v1.8.0...v1.8.1
[1.8.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.6.1...v1.7.0
[1.6.1]: https://github.com/ArmisSecurity/armis-cli/compare/v1.6.0...v1.6.1
[1.6.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.2.1...v1.3.0
[1.2.1]: https://github.com/ArmisSecurity/armis-cli/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/ArmisSecurity/armis-cli/compare/v1.0.7...v1.1.0
[1.0.7]: https://github.com/ArmisSecurity/armis-cli/compare/v1.0.6...v1.0.7
[1.0.6]: https://github.com/ArmisSecurity/armis-cli/compare/v1.0.5...v1.0.6
[1.0.5]: https://github.com/ArmisSecurity/armis-cli/releases/tag/v1.0.5
