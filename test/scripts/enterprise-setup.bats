#!/usr/bin/env bats
# Hermetic tests for scripts/enterprise-setup.sh.
#
# Every test runs the script under /bin/bash (3.2 on macOS) with a temporary
# HOME, log directory and install directory, and with fake armis-cli, curl,
# sudo, id and pgrep first on PATH. Nothing touches the real machine.

REPO_ROOT="$(cd "$BATS_TEST_DIRNAME/../.." && pwd)"
SCRIPT="$REPO_ROOT/scripts/enterprise-setup.sh"
STUBS="$BATS_TEST_DIRNAME/stubs"
PYSTUB="$BATS_TEST_DIRNAME/pystub"
SECRET="SUPERSECRET_abc123"

setup() {
    T="$BATS_TEST_TMPDIR"
    export HOME="$T/home"
    export TMPDIR="$T/tmp"
    export STUB_LOG="$T/stublog"
    INSTALL_DIR="$T/bin"
    LOG_DIR="$T/logs"
    mkdir -p "$HOME" "$TMPDIR" "$STUB_LOG" "$INSTALL_DIR" "$LOG_DIR"

    export PATH="$STUBS:/usr/bin:/bin:/usr/sbin:/sbin"
    export ARMIS_SAFE_PATH="/usr/bin:/bin:/usr/sbin:/sbin"
    export ARMIS_EXTRA_PATH="$STUBS:$PYSTUB"
    export ARMIS_LOGIN_SHELL="$STUBS/loginshell"
    export ARMIS_INSTALL_DIR="$INSTALL_DIR"
    export ARMIS_LOG_DIR="$LOG_DIR"
    export ARMIS_CLI_VERSION="1.30.0"
    export ARMIS_SAMPLE_SCAN=0
    export ARMIS_CLIENT_ID="test-id"
    export ARMIS_CLIENT_SECRET="$SECRET"
    export ARMIS_REGION=us1
    export ARMIS_MCP_VERSION=1.4.2
    unset ARMIS_TENANT_ID ARMIS_CREDENTIALS_FILE ARMIS_API_URL ARMIS_AGENT_HOOKS ARMIS_WITH_KNOWLEDGE
    unset ARMIS_JETBRAINS_PROJECTS ARMIS_HOOK_ENABLE ARMIS_HOOK_REPOS HTTPS_PROXY SSL_CERT_FILE
    unset ARMIS_CA_FILE ARMIS_CREDENTIALS_IN_ENV PIP_CERT REQUESTS_CA_BUNDLE NODE_EXTRA_CA_CERTS
    export ARMIS_SECURITY="$STUBS/security"
    export STUB_TRUSTED="$T/trusted"
    : > "$STUB_TRUSTED"
    export ARMIS_PUBLIC_CA_FILE="$T/public-cas.pem"
    printf '%s\n' '-----BEGIN CERTIFICATE-----' 'UFVCTElD' '-----END CERTIFICATE-----' > "$ARMIS_PUBLIC_CA_FILE"

    install_fake_cli
}

# The CLI is already installed at the pinned version unless a test removes it.
install_fake_cli() {
    cp "$STUBS/armis-cli" "$STUBS/merge.js" "$INSTALL_DIR/"
    chmod 755 "$INSTALL_DIR/armis-cli"
}

make_clients() {
    mkdir -p "$HOME/.cursor" "$HOME/.codex" "$HOME/.claude" "$HOME/.copilot" "$HOME/.junie/mcp" \
        "$HOME/.gemini/config" "$HOME/Library/Application Support/Code/User"
}

setup_run() {
    run /bin/bash "$SCRIPT" --non-interactive "$@"
}

tree_hash() {
    (cd "$1" && find . -type f -exec shasum {} + | LC_ALL=C sort | shasum)
}

backups() {
    find "$HOME" -name '*.armis-bak.*' 2>/dev/null | LC_ALL=C sort
}

@test "unknown flag exits 3" {
    run /bin/bash "$SCRIPT" --bogus
    [ "$status" -eq 3 ]
    [[ "$output" == *"unknown option"* ]]
}

@test "unknown component in --only exits 3" {
    setup_run --only emacs
    [ "$status" -eq 3 ]
}

@test "--non-interactive without a CLI version exits 3" {
    unset ARMIS_CLI_VERSION
    setup_run
    [ "$status" -eq 3 ]
    [[ "$output" == *"ARMIS_CLI_VERSION is required"* ]]
}

@test "ARMIS_ALLOW_LATEST permits an unpinned CLI" {
    unset ARMIS_CLI_VERSION
    export ARMIS_ALLOW_LATEST=1
    rm -f "$INSTALL_DIR/armis-cli"
    make_clients
    setup_run --dry-run
    [ "$status" -eq 0 ]
    [[ "$output" == *"would download"* ]]
}

@test "--help prints the usage and the config block" {
    run /bin/bash "$SCRIPT" --help
    [ "$status" -eq 0 ]
    [[ "$output" == *"Exit codes:"* ]]
    [[ "$output" == *"ARMIS_AUTH_MODE"* ]]
    [[ "$output" == *"ARMIS_JETBRAINS_PROJECTS"* ]]
}

@test "preflight failure (no network) exits 3" {
    export STUB_CURL_FAIL=1
    setup_run
    [ "$status" -eq 3 ]
    [[ "$output" == *"cannot connect to moose.armis.com"* ]]
    [[ "$output" == *"cannot continue without Armis API, GitHub releases, GitHub raw files"* ]]
    [[ "$output" == *"ARMIS_STATUS=failed"* ]]
}

@test "dry run changes nothing under HOME or the install dir" {
    make_clients
    echo '{"mcpServers":{"other":{"command":"x"}}}' > "$HOME/.cursor/mcp.json"
    rm -f "$INSTALL_DIR/armis-cli" "$INSTALL_DIR/merge.js"
    before_home=$(tree_hash "$HOME")
    before_bin=$(tree_hash "$INSTALL_DIR")
    setup_run --dry-run --report "$T/dry"
    [ "$status" -eq 0 ]
    [ "$before_home" = "$(tree_hash "$HOME")" ]
    [ "$before_bin" = "$(tree_hash "$INSTALL_DIR")" ]
    [ ! -e "$T/dry.json" ]
    [ -z "$(ls -A "$LOG_DIR")" ]
}

@test "installs the CLI from the matching tag when missing" {
    rm -f "$INSTALL_DIR/armis-cli" "$INSTALL_DIR/merge.js"
    setup_run --only cursor
    [ "$status" -eq 0 ]
    [ -x "$INSTALL_DIR/armis-cli" ]
    grep -q 'armis-cli/v1.30.0/scripts/install.sh' "$STUB_LOG/curl.urls"
}

@test "a checksum failure in the installer exits 3" {
    rm -f "$INSTALL_DIR/armis-cli"
    export STUB_CHECKSUM_FAIL=1
    setup_run
    [ "$status" -eq 3 ]
    [[ "$output" == *"checksum"* ]]
}

fake_cosign() {
    mkdir -p "$T/cosign"
    printf '#!/bin/sh\nexit 0\n' > "$T/cosign/cosign"
    chmod 755 "$T/cosign/cosign"
    export PATH="$T/cosign:$PATH"
}

@test "ARMIS_INSTALLER_SHA256 mismatch does not run the installer" {
    rm -f "$INSTALL_DIR/armis-cli"
    export ARMIS_INSTALLER_SHA256="$(printf '0%.0s' $(seq 64))"
    setup_run --only cursor
    [ "$status" -eq 3 ]
    [[ "$output" == *"not ARMIS_INSTALLER_SHA256"* ]]
    [ ! -e "$INSTALL_DIR/armis-cli" ]
}

@test "ARMIS_INSTALLER_SHA256 rejects a malformed value" {
    export ARMIS_INSTALLER_SHA256=abc
    setup_run
    [ "$status" -eq 3 ]
    [[ "$output" == *"64 hex characters"* ]]
}

@test "a matching ARMIS_INSTALLER_SHA256 installs the CLI" {
    rm -f "$INSTALL_DIR/armis-cli"
    mkdir -p "$T/probe"
    STUB_LOG="$T/probe" "$STUBS/curl" -fsSL https://x/install.sh -o "$T/install.sh"
    export ARMIS_INSTALLER_SHA256="$(shasum -a 256 "$T/install.sh" | awk '{print $1}')"
    setup_run --only cursor
    [ "$status" -eq 0 ]
    [ -x "$INSTALL_DIR/armis-cli" ]
}

@test "ARMIS_REQUIRE_COSIGN=1 without cosign fails before downloading" {
    rm -f "$INSTALL_DIR/armis-cli"
    export ARMIS_REQUIRE_COSIGN=1
    setup_run --only cursor
    [ "$status" -eq 3 ]
    [[ "$output" == *"cosign is not installed"* ]]
    ! grep -q 'scripts/install.sh' "$STUB_LOG/curl.urls"
}

@test "ARMIS_REQUIRE_COSIGN=1 removes a binary verified by checksum only" {
    rm -f "$INSTALL_DIR/armis-cli"
    fake_cosign
    export ARMIS_REQUIRE_COSIGN=1
    setup_run --only cursor
    [ "$status" -eq 3 ]
    [[ "$output" == *"signature could not be verified"* ]]
    [ ! -e "$INSTALL_DIR/armis-cli" ]
}

@test "ARMIS_REQUIRE_COSIGN=1 installs when cosign verifies the signature" {
    rm -f "$INSTALL_DIR/armis-cli"
    fake_cosign
    export ARMIS_REQUIRE_COSIGN=1 STUB_COSIGN_OK=1
    setup_run --only cursor
    [ "$status" -eq 0 ]
    [ -x "$INSTALL_DIR/armis-cli" ]
    [[ "$output" != *"only the checksum was verified"* ]]
}

@test "a signature failure in the installer exits 3" {
    rm -f "$INSTALL_DIR/armis-cli"
    export STUB_SIGNATURE_FAIL=1
    setup_run
    [ "$status" -eq 3 ]
    [[ "$output" == *"signature verification failed"* ]]
}

@test "an installed CLI whose version only contains the pin is reinstalled" {
    export STUB_CLI_VERSION=11.30.0
    make_clients
    setup_run --only cursor
    grep -q 'armis-cli/v1.30.0/scripts/install.sh' "$STUB_LOG/curl.urls"
    [ "$status" -eq 2 ]
    [[ "$output" == *"does not report version 1.30.0"* ]]
}

@test "registers every detected client and exits 0" {
    make_clients
    setup_run --report "$T/rep"
    [ "$status" -eq 0 ]
    [[ "$output" == *"ARMIS_STATUS=ok"* ]]
    grep -q armis-appsec "$HOME/.cursor/mcp.json"
    grep -q armis-appsec "$HOME/Library/Application Support/Code/User/mcp.json"
    grep -q armis-appsec "$HOME/.copilot/mcp-config.json"
    grep -q armis-appsec "$HOME/.gemini/config/mcp_config.json"
    grep -q armis-appsec "$HOME/.junie/mcp/mcp.json"
    grep -q armis_scanner "$HOME/.codex/config.toml"
    grep -q 'armis-appsec@armis-appsec-mcp' "$HOME/.claude/plugins/installed_plugins.json"
}

@test "clients that are not installed are reported as skipped" {
    mkdir -p "$HOME/.cursor"
    setup_run
    [ "$status" -eq 0 ]
    [[ "$output" == *"skip (not installed)"* ]]
    ! grep -q 'install .*vscode' "$STUB_LOG/armis-cli.argv"
}

@test "a second run makes no new backups and does not reinstall the CLI" {
    make_clients
    echo '{"mcpServers":{"other":{"command":"x"}}}' > "$HOME/.cursor/mcp.json"
    setup_run
    [ "$status" -eq 0 ]
    first=$(backups)
    : > "$STUB_LOG/curl.urls"
    sleep 1
    setup_run
    [ "$status" -eq 0 ]
    [ "$first" = "$(backups)" ]
    ! grep -q 'install.sh' "$STUB_LOG/curl.urls"
}

@test "servers already in a config are kept" {
    make_clients
    echo '{"mcpServers":{"other":{"command":"x"}}}' > "$HOME/.cursor/mcp.json"
    setup_run
    [ "$status" -eq 0 ]
    grep -q '"other"' "$HOME/.cursor/mcp.json"
    grep -q armis-appsec "$HOME/.cursor/mcp.json"
    [ -n "$(backups)" ]
}

@test "a malformed config is skipped and left untouched" {
    make_clients
    printf '{broken' > "$HOME/.cursor/mcp.json"
    cp "$HOME/.cursor/mcp.json" "$T/original"
    setup_run
    [ "$status" -eq 1 ]
    cmp "$HOME/.cursor/mcp.json" "$T/original"
    [[ "$output" == *"is not valid JSON"* ]]
    grep -q armis-appsec "$HOME/.copilot/mcp-config.json"
}

@test "a config with comments and trailing commas is accepted" {
    make_clients
    printf '// mine\n{"mcpServers": {"other": {"command": "x", },},}\n' > "$HOME/.cursor/mcp.json"
    run /bin/bash "$SCRIPT" --non-interactive --only copilot
    [ "$status" -eq 0 ]
}

@test "a client failure in the install report is recorded and restored, even with exit 0" {
    make_clients
    echo '{"mcpServers":{"other":{"command":"x"}}}' > "$HOME/.cursor/mcp.json"
    cp "$HOME/.cursor/mcp.json" "$T/original"
    export STUB_FAIL_TARGETS="cursor" STUB_FAIL_EXIT=0
    setup_run --only cursor,vscode --report "$T/rep"
    [ "$status" -eq 1 ]
    cmp "$HOME/.cursor/mcp.json" "$T/original"
    grep -q armis-appsec "$HOME/Library/Application Support/Code/User/mcp.json"
    rep=$(tr -d ' \n' < "$T/rep.json")
    [[ "$rep" == *'"user":"-","component":"armis-cli"'* ]]
    [[ "$rep" == *'"component":"cursor","detected":"yes","installed":"fail","auth":"ok","verified":"","action":"boom'* ]]
    [[ "$rep" == *'"component":"vscode","detected":"yes","installed":"ok"'* ]]
}

@test "a config the failed install created is removed" {
    make_clients
    export STUB_FAIL_TARGETS="cursor" STUB_FAIL_EXIT=0
    setup_run --only cursor
    [ "$status" -eq 1 ]
    [ ! -e "$HOME/.cursor/mcp.json" ]
}

@test "a client whose config cannot be backed up is left unchanged" {
    make_clients
    echo '{"mcpServers":{"other":{"command":"x"}}}' > "$HOME/.cursor/mcp.json"
    chmod 555 "$HOME/.cursor"
    setup_run --only cursor,vscode
    chmod 755 "$HOME/.cursor"
    [ "$status" -eq 1 ]
    [[ "$output" == *"could not back up"* ]]
    ! grep -q '^install .*cursor' "$STUB_LOG/armis-cli.argv"
    grep -q '^install vscode ' "$STUB_LOG/armis-cli.argv"
}

@test "a failing doctor check exits 2" {
    make_clients
    cat > "$T/doctor.json" <<'EOF'
{"checks":[{"component":"scanner","editor":"Cursor","name":"Cursor","status":"fail","detail":"server did not start","remediation":"Run: armis-cli mcp doctor --fix"}]}
EOF
    export STUB_DOCTOR_JSON="$T/doctor.json" STUB_DOCTOR_EXIT=1
    setup_run --only cursor
    [ "$status" -eq 2 ]
    [[ "$output" == *"server did not start"* ]]
}

@test "a failing Knowledge server fails the knowledge row, not the editors" {
    make_clients
    cat > "$T/doctor.json" <<'EOF'
{"checks":[{"component":"scanner","editor":"Cursor","name":"Cursor","status":"ok","detail":"ok"},
{"component":"knowledge prod","name":"live handshake","status":"fail","detail":"server exited: {\"detail\":\"invalid_client_credentials\"}"},
{"component":"knowledge","editor":"Cursor","name":"Cursor launch","status":"fail","detail":"same launch command as above","remediation":"See the check above"}]}
EOF
    export STUB_DOCTOR_JSON="$T/doctor.json" STUB_DOCTOR_EXIT=1
    setup_run --only cursor --report "$T/out.json"
    [ "$status" -eq 2 ]
    [[ "$output" == *"not enabled for Knowledge"* ]]
    [[ "$output" != *"same launch command"* ]]
    /usr/bin/python3 - "$T/out.json" <<'EOF'
import json, sys
rows = {c["component"]: c for c in json.load(open(sys.argv[1]))["components"]}
assert rows["cursor"]["verified"] == "ok", rows["cursor"]
assert rows["knowledge"]["verified"] == "fail", rows["knowledge"]
EOF
    ls "$LOG_DIR"/doctor-*.json
}

@test "missing Python is a warning with exit 1 and no registration" {
    make_clients
    export ARMIS_EXTRA_PATH="$STUBS" ARMIS_INSTALL_PYTHON=0
    setup_run --only cursor
    [ "$status" -eq 1 ]
    [[ "$output" == *"Python 3.11+"* ]]
    ! grep -q armis-appsec "$HOME/.cursor/mcp.json" 2>/dev/null
}

@test "missing Python skips mcp doctor, so a failing doctor does not turn it into exit 2" {
    make_clients
    export ARMIS_EXTRA_PATH="$STUBS" ARMIS_INSTALL_PYTHON=0
    cat > "$T/doctor.json" <<'EOF'
{"checks":[{"component":"scanner","name":"python venv","status":"fail","detail":"no venv"}]}
EOF
    export STUB_DOCTOR_JSON="$T/doctor.json" STUB_DOCTOR_EXIT=1
    setup_run --only cursor
    [ "$status" -eq 1 ]
    ! grep -q '^mcp doctor -f json' "$STUB_LOG/armis-cli.argv"
}

@test "the client secret never reaches logs, reports or arguments" {
    make_clients
    export STUB_ROOT=1
    setup_run --report "$T/rep"
    [ "$status" -eq 0 ]
    [[ "$output" != *"$SECRET"* ]]
    ! grep -rq "$SECRET" "$LOG_DIR" "$T/rep.json" "$STUB_LOG/armis-cli.argv" "$STUB_LOG/sudo.argv"
    grep -q 'preserve-env=.*ARMIS_CLIENT_SECRET' "$STUB_LOG/sudo.argv"
    grep -q '^secret-in-env: install' "$STUB_LOG/env.flags"
}

@test "as root, files in the developer's home are written by the developer, not root" {
    make_clients
    echo '{"mcpServers":{"other":{"command":"x"}}}' > "$HOME/.cursor/mcp.json"
    mkdir -p "$HOME/.armis/plugins/armis-appsec-mcp"
    printf 'ARMIS_CLIENT_ID=old-id\nARMIS_CLIENT_SECRET=OLDSECRET\n' > "$HOME/.armis/plugins/armis-appsec-mcp/.env"
    export STUB_ROOT=1 ARMIS_TENANT_ID=acme
    setup_run --only cursor
    [ "$status" -eq 0 ]
    grep -q "^-n -H -u $(id -un) .* /bin/sh -c umask 077; cp -p .*/.cursor/mcp.json " "$STUB_LOG/sudo.argv"
    # sudo.argv holds one line per argv line; the multi-line scripts end in "exit $rc".
    grep -q 'exit $rc sh .*/\.zshenv # >>> armis-cli' "$STUB_LOG/sudo.argv"
    grep -q 'install cursor --format json --plugin-version 1.4.2 --rotate-credentials' "$STUB_LOG/sudo.argv"
    grep -q '^ARMIS_CLIENT_ID=test-id$' "$HOME/.armis/plugins/armis-appsec-mcp/.env"
    grep -q "ARMIS_TENANT_ID='acme'" "$HOME/.zshenv"
}

@test "a tenant ID with a quote is rejected before any profile is written" {
    make_clients
    export ARMIS_TENANT_ID="x'; touch $T/pwned; '"
    setup_run --only cursor
    [ "$status" -eq 3 ]
    [[ "$output" == *"ARMIS_TENANT_ID has invalid characters"* ]]
    ! grep -rqs 'ARMIS_TENANT_ID' "$HOME"/.zshrc "$HOME"/.bash_profile "$HOME"/.profile
}

@test "ARMIS_API_URL must be https" {
    for u in http://moose.example.com -K/etc/passwd file:///etc/passwd 'https://u:p@moose.example.com' 'https://moose.example.com/?a=b'; do
        ARMIS_API_URL="$u" run /bin/bash "$SCRIPT" --non-interactive --only cursor
        [ "$status" -eq 3 ]
        [[ "$output" == *"ARMIS_API_URL must be an https:// URL"* ]]
    done
    ! grep -qs -- '-K/etc/passwd' "$STUB_LOG/curl.urls"
}

@test "an https ARMIS_API_URL with a port and path is accepted" {
    make_clients
    export ARMIS_API_URL="https://moose.internal.example.com:8443/api"
    setup_run --only cursor
    [ "$status" -eq 0 ]
    grep -q '^https://moose.internal.example.com:8443/api$' "$STUB_LOG/curl.urls"
}

@test "as root, ARMIS_API_URL and lowercase proxy variables reach armis-cli" {
    make_clients
    export STUB_ROOT=1
    setup_run --only cursor
    [ "$status" -eq 0 ]
    grep -q 'preserve-env=.*ARMIS_API_URL' "$STUB_LOG/sudo.argv"
    grep -q 'preserve-env=.*https_proxy' "$STUB_LOG/sudo.argv"
    grep -q 'preserve-env=.*no_proxy' "$STUB_LOG/sudo.argv"
}

@test "credentials are written at 0600 and rotated in every .env without leaving .bak copies" {
    make_clients
    plugin="$HOME/.armis/plugins/armis-appsec-mcp"
    claude="$HOME/.claude/plugins/cache/armis-appsec-mcp/armis-appsec/latest"
    mkdir -p "$plugin" "$claude"
    for d in "$plugin" "$claude"; do
        printf 'ARMIS_CLIENT_ID=old-id\nARMIS_CLIENT_SECRET=OLDSECRET\nHTTPS_PROXY=http://proxy:3128\n' > "$d/.env"
        cp "$d/.env" "$d/.env.bak"
        chmod 644 "$d/.env"
    done
    setup_run --only cursor,claude
    [ "$status" -eq 0 ]
    for d in "$plugin" "$claude"; do
        grep -q '^ARMIS_CLIENT_ID=test-id$' "$d/.env"
        grep -q "^ARMIS_CLIENT_SECRET=$SECRET\$" "$d/.env"
        grep -q '^HTTPS_PROXY=http://proxy:3128$' "$d/.env"
        [ "$(stat -f %Lp "$d/.env")" = 600 ]
        [ ! -e "$d/.env.bak" ]
    done
    ! grep -rq OLDSECRET "$HOME"
}

@test "a dry run leaves .env files and their .bak copies alone" {
    make_clients
    plugin="$HOME/.armis/plugins/armis-appsec-mcp"
    mkdir -p "$plugin"
    printf 'ARMIS_CLIENT_ID=old-id\nARMIS_CLIENT_SECRET=OLDSECRET\n' > "$plugin/.env"
    cp "$plugin/.env" "$plugin/.env.bak"
    chmod 644 "$plugin/.env"
    before=$(tree_hash "$HOME")
    setup_run --dry-run --only cursor
    [ "$status" -eq 0 ]
    [ "$before" = "$(tree_hash "$HOME")" ]
    [ "$(stat -f %Lp "$plugin/.env")" = 644 ]
}

@test "credentials from a file need mode 0600" {
    unset ARMIS_CLIENT_ID ARMIS_CLIENT_SECRET
    printf 'ARMIS_CLIENT_ID=file-id\nARMIS_CLIENT_SECRET=file-secret\n' > "$T/creds"
    chmod 644 "$T/creds"
    export ARMIS_CREDENTIALS_FILE="$T/creds"
    setup_run
    [ "$status" -eq 3 ]
    [[ "$output" == *"must be 600 or 400"* ]]
    chmod 600 "$T/creds"
    make_clients
    setup_run --only cursor
    [ "$status" -eq 0 ]
    grep -q '^ARMIS_CLIENT_ID=file-id$' "$HOME/.armis/plugins/armis-appsec-mcp/.env"
}

@test "rejected credentials mark auth as failed" {
    make_clients
    export STUB_WHOAMI_FAIL=1
    setup_run --only cursor
    [ "$status" -eq 1 ]
    [[ "$output" == *"credentials were rejected"* ]]
}

@test "sso mode without a session reports a pending sign-in" {
    make_clients
    unset ARMIS_CLIENT_ID ARMIS_CLIENT_SECRET
    export ARMIS_AUTH_MODE=sso ARMIS_TENANT_ID=acme ARMIS_SSO_LOGIN=skip
    setup_run --only cursor
    [ "$status" -eq 1 ]
    [[ "$output" == *"armis-cli auth login"* ]]
    grep -q "ARMIS_DEFAULT_AUTH_METHOD='SSO'" "$HOME/.zshenv"
}

@test "sso mode with a pending sign-in skips the sample scan and exits 1" {
    make_clients
    unset ARMIS_CLIENT_ID ARMIS_CLIENT_SECRET
    export ARMIS_AUTH_MODE=sso ARMIS_TENANT_ID=acme ARMIS_SSO_LOGIN=skip ARMIS_SAMPLE_SCAN=1
    setup_run --only cursor
    [ "$status" -eq 1 ]
    [[ "$output" == *"skipped until"* ]]
    ! grep -q -- '--deep' "$STUB_LOG/armis-cli.argv"
    ! grep -q '^scan repo' "$STUB_LOG/armis-cli.argv"
}

@test "a stored session is checked without the SSO auto sign-in" {
    make_clients
    unset ARMIS_CLIENT_ID ARMIS_CLIENT_SECRET
    export ARMIS_AUTH_MODE=sso ARMIS_TENANT_ID=acme ARMIS_SSO_LOGIN=skip ARMIS_DEFAULT_AUTH_METHOD=SSO
    mkdir -p "$HOME/.armis"
    echo '{"refresh_token":"x"}' > "$HOME/.armis/.sessions"
    setup_run --only cursor
    [ "$status" -eq 0 ]
    ! grep -q '^whoami ARMIS_DEFAULT_AUTH_METHOD=' "$STUB_LOG/env.probe"
}

@test "ARMIS_SAMPLE_SCAN=1 scans once, through mcp doctor --deep" {
    make_clients
    export ARMIS_SAMPLE_SCAN=1
    setup_run --only cursor
    [ "$status" -eq 0 ]
    grep -q '^mcp doctor -f json --deep' "$STUB_LOG/armis-cli.argv"
    ! grep -q '^scan repo' "$STUB_LOG/armis-cli.argv"
}

@test "ARMIS_SAMPLE_SCAN=0 also leaves out mcp doctor --deep" {
    make_clients
    setup_run --only cursor
    [ "$status" -eq 0 ]
    grep -q '^mcp doctor -f json' "$STUB_LOG/armis-cli.argv"
    ! grep -q -- '--deep' "$STUB_LOG/armis-cli.argv"
}

@test "--bundle copies the support bundle next to the log" {
    make_clients
    setup_run --only cursor --bundle
    [ "$status" -eq 0 ]
    ls "$LOG_DIR"/doctor-*.zip
}

@test "--only and --skip choose the clients" {
    make_clients
    setup_run --only cursor,junie
    [ "$status" -eq 0 ]
    grep -q 'install cursor junie ' "$STUB_LOG/armis-cli.argv"
    : > "$STUB_LOG/armis-cli.argv"
    setup_run --skip cursor,codex,claude
    [ "$status" -eq 0 ]
    line=$(grep '^install .*--format json' "$STUB_LOG/armis-cli.argv" | head -n 1)
    [[ "$line" != *cursor* ]]
    [[ "$line" == *vscode* ]]
}

@test "--report writes the JSON report" {
    make_clients
    setup_run --only cursor --report "$T/out.json"
    [ "$status" -eq 0 ]
    [ -f "$T/out.json" ] && [ ! -e "$T/out.csv" ]
    grep -q '"exit_code": 0' "$T/out.json"
    grep -q '"component": "cursor"' "$T/out.json"
}

@test "the MCP version is passed through when the CLI supports pinning" {
    make_clients
    export ARMIS_MCP_VERSION=v1.4.2
    setup_run --only cursor
    [ "$status" -eq 0 ]
    grep -q 'install cursor --format json --plugin-version 1.4.2' "$STUB_LOG/armis-cli.argv"
}

@test "a CLI version older than the minimum is rejected before any download" {
    export ARMIS_CLI_VERSION=1.26.0
    setup_run --only cursor
    [ "$status" -eq 3 ]
    [[ "$output" == *"needs 1.30.0 or later"* ]]
    [ ! -e "$STUB_LOG/curl.urls" ]
}

@test "a native hook warning is reported for the client" {
    make_clients
    export STUB_HOOK_WARN=cursor
    setup_run --only cursor
    [ "$status" -eq 1 ]
    [[ "$output" == *"native hook not installed: adapter missing"* ]]
}

@test "restart hints appear only for running editors whose config changed" {
    make_clients
    export STUB_RUNNING="Cursor.app"
    setup_run --only cursor,vscode
    [ "$status" -eq 0 ]
    [[ "$output" == *"restart Cursor"* ]]
    [[ "$output" != *"restart VS Code"* ]]
}

@test "JetBrains projects are registered through install jetbrains --project" {
    make_clients
    mkdir -p "$HOME/repo"
    echo '{"mcpServers":{"other":{"command":"x"}}}' > "$HOME/repo/.jb-mcp.json"
    export ARMIS_JETBRAINS_PROJECTS="$HOME/repo"
    setup_run --only jetbrains
    [ "$status" -eq 0 ]
    grep -q "install jetbrains --project $HOME/repo" "$STUB_LOG/armis-cli.argv"
    grep -q '"other"' "$HOME/repo/.jb-mcp.json"
    grep -q armis-appsec "$HOME/repo/.jb-mcp.json"
}

@test "JetBrains without projects tells the admin what to do" {
    make_clients
    mkdir -p "$HOME/Library/Application Support/JetBrains/IntelliJIdea2025.1"
    setup_run --only jetbrains
    [ "$status" -eq 1 ]
    [[ "$output" == *"install jetbrains --project"* ]]
}

@test "the commit gate is installed in the listed repositories" {
    make_clients
    mkdir -p "$HOME/repo"
    git -C "$HOME/repo" init -q
    export ARMIS_HOOK_ENABLE=1 ARMIS_HOOK_REPOS="$HOME/repo"
    setup_run --only hook
    [ "$status" -eq 0 ]
    [ -x "$HOME/repo/.git/hooks/pre-commit" ]
}

@test "the commit gate without repositories warns that it is per repository" {
    make_clients
    export ARMIS_HOOK_ENABLE=1
    setup_run --only hook
    [ "$status" -eq 1 ]
    [[ "$output" == *"per repository"* ]]
}

@test "full uninstall runs armis-cli uninstall --force" {
    make_clients
    setup_run --uninstall
    [ "$status" -eq 0 ]
    grep -q '^uninstall --force --format json$' "$STUB_LOG/armis-cli.argv"
}

@test "full uninstall removes the commit gate first, without ARMIS_HOOK_ENABLE" {
    make_clients
    mkdir -p "$HOME/repo"
    git -C "$HOME/repo" init -q
    export ARMIS_HOOK_ENABLE=1 ARMIS_HOOK_REPOS="$HOME/repo"
    setup_run --only hook
    [ -x "$HOME/repo/.git/hooks/pre-commit" ]
    unset ARMIS_HOOK_ENABLE
    : > "$STUB_LOG/armis-cli.argv"
    setup_run --uninstall
    [ "$status" -eq 0 ]
    [ ! -e "$HOME/repo/.git/hooks/pre-commit" ]
    first=$(grep -n '^hook init --remove' "$STUB_LOG/armis-cli.argv" | cut -d: -f1)
    later=$(grep -n '^uninstall --force' "$STUB_LOG/armis-cli.argv" | cut -d: -f1)
    [ "$first" -lt "$later" ]
}

@test "targeted uninstall passes only the chosen targets" {
    make_clients
    setup_run --uninstall --only cursor,vscode
    [ "$status" -eq 0 ]
    grep -q '^uninstall cursor vscode --format json$' "$STUB_LOG/armis-cli.argv"
}

@test "uninstall of only the commit gate does not run a bare armis-cli uninstall" {
    make_clients
    setup_run --uninstall --only hook
    [ "$status" -eq 0 ]
    ! grep -q '^uninstall' "$STUB_LOG/armis-cli.argv"
}

@test "a partial uninstall keeps the managed profile block" {
    make_clients
    export ARMIS_TENANT_ID=acme
    setup_run --only cursor,vscode
    grep -q 'armis-cli (managed)' "$HOME/.zshenv"
    setup_run --uninstall --only cursor
    [ "$status" -eq 0 ]
    grep -q 'armis-cli (managed)' "$HOME/.zshenv"
    setup_run --uninstall --skip hook
    [ "$status" -eq 0 ]
    ! grep -q 'armis-cli (managed)' "$HOME/.zshenv"
}

@test "uninstall works without network access" {
    make_clients
    export STUB_CURL_FAIL=1
    setup_run --uninstall
    [ "$status" -eq 0 ]
    grep -q '^uninstall --force --format json$' "$STUB_LOG/armis-cli.argv"
}

@test "uninstall removes the managed profile block and keeps other content" {
    make_clients
    printf 'export FOO=bar\n' > "$HOME/.zshenv"
    export ARMIS_TENANT_ID=acme
    setup_run --only cursor
    grep -q 'armis-cli (managed)' "$HOME/.zshenv"
    setup_run --uninstall
    [ "$status" -eq 0 ]
    ! grep -q 'armis-cli (managed)' "$HOME/.zshenv"
    grep -q 'export FOO=bar' "$HOME/.zshenv"
}

@test "as root, uninstall removes the .env.bak copies as the developer" {
    make_clients
    mkdir -p "$HOME/.armis/plugins/armis-appsec-mcp"
    : > "$HOME/.armis/plugins/armis-appsec-mcp/.env.bak"
    export STUB_ROOT=1
    setup_run --uninstall
    [ "$status" -eq 0 ]
    [ ! -e "$HOME/.armis/plugins/armis-appsec-mcp/.env.bak" ]
    grep -q "^-n -H -u $(id -un) .* /bin/rm -f .*/armis-appsec-mcp/\.env\.bak" "$STUB_LOG/sudo.argv"
}

@test "uninstall dry run changes nothing" {
    make_clients
    setup_run --only cursor
    before=$(tree_hash "$HOME")
    setup_run --uninstall --dry-run
    [ "$status" -eq 0 ]
    [ "$before" = "$(tree_hash "$HOME")" ]
}

@test "a user with no detected client is not checked by mcp doctor" {
    cat > "$T/doctor.json" <<'EOF'
{"checks":[{"component":"install","name":"manifest","status":"fail","detail":"no install manifest found"}]}
EOF
    export STUB_DOCTOR_JSON="$T/doctor.json" STUB_DOCTOR_EXIT=1
    setup_run
    [ "$status" -eq 0 ]
    ! grep -q '^mcp doctor -f json' "$STUB_LOG/armis-cli.argv"
}

@test "an install that drops existing servers is restored and reported" {
    make_clients
    echo '{"mcpServers":{"other":{"command":"x"}}}' > "$HOME/.cursor/mcp.json"
    export STUB_WIPE_SERVERS=cursor
    setup_run --only cursor
    [ "$status" -eq 1 ]
    [[ "$output" == *"existing server 'other' disappeared"* ]]
    grep -q '"other"' "$HOME/.cursor/mcp.json"
}

@test "uninstall without a JSON report marks the clients as failed" {
    make_clients
    export STUB_UNINSTALL_NOJSON=1
    setup_run --uninstall --only cursor
    [ "$status" -eq 1 ]
    [[ "$output" == *"reported no result for cursor"* ]]
    [[ "$output" != *"removed"* ]]
}

@test "uninstall without armis-cli does not report clients as removed" {
    make_clients
    rm -f "$INSTALL_DIR/armis-cli"
    setup_run --uninstall
    [ "$status" -eq 0 ]
    [[ "$output" == *"armis-cli is not installed"* ]]
    [[ "$output" != *"removed"* ]]
}

@test "a client whose config still has the server after uninstall fails verification" {
    make_clients
    setup_run --only cursor
    grep -q armis-appsec "$HOME/.cursor/mcp.json"
    export STUB_UNINSTALL_KEEP=cursor
    setup_run --uninstall --only cursor
    [ "$status" -eq 2 ]
    [[ "$output" == *"armis-appsec is still registered in $HOME/.cursor/mcp.json"* ]]
}

@test "a JetBrains config that cannot be edited on uninstall is reported as failed" {
    make_clients
    mkdir -p "$HOME/repo"
    printf '{broken' > "$HOME/repo/.jb-mcp.json"
    export ARMIS_JETBRAINS_PROJECTS="$HOME/repo"
    setup_run --uninstall --only jetbrains
    [ "$status" -eq 1 ]
    [[ "$output" == *"could not remove armis-appsec from $HOME/repo/.jb-mcp.json"* ]]
}

@test "uninstall with an ARMIS_CLIENTS subset removes only those clients" {
    make_clients
    export ARMIS_CLIENTS="cursor vscode"
    setup_run --uninstall
    [ "$status" -eq 0 ]
    grep -q '^uninstall cursor vscode --format json$' "$STUB_LOG/armis-cli.argv"
    ! grep -q -- '--force' "$STUB_LOG/armis-cli.argv"
}

@test "sso mode and uninstall drop client credentials from the environment" {
    make_clients
    export STUB_ROOT=1 ARMIS_AUTH_MODE=sso ARMIS_TENANT_ID=acme ARMIS_SSO_LOGIN=skip
    setup_run --only cursor
    setup_run --uninstall --only cursor
    [ ! -e "$STUB_LOG/env.flags" ]
    ! grep -rq "$SECRET" "$LOG_DIR"
    ! grep -q -- '--rotate-credentials' "$STUB_LOG/armis-cli.argv"
}

@test "an unpinned install uses the installer from the latest release tag" {
    unset ARMIS_CLI_VERSION
    export ARMIS_ALLOW_LATEST=1 STUB_LATEST=1.31.0 STUB_CLI_VERSION=1.31.0
    rm -f "$INSTALL_DIR/armis-cli"
    setup_run --only cursor --report "$T/rep"
    [ "$status" -eq 0 ]
    grep -q 'armis-cli/v1.31.0/scripts/install.sh' "$STUB_LOG/curl.urls"
    ! grep -q '/main/' "$STUB_LOG/curl.urls"
    grep -q '"cli_version": "1.31.0"' "$T/rep.json"
}

@test "an unpinned install fails when the latest release cannot be resolved" {
    unset ARMIS_CLI_VERSION
    export ARMIS_ALLOW_LATEST=1 STUB_LATEST=garbage
    rm -f "$INSTALL_DIR/armis-cli"
    setup_run --only cursor
    [ "$status" -eq 2 ]
    [[ "$output" == *"could not resolve the latest release"* ]]
    ! grep -q 'install.sh' "$STUB_LOG/curl.urls"
}

@test "preflight does not need api.github.com" {
    make_clients
    setup_run --only cursor
    [ "$status" -eq 0 ]
    ! grep -q 'api.github.com' "$STUB_LOG/curl.urls"
}

@test "a JetBrains data directory on a bare run is a hint, not a warning" {
    make_clients
    mkdir -p "$HOME/Library/Application Support/JetBrains/IntelliJIdea2025.1"
    setup_run
    [ "$status" -eq 0 ]
    [[ "$output" == *"install jetbrains --project"* ]]
}

@test "a profile with an unterminated managed block is left unchanged" {
    make_clients
    printf 'export A=1\n# >>> armis-cli (managed) >>>\nexport OLD=1\nexport KEEP=me\n' > "$HOME/.zshenv"
    before=$(shasum "$HOME/.zshenv")
    export ARMIS_TENANT_ID=acme
    setup_run --only cursor
    [ "$status" -eq 1 ]
    [[ "$output" == *"unterminated armis-cli managed block"* ]]
    [ "$before" = "$(shasum "$HOME/.zshenv")" ]
}

@test "an end marker with trailing whitespace still closes the managed block" {
    make_clients
    printf 'export A=1\n# >>> armis-cli (managed) >>>\nexport OLD=1\n# <<< armis-cli (managed) <<<  \nexport KEEP=me\n' > "$HOME/.zshenv"
    export ARMIS_TENANT_ID=acme
    setup_run --only cursor
    [ "$status" -eq 0 ]
    grep -q 'export KEEP=me' "$HOME/.zshenv"
    ! grep -q 'export OLD=1' "$HOME/.zshenv"
    [ "$(grep -c 'armis-cli (managed) >>>' "$HOME/.zshenv")" -eq 1 ]
}

# fake_brew_cli VERSION: an armis-cli in $T/brew reporting VERSION.
fake_brew_cli() {
    mkdir -p "$T/brew"
    printf '#!/bin/sh\necho "armis-cli version %s (commit: x, built: y)"\n' "$1" > "$T/brew/armis-cli"
    chmod 755 "$T/brew/armis-cli"
}

@test "a dry run with an older CLI reports it as found and to be replaced" {
    make_clients
    export STUB_CLI_VERSION=1.25.0
    setup_run --dry-run
    [ "$status" -eq 0 ]
    [[ "$output" == *"would replace armis-cli 1.25.0 at $INSTALL_DIR/armis-cli with 1.30.0"* ]]
    ! printf '%s\n' "$output" | grep -q 'armis-cli .*skip (not installed)'
}

@test "an older armis-cli earlier on the developer's PATH is reported" {
    make_clients
    fake_brew_cli 1.25.0
    export STUB_USER_PATH="$T/brew:$INSTALL_DIR"
    setup_run --only cursor
    [ "$status" -eq 1 ]
    [[ "$output" == *"$T/brew/armis-cli (1.25.0) comes before $INSTALL_DIR/armis-cli (1.30.0)"* ]]
    [[ "$output" == *"remove it or move"* ]]
}

@test "a shadowing Homebrew armis-cli gets brew advice" {
    make_clients
    fake_brew_cli 1.25.0
    mkdir -p "$T/Cellar/armis-cli/1.25.0/bin" "$T/hb/bin"
    mv "$T/brew/armis-cli" "$T/Cellar/armis-cli/1.25.0/bin/armis-cli"
    ln -s "../../Cellar/armis-cli/1.25.0/bin/armis-cli" "$T/hb/bin/armis-cli"
    export STUB_USER_PATH="$T/hb/bin:$INSTALL_DIR"
    setup_run --only cursor
    [ "$status" -eq 1 ]
    [[ "$output" == *"brew upgrade armis-cli"* ]]
}

@test "the same armis-cli version earlier on PATH is not reported" {
    make_clients
    fake_brew_cli 1.30.0
    export STUB_USER_PATH="$T/brew:$INSTALL_DIR"
    setup_run --only cursor
    [ "$status" -eq 0 ]
    [[ "$output" != *"comes before"* ]]
}

@test "armis-cli missing from the developer's PATH is reported" {
    make_clients
    export STUB_USER_PATH="$T/nowhere"
    setup_run --only cursor
    [ "$status" -eq 1 ]
    [[ "$output" == *"armis-cli is not on"* ]]
}

@test "the script runs under bash 3.2 without bash 4 features" {
    [ "$(/bin/bash -c 'echo ${BASH_VERSINFO[0]}')" -le 3 ] || skip "/bin/bash is not 3.x on this machine"
    make_clients
    setup_run
    [ "$status" -eq 0 ]
}

# ---- v2: inputs --------------------------------------------------------------

@test "an install without ARMIS_REGION exits 3" {
    unset ARMIS_REGION
    setup_run
    [ "$status" -eq 3 ]
    [[ "$output" == *"ARMIS_REGION is required: us1, eu1 or au1"* ]]
}

@test "an unknown ARMIS_REGION exits 3" {
    export ARMIS_REGION=eu
    setup_run
    [ "$status" -eq 3 ]
    [[ "$output" == *"ARMIS_REGION must be us1, eu1 or au1, not 'eu'"* ]]
}

@test "uninstall needs no region or MCP pin" {
    unset ARMIS_REGION ARMIS_MCP_VERSION
    make_clients
    setup_run --uninstall --only cursor
    [ "$status" -eq 0 ]
}

@test "--non-interactive without an MCP pin exits 3" {
    unset ARMIS_MCP_VERSION
    setup_run
    [ "$status" -eq 3 ]
    [[ "$output" == *"ARMIS_MCP_VERSION is required"* ]]
}

@test "ARMIS_ALLOW_LATEST permits an unpinned MCP server" {
    unset ARMIS_MCP_VERSION
    export ARMIS_ALLOW_LATEST=1
    make_clients
    setup_run --only cursor
    [ "$status" -eq 0 ]
    ! grep -q -- '--plugin-version' "$STUB_LOG/armis-cli.argv"
}

@test "eu1 skips Knowledge and says why" {
    export ARMIS_REGION=eu1 ARMIS_WITH_KNOWLEDGE=1
    make_clients
    setup_run --only cursor --report "$T/rep"
    [ "$status" -eq 0 ]
    ! grep -q -- '--with-knowledge' "$STUB_LOG/armis-cli.argv"
    [[ "$output" == *"not available in region eu1"* ]]
    grep -q '"region": "eu1"' "$T/rep.json"
    grep -q '"component": "knowledge"' "$T/rep.json"
}

@test "eu1 points every scanner .env at the EU API" {
    export ARMIS_REGION=eu1
    make_clients
    setup_run --only cursor,claude
    [ "$status" -eq 0 ]
    grep -qx 'APPSEC_API_URL=https://eu.moose.armis.com/api/v1' "$HOME/.armis/plugins/armis-appsec-mcp/.env"
    grep -qx 'APPSEC_API_URL=https://eu.moose.armis.com/api/v1' "$HOME/.claude/plugins/cache/armis-appsec-mcp/armis-appsec/latest/.env"
    setup_run --only cursor,claude
    [ "$(grep -c APPSEC_API_URL "$HOME/.armis/plugins/armis-appsec-mcp/.env")" -eq 1 ]
}

@test "an APPSEC_API_URL the developer set is kept" {
    export ARMIS_REGION=eu1
    make_clients
    mkdir -p "$HOME/.armis/plugins/armis-appsec-mcp"
    printf 'ARMIS_CLIENT_ID=x\nAPPSEC_API_URL=https://moose.internal.example/api/v1' > "$HOME/.armis/plugins/armis-appsec-mcp/.env"
    setup_run --only cursor
    [ "$status" -eq 0 ]
    [ "$(grep -c APPSEC_API_URL "$HOME/.armis/plugins/armis-appsec-mcp/.env")" -eq 1 ]
    grep -q 'moose.internal.example' "$HOME/.armis/plugins/armis-appsec-mcp/.env"
}

@test "us1 leaves APPSEC_API_URL unset" {
    make_clients
    setup_run --only cursor
    [ "$status" -eq 0 ]
    ! grep -q APPSEC_API_URL "$HOME/.armis/plugins/armis-appsec-mcp/.env"
}

@test "us1 installs Knowledge when asked" {
    export ARMIS_WITH_KNOWLEDGE=1
    make_clients
    setup_run --only cursor
    [ "$status" -eq 0 ]
    grep -q -- 'install cursor .*--with-knowledge' "$STUB_LOG/armis-cli.argv"
}

@test "every armis-cli command runs without the update check" {
    make_clients
    setup_run --only cursor
    [ "$status" -eq 0 ]
    ! grep -v 'no_update_check=1$' "$STUB_LOG/env.settings"
}

@test "ARMIS_AGENT_HOOKS reaches armis-cli install" {
    export ARMIS_AGENT_HOOKS=off ARMIS_HOOK_ENABLE=1
    make_clients
    setup_run --only cursor --report "$T/rep"
    grep -q '^install agent_hooks=off ' "$STUB_LOG/env.settings"
    grep -q '"agent_hooks": "off"' "$T/rep.json"
    [[ "$output" != *"nothing blocks a commit"* ]]
}

@test "agent hooks off without the commit gate is a warning" {
    export ARMIS_AGENT_HOOKS=off
    make_clients
    setup_run --only cursor
    [ "$status" -eq 1 ]
    [[ "$output" == *"nothing blocks a commit, push or pull request that was not scanned"* ]]
}

@test "an invalid ARMIS_AGENT_HOOKS exits 3" {
    export ARMIS_AGENT_HOOKS=disabled
    setup_run
    [ "$status" -eq 3 ]
    [[ "$output" == *"ARMIS_AGENT_HOOKS must be on or off"* ]]
}

# ---- v2: editors -------------------------------------------------------------

@test "the editors armis-cli supports beyond the original seven are configured" {
    mkdir -p "$HOME/Library/Application Support/Code - Insiders/User" "$HOME/.codeium/windsurf" "$HOME/.continue"
    echo '{"mcpServers":{"mine":{"command":"x"}}}' > "$HOME/.codeium/windsurf/mcp_config.json"
    setup_run --report "$T/rep"
    [ "$status" -eq 0 ]
    grep -q '^install vscode-insiders windsurf continue --format json' "$STUB_LOG/armis-cli.argv"
    grep -q '"mine"' "$HOME/.codeium/windsurf/mcp_config.json"
    grep -q '"armis-appsec"' "$HOME/.codeium/windsurf/mcp_config.json"
    grep -q '"armis-appsec"' "$HOME/Library/Application Support/Code - Insiders/User/mcp.json"
    [[ "$output" == *"zed"*"skip (not installed)"* ]]
}

@test "Zed is configured in ~/.config/zed, the settings file Zed reads" {
    mkdir -p "$HOME/.config/zed"
    echo '{"theme":"One Dark"}' > "$HOME/.config/zed/settings.json"
    setup_run --only zed
    [ "$status" -eq 0 ]
    grep -q '"armis-appsec"' "$HOME/.config/zed/settings.json"
    grep -q '"theme"' "$HOME/.config/zed/settings.json"
    [ -n "$(backups)" ]
}

@test "a new editor whose config was emptied is restored" {
    mkdir -p "$HOME/.codeium/windsurf"
    echo '{"mcpServers":{"mine":{"command":"x"}}}' > "$HOME/.codeium/windsurf/mcp_config.json"
    export STUB_WIPE_SERVERS=windsurf
    setup_run --only windsurf
    [ "$status" -ne 0 ]
    [[ "$output" == *"existing server 'mine' disappeared"* ]]
    grep -q '"mine"' "$HOME/.codeium/windsurf/mcp_config.json"
}

# ---- v2: proxy and network ---------------------------------------------------

NETENV() { printf '%s' "$HOME/.armis/network.env"; }

scutil_dict() { # scutil_dict KEY=VALUE...: a fake `scutil --proxy` answer
    local kv
    {
        echo '<dictionary> {'
        for kv in "$@"; do printf '  %s : %s\n' "${kv%%=*}" "${kv#*=}"; done
        echo '}'
    } > "$T/scutil.proxy"
    export STUB_SCUTIL_PROXY="$T/scutil.proxy"
}

pac_file() { # pac_file BODY: a PAC file at a file:// URL, set as the system PAC
    printf 'function FindProxyForURL(url, host) {\n%s\n}\n' "$1" > "$T/proxy.pac"
    scutil_dict ProxyAutoConfigEnable=1 "ProxyAutoConfigURLString=file://$T/proxy.pac"
}

@test "without a proxy no network.env is written" {
    make_clients
    setup_run --only cursor --report "$T/rep"
    [ "$status" -eq 0 ]
    [ ! -e "$(NETENV)" ]
    grep -q '"proxy": "none"' "$T/rep.json"
}

@test "ARMIS_PROXY is used for the run and saved in network.env" {
    export ARMIS_PROXY=http://proxy.corp:8080 ARMIS_NO_PROXY=.corp.internal
    make_clients
    setup_run --only cursor --report "$T/rep"
    [ "$status" -eq 0 ]
    grep -qx 'HTTPS_PROXY=http://proxy.corp:8080' "$(NETENV)"
    grep -qx 'HTTP_PROXY=http://proxy.corp:8080' "$(NETENV)"
    grep -qx 'NO_PROXY=.corp.internal,localhost,127.0.0.1' "$(NETENV)"
    [ "$(stat -f %Lp "$(NETENV)")" = 600 ]
    grep -q 'moose.armis.com proxy=http://proxy.corp:8080' "$STUB_LOG/curl.proxy"
    grep -q '"proxy_source": "ARMIS_PROXY"' "$T/rep.json"
}

@test "a proxy password is saved but never logged or reported" {
    export ARMIS_PROXY=http://alice:Pr0xyPass@proxy.corp:8080
    make_clients
    setup_run --only cursor --report "$T/rep"
    [ "$status" -eq 0 ]
    grep -q 'Pr0xyPass' "$(NETENV)"
    [[ "$output" != *"Pr0xyPass"* ]]
    ! grep -rq 'Pr0xyPass' "$LOG_DIR" "$T/rep.json"
    grep -q '"proxy": "http://\*\*\*@proxy.corp:8080"' "$T/rep.json"
}

@test "HTTPS_PROXY from the environment is saved" {
    export HTTPS_PROXY=http://envproxy:3128
    make_clients
    setup_run --only cursor --report "$T/rep"
    [ "$status" -eq 0 ]
    grep -qx 'HTTPS_PROXY=http://envproxy:3128' "$(NETENV)"
    grep -q '"proxy_source": "HTTPS_PROXY"' "$T/rep.json"
}

@test "the static macOS proxy and its bypass list are saved" {
    scutil_dict HTTPSEnable=1 HTTPSProxy=static.corp HTTPSPort=3128
    printf '  ExceptionsList : <array> {\n    0 : *.local\n    1 : 169.254/16\n    2 : intranet.corp\n  }\n}\n' > "$T/ex"
    sed -i '' '$d' "$T/scutil.proxy"
    cat "$T/ex" >> "$T/scutil.proxy"
    make_clients
    setup_run --only cursor
    [ "$status" -eq 0 ]
    grep -qx 'HTTPS_PROXY=http://static.corp:3128' "$(NETENV)"
    grep -qx 'NO_PROXY=.local,intranet.corp,localhost,127.0.0.1' "$(NETENV)"
}

@test "a Web (HTTP) proxy without an HTTPS one is named when hosts cannot be reached" {
    scutil_dict HTTPEnable=1 HTTPProxy=web.corp HTTPPort=8080
    export STUB_CURL_FAIL=1
    setup_run
    [ "$status" -eq 3 ]
    [[ "$output" == *"Web (HTTP) proxy, http://web.corp:8080, but no Secure Web (HTTPS) proxy"* ]]
    [[ "$output" == *"set ARMIS_PROXY=http://web.corp:8080"* ]]
    [ ! -e "$(NETENV)" ]
}

@test "a PAC file is evaluated for the setup hosts" {
    pac_file 'if (dnsDomainIs(host, "pypi.org") || dnsDomainIs(host, "pythonhosted.org")) return "DIRECT";
if (isInNet(dnsResolve(host), "203.0.113.0", "255.255.255.0")) return "PROXY pac.corp:8080; DIRECT";
return "DIRECT";'
    make_clients
    setup_run --only cursor --report "$T/rep"
    [ "$status" -eq 0 ]
    grep -qx 'HTTPS_PROXY=http://pac.corp:8080' "$(NETENV)"
    grep -q '^NO_PROXY=.*pypi.org' "$(NETENV)"
    grep -q '^NO_PROXY=.*files.pythonhosted.org' "$(NETENV)"
    grep -q "\"proxy_source\": \"PAC file file://$T/proxy.pac\"" "$T/rep.json"
}

@test "a PAC file that answers DIRECT for every host means no proxy" {
    pac_file 'return "DIRECT";'
    make_clients
    setup_run --only cursor
    [ "$status" -eq 0 ]
    [ ! -e "$(NETENV)" ]
}

@test "a PAC file that splits the hosts over two proxies uses the Armis API's" {
    pac_file 'return shExpMatch(host, "*.armis.com") ? "PROXY b.corp:8080" : "PROXY a.corp:8080";'
    setup_run
    [ "$status" -ne 3 ]
    [[ "$output" == *"through different proxies (http://a.corp:8080,http://b.corp:8080)"*"so http://b.corp:8080 is used"* ]]
    grep -qx 'HTTPS_PROXY=http://b.corp:8080' "$(NETENV)"
}

@test "a PAC file with a SOCKS proxy exits 3" {
    pac_file 'return "SOCKS socks.corp:1080";'
    setup_run
    [ "$status" -eq 3 ]
    [[ "$output" == *"answers 'SOCKS socks.corp:1080'"*"ARMIS_PROXY"* ]]
}

@test "a PAC file's next proxy is used when the first cannot be reached" {
    pac_file 'return "PROXY down.corp:8080; PROXY up.corp:3128; DIRECT";'
    export STUB_NC_DOWN="down.corp:8080"
    setup_run --only cursor
    [ "$status" -eq 0 ]
    grep -qx 'HTTPS_PROXY=http://up.corp:3128' "$(NETENV)"
    [ "$(grep -c '^down.corp:8080$' "$STUB_LOG/nc.dials")" -eq 1 ]
}

@test "a PAC file's DIRECT fallback is used when its proxy cannot be reached" {
    pac_file 'return "PROXY down.corp:8080; DIRECT";'
    export STUB_NC_DOWN="down.corp:8080"
    setup_run --only cursor --report "$T/rep"
    [ "$status" -eq 0 ]
    [ ! -e "$(NETENV)" ]
    grep -q '"proxy": "none"' "$T/rep.json"
}

@test "when no proxy a PAC file lists can be reached the first is kept" {
    pac_file 'return "PROXY a.corp:8080; PROXY b.corp:8080";'
    export STUB_NC_DOWN="a.corp:8080 b.corp:8080"
    setup_run --only cursor
    grep -qx 'HTTPS_PROXY=http://a.corp:8080' "$(NETENV)"
}

@test "a SOCKS entry before an HTTP proxy in a PAC file is skipped" {
    pac_file 'return "SOCKS socks.corp:1080; PROXY pac.corp:8080";'
    setup_run --only cursor
    [ "$status" -eq 0 ]
    grep -qx 'HTTPS_PROXY=http://pac.corp:8080' "$(NETENV)"
}

wpad_on() { # wpad_on SEARCH_DOMAIN: auto-discovery on, with one DNS search domain
    scutil_dict ProxyAutoDiscoveryEnable=1
    printf 'resolver #1\n  search domain[0] : %s\n  nameserver[0] : 192.0.2.53\n' "$1" > "$T/scutil.dns"
    export STUB_SCUTIL_DNS="$T/scutil.dns"
    printf 'function FindProxyForURL(url, host) { return "PROXY wpad-proxy.corp:8080"; }\n' > "$T/wpad.pac"
}

@test "with auto-discovery the PAC file at wpad.<domain> is used" {
    wpad_on lab.corp.example.com
    export STUB_WPAD="wpad.corp.example.com=$T/wpad.pac"
    setup_run --only cursor --report "$T/rep"
    [ "$status" -eq 0 ]
    grep -qx 'HTTPS_PROXY=http://wpad-proxy.corp:8080' "$(NETENV)"
    grep -q '"proxy_source": "WPAD http://wpad.corp.example.com/wpad.dat"' "$T/rep.json"
    [ "$(grep -n wpad "$STUB_LOG/curl.urls" | head -n 1)" = "1:http://wpad.lab.corp.example.com/wpad.dat" ]
}

@test "with auto-discovery the PAC URL from DHCP comes first" {
    wpad_on corp.example.com
    export STUB_WPAD_DHCP="http://pac.corp.example.com/proxy.pac"
    printf 'function FindProxyForURL(url, host) { return "PROXY dhcp-proxy.corp:8080"; }\n' > "$T/dhcp.pac"
    export STUB_WPAD="pac.corp.example.com=$T/dhcp.pac wpad.corp.example.com=$T/wpad.pac"
    setup_run --only cursor --report "$T/rep"
    [ "$status" -eq 0 ]
    grep -qx 'HTTPS_PROXY=http://dhcp-proxy.corp:8080' "$(NETENV)"
    grep -q '"proxy_source": "WPAD http://pac.corp.example.com/proxy.pac"' "$T/rep.json"
}

@test "auto-discovery never asks a domain anyone can register under" {
    wpad_on example.ac.il
    setup_run --only cursor
    [ "$status" -eq 0 ]
    [[ "$output" == *"no PAC file was found through DHCP or wpad.<domain>"* ]]
    grep -qx 'http://wpad.example.ac.il/wpad.dat' "$STUB_LOG/curl.urls"
    ! grep -q 'wpad.ac.il' "$STUB_LOG/curl.urls"
    [ ! -e "$(NETENV)" ]
}

@test "a PAC file cannot use the JavaScript shell's file functions" {
    pac_file "writeFile(\"$T/pwned\", \"x\"); return \"DIRECT\";"
    setup_run
    [ "$status" -eq 3 ]
    [[ "$output" == *"could not be evaluated"* ]]
    [ ! -e "$T/pwned" ]
}

@test "a PAC file cannot read files through jsc's other functions" {
    echo 'secret' > "$T/secret"
    pac_file "var s; try { s = read(\"$T/secret\"); } catch (e) {} return s ? \"PROXY leaked.corp:8080\" : \"DIRECT\";"
    make_clients
    setup_run --only cursor
    [ "$status" -eq 0 ]
    [ ! -e "$(NETENV)" ]
}

@test "a PAC file cannot write files from a new realm" {
    pac_file "try { \$262.createRealm().global.writeFile(\"$T/pwned\", \"x\"); } catch (e) {} return \"DIRECT\";"
    make_clients
    setup_run --only cursor
    [ "$status" -eq 0 ]
    [ ! -e "$T/pwned" ]
}

@test "the PAC sandbox blocks file reads and writes even with every jsc function" {
    mkdir -p "$T/sb" "$T/w"
    printf '#!/bin/bash\n[ "$1" != -f ] || cp "$2" "%s/sb/pac.sb"\nexec /usr/bin/sandbox-exec "$@"\n' "$T" > "$T/sb/sandbox-exec"
    chmod +x "$T/sb/sandbox-exec"
    export ARMIS_SANDBOX_EXEC="$T/sb/sandbox-exec"
    pac_file 'return "PROXY pac.corp:8080";'
    make_clients
    setup_run --only cursor
    [ "$status" -eq 0 ]
    grep -qx 'HTTPS_PROXY=http://pac.corp:8080' "$(NETENV)"
    echo 'secret' > "$T/secret"
    local jsc=/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc js
    js="var r = 'none'; try { r = read('$T/secret'); } catch (e) {}
try { \$262.createRealm().global.writeFile('$T/pwned', 'x'); } catch (e) {}
print('read=' + r);"
    printf '%s\n' "$js" > "$T/w/escape.js"
    /usr/bin/sandbox-exec -f "$T/sb/pac.sb" -D "WORK=$(cd "$T/w" && pwd -P)" "$jsc" "$T/w/escape.js" > "$T/escape.out" 2> /dev/null
    [ "$(cat "$T/escape.out")" = "read=none" ]
    [ ! -e "$T/pwned" ]
}

@test "without a sandbox a user's run does not evaluate the PAC file" {
    printf '#!/bin/sh\necho "sandbox-exec: sandbox_apply: Operation not permitted" >&2\nexit 71\n' > "$T/no-sandbox"
    chmod +x "$T/no-sandbox"
    export ARMIS_SANDBOX_EXEC="$T/no-sandbox"
    pac_file 'return "PROXY pac.corp:8080";'
    setup_run
    [ "$status" -eq 3 ]
    [[ "$output" == *"cannot sandbox the PAC file at file://$T/proxy.pac"*"set ARMIS_PROXY"* ]]
}

@test "without a sandbox a root run evaluates the PAC file as nobody" {
    printf '#!/bin/sh\nexit 71\n' > "$T/no-sandbox"
    chmod +x "$T/no-sandbox"
    export ARMIS_SANDBOX_EXEC="$T/no-sandbox" STUB_ROOT=1
    pac_file 'return "PROXY pac.corp:8080";'
    make_clients
    setup_run --only cursor
    grep -q 'cannot sandbox the PAC file.*evaluated as nobody' <<< "$output"
    grep -q -- '-n -u nobody .*jsc' "$STUB_LOG/sudo.argv"
    grep -qx 'HTTPS_PROXY=http://pac.corp:8080' "$(NETENV)"
}

@test "a PAC file that cannot be downloaded exits 3" {
    scutil_dict ProxyAutoConfigEnable=1 "ProxyAutoConfigURLString=file://$T/missing.pac"
    setup_run
    [ "$status" -eq 3 ]
    [[ "$output" == *"could not download file://$T/missing.pac"*"set ARMIS_PROXY"* ]]
}

@test "as root the PAC file is evaluated as nobody" {
    pac_file 'return "PROXY pac.corp:8080";'
    make_clients
    export STUB_ROOT=1
    setup_run --only cursor
    grep -q -- '-n -u nobody .*jsc' "$STUB_LOG/sudo.argv"
    grep -qx 'HTTPS_PROXY=http://pac.corp:8080' "$(NETENV)"
}

@test "ARMIS_PROXY=none removes a network.env this script wrote, not someone else's" {
    export ARMIS_PROXY=http://proxy.corp:8080
    make_clients
    setup_run --only cursor
    [ -f "$(NETENV)" ]
    export ARMIS_PROXY=none
    setup_run --only cursor
    [ "$status" -eq 0 ]
    [ ! -e "$(NETENV)" ]
    echo 'HTTPS_PROXY=http://mine:1' > "$(NETENV)"
    setup_run --only cursor
    grep -qx 'HTTPS_PROXY=http://mine:1' "$(NETENV)"
}

@test "a re-run that finds no proxy keeps network.env" {
    export ARMIS_PROXY=http://proxy.corp:8080
    make_clients
    setup_run --only cursor
    cp "$(NETENV)" "$T/netenv.before"
    unset ARMIS_PROXY
    setup_run --only cursor --report "$T/rep"
    [ "$status" -eq 0 ]
    grep -qF "kept $(NETENV): no proxy found on this network; set ARMIS_PROXY=none to remove it" <<< "$output"
    cmp "$T/netenv.before" "$(NETENV)"
}

@test "a re-run where the PAC file answers DIRECT keeps network.env" {
    export ARMIS_PROXY=http://proxy.corp:8080
    make_clients
    setup_run --only cursor
    cp "$(NETENV)" "$T/netenv.before"
    unset ARMIS_PROXY
    pac_file 'return "DIRECT";'
    setup_run --only cursor
    [ "$status" -eq 0 ]
    cmp "$T/netenv.before" "$(NETENV)"
}

@test "a full uninstall removes network.env" {
    export ARMIS_PROXY=http://proxy.corp:8080
    make_clients
    setup_run
    [ -f "$(NETENV)" ]
    setup_run --uninstall
    [ "$status" -eq 0 ]
    [ ! -e "$(NETENV)" ]
}

@test "a dry run does not write network.env" {
    export ARMIS_PROXY=http://proxy.corp:8080
    make_clients
    setup_run --dry-run
    [ "$status" -eq 0 ]
    [ ! -e "$(NETENV)" ]
    [[ "$output" == *"would write $HOME/.armis/network.env (HTTPS_PROXY=http://proxy.corp:8080)"* ]]
}

@test "an invalid ARMIS_PROXY exits 3" {
    export ARMIS_PROXY='http://proxy corp:8080'
    setup_run
    [ "$status" -eq 3 ]
    [[ "$output" == *"is not an http(s)://host:port URL"* ]]
}

@test "an untrusted TLS certificate names its issuer" {
    export STUB_CURL_HOSTS="pypi.org=60:000:000:" STUB_CURL_ISSUER="Example Inspection CA"
    make_clients
    setup_run --only cursor
    [ "$status" -eq 1 ]
    [[ "$output" == *'issued by "Example Inspection CA", which this Mac does not trust'*"macOS Keychain"* ]]
}

@test "an untrusted certificate on the Armis API stops the run" {
    export STUB_CURL_HOSTS="moose.armis.com=60:000:000:"
    setup_run
    [ "$status" -eq 3 ]
    [[ "$output" == *"cannot continue without Armis API"* ]]
}

@test "a proxy that wants an NTLM sign-in points to cntlm" {
    export ARMIS_PROXY=http://proxy.corp:8080 STUB_CURL_HOSTS="codeload.github.com=56:000:407:" STUB_PROXY_AUTH="Negotiate NTLM"
    make_clients
    setup_run --only cursor
    [ "$status" -eq 1 ]
    [[ "$output" == *"asks for a sign-in (HTTP 407: Negotiate (Kerberos) or NTLM)"* ]]
    [[ "$output" == *"run cntlm (brew install cntlm)"* ]]
}

@test "a proxy that wants only Kerberos points to Px" {
    export ARMIS_PROXY=http://proxy.corp:8080 STUB_CURL_HOSTS="codeload.github.com=56:000:407:" STUB_PROXY_AUTH=Negotiate
    make_clients
    setup_run --only cursor
    [ "$status" -eq 1 ]
    [[ "$output" == *"(HTTP 407: Negotiate (Kerberos))"*"run Px (pip install px-proxy)"* ]]
}

@test "a proxy that wants a Basic sign-in suggests credentials in ARMIS_PROXY" {
    export ARMIS_PROXY=http://proxy.corp:8080 STUB_CURL_HOSTS="codeload.github.com=56:000:407:" STUB_PROXY_AUTH=Basic
    make_clients
    setup_run --only cursor
    [ "$status" -eq 1 ]
    [[ "$output" == *"(HTTP 407, Basic)"*"ARMIS_PROXY=http://USER:PASSWORD@"* ]]
    [[ "$output" != *"Px, cntlm"* ]]
}

@test "a proxy that rejects the credentials in its URL says so without showing them" {
    export ARMIS_PROXY=http://svc:Wr0ngPass@proxy.corp:8080 STUB_CURL_HOSTS="codeload.github.com=56:000:407:" STUB_PROXY_AUTH=Basic
    make_clients
    setup_run --only cursor
    [ "$status" -eq 1 ]
    [[ "$output" == *"rejected the user name and password in the proxy URL"* ]]
    [[ "$output" != *"Wr0ngPass"* ]]
}

@test "a block page is reported as a blocked host" {
    export STUB_CURL_HOSTS="s3.amazonaws.com=0:403:000:text/html"
    make_clients
    setup_run --only cursor
    [ "$status" -eq 1 ]
    [[ "$output" == *"HTTP 403 with a web page"*"blocks s3.amazonaws.com"* ]]
}

@test "the GitHub download hosts are optional when armis-cli is already at the pin" {
    export STUB_CURL_HOSTS="raw.githubusercontent.com=28:000:000: github.com=7:000:000:"
    make_clients
    setup_run --only cursor
    [ "$status" -eq 1 ]
    [[ "$output" != *"cannot continue"* ]]
    grep -q 'install cursor' "$STUB_LOG/armis-cli.argv"
}

@test "the GitHub download hosts are required when armis-cli must be downloaded" {
    export STUB_CURL_HOSTS="raw.githubusercontent.com=28:000:000:"
    rm -f "$INSTALL_DIR/armis-cli"
    setup_run
    [ "$status" -eq 3 ]
    [[ "$output" == *"cannot continue without GitHub raw files (ARMIS_INSTALLER_URL can point to an internal copy"* ]]
}

# ---- v2: Python ----------------------------------------------------------------

python_tarball() { # python_tarball: a fake python-build-standalone tarball, served by URL
    mkdir -p "$T/pbs/python/bin"
    cp "$PYSTUB/python3.12" "$T/pbs/python/bin/python3.12"
    tar -czf "$T/python.tar.gz" -C "$T/pbs" python
    export STUB_CURL_FILE="$T/python.tar.gz"
    export ARMIS_PYTHON_URL="https://mirror.corp/python.tar.gz"
    ARMIS_PYTHON_SHA256=$(shasum -a 256 "$T/python.tar.gz" | awk '{ print $1 }')
    export ARMIS_PYTHON_SHA256
}

@test "a user without Python gets a private Python in ~/.armis/python" {
    make_clients
    export ARMIS_EXTRA_PATH="$STUBS"
    python_tarball
    setup_run --only cursor
    [ "$status" -eq 0 ]
    [ -x "$HOME/.armis/python/bin/python3.12" ]
    grep -q 'install cursor' "$STUB_LOG/armis-cli.argv"
    grep -qF 'export PATH="$PATH:$HOME/.armis/python/bin"' "$HOME/.zshenv"
    grep -q 'mirror.corp/python.tar.gz' "$STUB_LOG/curl.urls"
}

@test "a Python download with the wrong checksum is not installed" {
    make_clients
    export ARMIS_EXTRA_PATH="$STUBS"
    python_tarball
    export ARMIS_PYTHON_SHA256=0000000000000000000000000000000000000000000000000000000000000000
    setup_run --only cursor
    [ "$status" -eq 1 ]
    [[ "$output" == *"has SHA-256"*"not the expected 0000"* ]]
    [ ! -e "$HOME/.armis/python" ]
    ! grep -q 'install cursor' "$STUB_LOG/armis-cli.argv"
}

@test "the pinned Python checksum is used without a mirror" {
    make_clients
    export ARMIS_EXTRA_PATH="$STUBS"
    python_tarball
    unset ARMIS_PYTHON_URL ARMIS_PYTHON_SHA256
    setup_run --only cursor
    [ "$status" -eq 1 ]
    grep -q 'python-build-standalone/releases/download/20261210/cpython-3.12.16+20261210-' "$STUB_LOG/curl.urls"
    [[ "$output" == *"not the expected"* ]]
}

@test "a full uninstall removes the private Python, not one the user made" {
    make_clients
    export ARMIS_EXTRA_PATH="$STUBS"
    python_tarball
    setup_run
    [ -d "$HOME/.armis/python" ]
    setup_run --uninstall
    [ "$status" -eq 0 ]
    [ ! -e "$HOME/.armis/python" ]
    mkdir -p "$HOME/.armis/python/bin"
    setup_run --uninstall
    [ -d "$HOME/.armis/python/bin" ]
}

@test "ARMIS_PYTHON_URL without its checksum exits 3" {
    export ARMIS_PYTHON_URL=https://mirror.corp/python.tar.gz
    setup_run
    [ "$status" -eq 3 ]
    [[ "$output" == *"set ARMIS_PYTHON_URL and ARMIS_PYTHON_SHA256 together"* ]]
}

# ---- credentials for terminals and the corporate CA ------------------------

# make_ca DIR: DIR/ca.pem, a root CA, and DIR/leaf.pem, a server certificate it signed.
make_ca() {
    mkdir -p "$1"
    /usr/bin/openssl req -x509 -newkey rsa:2048 -nodes -keyout "$1/ca.key" -out "$1/ca.pem" \
        -subj "/O=Example/CN=Example Inspection CA" -days 30 2>/dev/null
    /usr/bin/openssl req -newkey rsa:2048 -nodes -keyout "$1/leaf.key" -out "$1/leaf.csr" -subj "/CN=moose.armis.com" 2>/dev/null
    /usr/bin/openssl x509 -req -in "$1/leaf.csr" -CA "$1/ca.pem" -CAkey "$1/ca.key" -CAcreateserial \
        -out "$1/leaf.pem" -days 30 2>/dev/null
}

# refute CMD...: fails the test when CMD succeeds (a bare `! CMD` does not, mid-test).
refute() { if "$@"; then return 1; fi; }

fingerprint() { /usr/bin/openssl x509 -noout -fingerprint -sha1 -in "$1" | sed 's/.*=//; s/://g'; }

@test "the client credentials are saved for terminals in a 0600 file the profile loads" {
    make_clients
    export ARMIS_CLIENT_SECRET="it's \$ecret \"x\" \\ y"
    setup_run
    f="$HOME/.armis/credentials.env"
    [ "$(stat -f %Lp "$f")" = 600 ]
    grep -qF 'if [ -r "$HOME/.armis/credentials.env" ]; then . "$HOME/.armis/credentials.env"; fi' "$HOME/.zshenv"
    got=$(env -i HOME="$HOME" /bin/sh -c '. "$HOME/.zshenv"; printf "%s|%s" "$ARMIS_CLIENT_ID" "$ARMIS_CLIENT_SECRET"')
    [ "$got" = "test-id|$ARMIS_CLIENT_SECRET" ]
    got=$(env -i HOME="$HOME" /bin/zsh -c '. "$HOME/.zshenv"; printf "%s" "$ARMIS_CLIENT_SECRET"')
    [ "$got" = "$ARMIS_CLIENT_SECRET" ]
    refute grep -qF 'ecret' <<< "$output"
    refute grep -rqF 'ecret' "$LOG_DIR"
}

@test "ARMIS_CREDENTIALS_IN_ENV=0 removes saved credentials and the profile line" {
    make_clients
    setup_run
    [ -f "$HOME/.armis/credentials.env" ]
    export ARMIS_CREDENTIALS_IN_ENV=0
    setup_run
    [ ! -e "$HOME/.armis/credentials.env" ]
    refute grep -qF credentials.env "$HOME/.zshenv"
}

@test "ARMIS_CREDENTIALS_IN_ENV must be 0 or 1" {
    export ARMIS_CREDENTIALS_IN_ENV=yes
    setup_run
    [ "$status" -eq 3 ]
    grep -qF 'ARMIS_CREDENTIALS_IN_ENV must be 0 or 1' <<< "$output"
}

@test "uninstall removes saved credentials unless ARMIS_KEEP_CREDENTIALS=1" {
    make_clients
    setup_run
    export ARMIS_KEEP_CREDENTIALS=1
    setup_run --uninstall
    [ -f "$HOME/.armis/credentials.env" ]
    grep -qF '. "$HOME/.armis/credentials.env"' "$HOME/.zshenv"
    refute grep -qF ARMIS_REGION "$HOME/.zshenv"
    export ARMIS_KEEP_CREDENTIALS=0
    setup_run --uninstall
    [ ! -e "$HOME/.armis/credentials.env" ]
    refute grep -qF credentials.env "$HOME/.zshenv"
}

@test "an ARMIS_CA_FILE that is not a certificate exits 3" {
    echo "not a certificate" > "$T/ca.txt"
    export ARMIS_CA_FILE="$T/ca.txt"
    setup_run
    [ "$status" -eq 3 ]
    grep -qF "ARMIS_CA_FILE $T/ca.txt is not a PEM or DER certificate" <<< "$output"
    export ARMIS_CA_FILE="$T/missing.pem"
    setup_run
    [ "$status" -eq 3 ]
    grep -qF "ARMIS_CA_FILE is not a readable file" <<< "$output"
}

@test "a non-interactive run reports an untrusted ARMIS_CA_FILE and still writes the CA bundle" {
    make_clients
    make_ca "$T/pki"
    export ARMIS_CA_FILE="$T/pki/ca.pem"
    setup_run
    refute grep -q add-trusted-cert "$STUB_LOG/security.argv"
    grep -qF 'corporate-ca' <<< "$output"
    grep -qF 'MDM certificate profile' <<< "$output"
    grep -qF 'UFVCTElD' "$HOME/.armis/ca-bundle.pem"
    grep -qF "$(sed -n 2p "$T/pki/ca.pem")" "$HOME/.armis/ca-bundle.pem"
    cmp -s <(/usr/bin/openssl x509 -in "$T/pki/ca.pem") "$HOME/.armis/corporate-ca.pem"
    got=$(env -i HOME="$HOME" /bin/sh -c '. "$HOME/.zshenv"; printf "%s|%s|%s|%s" "$PIP_CERT" "$SSL_CERT_FILE" "$REQUESTS_CA_BUNDLE" "$NODE_EXTRA_CA_CERTS"')
    [ "$got" = "$HOME/.armis/ca-bundle.pem|$HOME/.armis/ca-bundle.pem|$HOME/.armis/ca-bundle.pem|$HOME/.armis/corporate-ca.pem" ]
    grep -qx "SSL_CERT_FILE=$HOME/.armis/ca-bundle.pem" "$HOME/.armis/plugins/armis-appsec-mcp/.env"
    grep -qx "REQUESTS_CA_BUNDLE=$HOME/.armis/ca-bundle.pem" "$HOME/.armis/plugins/armis-appsec-mcp/.env"
}

@test "an ARMIS_CA_FILE the Mac already trusts is not added again" {
    make_clients
    make_ca "$T/pki"
    fingerprint "$T/pki/ca.pem" > "$STUB_TRUSTED"
    export ARMIS_CA_FILE="$T/pki/ca.pem"
    setup_run
    refute grep -q add-trusted-cert "$STUB_LOG/security.argv"
    refute grep -qF 'MDM certificate profile' <<< "$output"
    [ -f "$HOME/.armis/ca-bundle.pem" ]
}

@test "CA variables someone already set are kept" {
    make_clients
    make_ca "$T/pki"
    export ARMIS_CA_FILE="$T/pki/ca.pem"
    setup_run
    got=$(env -i HOME="$HOME" SSL_CERT_FILE=/corp/mine.pem /bin/sh -c '. "$HOME/.zshenv"; printf "%s|%s" "$SSL_CERT_FILE" "$PIP_CERT"')
    [ "$got" = "/corp/mine.pem|$HOME/.armis/ca-bundle.pem" ]
}

@test "a corporate root in the System keychain is found from the Armis API's chain" {
    make_clients
    make_ca "$T/pki"
    export STUB_CURL_CHAIN="$T/pki/leaf.pem"
    export STUB_KEYCHAINS="$T/keychains"
    mkdir -p "$STUB_KEYCHAINS"
    cp "$T/pki/ca.pem" "$STUB_KEYCHAINS/System.keychain.pem"
    setup_run
    grep -q 'find-certificate -a -c Example Inspection CA -p /Library/Keychains/System.keychain' "$STUB_LOG/security.argv"
    cmp -s <(/usr/bin/openssl x509 -in "$T/pki/ca.pem") "$HOME/.armis/corporate-ca.pem"
    grep -qF 'CA "Example Inspection CA" saved in' <<< "$output"
}

@test "a keychain root that did not sign the chain is not used" {
    make_clients
    make_ca "$T/pki"
    make_ca "$T/other"
    export STUB_CURL_CHAIN="$T/pki/leaf.pem"
    export STUB_KEYCHAINS="$T/keychains"
    mkdir -p "$STUB_KEYCHAINS"
    cp "$T/other/ca.pem" "$STUB_KEYCHAINS/System.keychain.pem"
    setup_run
    [ ! -e "$HOME/.armis/ca-bundle.pem" ]
}

@test "a run that finds no corporate CA keeps the bundle; uninstall removes it" {
    make_clients
    make_ca "$T/pki"
    export ARMIS_CA_FILE="$T/pki/ca.pem"
    setup_run
    before=$(shasum "$HOME/.armis/ca-bundle.pem")
    unset ARMIS_CA_FILE
    setup_run
    [ "$before" = "$(shasum "$HOME/.armis/ca-bundle.pem")" ]
    grep -qF 'SSL_CERT_FILE="$HOME/.armis/ca-bundle.pem"' "$HOME/.zshenv"
    setup_run --uninstall
    [ ! -e "$HOME/.armis/ca-bundle.pem" ]
    [ ! -e "$HOME/.armis/corporate-ca.pem" ]
}
