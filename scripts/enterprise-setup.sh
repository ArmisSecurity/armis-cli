#!/usr/bin/env bash
# Enterprise rollout of armis-cli and the Armis AppSec MCP server on macOS.
#
# Run it by hand, or as root from an MDM (Jamf, Kandji, Intune for macOS). It
# installs armis-cli, signs developers in, registers the MCP server in every
# supported editor and code agent it finds, checks that the result works, and
# reports per endpoint, user and component.
#
# Stages: preflight, cli, auth, mcp, jetbrains, hook, verify, report.
# A component that fails does not stop components that do not depend on it.
# Only a preflight failure or a failed armis-cli install stops the run.
#
# Usage:
#   enterprise-setup.sh [--dry-run] [--uninstall] [--non-interactive]
#                       [--only a,b] [--skip a,b] [--report PATH] [--bundle]
#                       [--verbose] [--help]
#
#   --dry-run          Print what would change; write nothing.
#   --uninstall        Remove what this script installed (see docs).
#   --non-interactive  Never prompt (implied when stdin is not a terminal).
#   --only / --skip    Comma-separated components: cursor, vscode,
#                      vscode-insiders, copilot, codex, claude, antigravity,
#                      junie, windsurf, zed, cline, amazonq, continue, roocode,
#                      claude-desktop, jetbrains, hook.
#   --report PATH      Write the JSON report to PATH.json.
#   --bundle           Also write an `armis-cli mcp doctor` support bundle per user.
#   --verbose          Log every command the script runs.
#
# Exit codes: 0 ok, 1 partial (something needs attention), 2 verification
# failed or armis-cli could not be installed, 3 bad arguments or preflight failure.
#
# Secrets: client credentials come from the environment or a root-owned 0600
# file, never from arguments. They are not written to logs or reports.
#
# Requirements: macOS 12+, curl, git. Python 3.11+ on each developer's PATH, or
# the script installs a private Python 3.12 (ARMIS_INSTALL_PYTHON).
set -u
set -o pipefail

# Started with zsh or sh instead of bash: re-run under bash.
if [ -z "${BASH_VERSION:-}" ]; then
    exec /bin/bash "$0" "$@"
fi

# ---- CONFIG BEGIN ----------------------------------------------------------
# Every value can be set from the environment (MDM script parameters or a
# wrapper). Values given here are the defaults.

# armis-cli release to install, 1.30.0 or later. Required with --non-interactive
# unless ARMIS_ALLOW_LATEST=1. The installer script is fetched from the same tag.
ARMIS_CLI_VERSION="${ARMIS_CLI_VERSION:-}"
ARMIS_ALLOW_LATEST="${ARMIS_ALLOW_LATEST:-0}"
# MCP server release to pin, e.g. 1.4.3. Required with --non-interactive unless
# ARMIS_ALLOW_LATEST=1: a pinned release downloads without the GitHub API, whose
# limit of 60 requests an hour is shared by every machine behind one address.
ARMIS_MCP_VERSION="${ARMIS_MCP_VERSION:-}"

# Tenant and region. The tenant is required for sso. The region is required:
# us1, eu1 or au1.
ARMIS_TENANT_ID="${ARMIS_TENANT_ID:-}"
ARMIS_REGION="${ARMIS_REGION:-}"

# client-credentials: ARMIS_CLIENT_ID and ARMIS_CLIENT_SECRET from the
# environment, or from ARMIS_CREDENTIALS_FILE (KEY=VALUE lines, owned by the
# user running this script, mode 0600 or 0400).
# sso: developers sign in through the browser (see docs/SSO-SETUP.md).
ARMIS_AUTH_MODE="${ARMIS_AUTH_MODE:-client-credentials}"
ARMIS_CREDENTIALS_FILE="${ARMIS_CREDENTIALS_FILE:-}"
# Browser sign-in: auto (when run by a developer in a terminal), now, or skip.
ARMIS_SSO_LOGIN="${ARMIS_SSO_LOGIN:-auto}"

# Clients to configure (space or comma separated).
ARMIS_CLIENTS="${ARMIS_CLIENTS:-cursor vscode vscode-insiders copilot codex claude antigravity junie windsurf zed cline amazonq continue roocode claude-desktop}"
# JetBrains AI Assistant is per project: comma-separated project directories.
ARMIS_JETBRAINS_PROJECTS="${ARMIS_JETBRAINS_PROJECTS:-}"
# Commit gate (pre-commit hook) in specific repositories: 1 to enable, plus a
# comma-separated list of repositories. ARMIS_HOOK_FAIL_OPEN=1 warns instead of blocking.
ARMIS_HOOK_ENABLE="${ARMIS_HOOK_ENABLE:-0}"
ARMIS_HOOK_REPOS="${ARMIS_HOOK_REPOS:-}"
ARMIS_HOOK_FAIL_OPEN="${ARMIS_HOOK_FAIL_OPEN:-0}"
# Agent hooks (the scan-before-commit/push/PR gate inside Claude Code, Cursor,
# Codex CLI, Copilot CLI and Cline): on or off. Empty keeps what each user has.
ARMIS_AGENT_HOOKS="${ARMIS_AGENT_HOOKS:-}"

# Also install Armis Knowledge (cannot be pinned; not available in eu1).
ARMIS_WITH_KNOWLEDGE="${ARMIS_WITH_KNOWLEDGE:-0}"
# Scan a two-line sample through the API to prove the whole path. This uses
# tenant scan quota. 0 to skip.
ARMIS_SAMPLE_SCAN="${ARMIS_SAMPLE_SCAN:-1}"

# Accounts to configure (comma separated). Default: the console user when run
# as root, otherwise the current user.
ARMIS_TARGET_USERS="${ARMIS_TARGET_USERS:-}"

# Where armis-cli goes. Default: /usr/local/bin as root, ~/.local/bin otherwise.
ARMIS_INSTALL_DIR="${ARMIS_INSTALL_DIR:-}"
# Internal mirror of scripts/install.sh, for endpoints that cannot reach GitHub raw.
ARMIS_INSTALLER_URL="${ARMIS_INSTALLER_URL:-}"
# SHA-256 of that installer. When set, a downloaded installer that does not match is not run.
ARMIS_INSTALLER_SHA256="${ARMIS_INSTALLER_SHA256:-}"
# 1: fail instead of installing armis-cli when cosign cannot verify the release signature.
ARMIS_REQUIRE_COSIGN="${ARMIS_REQUIRE_COSIGN:-0}"
# Extra directories appended to every user's PATH when looking for Python.
ARMIS_EXTRA_PATH="${ARMIS_EXTRA_PATH:-}"
# Python for the MCP server. auto: a user with no Python 3.11+ gets a private
# CPython 3.12 in ~/.armis/python (no admin rights needed); 0: report it instead.
ARMIS_INSTALL_PYTHON="${ARMIS_INSTALL_PYTHON:-auto}"
# An internal copy of that Python (a python-build-standalone install_only
# tarball) and its SHA-256, both required together. Default: the pinned
# release from GitHub, checked against the checksums below.
ARMIS_PYTHON_URL="${ARMIS_PYTHON_URL:-}"
ARMIS_PYTHON_SHA256="${ARMIS_PYTHON_SHA256:-}"

# Logs and reports. Default: /Library/Logs/Armis as root, ~/Library/Logs/Armis otherwise.
ARMIS_LOG_DIR="${ARMIS_LOG_DIR:-}"
ARMIS_REPORT_PATH="${ARMIS_REPORT_PATH:-}"

# Uninstall: keep credentials / also remove /usr/local/bin/armis-cli (root only).
ARMIS_KEEP_CREDENTIALS="${ARMIS_KEEP_CREDENTIALS:-0}"
ARMIS_REMOVE_CLI="${ARMIS_REMOVE_CLI:-0}"

# Proxy. Empty: HTTPS_PROXY from the environment, else the macOS proxy settings
# (a PAC file is evaluated for the hosts this setup needs; a static HTTPS proxy
# is read as is). A URL such as http://proxy.example:8080 sets the proxy; none
# means connect directly. The proxy is saved in each user's
# ~/.armis/network.env, which armis-cli and the MCP server use only while the
# proxy can be reached.
ARMIS_PROXY="${ARMIS_PROXY:-}"
# Extra hosts that bypass the proxy (comma separated), added to NO_PROXY.
ARMIS_NO_PROXY="${ARMIS_NO_PROXY:-}"

# 1: also save the client ID and secret for terminals, in ~/.armis/credentials.env
# (mode 0600, loaded by the managed shell profile block), so armis-cli run in a
# terminal is signed in. 0 where policy forbids it (only the MCP .env files get them).
ARMIS_CREDENTIALS_IN_ENV="${ARMIS_CREDENTIALS_IN_ENV:-1}"

# TLS inspection: the corporate root CA, a PEM or DER file. It is trusted in the
# System keychain as root, otherwise in the user's login keychain; macOS asks a
# person to approve either, so an MDM run with nobody at the Mac reports that
# the CA must come from an MDM certificate profile. Empty: a root that this Mac
# already trusts and that is not one of Apple's, found on the Armis API's TLS
# chain. Either way PIP_CERT, SSL_CERT_FILE and REQUESTS_CA_BUNDLE name
# ~/.armis/ca-bundle.pem (the public CAs plus that root) and NODE_EXTRA_CA_CERTS
# names ~/.armis/corporate-ca.pem, in the managed shell profile block.
# ARMIS_API_URL is passed on to every armis-cli command run here, and is not saved.
ARMIS_CA_FILE="${ARMIS_CA_FILE:-}"
# ---- CONFIG END ------------------------------------------------------------

SCRIPT_VERSION="2.0.0"
# --agent-hooks, ~/.armis/network.env, VS Code Insiders, Zed's settings path,
# pinned plugin downloads without the GitHub API, and a plugin venv that Claude
# Code keeps instead of rebuilding.
MIN_CLI_VERSION="1.30.0"
MARK_BEGIN="# >>> armis-cli (managed) >>>"
MARK_END="# <<< armis-cli (managed) <<<"
REPO="ArmisSecurity/armis-cli"
# Fixed so MDM runs do not depend on the caller's PATH. ARMIS_SAFE_PATH exists for tests.
SAFE_PATH="${ARMIS_SAFE_PATH:-/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin}"
SERVER_KEY="armis-appsec"
NETWORK_ENV_MARK="# managed by armis enterprise-setup"
CREDS_ENV_NAME="credentials.env"
CA_BUNDLE_NAME="ca-bundle.pem"
CORP_CA_NAME="corporate-ca.pem"
SYSTEM_KEYCHAIN="/Library/Keychains/System.keychain"
# ARMIS_SECURITY and ARMIS_PUBLIC_CA_FILE exist for tests.
SECURITY="${ARMIS_SECURITY:-/usr/bin/security}"
PUBLIC_CA_FILE="${ARMIS_PUBLIC_CA_FILE:-/etc/ssl/cert.pem}"
PYTHON_BUILD="cpython-3.12.16+20261210"
PYTHON_RELEASE_URL="https://github.com/astral-sh/python-build-standalone/releases/download/20261210"
PYTHON_SHA256_AARCH64="5cf66ad0310b94fa116a65da2074c859d5160f3b144c71cc8aa9beb2b4a995e3"
PYTHON_SHA256_X86_64="be3d08cf51dbb03e428e7a15109b880228d7260d613a4b1c831fae54e12db191"
PYTHON_MARK=".installed-by-armis-enterprise-setup"
# ARMIS_JSC and ARMIS_SANDBOX_EXEC exist for tests.
JSC="${ARMIS_JSC:-/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc}"
SANDBOX_EXEC="${ARMIS_SANDBOX_EXEC:-/usr/bin/sandbox-exec}"
ALL_CLIENTS="cursor vscode vscode-insiders copilot codex claude antigravity junie windsurf zed cline amazonq continue roocode claude-desktop"
VALID_NAMES="$ALL_CLIENTS jetbrains hook"
# Variables passed through sudo to the user's armis-cli commands. Credentials
# travel only this way, never as arguments.
PRESERVE_ENV="ARMIS_CLIENT_ID,ARMIS_CLIENT_SECRET,ARMIS_TENANT_ID,ARMIS_REGION,ARMIS_API_URL,ARMIS_DEFAULT_AUTH_METHOD,ARMIS_MCP_VERSION,ARMIS_AGENT_HOOKS,ARMIS_NO_UPDATE_CHECK,HTTPS_PROXY,https_proxy,HTTP_PROXY,http_proxy,NO_PROXY,no_proxy,SSL_CERT_FILE"

DRY_RUN=0
DO_UNINSTALL=0
NONINTERACTIVE=0
VERBOSE=0
WANT_BUNDLE=0
ONLY=""
SKIP=""
IS_ROOT=0
[ "$(id -u)" -eq 0 ] && IS_ROOT=1

CRED_ID=""
CRED_SECRET=""
# Masked in every log line, even when the run does not use client credentials.
REDACT_SECRET=""
WORK=""
RESULTS=""
LOG_FILE=""
LOG_DIR=""
RUN_TS=$(date +%Y%m%d-%H%M%S)
CLI_BIN=""
CLI_COSIGN="unknown"
FORCED_EXIT=0
LAST_OUT=""
LAST_RC=0
SEQ=0
USERS=""
NO_PYTHON_USERS=""
# Users for whom `armis-cli install` did not run, so there is nothing for mcp doctor to check.
NO_MCP_USERS=""
# The proxy this run uses and saves: its URL, where it came from, and NO_PROXY.
PROXY_URL=""
PROXY_SOURCE="none"
PROXY_NO_PROXY=""
HTTP_ONLY_PROXY=""
# Proxies found reachable or not this run, as host:port words.
PROXY_UP=""
PROXY_DOWN=""
PAC_CHOICE=""

# ---- logging and results ---------------------------------------------------

redact() {
    sed -E \
        -e 's/(ARMIS_CLIENT_SECRET[[:space:]]*[=:][[:space:]]*)[^[:space:]]+/\1***/g' \
        -e 's/([Bb]earer[[:space:]]+)[A-Za-z0-9._~+\/=-]+/\1***/g' \
        -e 's/("?client_secret"?[[:space:]]*[=:][[:space:]]*"?)[^[:space:]",}]+/\1***/g' |
        if [ "${#REDACT_SECRET}" -ge 8 ]; then
            CS="$REDACT_SECRET" awk '{
                s = ENVIRON["CS"]
                while ((i = index($0, s)) > 0) $0 = substr($0, 1, i - 1) "***" substr($0, i + length(s))
                print
            }'
        else
            cat
        fi
}

emit() {
    local line
    line=$(printf '%s' "$1" | redact)
    printf '%s\n' "$line" >&2
    if [ -n "$LOG_FILE" ]; then printf '%s\n' "$line" >> "$LOG_FILE"; fi
}

log()  { emit "[armis-setup] $*"; }
warn() { emit "[armis-setup] WARNING: $*"; }
vlog() { if [ "$VERBOSE" -eq 1 ]; then emit "[armis-setup] + $*"; fi; }

# show_out FILE: log a command's captured output, indented.
show_out() {
    local text
    [ -s "$1" ] || return 0
    text=$(redact < "$1" | sed 's/^/    /')
    printf '%s\n' "$text" >&2
    if [ -n "$LOG_FILE" ]; then printf '%s\n' "$text" >> "$LOG_FILE"; fi
}

# rec USER COMPONENT FIELD VALUE: append one fact to the results table.
rec() {
    local v=${4//$'\t'/ }
    v=${v//$'\n'/ }
    printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$v" >> "$RESULTS"
}

die_usage() {
    printf '[armis-setup] ERROR: %s\n' "$*" >&2
    printf 'Run with --help for usage.\n' >&2
    exit 3
}

# ---- small helpers ---------------------------------------------------------

has() { command -v "$1" >/dev/null 2>&1; }

in_list() { # in_list WORD "a b c"
    case " $2 " in *" $1 "*) return 0 ;; esac
    return 1
}

split_list() { printf '%s' "$1" | tr ',' ' ' | tr -s ' '; }

# lines_of_list "a,b c": one entry per line, splitting on commas only (paths may contain spaces).
lines_of_list() { printf '%s' "$1" | tr ',' '\n' | sed '/^[[:space:]]*$/d'; }

# version_lt A B: is release A (prerelease suffix ignored) older than B?
version_lt() {
    awk -v a="${1%%-*}" -v b="$2" 'BEGIN {
        split(a, x, "."); split(b, y, ".")
        for (i = 1; i <= 3; i++) if (x[i] + 0 != y[i] + 0) exit !(x[i] + 0 < y[i] + 0)
        exit 1 }'
}

matches() { [[ $1 =~ $2 ]]; }
valid_version() { matches "$1" '^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?$'; }

require_ident() {
    local name=$1 value=$2
    matches "$value" '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' \
        || die_usage "$name has invalid characters or length: '$value'"
}

user_home() {
    if [ "$1" = "$(id -un)" ] && [ -n "${HOME:-}" ]; then
        printf '%s\n' "$HOME"
        return
    fi
    dscl . -read "/Users/$1" NFSHomeDirectory 2>/dev/null | awk '{ $1 = ""; sub(/^ /, ""); print }'
}

resolve_users() {
    if [ -n "$ARMIS_TARGET_USERS" ]; then
        split_list "$ARMIS_TARGET_USERS" | tr ' ' '\n'
        return
    fi
    if [ "$IS_ROOT" -eq 0 ]; then
        id -un
        return
    fi
    local u
    u=$(stat -f%Su /dev/console 2>/dev/null || true)
    case "$u" in "" | root | loginwindow) ;; *) printf '%s\n' "$u" ;; esac
}

# kill_tree SIGNAL PID: signal PID and every descendant, children first.
kill_tree() {
    local c
    for c in $(pgrep -P "$2" 2>/dev/null); do kill_tree "$1" "$c"; done
    kill "-$1" "$2" 2>/dev/null
}

# with_timeout SECONDS CMD...: run CMD, kill it and everything it started after
# SECONDS. CMD is usually as_user, whose real command is a grandchild (sudo).
with_timeout() {
    local secs=$1 pid watcher rc
    shift
    "$@" &
    pid=$!
    (
        sleep "$secs" &
        sleeper=$!
        trap 'kill "$sleeper" 2>/dev/null; exit 0' TERM
        wait "$sleeper"
        kill_tree TERM "$pid"
        sleep 5 &
        sleeper=$!
        wait "$sleeper"
        kill_tree KILL "$pid"
    ) >/dev/null 2>&1 &
    watcher=$!
    wait "$pid" 2>/dev/null
    rc=$?
    kill -TERM "$watcher" 2>/dev/null
    wait "$watcher" 2>/dev/null
    return "$rc"
}

# exec_cmd CMD...: run CMD, capture all output in LAST_OUT, status in LAST_RC.
exec_cmd() {
    SEQ=$((SEQ + 1))
    LAST_OUT="$WORK/out.$SEQ"
    vlog "$*"
    "$@" > "$LAST_OUT" 2>&1 < /dev/null
    LAST_RC=$?
}

# as_user USER HOME CREDS GUI CMD...: run CMD as USER. Credentials are put in
# the child's environment only, and only when CREDS is 1. GUI=1 attaches the
# command to the user's login session so a browser can open.
as_user() {
    local user=$1 home=$2 creds=$3 gui=$4 uid upath
    shift 4
    uid=$(id -u "$user" 2>/dev/null) || return 127
    upath="$SAFE_PATH:$home/.local/bin:$home/.armis/python/bin"
    if [ -n "$ARMIS_EXTRA_PATH" ]; then upath="$ARMIS_EXTRA_PATH:$upath"; fi
    if [ -n "$CLI_BIN" ]; then upath="$upath:$(dirname "$CLI_BIN")"; fi
    (
        if [ "$creds" = 1 ] && [ -n "$CRED_ID" ]; then
            # shellcheck disable=SC2030 # subshell-local on purpose: secrets never leak into this shell
            export ARMIS_CLIENT_ID="$CRED_ID" ARMIS_CLIENT_SECRET="$CRED_SECRET"
        fi
        if [ "$uid" = "$(id -u)" ]; then
            exec env PATH="$upath" HOME="$home" USER="$user" LOGNAME="$user" "$@" < /dev/null
        elif [ "$gui" = 1 ]; then
            exec launchctl asuser "$uid" sudo -n -H -u "$user" --preserve-env="$PRESERVE_ENV" \
                env PATH="$upath" HOME="$home" USER="$user" LOGNAME="$user" "$@" < /dev/null
        else
            exec sudo -n -H -u "$user" --preserve-env="$PRESERVE_ENV" \
                env PATH="$upath" HOME="$home" USER="$user" LOGNAME="$user" "$@" < /dev/null
        fi
    )
}

# user_cmd USER HOME CREDS GUI CMD...: as_user with captured output.
user_cmd() {
    local user=$1 home=$2 creds=$3 gui=$4
    shift 4
    SEQ=$((SEQ + 1))
    LAST_OUT="$WORK/out.$SEQ"
    vlog "as $user: $*"
    as_user "$user" "$home" "$creds" "$gui" "$@" > "$LAST_OUT" 2>&1
    LAST_RC=$?
}

# ---- JSON helper (JavaScript for Automation, ships with macOS) --------------

write_json_tool() {
    cat > "$WORK/json_tool.js" <<'JSEOF'
ObjC.import('Foundation');

function readFile(p) {
    var s = $.NSString.stringWithContentsOfFileEncodingError($(p), $.NSUTF8StringEncoding, $());
    return s.isNil() ? null : ObjC.unwrap(s);
}

function writeFile(p, text) {
    var ok = $(text).writeToFileAtomicallyEncodingError($(p), true, $.NSUTF8StringEncoding, $());
    if (!ok) throw new Error('cannot write ' + p);
}

// Comments and trailing commas outside strings, as VS Code's mcp.json allows.
function stripJsonc(s) {
    var out = '', i = 0, n = s.length, inStr = false, c;
    while (i < n) {
        c = s[i];
        if (inStr) {
            out += c;
            if (c === '\\') { out += s[i + 1] || ''; i += 2; continue; }
            if (c === '"') inStr = false;
            i++;
            continue;
        }
        if (c === '"') { inStr = true; out += c; i++; continue; }
        if (c === '/' && s[i + 1] === '/') { while (i < n && s[i] !== '\n') i++; continue; }
        if (c === '/' && s[i + 1] === '*') {
            i += 2;
            while (i < n && !(s[i] === '*' && s[i + 1] === '/')) i++;
            i += 2;
            continue;
        }
        out += c;
        i++;
    }
    var res = '', j, k;
    inStr = false;
    for (i = 0; i < out.length; i++) {
        c = out[i];
        if (inStr) {
            res += c;
            if (c === '\\') { res += out[i + 1] || ''; i++; continue; }
            if (c === '"') inStr = false;
            continue;
        }
        if (c === '"') { inStr = true; res += c; continue; }
        if (c === ',') {
            k = i + 1;
            while (k < out.length && /\s/.test(out[k])) k++;
            if (out[k] === '}' || out[k] === ']') continue;
        }
        res += c;
    }
    return res;
}

function load(p) {
    var t = readFile(p);
    if (t === null) throw new Error('cannot read ' + p);
    t = t.replace(/^﻿/, '');
    if (t.trim() === '') return {};
    var o = JSON.parse(stripJsonc(t));
    if (o === null || typeof o !== 'object' || Array.isArray(o)) throw new Error('top level is not an object');
    return o;
}

function line(fields) {
    return fields.map(function (x) { return String(x || '').replace(/[\u001f\n\r]+/g, ' '); }).join('\u001f');
}

function run(argv) {
    var cmd = argv[0], o, v, i;
    if (cmd === 'check') {
        load(argv[1]);
        return '';
    }
    if (cmd === 'keys') {
        o = load(argv[1]);
        v = o[argv[2]];
        if (v && typeof v === 'object' && !Array.isArray(v)) return Object.keys(v).sort().join('\n');
        return '';
    }
    if (cmd === 'delserver') {
        o = load(argv[1]);
        v = o[argv[2]];
        if (!v || typeof v !== 'object' || !v.hasOwnProperty(argv[3])) return 'absent';
        delete v[argv[3]];
        writeFile(argv[1], JSON.stringify(o, null, 2) + '\n');
        return 'removed';
    }
    if (cmd === 'doctor') {
        o = JSON.parse(readFile(argv[1]));
        return (o.checks || []).map(function (c) {
            return line([c.component, c.editor, c.name, c.status, c.detail, c.remediation]);
        }).join('\n');
    }
    // The --format json document of `armis-cli install` or `uninstall`.
    if (cmd === 'result') {
        o = JSON.parse(readFile(argv[1]));
        v = (o.clients || []).map(function (c) {
            var h = c.hook || {};
            return line([c.client, c.status, c.detail, h.status, h.detail]);
        });
        if (o.credentials) {
            v.push(line(['_credentials', o.credentials.status, (o.credentials.files || [])
                .filter(function (f) { return f.status === 'failed'; })
                .map(function (f) { return f.path + ': ' + f.detail; }).join('; ')]));
        }
        if (o.error) v.push(line(['_error', 'fail', o.error]));
        return v.join('\n');
    }
    // report TABLE OUT KEY VALUE...: the run report, from build_table rows.
    if (cmd === 'report') {
        o = {};
        for (i = 3; i + 1 < argv.length; i += 2) o[argv[i]] = argv[i] === 'exit_code' ? Number(argv[i + 1]) : argv[i + 1];
        o.components = (readFile(argv[1]) || '').split('\n').filter(Boolean).map(function (r) {
            var f = r.split('\u001f');
            return { user: f[0], component: f[1], detected: f[2], installed: f[3], auth: f[4], verified: f[5], action: f[6] };
        });
        writeFile(argv[2], JSON.stringify(o, null, 2) + '\n');
        return '';
    }
    throw new Error('unknown command ' + cmd);
}
JSEOF
    chmod 644 "$WORK/json_tool.js"
}

# jt CMD ARGS...: run the JSON helper; output in stdout, nonzero on invalid input.
jt() { osascript -l JavaScript "$WORK/json_tool.js" "$@" 2>/dev/null; }

# json_ok FILE: 0 if FILE is absent, empty, or parses as JSON (comments allowed).
json_ok() {
    [ -e "$1" ] || return 0
    jt check "$1" >/dev/null
}

# ---- per-client definitions -------------------------------------------------

# client_label CLIENT: the editor name `mcp doctor` uses.
client_label() {
    case $1 in
        cursor) echo "Cursor" ;;
        vscode) echo "VS Code" ;;
        vscode-insiders) echo "VS Code Insiders" ;;
        copilot) echo "Copilot CLI" ;;
        codex) echo "Codex CLI" ;;
        claude) echo "Claude Code" ;;
        antigravity) echo "Antigravity" ;;
        junie) echo "Junie" ;;
        windsurf) echo "Windsurf" ;;
        zed) echo "Zed" ;;
        cline) echo "Cline" ;;
        amazonq) echo "Amazon Q" ;;
        continue) echo "Continue" ;;
        roocode) echo "Roo Code" ;;
        claude-desktop) echo "Claude Desktop" ;;
    esac
}

client_from_doctor() { # client_from_doctor LABEL
    local c
    for c in $ALL_CLIENTS; do
        if [ "$(client_label "$c")" = "$1" ]; then echo "$c"; return; fi
    done
}

# client_detect_dir CLIENT HOME: the directory whose presence means
# "installed". For the editors armis-cli detects itself this is the directory
# of the MCP config it writes, as armis-cli checks.
client_detect_dir() {
    local as="$2/Library/Application Support"
    case $1 in
        cursor) echo "$2/.cursor" ;;
        vscode) echo "$as/Code/User" ;;
        vscode-insiders) echo "$as/Code - Insiders/User" ;;
        copilot) echo "$2/.copilot" ;;
        codex) echo "$2/.codex" ;;
        claude) echo "$2/.claude" ;;
        antigravity) echo "$2/.gemini/config" ;;
        junie) echo "$2/.junie/mcp" ;;
        windsurf) echo "$2/.codeium/windsurf" ;;
        zed) echo "$2/.config/zed" ;;
        cline) echo "$2/.cline/data/settings" ;;
        amazonq) echo "$2/.aws/amazonq" ;;
        continue) echo "$2/.continue" ;;
        roocode) echo "$as/Code/User/globalStorage/rooveterinaryinc.roo-cline/settings" ;;
        claude-desktop) echo "$as/Claude" ;;
    esac
}

# client_files CLIENT HOME: lines of "kind|path|topkey". Kinds: json (parsed
# before and after), toml and yaml (backed up only). topkey names the object
# holding servers.
client_files() {
    local as="$2/Library/Application Support"
    case $1 in
        cursor) printf 'json|%s|mcpServers\njson|%s|\n' "$2/.cursor/mcp.json" "$2/.cursor/hooks.json" ;;
        vscode) printf 'json|%s|servers\n' "$2/Library/Application Support/Code/User/mcp.json" ;;
        copilot) printf 'json|%s|mcpServers\njson|%s|\n' "$2/.copilot/mcp-config.json" "$2/.copilot/settings.json" ;;
        codex) printf 'toml|%s|\njson|%s|\n' "$2/.codex/config.toml" "$2/.codex/hooks.json" ;;
        claude) printf 'json|%s|\njson|%s|\njson|%s|\n' "$2/.claude/settings.json" \
            "$2/.claude/plugins/installed_plugins.json" "$2/.claude/plugins/known_marketplaces.json" ;;
        antigravity) printf 'json|%s|mcpServers\n' "$2/.gemini/config/mcp_config.json" ;;
        junie) printf 'json|%s|mcpServers\n' "$2/.junie/mcp/mcp.json" ;;
        vscode-insiders) printf 'json|%s|servers\n' "$as/Code - Insiders/User/mcp.json" ;;
        windsurf) printf 'json|%s|mcpServers\n' "$2/.codeium/windsurf/mcp_config.json" ;;
        zed) printf 'json|%s|context_servers\n' "$2/.config/zed/settings.json" ;;
        cline) printf 'json|%s|mcpServers\njson|%s|\n' "$2/.cline/data/settings/cline_mcp_settings.json" \
            "$as/Code/User/globalStorage/saoudrizwan.claude-dev/hooks.json" ;;
        amazonq) printf 'json|%s|mcpServers\n' "$2/.aws/amazonq/mcp.json" ;;
        continue) printf 'yaml|%s|\n' "$2/.continue/config.yaml" ;;
        roocode) printf 'json|%s|mcpServers\n' "$as/Code/User/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json" ;;
        claude-desktop) printf 'json|%s|mcpServers\n' "$as/Claude/claude_desktop_config.json" ;;
    esac
}

is_running() { # is_running CLIENT USER
    local uid
    uid=$(id -u "$2" 2>/dev/null) || return 1
    case $1 in
        cursor) pgrep -f -u "$uid" "Cursor.app/Contents/MacOS" >/dev/null 2>&1 ;;
        vscode | cline | roocode | continue) pgrep -f -u "$uid" "Visual Studio Code.app/Contents/MacOS" >/dev/null 2>&1 ;;
        vscode-insiders) pgrep -f -u "$uid" "Visual Studio Code - Insiders.app/Contents/MacOS" >/dev/null 2>&1 ;;
        windsurf) pgrep -f -u "$uid" "Windsurf.app/Contents/MacOS" >/dev/null 2>&1 ;;
        zed) pgrep -f -u "$uid" "Zed.app/Contents/MacOS" >/dev/null 2>&1 ;;
        claude-desktop) pgrep -f -u "$uid" "Claude.app/Contents/MacOS" >/dev/null 2>&1 ;;
        antigravity) pgrep -f -u "$uid" "Antigravity.app/Contents/MacOS" >/dev/null 2>&1 ;;
        claude) pgrep -x -u "$uid" claude >/dev/null 2>&1 ;;
        codex) pgrep -x -u "$uid" codex >/dev/null 2>&1 ;;
        *) return 1 ;;
    esac
}

# ---- backups ---------------------------------------------------------------

# Every write under a developer's home runs as that developer (as_user), never
# as root: the paths are theirs to symlink anywhere.

# backup_file USER HOME FILE LISTFILE: copy FILE to FILE.armis-bak.<ts> once per
# run and note it in LISTFILE as "orig<TAB>bak". A FILE that does not exist yet
# is noted as "orig<TAB>-" so a failed install's leftover can be deleted.
backup_file() {
    local user=$1 home=$2 f=$3 list=$4 bak
    if [ ! -e "$f" ] && [ ! -L "$f" ]; then
        printf '%s\t-\n' "$f" >> "$list"
        return 0
    fi
    [ -f "$f" ] || return 0
    bak="$f.armis-bak.$RUN_TS"
    if [ ! -e "$bak" ] && [ ! -L "$bak" ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
            log "[dry-run] would back up $f to $bak"
            return 0
        fi
        # shellcheck disable=SC2016 # expanded by the inner shell
        as_user "$user" "$home" 0 0 /bin/sh -c 'umask 077; cp -p "$1" "$2"' sh "$f" "$bak" || return 1
    fi
    printf '%s\t%s\n' "$f" "$bak" >> "$list"
}

# norm_sum FILE: checksum ignoring timestamps the installers refresh.
norm_sum() {
    [ -f "$1" ] || { echo none; return; }
    grep -v -e '"installedAt"' -e '"lastUpdated"' "$1" | shasum -a 256 | awk '{print $1}'
}

# drop_unchanged USER HOME LISTFILE: delete backups whose original did not change.
drop_unchanged() {
    local orig bak
    while IFS=$'\t' read -r orig bak; do
        [ -f "$bak" ] || continue
        if [ -f "$orig" ] && [ "$(norm_sum "$orig")" = "$(norm_sum "$bak")" ]; then
            as_user "$1" "$2" 0 0 /bin/rm -f "$bak"
        fi
    done < "$3"
}

# ---- credentials -----------------------------------------------------------

load_credentials() {
    local f owner mode id="" secret=""
    # shellcheck disable=SC2031 # the export in as_user is deliberately subshell-local
    CRED_ID="${ARMIS_CLIENT_ID:-}"
    # shellcheck disable=SC2031
    CRED_SECRET="${ARMIS_CLIENT_SECRET:-}"
    unset ARMIS_CLIENT_ID ARMIS_CLIENT_SECRET
    f=$ARMIS_CREDENTIALS_FILE
    if [ -n "$f" ] && { [ -z "$CRED_ID" ] || [ -z "$CRED_SECRET" ]; }; then
        [ -f "$f" ] || die_usage "ARMIS_CREDENTIALS_FILE not found: $f"
        owner=$(stat -f %u "$f")
        mode=$(stat -f %Lp "$f")
        if [ "$owner" != "$(id -u)" ]; then
            die_usage "credentials file $f must be owned by the user running this script"
        fi
        case $mode in
            600 | 400) ;;
            *) die_usage "credentials file $f has mode $mode; it must be 600 or 400" ;;
        esac
        id=$(sed -n 's/^ARMIS_CLIENT_ID=//p' "$f" | head -n 1)
        secret=$(sed -n 's/^ARMIS_CLIENT_SECRET=//p' "$f" | head -n 1)
        [ -n "$CRED_ID" ] || CRED_ID=$id
        [ -n "$CRED_SECRET" ] || CRED_SECRET=$secret
    fi
    if [ -n "$CRED_ID$CRED_SECRET" ] && { [ -z "$CRED_ID" ] || [ -z "$CRED_SECRET" ]; }; then
        die_usage "set both ARMIS_CLIENT_ID and ARMIS_CLIENT_SECRET (or neither)"
    fi
    case "$CRED_ID$CRED_SECRET" in
        *$'\n'* | *$'\r'*) die_usage "client credentials must not contain newlines" ;;
    esac
    REDACT_SECRET=$CRED_SECRET
}

# drop_ambient_credentials: for runs that must not authenticate with client
# credentials (sso, uninstall). JWT credentials in the environment would win over
# SSO in every armis-cli child and would reach them through sudo --preserve-env.
drop_ambient_credentials() {
    # shellcheck disable=SC2031
    REDACT_SECRET="${ARMIS_CLIENT_SECRET:-}"
    unset ARMIS_CLIENT_ID ARMIS_CLIENT_SECRET
}

# ---- preflight --------------------------------------------------------------

fatal() { # fatal CODE MESSAGE
    warn "$2"
    rec "-" preflight installed fail
    rec "-" preflight action "$2"
    FORCED_EXIT=$1
    finish
}

api_base() {
    if [ -n "${ARMIS_API_URL:-}" ]; then
        printf '%s' "$ARMIS_API_URL"
    elif [ "$ARMIS_REGION" = eu1 ]; then
        printf '%s' "https://eu.moose.armis.com"
    else
        printf '%s' "https://moose.armis.com"
    fi
}

stage_preflight() {
    local os ver major arch translated free dir target code url name
    log "Preflight"
    os=$(uname -s)
    [ "$os" = Darwin ] || fatal 3 "unsupported OS: $os (this script is for macOS)"
    ver=$(sw_vers -productVersion 2>/dev/null || echo 0)
    major=${ver%%.*}
    if [ "${major:-0}" -lt 12 ] 2>/dev/null; then
        fatal 3 "macOS $ver is not supported (12 or later is required)"
    fi
    arch=$(uname -m)
    translated=$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)
    log "macOS $ver on $arch$([ "$translated" = 1 ] && echo ' (under Rosetta)')"

    for name in curl git osascript; do
        has "$name" || fatal 3 "$name is required but was not found"
    done
    if [ "$IS_ROOT" -eq 1 ]; then
        for name in dscl launchctl sudo; do
            has "$name" || fatal 3 "$name is required when running as root but was not found"
        done
    fi

    # Uninstall downloads nothing and writes nothing new.
    [ "$DO_UNINSTALL" -eq 0 ] || return 0

    dir=$CLI_DIR
    target=$dir
    while [ ! -d "$target" ] && [ "$target" != / ]; do target=$(dirname "$target"); done
    free=$(df -k "$target" | awk 'NR == 2 { print int($4 / 1024) }')
    if [ "${free:-0}" -lt 500 ]; then
        fatal 3 "less than 500 MB free on the volume holding $dir (${free:-0} MB)"
    fi
    if [ "$DRY_RUN" -eq 0 ] && [ ! -w "$target" ]; then
        fatal 3 "$dir is not writable by $(id -un)"
    fi

    resolve_proxy
    import_corporate_ca
    check_hosts
    fetch_chain_top
    find_corporate_root "$SYSTEM_KEYCHAIN" "$CA_DIR"
}

# ---- proxy and network --------------------------------------------------------

# mask_url URL: URL with any user:password@ replaced by ***@.
mask_url() { printf '%s' "$1" | sed -E 's#://[^/@]*@#://***@#'; }

# setup_hosts: the hosts this setup and the tools it installs connect to, one
# "name|url|required" per line. A required host that fails stops the run.
# The armis-cli download hosts are required only when armis-cli has to be
# downloaded.
setup_hosts() {
    local download=0
    if [ "$ARMIS_CLI_VERSION" = latest ] || ! cli_version_ok; then download=1; fi
    printf 'Armis API|%s|1\n' "$(api_base)"
    printf 'GitHub releases|https://github.com/%s/releases|%s\n' "$REPO" "$download"
    printf 'GitHub release downloads|https://release-assets.githubusercontent.com|0\n'
    [ -n "$ARMIS_INSTALLER_URL" ] || printf 'GitHub raw files|https://raw.githubusercontent.com|%s\n' "$download"
    printf 'MCP server download|https://codeload.github.com|0\n'
    printf 'Python packages|https://pypi.org/simple/|0\n'
    printf 'Python package files|https://files.pythonhosted.org|0\n'
    printf 'Scan uploads (S3)|https://s3.amazonaws.com|0\n'
}

host_of() { local h=${1#*://}; h=${h%%/*}; printf '%s' "${h%%:*}"; }

# scutil_value KEY: a scalar from `scutil --proxy`.
scutil_value() { awk -v k="$1" '$1 == k && $2 == ":" { print $3; exit }' "$WORK/scutil-proxy"; }

# scutil_exceptions: the bypass list as NO_PROXY entries (*.corp becomes .corp;
# partial IP ranges such as 169.254/16 cannot be expressed and are left out).
scutil_exceptions() {
    awk '/ExceptionsList : <array>/ { on = 1; next } on && /}/ { on = 0 } on && $2 == ":" { print $3 }' "$WORK/scutil-proxy" |
        sed -e 's/^\*\./\./' | grep -Ev '/|\*' | paste -sd, -
}

# PAC_JS evaluates a PAC file for a list of hosts and prints "host<TAB>result".
# It runs in jsc, which has no ObjC bridge. The jsc shell functions are removed
# before the PAC runs, but jsc has more ways to reach files (a new realm has
# them all again), so eval_pac also runs it under PAC_SANDBOX. dnsResolve
# answers only for the hosts given (host=ip arguments); myIpAddress is passed in.
# shellcheck disable=SC2016 # JavaScript
PAC_JS='var args = arguments, pacText = readFile(args[0]), myIp = args[1], ips = {}, hosts = [], emit = print, i;
for (i = 2; i < args.length; i++) {
    var kv = args[i].split("=");
    hosts.push(kv[0]);
    if (kv[1]) ips[kv[0]] = kv[1];
}
["readFile", "writeFile", "read", "load", "loadString", "run", "runString", "readline", "print", "printErr", "debug", "describe", "describeArray", "$", "$262", "createGlobalObject", "evalScript", "detachArrayBuffer", "setTimeout", "gc", "fullGC", "edenGC", "jscOptions", "callerSourceOrigin", "quit", "abort"].forEach(function (n) {
    try { globalThis[n] = undefined; } catch (e) {}
});
function isPlainHostName(h) { return h.indexOf(".") < 0; }
function dnsDomainIs(h, d) { return h.length >= d.length && h.substring(h.length - d.length) === d; }
function localHostOrDomainIs(h, hd) { return h === hd || hd.lastIndexOf(h + ".", 0) === 0; }
function isValidIpAddress(a) { return /^\d{1,3}(\.\d{1,3}){3}$/.test(a); }
function dnsResolve(h) { return isValidIpAddress(h) ? h : (ips[h] || null); }
function isResolvable(h) { return dnsResolve(h) !== null || hosts.indexOf(h) >= 0; }
function myIpAddress() { return myIp; }
function dnsDomainLevels(h) { return h.split(".").length - 1; }
function convertAddr(a) { var b = a.split("."); return ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0; }
function isInNet(h, pat, mask) {
    var a = dnsResolve(h);
    if (!a || !isValidIpAddress(pat) || !isValidIpAddress(mask)) return false;
    return (convertAddr(a) & convertAddr(mask)) >>> 0 === (convertAddr(pat) & convertAddr(mask)) >>> 0;
}
function shExpMatch(s, p) {
    return new RegExp("^" + p.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$").test(s);
}
function weekdayRange() { return true; }
function dateRange() { return true; }
function timeRange() { return true; }
function alert() {}
(0, eval)(pacText);
hosts.forEach(function (h) { emit(h + "\t" + String(FindProxyForURL("https://" + h + "/", h))); });'

# PAC_SANDBOX: the sandbox-exec profile jsc runs the PAC file in. No network,
# no writes, and reads only of the system and of the WORK directory.
PAC_SANDBOX='(version 1)
(allow default)
(deny network*)
(deny file-write* (require-not (literal "/dev/null")))
(deny file-read-data (require-not (require-any (literal "/") (literal "/private") (literal "/private/tmp")
    (subpath "/System") (subpath "/usr") (subpath "/private/var/db") (subpath "/dev") (subpath (param "WORK")))))'

my_ip() {
    local ifc ip
    ifc=$(route -n get default 2>/dev/null | awk '/interface:/ { print $2; exit }')
    [ -z "$ifc" ] || ip=$(ipconfig getifaddr "$ifc" 2>/dev/null)
    printf '%s' "${ip:-127.0.0.1}"
}

resolve_ipv4() { dscacheutil -q host -a name "$1" 2>/dev/null | awk '$1 == "ip_address:" { print $2; exit }'; }

# eval_pac URL: run the PAC file at URL for the setup hosts into $WORK/pac.out.
eval_pac() {
    local url=$1 h args=""
    case $url in http://* | https://* | file://*) ;; *) PAC_ERR="unsupported PAC URL $url"; return 1 ;; esac
    # The PAC file is usually served inside the network, so it is fetched directly.
    if ! curl -fsSL --noproxy '*' --connect-timeout 10 --max-time 20 --max-filesize 1048576 \
        -o "$WORK/proxy.pac" "$url" 2> "$WORK/pac.err"; then
        PAC_ERR="could not download $url: $(tail -n 1 "$WORK/pac.err")"
        return 1
    fi
    chmod 644 "$WORK/proxy.pac"
    printf '%s' "$PAC_JS" > "$WORK/pac.js"
    chmod 644 "$WORK/pac.js"
    for h in $(setup_hosts | while IFS='|' read -r _ u _; do host_of "$u"; echo; done | sort -u); do
        args="$args $h=$(resolve_ipv4 "$h")"
    done
    if [ ! -x "$JSC" ]; then PAC_ERR="$JSC is missing"; return 1; fi
    local runner="" work
    [ "$IS_ROOT" -eq 0 ] || runner="sudo -n -u nobody"
    work=$(cd "$WORK" && pwd -P)
    printf '%s\n' "$PAC_SANDBOX" > "$WORK/pac.sb"
    chmod 644 "$WORK/pac.sb"
    if "$SANDBOX_EXEC" -f "$WORK/pac.sb" -D "WORK=$work" /usr/bin/true 2> /dev/null; then
        runner="$runner $SANDBOX_EXEC -f $WORK/pac.sb -D WORK=$work"
    elif [ "$IS_ROOT" -eq 1 ]; then
        warn "cannot sandbox the PAC file (this script already runs in a sandbox); it is evaluated as nobody"
    else
        PAC_ERR="cannot sandbox the PAC file at $url (this script already runs in a sandbox)"
        return 1
    fi
    # shellcheck disable=SC2086 # runner and args are word lists
    if ! with_timeout 15 $runner "$JSC" "$WORK/pac.js" -- "$WORK/proxy.pac" "$(my_ip)" $args > "$WORK/pac.out" 2> "$WORK/pac.err" \
        || [ ! -s "$WORK/pac.out" ]; then
        PAC_ERR="the PAC file at $url could not be evaluated: $(head -n 1 "$WORK/pac.err")"
        return 1
    fi
}

# proxy_reachable URL: whether a TCP connection to the proxy at URL opens.
# Answers are cached for the run.
proxy_reachable() {
    local hp=${1#*://} host port
    hp=${hp##*@}
    host=${hp%%:*}
    port=${hp##*:}
    [ "$port" != "$hp" ] || port=80
    case " $PROXY_UP " in *" $host:$port "*) return 0 ;; esac
    case " $PROXY_DOWN " in *" $host:$port "*) return 1 ;; esac
    if nc -z -G 3 "$host" "$port" >/dev/null 2>&1; then
        PROXY_UP="$PROXY_UP $host:$port"
        return 0
    fi
    PROXY_DOWN="$PROXY_DOWN $host:$port"
    return 1
}

# pac_choice RESULT: set PAC_CHOICE to the proxy URL to use for one
# FindProxyForURL answer, or to DIRECT: the first entry that is DIRECT or a
# reachable HTTP(S) proxy. When
# no proxy listed can be reached, the first one (so the network check names
# the problem). SOCKS entries are skipped; a list of only those fails.
pac_choice() {
    local entry url fallback=""
    local IFS=';'
    for entry in $1; do
        entry=$(printf '%s' "$entry" | awk '{ $1 = $1; print }')
        case $entry in
            DIRECT) PAC_CHOICE=DIRECT; return 0 ;;
            "PROXY "* | "HTTP "*) url="http://${entry#* }" ;;
            "HTTPS "*) url="https://${entry#* }" ;;
            *) continue ;;
        esac
        if proxy_reachable "$url"; then PAC_CHOICE=$url; return 0; fi
        [ -n "$fallback" ] || fallback=$url
    done
    PAC_CHOICE=$fallback
    [ -n "$fallback" ]
}

# proxy_from_pac URL: set PROXY_URL and PROXY_NO_PROXY from the PAC file's
# answer for each setup host. armis-cli and the MCP server take one proxy: when
# the PAC file names several, the Armis API's is used for every host, and the
# network check shows which hosts it cannot reach. Stops the run when the
# answers cannot be turned into a proxy.
proxy_from_pac() {
    local host result proxies="" direct="" n chosen="" api_host
    api_host=$(host_of "$(api_base)")
    PAC_ERR=""
    eval_pac "$1" || fatal 3 "$PAC_ERR; set ARMIS_PROXY to the proxy to use (or none)"
    while IFS=$'\t' read -r host result; do
        [ -n "$host" ] || continue
        pac_choice "$result" \
            || fatal 3 "the PAC file answers '$result' for $host, which armis-cli cannot use; set ARMIS_PROXY to an HTTP proxy (or none)"
        case $PAC_CHOICE in
            DIRECT) direct="${direct:+$direct,}$host" ;;
            *)
                proxies="$proxies $PAC_CHOICE"
                if [ "$host" = "$api_host" ] || [ -z "$chosen" ]; then chosen=$PAC_CHOICE; fi ;;
        esac
        vlog "PAC: $host -> $result (using $PAC_CHOICE)"
    done < "$WORK/pac.out"
    # shellcheck disable=SC2086 # one proxy per word
    proxies=$(printf '%s\n' $proxies | sort -u | sed '/^$/d')
    n=$(printf '%s' "$proxies" | grep -c .)
    if [ "$n" -gt 1 ]; then
        warn "the PAC file sends the setup hosts through different proxies ($(printf '%s' "$proxies" | paste -sd, -)); armis-cli and the MCP server take one, so $chosen is used for all of them. Set ARMIS_PROXY to choose another"
        proxies=$chosen
    fi
    PROXY_URL=$proxies
    [ -z "$PROXY_URL" ] || PROXY_NO_PROXY=$direct
}

# wpad_candidates: the PAC URLs proxy auto-discovery tries: the DHCP answer
# (option 252), then wpad.<domain> for each DNS search domain and its parents.
# It stops at the organisation's domain: never wpad.<tld>, nor a ccTLD's
# shared level such as ac.il or co.uk, which anyone can register under.
wpad_candidates() {
    local ifc d
    ifc=$(route -n get default 2>/dev/null | awk '/interface:/ { print $2; exit }')
    [ -z "$ifc" ] || ipconfig getoption "$ifc" 252 2>/dev/null | awk 'NF { print $1; exit }'
    scutil --dns 2>/dev/null |
        awk '$1 == "search" && $2 ~ /^domain/ { print $NF } $1 == "domain" && $2 == ":" { print $3 }' |
        grep -Ev '(^|\.)(arpa|local)$' | awk '!seen[$0]++' |
        while read -r d; do
            while :; do
                case $d in *.*) ;; *) break ;; esac
                printf 'http://wpad.%s/wpad.dat\n' "$d"
                d=${d#*.}
                case $d in *.*) ;; *) break ;; esac
                ! matches "$d" '^(ac|co|com|edu|gov|net|org|or|ne|go)\.[a-z]{2}$' || break
            done
        done | awk '!seen[$0]++'
}

# discover_wpad: print the first auto-discovery URL that serves a PAC file.
discover_wpad() {
    local url
    for url in $(wpad_candidates); do
        vlog "WPAD: trying $url"
        if curl -fsS --noproxy '*' --connect-timeout 3 --max-time 5 --max-filesize 1048576 \
            -o "$WORK/wpad.pac" "$url" 2>/dev/null && grep -q FindProxyForURL "$WORK/wpad.pac"; then
            printf '%s' "$url"
            return 0
        fi
    done
    return 1
}

# resolve_proxy: decide the proxy (explicit, environment, PAC or static system
# proxy) and export it so curl and armis-cli use it during this run.
resolve_proxy() {
    local pac host port
    if [ "$ARMIS_PROXY" = none ]; then
        unset HTTPS_PROXY https_proxy HTTP_PROXY http_proxy ALL_PROXY all_proxy
        PROXY_SOURCE=none
    elif [ -n "$ARMIS_PROXY" ]; then
        PROXY_URL=$ARMIS_PROXY
        PROXY_SOURCE=ARMIS_PROXY
        PROXY_NO_PROXY=${NO_PROXY:-${no_proxy:-}}
    elif [ -n "${HTTPS_PROXY:-${https_proxy:-}}" ]; then
        PROXY_URL=${HTTPS_PROXY:-${https_proxy:-}}
        PROXY_SOURCE=HTTPS_PROXY
        PROXY_NO_PROXY=${NO_PROXY:-${no_proxy:-}}
    else
        scutil --proxy > "$WORK/scutil-proxy" 2>/dev/null || : > "$WORK/scutil-proxy"
        pac=""
        [ "$(scutil_value ProxyAutoConfigEnable)" != 1 ] || pac=$(scutil_value ProxyAutoConfigURLString)
        if [ -n "$pac" ]; then
            proxy_from_pac "$pac"
            PROXY_SOURCE="PAC file $pac"
        elif [ "$(scutil_value HTTPSEnable)" = 1 ]; then
            host=$(scutil_value HTTPSProxy)
            port=$(scutil_value HTTPSPort)
            if [ -n "$host" ]; then
                PROXY_URL="http://$host:${port:-80}"
                PROXY_SOURCE="macOS proxy settings"
                PROXY_NO_PROXY=$(scutil_exceptions)
            fi
        elif [ "$(scutil_value ProxyAutoDiscoveryEnable)" = 1 ]; then
            if pac=$(discover_wpad); then
                proxy_from_pac "$pac"
                PROXY_SOURCE="WPAD $pac"
            else
                warn "macOS proxy auto-discovery (WPAD) is on, but no PAC file was found through DHCP or wpad.<domain>; set ARMIS_PROXY if the network needs a proxy"
            fi
        elif [ "$(scutil_value HTTPEnable)" = 1 ] && [ -n "$(scutil_value HTTPProxy)" ]; then
            # macOS sends HTTPS direct when only the Web (HTTP) proxy is set.
            HTTP_ONLY_PROXY="http://$(scutil_value HTTPProxy):$(scutil_value HTTPPort)"
            HTTP_ONLY_PROXY=${HTTP_ONLY_PROXY%:}
            warn "macOS has a Web (HTTP) proxy, $HTTP_ONLY_PROXY, but no Secure Web (HTTPS) proxy, so HTTPS connects directly; if that proxy also carries HTTPS, set ARMIS_PROXY=$HTTP_ONLY_PROXY"
        fi
    fi
    if [ -z "$PROXY_URL" ]; then
        log "proxy: none (direct connection)"
        return 0
    fi
    case $PROXY_URL in *://*) ;; *) PROXY_URL="http://$PROXY_URL" ;; esac
    matches "$PROXY_URL" '^https?://([^/@[:space:]]+@)?[A-Za-z0-9.-]+(:[0-9]{1,5})?/?$' \
        || fatal 3 "the proxy '$(mask_url "$PROXY_URL")' from $PROXY_SOURCE is not an http(s)://host:port URL"
    PROXY_URL=${PROXY_URL%/}
    if [ -n "$ARMIS_NO_PROXY" ]; then PROXY_NO_PROXY="${PROXY_NO_PROXY:+$PROXY_NO_PROXY,}$ARMIS_NO_PROXY"; fi
    case ",$PROXY_NO_PROXY," in *,localhost,*) ;; *) PROXY_NO_PROXY="${PROXY_NO_PROXY:+$PROXY_NO_PROXY,}localhost,127.0.0.1" ;; esac
    export HTTPS_PROXY="$PROXY_URL" HTTP_PROXY="$PROXY_URL" NO_PROXY="$PROXY_NO_PROXY"
    unset https_proxy http_proxy no_proxy
    log "proxy: $(mask_url "$PROXY_URL") from $PROXY_SOURCE (NO_PROXY=$PROXY_NO_PROXY)"
}

# cert_issuer URL: who issued the certificate URL presents, read without verifying it.
cert_issuer() {
    curl -sS -k -o /dev/null -w '%{certs}' --connect-timeout 10 --max-time 20 "$1" 2>/dev/null |
        awk -F'Issuer:' 'NF > 1 { print $2; exit }' | sed -E 's/.*CN ?= ?//; s/,.*//'
}

# proxy_signin_problem NAME HOST: what to do about a 407, by the sign-in
# schemes the proxy offers (Proxy-Authenticate in $WORK/curl.headers).
# armis-cli, pip and the MCP server can send Basic credentials from the proxy URL only.
proxy_signin_problem() {
    local name=$1 host=$2 schemes
    schemes=$(awk 'tolower($1) == "proxy-authenticate:" { print $2 }' "$WORK/curl.headers" 2>/dev/null | tr -d '\r' | sort -u | paste -sd, -)
    case $PROXY_URL in
        *://*@*)
            echo "the proxy rejected the user name and password in the proxy URL (HTTP 407) for $name; check them, or ask IT to allow $host without proxy sign-in"
            return ;;
    esac
    case ",$(printf '%s' "$schemes" | tr '[:upper:]' '[:lower:]')," in
        *,basic,*)
            echo "the proxy asks for a user name and password (HTTP 407, Basic) for $name. Set ARMIS_PROXY=http://USER:PASSWORD@<proxy>:<port> (a service account: it is saved in each developer's ~/.armis/network.env, mode 0600), or ask IT to allow $host without proxy sign-in" ;;
        *)
            echo "the proxy asks for a sign-in (HTTP 407: $(signin_names "$schemes")) for $name, which armis-cli and the MCP server cannot answer. Ask IT to allow $host without proxy sign-in, or run $(signin_helper "$schemes") on the Mac and set ARMIS_PROXY to it" ;;
    esac
}

# signin_names SCHEMES: "NTLM or Negotiate (Kerberos)" from "NTLM,Negotiate".
signin_names() {
    [ -n "$1" ] || { printf 'no scheme named'; return; }
    printf '%s' "$1" | sed -e 's/Negotiate/Negotiate (Kerberos)/' -e 's/,/ or /g'
}

# signin_helper SCHEMES: the local proxy that can answer them on macOS. Px's
# macOS build has no NTLM, and cntlm has no Kerberos.
signin_helper() {
    case ",$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')," in
        *,ntlm,*) printf 'cntlm (brew install cntlm) with a domain account' ;;
        *,negotiate,* | *,kerberos,*) printf "Px (pip install px-proxy) with the Mac's Kerberos ticket" ;;
        *) printf 'a local signing-in proxy (cntlm for NTLM, Px for Kerberos)' ;;
    esac
}

# diagnose_host NAME URL: empty if URL answers through the proxy settings in use,
# else a one-line explanation.
diagnose_host() {
    local name=$1 url=$2 res rc code connect ctype issuer via=""
    [ -z "$PROXY_URL" ] || via=" through the proxy $(mask_url "$PROXY_URL")"
    if [ -n "${SSL_CERT_FILE:-}" ]; then
        res=$(curl -sS -o /dev/null -D "$WORK/curl.headers" -w '%{http_code}|%{http_connect}|%{content_type}' --connect-timeout 10 --max-time 20 \
            --cacert "$SSL_CERT_FILE" "$url" 2> "$WORK/curl.err")
    else
        res=$(curl -sS -o /dev/null -D "$WORK/curl.headers" -w '%{http_code}|%{http_connect}|%{content_type}' --connect-timeout 10 --max-time 20 \
            "$url" 2> "$WORK/curl.err")
    fi
    rc=$?
    IFS='|' read -r code connect ctype <<< "$res"
    if [ "$connect" = 407 ] || [ "$code" = 407 ]; then
        proxy_signin_problem "$name" "$(host_of "$url")"
        return
    fi
    case $rc in
        0)
            case $code:$ctype in
                403:text/html*) echo "$name answered HTTP 403 with a web page$via, which usually means a proxy or firewall blocks $(host_of "$url"); ask IT to allow it" ;;
            esac
            return ;;
        35 | 51 | 58 | 60 | 77 | 83 | 90 | 91)
            issuer=$(cert_issuer "$url")
            echo "the TLS certificate for $(host_of "$url") is issued by \"${issuer:-unknown}\", which this Mac does not trust$via. If that is your TLS-inspecting proxy, set ARMIS_CA_FILE to its root CA, or ask IT to deploy it to the macOS Keychain" ;;
        5) echo "cannot resolve the proxy host in $(mask_url "$PROXY_URL"); check ARMIS_PROXY or the macOS proxy settings" ;;
        6) echo "cannot resolve $(host_of "$url") (DNS)$via" ;;
        7) echo "cannot connect to $(host_of "$url")$via: refused or no route; a firewall may block it${HTTP_ONLY_PROXY:+ (macOS has only a Web (HTTP) proxy, $HTTP_ONLY_PROXY: if it also carries HTTPS, set ARMIS_PROXY=$HTTP_ONLY_PROXY)}" ;;
        28)
            if grep -q 'SSL connection timeout' "$WORK/curl.err"; then
                echo "the TLS handshake with $(host_of "$url") timed out$via; a TLS-inspecting proxy or firewall may be holding it. Ask IT to allow $(host_of "$url")"
            else
                echo "connecting to $(host_of "$url") timed out$via; a firewall may be dropping the connection"
            fi ;;
        56) echo "the proxy refused the connection to $(host_of "$url") (HTTP ${connect:-?}); ask IT to allow it" ;;
        *) echo "cannot reach $url$via (curl exit $rc: $(tail -n 1 "$WORK/curl.err"))" ;;
    esac
}

# check_hosts: test every setup host the way the installed tools will reach
# it. Failures are reported per host; a required host that fails stops the run.
check_hosts() {
    local name url required problem stop=""
    while IFS='|' read -r name url required; do
        [ -n "$name" ] || continue
        problem=$(diagnose_host "$name" "$url")
        if [ -z "$problem" ]; then
            vlog "reachable: $url"
            continue
        fi
        warn "$problem"
        if [ "$required" = 1 ]; then
            rec "-" "network: $name" installed fail
            stop="${stop:+$stop, }$name"
        else
            rec "-" "network: $name" installed warn
        fi
        rec "-" "network: $name" action "$problem"
    done <<< "$(setup_hosts)"
    if [ -n "$stop" ]; then
        case $stop in *"GitHub raw files"*) stop="$stop (ARMIS_INSTALLER_URL can point to an internal copy of the installer)" ;; esac
        fatal 3 "cannot continue without $stop; see the network rows"
    fi
}

# write_network_env USER HOME: save the proxy in ~/.armis/network.env. A file
# this script wrote earlier is removed only with ARMIS_PROXY=none: a PAC file
# answers DIRECT off site, and a re-run there must not drop the office proxy.
write_network_env() {
    local user=$1 home=$2 f="$2/.armis/network.env" content
    if [ -z "$PROXY_URL" ]; then
        if [ -f "$f" ] && grep -qxF "$NETWORK_ENV_MARK" "$f"; then
            if [ "$ARMIS_PROXY" != none ]; then
                log "[$user] kept $f: no proxy found on this network; set ARMIS_PROXY=none to remove it"
                return 0
            fi
            if [ "$DRY_RUN" -eq 1 ]; then log "[dry-run] would remove $f"; return 0; fi
            as_user "$user" "$home" 0 0 /bin/rm -f "$f" && log "[$user] removed $f (ARMIS_PROXY=none)"
        fi
        return 0
    fi
    content="$NETWORK_ENV_MARK
# Proxy for armis-cli and the Armis MCP server, from $PROXY_SOURCE.
# They use it only while it can be reached, and connect directly otherwise.
HTTPS_PROXY=$PROXY_URL
HTTP_PROXY=$PROXY_URL
NO_PROXY=$PROXY_NO_PROXY"
    if [ "$DRY_RUN" -eq 1 ]; then
        log "[dry-run] would write $f (HTTPS_PROXY=$(mask_url "$PROXY_URL"))"
        return 0
    fi
    # shellcheck disable=SC2016 # expanded by the inner shell
    if as_user "$user" "$home" 0 0 /bin/sh -c 'umask 077; mkdir -p "$(dirname "$1")" && printf "%s\n" "$2" > "$1.tmp" && mv -f "$1.tmp" "$1"' sh "$f" "$content"; then
        rec "$user" network-env installed ok
    else
        rec "$user" network-env installed warn
        rec "$user" network-env action "could not write $f; armis-cli and the MCP server will not use the proxy"
    fi
}

remove_network_env() { # remove_network_env USER HOME
    local f="$2/.armis/network.env"
    [ -f "$f" ] && grep -qxF "$NETWORK_ENV_MARK" "$f" || return 0
    if [ "$DRY_RUN" -eq 1 ]; then log "[dry-run] would remove $f"; return 0; fi
    as_user "$1" "$2" 0 0 /bin/rm -f "$f"
}

# ---- corporate root CA --------------------------------------------------------

# CA_DIR holds the corporate roots this run knows (ARMIS_CA_FILE, and a root
# found in the System keychain), one PEM file each, named by SHA-1 fingerprint.

cert_cn() { # cert_cn PEM
    /usr/bin/openssl x509 -noout -subject -in "$1" 2>/dev/null | sed -E 's/.*CN ?= ?//; s/[\/,].*//'
}

# add_certs FILE DIR: each certificate in FILE (PEM, one or more, or DER) as
# DIR/<fingerprint>.pem. Fails when FILE holds none.
add_certs() {
    local file=$1 dir=$2 parts="$WORK/certs.$$" c fp found=1
    rm -rf "$parts"
    mkdir -p "$parts" "$dir"
    if grep -q -- '-----BEGIN CERTIFICATE-----' "$file" 2>/dev/null; then
        awk -v d="$parts" '/-----BEGIN CERTIFICATE-----/ { n++; f = d "/" n ".pem" }
            f { print > f }
            /-----END CERTIFICATE-----/ { close(f); f = "" }' "$file"
    else
        /usr/bin/openssl x509 -inform DER -in "$file" -out "$parts/1.pem" 2>/dev/null || { rm -rf "$parts"; return 1; }
    fi
    for c in "$parts"/*.pem; do
        [ -f "$c" ] || continue
        fp=$(/usr/bin/openssl x509 -noout -fingerprint -sha1 -in "$c" 2>/dev/null | sed 's/.*=//; s/://g')
        [ -n "$fp" ] || { found=1; break; }
        /usr/bin/openssl x509 -in "$c" -out "$dir/$fp.pem" 2>/dev/null && found=0
    done
    rm -rf "$parts"
    return "$found"
}

ca_names() { # ca_names DIR: "A", "B"
    local c out=""
    for c in "$1"/*.pem; do
        [ -f "$c" ] || continue
        out="${out:+$out, }\"$(cert_cn "$c")\""
    done
    printf '%s' "$out"
}

# import_corporate_ca: trust the roots in ARMIS_CA_FILE before the setup hosts
# are tested. macOS asks a person to approve a trust change, even from root.
import_corporate_ca() {
    local f=$ARMIS_CA_FILE c name where
    [ -n "$f" ] || return 0
    add_certs "$f" "$CA_DIR" || fatal 3 "ARMIS_CA_FILE $f is not a PEM or DER certificate"
    for c in "$CA_DIR"/*.pem; do
        name=$(cert_cn "$c")
        if "$SECURITY" verify-cert -c "$c" -L -q -p basic > /dev/null 2>&1; then
            vlog "the CA \"$name\" is already trusted"
            continue
        fi
        if [ "$DRY_RUN" -eq 1 ]; then log "[dry-run] would trust the CA \"$name\""; continue; fi
        local trust_args
        if [ "$IS_ROOT" -eq 1 ]; then
            trust_args=(-d -r trustRoot -k "$SYSTEM_KEYCHAIN")
            where="the System keychain"
        elif [ "$NONINTERACTIVE" -eq 1 ]; then
            rec "-" corporate-ca installed warn
            rec "-" corporate-ca action "the CA \"$name\" is not trusted, and macOS asks the user to approve trusting it: run this script in a terminal, or ask IT to deploy the CA with an MDM certificate profile"
            continue
        else
            trust_args=(-r trustRoot -k "$HOME/Library/Keychains/login.keychain-db")
            where="your login keychain"
        fi
        log "trusting the CA \"$name\" in $where: approve it when macOS asks"
        if with_timeout 180 "$SECURITY" add-trusted-cert "${trust_args[@]}" "$c" > "$WORK/ca.out" 2>&1 < /dev/null \
            && "$SECURITY" verify-cert -c "$c" -L -q -p basic > /dev/null 2>&1; then
            log "trusted the CA \"$name\" in $where"
            rec "-" corporate-ca installed ok
        else
            vlog "security add-trusted-cert: $(tail -n 1 "$WORK/ca.out")"
            rec "-" corporate-ca installed warn
            rec "-" corporate-ca action "could not trust the CA \"$name\" in $where (not approved, or nobody at the Mac to approve it); ask IT to deploy it with an MDM certificate profile"
        fi
    done
}

# fetch_chain_top: the last certificate the Armis API sends, in $WORK/chain-top.pem.
fetch_chain_top() {
    curl -sS -k -o /dev/null -w '%{certs}' --connect-timeout 10 --max-time 20 "$(api_base)" 2>/dev/null |
        awk '{ sub(/^Cert:/, "") }
            /-----BEGIN CERTIFICATE-----/ { b = ""; inb = 1 }
            inb { b = b $0 "\n" }
            /-----END CERTIFICATE-----/ { inb = 0; last = b }
            END { printf "%s", last }' > "$WORK/chain-top.pem"
}

# find_corporate_root KEYCHAIN DIR: add to DIR the root in KEYCHAIN that the
# Armis API's chain ends in. Apple's roots are in another keychain, so a root
# found here was added by IT or the user: a TLS-inspecting proxy's CA.
find_corporate_root() {
    local kc=$1 dir=$2 cn cand="$WORK/cand.$$" c
    [ -s "$WORK/chain-top.pem" ] && [ -f "$kc" ] || return 0
    cn=$(/usr/bin/openssl x509 -noout -issuer -in "$WORK/chain-top.pem" 2>/dev/null | sed -E 's/.*CN ?= ?//; s/[\/,].*//')
    [ -n "$cn" ] || return 0
    rm -rf "$cand"
    "$SECURITY" find-certificate -a -c "$cn" -p "$kc" > "$cand.all" 2>/dev/null || { rm -f "$cand.all"; return 0; }
    if add_certs "$cand.all" "$cand"; then
        for c in "$cand"/*.pem; do
            [ "$(/usr/bin/openssl x509 -noout -subject -in "$c" 2>/dev/null | sed 's/^subject= *//')" = \
                "$(/usr/bin/openssl x509 -noout -issuer -in "$c" 2>/dev/null | sed 's/^issuer= *//')" ] || continue
            /usr/bin/openssl verify -CAfile "$c" "$WORK/chain-top.pem" > /dev/null 2>&1 || continue
            mkdir -p "$dir"
            cp "$c" "$dir/"
        done
    fi
    rm -rf "$cand" "$cand.all"
}

# set_ca_environment USER HOME: when a corporate root is known, write
# ~/.armis/ca-bundle.pem and corporate-ca.pem; the profile block points Python,
# pip and Node at them, which do not read the Keychain. A run that finds no
# corporate root (off the office network) keeps what an earlier run wrote.
set_ca_environment() {
    local user=$1 home=$2 dir="$WORK/ca.$1" names
    rm -rf "$dir"
    mkdir -p "$dir"
    cp "$CA_DIR"/*.pem "$dir/" 2>/dev/null
    find_corporate_root "$home/Library/Keychains/login.keychain-db" "$dir"
    ls "$dir"/*.pem > /dev/null 2>&1 || return 0
    names=$(ca_names "$dir")
    if [ ! -f "$PUBLIC_CA_FILE" ]; then
        rec "$user" corporate-ca installed warn
        rec "$user" corporate-ca action "no public CA list at $PUBLIC_CA_FILE, so PIP_CERT and SSL_CERT_FILE were not set for the CA $names"
        return 0
    fi
    if [ "$DRY_RUN" -eq 1 ]; then log "[dry-run] would write $home/.armis/$CA_BUNDLE_NAME with the CA $names"; return 0; fi
    cat "$dir"/*.pem > "$dir.corp"
    { cat "$PUBLIC_CA_FILE"; printf '\n'; cat "$dir.corp"; } > "$dir.bundle"
    chmod 644 "$dir.corp" "$dir.bundle"
    # shellcheck disable=SC2016 # expanded by the inner shell
    if as_user "$user" "$home" 0 0 /bin/sh -c 'mkdir -p "$1" && cat "$2" > "$1/$4.tmp" && mv -f "$1/$4.tmp" "$1/$4" &&
            cat "$3" > "$1/$5.tmp" && mv -f "$1/$5.tmp" "$1/$5"' \
            sh "$home/.armis" "$dir.bundle" "$dir.corp" "$CA_BUNDLE_NAME" "$CORP_CA_NAME"; then
        log "[$user] CA $names saved in $home/.armis/$CA_BUNDLE_NAME (PIP_CERT, SSL_CERT_FILE, REQUESTS_CA_BUNDLE) and $CORP_CA_NAME (NODE_EXTRA_CA_CERTS)"
        rec "$user" corporate-ca installed ok
    else
        rec "$user" corporate-ca installed warn
        rec "$user" corporate-ca action "could not write $home/.armis/$CA_BUNDLE_NAME; Python tools will not trust the CA $names"
    fi
}

# add_ca_to_env_files USER HOME: point the MCP servers' .env files at the CA
# bundle, keeping a CA setting they already have.
add_ca_to_env_files() {
    local user=$1 home=$2 bundle="$2/.armis/$CA_BUNDLE_NAME" f
    [ -f "$bundle" ] && [ "$DRY_RUN" -eq 0 ] || return 0
    for f in "$home/.armis/plugins/armis-appsec-mcp/.env" "$home/.armis/plugins/armis-knowledge-mcp/prod/.env"; do
        [ -f "$f" ] || continue
        # shellcheck disable=SC2016 # expanded by the inner shell
        as_user "$user" "$home" 0 0 /bin/sh -c 'f=$1 v=$2
            for k in SSL_CERT_FILE REQUESTS_CA_BUNDLE; do
                grep -q "^$k=" "$f" && continue
                [ -z "$(tail -c 1 "$f")" ] || printf "\n" >> "$f"
                printf "%s=%s\n" "$k" "$v" >> "$f"
            done' sh "$f" "$bundle" || warn "[$user] could not add the CA bundle to $f"
    done
}

remove_ca_files() { # remove_ca_files USER HOME
    local f
    for f in "$2/.armis/$CA_BUNDLE_NAME" "$2/.armis/$CORP_CA_NAME"; do
        [ -f "$f" ] || continue
        if [ "$DRY_RUN" -eq 1 ]; then log "[dry-run] would remove $f"; continue; fi
        as_user "$1" "$2" 0 0 /bin/rm -f "$f"
    done
}

# ---- armis-cli --------------------------------------------------------------

# parse_version: the first x.y.z on stdin, without a leading v.
parse_version() {
    awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^v?[0-9]+\.[0-9]+\.[0-9]+/) { sub(/^v/, "", $i); print $i; exit } }'
}

# installed_version: what CLI_BIN reports; "unknown" for a build without a
# version (dev); empty when there is no binary.
installed_version() {
    local got
    [ -x "$CLI_BIN" ] || return 0
    got=$(ARMIS_NO_UPDATE_CHECK=1 "$CLI_BIN" --version 2>/dev/null | parse_version)
    printf '%s' "${got:-unknown}"
}

cli_version_ok() { [ "$(installed_version)" = "$ARMIS_CLI_VERSION" ]; }

# resolve_latest: the version of the latest release, from the redirect of
# github.com/REPO/releases/latest, so "latest" installs a released tag's installer.
resolve_latest() {
    local url tag
    if [ -n "${SSL_CERT_FILE:-}" ]; then
        url=$(curl -fsSL -o /dev/null -w '%{url_effective}' --connect-timeout 10 --max-time 30 \
            --cacert "$SSL_CERT_FILE" "https://github.com/$REPO/releases/latest" 2>/dev/null) || return 1
    else
        url=$(curl -fsSL -o /dev/null -w '%{url_effective}' --connect-timeout 10 --max-time 30 \
            "https://github.com/$REPO/releases/latest" 2>/dev/null) || return 1
    fi
    case $url in */releases/tag/*) tag=${url##*/releases/tag/} ;; *) return 1 ;; esac
    tag=${tag#v}
    valid_version "$tag" || return 1
    printf '%s' "$tag"
}

stage_cli() {
    local installer_url latest have plan
    log "armis-cli"
    CLI_BIN="$CLI_DIR/armis-cli"

    if [ "$ARMIS_CLI_VERSION" = latest ]; then
        if ! latest=$(resolve_latest); then
            rec "-" armis-cli installed fail
            rec "-" armis-cli action "could not resolve the latest release from https://github.com/$REPO/releases/latest; set ARMIS_CLI_VERSION"
            FORCED_EXIT=2
            finish
        fi
        if version_lt "$latest" "$MIN_CLI_VERSION"; then
            rec "-" armis-cli installed fail
            rec "-" armis-cli action "the latest release $latest is older than $MIN_CLI_VERSION, which this script needs"
            FORCED_EXIT=2
            finish
        fi
        log "latest armis-cli release is $latest"
        ARMIS_CLI_VERSION=$latest
    fi

    have=$(installed_version)
    if [ "$have" = "$ARMIS_CLI_VERSION" ]; then
        log "armis-cli $ARMIS_CLI_VERSION already installed at $CLI_BIN"
        rec "-" armis-cli detected yes
        rec "-" armis-cli installed ok
        rec "-" armis-cli verified ok
        return 0
    fi
    if [ -n "$have" ]; then
        rec "-" armis-cli detected yes
        plan="replace armis-cli $have at $CLI_BIN with $ARMIS_CLI_VERSION"
    else
        rec "-" armis-cli detected no
        plan="install armis-cli $ARMIS_CLI_VERSION to $CLI_DIR"
    fi

    installer_url="${ARMIS_INSTALLER_URL:-https://raw.githubusercontent.com/$REPO/v$ARMIS_CLI_VERSION/scripts/install.sh}"

    if [ "$DRY_RUN" -eq 1 ]; then
        log "[dry-run] would download $installer_url and $plan"
        rec "-" armis-cli installed skip
        rec "-" armis-cli action "dry-run: would $plan"
        return 0
    fi

    if [ "$ARMIS_REQUIRE_COSIGN" = 1 ] && ! PATH="$SAFE_PATH:$CLI_DIR:$PATH" command -v cosign > /dev/null 2>&1; then
        rec "-" armis-cli installed fail
        rec "-" armis-cli action "ARMIS_REQUIRE_COSIGN=1 but cosign is not installed"
        FORCED_EXIT=3
        finish
    fi

    mkdir -p "$CLI_DIR" || { rec "-" armis-cli installed fail; FORCED_EXIT=2; finish; }
    exec_cmd curl -fsSL "$installer_url" -o "$WORK/install.sh"
    if [ "$LAST_RC" -ne 0 ]; then
        show_out "$LAST_OUT"
        rec "-" armis-cli installed fail
        rec "-" armis-cli action "could not download the installer from $installer_url"
        FORCED_EXIT=2
        finish
    fi
    if [ -n "$ARMIS_INSTALLER_SHA256" ]; then
        local got
        got=$(shasum -a 256 "$WORK/install.sh" | awk '{print $1}')
        if [ "$got" != "$ARMIS_INSTALLER_SHA256" ]; then
            rec "-" armis-cli installed fail
            rec "-" armis-cli action "the installer from $installer_url has SHA-256 $got, not ARMIS_INSTALLER_SHA256; it was not run"
            FORCED_EXIT=3
            finish
        fi
    fi

    log "Going to $plan"
    # CI=1 keeps the installer from editing the invoking account's shell rc;
    # profiles are managed per developer below.
    exec_cmd env CI=1 SHELL="${SHELL:-/bin/bash}" INSTALL_DIR="$CLI_DIR" VERIFY=true \
        PATH="$SAFE_PATH:$CLI_DIR:$PATH" bash "$WORK/install.sh" "v$ARMIS_CLI_VERSION"
    show_out "$LAST_OUT"
    if grep -Eq "(Checksum|Signature) verification failed" "$LAST_OUT"; then
        rec "-" armis-cli installed fail
        rec "-" armis-cli action "checksum or signature verification failed; the download may have been tampered with"
        FORCED_EXIT=3
        finish
    fi
    if [ "$LAST_RC" -ne 0 ] || [ ! -x "$CLI_BIN" ]; then
        rec "-" armis-cli installed fail
        rec "-" armis-cli action "installer failed; see the log"
        FORCED_EXIT=2
        finish
    fi
    if [ "$IS_ROOT" -eq 1 ]; then chmod 755 "$CLI_BIN"; fi

    if grep -q "Verifying signature with cosign" "$LAST_OUT" && ! grep -q "verifying checksums only" "$LAST_OUT"; then
        CLI_COSIGN=yes
    else
        CLI_COSIGN=no
        if [ "$ARMIS_REQUIRE_COSIGN" = 1 ]; then
            # The release had no signature bundle; don't leave an unsigned binary on the PATH.
            rm -f "$CLI_BIN"
            rec "-" armis-cli installed fail
            rec "-" armis-cli action "ARMIS_REQUIRE_COSIGN=1 but the release signature could not be verified; removed $CLI_BIN"
            FORCED_EXIT=3
            finish
        fi
    fi

    rec "-" armis-cli installed ok
    [ -z "$have" ] || rec "-" armis-cli action "replaced $have with $ARMIS_CLI_VERSION"
    if ! cli_version_ok; then
        rec "-" armis-cli verified fail
        rec "-" armis-cli action "installed binary does not report version $ARMIS_CLI_VERSION"
        FORCED_EXIT=2
        finish
    fi
    rec "-" armis-cli verified ok
    [ "$CLI_COSIGN" = yes ] || rec "-" armis-cli action "only the checksum was verified; install cosign for signature verification"
}

# ---- the developer's PATH --------------------------------------------------

# ARMIS_LOGIN_SHELL exists for tests.
login_shell() { # login_shell USER: the account's shell, for a PATH probe
    local sh
    if [ -n "${ARMIS_LOGIN_SHELL:-}" ]; then printf '%s' "$ARMIS_LOGIN_SHELL"; return; fi
    sh=$(dscl . -read "/Users/$1" UserShell 2>/dev/null | awk '{ print $2 }')
    case $sh in */zsh | */bash | */sh) printf '%s' "$sh" ;; *) printf '/bin/zsh' ;; esac
}

# check_cli_path USER HOME: which armis-cli the developer's login shell runs.
# Another copy earlier on PATH (often Homebrew's) shadows the one installed here.
check_cli_path() {
    local user=$1 home=$2 sh found got
    sh=$(login_shell "$user")
    SEQ=$((SEQ + 1))
    LAST_OUT="$WORK/out.$SEQ"
    # A minimal PATH, so only the developer's own profile and /etc/paths decide.
    # shellcheck disable=SC2016 # expanded by the login shell
    with_timeout 20 as_user "$user" "$home" 0 0 /usr/bin/env PATH=/usr/bin:/bin:/usr/sbin:/sbin \
        "$sh" -l -c 'command -v armis-cli' > "$LAST_OUT" 2>/dev/null
    found=$(grep '^/' "$LAST_OUT" | tail -n 1)
    if [ -z "$found" ]; then
        [ "$DRY_RUN" -eq 1 ] && return 0
        rec "$user" cli-path installed warn
        rec "$user" cli-path action "armis-cli is not on $user's PATH in a new $(basename "$sh") login shell; add $CLI_DIR to PATH"
        return 0
    fi
    [ "$found" != "$CLI_BIN" ] || return 0
    user_cmd "$user" "$home" 0 0 env ARMIS_NO_UPDATE_CHECK=1 "$found" --version
    got=$(parse_version < "$LAST_OUT")
    [ "${got:-unknown}" != "$ARMIS_CLI_VERSION" ] || return 0
    local fix="remove it or move $CLI_DIR earlier in PATH"
    case $(readlink "$found" 2>/dev/null) in */Cellar/*) fix="run 'brew uninstall armis-cli' or 'brew upgrade armis-cli'" ;; esac
    rec "$user" cli-path installed warn
    rec "$user" cli-path action "$found (${got:-unknown}) comes before $CLI_BIN ($ARMIS_CLI_VERSION) on $user's PATH; $fix"
}

# ---- profiles ---------------------------------------------------------------

# shellcheck disable=SC2016 # expanded by the inner shell
MANAGED_BLOCK_SH='f=$1 b=$2 e=$3 c=$4
tmp=$(mktemp "${TMPDIR:-/tmp}/armis-profile.XXXXXX") || exit 1
if [ -f "$f" ]; then
    # Exit 3, leaving FILE alone, when a begin marker has no end marker after it.
    awk -v b="$b" -v e="$e" "{ l = \$0; sub(/[[:space:]]+\$/, \"\", l) }
        !skip && l == b { skip = 1; next }
        skip && l == e { skip = 0; next }
        !skip { print }
        END { exit skip ? 3 : 0 }" "$f" > "$tmp"
    rc=$?
    [ "$rc" -eq 0 ] || { rm -f "$tmp"; exit "$rc"; }
fi
if [ -n "$c" ]; then printf "%s\n%s\n%s\n" "$b" "$c" "$e" >> "$tmp"; fi
cat "$tmp" > "$f"
rc=$?
rm -f "$tmp"
exit $rc'

set_managed_block() { # set_managed_block FILE USER HOME CONTENT
    local file=$1 user=$2 home=$3 content=$4 list
    list="$WORK/profile-backups"
    : > "$list"
    if [ "$DRY_RUN" -eq 1 ]; then
        log "[dry-run] would update the managed block in $file"
        return 0
    fi
    backup_file "$user" "$home" "$file" "$list"
    as_user "$user" "$home" 0 0 /bin/sh -c "$MANAGED_BLOCK_SH" sh "$file" "$MARK_BEGIN" "$MARK_END" "$content"
    case $? in
        0) ;;
        3)
            warn "[$user] $file has '$MARK_BEGIN' without '$MARK_END'; left it unchanged"
            rec "$user" profile installed warn
            rec "$user" profile action "$file has an unterminated armis-cli managed block; fix the markers by hand, then re-run" ;;
        *)
            warn "[$user] could not update $file"
            rec "$user" profile installed warn
            rec "$user" profile action "could not update $file" ;;
    esac
    drop_unchanged "$user" "$home" "$list"
}

profile_block_content() { # profile_block_content HOME
    local c=""
    if [ -n "$ARMIS_TENANT_ID" ]; then c="export ARMIS_TENANT_ID='$ARMIS_TENANT_ID'"; fi
    if [ "$ARMIS_AUTH_MODE" = sso ]; then c="${c:+$c$'\n'}export ARMIS_DEFAULT_AUTH_METHOD='SSO'"; fi
    if [ -n "$ARMIS_REGION" ]; then c="${c:+$c$'\n'}export ARMIS_REGION='$ARMIS_REGION'"; fi
    if [ "$IS_ROOT" -eq 0 ] && [ "$CLI_DIR" = "$HOME/.local/bin" ]; then
        # shellcheck disable=SC2016 # $HOME must expand when the profile is sourced
        c="${c:+$c$'\n'}"'export PATH="$HOME/.local/bin:$PATH"'
    fi
    if [ -f "$1/.armis/python/$PYTHON_MARK" ]; then
        # shellcheck disable=SC2016 # $HOME must expand when the profile is sourced
        c="${c:+$c$'\n'}"'export PATH="$PATH:$HOME/.armis/python/bin"'
    fi
    if creds_env_wanted; then c="${c:+$c$'\n'}$(creds_env_line)"; fi
    if [ -f "$1/.armis/$CA_BUNDLE_NAME" ]; then
        # shellcheck disable=SC2016 # $HOME must expand when the profile is sourced
        c="${c:+$c$'\n'}"'if [ -f "$HOME/.armis/'"$CA_BUNDLE_NAME"'" ]; then
    [ -n "${PIP_CERT:-}" ] || export PIP_CERT="$HOME/.armis/'"$CA_BUNDLE_NAME"'"
    [ -n "${SSL_CERT_FILE:-}" ] || export SSL_CERT_FILE="$HOME/.armis/'"$CA_BUNDLE_NAME"'"
    [ -n "${REQUESTS_CA_BUNDLE:-}" ] || export REQUESTS_CA_BUNDLE="$HOME/.armis/'"$CA_BUNDLE_NAME"'"
    [ -n "${NODE_EXTRA_CA_CERTS:-}" ] || export NODE_EXTRA_CA_CERTS="$HOME/.armis/'"$CORP_CA_NAME"'"
fi'
    fi
    printf '%s' "$c"
}

# creds_env_line: the profile line that loads ~/.armis/credentials.env.
creds_env_line() {
    # shellcheck disable=SC2016 # $HOME must expand when the profile is sourced
    printf '%s' 'if [ -r "$HOME/.armis/'"$CREDS_ENV_NAME"'" ]; then . "$HOME/.armis/'"$CREDS_ENV_NAME"'"; fi'
}

configure_profiles() { # configure_profiles USER HOME [CONTENT]
    local user=$1 home=$2 content f
    content=${3:-$(profile_block_content "$home")}
    [ -n "$content" ] || return 0
    set_managed_block "$home/.zshenv" "$user" "$home" "$content"
    if [ -f "$home/.bash_profile" ]; then f="$home/.bash_profile"; else f="$home/.profile"; fi
    set_managed_block "$f" "$user" "$home" "$content"
    if [ -f "$home/.bashrc" ]; then set_managed_block "$home/.bashrc" "$user" "$home" "$content"; fi
}

remove_profiles() { # remove_profiles USER HOME
    local user=$1 home=$2 f
    for f in "$home/.zshenv" "$home/.bash_profile" "$home/.profile" "$home/.bashrc"; do
        if [ -f "$f" ] && grep -qF "$MARK_BEGIN" "$f"; then set_managed_block "$f" "$user" "$home" ""; fi
    done
}

# ---- client credentials for terminals ---------------------------------------

creds_env_wanted() { [ "$ARMIS_AUTH_MODE" = client-credentials ] && [ "$ARMIS_CREDENTIALS_IN_ENV" = 1 ]; }

# The values come from the environment, so they never appear in a process list;
# %q quotes them for sh, bash and zsh.
# shellcheck disable=SC2016 # expanded by the inner shell
CREDS_ENV_SH='umask 077
mkdir -p "$(dirname "$1")" || exit 1
{
    printf "%s\n" "$2"
    printf "export ARMIS_CLIENT_ID=%q\n" "$ARMIS_CLIENT_ID"
    printf "export ARMIS_CLIENT_SECRET=%q\n" "$ARMIS_CLIENT_SECRET"
} > "$1.tmp" && mv -f "$1.tmp" "$1"'

# write_credentials_env USER HOME: save the client credentials for terminals.
# A run without credentials leaves an earlier file alone; SSO or
# ARMIS_CREDENTIALS_IN_ENV=0 removes it.
write_credentials_env() {
    local user=$1 home=$2 f="$2/.armis/$CREDS_ENV_NAME"
    if ! creds_env_wanted; then
        remove_credentials_env "$user" "$home"
        return 0
    fi
    [ -n "$CRED_ID" ] || return 0
    if [ "$DRY_RUN" -eq 1 ]; then log "[dry-run] would write $f"; return 0; fi
    if as_user "$user" "$home" 1 0 /bin/bash -c "$CREDS_ENV_SH" bash "$f" "$NETWORK_ENV_MARK
# Client credentials for armis-cli in a terminal, loaded by the armis-cli block in the shell profiles."; then
        log "[$user] saved the client credentials in $f for terminals"
    else
        rec "$user" profile installed warn
        rec "$user" profile action "could not write $f; armis-cli run in a terminal is not signed in"
    fi
}

remove_credentials_env() { # remove_credentials_env USER HOME
    local f="$2/.armis/$CREDS_ENV_NAME"
    [ -f "$f" ] && grep -qxF "$NETWORK_ENV_MARK" "$f" || return 0
    if [ "$DRY_RUN" -eq 1 ]; then log "[dry-run] would remove $f"; return 0; fi
    as_user "$1" "$2" 0 0 /bin/rm -f "$f" && log "[$1] removed $f"
}

# ---- auth -------------------------------------------------------------------

session_present() {
    [ -f "$1/.armis/.sessions" ] && grep -q refresh_token "$1/.armis/.sessions" 2>/dev/null
}

stage_auth() { # stage_auth USER HOME
    local user=$1 home=$2 want login_rc
    log "[$user] auth ($ARMIS_AUTH_MODE)"
    configure_profiles "$user" "$home"

    if [ "$DRY_RUN" -eq 1 ]; then
        rec "$user" _user auth skip
        return 0
    fi

    if [ "$ARMIS_AUTH_MODE" = client-credentials ] && [ -n "$CRED_ID" ]; then
        user_cmd "$user" "$home" 1 0 "$CLI_BIN" auth whoami
        show_out "$LAST_OUT"
        if [ "$LAST_RC" -eq 0 ]; then
            rec "$user" _user auth ok
        else
            rec "$user" _user auth fail
            rec "$user" _user action "client credentials were rejected; check ARMIS_CLIENT_ID/ARMIS_CLIENT_SECRET and ARMIS_REGION"
        fi
        return 0
    fi

    # sso, or client-credentials with no credentials supplied
    if session_present "$home"; then
        # Unset so a session that doesn't load fails here instead of starting a
        # device-flow sign-in that nobody can approve; armis-cli reads the stored
        # session either way.
        user_cmd "$user" "$home" 0 0 env -u ARMIS_DEFAULT_AUTH_METHOD "$CLI_BIN" auth whoami
        show_out "$LAST_OUT"
        if [ "$LAST_RC" -eq 0 ]; then
            rec "$user" _user auth ok
            return 0
        fi
    fi

    want=$ARMIS_SSO_LOGIN
    if [ "$want" = auto ]; then
        if [ "$IS_ROOT" -eq 0 ] && [ "$NONINTERACTIVE" -eq 0 ]; then want=now; else want=skip; fi
    fi
    if [ "$ARMIS_AUTH_MODE" = client-credentials ] && [ "$NONINTERACTIVE" -eq 1 ] && [ "$ARMIS_SSO_LOGIN" != now ]; then
        want=skip
    fi
    if [ "$want" = now ]; then
        log "[$user] starting browser sign-in"
        local tenant_args=""
        [ -z "$ARMIS_TENANT_ID" ] || tenant_args="--tenant-id $ARMIS_TENANT_ID"
        # shellcheck disable=SC2086 # tenant_args is two words on purpose
        with_timeout 300 as_user "$user" "$home" 0 1 env ARMIS_DEFAULT_AUTH_METHOD=SSO "$CLI_BIN" auth login $tenant_args >&2
        login_rc=$?
        if [ "$login_rc" -eq 0 ]; then
            rec "$user" _user auth ok
            return 0
        fi
    fi
    rec "$user" _user auth warn
    rec "$user" _user action "sign-in pending: run 'armis-cli auth login'"
}

# ---- python -----------------------------------------------------------------

# shellcheck disable=SC2016 # expanded by the inner shell
PY_PROBE='for p in python3.14 python3.13 python3.12 python3.11 python3 python; do
  b=$(command -v "$p" 2>/dev/null) || continue
  # Apple'"'"'s /usr/bin/python3 is a stub that pops an install dialog when the developer tools are missing.
  if [ "$b" = /usr/bin/python3 ]; then
    d=$(/usr/bin/xcode-select -p 2>/dev/null) && [ -x "$d/usr/bin/python3" ] || continue
  fi
  if [ "$("$b" -c "import sys; print(sys.version_info >= (3, 11))" 2>/dev/null)" = True ]; then echo "$b"; exit 0; fi
done
exit 1'

user_has_python() { # user_has_python USER HOME
    user_cmd "$1" "$2" 0 0 /bin/sh -c "$PY_PROBE"
    [ "$LAST_RC" -eq 0 ]
}

python_arch() {
    if [ "$(sysctl -n hw.optional.arm64 2>/dev/null)" = 1 ]; then echo aarch64; else echo x86_64; fi
}

# fetch_python: download the Python tarball to $WORK/python.tar.gz once per
# run and check its SHA-256; on failure PYTHON_ERR says why.
fetch_python() {
    local url sum arch got tgz="$WORK/python.tar.gz"
    [ ! -s "$tgz" ] || return 0
    arch=$(python_arch)
    url=$ARMIS_PYTHON_URL
    sum=$ARMIS_PYTHON_SHA256
    if [ -z "$url" ]; then
        url="$PYTHON_RELEASE_URL/$PYTHON_BUILD-$arch-apple-darwin-install_only_stripped.tar.gz"
        if [ "$arch" = aarch64 ]; then sum=$PYTHON_SHA256_AARCH64; else sum=$PYTHON_SHA256_X86_64; fi
    fi
    exec_cmd curl -fsSL --connect-timeout 10 --max-time 600 -o "$tgz.part" "$url"
    if [ "$LAST_RC" -ne 0 ]; then
        show_out "$LAST_OUT"
        PYTHON_ERR="could not download Python from $url"
        return 1
    fi
    got=$(shasum -a 256 "$tgz.part" | awk '{ print $1 }')
    if [ "$got" != "$sum" ]; then
        rm -f "$tgz.part"
        PYTHON_ERR="the Python download from $url has SHA-256 $got, not the expected $sum; it was not installed"
        return 1
    fi
    mv "$tgz.part" "$tgz" && chmod 644 "$tgz"
}

# install_python USER HOME: unpack a private Python into ~/.armis/python.
install_python() {
    local user=$1 home=$2 tgz="$WORK/python.tar.gz"
    if [ "$DRY_RUN" -eq 1 ]; then
        log "[dry-run] would install Python 3.12 in $home/.armis/python"
        return 0
    fi
    log "[$user] no Python 3.11+; installing Python 3.12 in $home/.armis/python"
    PYTHON_ERR=""
    if ! fetch_python; then
        rec "$user" python installed fail
        rec "$user" python action "$PYTHON_ERR"
        return 1
    fi
    # shellcheck disable=SC2016 # expanded by the inner shell
    user_cmd "$user" "$home" 0 0 /bin/sh -c 'umask 022; d="$1/.armis"; mkdir -p "$d" && rm -rf "$d/.python-new" &&
        mkdir "$d/.python-new" && tar -xzf "$2" -C "$d/.python-new" && [ -x "$d/.python-new/python/bin/python3.12" ] &&
        touch "$d/.python-new/python/$3" && rm -rf "$d/python" && mv "$d/.python-new/python" "$d/python" && rmdir "$d/.python-new"' \
        sh "$home" "$tgz" "$PYTHON_MARK"
    if [ "$LAST_RC" -ne 0 ]; then
        show_out "$LAST_OUT"
        rec "$user" python installed fail
        rec "$user" python action "could not unpack Python into $home/.armis/python"
        return 1
    fi
    rec "$user" python detected no
    rec "$user" python installed ok
    configure_profiles "$user" "$home"
}

remove_python() { # remove_python USER HOME: only a Python this script installed
    [ -f "$2/.armis/python/$PYTHON_MARK" ] || return 0
    if [ "$DRY_RUN" -eq 1 ]; then log "[dry-run] would remove $2/.armis/python"; return 0; fi
    as_user "$1" "$2" 0 0 /bin/rm -rf "$2/.armis/python"
}

# ---- mcp --------------------------------------------------------------------

# servers_kept HOME CLIENT DIR: are the client's configs still valid JSON, with
# every server that was registered before install still there?
servers_kept() {
    local kind path top lost
    while IFS='|' read -r kind path top; do
        [ "$kind" = json ] || continue
        if ! json_ok "$path"; then
            CHECK_MSG="$path is not valid JSON after install"
            return 1
        fi
        [ -n "$top" ] && [ -f "$3/$2.before" ] || continue
        jt keys "$path" "$top" > "$3/$2.after" || : > "$3/$2.after"
        # FILENAME, not NR == FNR: an empty "after" must still report every key as lost.
        lost=$(awk 'FILENAME == ARGV[1] { a[$0] = 1; next } $0 != "" && !($0 in a)' "$3/$2.after" "$3/$2.before" | head -n 1)
        if [ -n "$lost" ]; then
            CHECK_MSG="existing server '$lost' disappeared from $path"
            return 1
        fi
    done <<< "$(client_files "$2" "$1")"
}

# result_field FILE CLIENT N: field N of CLIENT's line from `jt result`.
result_field() {
    awk -F'\037' -v c="$2" -v n="$3" '$1 == c { print $n; exit }' "$1"
}

stage_mcp() { # stage_mcp USER HOME
    local user=$1 home=$2 client dir targets="" kind path top list status detail
    local mdir="$WORK/mcp.$user"
    log "[$user] MCP server"
    mkdir -p "$mdir"
    list="$mdir/backups"
    : > "$list"

    for client in $CLIENT_LIST; do
        in_list "$client" "$ALL_CLIENTS" || continue
        dir=$(client_detect_dir "$client" "$home")
        if [ -d "$dir" ]; then
            rec "$user" "$client" detected yes
        else
            rec "$user" "$client" detected no
            rec "$user" "$client" installed skip
            continue
        fi
        # armis-cli replaces a config it cannot parse, which would delete the
        # user's other servers, so such a client is skipped.
        local invalid=""
        while IFS='|' read -r kind path top; do
            [ -n "$kind" ] || continue
            if [ "$kind" = json ] && ! json_ok "$path"; then invalid=$path; break; fi
        done <<< "$(client_files "$client" "$home")"
        if [ -n "$invalid" ]; then
            rec "$user" "$client" installed fail
            rec "$user" "$client" action "config at $invalid is not valid JSON; fix or remove it, then re-run"
            continue
        fi
        local nobak=""
        while IFS='|' read -r kind path top; do
            [ -n "$kind" ] || continue
            if [ -n "$top" ] && [ -f "$path" ]; then jt keys "$path" "$top" > "$mdir/$client.before" || true; fi
            backup_file "$user" "$home" "$path" "$list" || { nobak=$path; break; }
        done <<< "$(client_files "$client" "$home")"
        if [ -n "$nobak" ]; then
            rec "$user" "$client" installed fail
            rec "$user" "$client" action "could not back up $nobak; left it unchanged"
            continue
        fi
        targets="$targets $client"
    done
    targets=${targets# }

    if [ -z "$targets" ]; then
        log "[$user] no clients to configure"
        NO_MCP_USERS="$NO_MCP_USERS $user"
        return 0
    fi

    if ! user_has_python "$user" "$home" && [ "$ARMIS_INSTALL_PYTHON" = auto ]; then
        install_python "$user" "$home"
    fi
    if ! user_has_python "$user" "$home"; then
        NO_PYTHON_USERS="$NO_PYTHON_USERS $user"
        NO_MCP_USERS="$NO_MCP_USERS $user"
        rec "$user" mcp-server installed warn
        if [ "$DRY_RUN" -eq 1 ] && [ "$ARMIS_INSTALL_PYTHON" = auto ]; then
            rec "$user" mcp-server installed skip
            rec "$user" mcp-server action "dry-run: would install Python 3.12 in ~/.armis/python"
            return 0
        fi
        rec "$user" mcp-server action "install Python 3.11+ (brew install python@3.12, or the python.org installer), or set ARMIS_INSTALL_PYTHON=auto, then re-run"
        for client in $targets; do
            rec "$user" "$client" installed fail
            rec "$user" "$client" action "blocked: Python 3.11+ is missing for $user"
        done
        return 0
    fi

    local flags="--format json"
    [ "$WITH_KNOWLEDGE" = 1 ] && flags="$flags --with-knowledge"
    [ -z "$ARMIS_MCP_VERSION" ] || flags="$flags --plugin-version $ARMIS_MCP_VERSION"
    # armis-cli keeps an existing .env as is; this brings every one it manages
    # to the configured credentials.
    [ -z "$CRED_ID" ] || flags="$flags --rotate-credentials"

    if [ "$DRY_RUN" -eq 1 ]; then
        log "[dry-run] would run: armis-cli install $targets $flags"
        for client in $targets; do
            rec "$user" "$client" installed skip
            rec "$user" "$client" action "dry-run: would register"
        done
        return 0
    fi

    SEQ=$((SEQ + 1))
    LAST_OUT="$WORK/out.$SEQ"
    vlog "as $user: $CLI_BIN install $targets $flags"
    # shellcheck disable=SC2086 # targets and flags are word lists
    as_user "$user" "$home" 1 0 "$CLI_BIN" install $targets $flags > "$mdir/install.json" 2> "$LAST_OUT"
    local install_rc=$?
    show_out "$LAST_OUT"
    jt result "$mdir/install.json" > "$mdir/install.tsv" || : > "$mdir/install.tsv"
    local install_err
    install_err=$(result_field "$mdir/install.tsv" _error 3)
    [ -s "$mdir/install.tsv" ] || install_err=$(grep -v '^[[:space:]]*$' "$LAST_OUT" | tail -n 1)

    for client in $targets; do
        status=$(result_field "$mdir/install.tsv" "$client" 2)
        detail=$(result_field "$mdir/install.tsv" "$client" 3)
        CHECK_MSG=""
        if [ "$status" != ok ]; then
            rec "$user" "$client" installed fail
            rec "$user" "$client" action "${detail:-${install_err:-armis-cli install failed}}"
            restore_files "$user" "$home" "$client" "$list"
            continue
        fi
        if ! servers_kept "$home" "$client" "$mdir"; then
            rec "$user" "$client" installed fail
            rec "$user" "$client" action "$CHECK_MSG; restored the previous config"
            restore_files "$user" "$home" "$client" "$list"
            continue
        fi
        rec "$user" "$client" installed ok
        if [ "$(result_field "$mdir/install.tsv" "$client" 4)" = warn ]; then
            rec "$user" "$client" installed warn
            rec "$user" "$client" action "native hook not installed: $(result_field "$mdir/install.tsv" "$client" 5)"
        fi
        if config_changed "$home" "$client" "$list" && is_running "$client" "$user"; then
            rec "$user" "$client" action "restart $(client_label "$client")"
        fi
    done
    drop_unchanged "$user" "$home" "$list"

    case $(result_field "$mdir/install.tsv" _credentials 2) in
        failed)
            rec "$user" _user auth fail
            rec "$user" mcp-server action "could not rotate credentials ($(result_field "$mdir/install.tsv" _credentials 3)); fix permissions on ~/.armis/plugins and re-run" ;;
        rotated) rec "$user" mcp-server action "credentials rotated; restart editors" ;;
    esac

    if [ "$install_rc" -ne 0 ]; then
        rec "$user" mcp-server installed warn
        rec "$user" mcp-server action "armis-cli install exited $install_rc${install_err:+: $install_err}"
    else
        rec "$user" mcp-server installed ok
    fi
    pin_mcp_api_url "$user" "$home"
}

# pin_mcp_api_url USER HOME: MCP server 1.4.2 sends scans to the US API
# whatever the tenant's region, so an eu1 developer's scans fail with 401.
# Name the regional API in every scanner .env, unless one is set already.
pin_mcp_api_url() {
    local user=$1 home=$2 url f
    [ "$ARMIS_REGION" = eu1 ] || [ -n "${ARMIS_API_URL:-}" ] || return 0
    url="$(api_base)/api/v1"
    for f in "$home/.armis/plugins/armis-appsec-mcp/.env" "$home"/.claude/plugins/cache/armis-appsec-mcp/armis-appsec/*/.env; do
        [ -d "$(dirname "$f")" ] || continue
        if grep -q '^[[:space:]]*APPSEC_API_URL[[:space:]]*=' "$f" 2>/dev/null; then continue; fi
        # shellcheck disable=SC2016 # expanded by the inner shell
        if as_user "$user" "$home" 0 0 /bin/sh -c 'umask 077
            if [ -s "$1" ] && [ -n "$(tail -c 1 "$1")" ]; then printf "\n" >> "$1" || exit 1; fi
            printf "APPSEC_API_URL=%s\n" "$2" >> "$1"' sh "$f" "$url"; then
            vlog "[$user] $f: APPSEC_API_URL=$url"
        else
            rec "$user" mcp-server installed warn
            rec "$user" mcp-server action "could not add APPSEC_API_URL=$url to $f; MCP scans will go to the US API"
        fi
    done
}

restore_files() { # restore_files USER HOME CLIENT LIST
    local kind path top
    while IFS='|' read -r kind path top; do
        [ -n "$kind" ] || continue
        restore_one "$1" "$2" "$path" "$4"
    done <<< "$(client_files "$3" "$2")"
}

restore_one() { # restore_one USER HOME FILE LIST
    local bak
    bak=$(awk -F'\t' -v o="$3" '$1 == o { b = $2 } END { print b }' "$4")
    if [ "$bak" = - ]; then
        if [ -f "$3" ] || [ -L "$3" ]; then
            as_user "$1" "$2" 0 0 /bin/rm -f "$3" && log "removed $3 (it did not exist before)"
        fi
    elif [ -n "$bak" ] && [ -f "$bak" ]; then
        as_user "$1" "$2" 0 0 /bin/cp -p "$bak" "$3" && log "restored $3 from $bak"
    fi
}

config_changed() { # config_changed HOME CLIENT LIST
    local kind path top bak
    while IFS='|' read -r kind path top; do
        [ -n "$kind" ] || continue
        bak=$(awk -F'\t' -v o="$path" '$1 == o { b = $2 } END { print b }' "$3")
        if [ -z "$bak" ] || [ "$bak" = - ]; then
            [ -f "$path" ] && return 0
            continue
        fi
        [ "$(norm_sum "$path")" = "$(norm_sum "$bak")" ] || return 0
    done <<< "$(client_files "$2" "$1")"
    return 1
}

# ---- jetbrains --------------------------------------------------------------

stage_jetbrains() { # stage_jetbrains USER HOME
    local user=$1 home=$2 p owner cfg list found=0 ok=1
    in_list jetbrains "$ENABLED_EXTRAS" || return 0
    log "[$user] JetBrains"
    list="$WORK/jb.$user"
    : > "$list"

    if [ -z "$ARMIS_JETBRAINS_PROJECTS" ]; then
        if ls -d "$home/Library/Application Support/JetBrains"/* >/dev/null 2>&1; then
            rec "$user" jetbrains detected yes
            if [ "$JETBRAINS_HINT_ONLY" -eq 1 ]; then
                rec "$user" jetbrains installed skip
            else
                rec "$user" jetbrains installed warn
            fi
            rec "$user" jetbrains action "JetBrains AI Assistant is per project: run 'armis-cli install jetbrains --project <repo>' in each repo, set ARMIS_JETBRAINS_PROJECTS, or use Junie"
        else
            rec "$user" jetbrains detected no
            rec "$user" jetbrains installed skip
        fi
        return 0
    fi

    rec "$user" jetbrains detected yes
    while IFS= read -r p; do
        [ -n "$p" ] || continue
        owner=$(stat -f %Su "$p" 2>/dev/null || true)
        [ "$owner" = "$user" ] || continue
        found=1
        cfg="$p/.jb-mcp.json"
        if ! json_ok "$cfg"; then
            rec "$user" jetbrains action "$cfg is not valid JSON; fix or remove it"
            ok=0
            continue
        fi
        if ! backup_file "$user" "$home" "$cfg" "$list"; then
            rec "$user" jetbrains action "could not back up $cfg; left it unchanged"
            ok=0
            continue
        fi
        if [ "$DRY_RUN" -eq 1 ]; then
            log "[dry-run] would run: armis-cli install jetbrains --project $p"
            continue
        fi
        user_cmd "$user" "$home" 1 0 "$CLI_BIN" install jetbrains --project "$p" --non-interactive
        show_out "$LAST_OUT"
        if [ "$LAST_RC" -ne 0 ] || ! grep -qx "$SERVER_KEY" < <(jt keys "$cfg" mcpServers); then
            restore_one "$user" "$home" "$cfg" "$list"
            rec "$user" jetbrains action "registration failed for $p"
            ok=0
        fi
    done <<< "$(lines_of_list "$ARMIS_JETBRAINS_PROJECTS")"
    drop_unchanged "$user" "$home" "$list"
    if [ "$found" -eq 0 ]; then
        rec "$user" jetbrains installed skip
        rec "$user" jetbrains action "no configured project belongs to $user"
    elif [ "$DRY_RUN" -eq 1 ]; then
        rec "$user" jetbrains installed skip
    elif [ "$ok" -eq 1 ]; then
        rec "$user" jetbrains installed ok
        rec "$user" jetbrains action "enable the server in the IDE's AI Assistant MCP settings"
    else
        rec "$user" jetbrains installed fail
    fi
}

# ---- hook -------------------------------------------------------------------

stage_hook() { # stage_hook USER HOME
    local user=$1 home=$2 repo owner hooks hook list found=0 ok=1 flags=""
    in_list hook "$ENABLED_EXTRAS" || return 0
    log "[$user] commit gate"
    if [ -z "$ARMIS_HOOK_REPOS" ]; then
        rec "$user" hook installed warn
        rec "$user" hook action "the commit gate is per repository: run 'armis-cli hook init' in each repo, or set ARMIS_HOOK_REPOS"
        return 0
    fi
    list="$WORK/hook.$user"
    : > "$list"
    [ "$ARMIS_HOOK_FAIL_OPEN" = 1 ] && flags="--fail-open"
    rec "$user" hook detected yes
    while IFS= read -r repo; do
        [ -n "$repo" ] || continue
        owner=$(stat -f %Su "$repo" 2>/dev/null || true)
        [ "$owner" = "$user" ] || continue
        found=1
        user_cmd "$user" "$home" 0 0 git -C "$repo" rev-parse --git-path hooks
        if [ "$LAST_RC" -ne 0 ]; then
            rec "$user" hook action "$repo is not a git repository"
            ok=0
            continue
        fi
        hooks=$(tail -n 1 "$LAST_OUT")
        case $hooks in /*) ;; *) hooks="$repo/$hooks" ;; esac
        hook="$hooks/pre-commit"
        if ! backup_file "$user" "$home" "$hook" "$list"; then
            rec "$user" hook action "could not back up $hook; left it unchanged"
            ok=0
            continue
        fi
        if [ "$DRY_RUN" -eq 1 ]; then
            log "[dry-run] would run: armis-cli hook init $flags in $repo"
            continue
        fi
        # shellcheck disable=SC2016 # expanded by the inner shell
        user_cmd "$user" "$home" 0 0 /bin/sh -c 'cd "$1" && shift && exec "$@"' sh "$repo" "$CLI_BIN" hook init $flags
        show_out "$LAST_OUT"
        if [ "$LAST_RC" -ne 0 ] || [ ! -x "$hook" ]; then
            restore_one "$user" "$home" "$hook" "$list"
            rec "$user" hook action "could not install the hook in $repo"
            ok=0
        fi
    done <<< "$(lines_of_list "$ARMIS_HOOK_REPOS")"
    drop_unchanged "$user" "$home" "$list"
    if [ "$found" -eq 0 ]; then
        rec "$user" hook installed skip
        rec "$user" hook action "no configured repository belongs to $user"
    elif [ "$DRY_RUN" -eq 1 ]; then
        rec "$user" hook installed skip
    elif [ "$ok" -eq 1 ]; then
        rec "$user" hook installed ok
    else
        rec "$user" hook installed fail
    fi
}

# ---- verify -----------------------------------------------------------------

stage_verify() { # stage_verify USER HOME
    local user=$1 home=$2 bundle="" bdir="" deep="" report comp editor name status detail fix client c
    log "[$user] verify"
    if [ "$DRY_RUN" -eq 1 ]; then return 0; fi

    local scan=0
    if [ "$ARMIS_SAMPLE_SCAN" = 1 ]; then
        if sign_in_pending "$user"; then
            rec "$user" sample-scan detected yes
            rec "$user" sample-scan verified skip
            rec "$user" sample-scan action "skipped until $user signs in"
        else
            scan=1
        fi
    fi

    if in_list "$user" "$NO_MCP_USERS"; then
        if in_list "$user" "$NO_PYTHON_USERS"; then
            log "[$user] MCP server not installed (no Python 3.11+); skipping mcp doctor"
        else
            log "[$user] no client was configured; skipping mcp doctor"
        fi
        if [ "$scan" -eq 1 ]; then sample_scan "$user" "$home"; fi
        return 0
    fi

    # --deep is the sample scan, through the MCP server.
    [ "$scan" -eq 0 ] || deep="--deep"
    if [ "$WANT_BUNDLE" -eq 1 ]; then
        # doctor runs as the user, who can't write to a root-owned LOG_DIR.
        bdir=$(mktemp -d "$WORK/bundle.XXXXXX")
        [ "$IS_ROOT" -eq 0 ] || chown "$user" "$bdir"
        bundle="--bundle-path $bdir/doctor-$user-$RUN_TS.zip"
    fi
    report="$WORK/doctor.$user.json"
    SEQ=$((SEQ + 1))
    LAST_OUT="$WORK/out.$SEQ"
    # shellcheck disable=SC2086 # deep and bundle are word lists
    with_timeout 300 as_user "$user" "$home" 1 0 "$CLI_BIN" mcp doctor -f json $deep $bundle > "$report" 2> "$LAST_OUT"
    LAST_RC=$?
    show_out "$LAST_OUT"
    if cp "$report" "$LOG_DIR/doctor-$user-$RUN_TS.json" 2> /dev/null; then
        chmod 644 "$LOG_DIR/doctor-$user-$RUN_TS.json"
        log "[$user] mcp doctor report: $LOG_DIR/doctor-$user-$RUN_TS.json"
    fi
    if [ -n "$bdir" ]; then
        # Read as the user: bdir is theirs, and root following a planted symlink
        # would copy a file only root can read into LOG_DIR.
        if as_user "$user" "$home" 0 0 /bin/cat "$bdir/doctor-$user-$RUN_TS.zip" > "$LOG_DIR/doctor-$user-$RUN_TS.zip" 2> /dev/null; then
            log "[$user] support bundle: $LOG_DIR/doctor-$user-$RUN_TS.zip"
        else
            rm -f "$LOG_DIR/doctor-$user-$RUN_TS.zip"
            rec "$user" mcp-server action "no support bundle was written; run 'armis-cli mcp doctor --bundle' as $user"
        fi
    fi

    if ! jt doctor "$report" > "$WORK/doctor.$user.tsv" 2>/dev/null; then
        rec "$user" mcp-server verified fail
        rec "$user" mcp-server action "mcp doctor produced no report; run 'armis-cli mcp doctor' as $user"
    else
        # Knowledge is a second server in the same editors: its failures go on a
        # knowledge row so an editor whose armis-appsec works is not marked failed.
        local k_seen=0 k_state=ok k_action="" k_root=0
        while IFS=$'\037' read -r comp editor name status detail fix; do
            [ -n "$comp" ] || continue
            client=""
            [ -z "$editor" ] || client=$(client_from_doctor "$editor")
            case $comp in knowledge*) k_seen=1 ;; esac
            case $status in ok | info) continue ;; esac
            c=warn
            [ "$status" = fail ] && c=fail
            case $comp in
                knowledge*)
                    [ "$k_state" = fail ] || k_state=$c
                    # The editor-less check names the cause; editor checks only point back to it.
                    if [ -z "$k_action" ] || { [ -z "$editor" ] && [ "$k_root" = 0 ]; }; then
                        k_action=$(knowledge_action "$name" "$detail" "$fix")
                        [ -n "$editor" ] || k_root=1
                    fi
                    continue
                    ;;
            esac
            if [ -n "$client" ]; then
                if in_list "$client" "$CLIENT_LIST" && ! install_failed "$user" "$client"; then
                    rec "$user" "$client" verified "$c"
                    rec "$user" "$client" action "$(doctor_action "$name" "$detail" "$fix")"
                fi
            else
                rec "$user" mcp-server verified "$c"
                rec "$user" mcp-server action "$(doctor_action "$name" "$detail" "$fix")"
            fi
        done < "$WORK/doctor.$user.tsv"
        if [ "$k_seen" = 1 ]; then
            rec "$user" knowledge detected yes
            rec "$user" knowledge installed ok
            rec "$user" knowledge verified "$k_state"
            [ -z "$k_action" ] || rec "$user" knowledge action "$k_action"
        fi
    fi
    for client in $CLIENT_LIST; do
        in_list "$client" "$ALL_CLIENTS" || continue
        if client_is_ok "$user" "$client"; then rec "$user" "$client" verified ok; fi
    done
    if ! awk -F'\t' -v u="$user" '$1 == u && $2 == "mcp-server" && $3 == "verified" { f = 1 } END { exit f ? 0 : 1 }' "$RESULTS"; then
        rec "$user" mcp-server verified ok
    fi
}

sign_in_pending() { # sign_in_pending USER
    awk -F'\t' -v u="$1" '$1 == u && $2 == "_user" && $3 == "auth" { a = $4 } END { exit a == "warn" ? 0 : 1 }' "$RESULTS"
}

# doctor_action NAME DETAIL REMEDIATION: one-line action text, capped in length.
doctor_action() {
    local t="$1: $2"
    [ -z "$3" ] || t="$t. $3"
    if [ "${#t}" -gt 300 ]; then t="${t:0:297}..."; fi
    printf '%s' "$t"
}

# knowledge_action NAME DETAIL REMEDIATION: action text for a failing Knowledge check.
knowledge_action() {
    case $2 in
        *invalid_client_credentials*)
            printf '%s' "Armis Knowledge rejected the client ID and secret (invalid_client_credentials): this API client is not enabled for Knowledge. Ask Armis to enable it; armis-appsec does not depend on it"
            ;;
        *) doctor_action "Knowledge $1" "$2" "$3" ;;
    esac
}

install_failed() { # install_failed USER CLIENT
    awk -F'\t' -v u="$1" -v c="$2" '$1 == u && $2 == c && $3 == "installed" && $4 == "fail" { f = 1 } END { exit f ? 0 : 1 }' "$RESULTS"
}

# client_is_ok USER CLIENT: installed ok and no verification result yet.
client_is_ok() {
    awk -F'\t' -v u="$1" -v c="$2" '
        $1 == u && $2 == c && $3 == "installed" { i = $4 }
        $1 == u && $2 == c && $3 == "verified" { v = 1 }
        END { exit (i == "ok" && !v) ? 0 : 1 }
    ' "$RESULTS"
}

sample_scan() { # sample_scan USER HOME
    local user=$1 home=$2 dir
    dir=$(mktemp -d "$WORK/sample.XXXXXX")
    chmod 755 "$dir"
    printf 'import hashlib\nprint(hashlib.md5(b"armis-sample").hexdigest())\n' > "$dir/sample.py"
    chmod 644 "$dir/sample.py"
    SEQ=$((SEQ + 1))
    LAST_OUT="$WORK/out.$SEQ"
    with_timeout 600 as_user "$user" "$home" 1 0 "$CLI_BIN" scan repo "$dir" --format json > "$LAST_OUT" 2>&1
    LAST_RC=$?
    # Findings make the scan exit non-zero by design; only a missing result counts as failure.
    if [ "$LAST_RC" -ne 0 ] && ! grep -q '"findings"' "$LAST_OUT"; then
        show_out "$LAST_OUT"
        rec "$user" sample-scan verified fail
        rec "$user" sample-scan action "the sample scan did not complete; check 'armis-cli auth whoami' and the network"
    else
        rec "$user" sample-scan verified ok
    fi
    rec "$user" sample-scan detected yes
    rec "$user" sample-scan installed ok
}

# network check once, as the first user
network_check() { # network_check USER HOME
    [ "$DRY_RUN" -eq 0 ] || return 0
    user_cmd "$1" "$2" 0 0 "$CLI_BIN" mcp doctor --network
    if [ "$LAST_RC" -ne 0 ]; then
        show_out "$LAST_OUT"
        rec "-" armis-cli verified warn
        rec "-" armis-cli action "network check reported problems; run 'armis-cli mcp doctor --network' (proxy, TLS inspection, certificates)"
    fi
}

# ---- uninstall --------------------------------------------------------------

stage_uninstall() { # stage_uninstall USER HOME
    local user=$1 home=$2 client targets="" flags="--force" p repo cfg
    log "[$user] uninstall"
    for client in $CLIENT_LIST; do
        in_list "$client" "$ALL_CLIENTS" || continue
        rec "$user" "$client" detected "$([ -d "$(client_detect_dir "$client" "$home")" ] && echo yes || echo no)"
        targets="$targets $client"
    done
    targets=${targets# }
    [ "$ARMIS_KEEP_CREDENTIALS" = 1 ] && flags="$flags --keep-credentials"

    # Before `uninstall --force`, which deletes the plugin directory these hooks exec.
    if in_list hook "$ENABLED_EXTRAS" && [ -x "$CLI_BIN" ] && [ "$DRY_RUN" -eq 0 ]; then
        while IFS= read -r repo; do
            [ -n "$repo" ] || continue
            [ "$(stat -f %Su "$repo" 2>/dev/null)" = "$user" ] || continue
            # shellcheck disable=SC2016
            user_cmd "$user" "$home" 0 0 /bin/sh -c 'cd "$1" && shift && exec "$@"' sh "$repo" "$CLI_BIN" hook init --remove
            show_out "$LAST_OUT"
        done <<< "$(lines_of_list "$ARMIS_HOOK_REPOS")"
    fi

    local args=$targets res="$WORK/uninstall.$user" status detail ran=0 parsed=0 kind path top left
    [ "$FULL_UNINSTALL" -eq 0 ] || args=$flags
    : > "$res.tsv"
    if [ "$FULL_UNINSTALL" -eq 0 ] && [ -z "$targets" ]; then
        # A bare `armis-cli uninstall` means everything; nothing here was selected.
        vlog "[$user] no client selected; not running armis-cli uninstall"
    elif [ "$DRY_RUN" -eq 1 ]; then
        log "[dry-run] would run: armis-cli uninstall $args"
    elif [ -x "$CLI_BIN" ]; then
        SEQ=$((SEQ + 1))
        LAST_OUT="$WORK/out.$SEQ"
        # shellcheck disable=SC2086 # args is a word list
        as_user "$user" "$home" 0 0 "$CLI_BIN" uninstall $args --format json > "$res.json" 2> "$LAST_OUT"
        LAST_RC=$?
        ran=1
        show_out "$LAST_OUT"
        if jt result "$res.json" > "$res.tsv"; then parsed=1; else : > "$res.tsv"; fi
        if [ "$LAST_RC" -ne 0 ]; then
            rec "$user" mcp-server installed fail
            rec "$user" mcp-server action "armis-cli uninstall exited $LAST_RC; see the log"
        else
            rec "$user" mcp-server installed ok
            rec "$user" mcp-server action "uninstalled"
        fi
    else
        rec "$user" mcp-server installed skip
        rec "$user" mcp-server action "armis-cli is not installed; nothing to uninstall through it"
    fi

    for client in $targets; do
        [ "$DRY_RUN" -eq 0 ] || continue
        if [ ! -d "$(client_detect_dir "$client" "$home")" ]; then
            rec "$user" "$client" installed skip
            continue
        fi
        if [ "$ran" -eq 0 ]; then
            rec "$user" "$client" installed skip
            continue
        fi
        status=$(result_field "$res.tsv" "$client" 2)
        detail=$(result_field "$res.tsv" "$client" 3)
        # A full uninstall lists only the clients it deregistered; a missing one had no entry.
        if [ -z "$status" ] && [ "$parsed" -eq 1 ] && [ "$FULL_UNINSTALL" -eq 1 ]; then
            status=ok
            detail="not registered"
        fi
        case $status in
            ok) ;;
            fail | warn)
                rec "$user" "$client" installed "$status"
                rec "$user" "$client" action "${detail:-could not be removed}"
                continue ;;
            *)
                rec "$user" "$client" installed fail
                rec "$user" "$client" action "armis-cli uninstall reported no result for $client; see the log"
                continue ;;
        esac
        left=""
        while IFS='|' read -r kind path top; do
            [ "$kind" = json ] && [ -n "$top" ] && [ -f "$path" ] || continue
            if ! jt keys "$path" "$top" > "$res.keys"; then left="$path is not valid JSON"; break; fi
            if grep -qxF "$SERVER_KEY" "$res.keys"; then left="$SERVER_KEY is still registered in $path"; break; fi
        done <<< "$(client_files "$client" "$home")"
        rec "$user" "$client" installed ok
        if [ -n "$left" ]; then
            rec "$user" "$client" verified fail
            rec "$user" "$client" action "$left"
        else
            rec "$user" "$client" verified ok
            rec "$user" "$client" action "${detail:-removed}"
        fi
    done

    # The profile block serves every client: keep it while any client stays registered.
    local keep_profile=0
    for client in $ALL_CLIENTS; do in_list "$client" "$targets" || keep_profile=1; done
    if [ "$FULL_UNINSTALL" -eq 1 ] || [ "$keep_profile" -eq 0 ]; then
        remove_profiles "$user" "$home"
        remove_network_env "$user" "$home"
        remove_ca_files "$user" "$home"
        if [ "$ARMIS_KEEP_CREDENTIALS" = 1 ] && [ -f "$home/.armis/$CREDS_ENV_NAME" ]; then
            configure_profiles "$user" "$home" "$(creds_env_line)"
        else
            remove_credentials_env "$user" "$home"
        fi
        [ "$FULL_UNINSTALL" -eq 0 ] || remove_python "$user" "$home"
    fi

    if in_list jetbrains "$ENABLED_EXTRAS" && [ "$DRY_RUN" -eq 0 ]; then
        while IFS= read -r p; do
            [ -n "$p" ] || continue
            [ "$(stat -f %Su "$p" 2>/dev/null)" = "$user" ] || continue
            cfg="$p/.jb-mcp.json"
            [ -f "$cfg" ] || continue
            user_cmd "$user" "$home" 0 0 osascript -l JavaScript "$WORK/json_tool.js" delserver "$cfg" mcpServers "$SERVER_KEY"
            if [ "$LAST_RC" -ne 0 ]; then
                show_out "$LAST_OUT"
                rec "$user" jetbrains installed fail
                rec "$user" jetbrains action "could not remove $SERVER_KEY from $cfg (invalid JSON or not writable)"
            elif grep -qx absent "$LAST_OUT"; then
                rec "$user" jetbrains installed ok
                rec "$user" jetbrains action "not registered in $cfg"
            else
                rec "$user" jetbrains installed ok
                rec "$user" jetbrains action "removed from $cfg"
            fi
        done <<< "$(lines_of_list "$ARMIS_JETBRAINS_PROJECTS")"
    fi

    if [ "$DRY_RUN" -eq 0 ]; then
        as_user "$user" "$home" 0 0 /bin/rm -f \
            "$home/.armis/plugins/armis-appsec-mcp/.env.bak" "$home/.armis/plugins/armis-knowledge-mcp/prod/.env.bak"
    fi
}

# ---- settings that need no user ---------------------------------------------

# note_settings: report choices that leave something out, once per run.
note_settings() {
    if [ "$ARMIS_WITH_KNOWLEDGE" = 1 ] && [ "$WITH_KNOWLEDGE" = 0 ]; then
        rec "-" knowledge detected yes
        rec "-" knowledge installed skip
        rec "-" knowledge action "Armis Knowledge is not available in region eu1; not installed"
    fi
    if [ "$ARMIS_AGENT_HOOKS" = off ] && [ "$ARMIS_HOOK_ENABLE" != 1 ] && ! in_list hook "$ENABLED_EXTRAS"; then
        rec "-" commit-gate installed warn
        rec "-" commit-gate action "ARMIS_AGENT_HOOKS=off and ARMIS_HOOK_ENABLE=0: nothing blocks a commit, push or pull request that was not scanned"
    fi
}

# ---- report -----------------------------------------------------------------

# compute_exit: 3 > 2 > 1 > 0
compute_exit() {
    local code=0
    if [ "$FORCED_EXIT" -ne 0 ]; then
        echo "$FORCED_EXIT"
        return
    fi
    if awk -F'\t' '$3 == "verified" && $4 == "fail" { f = 1 } END { exit f ? 0 : 1 }' "$RESULTS"; then
        code=2
    elif awk -F'\t' '($3 == "installed" || $3 == "auth" || $3 == "verified") && ($4 == "fail" || $4 == "warn") { f = 1 } END { exit f ? 0 : 1 }' "$RESULTS"; then
        code=1
    fi
    echo "$code"
}

# build_table: one row per (user, component), fields separated by \037 so that
# empty fields survive `read`:
# user component detected installed auth verified action
build_table() {
    awk -F'\t' '
        BEGIN { rank["skip"] = 1; rank["ok"] = 2; rank["warn"] = 3; rank["fail"] = 4 }
        $2 == "_user" {
            if ($3 == "auth") auth[$1] = $4
            if ($3 == "action") uact[$1] = (uact[$1] == "" ? $4 : uact[$1] "; " $4)
            next
        }
        {
            k = $1 SUBSEP $2
            if (!(k in seen)) { seen[k] = 1; order[++n] = k; u[k] = $1; c[k] = $2 }
            if ($3 == "action") { act[k] = (act[k] == "" ? $4 : act[k] "; " $4) }
            else if ($3 == "detected") det[k] = $4
            else if ($3 == "installed") { if (rank[$4] >= rank[ins[k]]) ins[k] = $4 }
            else if ($3 == "verified") { if (rank[$4] >= rank[ver[k]]) ver[k] = $4 }
        }
        END {
            for (i = 1; i <= n; i++) {
                k = order[i]
                a = (u[k] in auth) ? auth[u[k]] : ""
                if (c[k] == "armis-cli" || c[k] == "preflight" || c[k] == "cli-path" || c[k] == "profile" || c[k] == "network-env" || c[k] == "corporate-ca" || c[k] == "python" || det[k] == "no") a = ""
                action = act[k]
                if (c[k] == "mcp-server" && uact[u[k]] != "") action = (action == "" ? uact[u[k]] : action "; " uact[u[k]])
                printf "%s\037%s\037%s\037%s\037%s\037%s\037%s\n", u[k], c[k], det[k], ins[k], a, ver[k], action
            }
        }
    ' "$RESULTS"
}

print_matrix() { # print_matrix TABLEFILE ENDPOINT
    local u c d i a v act
    {
        printf 'Endpoint\tUser\tComponent\tDetected\tInstalled\tAuth\tVerified\tAction needed\n'
        while IFS=$'\037' read -r u c d i a v act; do
            if [ "$d" = no ] && [ "$i" = skip ]; then i="skip (not installed)"; fi
            printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$2" "${u/#-/(machine)}" "$c" "${d:--}" "${i:--}" \
                "${a:--}" "${v:--}" "${act:--}"
        done < "$1"
    } | column -t -s $'\t'
}

write_report() { # write_report TABLEFILE ENDPOINT SERIAL CODE STATUS
    local json=${ARMIS_REPORT_PATH%.json}.json
    mkdir -p "$(dirname "$json")" 2>/dev/null || return 1
    jt report "$1" "$json" endpoint "$2" serial "$3" timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        script_version "$SCRIPT_VERSION" cli_version "$ARMIS_CLI_VERSION" mcp_version "${ARMIS_MCP_VERSION:-latest}" \
        region "$ARMIS_REGION" agent_hooks "${ARMIS_AGENT_HOOKS:-unchanged}" \
        proxy "$(mask_url "${PROXY_URL:-none}")" proxy_source "$PROXY_SOURCE" \
        cosign_verified "$CLI_COSIGN" mode "$([ "$DO_UNINSTALL" -eq 1 ] && echo uninstall || echo install)" \
        exit_code "$4" status "$5" || return 1
    chmod 644 "$json"
    log "report: $json"
}

stage_report() {
    local code status table endpoint serial n_components n_failing
    table="$WORK/table.tsv"
    build_table > "$table"
    code=$(compute_exit)
    case $code in
        0) status=ok ;;
        1) status=partial ;;
        *) status=failed ;;
    esac
    endpoint=$(scutil --get ComputerName 2>/dev/null || hostname)
    serial=$(ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null | awk -F'"' '/IOPlatformSerialNumber/ { print $4 }')
    print_matrix "$table" "$endpoint"
    n_components=$(awk -F'\037' 'END { print NR }' "$table")
    n_failing=$(awk -F'\037' '$4 == "fail" || $4 == "warn" || $5 == "fail" || $5 == "warn" || $6 == "fail" || $6 == "warn" { n++ } END { print n + 0 }' "$table")
    if [ "$DRY_RUN" -eq 1 ]; then
        log "[dry-run] no report written"
    elif [ -n "$ARMIS_REPORT_PATH" ]; then
        write_report "$table" "$endpoint" "$serial" "$code" "$status" || warn "could not write the report to $ARMIS_REPORT_PATH"
    fi
    printf 'ARMIS_STATUS=%s components=%s failing=%s\n' "$status" "$n_components" "$n_failing"
    FINAL_CODE=$code
}

# shellcheck disable=SC2329 # runs from the EXIT trap
cleanup() {
    [ -z "$WORK" ] || rm -rf "$WORK"
}

finish() {
    stage_report
    exit "$FINAL_CODE"
}

FINAL_CODE=0

# ---- arguments ---------------------------------------------------------------

usage() {
    awk 'NR > 1 && /^set -u$/ { exit } NR > 1 { sub(/^# ?/, ""); print }' "$0"
    echo ""
    echo "Configuration (environment variables):"
    awk '/^# ---- CONFIG BEGIN/ { on = 1; next } /^# ---- CONFIG END/ { on = 0 } on { print }' "$0"
}

while [ $# -gt 0 ]; do
    case $1 in
        -h | --help) usage; exit 0 ;;
        --dry-run) DRY_RUN=1 ;;
        --uninstall) DO_UNINSTALL=1 ;;
        --non-interactive) NONINTERACTIVE=1 ;;
        --verbose) VERBOSE=1 ;;
        --bundle) WANT_BUNDLE=1 ;;
        --only) [ $# -ge 2 ] || die_usage "--only needs a value"; ONLY=$(split_list "$2"); shift ;;
        --skip) [ $# -ge 2 ] || die_usage "--skip needs a value"; SKIP=$(split_list "$2"); shift ;;
        --report) [ $# -ge 2 ] || die_usage "--report needs a path"; ARMIS_REPORT_PATH=$2; shift ;;
        *) die_usage "unknown option: $1" ;;
    esac
    shift
done

[ -t 0 ] || NONINTERACTIVE=1

[ -z "$ARMIS_TENANT_ID" ] || export ARMIS_TENANT_ID
[ -z "$ARMIS_REGION" ] || export ARMIS_REGION
[ -z "$ARMIS_AGENT_HOOKS" ] || export ARMIS_AGENT_HOOKS
# The release is pinned; a check on every command would also call GitHub.
export ARMIS_NO_UPDATE_CHECK=1

for n in $ONLY $SKIP; do
    in_list "$n" "$VALID_NAMES" || die_usage "unknown component '$n' (valid: $VALID_NAMES)"
done

ARMIS_CLIENTS=$(split_list "$ARMIS_CLIENTS")
for n in $ARMIS_CLIENTS; do
    in_list "$n" "$ALL_CLIENTS" || die_usage "unknown client '$n' in ARMIS_CLIENTS (valid: $ALL_CLIENTS)"
done

case $ARMIS_AUTH_MODE in client-credentials | sso) ;; *) die_usage "ARMIS_AUTH_MODE must be client-credentials or sso" ;; esac
case $ARMIS_SSO_LOGIN in auto | now | skip) ;; *) die_usage "ARMIS_SSO_LOGIN must be auto, now or skip" ;; esac
case $ARMIS_AGENT_HOOKS in "" | on | off) ;; *) die_usage "ARMIS_AGENT_HOOKS must be on or off" ;; esac
case $ARMIS_INSTALL_PYTHON in auto | 0) ;; *) die_usage "ARMIS_INSTALL_PYTHON must be auto or 0" ;; esac
if [ -n "$ARMIS_PYTHON_URL$ARMIS_PYTHON_SHA256" ]; then
    [ -n "$ARMIS_PYTHON_URL" ] && [ -n "$ARMIS_PYTHON_SHA256" ] || die_usage "set ARMIS_PYTHON_URL and ARMIS_PYTHON_SHA256 together"
    matches "$ARMIS_PYTHON_URL" '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?/[A-Za-z0-9._~/%+-]*$' \
        || die_usage "ARMIS_PYTHON_URL must be an https:// URL with no query or credentials"
    ARMIS_PYTHON_SHA256=$(printf '%s' "$ARMIS_PYTHON_SHA256" | tr 'A-F' 'a-f')
    matches "$ARMIS_PYTHON_SHA256" '^[0-9a-f]{64}$' || die_usage "ARMIS_PYTHON_SHA256 must be 64 hex characters"
fi
for v in ARMIS_ALLOW_LATEST ARMIS_HOOK_ENABLE ARMIS_HOOK_FAIL_OPEN ARMIS_WITH_KNOWLEDGE ARMIS_SAMPLE_SCAN ARMIS_KEEP_CREDENTIALS ARMIS_REMOVE_CLI ARMIS_REQUIRE_COSIGN ARMIS_CREDENTIALS_IN_ENV; do
    case ${!v} in 0 | 1) ;; *) die_usage "$v must be 0 or 1" ;; esac
done
[ -z "$ARMIS_TENANT_ID" ] || require_ident ARMIS_TENANT_ID "$ARMIS_TENANT_ID"
if [ -n "$ARMIS_CA_FILE" ] && [ "$DO_UNINSTALL" -eq 0 ] && { [ ! -f "$ARMIS_CA_FILE" ] || [ ! -r "$ARMIS_CA_FILE" ]; }; then
    die_usage "ARMIS_CA_FILE is not a readable file: '$ARMIS_CA_FILE'"
fi
[ -z "$ARMIS_REGION" ] || require_ident ARMIS_REGION "$ARMIS_REGION"
# Also keeps a value starting with "-" from reaching curl as an option.
if [ -n "${ARMIS_API_URL:-}" ]; then
    matches "$ARMIS_API_URL" '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$' \
        || die_usage "ARMIS_API_URL must be an https:// URL with no query or credentials: '$ARMIS_API_URL'"
fi
if [ -n "$ARMIS_INSTALLER_SHA256" ]; then
    ARMIS_INSTALLER_SHA256=$(printf '%s' "$ARMIS_INSTALLER_SHA256" | tr 'A-F' 'a-f')
    matches "$ARMIS_INSTALLER_SHA256" '^[0-9a-f]{64}$' \
        || die_usage "ARMIS_INSTALLER_SHA256 must be 64 hex characters"
fi
if [ -n "$ARMIS_MCP_VERSION" ]; then
    ARMIS_MCP_VERSION=${ARMIS_MCP_VERSION#v}
    matches "$ARMIS_MCP_VERSION" '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' \
        || die_usage "ARMIS_MCP_VERSION must look like 1.4.3"
fi

if [ "$DO_UNINSTALL" -eq 0 ]; then
    if [ -z "$ARMIS_CLI_VERSION" ]; then
        if [ "$NONINTERACTIVE" -eq 1 ] && [ "$ARMIS_ALLOW_LATEST" != 1 ]; then
            die_usage "ARMIS_CLI_VERSION is required with --non-interactive (or set ARMIS_ALLOW_LATEST=1)"
        fi
        ARMIS_CLI_VERSION=latest
    fi
    if [ "$ARMIS_CLI_VERSION" != latest ]; then
        ARMIS_CLI_VERSION=${ARMIS_CLI_VERSION#v}
        valid_version "$ARMIS_CLI_VERSION" || die_usage "ARMIS_CLI_VERSION must look like 1.30.0"
        if version_lt "$ARMIS_CLI_VERSION" "$MIN_CLI_VERSION"; then
            die_usage "ARMIS_CLI_VERSION $ARMIS_CLI_VERSION is too old; this script needs $MIN_CLI_VERSION or later"
        fi
    fi
    if [ "$ARMIS_AUTH_MODE" = sso ] && [ -z "$ARMIS_TENANT_ID" ]; then
        die_usage "ARMIS_TENANT_ID is required with ARMIS_AUTH_MODE=sso"
    fi
    case $ARMIS_REGION in
        us1 | eu1 | au1) ;;
        "") die_usage "ARMIS_REGION is required: us1, eu1 or au1" ;;
        *) die_usage "ARMIS_REGION must be us1, eu1 or au1, not '$ARMIS_REGION'" ;;
    esac
    if [ -z "$ARMIS_MCP_VERSION" ] && [ "$NONINTERACTIVE" -eq 1 ] && [ "$ARMIS_ALLOW_LATEST" != 1 ]; then
        die_usage "ARMIS_MCP_VERSION is required with --non-interactive (or set ARMIS_ALLOW_LATEST=1)"
    fi
    if [ "$ARMIS_AUTH_MODE" = client-credentials ]; then load_credentials; fi
fi
if [ "$DO_UNINSTALL" -eq 1 ] || [ "$ARMIS_AUTH_MODE" != client-credentials ]; then drop_ambient_credentials; fi

# The clients and extras this run touches.
CLIENT_LIST=""
if [ -n "$ONLY" ]; then
    for n in $ONLY; do in_list "$n" "$ALL_CLIENTS" && CLIENT_LIST="$CLIENT_LIST $n"; done
else
    CLIENT_LIST=$ARMIS_CLIENTS
fi
CLIENT_LIST=$(for n in $CLIENT_LIST; do in_list "$n" "$SKIP" || printf '%s ' "$n"; done)
CLIENT_LIST=${CLIENT_LIST% }

ENABLED_EXTRAS=""
for n in jetbrains hook; do
    in_list "$n" "$SKIP" && continue
    if [ -n "$ONLY" ]; then
        in_list "$n" "$ONLY" && ENABLED_EXTRAS="$ENABLED_EXTRAS $n"
    elif [ "$n" = jetbrains ] && [ -n "$ARMIS_JETBRAINS_PROJECTS" ]; then
        ENABLED_EXTRAS="$ENABLED_EXTRAS $n"
    elif [ "$n" = hook ] && { [ "$ARMIS_HOOK_ENABLE" = 1 ] || { [ "$DO_UNINSTALL" -eq 1 ] && [ -n "$ARMIS_HOOK_REPOS" ]; }; }; then
        ENABLED_EXTRAS="$ENABLED_EXTRAS $n"
    fi
done
# A bare run (no --only) still reports on JetBrains, as a hint that does not
# count against the exit code.
JETBRAINS_HINT_ONLY=0
if [ -z "$ONLY" ] && ! in_list jetbrains "$SKIP" && ! in_list jetbrains "$ENABLED_EXTRAS"; then
    ENABLED_EXTRAS="$ENABLED_EXTRAS jetbrains"
    JETBRAINS_HINT_ONLY=1
fi
ENABLED_EXTRAS=${ENABLED_EXTRAS# }

WITH_KNOWLEDGE=$ARMIS_WITH_KNOWLEDGE
[ "$ARMIS_REGION" != eu1 ] || WITH_KNOWLEDGE=0

# A full uninstall (nothing selected) removes everything; --only, --skip or an
# ARMIS_CLIENTS subset narrows it to those clients.
FULL_UNINSTALL=1
if [ -n "$ONLY" ] || [ -n "$SKIP" ]; then FULL_UNINSTALL=0; fi
for n in $ALL_CLIENTS; do in_list "$n" "$ARMIS_CLIENTS" || FULL_UNINSTALL=0; done

if [ "$IS_ROOT" -eq 1 ]; then
    CLI_DIR=${ARMIS_INSTALL_DIR:-/usr/local/bin}
    LOG_DIR=${ARMIS_LOG_DIR:-/Library/Logs/Armis}
else
    CLI_DIR=${ARMIS_INSTALL_DIR:-$HOME/.local/bin}
    LOG_DIR=${ARMIS_LOG_DIR:-$HOME/Library/Logs/Armis}
fi
CLI_BIN="$CLI_DIR/armis-cli"

[ -n "${TMPDIR:-}" ] || TMPDIR=/tmp
# Steps run as other users read WORK; under `sudo -E` TMPDIR is the admin's
# private 0700 directory.
[ "$IS_ROOT" -eq 0 ] || TMPDIR=/tmp
WORK=$(mktemp -d "${TMPDIR%/}/armis-setup.XXXXXX") || die_usage "cannot create a temporary directory"
chmod 755 "$WORK"
trap cleanup EXIT
RESULTS="$WORK/results.tsv"
: > "$RESULTS"
CA_DIR="$WORK/ca"
mkdir -p "$CA_DIR"
chmod 600 "$RESULTS"
write_json_tool

if [ "$DRY_RUN" -eq 0 ]; then
    mkdir -p "$LOG_DIR" 2>/dev/null && chmod 755 "$LOG_DIR" 2>/dev/null
    if [ -d "$LOG_DIR" ] && [ -w "$LOG_DIR" ]; then
        LOG_FILE="$LOG_DIR/enterprise-setup-$RUN_TS.log"
        : > "$LOG_FILE"
        chmod 644 "$LOG_FILE"
    fi
    if [ -z "$ARMIS_REPORT_PATH" ] && [ -d "$LOG_DIR" ]; then
        ARMIS_REPORT_PATH="$LOG_DIR/enterprise-setup-$RUN_TS"
    fi
fi

log "armis enterprise-setup $SCRIPT_VERSION$([ "$DRY_RUN" -eq 1 ] && echo ' (dry run)')"

# ---- main -------------------------------------------------------------------

stage_preflight

USERS=$(resolve_users)
if [ -z "$USERS" ]; then
    rec "-" users installed warn
    rec "-" users action "no user account to configure (nobody logged in?); set ARMIS_TARGET_USERS or re-run when a user is logged in"
fi

for u in $USERS; do
    require_ident user "$u"
done

if [ "$DO_UNINSTALL" -eq 1 ]; then
    for u in $USERS; do
        id "$u" > /dev/null 2>&1 || { rec "$u" mcp-server installed fail; rec "$u" mcp-server action "unknown user $u"; continue; }
        h=$(user_home "$u")
        if [ -z "$h" ] || [ ! -d "$h" ]; then
            rec "$u" mcp-server installed fail
            rec "$u" mcp-server action "no home directory for $u"
            continue
        fi
        stage_uninstall "$u" "$h"
    done
    if [ "$ARMIS_REMOVE_CLI" = 1 ] && [ "$IS_ROOT" -eq 1 ] && [ "$FULL_UNINSTALL" -eq 1 ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
            log "[dry-run] would remove $CLI_BIN"
        else
            rm -f "$CLI_BIN" && rec "-" armis-cli installed ok && rec "-" armis-cli action "removed $CLI_BIN"
        fi
    fi
    finish
fi

stage_cli
note_settings

FIRST_USER=""
for u in $USERS; do
    id "$u" > /dev/null 2>&1 || { rec "$u" mcp-server installed fail; rec "$u" mcp-server action "unknown user $u"; continue; }
    h=$(user_home "$u")
    if [ -z "$h" ] || [ ! -d "$h" ]; then
        rec "$u" mcp-server installed fail
        rec "$u" mcp-server action "no home directory for $u"
        continue
    fi
    if [ -z "$FIRST_USER" ]; then
        FIRST_USER=$u
        network_check "$u" "$h"
    fi
    write_network_env "$u" "$h"
    set_ca_environment "$u" "$h"
    write_credentials_env "$u" "$h"
    stage_auth "$u" "$h"
    check_cli_path "$u" "$h"
    stage_mcp "$u" "$h"
    add_ca_to_env_files "$u" "$h"
    stage_jetbrains "$u" "$h"
    stage_hook "$u" "$h"
    stage_verify "$u" "$h"
done

finish
