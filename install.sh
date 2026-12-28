#!/usr/bin/env bash
# install.sh — install iPhoneUse.app and register the GUI-session LaunchAgent
#
# USAGE (recommended — no auth required; GITHUB_TOKEN not needed for public releases):
#   iphone-use release install /path/to/verified-bundle --confirm
#
# Local / dev usage (skip download; supply a pre-built .app):
#   ./install.sh /path/to/iPhoneUse.app
#
# A second phone, driven by its own daemon (#67):
#   ./install.sh --instance NAME --udid <UDID> [--port N] [/path/to/iPhoneUse.app]
#   ./install.sh --instance NAME --udid <UDID> /path/to/iPhoneUse.app
# All instances share ~/Applications/iPhoneUse.app. Each keeps its own state
# (~/.iphone-use/instances/NAME), launchd labels, token and ports. Updating the
# app restarts previously loaded peers, preserving their enabled/parked state.
#
# Requirements:
#   • Must run as the LOGGED-IN GUI user (not root, not over a bare SSH session).
#   • Aqua (WindowServer) session must be active.
#   • macOS 14 Sonoma or later.
#
# Parse the whole piped script before bootstrap can exit and give curl a broken pipe.
{
set -eu

# Configuration paths are derived immediately below, so reject an unset HOME
# before `set -u` can turn it into an opaque unbound-variable failure.
if [ -z "${HOME:-}" ]; then
    printf 'ERROR: HOME is not set. Run as the logged-in desktop user, not root.\n' >&2
    exit 1
fi
umask 077

# Installs made before the rename set PHONE_REMOTE_*; read them as IPHONE_USE_*
# (the new name wins). Names are [A-Z0-9_], so the eval is safe. Plists
# written by older installers are read the same way (plist_env_get_from).
for _legacy in $(env | sed -n 's/^PHONE_REMOTE_\([A-Z0-9_][A-Z0-9_]*\)=.*/\1/p'); do
    eval "[ -n \"\${IPHONE_USE_${_legacy}+x}\" ] || export IPHONE_USE_${_legacy}=\"\$PHONE_REMOTE_${_legacy}\""
done
unset _legacy
# The runner was WebDriverAgent once: IPHONE_USE_WDA_X is now
# IPHONE_USE_RUNNER_X and WDA_X is IPU_RUNNER_X (the new name wins).
for _legacy in $(env | sed -n 's/^IPHONE_USE_WDA_\([A-Z0-9_][A-Z0-9_]*\)=.*/\1/p'); do
    eval "[ -n \"\${IPHONE_USE_RUNNER_${_legacy}+x}\" ] || export IPHONE_USE_RUNNER_${_legacy}=\"\$IPHONE_USE_WDA_${_legacy}\""
done
for _legacy in $(env | sed -n 's/^WDA_\([A-Z0-9_][A-Z0-9_]*\)=.*/\1/p'); do
    eval "[ -n \"\${IPU_RUNNER_${_legacy}+x}\" ] || export IPU_RUNNER_${_legacy}=\"\$WDA_${_legacy}\""
done
unset _legacy

# ── Inline ad-hoc signer ──────────────────────────────────────────────────────
# Direct mode uses this only when the supplied app has no valid signature. It
# creates no certificate and never changes the user's keychain search list.
#
# Order matters and is not obvious: `iphone-use` is the bundle's MAIN
# executable, so codesign treats signing it as signing the bundle and validates
# nested code as it goes. With `iphone-use-mcp` still only linker-signed at
# that point, that validation fails with "code object is not signed at all /
# In subcomponent: .../iphone-use-mcp" and the whole install rolls back. The
# nested helper must be signed BEFORE anything that pulls in bundle
# validation. Covered by scripts/test-install-adhoc-signing.sh.
_inline_sign() {
    local app="$1"
    codesign --force --sign - "$app/Contents/MacOS/iphone-use-mcp"
    if [ -f "$app/Contents/MacOS/iphone-use-legacy-launch" ]; then
        codesign --force --sign - "$app/Contents/MacOS/iphone-use-legacy-launch"
    fi
    if [ -f "$app/Contents/MacOS/iphone-use-tailnet" ]; then
        codesign --force --sign - "$app/Contents/MacOS/iphone-use-tailnet"
    fi
    codesign --force --sign - "$app/Contents/MacOS/iphone-use"
    codesign --force --sign - "$app"
    ok "Ad-hoc signed without creating a certificate or changing keychain state"
}

# ── Configuration ─────────────────────────────────────────────────────────────
BUNDLE_ID="com.leeguoo.iphone-use"
APP_NAME="iPhoneUse.app"
INSTALL_DIR="$HOME/Applications"
PLIST_LABEL="com.leeguoo.iphone-use"
PLIST_DST="$HOME/Library/LaunchAgents/${PLIST_LABEL}.plist"
OLD_PLIST_LABEL="work.pwtk.iphone-remote"
OLD_PLIST="$HOME/Library/LaunchAgents/${OLD_PLIST_LABEL}.plist"
IPU_RUNNER_PLIST_LABEL="${PLIST_LABEL}.runner"
IPU_RUNNER_PLIST_DST="$HOME/Library/LaunchAgents/${IPU_RUNNER_PLIST_LABEL}.plist"
# Before v0.20 the supervisor was ${PLIST_LABEL}.wda; retire_pre_rename_runner
# moves it once the install commits, so its settings are read from there until then.
PRE_RENAME_RUNNER_PLIST="$HOME/Library/LaunchAgents/${PLIST_LABEL}.wda.plist"
RUNNER_SETTINGS_PLIST="$IPU_RUNNER_PLIST_DST"
if [ ! -f "$RUNNER_SETTINGS_PLIST" ] && [ -f "$PRE_RENAME_RUNNER_PLIST" ]; then
    RUNNER_SETTINGS_PLIST="$PRE_RENAME_RUNNER_PLIST"
fi
LOG_DIR="$HOME/Library/Logs/iPhoneUse"
REPO="leeguooooo/iphone-use"
BINARY_INSIDE_APP="Contents/MacOS/iphone-use"
MCP_BINARY_INSIDE_APP="Contents/MacOS/iphone-use-mcp"

# --instance/--udid/--port select a named instance; --simulator NAME starts
# that iOS Simulator after the install (preview); anything else is the
# optional local app path, as before.
INSTANCE_NAME="default"
# A renamed primary instance remains the target of unqualified installs.
if [ -e "$HOME/.iphone-use/primary-instance" ] || [ -L "$HOME/.iphone-use/primary-instance" ]; then
    [ -f "$HOME/.iphone-use/primary-instance" ] && [ ! -L "$HOME/.iphone-use/primary-instance" ] \
        && [ "$(stat -f %u "$HOME/.iphone-use/primary-instance")" = "$(id -u)" ] \
        && [ "$(stat -f %Lp "$HOME/.iphone-use/primary-instance")" = 600 ] \
        || { printf 'ERROR: primary instance must be a private owned regular file\n' >&2; exit 2; }
    INSTANCE_NAME="$(cat "$HOME/.iphone-use/primary-instance")"
    printf '%s' "$INSTANCE_NAME" | LC_ALL=C grep -Eq '^[a-z][a-z0-9-]{0,31}$' \
        || { printf 'ERROR: invalid primary instance\n' >&2; exit 2; }
    # New phones inherit this Mac's working primary signing policy even when
    # the legacy default LaunchAgent no longer exists after a rename.
    RUNNER_SETTINGS_PLIST="$HOME/Library/LaunchAgents/${PLIST_LABEL}.runner.${INSTANCE_NAME}.plist"
fi
INSTANCE_UDID=""
INSTANCE_PORT=""
INSTALL_ARGS=()
while [ "$#" -gt 0 ]; do
    case "$1" in
        --instance|--udid|--port|--simulator)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                printf 'ERROR: %s requires a value\n' "$1" >&2
                exit 2
            fi
            case "$2" in
                -*)
                    printf "ERROR: %s requires a value, got the option '%s'\n" "$1" "$2" >&2
                    exit 2
                    ;;
            esac
            case "$1" in
                --instance) INSTANCE_NAME="$2" ;;
                --udid) INSTANCE_UDID="$2" ;;
                --port) INSTANCE_PORT="$2" ;;
                # Exported so the pinned inner installer sees it too.
                --simulator) export IPHONE_USE_SETUP_SIMULATOR="$2" ;;
            esac
            shift 2
            ;;
        --no-setup)
            # Exported so the pinned inner installer sees it too.
            export IPHONE_USE_NO_SETUP=1
            shift
            ;;
        --no-auto-update)
            export IPHONE_USE_AUTO_UPDATE=0
            shift
            ;;
        -*)
            # Not an app path. The common way to get here is a caller that
            # kept options in one variable and expanded it unquoted under
            # zsh, which does not word-split: `sh -s -- $a` then passes
            # "--instance ix --udid …" as ONE argument. Treating it as an app
            # path used to fail later with a misleading "local app path"
            # error; name the real problem before anything is touched.
            case "$1" in
                *" "*)
                    printf "ERROR: '%s' arrived as one argument; each option and its value must be separate arguments.\n" "$1" >&2
                    printf '       zsh does not word-split $var: use ${=var}, an array, or write the options out.\n' >&2
                    ;;
                *)
                    printf "ERROR: unknown option '%s' (accepted: --instance NAME, --udid UDID, --port N, --simulator NAME, --no-setup, --no-auto-update, [app path]).\n" "$1" >&2
                    ;;
            esac
            exit 2
            ;;
        *)
            INSTALL_ARGS+=("$1")
            shift
            ;;
    esac
done
set -- ${INSTALL_ARGS[@]+"${INSTALL_ARGS[@]}"}
if [ "$INSTANCE_NAME" = default ] && { [ -n "$INSTANCE_UDID" ] || [ -n "$INSTANCE_PORT" ]; }; then
    printf 'ERROR: --udid/--port are accepted only with --instance NAME\n' >&2
    exit 2
fi

# A piped script has no trustworthy sibling directory. In particular, `$0`
# commonly names the shell, so deriving `./scripts/...` from it would allow the
# caller's current working directory to inject helpers into `curl | sh`.
SCRIPT_SOURCE="${BASH_SOURCE[0]:-}"
SCRIPT_IS_LOCAL=0
SCRIPT_DIR=""
case "$SCRIPT_SOURCE" in
    ""|"-"|/dev/fd/*|/proc/*) ;;
    *)
        if [ "$SCRIPT_SOURCE" = "$0" ] && [ -f "$SCRIPT_SOURCE" ]; then
            SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_SOURCE")" 2>/dev/null && pwd || true)"
            [ -z "$SCRIPT_DIR" ] || SCRIPT_IS_LOCAL=1
        fi
        ;;
esac

TMPDIR_INSTALL=""
BOOTSTRAP_TMP=""
SIGN_SH_DL=""
APP_STAGE=""
APP_BACKUP=""
APP_HAD_EXISTING=0
APP_REPLACED=0
APP_COMMITTED=0
PLIST_STAGE=""
PLIST_BACKUP=""
PLIST_HAD_EXISTING=0
PLIST_REPLACED=0
PLIST_COMMITTED=0
SETUP_RUNNER_STAGE=""
SETUP_RUNNER_DL=""
SETUP_RUNNER_BACKUP=""
SETUP_RUNNER_HAD_EXISTING=0
SETUP_RUNNER_REPLACED=0
SETUP_RUNNER_COMMITTED=0
UNINSTALL_STAGE=""
UNINSTALL_DL=""
UNINSTALL_BACKUP=""
UNINSTALL_HAD_EXISTING=0
UNINSTALL_REPLACED=0
UNINSTALL_COMMITTED=0
IPU_RUNNER_RUNTIME_TOUCHED=0
IPU_RUNNER_TRANSITION_COMMITTED=0
PREINSTALL_RUNNER_LOADED=0
PREINSTALL_RUNNER_DISABLED=0
DAEMON_RUNTIME_TOUCHED=0
DAEMON_RUNTIME_COMMITTED=0
PREINSTALL_DAEMON_LOADED=0
PREINSTALL_DAEMON_DISABLED=0
PREINSTALL_MANUAL_DAEMON_STOPPED=0
PREINSTALL_OLD_DAEMON_LOADED=0
PREINSTALL_OLD_DAEMON_DISABLED=0
OLD_PLIST_DISABLED="${OLD_PLIST}.disabled"
OLD_PLIST_STAGED=""
OLD_DISABLED_BACKUP=""
OLD_DISABLED_HAD_EXISTING=0
OLD_PLIST_REPLACED=0
OLD_PLIST_COMMITTED=0
RELEASE_REF=""
RELEASE_COMMIT=""
LAUNCHD_DISABLED_SNAPSHOT=""
SKILL_CANONICAL_DIR="$HOME/.agents/skills/iphone-use"
SKILL_DEFAULT_LOCK_PATH="$HOME/.agents/.skill-lock.json"
SKILL_XDG_LOCK_PATH=""
SKILL_BACKUP_DIR=""
SKILL_STAGE_DIR=""
SKILL_EXPECTED_DL=""
SKILL_SYNC_TOUCHED=0
SKILL_SYNC_COMMITTED=0
SKILL_SYNCED=0
SKILL_SYNC_KIND=""
SKILL_SYNC_REF=""
SKILL_SYNC_COMMIT=""
SKILL_SYNC_SHA256=""
SKILL_DEFAULT_LOCK_BEFORE_STATE=""
SKILL_DEFAULT_LOCK_AFTER_STATE=""
SKILL_XDG_LOCK_BEFORE_STATE=""
SKILL_XDG_LOCK_AFTER_STATE=""
SKILL_CANONICAL_BEFORE_STATE=""
SKILL_CANONICAL_AFTER_STATE=""
SKILL_CLAUDE_LINK="$HOME/.claude/skills/iphone-use"
SKILL_CLAUDE_LINK_TOUCHED=0
SKILL_CLAUDE_HOME_CREATED=0
SKILL_CLAUDE_SKILLS_CREATED=0
SKILL_CLAUDE_DISCOVERY=0
SKILL_CLAUDE_BEFORE_STATE=""
SKILL_CLAUDE_AFTER_STATE=""
SKILL_INSTALL_SIGNAL_PENDING=0
BOOTSTRAP_SIGNAL_PENDING=0
INSTALL_COMMIT_SIGNAL_PENDING=0
INSTALL_DAEMON_COMMITTED=0
SHARED_APP_PEERS=""
SHARED_APP_PEERS_COMMITTED=0
SHARED_APP_PEERS_TOUCHED=0
SHARED_APP_LOCK=""
NAMED_ROLLBACK_PENDING=0

# Resolve an existing bind address for local health checks, including IPv6.
daemon_probe_host() {
    local host="${1:-127.0.0.1}"
    case "$host" in \[*\]) host="${host#\[}"; host="${host%\]}" ;; esac
    case "$host" in
        0.0.0.0) printf '127.0.0.1' ;;
        ::|0:0:0:0:0:0:0:0) printf '[::1]' ;;
        *:*) printf '[%s]' "$host" ;;
        *) printf '%s' "$host" ;;
    esac
}

# Refuse to stop a loaded definition that differs from its owned disk plist.
shared_app_verify_job() {
    local label="$1" plist="$2" job program expected pid uid command instance
    local ps_bin="${IPHONE_USE_PS_BIN:-/bin/ps}"
    job="$(launchctl print "gui/$UID_NUM/$label")" || return 1
    expected="$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:0' "$plist")" || return 1
    program="$(printf '%s\n' "$job" | sed -n 's/^[[:space:]]*program = //p' | head -1)"
    [ "$program" = "$expected" ] || return 1
    pid="$(printf '%s\n' "$job" | sed -nE 's/^[[:space:]]*pid = ([0-9]+).*$/\1/p' | head -1)"
    printf '%s' "$pid" | grep -Eq '^[0-9]+$' && [ "$pid" -gt 1 ] || return 1
    uid="$("$ps_bin" -p "$pid" -o uid= | tr -d '[:space:]')" || return 1
    [ "$uid" = "$UID_NUM" ] || return 1
    command="$("$ps_bin" -ww -p "$pid" -o command= | sed -E 's/^[[:space:]]*//')" || return 1
    local arg
    arg="$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:1' "$plist")" || return 1
    if [ "$command" != "$expected $arg" ]; then
        # The shell supervisor normally execs the native engine in-place.
        # Its launchd definition remains /bin/bash + the installed shim.
        [ "$expected" = /bin/bash ] || return 1
        local engine state_dir
        state_dir="$(dirname "$arg")"
        engine="$(plist_env_get_from "$plist" IPHONE_USE_SETUP_BIN)"
        if [ -z "$engine" ]; then
            engine="$INSTALL_DIR/$APP_NAME/$BINARY_INSIDE_APP"
        fi
        case "$engine" in
            "$INSTALL_DIR/$APP_NAME/$BINARY_INSIDE_APP"|"$state_dir/runtime/$APP_NAME/$BINARY_INSIDE_APP") ;;
            *) return 1 ;;
        esac
        [ "$command" = "$engine setup-native setup" ] || return 1
    fi
    instance="$(plist_env_get_from "$plist" IPHONE_USE_INSTANCE)"
    if [ -n "$instance" ]; then
        printf '%s\n' "$job" | awk -v name="$instance" \
            '$1 == "IPHONE_USE_INSTANCE" && $2 == "=>" && $3 == name {found=1} END {exit(found ? 0 : 1)}' || return 1
    fi
}

# Stop only snapshotted, previously loaded peers before changing shared code.
shared_app_stop_peers() {
    [ -n "$SHARED_APP_PEERS" ] && [ "$SHARED_APP_PEERS_COMMITTED" = 0 ] || return 0
    [ "$SHARED_APP_PEERS_TOUCHED" = 1 ] || return 0
    [ -f "$SHARED_APP_PEERS/jobs" ] || return 0
    local label plist loaded disabled kind
    while IFS='|' read -r label plist loaded disabled kind; do
        [ "$loaded" = 1 ] || continue
        launchctl bootout "gui/$UID_NUM/$label" >/dev/null 2>&1 || true
        wait_label_gone "gui/$UID_NUM/$label" || return 1
        if launchctl print "gui/$UID_NUM/$label" >/dev/null 2>&1; then return 1; fi
    done < "$SHARED_APP_PEERS/jobs"
}

# Restore a peer's original enablement and loaded state, never resume parked jobs.
shared_app_start_peers() {
    [ -n "$SHARED_APP_PEERS" ] || return 0
    local label plist loaded disabled kind token port host i
    while IFS='|' read -r label plist loaded disabled kind; do
        _restore_launchd_job "$label" "$plist" "$loaded" "$disabled" || return 1
        [ "$loaded" = 1 ] && [ "$kind" = daemon ] || continue
        port="$(plist_env_get_from "$plist" IPHONE_USE_PORT)"
        host="$(daemon_probe_host "$(plist_env_get_from "$plist" IPHONE_USE_HOST)")"
        token="$(plist_env_get_from "$plist" IPHONE_USE_AGENT_TOKEN)"
        [ -n "$token" ] || token="$(plist_env_get_from "$plist" IPHONE_USE_PASSWORD)"
        i=0
        while [ "$i" -lt 30 ]; do
            probe_launchd_daemon "gui/$UID_NUM/$label" "$INSTALL_DIR/$APP_NAME/$BINARY_INSIDE_APP" \
                "$port" "http://$host:$port/agent/status" "$token" && break
            sleep 0.5; i=$((i + 1))
        done
        [ "$i" -lt 30 ] || return 1
    done < "$SHARED_APP_PEERS/jobs"
}

# Restore plist bytes and runtime after the caller restores the previous App.
shared_app_restore_peers() {
    [ -n "$SHARED_APP_PEERS" ] && [ "$SHARED_APP_PEERS_COMMITTED" = 0 ] || return 0
    [ "$SHARED_APP_PEERS_TOUCHED" = 1 ] || return 0
    local label plist loaded disabled kind failed=0
    [ -f "$SHARED_APP_PEERS/jobs" ] || return 0
    while IFS='|' read -r label plist loaded disabled kind; do
        if ! cmp -s "$plist" "$SHARED_APP_PEERS/$label.plist" \
            && ! cmp -s "$plist" "$SHARED_APP_PEERS/$label.new"; then
            warn "Peer configuration changed concurrently; keeping recovery backup: $plist"
            failed=1
            continue
        fi
        if ! cp -p "$SHARED_APP_PEERS/$label.plist" "$plist"; then failed=1; continue; fi
        _restore_launchd_job "$label" "$plist" "$loaded" "$disabled" || failed=1
    done < "$SHARED_APP_PEERS/jobs"
    return "$failed"
}

# Validate/snapshot every other managed instance before a shared App swap.
# No state files are copied or rewritten: only executable locations change.
shared_app_prepare() {
    local exclude="$1" exclude_runner="${2:-}" label plist loaded disabled kind
    [ ! -L "$HOME/.iphone-use" ] || return 1
    mkdir -p "$HOME/.iphone-use" "$INSTALL_DIR" || return 1
    SHARED_APP_LOCK="$HOME/.iphone-use/.shared-app-install-lock"
    if ! mkdir -m 700 "$SHARED_APP_LOCK" 2>/dev/null; then
        SHARED_APP_LOCK=""
        warn "Another shared App install is active (or its lock needs inspection)."
        return 1
    fi
    SHARED_APP_PEERS="$(mktemp -d "$INSTALL_DIR/.iphone-use-peer-backup.XXXXXX")" || return 1
    # All validation completes before any launchd job or plist is changed.
    python3 - "$HOME" "$exclude" "$exclude_runner" "$SHARED_APP_PEERS" <<'PY_SHARED'
import os
from pathlib import Path
import plistlib
import re
import sys

home, exclude, exclude_runner, backup = sys.argv[1:]
home, backup = Path(home), Path(backup)
prefix = 'com.leeguoo.iphone-use'
shared = str(home / 'Applications/iPhoneUse.app/Contents/MacOS/iphone-use')
records = []
for path in sorted((home / 'Library/LaunchAgents').glob(prefix + '*.plist')):
    label = path.stem
    if label in (exclude, exclude_runner):
        continue
    suffix = label[len(prefix):]
    runner = suffix == '.runner' or suffix.startswith('.runner.')
    name = suffix.removeprefix('.runner.').removeprefix('.') if runner else suffix.removeprefix('.')
    if suffix in ('', '.runner'):
        name = 'default'
    elif not re.fullmatch('[a-z][a-z0-9-]{0,31}', name) or name in ('runner', 'wda', 'autoupdate', 'daily-maintenance', 'flow-reverify'):
        continue
    meta = path.lstat()
    if path.is_symlink() or not path.is_file() or meta.st_uid != os.getuid() or meta.st_mode & 0o077:
        raise RuntimeError('Unsafe peer LaunchAgent: ' + label)
    raw = path.read_bytes()
    data = plistlib.loads(raw)
    env = data.get('EnvironmentVariables', {})
    if data.get('Label') != label or env.get('IPHONE_USE_INSTANCE', 'default') != name:
        raise RuntimeError('Peer instance identity mismatch: ' + label)
    state = home / '.iphone-use' if name == 'default' else home / '.iphone-use/instances' / name
    args = data.get('ProgramArguments', [])
    if runner:
        if args != ['/bin/bash', str(state / 'setup-runner.sh')]:
            raise RuntimeError('Unexpected peer setup script: ' + label)
    else:
        allowed = [shared, str(state / 'runtime/iPhoneUse.app/Contents/MacOS/iphone-use')]
        if len(args) != 2 or args[0] not in allowed or args[1] != 'serve':
            raise RuntimeError('Unexpected peer executable: ' + label)
        data['ProgramArguments'][0] = shared
    data.setdefault('EnvironmentVariables', {})['IPHONE_USE_SETUP_BIN'] = shared
    (backup / (label + '.plist')).write_bytes(raw)
    (backup / (label + '.new')).write_bytes(plistlib.dumps(data))
    records.append('|'.join([label, str(path), 'runner' if runner else 'daemon']))
(backup / 'inventory').write_text('\n'.join(records) + ('\n' if records else ''))
PY_SHARED
    [ "$?" = 0 ] || return 1
    LAUNCHD_DISABLED_SNAPSHOT="$(launchctl print-disabled "gui/$UID_NUM")" || return 1
    : > "$SHARED_APP_PEERS/jobs"
    while IFS='|' read -r label plist kind; do
        loaded=0; disabled=0
        if launchctl print "gui/$UID_NUM/$label" >/dev/null 2>&1; then
            shared_app_verify_job "$label" "$plist" || return 1
            loaded=1
        fi
        if launchd_label_is_disabled "$label"; then disabled=1; fi
        printf '%s|%s|%s|%s|%s\n' "$label" "$plist" "$loaded" "$disabled" "$kind" >> "$SHARED_APP_PEERS/jobs"
    done < "$SHARED_APP_PEERS/inventory"
    SHARED_APP_PEERS_TOUCHED=1
    shared_app_stop_peers || return 1
    while IFS='|' read -r label plist loaded disabled kind; do
        # A concurrent edit after validation must abort rather than get lost.
        cmp -s "$plist" "$SHARED_APP_PEERS/$label.plist" || return 1
        cp -p "$SHARED_APP_PEERS/$label.new" "$plist.new.$$" \
            && chmod 600 "$plist.new.$$" && mv -f "$plist.new.$$" "$plist" || return 1
    done < "$SHARED_APP_PEERS/jobs"
}

_restore_app() {
    [ "$APP_COMMITTED" = "0" ] || return 0
    if [ "$APP_REPLACED" != 1 ]; then
        # A signal may arrive after moving the old App but before setting the
        # replacement flag. Detect the completed rename from the filesystem.
        [ "$APP_HAD_EXISTING" = 1 ] && [ -d "$APP_BACKUP" ] && [ ! -e "$DEST" ] || return 0
    fi
    if [ "$APP_HAD_EXISTING" = "1" ] && [ -d "$APP_BACKUP" ]; then
        rm -rf "$DEST" 2>/dev/null || true
        if mv "$APP_BACKUP" "$DEST" 2>/dev/null; then
            APP_BACKUP=""
            warn "Restored the previous iPhoneUse.app after an incomplete install."
        else
            warn "Could not restore the previous app from $APP_BACKUP"
        fi
    else
        rm -rf "$DEST" 2>/dev/null || true
    fi
}

_restore_daemon_plist() {
    [ "$PLIST_COMMITTED" = "0" ] || return 0
    if [ "$PLIST_REPLACED" != 1 ]; then
        [ "$PLIST_HAD_EXISTING" = 1 ] && [ -f "$PLIST_BACKUP" ] && [ ! -e "$PLIST_DST" ] || return 0
    fi
    if [ "$PLIST_HAD_EXISTING" = "1" ] && [ -f "$PLIST_BACKUP" ]; then
        rm -f "$PLIST_DST" 2>/dev/null || true
        if mv "$PLIST_BACKUP" "$PLIST_DST" 2>/dev/null; then
            PLIST_BACKUP=""
            warn "Restored the previous LaunchAgent plist after an incomplete install."
        else
            warn "Could not restore the previous plist from $PLIST_BACKUP"
        fi
    else
        rm -f "$PLIST_DST" 2>/dev/null || true
    fi
}

_restore_setup_runner() {
    [ "$SETUP_RUNNER_REPLACED" = "1" ] || return 0
    [ "$SETUP_RUNNER_COMMITTED" = "0" ] || return 0
    if [ "$SETUP_RUNNER_HAD_EXISTING" = "1" ] && [ -f "$SETUP_RUNNER_BACKUP" ]; then
        local restore_tmp
        restore_tmp="${SETUP_RUNNER_DST}.restore.$$"
        if cp -p "$SETUP_RUNNER_BACKUP" "$restore_tmp" 2>/dev/null \
            && mv -f "$restore_tmp" "$SETUP_RUNNER_DST" 2>/dev/null; then
            rm -f "$SETUP_RUNNER_BACKUP" 2>/dev/null || true
            SETUP_RUNNER_BACKUP=""
            warn "Restored the previous setup-runner.sh after an incomplete install."
        else
            rm -f "$restore_tmp" 2>/dev/null || true
            warn "Could not restore the previous setup-runner.sh from $SETUP_RUNNER_BACKUP"
        fi
    else
        rm -f "$SETUP_RUNNER_DST" 2>/dev/null || true
    fi
}

_restore_uninstall() {
    [ "$UNINSTALL_REPLACED" = "1" ] || return 0
    [ "$UNINSTALL_COMMITTED" = "0" ] || return 0
    if [ "$UNINSTALL_HAD_EXISTING" = "1" ] && [ -f "$UNINSTALL_BACKUP" ]; then
        local restore_tmp
        restore_tmp="${UNINSTALL_DST}.restore.$$"
        if cp -p "$UNINSTALL_BACKUP" "$restore_tmp" 2>/dev/null \
            && mv -f "$restore_tmp" "$UNINSTALL_DST" 2>/dev/null; then
            rm -f "$UNINSTALL_BACKUP" 2>/dev/null || true
            UNINSTALL_BACKUP=""
            warn "Restored the previous uninstall.sh after an incomplete install."
        else
            rm -f "$restore_tmp" 2>/dev/null || true
            warn "Could not restore the previous uninstall.sh from $UNINSTALL_BACKUP"
        fi
    else
        rm -f "$UNINSTALL_DST" 2>/dev/null || true
    fi
}

_restore_old_daemon_plist() {
    [ "$OLD_PLIST_REPLACED" = "1" ] || return 0
    [ "$OLD_PLIST_COMMITTED" = "0" ] || return 0

    if [ -f "$OLD_PLIST_DISABLED" ]; then
        if mv -f "$OLD_PLIST_DISABLED" "$OLD_PLIST" 2>/dev/null; then
            OLD_PLIST_STAGED=""
        else
            warn "Could not restore the previous legacy LaunchAgent plist from $OLD_PLIST_DISABLED"
        fi
    elif [ -n "$OLD_PLIST_STAGED" ] && [ -f "$OLD_PLIST_STAGED" ]; then
        if mv -f "$OLD_PLIST_STAGED" "$OLD_PLIST" 2>/dev/null; then
            OLD_PLIST_STAGED=""
        else
            warn "Could not restore the previous legacy LaunchAgent plist from $OLD_PLIST_STAGED"
        fi
    fi

    if [ "$OLD_DISABLED_HAD_EXISTING" = "1" ] \
        && [ -n "$OLD_DISABLED_BACKUP" ] \
        && [ -f "$OLD_DISABLED_BACKUP" ]; then
        if mv -f "$OLD_DISABLED_BACKUP" "$OLD_PLIST_DISABLED" 2>/dev/null; then
            OLD_DISABLED_BACKUP=""
        else
            warn "Could not restore the previous disabled legacy plist from $OLD_DISABLED_BACKUP"
        fi
    fi
}

_skill_lock_state() {
    local path="$1"
    local sha256
    if [ -L "$path" ]; then
        printf 'unsafe\n'
    elif [ -f "$path" ]; then
        sha256="$(/usr/bin/shasum -a 256 "$path" 2>/dev/null \
            | awk '{print $1}')" || {
                printf 'unsafe\n'
                return 0
            }
        if printf '%s' "$sha256" | grep -Eq '^[0-9a-f]{64}$'; then
            printf 'sha256:%s\n' "$sha256"
        else
            printf 'unsafe\n'
        fi
    elif [ -e "$path" ]; then
        printf 'unsafe\n'
    else
        printf 'absent\n'
    fi
}

_verify_skill_lock_without_floating_entry() {
    local path="$1"
    local state
    local owner

    state="$(_skill_lock_state "$path")"
    case "$state" in
        absent)
            return 0
            ;;
        sha256:*)
            owner="$(stat -f '%u' "$path" 2>/dev/null || true)"
            [ "$owner" = "$UID_NUM" ] || return 1
            /usr/bin/plutil -convert json -o - "$path" >/dev/null 2>&1 \
                || return 1
            ;;
        *)
            return 1
            ;;
    esac
    if /usr/bin/plutil -extract 'skills.iphone-use' json -o - \
        "$path" >/dev/null 2>&1; then
        return 1
    fi
    return 0
}

_restore_skill_lock() {
    local key="$1"
    local path="$2"
    local expected_state="$3"
    local present_marker="$SKILL_BACKUP_DIR/${key}.present"
    local backup="$SKILL_BACKUP_DIR/${key}.original"
    local parent
    local current_state

    [ -n "$path" ] || return 0
    [ -n "$expected_state" ] || return 1
    current_state="$(_skill_lock_state "$path")"
    if [ "$current_state" != "$expected_state" ]; then
        warn "Skills lock changed concurrently; preserving it instead of overwriting: $path"
        return 1
    fi
    parent="$(dirname "$path")"
    if [ -e "$path" ] || [ -L "$path" ]; then
        rm -f "$path" 2>/dev/null || return 1
    fi
    if [ -f "$present_marker" ]; then
        [ -f "$backup" ] || return 1
        mkdir -p "$parent" 2>/dev/null || return 1
        mv "$backup" "$path" 2>/dev/null || return 1
    fi
}

_transaction_node_state() {
    local path="$1"
    local target
    local identity
    if [ -L "$path" ]; then
        target="$(readlink "$path" 2>/dev/null || true)"
        [ -n "$target" ] && printf 'symlink:%s\n' "$target" || printf 'unsafe\n'
    elif [ -e "$path" ]; then
        identity="$(stat -f '%d:%i' "$path" 2>/dev/null || true)"
        [ -n "$identity" ] && printf 'node:%s\n' "$identity" || printf 'unsafe\n'
    else
        printf 'absent\n'
    fi
}

_claude_skill_link_state() {
    _transaction_node_state "$SKILL_CLAUDE_LINK"
}

_skill_path_digest() {
    local path="$1"
    local sha256
    if [ -L "$path" ]; then
        printf 'unsafe\n'
    elif [ -f "$path" ]; then
        sha256="$(/usr/bin/shasum -a 256 "$path" 2>/dev/null \
            | awk '{print $1}')" || {
                printf 'unsafe\n'
                return 0
            }
        if printf '%s' "$sha256" | grep -Eq '^[0-9a-f]{64}$'; then
            printf 'sha256:%s\n' "$sha256"
        else
            printf 'unsafe\n'
        fi
    elif [ -e "$path" ]; then
        printf 'unsafe\n'
    else
        printf 'absent\n'
    fi
}

_canonical_skill_state() {
    local root="${1:-$SKILL_CANONICAL_DIR}"
    local identity
    local entry_count
    local skill_state
    local marker_state
    local target
    if [ -L "$root" ]; then
        target="$(readlink "$root" 2>/dev/null || true)"
        [ -n "$target" ] && printf 'symlink:%s\n' "$target" || printf 'unsafe\n'
    elif [ -d "$root" ]; then
        identity="$(stat -f '%d:%i' "$root" 2>/dev/null || true)"
        entry_count="$(find "$root" -mindepth 1 -maxdepth 1 \
            -print 2>/dev/null | wc -l | tr -d '[:space:]')"
        skill_state="$(_skill_path_digest "$root/SKILL.md")"
        marker_state="$(_skill_path_digest "$root/.iphone-use-release")"
        if [ -n "$identity" ] \
            && printf '%s' "$entry_count" | grep -Eq '^[0-9]+$' \
            && [ "$skill_state" != "unsafe" ] \
            && [ "$marker_state" != "unsafe" ]; then
            printf 'dir:%s:%s:%s:%s\n' \
                "$identity" "$entry_count" "$skill_state" "$marker_state"
        else
            printf 'unsafe\n'
        fi
    elif [ -e "$root" ]; then
        identity="$(stat -f '%d:%i' "$root" 2>/dev/null || true)"
        [ -n "$identity" ] && printf 'node:%s\n' "$identity" || printf 'unsafe\n'
    else
        printf 'absent\n'
    fi
}

_restore_claude_skill_link() {
    local failed=0
    local expected_state
    local current_state

    if [ "$SKILL_CLAUDE_LINK_TOUCHED" = "1" ]; then
        expected_state="${SKILL_CLAUDE_AFTER_STATE:-$SKILL_CLAUDE_BEFORE_STATE}"
        current_state="$(_claude_skill_link_state)"
        if [ -z "$expected_state" ] \
            || [ "$current_state" != "$expected_state" ]; then
            warn "Claude skill target changed concurrently; preserving it instead of overwriting: $SKILL_CLAUDE_LINK"
            failed=1
        elif [ -f "$SKILL_BACKUP_DIR/claude-link.present" ]; then
            if [ -e "$SKILL_BACKUP_DIR/claude-link.original" ] \
                || [ -L "$SKILL_BACKUP_DIR/claude-link.original" ]; then
                if [ -e "$SKILL_CLAUDE_LINK" ] || [ -L "$SKILL_CLAUDE_LINK" ]; then
                    rm -rf "$SKILL_CLAUDE_LINK" 2>/dev/null || failed=1
                fi
                if [ "$failed" = "0" ]; then
                    mv "$SKILL_BACKUP_DIR/claude-link.original" \
                        "$SKILL_CLAUDE_LINK" 2>/dev/null || failed=1
                fi
            elif [ ! -e "$SKILL_CLAUDE_LINK" ] && [ ! -L "$SKILL_CLAUDE_LINK" ]; then
                failed=1
            fi
        elif [ -e "$SKILL_CLAUDE_LINK" ] || [ -L "$SKILL_CLAUDE_LINK" ]; then
            rm -rf "$SKILL_CLAUDE_LINK" 2>/dev/null || failed=1
        fi
    fi

    if [ "$SKILL_CLAUDE_SKILLS_CREATED" = "1" ]; then
        rmdir "$HOME/.claude/skills" 2>/dev/null || true
    fi
    if [ "$SKILL_CLAUDE_HOME_CREATED" = "1" ]; then
        rmdir "$HOME/.claude" 2>/dev/null || true
    fi
    return "$failed"
}

_restore_skill_state() {
    local failed=0
    local canonical_failed=0
    local canonical_expected_state
    local canonical_current_state
    [ "$SKILL_SYNC_TOUCHED" = "1" ] || return 0
    [ "$SKILL_SYNC_COMMITTED" = "0" ] || return 0
    [ -n "$SKILL_BACKUP_DIR" ] && [ -d "$SKILL_BACKUP_DIR" ] || return 1

    canonical_expected_state="${SKILL_CANONICAL_AFTER_STATE:-$SKILL_CANONICAL_BEFORE_STATE}"
    canonical_current_state="$(_canonical_skill_state)"
    if [ -z "$canonical_expected_state" ] \
        || [ "$canonical_current_state" != "$canonical_expected_state" ]; then
        warn "Canonical iphone-use skill changed concurrently; preserving it and its discovery/lock state: $SKILL_CANONICAL_DIR"
        failed=1
    else
        _restore_claude_skill_link || failed=1

        if [ -f "$SKILL_BACKUP_DIR/canonical.present" ]; then
            if [ -e "$SKILL_BACKUP_DIR/canonical.original" ] \
                || [ -L "$SKILL_BACKUP_DIR/canonical.original" ]; then
                if [ -e "$SKILL_CANONICAL_DIR" ] || [ -L "$SKILL_CANONICAL_DIR" ]; then
                    rm -rf "$SKILL_CANONICAL_DIR" 2>/dev/null || canonical_failed=1
                fi
                mkdir -p "$(dirname "$SKILL_CANONICAL_DIR")" 2>/dev/null \
                    || canonical_failed=1
                if [ "$canonical_failed" = "0" ]; then
                    mv "$SKILL_BACKUP_DIR/canonical.original" \
                        "$SKILL_CANONICAL_DIR" 2>/dev/null || canonical_failed=1
                fi
                [ "$canonical_failed" = "0" ] || failed=1
            elif [ ! -e "$SKILL_CANONICAL_DIR" ] && [ ! -L "$SKILL_CANONICAL_DIR" ]; then
                # The transaction was marked touched immediately before moving
                # the old directory. If that move never happened, the original
                # must still be present at the canonical path.
                failed=1
            fi
        elif [ -e "$SKILL_CANONICAL_DIR" ] || [ -L "$SKILL_CANONICAL_DIR" ]; then
            rm -rf "$SKILL_CANONICAL_DIR" 2>/dev/null || failed=1
        fi

        _restore_skill_lock \
            "lock-default" \
            "$SKILL_DEFAULT_LOCK_PATH" \
            "${SKILL_DEFAULT_LOCK_AFTER_STATE:-$SKILL_DEFAULT_LOCK_BEFORE_STATE}" \
            || failed=1
        if [ -n "$SKILL_XDG_LOCK_PATH" ] \
            && [ "$SKILL_XDG_LOCK_PATH" != "$SKILL_DEFAULT_LOCK_PATH" ]; then
            _restore_skill_lock \
                "lock-xdg" \
                "$SKILL_XDG_LOCK_PATH" \
                "${SKILL_XDG_LOCK_AFTER_STATE:-$SKILL_XDG_LOCK_BEFORE_STATE}" \
                || failed=1
        fi
    fi

    if [ "$failed" = "0" ]; then
        SKILL_SYNC_TOUCHED=0
        rm -rf "$SKILL_BACKUP_DIR" 2>/dev/null || true
        SKILL_BACKUP_DIR=""
        warn "Restored the previous agent skill after an incomplete install."
        return 0
    fi
    warn "Agent skill rollback was incomplete; recovery backup retained at $SKILL_BACKUP_DIR"
    return 1
}

_restore_launchd_job() {
    local label="$1"
    local plist="$2"
    local was_loaded="$3"
    local was_disabled="$4"
    local target="gui/$UID_NUM/$label"
    local _

    launchctl bootout "$target" >/dev/null 2>&1 || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        launchctl print "$target" >/dev/null 2>&1 || break
        sleep 0.5
    done
    if [ "$was_loaded" = "1" ]; then
        if [ ! -f "$plist" ]; then
            warn "Cannot restore previously loaded $label because its plist is missing: $plist"
            return 1
        fi
        launchctl enable "$target" >/dev/null 2>&1 \
            || { warn "Could not enable $label while restoring its previous loaded state."; return 1; }
        if ! launchctl bootstrap "gui/$UID_NUM" "$plist" >/dev/null 2>&1; then
            sleep 1
            launchctl bootout "$target" >/dev/null 2>&1 || true
            sleep 1
            launchctl bootstrap "gui/$UID_NUM" "$plist" >/dev/null 2>&1 \
                || { warn "Could not bootstrap the restored job from $plist"; return 1; }
        fi
        launchctl kickstart -k "$target" >/dev/null 2>&1 \
            || { warn "Could not restart the restored job $target"; return 1; }
        launchctl print "$target" >/dev/null 2>&1 \
            || { warn "Restored job did not remain loaded: $target"; return 1; }
    fi

    if [ "$was_disabled" = "1" ]; then
        launchctl disable "$target" >/dev/null 2>&1 \
            || { warn "Could not restore the disabled state for $target"; return 1; }
    else
        launchctl enable "$target" >/dev/null 2>&1 \
            || { warn "Could not restore the enabled state for $target"; return 1; }
    fi
}

_restore_daemon_runtime() {
    local failed=0
    [ "$DAEMON_RUNTIME_TOUCHED" = "1" ] || return 0
    [ "$DAEMON_RUNTIME_COMMITTED" = "0" ] || return 0

    _restore_launchd_job "$PLIST_LABEL" "$PLIST_DST" \
        "$PREINSTALL_DAEMON_LOADED" "$PREINSTALL_DAEMON_DISABLED" \
        || failed=1
    _restore_launchd_job "$OLD_PLIST_LABEL" "$OLD_PLIST" \
        "$PREINSTALL_OLD_DAEMON_LOADED" "$PREINSTALL_OLD_DAEMON_DISABLED" \
        || failed=1
    if [ "$failed" = "0" ]; then
        DAEMON_RUNTIME_TOUCHED=0
        warn "Restored the previous daemon enabled/loaded state after an incomplete install."
    else
        warn "Daemon runtime rollback was incomplete; inspect the two product LaunchAgent labels."
    fi
}

_restore_runner_transition() {
    [ "$IPU_RUNNER_RUNTIME_TOUCHED" = "1" ] || return 0
    [ "$IPU_RUNNER_TRANSITION_COMMITTED" = "0" ] || return 0

    if _restore_launchd_job "$IPU_RUNNER_PLIST_LABEL" "$IPU_RUNNER_PLIST_DST" \
        "$PREINSTALL_RUNNER_LOADED" "$PREINSTALL_RUNNER_DISABLED"; then
        IPU_RUNNER_RUNTIME_TOUCHED=0
        warn "Restored the previous device runner supervisor enabled/loaded state after an incomplete install."
    else
        warn "runner supervisor rollback was incomplete; recovery plist retained at $IPU_RUNNER_PLIST_DST"
        return 1
    fi
}

_installer_cleanup() {
    local status=$?
    trap - EXIT
    if [ "$status" -ne 0 ] \
        && [ "$SKILL_SYNC_KIND" = "bootstrap" ] \
        && [ "$INSTALL_DAEMON_COMMITTED" = "1" ]; then
        # The pinned outer installer owns the companion-skill commit. Once
        # this inner process has committed daemon state, it must report
        # success so the outer process cannot roll the matching skill back
        # because of a later signal, closed output pipe, or summary failure.
        status=0
    fi
    if [ "$status" -ne 0 ]; then
        if [ "$NAMED_ROLLBACK_PENDING" = 1 ]; then named_restore || true; fi
        shared_app_stop_peers || true
        _restore_skill_state || true
        _restore_daemon_plist
        _restore_old_daemon_plist
        _restore_uninstall
        _restore_setup_runner
        _restore_runner_sources
        _restore_app
        shared_app_restore_peers || true
        _restore_runner_transition || true
        _restore_daemon_runtime
        if [ "$PREINSTALL_MANUAL_DAEMON_STOPPED" = "1" ]; then
            warn "The previously manual daemon was safely stopped for LaunchAgent takeover and was not restarted after rollback. Rerun the installer after fixing the reported error."
        fi
    fi
    if [ -n "$SHARED_APP_LOCK" ]; then
        rmdir "$SHARED_APP_LOCK" 2>/dev/null || true
    fi
    if [ -n "$SHARED_APP_PEERS" ]; then
        if [ "$SHARED_APP_PEERS_COMMITTED" = 1 ]; then
            rm -rf "$SHARED_APP_PEERS"
        else
            warn "Shared-app recovery records retained at: $SHARED_APP_PEERS"
        fi
    fi
    [ -z "$APP_STAGE" ] || rm -rf "$APP_STAGE" 2>/dev/null || true
    [ -z "$PLIST_STAGE" ] || rm -f "$PLIST_STAGE" 2>/dev/null || true
    [ -z "$SIGN_SH_DL" ] || rm -f "$SIGN_SH_DL" 2>/dev/null || true
    [ -z "$SETUP_RUNNER_STAGE" ] || rm -f "$SETUP_RUNNER_STAGE" 2>/dev/null || true
    [ -z "$SETUP_RUNNER_DL" ] || rm -f "$SETUP_RUNNER_DL" 2>/dev/null || true
    [ -z "$UNINSTALL_STAGE" ] || rm -f "$UNINSTALL_STAGE" 2>/dev/null || true
    [ -z "$UNINSTALL_DL" ] || rm -f "$UNINSTALL_DL" 2>/dev/null || true
    [ -z "$RUNNER_SRC_STAGE" ] || rm -rf "$RUNNER_SRC_STAGE" 2>/dev/null || true
    [ -z "$RUNNER_SRC_DL" ] || rm -rf "$RUNNER_SRC_DL" 2>/dev/null || true
    [ -z "$SKILL_STAGE_DIR" ] || rm -rf "$SKILL_STAGE_DIR" 2>/dev/null || true
    [ -z "$SKILL_EXPECTED_DL" ] || rm -f "$SKILL_EXPECTED_DL" 2>/dev/null || true
    [ -z "$TMPDIR_INSTALL" ] || rm -rf "$TMPDIR_INSTALL" 2>/dev/null || true
    [ -z "$BOOTSTRAP_TMP" ] || rm -rf "$BOOTSTRAP_TMP" 2>/dev/null || true
    [ -z "$APP_BACKUP" ] \
        || warn "App recovery backup retained at: $APP_BACKUP"
    [ -z "$PLIST_BACKUP" ] \
        || warn "LaunchAgent recovery backup retained at: $PLIST_BACKUP"
    [ -z "$SETUP_RUNNER_BACKUP" ] \
        || warn "setup-runner.sh recovery backup retained at: $SETUP_RUNNER_BACKUP"
    [ -z "$UNINSTALL_BACKUP" ] \
        || warn "uninstall.sh recovery backup retained at: $UNINSTALL_BACKUP"
    [ -z "$RUNNER_SRC_BACKUP" ] || [ ! -d "$RUNNER_SRC_BACKUP" ] \
        || warn "Device runner source recovery backup retained at: $RUNNER_SRC_BACKUP"
    [ -z "$OLD_DISABLED_BACKUP" ] \
        || warn "Legacy disabled-plist recovery backup retained at: $OLD_DISABLED_BACKUP"
    [ -z "$OLD_PLIST_STAGED" ] \
        || warn "Legacy active-plist recovery backup retained at: $OLD_PLIST_STAGED"
    [ -z "$SKILL_BACKUP_DIR" ] \
        || warn "Agent skill recovery backup retained at: $SKILL_BACKUP_DIR"
    exit "$status"
}
trap _installer_cleanup EXIT
trap 'exit 130' HUP INT TERM

# ── Colours ───────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BOLD='\033[1m'; RESET='\033[0m'
ok()   { printf "${GREEN}✓${RESET} %s\n" "$*"; }
warn() { printf "${YELLOW}⚠${RESET}  %s\n" "$*"; }
die()  { printf "${RED}✗ ERROR:${RESET} %s\n" "$*" >&2; exit 1; }
info() { printf "  %s\n" "$*"; }

# ── `iphone-use` on PATH ──────────────────────────────────────────────────────
# The daemon binary doubles as the CLI (`iphone-use upgrade`, `stop`, ...).
# Link it into ~/.local/bin (IPHONE_USE_BIN_DIR overrides) so the family's
# upgrade command works without knowing the app path. Only a missing path or a
# link that already points at an iPhoneUse.app executable is (re)written; any
# other file there belongs to someone else and is left alone. The link target
# is the stable app path, so an upgrade or rollback never leaves it dangling.
# Runs after the daemon transaction commits; a failure here only warns.
install_cli_link() {
    local target="$1"
    local dir="${IPHONE_USE_BIN_DIR:-$HOME/.local/bin}"
    local link="$dir/iphone-use"
    local current
    if [ -L "$link" ]; then
        current="$(readlink "$link" 2>/dev/null || true)"
        case "$current" in
            "$target") ;;
            */iPhoneUse.app/Contents/MacOS/iphone-use) ;;
            *)
                warn "Left $link alone: it points at ${current:-an unreadable target}, not iphone-use."
                info "Run the CLI as: $target"
                return 0
                ;;
        esac
    elif [ -e "$link" ]; then
        warn "Left $link alone: it is not a link this installer made."
        info "Run the CLI as: $target"
        return 0
    fi
    if [ "${current:-}" != "$target" ]; then
        if ! (umask 022 && mkdir -p "$dir") 2>/dev/null \
            || ! ln -sfn "$target" "$link" 2>/dev/null; then
            warn "Could not link $link; run the CLI as: $target"
            return 0
        fi
    fi
    ok "Command line: $link -> $target"
    case ":${PATH:-}:" in
        *":$dir:"*) ;;
        *) warn "$dir is not on PATH; add it to use \`iphone-use upgrade\` (or run $target)." ;;
    esac
    return 0
}

# ── First run ─────────────────────────────────────────────────────────────────
# A first install goes on to set the phone up (when one is plugged in), show
# that an agent can drive it, register the MCP server with Claude Code, and
# sign the browser in with a one-time link. Upgrades (`iphone-use upgrade`,
# the auto-update job) and runs without a terminal skip the parts that touch
# the phone or open windows; --no-setup / IPHONE_USE_NO_SETUP=1 skips setup.
first_run_interactive() {
    [ -t 1 ] && [ -z "${CI:-}" ]
}

can_open_windows() {
    [ -z "${SSH_CONNECTION:-}${SSH_TTY:-}" ] && [ -x /usr/bin/open ]
}

# USB-attached iPhones, by UDID, straight from usbmuxd (no extra tools).
usb_iphones() {
    python3 - 2>/dev/null <<'PY'
import socket, struct, plistlib
try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(3)
    s.connect("/var/run/usbmuxd")
    p = plistlib.dumps({"MessageType": "ListDevices", "ClientVersionString": "x", "ProgName": "x"})
    s.sendall(struct.pack("<IIII", len(p) + 16, 1, 8, 1) + p)
    h = s.recv(16); n = struct.unpack("<I", h[:4])[0]; d = b""
    while len(d) < n - 16:
        d += s.recv(n - 16 - len(d))
    devices = plistlib.loads(d).get("DeviceList", [])
    print(" ".join(sorted({x["Properties"]["SerialNumber"] for x in devices
                           if x["Properties"].get("ConnectionType") == "USB"})))
except Exception:
    pass
PY
}

# first_run_setup <cli> <wanted-udid-or-empty> [--instance NAME]
# Sets FIRST_SETUP_DONE=1 when setup and the demo both succeeded.
FIRST_SETUP_DONE=0
first_run_setup() {
    local cli="$1" wanted="$2" usb rerun="iphone-use setup"
    shift 2
    [ "$#" -eq 0 ] || rerun="$rerun $*"
    echo ""
    printf '%b━━━ Set up the iPhone ━━━%b\n' "$BOLD" "$RESET"
    if [ "${IPHONE_USE_NO_SETUP:-0}" = "1" ]; then
        info "Skipped (--no-setup). When the iPhone is plugged in and unlocked, run: $rerun"
        return 0
    fi
    usb="$(usb_iphones)"
    if [ -z "$usb" ] || { [ -n "$wanted" ] && case " $usb " in *" $wanted "*) false ;; *) true ;; esac; }; then
        info "Plug the iPhone in with a cable, unlock it, then run: $rerun"
        info "No phone at hand? Drive an iOS Simulator instead (preview, needs Xcode): iphone-use simulator start \"iPhone 16 Pro\""
        return 0
    fi
    info "An iPhone is plugged in; setting it up now (keep it unlocked; the first build takes a few minutes)."
    echo ""
    if ! "$cli" setup "$@"; then
        echo ""
        warn "Setup stopped. Fix what it said above, then run: $rerun"
        return 0
    fi
    echo ""
    printf '%b━━━ First run ━━━%b\n' "$BOLD" "$RESET"
    if "$cli" try "$@"; then
        FIRST_SETUP_DONE=1
    else
        warn "The phone is set up but the first run did not finish; check with: iphone-use status${*:+ $*}"
    fi
}

# simulator_setup <cli> <mcp-binary>
# --simulator NAME / IPHONE_USE_SETUP_SIMULATOR=NAME (preview): start that
# simulator with the runner and a daemon (instance `sim`) and register an
# iphone-sim MCP server for it. It was asked for, so it also runs without a
# terminal (CI) and on upgrades, and a failure fails the install.
simulator_setup() {
    local cli="$1" mcp="$2" name="${IPHONE_USE_SETUP_SIMULATOR:-}"
    echo ""
    printf '%b━━━ Set up the simulator ━━━%b\n' "$BOLD" "$RESET"
    if ! "$cli" setup --simulator "$name"; then
        echo ""
        warn "The simulator did not start. Fix what it said above, then run: iphone-use simulator start \"$name\""
        return 1
    fi
    if [ "${IPHONE_USE_NO_CLIENT_SETUP:-0}" != "1" ]; then
        register_claude_mcp "$mcp" "iphone-sim" "sim"
    fi
}

# register_claude_mcp <mcp-binary> <server-name> [instance]
# The bare command is enough: the MCP server reads its daemon URL and token
# from the daemon's own LaunchAgent, so no secret lands in Claude's config.
register_claude_mcp() {
    local mcp="$1" name="$2" instance="${3:-}" existing json
    command -v claude >/dev/null 2>&1 || {
        info "MCP command for agents: $mcp${instance:+ (env IPHONE_USE_INSTANCE=$instance)}"
        return 0
    }
    if existing="$(claude mcp get "$name" 2>/dev/null)"; then
        if printf '%s' "$existing" | grep -qF "$mcp"; then
            ok "Claude Code already has the $name MCP server."
        else
            warn "Claude Code already has an MCP server named $name with another command; left it unchanged."
        fi
        return 0
    fi
    if [ -n "$instance" ]; then
        json="$(printf '{"type":"stdio","command":"%s","args":[],"env":{"IPHONE_USE_INSTANCE":"%s"}}' "$mcp" "$instance")"
    else
        json="$(printf '{"type":"stdio","command":"%s","args":[]}' "$mcp")"
    fi
    if claude mcp add-json -s user "$name" "$json" >/dev/null 2>&1; then
        ok "Claude Code can now use the iPhone (MCP server \"$name\"). Undo: claude mcp remove -s user $name"
    else
        warn "Could not register the MCP server with Claude Code; add it by hand: claude mcp add -s user $name -- $mcp"
    fi
}

# register_codex_mcp <mcp-binary> <server-name> [instance]
# Same for the Codex CLI (~/.codex/config.toml). The name matches the one the
# Codex plugin ships, so a plugin install and this entry stay one tool set.
register_codex_mcp() {
    local mcp="$1" name="$2" instance="${3:-}" existing current
    command -v codex >/dev/null 2>&1 || return 0
    if existing="$(codex mcp get "$name" --json 2>/dev/null)"; then
        # "<command>\t<IPHONE_USE_INSTANCE or empty>" of the existing entry.
        current="$(printf '%s' "$existing" | python3 -c '
import json, sys
t = json.load(sys.stdin).get("transport") or {}
print("%s\t%s" % (t.get("command") or "", (t.get("env") or {}).get("IPHONE_USE_INSTANCE") or ""))
' 2>/dev/null)" || current=""
        if [ "$current" = "$mcp	$instance" ]; then
            ok "Codex already has the $name MCP server."
            return 0
        fi
        if [ -z "$instance" ] \
            && printf '%s' "$existing" | grep -qF "\$HOME/Applications/$APP_NAME/$MCP_BINARY_INSIDE_APP"; then
            # The plugin's launcher: the default daemon, which is this install.
            ok "Codex already has the $name MCP server (from the iPhone Use plugin)."
            return 0
        fi
        if [ "${current%%	*}" != "$mcp" ]; then
            warn "Codex already has an MCP server named $name with another command; left it unchanged."
            return 0
        fi
        # Our binary aimed at the wrong phone (instance env missing or
        # different): replace it so $name drives this instance.
        if ! codex mcp remove "$name" >/dev/null 2>&1; then
            warn "Codex's $name MCP server does not target instance ${instance:-default}; fix it by hand: codex mcp remove $name"
            return 0
        fi
    fi
    if [ -n "$instance" ]; then
        set -- codex mcp add "$name" --env "IPHONE_USE_INSTANCE=$instance" -- "$mcp"
    else
        set -- codex mcp add "$name" -- "$mcp"
    fi
    if "$@" >/dev/null 2>&1; then
        ok "Codex can now use the iPhone (MCP server \"$name\"). Undo: codex mcp remove $name"
    else
        warn "Could not register the MCP server with Codex; add it by hand: $*"
    fi
}

# register_json_mcp <client> <config-file> <mcp-binary> <server-name> [instance]
# Adds the server to a desktop client's JSON config ({"mcpServers": {...}}),
# only when the client's config directory exists (the app is installed).
# Other servers and keys are kept, the old file is backed up next to it as
# <file>.iphone-use.bak, and an unreadable file or a same-named entry with
# another command is left alone. IPHONE_USE_NO_CLIENT_SETUP=1 skips it.
register_json_mcp() {
    local client="$1" file="$2" mcp="$3" name="$4" instance="${5:-}" rc=0
    [ "${IPHONE_USE_NO_CLIENT_SETUP:-0}" = "1" ] && return 0
    [ -d "$(dirname "$file")" ] || return 0
    command -v python3 >/dev/null 2>&1 || return 0
    python3 - "$file" "$mcp" "$name" "$instance" 2>/dev/null <<'PY' || rc=$?
import json, os, shutil, sys, tempfile
path, mcp, name, instance = sys.argv[1:5]
path = os.path.realpath(path)  # a symlinked config keeps its link
cfg = {}
if os.path.exists(path):
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
        cfg = json.loads(text) if text.strip() else {}
    except (OSError, ValueError):
        sys.exit(5)
if not isinstance(cfg, dict):
    sys.exit(5)
servers = cfg.setdefault("mcpServers", {})
if not isinstance(servers, dict):
    sys.exit(5)
entry = {"command": mcp, "args": []}
if instance:
    entry["env"] = {"IPHONE_USE_INSTANCE": instance}
old = servers.get(name)
if old is not None:
    same = isinstance(old, dict) and old.get("command") == mcp \
        and ((old.get("env") or {}).get("IPHONE_USE_INSTANCE") or "") == instance
    sys.exit(3 if same else 4)
servers[name] = entry
if os.path.exists(path):
    shutil.copy2(path, path + ".iphone-use.bak")
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".iphone-use.")
try:
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
        f.write("\n")
    if os.path.exists(path):
        shutil.copymode(path, tmp)
    os.replace(tmp, path)
except BaseException:
    os.unlink(tmp)
    raise
PY
    case "$rc" in
        0) ok "$client can now use the iPhone (MCP server \"$name\" in $file; restart $client). Undo: remove \"$name\" from that file" ;;
        3) ok "$client already has the $name MCP server." ;;
        4) warn "$client already has an MCP server named $name with another command; left it unchanged." ;;
        5) warn "Could not read $file as JSON; left it unchanged. Add \"$name\": {\"command\": \"$mcp\"} under mcpServers by hand." ;;
        *) warn "Could not register the MCP server with $client; add \"$name\": {\"command\": \"$mcp\"} under mcpServers in $file by hand." ;;
    esac
}

# register_desktop_mcp <mcp-binary> <server-name> [instance]: Cursor and Claude Desktop.
register_desktop_mcp() {
    register_json_mcp "Cursor" "$HOME/.cursor/mcp.json" "$@"
    register_json_mcp "Claude Desktop" "$HOME/Library/Application Support/Claude/claude_desktop_config.json" "$@"
}

# first_run_login <cli> [--instance NAME]: one-time browser sign-in + phone QR.
first_run_login() {
    local cli="$1"
    shift
    echo ""
    printf '%b━━━ Open the control page ━━━%b\n' "$BOLD" "$RESET"
    if can_open_windows; then
        "$cli" login "$@" || warn "Could not make a sign-in link; run: iphone-use login${*:+ $*}"
    else
        "$cli" login --no-open "$@" || warn "Could not make a sign-in link; run: iphone-use login${*:+ $*}"
    fi
}

validate_release_ref() {
    printf '%s' "$1" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]*$'
}

validate_release_commit() {
    printf '%s' "$1" | grep -Eq '^[0-9A-Fa-f]{40}$'
}

# macOS before Sonoma prints `=> true`; current releases print `=> disabled`.
# Matching only `true` read every disabled label as enabled, so upgrades
# re-enabled a parked runner supervisor and rollback restored the wrong state.
launchd_label_is_disabled() {
    local label="$1"
    printf '%s\n' "$LAUNCHD_DISABLED_SNAPSHOT" \
        | awk -v wanted="\"$label\"" \
            '$1 == wanted && $2 == "=>" && $3 ~ /^(true|disabled)[,;]?$/ { found = 1 }
             END { exit(found ? 0 : 1) }'
}

# wait_label_gone <gui/uid/label>: `bootout` is asynchronous; a bootstrap fired
# before the old job is gone races its teardown ("Bootstrap failed: 5").
wait_label_gone() {
    local i=0
    while launchctl print "$1" >/dev/null 2>&1 && [ "$i" -lt 50 ]; do
        sleep 0.2
        i=$((i + 1))
    done
}

# retire_pre_rename_runner <state dir> <old supervisor label> <new label>
# Before v0.20 the runner was named after WebDriverAgent: its supervisor ran
# as com.leeguoo.iphone-use.wda[.<name>] with WDA_* settings, and its state
# files were wda-*.log, wda-runner.pid, wda-setup-status.json and
# setup-wda.sh. Two supervisors would race for one phone, so stop the old job,
# carry its plist over to the new label and settings names, and move the
# state files to their new names. The carried-over job stays unloaded: the
# daemon starts it on the next agent request, as after an idle release.
retire_pre_rename_runner() {
    local state_dir="$1" old_label="$2" new_label="$3"
    local old_plist="$HOME/Library/LaunchAgents/$old_label.plist"
    local new_plist="$HOME/Library/LaunchAgents/$new_label.plist"
    local stage key value new_key i file new_file
    if launchctl print "gui/$UID_NUM/$old_label" >/dev/null 2>&1; then
        launchctl bootout "gui/$UID_NUM/$old_label" 2>/dev/null || true
        wait_label_gone "gui/$UID_NUM/$old_label"
        launchctl print "gui/$UID_NUM/$old_label" >/dev/null 2>&1 \
            && { warn "Could not stop the pre-rename runner supervisor $old_label."; return 1; }
    fi
    if [ -f "$old_plist" ]; then
        if [ ! -e "$new_plist" ]; then
            stage="$(mktemp "$HOME/Library/LaunchAgents/.$new_label.migrate.XXXXXX")" \
                || { warn "Could not stage the runner supervisor plist."; return 1; }
            cp -p "$old_plist" "$stage" || { warn "Could not copy $old_plist."; return 1; }
            /usr/libexec/PlistBuddy -c "Set :Label $new_label" "$stage" >/dev/null \
                || { warn "Could not relabel the runner supervisor plist."; return 1; }
            for key in $(/usr/libexec/PlistBuddy -c "Print :EnvironmentVariables" "$stage" 2>/dev/null \
                | sed -n 's/^    \([A-Z0-9_][A-Z0-9_]*\) = .*/\1/p'); do
                case "$key" in
                    WDA_?*) new_key="IPU_RUNNER_${key#WDA_}" ;;
                    IPHONE_USE_WDA_?*) new_key="IPHONE_USE_RUNNER_${key#IPHONE_USE_WDA_}" ;;
                    PHONE_REMOTE_WDA_?*) new_key="IPHONE_USE_RUNNER_${key#PHONE_REMOTE_WDA_}" ;;
                    *) continue ;;
                esac
                value="$(/usr/libexec/PlistBuddy -c "Print :EnvironmentVariables:$key" "$stage")"
                case "$new_key:$value" in
                    IPU_RUNNER_BUNDLE_ID:com.leeguoo.iphone-use.wda.?*)
                        value="com.leeguoo.iphone-use.runner.${value#com.leeguoo.iphone-use.wda.}" ;;
                esac
                /usr/libexec/PlistBuddy -c "Delete :EnvironmentVariables:$key" "$stage" >/dev/null
                /usr/libexec/PlistBuddy -c "Print :EnvironmentVariables:$new_key" "$stage" >/dev/null 2>&1 \
                    || /usr/libexec/PlistBuddy -c "Add :EnvironmentVariables:$new_key string $value" "$stage" >/dev/null \
                    || { warn "Could not carry $key over to $new_key."; return 1; }
            done
            i=0
            while value="$(/usr/libexec/PlistBuddy -c "Print :ProgramArguments:$i" "$stage" 2>/dev/null)"; do
                case "$value" in
                    */setup-wda.sh)
                        /usr/libexec/PlistBuddy -c "Set :ProgramArguments:$i ${value%setup-wda.sh}setup-runner.sh" "$stage" >/dev/null ;;
                esac
                i=$((i + 1))
            done
            for key in StandardOutPath StandardErrorPath; do
                value="$(/usr/libexec/PlistBuddy -c "Print :$key" "$stage" 2>/dev/null)" || continue
                case "$value" in
                    */wda-runner.log) value="${value%wda-runner.log}runner.log" ;;
                    */wda-*) value="${value%/wda-*}/runner-${value##*/wda-}" ;;
                    *) continue ;;
                esac
                /usr/libexec/PlistBuddy -c "Set :$key $value" "$stage" >/dev/null
            done
            /usr/bin/plutil -lint "$stage" >/dev/null || { warn "The carried-over runner supervisor plist is invalid."; return 1; }
            chmod 600 "$stage"
            mv "$stage" "$new_plist" || { warn "Could not install $new_plist."; return 1; }
            ok "Runner supervisor renamed: $old_label → $new_label"
        fi
        rm -f "$old_plist"
    fi
    launchctl enable "gui/$UID_NUM/$old_label" 2>/dev/null || true
    # State files: wda-runner.log → runner.log, wda-X → runner-X; the old
    # setup-wda.sh goes (the installer lays down setup-runner.sh).
    [ -d "$state_dir" ] || return 0
    rm -f "$state_dir/setup-wda.sh"
    for file in "$state_dir"/wda-* "$state_dir"/wda.lock "$state_dir"/wda.lock.*; do
        [ -e "$file" ] || continue
        case "${file##*/}" in
            wda-runner.log) new_file="$state_dir/runner.log" ;;
            wda-runner.pid) new_file="$state_dir/runner.pid" ;;
            wda-runner-*) new_file="$state_dir/runner-${file##*/wda-runner-}" ;;
            wda.lock*) new_file="$state_dir/runner.lock${file##*/wda.lock}" ;;
            wda-*) new_file="$state_dir/runner-${file##*/wda-}" ;;
        esac
        [ -e "$new_file" ] || mv "$file" "$new_file"
    done
}

# probe_launchd_daemon <gui/uid/label> <binary> <port> <url> [bearer-token]
# Succeeds only when launchd's job pid runs <binary> as this user, owns the TCP
# listener on <port>, answers <url> with a 2xx (authenticated when a token is
# given), and is still the same pid afterwards. Sets PROBED_DAEMON_PID.
probe_launchd_daemon() {
    local target="$1" expected_binary="$2" port="$3" url="$4" token="${5:-}"
    local lsof_bin="${IPHONE_USE_LSOF_BIN:-/usr/sbin/lsof}"
    local ps_bin="${IPHONE_USE_PS_BIN:-/bin/ps}"
    local before after pid pid_after program program_after process_uid process_command

    [ -x "$lsof_bin" ] && [ -x "$ps_bin" ] || return 1
    before="$(launchctl print "$target" 2>/dev/null)" || return 1
    pid="$(printf '%s\n' "$before" \
        | sed -nE 's/^[[:space:]]*pid = ([0-9]+).*$/\1/p' \
        | head -1)"
    program="$(printf '%s\n' "$before" \
        | sed -n 's/^[[:space:]]*program = //p' \
        | head -1)"
    printf '%s' "$pid" | grep -Eq '^[0-9]+$' || return 1
    [ "$pid" -gt 1 ] 2>/dev/null || return 1
    [ "$program" = "$expected_binary" ] || return 1

    process_uid="$("$ps_bin" -p "$pid" -o uid= 2>/dev/null \
        | tr -d '[:space:]')" || return 1
    [ "$process_uid" = "$UID_NUM" ] || return 1
    process_command="$("$ps_bin" -ww -p "$pid" -o command= 2>/dev/null \
        | sed -E 's/^[[:space:]]*//')" || return 1
    case "$process_command" in
        "$expected_binary"|"${expected_binary} "*) ;;
        *) return 1 ;;
    esac

    "$lsof_bin" -nP -a -p "$pid" -iTCP:"$port" -sTCP:LISTEN \
        >/dev/null 2>&1 || return 1
    if [ -n "$token" ]; then
        # The token goes to curl on stdin as config, never in argv.
        curl_auth_config "$token" \
            | curl -fsS --noproxy '*' -m 2 -o /dev/null -K - "$url" 2>/dev/null \
            || return 1
    else
        curl -fsS --noproxy '*' -m 2 -o /dev/null "$url" 2>/dev/null || return 1
    fi

    after="$(launchctl print "$target" 2>/dev/null)" || return 1
    pid_after="$(printf '%s\n' "$after" \
        | sed -nE 's/^[[:space:]]*pid = ([0-9]+).*$/\1/p' \
        | head -1)"
    program_after="$(printf '%s\n' "$after" \
        | sed -n 's/^[[:space:]]*program = //p' \
        | head -1)"
    [ "$pid_after" = "$pid" ] && [ "$program_after" = "$expected_binary" ] \
        || return 1
    PROBED_DAEMON_PID="$pid"
}

probe_daemon_control_plane() {
    probe_launchd_daemon "gui/$UID_NUM/$PLIST_LABEL" "$BINARY_PATH" "$PORT" \
        "$DAEMON_PROBE_URL" || return 1
    DAEMON_PID="$PROBED_DAEMON_PID"
}

is_loopback_runner_url() {
    local url="$1"
    local port
    printf '%s' "$url" \
        | grep -Eq '^http://(127\.0\.0\.1|localhost):[0-9]{1,5}/?$' \
        || return 1
    port="$(printf '%s' "$url" | sed -E 's#^http://[^:]+:([0-9]+)/?$#\1#')"
    [ "$port" -ge 1 ] 2>/dev/null && [ "$port" -le 65535 ] 2>/dev/null
}

is_network_runner_url() {
    local url="$1"
    local port
    printf '%s' "$url" \
        | grep -Eq '^https?://[A-Za-z0-9.-]+:[0-9]{1,5}/?$' \
        || return 1
    port="$(printf '%s' "$url" | sed -E 's#^https?://[^:]+:([0-9]+)/?$#\1#')"
    [ "$port" -ge 1 ] 2>/dev/null && [ "$port" -le 65535 ] 2>/dev/null
}

resolve_release_ref() {
    local ref="${IPHONE_USE_RELEASE_REF:-}"
    local effective
    if [ -n "$ref" ]; then
        validate_release_ref "$ref" \
            || die "Invalid IPHONE_USE_RELEASE_REF='$ref' (expected one release tag, without slashes)."
        printf '%s' "$ref"
        return 0
    fi

    command -v curl >/dev/null 2>&1 \
        || die "curl is required. Install Xcode Command Line Tools: xcode-select --install"
    effective="$(curl -fsSL -o /dev/null -w '%{url_effective}' \
        "https://github.com/$REPO/releases/latest")"
    case "$effective" in
        */releases/tag/*) ref="${effective##*/releases/tag/}" ;;
        *) die "Could not resolve the latest release tag (got '$effective')." ;;
    esac
    validate_release_ref "$ref" \
        || die "GitHub returned an unsafe release tag: '$ref'"
    printf '%s' "$ref"
}

resolve_release_commit() {
    local ref="$1"
    local requested_commit="${IPHONE_USE_RELEASE_COMMIT:-}"
    local commit=""
    local response=""
    local remote_refs=""
    local peeled_ref="refs/tags/$ref^{}"
    local tag_ref="refs/tags/$ref"

    validate_release_ref "$ref" \
        || die "Cannot resolve an unsafe release tag to a commit: '$ref'"
    if [ -n "$requested_commit" ]; then
        validate_release_commit "$requested_commit" \
            || die "Invalid IPHONE_USE_RELEASE_COMMIT='$requested_commit' (expected exactly 40 hexadecimal characters)."
        requested_commit="$(printf '%s' "$requested_commit" | tr '[:upper:]' '[:lower:]')"
        if [ "${IPHONE_USE_INSTALLER_PINNED:-0}" = "1" ]; then
            printf '%s' "$requested_commit"
            return 0
        fi
    fi

    # Resolve the human-readable release tag once, then use the resulting commit
    # for every raw helper URL. The commits endpoint peels annotated tags for us.
    # If the unauthenticated API is rate-limited, a read-only ls-remote provides
    # the same resolution without cloning the repository.
    if response="$(curl -fsSL \
        -H 'Accept: application/vnd.github+json' \
        -H 'X-GitHub-Api-Version: 2022-11-28' \
        "https://api.github.com/repos/$REPO/commits/$ref" 2>/dev/null)"; then
        commit="$(printf '%s\n' "$response" \
            | sed -nE 's/^[[:space:]]*"sha":[[:space:]]*"([0-9A-Fa-f]{40})".*/\1/p' \
            | head -1)"
    fi

    if ! validate_release_commit "$commit" && command -v git >/dev/null 2>&1; then
        remote_refs="$(git ls-remote "https://github.com/$REPO.git" \
            "$tag_ref" "$peeled_ref" 2>/dev/null || true)"
        commit="$(printf '%s\n' "$remote_refs" \
            | awk -v wanted="$peeled_ref" '$2 == wanted { print $1; exit }')"
        if ! validate_release_commit "$commit"; then
            commit="$(printf '%s\n' "$remote_refs" \
                | awk -v wanted="$tag_ref" '$2 == wanted { print $1; exit }')"
        fi
    fi

    validate_release_commit "$commit" \
        || die "Could not resolve release $ref to an exact commit SHA; refusing mutable raw helper URLs."
    commit="$(printf '%s' "$commit" | tr '[:upper:]' '[:lower:]')"
    if [ -n "$requested_commit" ] && [ "$requested_commit" != "$commit" ]; then
        die "IPHONE_USE_RELEASE_COMMIT does not match release $ref (expected $commit, got $requested_commit)."
    fi
    printf '%s' "$commit"
}

ensure_release_ref() {
    if [ -z "$RELEASE_REF" ]; then
        RELEASE_REF="$(resolve_release_ref)"
    fi
}

ensure_release_commit() {
    ensure_release_ref
    if [ -z "$RELEASE_COMMIT" ]; then
        RELEASE_COMMIT="$(resolve_release_commit "$RELEASE_REF")"
    fi
}

extract_verified_release_app_archive() {
    local ref="$1"
    local zip="$2"
    local destination="$3"
    local archive_entries
    local archive_entry

    archive_entries="$(/usr/bin/unzip -Z1 "$zip")" \
        || die "Could not enumerate the release archive."
    [ -n "$archive_entries" ] \
        || die "Release $ref contains an empty app archive."
    while IFS= read -r archive_entry; do
        case "$archive_entry" in
            "$APP_NAME"|"$APP_NAME/"*) ;;
            *) die "Release $ref archive contains an unexpected top-level entry: $archive_entry" ;;
        esac
        case "$archive_entry" in
            *//*|*/./*|*/.|*/../*|*/..)
                die "Release $ref archive contains an unsafe path: $archive_entry"
                ;;
        esac
    done <<EOF
$archive_entries
EOF
    if /usr/bin/zipinfo -l "$zip" \
        | grep -Eq '^l[-rwxstST]{9}[[:space:]]'; then
        die "Release $ref archive contains a symlink; refusing unsafe extraction."
    fi

    /usr/bin/unzip -q "$zip" -d "$destination"
    [ -d "$destination/$APP_NAME" ] \
        && [ ! -L "$destination/$APP_NAME" ] \
        || die "Release $ref did not extract $APP_NAME."
    if find "$destination/$APP_NAME" -type l -print -quit | grep -q .; then
        die "Release $ref extracted an app bundle containing an unexpected symlink."
    fi
}

# Check archive integrity only; this never authorizes a network installation.
verify_release_digest() {
    local archive="$1" checksum="$2" ref="$3"
    local expected result actual
    expected="$(awk '
        NR != 1 || length($1) != 64 || $1 ~ /[^0-9a-fA-F]/ {exit 1}
        {print tolower($1)}
        END {if (NR != 1) exit 1}
    ' "$checksum")" || die "Release $ref has an invalid SHA-256 checksum for ${archive##*/}."
    # Called in a conditional for optional runner sources, so handle errors explicitly.
    result="$(shasum -a 256 "$archive")" || die "SHA-256 verification failed for ${archive##*/} in release $ref."
    actual="${result%% *}"
    [ "$actual" = "$expected" ] || die "SHA-256 mismatch for ${archive##*/} in release $ref (expected $expected, got $actual)."
}

download_verified_release_app() {
    die "Unsigned network installation is disabled. Verify a complete local bundle with iphone-use release verify, then use release install --confirm. No remote code was executed."
}

# ── Device runner sources ─────────────────────────────────────────────────────
# setup-runner.sh builds the iphone-use device runner (an XCTest UI-test bundle)
# from sources at ~/.iphone-use/runner. They come from the same local checkout
# or exact release as this installer: a local `runner/` directory, or the
# release asset iphone-use-runner.tar.gz verified against its .sha256 file.
# The swap joins the install transaction: the previous tree is kept aside
# until the daemon commits, and put back on any failure.
RUNNER_ASSET_NAME="iphone-use-runner.tar.gz"
RUNNER_SRC_DST="$HOME/.iphone-use/runner"
RUNNER_SRC_STAGE=""
RUNNER_SRC_BACKUP=""
RUNNER_SRC_DL=""
RUNNER_SRC_HAD_EXISTING=0
RUNNER_SRC_REPLACED=0
RUNNER_SRC_COMMITTED=0
# 1 when the installed runner sources differ from the ones they replaced: a
# runner already running on the phone was built from the old ones.
RUNNER_SRC_CHANGED=0

# A runner tree: IPhoneUseRunner/ with its project file, and no symlinks.
runner_tree_valid() {
    local dir="$1"
    [ -d "$dir" ] && [ ! -L "$dir" ] || return 1
    [ -d "$dir/IPhoneUseRunner" ] && [ ! -L "$dir/IPhoneUseRunner" ] || return 1
    [ -f "$dir/IPhoneUseRunner/IPhoneUseRunner.xcodeproj/project.pbxproj" ] || return 1
    ! find "$dir" -type l -print -quit 2>/dev/null | grep -q .
}

# Downloads and verifies the release's runner sources into $2/runner.
# Returns 1 (without dying) only when the release has no such asset, so a
# release that predates the device runner can still be installed.
download_verified_release_runner() {
    die "Unsigned network installation is disabled. Verify a complete local bundle with iphone-use release verify, then use release install --confirm. No remote code was executed."
}

# Only a runner/ tree, no absolute or parent paths, no links of any kind.
extract_verified_runner_archive() {
    local ref="$1"
    local tarball="$2"
    local destination="$3"
    local entries entry
    entries="$(/usr/bin/tar -tzf "$tarball")" \
        || die "Could not read the $RUNNER_ASSET_NAME archive of release $ref."
    [ -n "$entries" ] || die "Release $ref contains an empty $RUNNER_ASSET_NAME."
    while IFS= read -r entry; do
        case "$entry" in
            runner|runner/|runner/*) ;;
            *) die "Release $ref runner archive contains an unexpected entry: $entry" ;;
        esac
        case "$entry" in
            */../*|*/..|../*|*//*|*/./*)
                die "Release $ref runner archive contains an unsafe path: $entry"
                ;;
        esac
    done <<EOF
$entries
EOF
    if /usr/bin/tar -tvzf "$tarball" | grep -Eq '^[lh]'; then
        die "Release $ref runner archive contains a link; refusing unsafe extraction."
    fi
    /usr/bin/tar -xzf "$tarball" -C "$destination" \
        || die "Could not extract the $RUNNER_ASSET_NAME archive of release $ref."
    runner_tree_valid "$destination/runner" \
        || die "Release $ref runner archive did not extract a valid runner/ tree."
}

# Stage a copy of $1 (a runner/ tree) and swap it in at RUNNER_SRC_DST.
install_runner_sources() {
    local source="$1"
    runner_tree_valid "$source" || die "Not a device runner source tree: $source"
    mkdir -p "$HOME/.iphone-use"
    [ ! -L "$RUNNER_SRC_DST" ] || die "Refusing a symlinked runner source path: $RUNNER_SRC_DST"
    RUNNER_SRC_STAGE="$(mktemp -d "$HOME/.iphone-use/.runner.new.XXXXXX")" \
        || die "Could not stage the device runner sources."
    /usr/bin/ditto "$source/IPhoneUseRunner" "$RUNNER_SRC_STAGE/IPhoneUseRunner" \
        || die "Could not copy the device runner sources."
    if [ -f "$source/README.md" ]; then
        cp "$source/README.md" "$RUNNER_SRC_STAGE/README.md" \
            || die "Could not copy the device runner README."
    fi
    # The on-phone daemon (libipu_embed.a, built by the release): setup links
    # it into the runner when present; without it the plain runner is built.
    if [ -f "$source/embed/libipu_embed.a" ] && [ ! -L "$source/embed/libipu_embed.a" ]; then
        mkdir -p "$RUNNER_SRC_STAGE/embed" \
            && cp "$source/embed/libipu_embed.a" "$RUNNER_SRC_STAGE/embed/libipu_embed.a" \
            || die "Could not copy the on-phone daemon library."
    fi
    # Xcode's per-user state never belongs in the shared copy.
    find "$RUNNER_SRC_STAGE" -name xcuserdata -type d -prune -exec rm -rf {} + 2>/dev/null || true
    chmod -R go-w "$RUNNER_SRC_STAGE" && chmod 700 "$RUNNER_SRC_STAGE" \
        || die "Could not secure the staged device runner sources."
    runner_tree_valid "$RUNNER_SRC_STAGE" \
        || die "The staged device runner sources are incomplete."
    if [ -e "$RUNNER_SRC_DST" ]; then
        [ -d "$RUNNER_SRC_DST" ] || die "$RUNNER_SRC_DST exists but is not a directory."
        RUNNER_SRC_BACKUP="$HOME/.iphone-use/.runner.backup.$$"
        rm -rf "$RUNNER_SRC_BACKUP"
        mv "$RUNNER_SRC_DST" "$RUNNER_SRC_BACKUP" \
            || die "Could not move the previous device runner sources aside."
        RUNNER_SRC_HAD_EXISTING=1
    fi
    mv "$RUNNER_SRC_STAGE" "$RUNNER_SRC_DST" \
        || die "Could not install the device runner sources at $RUNNER_SRC_DST."
    RUNNER_SRC_STAGE=""
    RUNNER_SRC_REPLACED=1
    ok "Device runner sources atomically updated: $RUNNER_SRC_DST"
    # Same exclusions as the product cache's source hash (dotfiles, xcuserdata).
    RUNNER_SRC_CHANGED=1
    if [ "$RUNNER_SRC_HAD_EXISTING" = "1" ] \
        && diff -rq -x xcuserdata -x '.*' \
            "$RUNNER_SRC_BACKUP/IPhoneUseRunner" "$RUNNER_SRC_DST/IPhoneUseRunner" >/dev/null 2>&1; then
        RUNNER_SRC_CHANGED=0
        ok "Device runner sources unchanged; a runner already on the phone stays current"
    elif [ "$RUNNER_SRC_HAD_EXISTING" = "1" ]; then
        info "Device runner sources changed; the next iphone-use setup rebuilds the runner on the phone"
    fi
}

# Where this install's runner sources come from: the local checkout, else the
# release asset. Sets RUNNER_SOURCE_DIR; returns 1 when neither has them (a
# release that predates the device runner). A bad checksum or archive dies.
RUNNER_SOURCE_DIR=""
resolve_runner_source() {
    RUNNER_SOURCE_DIR=""
    if [ "$SCRIPT_IS_LOCAL" = "1" ] && runner_tree_valid "$SCRIPT_DIR/runner"; then
        RUNNER_SOURCE_DIR="$SCRIPT_DIR/runner"
        return 0
    fi
    die "Local release is missing runner sources; network fallback is disabled."
}

_restore_runner_sources() {
    [ "$RUNNER_SRC_REPLACED" = "1" ] || return 0
    [ "$RUNNER_SRC_COMMITTED" = "0" ] || return 0
    rm -rf "$RUNNER_SRC_DST" 2>/dev/null || true
    if [ "$RUNNER_SRC_HAD_EXISTING" = "1" ] && [ -d "$RUNNER_SRC_BACKUP" ]; then
        if mv "$RUNNER_SRC_BACKUP" "$RUNNER_SRC_DST" 2>/dev/null; then
            RUNNER_SRC_BACKUP=""
            warn "Restored the previous device runner sources after an incomplete install."
        else
            warn "Could not restore the previous device runner sources from $RUNNER_SRC_BACKUP"
        fi
    fi
    RUNNER_SRC_REPLACED=0
}

_finish_runner_sources() {
    [ -z "$RUNNER_SRC_BACKUP" ] || rm -rf "$RUNNER_SRC_BACKUP" 2>/dev/null || true
    RUNNER_SRC_BACKUP=""
}

_configure_skill_lock_paths() {
    local xdg_state="${XDG_STATE_HOME:-}"
    local xdg_root
    local lock_parent
    local lock_parent_real
    local lock_parent_owner
    SKILL_XDG_LOCK_PATH=""
    if [ -n "$xdg_state" ]; then
        case "$xdg_state" in
            /*) ;;
            *) die "XDG_STATE_HOME must be absolute when set (got '$xdg_state')." ;;
        esac
        xdg_root="${xdg_state%/}"
        case "$xdg_root" in
            "$HOME"|"$HOME"/*) ;;
            *) die "XDG_STATE_HOME must stay inside this user's HOME during skill synchronization: $xdg_state" ;;
        esac
        case "$xdg_root" in
            *//*|*/./*|*/.|*/../*|*/..)
                die "XDG_STATE_HOME must be lexically normalized: $xdg_state"
                ;;
        esac
        case "$xdg_root" in
            "$HOME/.agents/skills"|"$HOME/.agents/skills/"*|\
            "$HOME/.iphone-use"|"$HOME/.iphone-use/"*|\
            "$HOME/.claude/skills/iphone-use"|"$HOME/.claude/skills/iphone-use/"*)
                die "XDG_STATE_HOME overlaps an iphone-use transaction directory: $xdg_state"
                ;;
        esac
        SKILL_XDG_LOCK_PATH="$xdg_root/skills/.skill-lock.json"
        lock_parent="$(dirname "$SKILL_XDG_LOCK_PATH")"
        if [ -e "$lock_parent" ] || [ -L "$lock_parent" ]; then
            [ -d "$lock_parent" ] \
                || die "XDG skills-lock parent is not a directory: $lock_parent"
            lock_parent_real="$(cd -P "$lock_parent" 2>/dev/null && pwd -P)" \
                || die "Could not resolve XDG skills-lock parent: $lock_parent"
            case "$lock_parent_real" in
                "$HOME"|"$HOME"/*) ;;
                *) die "XDG skills-lock parent resolves outside HOME: $lock_parent_real" ;;
            esac
            case "$lock_parent_real" in
                "$HOME/.agents/skills"|"$HOME/.agents/skills/"*|\
                "$HOME/.iphone-use"|"$HOME/.iphone-use/"*|\
                "$HOME/.claude/skills/iphone-use"|"$HOME/.claude/skills/iphone-use/"*)
                    die "XDG skills-lock parent resolves into an iphone-use transaction directory: $lock_parent_real"
                    ;;
            esac
            lock_parent_owner="$(stat -f '%u' "$lock_parent_real" 2>/dev/null || true)"
            [ "$lock_parent_owner" = "$UID_NUM" ] \
                || die "XDG skills-lock parent is not owned by uid $UID_NUM: $lock_parent_real"
        fi
    fi
}

_ensure_skill_namespace() {
    local path
    local owner
    for path in "$HOME/.iphone-use" "$HOME/.agents" "$HOME/.agents/skills"; do
        [ ! -L "$path" ] || die "Refusing symlinked agent-skill namespace: $path"
        if [ -e "$path" ]; then
            [ -d "$path" ] || die "Agent-skill namespace is not a directory: $path"
            owner="$(stat -f '%u' "$path" 2>/dev/null || true)"
            [ "$owner" = "$UID_NUM" ] \
                || die "Agent-skill namespace is not owned by uid $UID_NUM: $path"
        else
            mkdir -m 700 "$path" \
                || die "Could not create the agent-skill namespace: $path"
        fi
    done
    chmod 700 "$HOME/.iphone-use" \
        || die "Could not secure the iphone-use rollback namespace."
}

_snapshot_skill_lock() {
    local key="$1"
    local path="$2"
    local owner
    [ -n "$path" ] || return 0
    if [ -L "$path" ]; then
        return 1
    fi
    if [ -e "$path" ]; then
        [ -f "$path" ] || return 1
        owner="$(stat -f '%u' "$path" 2>/dev/null || true)"
        [ "$owner" = "$UID_NUM" ] || return 1
        cp -p "$path" "$SKILL_BACKUP_DIR/${key}.original" || return 1
        : > "$SKILL_BACKUP_DIR/${key}.present" || return 1
    fi
}

_snapshot_skill_state() {
    local canonical_owner
    [ -z "$SKILL_BACKUP_DIR" ] \
        || die "Internal error: an agent-skill transaction is already active."
    _ensure_skill_namespace
    _configure_skill_lock_paths

    if [ -e "$SKILL_CANONICAL_DIR" ] && [ ! -d "$SKILL_CANONICAL_DIR" ]; then
        die "Existing canonical iphone-use skill is not a directory: $SKILL_CANONICAL_DIR"
    fi
    if [ -d "$SKILL_CANONICAL_DIR" ]; then
        canonical_owner="$(stat -f '%u' "$SKILL_CANONICAL_DIR" 2>/dev/null || true)"
        [ "$canonical_owner" = "$UID_NUM" ] \
            || die "Existing iphone-use skill is not owned by uid $UID_NUM: $SKILL_CANONICAL_DIR"
    fi
    SKILL_CANONICAL_BEFORE_STATE="$(_canonical_skill_state)"
    [ "$SKILL_CANONICAL_BEFORE_STATE" != "unsafe" ] \
        || die "Could not fingerprint the existing canonical iphone-use skill."
    SKILL_DEFAULT_LOCK_BEFORE_STATE="$(_skill_lock_state "$SKILL_DEFAULT_LOCK_PATH")"
    [ "$SKILL_DEFAULT_LOCK_BEFORE_STATE" != "unsafe" ] \
        || die "Could not fingerprint the global skills lock: $SKILL_DEFAULT_LOCK_PATH"
    if [ -n "$SKILL_XDG_LOCK_PATH" ] \
        && [ "$SKILL_XDG_LOCK_PATH" != "$SKILL_DEFAULT_LOCK_PATH" ]; then
        SKILL_XDG_LOCK_BEFORE_STATE="$(_skill_lock_state "$SKILL_XDG_LOCK_PATH")"
        [ "$SKILL_XDG_LOCK_BEFORE_STATE" != "unsafe" ] \
            || die "Could not fingerprint the XDG skills lock: $SKILL_XDG_LOCK_PATH"
    fi

    SKILL_BACKUP_DIR="$(mktemp -d "$HOME/.iphone-use/skill-backup.XXXXXX")" \
        || die "Could not create the agent-skill rollback directory."
    chmod 700 "$SKILL_BACKUP_DIR" \
        || { rm -rf "$SKILL_BACKUP_DIR"; SKILL_BACKUP_DIR=""; die "Could not secure the agent-skill rollback directory."; }

    if [ -e "$SKILL_CANONICAL_DIR" ] || [ -L "$SKILL_CANONICAL_DIR" ]; then
        : > "$SKILL_BACKUP_DIR/canonical.present" \
            || { rm -rf "$SKILL_BACKUP_DIR"; SKILL_BACKUP_DIR=""; die "Could not record the existing agent skill."; }
    fi
    if ! _snapshot_skill_lock "lock-default" "$SKILL_DEFAULT_LOCK_PATH"; then
        rm -rf "$SKILL_BACKUP_DIR"
        SKILL_BACKUP_DIR=""
        die "Could not safely snapshot the global skills lock: $SKILL_DEFAULT_LOCK_PATH"
    fi
    if [ -n "$SKILL_XDG_LOCK_PATH" ] \
        && [ "$SKILL_XDG_LOCK_PATH" != "$SKILL_DEFAULT_LOCK_PATH" ] \
        && ! _snapshot_skill_lock "lock-xdg" "$SKILL_XDG_LOCK_PATH"; then
        rm -rf "$SKILL_BACKUP_DIR"
        SKILL_BACKUP_DIR=""
        die "Could not safely snapshot the XDG skills lock: $SKILL_XDG_LOCK_PATH"
    fi
}

_remove_floating_skill_lock_entry() {
    local path="$1"
    local before_state="$2"
    local lock_kind="$3"
    local stage
    local live_state
    local stage_state
    local intended_after_state
    [ -n "$path" ] || return 0
    live_state="$(_skill_lock_state "$path")"
    [ "$live_state" = "$before_state" ] \
        || die "Skills lock changed after snapshot; refusing to overwrite concurrent data: $path"
    if [ ! -f "$path" ]; then
        case "$lock_kind" in
            default) SKILL_DEFAULT_LOCK_AFTER_STATE="$live_state" ;;
            xdg) SKILL_XDG_LOCK_AFTER_STATE="$live_state" ;;
            *) die "Internal error: unknown skills-lock transaction kind '$lock_kind'." ;;
        esac
        return 0
    fi

    /usr/bin/plutil -convert json -o - "$path" >/dev/null 2>&1 \
        || die "The global skills lock is not valid JSON/plist data: $path"
    if /usr/bin/plutil -extract 'skills.iphone-use' json -o - "$path" \
        >/dev/null 2>&1; then
        stage="$(mktemp "${path}.iphone-use.XXXXXX")" \
            || die "Could not stage the skills lock update: $path"
        if ! cp -p "$path" "$stage"; then
            rm -f "$stage" 2>/dev/null || true
            die "Could not copy the skills lock into transaction staging: $path"
        fi
        stage_state="$(_skill_lock_state "$stage")"
        if [ "$stage_state" != "$before_state" ]; then
            rm -f "$stage" 2>/dev/null || true
            die "Skills lock changed while staging; refusing to overwrite concurrent data: $path"
        fi
        if ! /usr/bin/plutil -remove 'skills.iphone-use' "$stage" \
            || ! /usr/bin/plutil -convert json -o - "$stage" \
                >/dev/null 2>&1 \
            || /usr/bin/plutil -extract 'skills.iphone-use' json -o - "$stage" \
                >/dev/null 2>&1; then
            rm -f "$stage" 2>/dev/null || true
            die "Could not prepare removal of the floating iphone-use entry from $path"
        fi
        intended_after_state="$(_skill_lock_state "$stage")"
        [ "$intended_after_state" != "unsafe" ] \
            || { rm -f "$stage" 2>/dev/null || true; die "Could not fingerprint the staged skills-lock update: $path"; }
        live_state="$(_skill_lock_state "$path")"
        if [ "$live_state" != "$before_state" ]; then
            rm -f "$stage" 2>/dev/null || true
            die "Skills lock changed before commit; refusing to overwrite concurrent data: $path"
        fi
        case "$lock_kind" in
            default) SKILL_DEFAULT_LOCK_AFTER_STATE="$intended_after_state" ;;
            xdg) SKILL_XDG_LOCK_AFTER_STATE="$intended_after_state" ;;
            *) rm -f "$stage" 2>/dev/null || true; die "Internal error: unknown skills-lock transaction kind '$lock_kind'." ;;
        esac
        mv -f "$stage" "$path" \
            || { rm -f "$stage" 2>/dev/null || true; die "Could not atomically update the skills lock: $path"; }
        if [ "$lock_kind" = "default" ] \
            && [ "${IPHONE_USE_INTERNAL_TEST_MUTATE_LOCK_AFTER_MOVE:-0}" = "1" ] \
            && [ "${IPHONE_USE_INTERNAL_TEST_SKILL_ONLY:-0}" = "1" ]; then
            /usr/bin/plutil -insert 'skills.concurrent-after-move' \
                -json '{"source":"concurrent/after-move"}' \
                "$path" \
                || die "Could not create the internal post-move lock fixture."
        fi
        live_state="$(_skill_lock_state "$path")"
        [ "$live_state" = "$intended_after_state" ] \
            || die "Skills lock changed immediately after commit; preserving concurrent data during rollback: $path"
        return 0
    fi
    if [ "$lock_kind" = "default" ] \
        && [ "${IPHONE_USE_INTERNAL_TEST_MUTATE_LOCK_DURING_NOOP:-0}" = "1" ] \
        && [ "${IPHONE_USE_INTERNAL_TEST_SKILL_ONLY:-0}" = "1" ]; then
        /usr/bin/plutil -insert 'skills.concurrent-during-noop' \
            -json '{"source":"concurrent/during-noop"}' \
            "$path" \
            || die "Could not create the internal no-op lock fixture."
    fi
    live_state="$(_skill_lock_state "$path")"
    [ "$live_state" = "$before_state" ] \
        || die "Skills lock changed during no-op synchronization; refusing to absorb concurrent data: $path"
    case "$lock_kind" in
        default) SKILL_DEFAULT_LOCK_AFTER_STATE="$before_state" ;;
        xdg) SKILL_XDG_LOCK_AFTER_STATE="$before_state" ;;
        *) die "Internal error: unknown skills-lock transaction kind '$lock_kind'." ;;
    esac
}

_install_claude_skill_discovery() {
    local path
    local owner
    local claude_skills_real
    local canonical_parent_real
    local link_real
    local moved_state

    for path in "$HOME/.claude" "$HOME/.claude/skills"; do
        if [ -L "$path" ]; then
            if [ "$path" = "$HOME/.claude/skills" ]; then
                claude_skills_real="$(cd -P "$path" 2>/dev/null && pwd -P || true)"
                canonical_parent_real="$(cd -P "$HOME/.agents/skills" 2>/dev/null && pwd -P || true)"
                if [ -n "$claude_skills_real" ] \
                    && [ "$claude_skills_real" = "$canonical_parent_real" ]; then
                    SKILL_CLAUDE_DISCOVERY=1
                    return 0
                fi
            fi
            die "Refusing symlinked Claude skill namespace: $path"
        fi
        if [ -e "$path" ]; then
            [ -d "$path" ] || die "Claude skill namespace is not a directory: $path"
            owner="$(stat -f '%u' "$path" 2>/dev/null || true)"
            [ "$owner" = "$UID_NUM" ] \
                || die "Claude skill namespace is not owned by uid $UID_NUM: $path"
        else
            mkdir -m 700 "$path" \
                || die "Could not create Claude skill namespace: $path"
            if [ "$path" = "$HOME/.claude" ]; then
                SKILL_CLAUDE_HOME_CREATED=1
            else
                SKILL_CLAUDE_SKILLS_CREATED=1
            fi
        fi
    done

    SKILL_CLAUDE_BEFORE_STATE="$(_claude_skill_link_state)"
    [ "$SKILL_CLAUDE_BEFORE_STATE" != "unsafe" ] \
        || die "Could not fingerprint the existing Claude skill target."
    if [ -L "$SKILL_CLAUDE_LINK" ] && [ -d "$SKILL_CLAUDE_LINK" ]; then
        link_real="$(cd -P "$SKILL_CLAUDE_LINK" 2>/dev/null && pwd -P || true)"
        if [ "$link_real" = "$SKILL_CANONICAL_DIR" ]; then
            SKILL_CLAUDE_DISCOVERY=1
            return 0
        fi
    fi

    if [ -e "$SKILL_CLAUDE_LINK" ] || [ -L "$SKILL_CLAUDE_LINK" ]; then
        : > "$SKILL_BACKUP_DIR/claude-link.present" \
            || die "Could not record the existing Claude skill target."
    fi
    SKILL_CLAUDE_LINK_TOUCHED=1
    if [ -f "$SKILL_BACKUP_DIR/claude-link.present" ]; then
        [ "$(_claude_skill_link_state)" = "$SKILL_CLAUDE_BEFORE_STATE" ] \
            || die "Claude skill target changed before replacement; refusing to overwrite it."
        mv "$SKILL_CLAUDE_LINK" "$SKILL_BACKUP_DIR/claude-link.original" \
            || die "Could not move the previous Claude skill target into rollback storage."
        moved_state="$(_transaction_node_state "$SKILL_BACKUP_DIR/claude-link.original")"
        if [ "$moved_state" != "$SKILL_CLAUDE_BEFORE_STATE" ]; then
            mv "$SKILL_BACKUP_DIR/claude-link.original" "$SKILL_CLAUDE_LINK" \
                || die "Claude target changed during replacement and could not be restored from rollback storage."
            die "Claude skill target changed during replacement; refusing to overwrite it."
        fi
    fi
    ln -s "../../.agents/skills/iphone-use" "$SKILL_CLAUDE_LINK" \
        || die "Could not link Claude Code to the release-matched skill."
    [ -L "$SKILL_CLAUDE_LINK" ] && [ -d "$SKILL_CLAUDE_LINK" ] \
        || die "Claude Code skill discovery link is not usable."
    link_real="$(cd -P "$SKILL_CLAUDE_LINK" 2>/dev/null && pwd -P || true)"
    [ "$link_real" = "$SKILL_CANONICAL_DIR" ] \
        || die "Claude Code skill discovery link resolves to the wrong target."
    /usr/bin/cmp -s \
        "$SKILL_CANONICAL_DIR/SKILL.md" \
        "$SKILL_CLAUDE_LINK/SKILL.md" \
        || die "Claude Code does not see the verified skill bytes."
    SKILL_CLAUDE_AFTER_STATE="$(_claude_skill_link_state)"
    [ "$SKILL_CLAUDE_AFTER_STATE" != "unsafe" ] \
        || die "Could not fingerprint the installed Claude skill target."
    SKILL_CLAUDE_DISCOVERY=1
}

_validate_expected_skill() {
    local expected="$1"
    local size
    [ -f "$expected" ] && [ ! -L "$expected" ] \
        || die "Expected agent skill is not a regular file: $expected"
    size="$(stat -f '%z' "$expected" 2>/dev/null || true)"
    printf '%s' "$size" | grep -Eq '^[0-9]+$' \
        || die "Could not read the expected agent-skill size."
    [ "$size" -ge 256 ] && [ "$size" -le 1048576 ] \
        || die "Expected agent skill has an implausible size: $size bytes"
    grep -Eq '^name:[[:space:]]*iphone-use[[:space:]]*$' "$expected" \
        || die "Expected agent skill has no iphone-use frontmatter name."
    grep -Eq '^description:[[:space:]]*[^[:space:]].*$' "$expected" \
        || die "Expected agent skill has no frontmatter description."
}

_validate_installed_skill() {
    local expected="$1"
    local ref="$2"
    local commit="$3"
    local sha256="$4"
    local entry_count
    local owner

    [ -d "$SKILL_CANONICAL_DIR" ] && [ ! -L "$SKILL_CANONICAL_DIR" ] \
        || die "Canonical agent skill is not a real directory: $SKILL_CANONICAL_DIR"
    owner="$(stat -f '%u' "$SKILL_CANONICAL_DIR" 2>/dev/null || true)"
    [ "$owner" = "$UID_NUM" ] \
        || die "Canonical agent skill is not owned by uid $UID_NUM."
    [ -f "$SKILL_CANONICAL_DIR/SKILL.md" ] \
        && [ ! -L "$SKILL_CANONICAL_DIR/SKILL.md" ] \
        || die "Installed agent skill is missing SKILL.md."
    /usr/bin/cmp -s "$expected" "$SKILL_CANONICAL_DIR/SKILL.md" \
        || die "Installed SKILL.md differs from the release-commit source."
    entry_count="$(find "$SKILL_CANONICAL_DIR" -mindepth 1 -maxdepth 1 -print \
        | wc -l | tr -d '[:space:]')"
    [ "$entry_count" = "2" ] \
        || die "Installed agent-skill directory contains unexpected entries."
    grep -Fx "release_ref=$ref" "$SKILL_CANONICAL_DIR/.iphone-use-release" \
        >/dev/null \
        || die "Installed agent-skill marker has the wrong release ref."
    grep -Fx "release_commit=$commit" "$SKILL_CANONICAL_DIR/.iphone-use-release" \
        >/dev/null \
        || die "Installed agent-skill marker has the wrong release commit."
    grep -Fx "skill_sha256=$sha256" "$SKILL_CANONICAL_DIR/.iphone-use-release" \
        >/dev/null \
        || die "Installed agent-skill marker has the wrong content hash."
    if [ "$SKILL_CLAUDE_DISCOVERY" != "1" ] \
        || [ ! -f "$SKILL_CLAUDE_LINK/SKILL.md" ] \
        || ! /usr/bin/cmp -s \
            "$SKILL_CANONICAL_DIR/SKILL.md" \
            "$SKILL_CLAUDE_LINK/SKILL.md"; then
        die "Claude Code discovery does not expose the verified skill bytes."
    fi
    if /usr/bin/plutil -extract 'skills.iphone-use' json -o - \
        "$SKILL_DEFAULT_LOCK_PATH" >/dev/null 2>&1; then
        die "The default skills lock still contains a floating iphone-use source."
    fi
    if [ -n "$SKILL_XDG_LOCK_PATH" ] \
        && /usr/bin/plutil -extract 'skills.iphone-use' json -o - \
            "$SKILL_XDG_LOCK_PATH" >/dev/null 2>&1; then
        die "The XDG skills lock still contains a floating iphone-use source."
    fi
}

_install_verified_skill() {
    local expected="$1"
    local ref="$2"
    local commit="$3"
    local kind="$4"
    local sha256

    _validate_expected_skill "$expected"
    sha256="$(/usr/bin/shasum -a 256 "$expected" | awk '{print $1}')"
    printf '%s' "$sha256" | grep -Eq '^[0-9a-f]{64}$' \
        || die "Could not calculate the expected agent-skill SHA-256."
    _snapshot_skill_state
    SKILL_SYNC_TOUCHED=1
    SKILL_INSTALL_SIGNAL_PENDING=0
    trap 'SKILL_INSTALL_SIGNAL_PENDING=1' HUP INT TERM

    SKILL_STAGE_DIR="$(mktemp -d "$HOME/.agents/skills/.iphone-use.new.XXXXXX")" \
        || die "Could not stage the agent skill."
    chmod 700 "$SKILL_STAGE_DIR" \
        || die "Could not secure the staged agent skill."
    /usr/bin/install -m 600 "$expected" "$SKILL_STAGE_DIR/SKILL.md" \
        || die "Could not stage the release-matched SKILL.md."
    {
        printf 'format=1\n'
        printf 'release_ref=%s\n' "$ref"
        printf 'release_commit=%s\n' "$commit"
        printf 'skill_sha256=%s\n' "$sha256"
    } > "$SKILL_STAGE_DIR/.iphone-use-release" \
        || die "Could not stage the agent-skill release marker."
    chmod 600 "$SKILL_STAGE_DIR/.iphone-use-release" \
        || die "Could not secure the agent-skill release marker."

    [ "$(_canonical_skill_state)" = "$SKILL_CANONICAL_BEFORE_STATE" ] \
        || die "Canonical iphone-use skill changed before replacement; refusing to overwrite it."
    if [ -f "$SKILL_BACKUP_DIR/canonical.present" ]; then
        mv "$SKILL_CANONICAL_DIR" "$SKILL_BACKUP_DIR/canonical.original" \
            || die "Could not move the previous agent skill into rollback storage."
        if [ "$(_canonical_skill_state "$SKILL_BACKUP_DIR/canonical.original")" \
            != "$SKILL_CANONICAL_BEFORE_STATE" ]; then
            mv "$SKILL_BACKUP_DIR/canonical.original" "$SKILL_CANONICAL_DIR" \
                || die "Canonical skill changed during replacement and could not be restored from rollback storage."
            die "Canonical iphone-use skill changed during replacement; refusing to overwrite it."
        fi
    fi
    SKILL_CANONICAL_AFTER_STATE="$(_canonical_skill_state)"
    [ "$SKILL_CANONICAL_AFTER_STATE" = "absent" ] \
        || die "Canonical skill target was not empty before atomic replacement."
    /bin/mkdir -m 700 "$SKILL_CANONICAL_DIR" \
        || die "Could not claim the canonical skill path without overwriting concurrent data."
    SKILL_CANONICAL_AFTER_STATE="$(_canonical_skill_state)"
    /bin/mv -n "$SKILL_STAGE_DIR/SKILL.md" "$SKILL_CANONICAL_DIR/SKILL.md" \
        || die "Could not place the release-matched SKILL.md."
    [ ! -e "$SKILL_STAGE_DIR/SKILL.md" ] \
        || die "Concurrent data blocked the release-matched SKILL.md."
    SKILL_CANONICAL_AFTER_STATE="$(_canonical_skill_state)"
    /bin/mv -n \
        "$SKILL_STAGE_DIR/.iphone-use-release" \
        "$SKILL_CANONICAL_DIR/.iphone-use-release" \
        || die "Could not place the agent-skill release marker."
    [ ! -e "$SKILL_STAGE_DIR/.iphone-use-release" ] \
        || die "Concurrent data blocked the agent-skill release marker."
    SKILL_CANONICAL_AFTER_STATE="$(_canonical_skill_state)"
    rmdir "$SKILL_STAGE_DIR" \
        || die "Staged agent-skill directory was not empty after installation."
    SKILL_STAGE_DIR=""
    SKILL_CANONICAL_AFTER_STATE="$(_canonical_skill_state)"
    [ "$SKILL_CANONICAL_AFTER_STATE" != "unsafe" ] \
        || die "Could not fingerprint the installed canonical iphone-use skill."

    _install_claude_skill_discovery

    if [ "${IPHONE_USE_INTERNAL_TEST_MUTATE_LOCK_BEFORE_REMOVE:-0}" = "1" ] \
        && [ "${IPHONE_USE_INTERNAL_TEST_SKILL_ONLY:-0}" = "1" ]; then
        /usr/bin/plutil -insert 'skills.concurrent-before-remove' \
            -json '{"source":"concurrent/before-remove"}' \
            "$SKILL_DEFAULT_LOCK_PATH" \
            || die "Could not create the internal pre-removal lock fixture."
    fi
    _remove_floating_skill_lock_entry \
        "$SKILL_DEFAULT_LOCK_PATH" \
        "$SKILL_DEFAULT_LOCK_BEFORE_STATE" \
        "default"
    if [ -n "$SKILL_XDG_LOCK_PATH" ] \
        && [ "$SKILL_XDG_LOCK_PATH" != "$SKILL_DEFAULT_LOCK_PATH" ]; then
        _remove_floating_skill_lock_entry \
            "$SKILL_XDG_LOCK_PATH" \
            "$SKILL_XDG_LOCK_BEFORE_STATE" \
            "xdg"
    fi
    _validate_installed_skill "$expected" "$ref" "$commit" "$sha256"

    SKILL_SYNCED=1
    SKILL_SYNC_KIND="$kind"
    SKILL_SYNC_REF="$ref"
    SKILL_SYNC_COMMIT="$commit"
    SKILL_SYNC_SHA256="$sha256"
    trap 'exit 130' HUP INT TERM
    if [ "$SKILL_INSTALL_SIGNAL_PENDING" = "1" ]; then
        exit 130
    fi
    ok "Agent skill content verified: $SKILL_CANONICAL_DIR ($sha256)"
}

_verify_current_skill_transaction() {
    local actual_sha
    local entry_count
    local owner
    local link_real

    [ "$SKILL_SYNCED" = "1" ] || return 1
    printf '%s' "$SKILL_SYNC_SHA256" | grep -Eq '^[0-9a-f]{64}$' || return 1
    [ -d "$SKILL_CANONICAL_DIR" ] && [ ! -L "$SKILL_CANONICAL_DIR" ] \
        || return 1
    owner="$(stat -f '%u' "$SKILL_CANONICAL_DIR" 2>/dev/null || true)"
    [ "$owner" = "$UID_NUM" ] || return 1
    [ -f "$SKILL_CANONICAL_DIR/SKILL.md" ] \
        && [ ! -L "$SKILL_CANONICAL_DIR/SKILL.md" ] \
        && [ -f "$SKILL_CANONICAL_DIR/.iphone-use-release" ] \
        && [ ! -L "$SKILL_CANONICAL_DIR/.iphone-use-release" ] \
        || return 1
    actual_sha="$(/usr/bin/shasum -a 256 "$SKILL_CANONICAL_DIR/SKILL.md" \
        | awk '{print $1}')" || return 1
    [ "$actual_sha" = "$SKILL_SYNC_SHA256" ] || return 1
    grep -Fx "release_ref=$SKILL_SYNC_REF" \
        "$SKILL_CANONICAL_DIR/.iphone-use-release" >/dev/null || return 1
    grep -Fx "release_commit=$SKILL_SYNC_COMMIT" \
        "$SKILL_CANONICAL_DIR/.iphone-use-release" >/dev/null || return 1
    grep -Fx "skill_sha256=$SKILL_SYNC_SHA256" \
        "$SKILL_CANONICAL_DIR/.iphone-use-release" >/dev/null || return 1
    entry_count="$(find "$SKILL_CANONICAL_DIR" -mindepth 1 -maxdepth 1 -print \
        | wc -l | tr -d '[:space:]')"
    [ "$entry_count" = "2" ] || return 1
    [ "$(_canonical_skill_state)" = "$SKILL_CANONICAL_AFTER_STATE" ] \
        || return 1

    [ -f "$SKILL_CLAUDE_LINK/SKILL.md" ] \
        && /usr/bin/cmp -s \
            "$SKILL_CANONICAL_DIR/SKILL.md" \
            "$SKILL_CLAUDE_LINK/SKILL.md" \
        || return 1
    link_real="$(cd -P "$SKILL_CLAUDE_LINK" 2>/dev/null && pwd -P || true)"
    [ "$link_real" = "$SKILL_CANONICAL_DIR" ] || return 1
    if [ "$SKILL_CLAUDE_LINK_TOUCHED" = "1" ]; then
        [ "$(_claude_skill_link_state)" = "$SKILL_CLAUDE_AFTER_STATE" ] \
            || return 1
    fi

    _verify_skill_lock_without_floating_entry "$SKILL_DEFAULT_LOCK_PATH" \
        || return 1
    if [ -n "$SKILL_XDG_LOCK_PATH" ] \
        && [ "$SKILL_XDG_LOCK_PATH" != "$SKILL_DEFAULT_LOCK_PATH" ]; then
        _verify_skill_lock_without_floating_entry "$SKILL_XDG_LOCK_PATH" \
            || return 1
    fi
    return 0
}

_mark_skill_transaction_committed() {
    [ "$SKILL_SYNC_TOUCHED" = "1" ] || return 0
    SKILL_SYNC_COMMITTED=1
    if [ -n "$SKILL_BACKUP_DIR" ]; then
        rm -rf "$SKILL_BACKUP_DIR" 2>/dev/null \
            || warn "Could not remove committed agent-skill rollback data: $SKILL_BACKUP_DIR"
        SKILL_BACKUP_DIR=""
    fi
}

_commit_skill_transaction() {
    [ "$SKILL_SYNC_TOUCHED" = "1" ] || return 0
    _verify_current_skill_transaction \
        || die "Agent skill changed before transaction commit; refusing a false synchronization claim."
    _mark_skill_transaction_committed
}

install_pinned_skill() {
    die "Unsigned network installation is disabled. Verify a complete local bundle with iphone-use release verify, then use release install --confirm. No remote code was executed."
}

install_local_skill() {
    local source="$1"
    local expected="$source/skills/iphone-use/SKILL.md"
    info "Installing the iphone-use agent skill from this local working tree ..."
    _install_verified_skill "$expected" "local" "working-tree" "local"
}

_verify_bootstrap_skill() {
    local ref="${IPHONE_USE_RELEASE_REF:-}"
    local commit="${IPHONE_USE_RELEASE_COMMIT:-}"
    local expected_sha="${IPHONE_USE_SKILL_SHA256:-}"
    local actual_sha
    local owner
    local entry_count
    local link_real

    [ "${IPHONE_USE_INSTALLER_PINNED:-0}" = "1" ] \
        && [ "$SCRIPT_IS_LOCAL" = "1" ] \
        || return 1
    validate_release_ref "$ref" && validate_release_commit "$commit" \
        || return 1
    printf '%s' "$expected_sha" | grep -Eq '^[0-9a-f]{64}$' \
        || return 1
    [ -d "$SKILL_CANONICAL_DIR" ] && [ ! -L "$SKILL_CANONICAL_DIR" ] \
        || return 1
    owner="$(stat -f '%u' "$SKILL_CANONICAL_DIR" 2>/dev/null || true)"
    [ "$owner" = "$UID_NUM" ] || return 1
    [ -f "$SKILL_CANONICAL_DIR/SKILL.md" ] \
        && [ ! -L "$SKILL_CANONICAL_DIR/SKILL.md" ] \
        && [ -f "$SKILL_CANONICAL_DIR/.iphone-use-release" ] \
        && [ ! -L "$SKILL_CANONICAL_DIR/.iphone-use-release" ] \
        || return 1
    actual_sha="$(/usr/bin/shasum -a 256 "$SKILL_CANONICAL_DIR/SKILL.md" \
        | awk '{print $1}')" || return 1
    [ "$actual_sha" = "$expected_sha" ] || return 1
    grep -Fx "release_ref=$ref" "$SKILL_CANONICAL_DIR/.iphone-use-release" \
        >/dev/null || return 1
    grep -Fx "release_commit=$commit" "$SKILL_CANONICAL_DIR/.iphone-use-release" \
        >/dev/null || return 1
    grep -Fx "skill_sha256=$expected_sha" "$SKILL_CANONICAL_DIR/.iphone-use-release" \
        >/dev/null || return 1
    entry_count="$(find "$SKILL_CANONICAL_DIR" -mindepth 1 -maxdepth 1 -print \
        | wc -l | tr -d '[:space:]')"
    [ "$entry_count" = "2" ] || return 1
    [ -f "$SKILL_CLAUDE_LINK/SKILL.md" ] \
        && /usr/bin/cmp -s \
            "$SKILL_CANONICAL_DIR/SKILL.md" \
            "$SKILL_CLAUDE_LINK/SKILL.md" \
        || return 1
    link_real="$(cd -P "$SKILL_CLAUDE_LINK" 2>/dev/null && pwd -P || true)"
    [ "$link_real" = "$SKILL_CANONICAL_DIR" ] || return 1

    _configure_skill_lock_paths
    _verify_skill_lock_without_floating_entry "$SKILL_DEFAULT_LOCK_PATH" \
        || return 1
    if [ -n "$SKILL_XDG_LOCK_PATH" ] \
        && [ "$SKILL_XDG_LOCK_PATH" != "$SKILL_DEFAULT_LOCK_PATH" ]; then
        _verify_skill_lock_without_floating_entry "$SKILL_XDG_LOCK_PATH" \
            || return 1
    fi
    return 0
}

_verify_skill_before_daemon_commit() {
    if [ "$SKILL_SYNC_KIND" = "bootstrap" ]; then
        _verify_bootstrap_skill \
            || die "Pinned bootstrap skill changed before daemon commit; the previous daemon state was restored."
    elif [ "$SKILL_SYNC_TOUCHED" = "1" ]; then
        _verify_current_skill_transaction \
            || die "Agent skill changed before daemon commit; the previous transaction state was restored."
    fi
}

_commit_daemon_transaction() {
    [ "$INSTALL_COMMIT_SIGNAL_PENDING" = "0" ] || return 130

    # No fallible external operation may be added between this check and the
    # committed marker. Signals are deferred into the pending flag throughout
    # this assignment-only boundary, so an interrupt either precedes every
    # commit flag or follows a fully committed daemon transaction.
    APP_COMMITTED=1
    SHARED_APP_PEERS_COMMITTED=1
    PLIST_COMMITTED=1
    SETUP_RUNNER_COMMITTED=1
    UNINSTALL_COMMITTED=1
    RUNNER_SRC_COMMITTED=1
    IPU_RUNNER_TRANSITION_COMMITTED=1
    DAEMON_RUNTIME_COMMITTED=1
    OLD_PLIST_COMMITTED=1
    INSTALL_DAEMON_COMMITTED=1
    _mark_skill_transaction_committed
    return 0
}

prepare_companion_skill() {
    if [ "${IPHONE_USE_SKIP_SKILL:-0}" = "1" ]; then
        if [ "${IPHONE_USE_SKILL_VERIFIED_BY_BOOTSTRAP:-0}" = "1" ]; then
            _verify_bootstrap_skill \
                || die "Pinned bootstrap skill verification failed; refusing to install the daemon."
            SKILL_SYNCED=1
            SKILL_SYNC_KIND="bootstrap"
            SKILL_SYNC_REF="$IPHONE_USE_RELEASE_REF"
            SKILL_SYNC_COMMIT="$IPHONE_USE_RELEASE_COMMIT"
            SKILL_SYNC_SHA256="$IPHONE_USE_SKILL_SHA256"
            info "Agent skill content was already verified by the pinned bootstrap."
        else
            warn "Agent skill synchronization explicitly disabled (IPHONE_USE_SKIP_SKILL=1)."
            warn "The daemon may not match an existing skill; no compatibility claim will be made."
        fi
        return 0
    fi

    if [ -n "${1:-}" ] \
        && [ "$SCRIPT_IS_LOCAL" = "1" ] \
        && [ -f "$SCRIPT_DIR/skills/iphone-use/SKILL.md" ]; then
        install_local_skill "$SCRIPT_DIR"
    else
        ensure_release_commit
        install_pinned_skill "$RELEASE_REF" "$RELEASE_COMMIT"
    fi
}

bootstrap_pinned_installer() {
    die "Unsigned network installation is disabled. Verify a complete local bundle with iphone-use release verify, then use release install --confirm. No remote code was executed."
}

# Read security settings without executing anything supplied by the old install.
network_setting() {
    local key="$1" plist="$2" value=""
    value="$(printenv "$key" 2>/dev/null || true)"
    if [ -z "$value" ] && [ -f "$plist" ]; then
        value="$(/usr/libexec/PlistBuddy -c "Print :EnvironmentVariables:$key" "$plist" 2>/dev/null || true)"
        [ -n "$value" ] || value="$(/usr/libexec/PlistBuddy -c "Print :EnvironmentVariables:PHONE_REMOTE_${key#IPHONE_USE_}" "$plist" 2>/dev/null || true)"
    fi
    printf '%s' "$value"
}

# Never expose credentials in curl's process arguments or admit a second config
# directive through a newline. Shell-function arguments are not child argv.
curl_auth_config() {
    local token="$1"
    case "$token" in *$'\n'*|*$'\r'*) return 1 ;; esac
    token="${token//\\/\\\\}"
    token="${token//\"/\\\"}"
    printf 'header = "Authorization: Bearer %s"\n' "$token"
}

# Reject incompatible legacy network settings BEFORE staging files or stopping
# a daemon. The operator must first provision a secure route and migrate clients.
preflight_remote_migration() {
    python3 - "$1" "$HOME" "$INSTANCE_NAME" <<'PY_POLICY'
import ipaddress, json, os, pathlib, plistlib, stat, sys

def fail():
    sys.exit("Remote-access migration required BEFORE upgrading: provision an authenticated HTTPS entry point, explicit remote opt-in and separate non-empty human/agent credentials. The existing daemon has not been replaced or stopped.")

def loopback(value):
    try:
        return value.lower() == 'localhost' or ipaddress.ip_address(value.strip('[]')).is_loopback
    except ValueError:
        return False

def secure_url(value, relay=False):
    from urllib.parse import urlsplit
    try:
        u = urlsplit(value)
        return (len(value) <= 2048 and value == value.strip() and not any(ord(c) < 32 for c in value)
                and u.scheme in (('https', 'wss') if relay else ('https',))
                and bool(u.hostname) and u.username is None and u.password is None
                and not u.query and not u.fragment and '%' not in u.path and '//' not in u.path
                and (u.port is None or 0 < u.port < 65536))
    except ValueError:
        return False

try:
    old = pathlib.Path(sys.argv[1])
    settings = plistlib.loads(old.read_bytes()).get('EnvironmentVariables', {}) if old.exists() else {}
    def get(key, default=''):
        return os.environ.get(key) or settings.get(key) or settings.get('PHONE_REMOTE_' + key.removeprefix('IPHONE_USE_')) or default
    host = get('IPHONE_USE_HOST', '127.0.0.1').strip()
    public = get('IPHONE_USE_PUBLIC_URL')
    relay = get('IPHONE_USE_RELAY_URL')
    remote = get('IPHONE_USE_REMOTE_ACCESS') == '1'
    proxies = [p.strip() for p in get('IPHONE_USE_TRUSTED_PROXY_IPS').split(',') if p.strip()]
    state = pathlib.Path(get('IPHONE_USE_STATE_DIR', str(pathlib.Path(sys.argv[2]) / '.iphone-use')))
    if sys.argv[3] != 'default' and not get('IPHONE_USE_STATE_DIR'):
        state = state / 'instances' / sys.argv[3]
    profile = state / 'remote.json'
    if profile.exists() or profile.is_symlink():
        metadata = profile.lstat()
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid()
                or metadata.st_mode & 0o077 or metadata.st_size > 16384 or metadata.st_nlink != 1):
            fail()
        saved = json.loads(profile.read_bytes())
        if saved.get('version') != 1 or type(saved.get('enabled')) is not bool:
            fail()
        remote, host = saved['enabled'], '127.0.0.1'
        public, relay, proxies = saved.get('public_url') or '', saved.get('relay_url') or '', saved.get('trusted_proxy_ips', [])
        if not remote and (public or relay or proxies):
            fail()
    if public and not secure_url(public): fail()
    if relay and not secure_url(relay, True): fail()
    if any(not ipaddress.ip_address(p).is_loopback for p in proxies): fail()
    if not loopback(host) or public or relay:
        password, token = get('IPHONE_USE_PASSWORD'), get('IPHONE_USE_AGENT_TOKEN')
        if not (remote and (public or relay) and password.strip() and token.strip() and password != token):
            fail()
except (OSError, ValueError, TypeError, KeyError, AttributeError):
    fail()
PY_POLICY
}

echo ""
printf '%b=== iphone-use — install.sh ===%b\n' "$BOLD" "$RESET"
echo ""

# ── Guard: must be a GUI session ─────────────────────────────────────────────
UID_NUM="$(id -u)"
if [ "$UID_NUM" = "0" ]; then
    die "Do not run as root.  Run as the logged-in desktop user."
fi

# All destructive replacements are rooted below HOME. Require the caller's
# spelling to already be its physical absolute path, reject broad roots, verify
# ownership, and refuse namespace-parent symlinks before curl bootstrap or any
# mutation. This keeps fixed rm/mv targets inside one real user home.
case "$HOME" in
    /*) ;;
    *) die "HOME must be an absolute path (got '$HOME')." ;;
esac
HOME_CANONICAL="$(cd -P "$HOME" 2>/dev/null && pwd -P)" \
    || die "HOME does not exist or cannot be resolved: $HOME"
[ "$HOME_CANONICAL" = "$HOME" ] \
    || die "HOME must already be canonical (got '$HOME', resolves to '$HOME_CANONICAL')."
case "$HOME_CANONICAL" in
    /|/Users|/System/Volumes/Data/Users)
        die "Refusing unsafe broad HOME path: $HOME_CANONICAL"
        ;;
esac
HOME_OWNER_UID="$(stat -f '%u' "$HOME_CANONICAL" 2>/dev/null || true)"
[ "$HOME_OWNER_UID" = "$UID_NUM" ] \
    || die "HOME is not owned by uid $UID_NUM: $HOME_CANONICAL"
for NAMESPACE_PARENT in \
    "$HOME/Applications" \
    "$HOME/Library" \
    "$HOME/Library/LaunchAgents" \
    "$HOME/Library/Logs" \
    "$HOME/.iphone-use"
do
    [ ! -L "$NAMESPACE_PARENT" ] \
        || die "Refusing symlinked product namespace parent: $NAMESPACE_PARENT"
done

if ! launchctl print "gui/$UID_NUM" >/dev/null 2>&1; then
    warn "Could not enumerate gui/$UID_NUM session."
    warn "Make sure you are logged in to a desktop (Aqua) session."
    warn "Running over SSH is fine ONLY if the desktop user is also logged in."
fi

# Piped network installation is refused. Only an explicitly reviewed local
# checkout or the private snapshot produced by the signed-bundle verifier may
# supply the app, helper scripts and release-matched skill.
INSTANCE_FORWARD_ARGS=()
NETWORK_PLIST="$PLIST_DST"
if [ "$INSTANCE_NAME" != default ]; then
    NETWORK_PLIST="$HOME/Library/LaunchAgents/${PLIST_LABEL}.${INSTANCE_NAME}.plist"
elif [ ! -f "$NETWORK_PLIST" ] && [ -f "$OLD_PLIST" ]; then
    NETWORK_PLIST="$OLD_PLIST"
fi
preflight_remote_migration "$NETWORK_PLIST"
if [ "$INSTANCE_NAME" != default ]; then
    INSTANCE_FORWARD_ARGS=(--instance "$INSTANCE_NAME")
    [ -z "$INSTANCE_UDID" ] || INSTANCE_FORWARD_ARGS+=(--udid "$INSTANCE_UDID")
    [ -z "$INSTANCE_PORT" ] || INSTANCE_FORWARD_ARGS+=(--port "$INSTANCE_PORT")
fi
if [ "$SCRIPT_IS_LOCAL" = "0" ]; then
    [ "${IPHONE_USE_INSTALLER_PINNED:-0}" != "1" ] \
        || die "Pinned inner installer must be executed from the downloaded local file."
    bootstrap_pinned_installer "$@"
fi

# ── Named instance (#67) ──────────────────────────────────────────────────────
# A second phone gets a second daemon and private data, using the shared App.
# Paths, labels and ports come from setup-runner.sh `instance-context`
# (the setup engine in the app being installed).
# Defined here, before the named-instance install below runs: that path
# reads its old plist through it.
plist_env_get_from() {
    local plist="$1"
    local key="$2"
    [ -f "$plist" ] || { printf ''; return; }
    /usr/libexec/PlistBuddy -c "Print :EnvironmentVariables:$key" "$plist" 2>/dev/null && return
    # Older installers wrote IPHONE_USE_X as PHONE_REMOTE_X, IPHONE_USE_RUNNER_X
    # as IPHONE_USE_WDA_X, and IPU_RUNNER_X as WDA_X.
    local old
    for old in $(legacy_env_names "$key"); do
        /usr/libexec/PlistBuddy -c "Print :EnvironmentVariables:$old" "$plist" 2>/dev/null && return
    done
    printf ''
}

# The older spellings of a setting, most recent first (core::env::legacy_names).
legacy_env_names() {
    case "$1" in
        IPU_RUNNER_?*) printf '%s\n' "WDA_${1#IPU_RUNNER_}" ;;
        IPHONE_USE_RUNNER_?*)
            printf '%s\n' "IPHONE_USE_WDA_${1#IPHONE_USE_RUNNER_}" \
                "PHONE_REMOTE_${1#IPHONE_USE_}" "PHONE_REMOTE_WDA_${1#IPHONE_USE_RUNNER_}" ;;
        IPHONE_USE_?*) printf '%s\n' "PHONE_REMOTE_${1#IPHONE_USE_}" ;;
    esac
}

named_plist_env() {
    plist_env_get_from "$1" "$2"
}

# Our settings in a daemon plist, one name per line: everything spelled
# IPHONE_USE_* or IPU_RUNNER_*, plus the phone-specific DEVELOPER_DIR. An upgrade
# carries forward the ones it does not set itself, so a setting added by hand
# (or one this installer does not know)
# survives the nightly auto-update. Keep the native direct backend marker that
# setup writes; discard obsolete mirror values. Also leave pre-rename runner
# names (read into the new ones), the ASC signing keys (they travel as a set)
# and test hooks.
plist_own_env_keys() {
    local plist key candidate value seen=" "
    for plist in "$@"; do
        [ -f "$plist" ] || continue
        for key in $(/usr/bin/plutil -extract EnvironmentVariables xml1 -o - "$plist" 2>/dev/null \
            | sed -n 's:^[[:space:]]*<key>\([A-Z][A-Z0-9_]*\)</key>.*:\1:p'); do
            # The getter reads these old spellings; select their current names
            # so legacy-only settings reach it, without writing old names back.
            case "$key" in PHONE_REMOTE_?*) key="IPHONE_USE_${key#PHONE_REMOTE_}" ;; esac
            case "$seen" in *" $key "*) continue ;; esac
            seen="${seen}${key} "
            case "$key" in
                IPHONE_USE_INTERNAL_TEST_*|IPHONE_USE_WDA_*|IPU_RUNNER_ASC_*) ;;
                IPHONE_USE_BACKEND)
                    # Match the default value getter's precedence: a current
                    # mirror value must not be resurrected from legacy direct.
                    value=""
                    for candidate in "$@"; do
                        value="$(plist_env_get_from "$candidate" "$key")"
                        [ -z "$value" ] || break
                    done
                    if [ "$value" = direct ]; then
                        printf '%s\n' "$key"
                    fi ;;
                DEVELOPER_DIR|IPHONE_USE_?*|IPU_RUNNER_?*) printf '%s\n' "$key" ;;
            esac
        done
    done
}

# Never opt a user into unattended execution of downloaded code. Version
# notices are supplied by the daemon; the old scheduled installer is retired.
# This intentionally does not download/source an updater in order to disable it.
setup_auto_update() {
    local state="$HOME/.iphone-use" label="com.leeguoo.iphone-use.autoupdate"
    local job="$HOME/Library/LaunchAgents/com.leeguoo.iphone-use.autoupdate.plist"
    [ ! -L "$state" ] && [ ! -L "$state/auto-update.disabled" ] \
        || { warn "Refusing a symlinked automatic-update opt-out path."; return 1; }
    (umask 077; mkdir -p "$state" && : > "$state/auto-update.disabled") \
        || { warn "Could not persist automatic-update opt-out."; return 1; }
    chmod 600 "$state/auto-update.disabled" || return 1
    [ -z "${CI:-}" ] || return 0
    launchctl disable "gui/$(id -u)/$label" \
        || { warn "Could not disable the old automatic-update job."; return 1; }
    # Do not kill an older updater while it is installing this very release.
    # Disable future launches immediately; let the active transaction finish.
    if [ "${IPHONE_USE_AUTO_UPDATE_JOB:-}" = 1 ]; then
        warn "Automatic upgrades disabled; the already running installer may finish."
        return 0
    fi
    launchctl bootout "gui/$(id -u)/$label" 2>/dev/null || true
    if launchctl print "gui/$(id -u)/$label" >/dev/null 2>&1; then
        warn "The automatic-update job did not stop; keeping its plist for recovery."
        return 1
    fi
    rm -f "$job" || return 1
    info "Automatic upgrades: off. Version checks remain notification-only."
    return 0
}

install_named_instance() {
    # EXIT traps run after function locals unwind. Keep the rollback context
    # in the installer process, rather than capturing short-lived locals.
    app_src="${1:-$INSTALL_DIR/$APP_NAME}"
    setup_src="$SCRIPT_DIR/scripts/setup-runner.sh"
    uninstall_src="$SCRIPT_DIR/uninstall.sh"
    default_runner_plist="$RUNNER_SETTINGS_PLIST"
    ctx=""; state_dir=""; label=""; plist=""; runner_label=""
    daemon_port=""; runner_port=""; mjpeg_port=""; udid=""
    runtime=""; app_dst=""; app_stage=""; app_backup=""; plist_stage=""; plist_backup=""
    binary=""; token=""; key=""; value=""; probe=""; code=""; i=0; was_loaded=0; was_disabled=0
    local -a env_keys env_values

    [ "$SCRIPT_IS_LOCAL" = "1" ] \
        || die "Named instances install from a local or release-pinned installer."
    [ -f "$setup_src" ] && [ -f "$uninstall_src" ] \
        || die "setup-runner.sh/uninstall.sh are missing next to this installer."
    [ "$#" -le 1 ] || die "Only one app path may be given."

    [ "${IPHONE_USE_AUTO_UPDATE_JOB:-0}" != 1 ] || die "Unattended instance installation is disabled."
    setup_auto_update || die "Cannot confirm the shared updater has stopped."

    # Resolve and check the instance before touching anything: an invalid
    # name, a port another instance owns, or a phone another daemon drives
    # all fail here.
    if ! ctx="$(env IPHONE_USE_INSTANCE="$INSTANCE_NAME" \
        IPHONE_USE_SETUP_BIN="$app_src/Contents/MacOS/iphone-use" \
        ${INSTANCE_UDID:+IPU_RUNNER_UDID="$INSTANCE_UDID"} \
        ${INSTANCE_PORT:+IPHONE_USE_PORT="$INSTANCE_PORT"} \
        /bin/bash "$setup_src" instance-context 2>&1)"; then
        die "Instance $INSTANCE_NAME cannot be installed: $(printf '%s' "$ctx" | tail -1)"
    fi
    ctx_get() { printf '%s\n' "$ctx" | sed -n "s/^$1=//p" | head -1; }
    state_dir="$(ctx_get state_dir)"
    label="$(ctx_get daemon_label)"
    runner_label="$(ctx_get runner_label)"
    plist="$(ctx_get daemon_plist)"
    daemon_port="$(ctx_get daemon_port)"
    runner_port="$(ctx_get runner_port)"
    mjpeg_port="$(ctx_get mjpeg_port)"
    udid="$(ctx_get udid)"
    [ "$(ctx_get name)" = "$INSTANCE_NAME" ] && [ -n "$state_dir" ] && [ -n "$label" ] \
        && [ "$label" != "$PLIST_LABEL" ] \
        || die "setup-runner.sh resolved an unexpected instance context."
    [ -n "$udid" ] \
        || die "A new instance needs its iPhone: --udid <UDID> (see: xcrun devicectl list devices)."
    printf '%s' "$udid" | LC_ALL=C grep -Eq '^[0-9A-Fa-f-]+$' \
        || die "--udid must be hex digits and dashes."
    for value in "$daemon_port" "$runner_port" "$mjpeg_port"; do
        printf '%s' "$value" | grep -Eq '^[0-9]{1,5}$' && [ "$value" -ge 1 ] && [ "$value" -le 65535 ] \
            || die "Instance ports must be TCP ports (got '$value')."
    done
    [ "$daemon_port" != "$runner_port" ] && [ "$daemon_port" != "$mjpeg_port" ] \
        && [ "$runner_port" != "$mjpeg_port" ] \
        || die "Daemon, runner control and video ports must differ."

    retire_pre_rename_runner "$state_dir" "${PLIST_LABEL}.wda.$INSTANCE_NAME" "$runner_label" \
        || die "Instance $INSTANCE_NAME: the pre-rename runner supervisor could not be migrated."

    runtime="$INSTALL_DIR"
    app_dst="$INSTALL_DIR/$APP_NAME"
    binary="$app_dst/$BINARY_INSIDE_APP"
    local first_install=1
    [ ! -f "$plist" ] || first_install=0
    if [ -f "$plist" ]; then
        [ ! -L "$plist" ] || die "Refusing symlinked plist: $plist"
        local previous_binary
        previous_binary="$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:0' "$plist" 2>/dev/null)"
        [ "$(/usr/libexec/PlistBuddy -c 'Print :Label' "$plist" 2>/dev/null)" = "$label" ] \
            && { [ "$previous_binary" = "$binary" ] || [ "$previous_binary" = "$state_dir/runtime/$APP_NAME/$BINARY_INSIDE_APP" ]; } \
            || die "$plist exists but is not this installer's instance $INSTANCE_NAME; refusing to overwrite it."
    fi

    # Stage a verified shared App; all loaded consumers join its transaction.
    [ -d "$app_src" ] && [ ! -L "$app_src" ] || die "App not found: $app_src (install the default instance first, or pass an app path)."
    [ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$app_src/Contents/Info.plist" 2>/dev/null)" = "$BUNDLE_ID" ] \
        || die "$app_src is not $BUNDLE_ID."
    codesign --verify "$app_src" 2>/dev/null || die "$app_src fails signature verification."
    probe="$(env IPHONE_USE_INSTANCE="$INSTANCE_NAME" "$app_src/$BINARY_INSIDE_APP" instance-context 2>/dev/null || true)"
    printf '%s' "$probe" | grep -q "\"name\": *\"$INSTANCE_NAME\"" \
        || die "$app_src predates named instances (no instance-context); install a newer release."

    # Settings: explicit environment > this instance's plist > the default
    # instance's runner supervisor, which holds the signing policy that works on
    # this Mac. The three ASC keys travel as a set.
    env_keys=(); env_values=(); handled=" "
    add_env() {
        local value="$2"
        handled="$handled$1 "
        # The runner's identifier before v0.20 (setup removes that app).
        case "$1:$value" in
            IPU_RUNNER_BUNDLE_ID:com.leeguoo.iphone-use.wda.?*)
                value="com.leeguoo.iphone-use.runner.${value#com.leeguoo.iphone-use.wda.}" ;;
        esac
        [ -z "$value" ] || { env_keys+=("$1"); env_values+=("$value"); }
    }
    pick() {
        local v
        v="$(printenv "$1" 2>/dev/null || true)"
        [ -n "$v" ] || v="$(named_plist_env "$plist" "$1")"
        [ -n "$v" ] || [ "${2:-}" != inherit ] || v="$(named_plist_env "$default_runner_plist" "$1")"
        printf '%s' "$v"
    }
    token="$(pick IPHONE_USE_AGENT_TOKEN)"
    [ -n "$token" ] || token="$(openssl rand -hex 32)" || die "Could not generate an agent token."
    add_env IPHONE_USE_INSTANCE "$INSTANCE_NAME"
    add_env IPHONE_USE_SETUP_BIN "$binary"
    # The daemon keeps its pid record and session secret under $TMPDIR; daemons
    # up to v0.10.12 used one directory per user, so a second daemon saw the
    # first one's pid and refused to start. A private TMPDIR keeps them apart
    # on any release.
    add_env TMPDIR "$state_dir/tmp"
    add_env IPHONE_USE_HOST "$(pick IPHONE_USE_HOST)"
    [ -n "$(pick IPHONE_USE_HOST)" ] || add_env IPHONE_USE_HOST 127.0.0.1
    add_env IPHONE_USE_PORT "$daemon_port"
    add_env IPHONE_USE_AGENT_TOKEN "$token"
    add_env IPHONE_USE_BACKEND direct
    add_env IPHONE_USE_UDID "$udid"
    add_env IPHONE_USE_RUNNER_MANAGED true
    add_env IPHONE_USE_RUNNER_URL "http://127.0.0.1:$runner_port"
    add_env IPHONE_USE_RUNNER_MJPEG_URL "http://127.0.0.1:$mjpeg_port"
    add_env IPU_RUNNER_PORT "$runner_port"
    add_env MJPEG_PORT "$mjpeg_port"
    add_env RUST_LOG "$(pick RUST_LOG)"
    [ -n "$(pick RUST_LOG)" ] || add_env RUST_LOG warn
    for key in IPHONE_USE_IDLE_RELEASE_SECS IPHONE_USE_IDLE_RELEASE IPHONE_USE_PASSWORD IPHONE_USE_NO_UPDATE_CHECK IPHONE_USE_BASE_PATH IPHONE_USE_REMOTE_ACCESS IPHONE_USE_RELAY_URL IPHONE_USE_PUBLIC_URL IPHONE_USE_TRUSTED_PROXY_IPS; do
        add_env "$key" "$(pick "$key")"
    done
    for key in IPU_RUNNER_TEAM_ID IPU_RUNNER_BUNDLE_ID IPU_RUNNER_ALLOW_LAN IPU_RUNNER_TRANSPORT IPU_RUNNER_SRC; do
        add_env "$key" "$(pick "$key" inherit)"
    done
    if [ -n "${IPU_RUNNER_ASC_KEY_PATH:-}${IPU_RUNNER_ASC_KEY_ID:-}${IPU_RUNNER_ASC_ISSUER_ID:-}" ]; then
        [ -n "${IPU_RUNNER_ASC_KEY_PATH:-}" ] && [ -n "${IPU_RUNNER_ASC_KEY_ID:-}" ] && [ -n "${IPU_RUNNER_ASC_ISSUER_ID:-}" ] \
            || die "Set all three of IPU_RUNNER_ASC_KEY_PATH, IPU_RUNNER_ASC_KEY_ID and IPU_RUNNER_ASC_ISSUER_ID, or none."
        add_env IPU_RUNNER_ASC_KEY_PATH "$IPU_RUNNER_ASC_KEY_PATH"
        add_env IPU_RUNNER_ASC_KEY_ID "$IPU_RUNNER_ASC_KEY_ID"
        add_env IPU_RUNNER_ASC_ISSUER_ID "$IPU_RUNNER_ASC_ISSUER_ID"
    else
        for value in "$plist" "$default_runner_plist"; do
            if [ -n "$(named_plist_env "$value" IPU_RUNNER_ASC_KEY_PATH)" ] \
                && [ -n "$(named_plist_env "$value" IPU_RUNNER_ASC_KEY_ID)" ] \
                && [ -n "$(named_plist_env "$value" IPU_RUNNER_ASC_ISSUER_ID)" ]; then
                for key in IPU_RUNNER_ASC_KEY_PATH IPU_RUNNER_ASC_KEY_ID IPU_RUNNER_ASC_ISSUER_ID; do
                    add_env "$key" "$(named_plist_env "$value" "$key")"
                done
                break
            fi
        done
    fi
    for key in $(plist_own_env_keys "$plist"); do
        case "$handled" in *" $key "*) continue ;; esac
        add_env "$key" "$(named_plist_env "$plist" "$key")"
    done

    info "Installing instance $INSTANCE_NAME for iPhone $udid"
    for value in "$HOME/.iphone-use" "$HOME/.iphone-use/instances" "$state_dir" "$runtime" "$state_dir/logs" "$state_dir/tmp"; do
        [ ! -L "$value" ] || die "Refusing symlinked instance namespace: $value"
        if [ ! -d "$value" ]; then
            mkdir -m 700 "$value" || die "Could not create $value"
        fi
    done

    # Stage everything before stopping any shared-App consumer.
    mkdir -p "$INSTALL_DIR" || die "Could not create $INSTALL_DIR"
    app_stage="$runtime/.$APP_NAME.new.$$"
    rm -rf "$app_stage"
    ditto "$app_src" "$app_stage" || die "Could not copy $app_src"
    codesign --verify "$app_stage" 2>/dev/null || { rm -rf "$app_stage"; die "The copied app fails signature verification."; }
    plist_stage="$(mktemp "$HOME/Library/LaunchAgents/.${label}.new.XXXXXX")"
    /usr/bin/plutil -create xml1 "$plist_stage" \
        && /usr/bin/plutil -insert Label -string "$label" "$plist_stage" \
        && /usr/bin/plutil -insert ProgramArguments -array "$plist_stage" \
        && /usr/bin/plutil -insert ProgramArguments.0 -string "$binary" "$plist_stage" \
        && /usr/bin/plutil -insert ProgramArguments.1 -string serve "$plist_stage" \
        && /usr/bin/plutil -insert RunAtLoad -bool true "$plist_stage" \
        && /usr/bin/plutil -insert KeepAlive -bool true "$plist_stage" \
        && /usr/bin/plutil -insert ThrottleInterval -integer 10 "$plist_stage" \
        && /usr/bin/plutil -insert StandardOutPath -string "$state_dir/logs/iphone-use.log" "$plist_stage" \
        && /usr/bin/plutil -insert StandardErrorPath -string "$state_dir/logs/iphone-use.err" "$plist_stage" \
        && /usr/bin/plutil -insert ProcessType -string Interactive "$plist_stage" \
        && /usr/bin/plutil -insert LimitLoadToSessionType -string Aqua "$plist_stage" \
        && /usr/bin/plutil -insert EnvironmentVariables -dictionary "$plist_stage" \
        || { rm -rf "$app_stage" "$plist_stage"; die "Could not build the instance plist."; }
    i=0
    while [ "$i" -lt "${#env_keys[@]}" ]; do
        /usr/bin/plutil -insert "EnvironmentVariables.${env_keys[$i]}" -string "${env_values[$i]}" "$plist_stage" \
            || { rm -rf "$app_stage" "$plist_stage"; die "Could not write ${env_keys[$i]} into the instance plist."; }
        i=$((i + 1))
    done
    chmod 600 "$plist_stage"
    /usr/bin/plutil -lint "$plist_stage" >/dev/null \
        || { rm -rf "$app_stage" "$plist_stage"; die "Generated instance plist is invalid."; }

    # Defined before anything is touched, so every failure below rolls back
    # exactly the steps that already happened.
    app_replaced=0
    plist_replaced=0
    helper_backup="$(mktemp -d "$state_dir/.install-helpers.XXXXXX")"
    for value in setup-runner.sh uninstall.sh; do
        [ ! -f "$state_dir/$value" ] || cp -p "$state_dir/$value" "$helper_backup/$value"
    done
    named_restore() {
        NAMED_ROLLBACK_PENDING=0
        _restore_runner_sources
        shared_app_stop_peers || true
        launchctl bootout "gui/$UID_NUM/$label" 2>/dev/null || true
        wait_label_gone "gui/$UID_NUM/$label"
        if [ "$plist_replaced" = 1 ]; then
            if [ -n "$plist_backup" ]; then mv -f "$plist_backup" "$plist"; else rm -f "$plist"; fi
        fi
        if [ "$app_replaced" = 1 ]; then rm -rf "$app_dst"; fi
        if [ -n "$app_backup" ] && [ -d "$app_backup" ]; then mv "$app_backup" "$app_dst"; fi
        for value in setup-runner.sh uninstall.sh; do
            if [ -f "$helper_backup/$value" ]; then
                cp -p "$helper_backup/$value" "$state_dir/$value" || return 1
            else
                rm -f "$state_dir/$value"
            fi
        done
        local failed=0
        shared_app_restore_peers || failed=1
        if [ "$failed" = 0 ]; then SHARED_APP_PEERS_COMMITTED=1; fi
        _restore_launchd_job "$label" "$plist" "$was_loaded" "$was_disabled" || failed=1
        return "$failed"
    }
    named_rollback() {
        warn "Rolling back instance $INSTANCE_NAME: $1"
        die "$1"
    }

    LAUNCHD_DISABLED_SNAPSHOT="$(launchctl print-disabled "gui/$UID_NUM")" \
        || named_rollback "Could not snapshot launchd disabled states."
    if launchd_label_is_disabled "$label"; then was_disabled=1; fi
    if launchctl print "gui/$UID_NUM/$label" >/dev/null 2>&1; then
        shared_app_verify_job "$label" "$plist" || named_rollback "Loaded instance identity differs from its plist."
        was_loaded=1
    fi
    shared_app_prepare "$label" || named_rollback "Could not prepare shared App consumers."
    NAMED_ROLLBACK_PENDING=1
    if [ "$was_loaded" = 1 ]; then
        launchctl bootout "gui/$UID_NUM/$label" 2>/dev/null || true
        wait_label_gone "gui/$UID_NUM/$label"
        if launchctl print "gui/$UID_NUM/$label" >/dev/null 2>&1; then
            named_rollback "Instance daemon did not stop."
        fi
    fi
    if [ -d "$app_dst" ]; then
        app_backup="$runtime/.$APP_NAME.backup.$$"
        mv "$app_dst" "$app_backup" || { app_backup=""; named_rollback "Could not move the previous instance app aside."; }
    fi
    app_replaced=1
    mv "$app_stage" "$app_dst" || named_rollback "Could not install the instance app."
    if [ -f "$plist" ]; then
        plist_backup="$plist_stage.backup"
        cp -p "$plist" "$plist_backup" || named_rollback "Could not back up $plist"
    fi
    plist_replaced=1
    mv -f "$plist_stage" "$plist" || named_rollback "Could not install $plist"
    for value in setup-runner.sh uninstall.sh; do
        if [ "$value" = setup-runner.sh ]; then key="$setup_src"; else key="$uninstall_src"; fi
        cp -f "$key" "$state_dir/$value.new.$$" && chmod 700 "$state_dir/$value.new.$$" \
            && mv -f "$state_dir/$value.new.$$" "$state_dir/$value" \
            || named_rollback "Could not install $state_dir/$value"
    done
    # Every instance builds the device runner from the shared sources.
    if runner_tree_valid "$SCRIPT_DIR/runner"; then
        install_runner_sources "$SCRIPT_DIR/runner"
    elif ! runner_tree_valid "$RUNNER_SRC_DST"; then
        warn "No device runner sources next to this installer or at $RUNNER_SRC_DST; install the default instance first."
    fi

    if [ "$first_install" = 1 ] || [ "$was_loaded" = 1 ]; then
        launchctl enable "gui/$UID_NUM/$label" 2>/dev/null \
            || named_rollback "Could not enable $label"
        launchctl bootstrap "gui/$UID_NUM" "$plist" 2>/dev/null \
            || named_rollback "launchctl refused $plist"
    # The daemon must be OUR process (launchd pid running this binary, owning
    # the listener) and answer an authenticated /agent/status with 200 — a
    # stray process on the port or a crash-looping job must not pass.
    i=0
    while [ "$i" -lt 40 ]; do
        probe_launchd_daemon "gui/$UID_NUM/$label" "$binary" "$daemon_port" \
            "http://$(daemon_probe_host "$(pick IPHONE_USE_HOST)"):$daemon_port/agent/status" "$token" && break
        sleep 0.5; i=$((i + 1))
    done
    [ "$i" -lt 40 ] \
        || named_rollback "the instance daemon did not prove its PID, listener and a 200 /agent/status on 127.0.0.1:$daemon_port (see $state_dir/logs/iphone-use.err)"
    fi
    if [ "$was_disabled" = 1 ]; then
        launchctl disable "gui/$UID_NUM/$label" || named_rollback "Could not restore disabled state"
    fi
    shared_app_start_peers || named_rollback "A shared App consumer failed readiness verification."
    INSTALL_COMMIT_SIGNAL_PENDING=0
    trap 'INSTALL_COMMIT_SIGNAL_PENDING=1' HUP INT TERM
    [ "$INSTALL_COMMIT_SIGNAL_PENDING" = 0 ] || exit 130
    SHARED_APP_PEERS_COMMITTED=1
    NAMED_ROLLBACK_PENDING=0
    RUNNER_SRC_COMMITTED=1
    INSTALL_DAEMON_COMMITTED=1
    trap 'exit 130' HUP INT TERM
    rm -rf "$helper_backup"
    [ -z "$app_backup" ] || rm -rf "$app_backup"
    [ -z "$plist_backup" ] || rm -f "$plist_backup"
    _finish_runner_sources

    ok "Instance $INSTANCE_NAME installed on port $daemon_port (previous runtime state preserved)"
    echo ""
    info "iPhone      : $udid"
    info "Daemon      : http://127.0.0.1:$daemon_port   (launchd $label)"
    info "Relays      : 127.0.0.1:$runner_port control, 127.0.0.1:$mjpeg_port video (launchd $runner_label)"
    info "Token       : EnvironmentVariables:IPHONE_USE_AGENT_TOKEN in $plist"
    info "State       : $state_dir"
    echo ""
    printf '  Agents target this phone with IPHONE_USE_INSTANCE=%s (the MCP server\n' "$INSTANCE_NAME"
    printf '  reads the URL and token from the plist), or with:\n'
    printf "    ${BOLD}IPHONE_USE_URL=http://127.0.0.1:%s IPHONE_USE_AGENT_TOKEN=<token>${RESET}\n" "$daemon_port"
    printf '  Remove only this instance with:\n'
    printf "    ${BOLD}%s/uninstall.sh --instance %s${RESET}\n" "$state_dir" "$INSTANCE_NAME"
    if [ "$first_install" = 1 ] && first_run_interactive; then
        first_run_setup "$binary" "$udid" --instance "$INSTANCE_NAME"
        echo ""
        printf '%b━━━ Agents ━━━%b\n' "$BOLD" "$RESET"
        register_claude_mcp "$app_dst/$MCP_BINARY_INSIDE_APP" "iphone-use-$INSTANCE_NAME" "$INSTANCE_NAME"
        register_codex_mcp "$app_dst/$MCP_BINARY_INSIDE_APP" "iphone-use-$INSTANCE_NAME" "$INSTANCE_NAME"
        register_desktop_mcp "$app_dst/$MCP_BINARY_INSIDE_APP" "iphone-use-$INSTANCE_NAME" "$INSTANCE_NAME"
    else
        echo ""
        info "Set up or repair this phone with: iphone-use setup --instance $INSTANCE_NAME"
    fi
    echo ""
    setup_auto_update
    exit 0
}

if [ "$INSTANCE_NAME" != default ]; then
    install_named_instance "$@"
fi

if [ "${IPHONE_USE_INTERNAL_TEST_RESOLVE_COMMIT_ONLY:-0}" = "1" ]; then
    [ "$SCRIPT_IS_LOCAL" = "1" ] \
        || die "The internal release-resolution hook requires a local installer."
    [ -f "$HOME/.iphone-use-installer-test-root" ] \
        || die "The internal release-resolution sentinel is missing."
    resolve_release_commit "${IPHONE_USE_INTERNAL_TEST_RELEASE_REF:-v-test}"
    printf '\n'
    exit 0
fi

# Exercises the device-runner source transaction (and the release archive
# checks) in an isolated fake HOME. Same gating as the hooks around it.
if [ "${IPHONE_USE_INTERNAL_TEST_RUNNER_ONLY:-0}" = "1" ]; then
    [ "$SCRIPT_IS_LOCAL" = "1" ] \
        || die "The internal runner-source test hook requires a local installer."
    [ -f "$HOME/.iphone-use-installer-test-root" ] \
        || die "The internal runner-source test sentinel is missing."
    case "${IPHONE_USE_INTERNAL_TEST_RUNNER_SRC:-}${IPHONE_USE_INTERNAL_TEST_RUNNER_ARCHIVE:-}" in
        "$HOME"/*) ;;
        *) die "The internal runner fixture must be inside the isolated HOME." ;;
    esac
    if [ -n "${IPHONE_USE_INTERNAL_TEST_RUNNER_ARCHIVE:-}" ]; then
        RUNNER_SRC_DL="$(mktemp -d "$HOME/.runner-archive.XXXXXX")"
        extract_verified_runner_archive v-test "$IPHONE_USE_INTERNAL_TEST_RUNNER_ARCHIVE" "$RUNNER_SRC_DL"
        install_runner_sources "$RUNNER_SRC_DL/runner"
    else
        install_runner_sources "$IPHONE_USE_INTERNAL_TEST_RUNNER_SRC"
    fi
    if [ "${IPHONE_USE_INTERNAL_TEST_RUNNER_FAIL:-0}" = "1" ]; then
        die "simulated failure after the runner sources were swapped in"
    fi
    RUNNER_SRC_COMMITTED=1
    _finish_runner_sources
    exit 0
fi

# Exercises the desktop-client MCP registration (Cursor, Claude Desktop) in an
# isolated fake HOME. Same gating as the hooks around it.
if [ "${IPHONE_USE_INTERNAL_TEST_CLIENT_CONFIG_ONLY:-0}" = "1" ]; then
    [ "$SCRIPT_IS_LOCAL" = "1" ] \
        || die "The internal client-config test hook requires a local installer."
    [ -f "$HOME/.iphone-use-installer-test-root" ] \
        || die "The internal client-config test sentinel is missing."
    register_desktop_mcp "$HOME/Applications/$APP_NAME/$MCP_BINARY_INSIDE_APP" \
        "${IPHONE_USE_INTERNAL_TEST_MCP_NAME:-iphone-use}" "${IPHONE_USE_INTERNAL_TEST_MCP_INSTANCE:-}"
    exit 0
fi

if [ "${IPHONE_USE_INTERNAL_TEST_ARCHIVE_ONLY:-0}" = "1" ]; then
    [ "$SCRIPT_IS_LOCAL" = "1" ] \
        || die "The internal archive test hook requires a local installer."
    [ -f "$HOME/.iphone-use-installer-test-root" ] \
        || die "The internal archive test sentinel is missing."
    case "${IPHONE_USE_INTERNAL_TEST_ARCHIVE:-}" in
        "$HOME"/*) ;;
        *) die "The internal archive fixture must be inside the isolated HOME." ;;
    esac
    case "${IPHONE_USE_INTERNAL_TEST_ARCHIVE_DEST:-}" in
        "$HOME"/*) ;;
        *) die "The internal archive destination must be inside the isolated HOME." ;;
    esac
    extract_verified_release_app_archive \
        "v-test" \
        "$IPHONE_USE_INTERNAL_TEST_ARCHIVE" \
        "$IPHONE_USE_INTERNAL_TEST_ARCHIVE_DEST"
    exit 0
fi

# This hook exercises the real skill transaction in an isolated fake HOME. It
# is intentionally unavailable unless both a local installer and a sentinel
# owned by that fake HOME are present.
if [ "${IPHONE_USE_INTERNAL_TEST_SKILL_ONLY:-0}" = "1" ]; then
    [ "$SCRIPT_IS_LOCAL" = "1" ] \
        || die "The internal skill-transaction test hook requires a local installer."
    [ -f "$HOME/.iphone-use-installer-test-root" ] \
        || die "The internal skill-transaction test sentinel is missing."
    case "${IPHONE_USE_INTERNAL_TEST_EXPECTED:-}" in
        "$HOME"/*) ;;
        *) die "The internal skill test source must be inside the isolated HOME." ;;
    esac
    _install_verified_skill "$IPHONE_USE_INTERNAL_TEST_EXPECTED" \
        "v-test" "0123456789abcdef0123456789abcdef01234567" "test"
    if [ "${IPHONE_USE_INTERNAL_TEST_MUTATE_LOCK_AFTER_INSTALL:-0}" = "1" ]; then
        /usr/bin/plutil -insert 'skills.concurrent-test' \
            -json '{"source":"concurrent/test"}' \
            "$SKILL_DEFAULT_LOCK_PATH" \
            || die "Could not create the internal concurrent-lock fixture."
    fi
    if [ "${IPHONE_USE_INTERNAL_TEST_MUTATE_CLAUDE_AFTER_INSTALL:-0}" = "1" ]; then
        rm -f "$SKILL_CLAUDE_LINK" \
            || die "Could not replace the internal Claude-link fixture."
        mkdir "$SKILL_CLAUDE_LINK" \
            || die "Could not create the internal concurrent Claude target."
        printf '%s\n' 'concurrent Claude target' \
            > "$SKILL_CLAUDE_LINK/SKILL.md" \
            || die "Could not populate the internal concurrent Claude target."
    fi
    if [ "${IPHONE_USE_INTERNAL_TEST_MUTATE_CANONICAL_AFTER_INSTALL:-0}" = "1" ]; then
        printf '%s\n' 'concurrent canonical mutation' \
            >> "$SKILL_CANONICAL_DIR/SKILL.md" \
            || die "Could not create the internal concurrent canonical fixture."
    fi
    if [ "${IPHONE_USE_INTERNAL_TEST_FORCE_FAILURE:-0}" = "1" ]; then
        die "Forced failure after skill replacement for rollback verification."
    fi
    _commit_skill_transaction
    exit 0
fi

if [ "${IPHONE_USE_INTERNAL_TEST_BOOTSTRAP_VERIFY_ONLY:-0}" = "1" ]; then
    [ "$SCRIPT_IS_LOCAL" = "1" ] \
        || die "The internal bootstrap-verification hook requires a local installer."
    [ -f "$HOME/.iphone-use-installer-test-root" ] \
        || die "The internal bootstrap-verification sentinel is missing."
    prepare_companion_skill
    exit 0
fi

if [ "${IPHONE_USE_INTERNAL_TEST_DAEMON_COMMIT_VERIFY_ONLY:-0}" = "1" ]; then
    [ "$SCRIPT_IS_LOCAL" = "1" ] \
        || die "The internal daemon-commit verification hook requires a local installer."
    [ -f "$HOME/.iphone-use-installer-test-root" ] \
        || die "The internal daemon-commit verification sentinel is missing."
    prepare_companion_skill
    if [ "${IPHONE_USE_INTERNAL_TEST_MUTATE_BOOTSTRAP_LOCK_SYMLINK:-0}" = "1" ]; then
        [ -f "$SKILL_DEFAULT_LOCK_PATH" ] \
            || die "The internal bootstrap-lock fixture requires an existing lock."
        /bin/mv "$SKILL_DEFAULT_LOCK_PATH" \
            "$SKILL_DEFAULT_LOCK_PATH.bootstrap-target" \
            || die "Could not stage the internal bootstrap-lock target."
        /bin/ln -s "$(basename "$SKILL_DEFAULT_LOCK_PATH.bootstrap-target")" \
            "$SKILL_DEFAULT_LOCK_PATH" \
            || die "Could not create the internal bootstrap-lock symlink fixture."
    fi
    _verify_skill_before_daemon_commit
    exit 0
fi

if [ -n "${IPHONE_USE_INTERNAL_TEST_COMMIT_STATE_ONLY:-}" ]; then
    [ "$SCRIPT_IS_LOCAL" = "1" ] \
        || die "The internal commit-state hook requires a local installer."
    [ -f "$HOME/.iphone-use-installer-test-root" ] \
        || die "The internal commit-state sentinel is missing."
    SKILL_SYNC_KIND="bootstrap"
    case "$IPHONE_USE_INTERNAL_TEST_COMMIT_STATE_ONLY" in
        pending-before)
            INSTALL_COMMIT_SIGNAL_PENDING=1
            if _commit_daemon_transaction; then
                die "The internal pre-commit pending fixture unexpectedly committed."
            else
                internal_commit_status=$?
            fi
            [ "$internal_commit_status" -eq 130 ] \
                || die "The internal pre-commit fixture returned an unexpected status."
            [ "$INSTALL_DAEMON_COMMITTED" = "0" ] \
                && [ "$APP_COMMITTED" = "0" ] \
                && [ "$PLIST_COMMITTED" = "0" ] \
                && [ "$DAEMON_RUNTIME_COMMITTED" = "0" ] \
                || die "The internal pre-commit fixture set a commit flag."
            exit "$internal_commit_status"
            ;;
        failure-after)
            INSTALL_COMMIT_SIGNAL_PENDING=0
            _commit_daemon_transaction \
                || die "The internal post-commit fixture could not commit."
            INSTALL_COMMIT_SIGNAL_PENDING=1
            [ "$INSTALL_DAEMON_COMMITTED" = "1" ] \
                && [ "$APP_COMMITTED" = "1" ] \
                && [ "$PLIST_COMMITTED" = "1" ] \
                && [ "$DAEMON_RUNTIME_COMMITTED" = "1" ] \
                || die "The internal post-commit fixture missed a commit flag."
            exit 77
            ;;
        *)
            die "Unknown internal commit-state fixture: $IPHONE_USE_INTERNAL_TEST_COMMIT_STATE_ONLY"
            ;;
    esac
fi

# A reviewed local tree (or a fully verified private release snapshot) is the
# only install source. Reject incomplete input BEFORE changing skills/services.
[ "${IPHONE_USE_AUTO_UPDATE_JOB:-0}" != 1 ] \
    || die "Unattended installation is disabled; review and confirm a local release."
[ -n "${1:-}" ] && [ "$SCRIPT_IS_LOCAL" = 1 ] \
    || die "Supply a reviewed local app; piped/network installation is disabled."
for REQUIRED_LOCAL in scripts/setup-runner.sh uninstall.sh skills/iphone-use/SKILL.md; do
    [ -f "$SCRIPT_DIR/$REQUIRED_LOCAL" ] && [ ! -L "$SCRIPT_DIR/$REQUIRED_LOCAL" ] \
        || die "Incomplete local release: missing $REQUIRED_LOCAL; no network fallback."
done
runner_tree_valid "$SCRIPT_DIR/runner" || die "Incomplete local release: invalid runner tree."
setup_auto_update || die "Cannot confirm that the old automatic updater has stopped."

# Skill and daemon are one transaction. Install and byte-verify the exact
# companion skill before any app/plist/launchd mutation; cleanup restores it if
# a later daemon step fails.
prepare_companion_skill "$@"

# Snapshot both product daemon labels before replacing files or touching
# launchd. If a later enable/bootstrap/print step fails, cleanup restores these
# exact persistent and loaded states after restoring the old app/plists.
if ! LAUNCHD_DISABLED_SNAPSHOT="$(launchctl print-disabled "gui/$UID_NUM" 2>/dev/null)"; then
    die "Could not snapshot launchd disabled states for gui/$UID_NUM; refusing a non-atomic install."
fi
if launchctl print "gui/$UID_NUM/$PLIST_LABEL" >/dev/null 2>&1; then
    PREINSTALL_DAEMON_LOADED=1
fi
if launchd_label_is_disabled "$PLIST_LABEL"; then
    PREINSTALL_DAEMON_DISABLED=1
fi
if launchctl print "gui/$UID_NUM/$OLD_PLIST_LABEL" >/dev/null 2>&1; then
    PREINSTALL_OLD_DAEMON_LOADED=1
fi
if launchd_label_is_disabled "$OLD_PLIST_LABEL"; then
    PREINSTALL_OLD_DAEMON_DISABLED=1
fi
if launchctl print "gui/$UID_NUM/$IPU_RUNNER_PLIST_LABEL" >/dev/null 2>&1; then
    PREINSTALL_RUNNER_LOADED=1
fi
if launchd_label_is_disabled "$IPU_RUNNER_PLIST_LABEL"; then
    PREINSTALL_RUNNER_DISABLED=1
fi
[ "$PREINSTALL_DAEMON_LOADED" = "0" ] || [ -f "$PLIST_DST" ] \
    || die "The current product daemon is loaded but its expected plist is missing: $PLIST_DST"
[ "$PREINSTALL_OLD_DAEMON_LOADED" = "0" ] || [ -f "$OLD_PLIST" ] \
    || die "The legacy product daemon is loaded but its expected plist is missing: $OLD_PLIST"

# Read installer-owned values before signing: the selected backend determines
# whether a stable local signing identity is useful at all. Keep this as the
# single backend-resolution path for both signing and plist generation.

plist_env_get() {
    local key="$1"
    local value
    value="$(plist_env_get_from "$PLIST_DST" "$key")"
    [ -n "$value" ] || value="$(plist_env_get_from "$OLD_PLIST" "$key")"
    printf '%s' "$value"
}

env_or_existing() {
    local key="$1"
    local fallback="${2:-}"
    local value
    value="$(printenv "$key" 2>/dev/null || true)"
    [ -n "$value" ] || value="$(plist_env_get "$key")"
    [ -n "$value" ] || value="$fallback"
    printf '%s' "$value"
}

# The iPhone Mirroring backend was removed in v0.9; every install serves the
# phone over runner. An older plist may still say mirror: say so and move on.
if [ "${IPHONE_USE_BACKEND:-$(plist_env_get IPHONE_USE_BACKEND)}" = "mirror" ] \
    || [ "${IPHONE_USE_BACKEND:-$(plist_env_get IPHONE_USE_BACKEND)}" = "legacy-mirror" ]; then
    warn "The iPhone Mirroring backend was removed in v0.9; this install serves the phone over the device runner."
    warn "  Run setup-runner.sh once if this Mac has never set the device runner up."
fi

# ── Step 1 — Obtain the .app ──────────────────────────────────────────────────
APP_SRC=""
if [ -n "${1:-}" ]; then
    # Local path supplied (dev / CI / re-install)
    APP_SRC="$1"
    if [ ! -d "$APP_SRC" ]; then
        die "Supplied path is not a directory: $APP_SRC"
    fi
    ok "Using local app: $APP_SRC"
else
    # Freeze both the release name and its exact source commit before the first
    # network artifact is fetched; every later fallback helper reuses them.
    ensure_release_commit
    info "Fetching release $RELEASE_REF from github.com/$REPO ..."
    TMPDIR_INSTALL="$(mktemp -d)"
    download_verified_release_app "$RELEASE_REF" "$TMPDIR_INSTALL"
    APP_SRC="$TMPDIR_INSTALL/$APP_NAME"
    ok "Downloaded and extracted: $APP_SRC"
fi

# Work on an installer-owned copy so local/dev installs never mutate the source
# app (including the currently installed app) while removing quarantine or
# applying the local signature.
mkdir -p "$INSTALL_DIR"
DEST="$INSTALL_DIR/$APP_NAME"
APP_STAGE="$(mktemp -d "$INSTALL_DIR/.${APP_NAME}.new.XXXXXX")"
rmdir "$APP_STAGE"
cp -R "$APP_SRC" "$APP_STAGE"
[ -x "$APP_STAGE/$BINARY_INSIDE_APP" ] \
    || die "Staged app is missing its executable: $BINARY_INSIDE_APP"
[ -x "$APP_STAGE/$MCP_BINARY_INSIDE_APP" ] \
    || die "Staged app is missing its MCP executable: $MCP_BINARY_INSIDE_APP"

# ── Step 2 — Remove quarantine ────────────────────────────────────────────────
info "Removing quarantine attribute ..."
xattr -dr com.apple.quarantine "$APP_STAGE" 2>/dev/null || true
ok "Quarantine cleared"

# ── Step 3 — Validate or repair the signature ─────────────────────────────────
# The daemon needs no TCC identity. Preserve any valid release/local signature
# verbatim (Developer ID or ad-hoc), avoiding needless certificate creation and
# keychain mutation.
if codesign --verify --deep --strict "$APP_STAGE" 2>/dev/null; then
    ok "Valid existing app signature preserved."
else
    warn "App is unsigned or has an invalid signature; applying keychain-free ad-hoc signing."
    _inline_sign "$APP_STAGE"
fi

# ── Step 4 — Verify bundle-id in signature ────────────────────────────────────
FINAL_ID="$(codesign --display --verbose=4 "$APP_STAGE" 2>&1 \
            | grep 'Identifier=' | head -1 \
            | sed 's/.*Identifier=\(.*\)/\1/' || true)"
if [ "$FINAL_ID" != "$BUNDLE_ID" ]; then
    die "Signed bundle-id '$FINAL_ID' does not match expected '$BUNDLE_ID'. Check deploy/Info.plist."
fi
ok "Bundle-id verified: $BUNDLE_ID"

# ── Step 5 — Install .app ─────────────────────────────────────────────────────
# Copy and verify beside the destination before touching a working install.
# The backup stays in the same filesystem so replacement and rollback use
# rename rather than a second fallible cross-volume copy.
[ -x "$APP_STAGE/$BINARY_INSIDE_APP" ] \
    || die "Staged app is missing its executable: $BINARY_INSIDE_APP"
[ -x "$APP_STAGE/$MCP_BINARY_INSIDE_APP" ] \
    || die "Staged app is missing its MCP executable: $MCP_BINARY_INSIDE_APP"
codesign --verify --deep --strict "$APP_STAGE" 2>/dev/null \
    || die "Staged app failed code-signature verification."

if [ "$PREINSTALL_DAEMON_LOADED" = 1 ]; then
    shared_app_verify_job "$PLIST_LABEL" "$PLIST_DST" \
        || die "Loaded default daemon differs from its owned plist."
fi
shared_app_prepare "$PLIST_LABEL" "$IPU_RUNNER_PLIST_LABEL" \
    || die "Could not prepare shared App consumers."
if [ -d "$DEST" ]; then
    APP_HAD_EXISTING=1
    APP_BACKUP="$(mktemp -d "$INSTALL_DIR/.${APP_NAME}.backup.XXXXXX")"
    rmdir "$APP_BACKUP"
    mv "$DEST" "$APP_BACKUP"
fi
APP_REPLACED=1
mv "$APP_STAGE" "$DEST"
APP_STAGE=""
ok "Installed: $DEST"

# ── Step 6 — Create log directory ─────────────────────────────────────────────
mkdir -p "$LOG_DIR"
ok "Log directory: $LOG_DIR"

# ── Step 6b — Resolve persisted environment ───────────────────────────────────
# Every installer-owned value below uses the same precedence:
# explicit environment > current plist > pre-rename plist > documented default.
# The old job is evicted only after these values have been copied into, and the
# generated replacement has passed plutil validation.
runner_env_or_existing() {
    local key="$1"
    local fallback="${2:-}"
    local value
    value="$(printenv "$key" 2>/dev/null || true)"
    [ -n "$value" ] || value="$(plist_env_get "$key")"
    [ -n "$value" ] || value="$(plist_env_get_from "$RUNNER_SETTINGS_PLIST" "$key")"
    [ -n "$value" ] || value="$fallback"
    printf '%s' "$value"
}

# Values are inserted into XML element text, so escape the three characters that
# can make an otherwise-valid LaunchAgent plist unparsable.
xml_escape() {
    printf '%s' "$1" \
        | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'
}

PLIST_ENV_BLOCK=""
# Every key the installer decided on, written or (when empty) dropped, so the
# carry-forward below never brings back one it left out.
PLIST_ENV_HANDLED=" "
append_plist_env() {
    local key="$1"
    local value="${2:-}"
    local escaped
    PLIST_ENV_HANDLED="${PLIST_ENV_HANDLED}${key} "
    [ -n "$value" ] || return 0
    escaped="$(xml_escape "$value")"
    PLIST_ENV_BLOCK="${PLIST_ENV_BLOCK}        <key>${key}</key>
        <string>${escaped}</string>
"
}

# New installations are local-only. Existing host settings are never silently
# rewritten; incompatible remote installs were refused by the preflight above.
# A password remains mandatory here — generated only when neither the current
# environment nor the previous install supplies one.
HOST="$(env_or_existing IPHONE_USE_HOST 127.0.0.1)"
PORT="$(env_or_existing IPHONE_USE_PORT 44321)"
HOST="$(printf '%s' "$HOST" \
    | LC_ALL=C sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
case "$HOST" in
    ""|*[!A-Za-z0-9._:-]*)
        die "IPHONE_USE_HOST must be a non-empty IP address or hostname without spaces/control characters."
        ;;
esac
case "$PORT" in
    ""|*[!0-9]*)
        die "IPHONE_USE_PORT must be a decimal integer from 1 to 65535 (got '$PORT')."
        ;;
esac
PORT_NORMALIZED="$(printf '%s' "$PORT" | sed 's/^0*//')"
[ -n "$PORT_NORMALIZED" ] || PORT_NORMALIZED="0"
if [ "${#PORT_NORMALIZED}" -gt 5 ] \
    || { [ "${#PORT_NORMALIZED}" -eq 5 ] && [ "$PORT_NORMALIZED" -gt 65535 ]; } \
    || [ "$PORT_NORMALIZED" = "0" ]; then
    die "IPHONE_USE_PORT must be a decimal integer from 1 to 65535 (got '$PORT')."
fi
PORT="$PORT_NORMALIZED"

# Password precedence: explicit env > existing plist > freshly generated.
# Re-running install must NOT rotate a working password (it would break every
# saved client/bookmark) — only mint one when there genuinely isn't one yet.
PASSWORD="${IPHONE_USE_PASSWORD:-}"
PW_SOURCE="env"
if [ -z "$PASSWORD" ]; then
    PASSWORD="$(plist_env_get IPHONE_USE_PASSWORD)"
    PW_SOURCE="existing"
fi
if [ -z "$PASSWORD" ]; then
    PASSWORD="$(/usr/bin/openssl rand -hex 24)" || die "Secure password generation failed; refusing a weak fallback."
    [ "${#PASSWORD}" -eq 48 ] || die "Secure password generation returned an invalid value."
    PW_SOURCE="generated"
fi
case "$PW_SOURCE" in
    env)      ok "Using password from \$IPHONE_USE_PASSWORD" ;;
    existing) ok "Reusing the password from the existing install" ;;
    generated) ok "Generated a random access password (stored only in the private LaunchAgent plist)" ;;
esac

# Give new installations a separate machine credential. Existing local installs
# retain their saved clients until the operator explicitly migrates credentials.
AGENT_TOKEN="$(env_or_existing IPHONE_USE_AGENT_TOKEN)"
if [ -z "$AGENT_TOKEN" ] && [ ! -f "$PLIST_DST" ] && [ ! -f "$OLD_PLIST" ]; then
    AGENT_TOKEN="$(/usr/bin/openssl rand -hex 32)" || die "Secure agent token generation failed."
    [ "${#AGENT_TOKEN}" -eq 64 ] || die "Invalid generated agent token."
fi

# Best-effort LAN IP for the final connect instructions.
LAN_IP="$(ipconfig getifaddr en0 2>/dev/null || ipconfig getifaddr en1 2>/dev/null || true)"
[ -n "$LAN_IP" ] || LAN_IP="<this-mac-LAN-ip>"

# Direct mode defaults to deterministic localhost endpoints. setup-runner.sh owns
# the relays (`iphone-use relay`) behind these URLs: over USB, or off the cable
# through CoreDevice's encrypted Wi-Fi tunnel (IPU_RUNNER_TRANSPORT=auto, the default;
# unset counts as auto, so an existing install with IPU_RUNNER_ALLOW_LAN=0 gets the
# tunnel on upgrade; IPU_RUNNER_TRANSPORT=usb requires the cable). A plain LAN/socat
# relay to the phone's address is available only through the explicit
# IPU_RUNNER_ALLOW_LAN=1 escape hatch: it is unencrypted (and an old runner without
# request signing accepts anyone), so that one belongs on a trusted, isolated
# network only. An iOS 15/16 phone whose runner signs gets its LAN path anyway.
IPU_RUNNER_URL="$(env_or_existing IPHONE_USE_RUNNER_URL)"
IPU_RUNNER_MJPEG_URL="$(env_or_existing IPHONE_USE_RUNNER_MJPEG_URL)"
if [ -z "$IPU_RUNNER_URL" ] && [ -z "$IPU_RUNNER_MJPEG_URL" ]; then
    IPU_RUNNER_URL="http://127.0.0.1:8100"
    IPU_RUNNER_MJPEG_URL="http://127.0.0.1:9100"
elif [ -z "$IPU_RUNNER_URL" ]; then
    if is_loopback_runner_url "$IPU_RUNNER_MJPEG_URL"; then
        IPU_RUNNER_URL="http://127.0.0.1:8100"
    else
        die "External Direct runner requires both IPHONE_USE_RUNNER_URL and IPHONE_USE_RUNNER_MJPEG_URL; refusing a remote/local split."
    fi
elif [ -z "$IPU_RUNNER_MJPEG_URL" ]; then
    if is_loopback_runner_url "$IPU_RUNNER_URL"; then
        IPU_RUNNER_MJPEG_URL="http://127.0.0.1:9100"
    else
        die "External Direct runner requires both IPHONE_USE_RUNNER_URL and IPHONE_USE_RUNNER_MJPEG_URL; refusing a remote/local split."
    fi
fi
is_network_runner_url "$IPU_RUNNER_URL" \
    || die "IPHONE_USE_RUNNER_URL must be an explicit HTTP(S) host and port without credentials, query, or fragment."
is_network_runner_url "$IPU_RUNNER_MJPEG_URL" \
    || die "IPHONE_USE_RUNNER_MJPEG_URL must be an explicit HTTP(S) host and port without credentials, query, or fragment."
if is_loopback_runner_url "$IPU_RUNNER_URL"; then
    IPU_RUNNER_CONTROL_LOOPBACK=1
else
    IPU_RUNNER_CONTROL_LOOPBACK=0
fi
if is_loopback_runner_url "$IPU_RUNNER_MJPEG_URL"; then
    IPU_RUNNER_MJPEG_LOOPBACK=1
else
    IPU_RUNNER_MJPEG_LOOPBACK=0
fi
[ "$IPU_RUNNER_CONTROL_LOOPBACK" = "$IPU_RUNNER_MJPEG_LOOPBACK" ] \
    || die "Direct control and MJPEG endpoints must both be loopback or both be external; mixed routing is unsafe."
ok "runner control endpoint: $IPU_RUNNER_URL"
ok "runner video endpoint: $IPU_RUNNER_MJPEG_URL"

# Recognize the product-owned supervisor shipped before
# IPHONE_USE_RUNNER_MANAGED existed. Exact label + exact fixed setup-script path
# avoids claiming an unrelated/custom runner service merely because a plist exists.
legacy_product_runner_supervisor_owned() {
    local label
    local program
    [ -f "$RUNNER_SETTINGS_PLIST" ] || return 1
    label="$(/usr/libexec/PlistBuddy -c "Print :Label" "$RUNNER_SETTINGS_PLIST" 2>/dev/null || true)"
    program="$(/usr/libexec/PlistBuddy -c "Print :ProgramArguments:1" "$RUNNER_SETTINGS_PLIST" 2>/dev/null || true)"
    { [ "$label" = "$IPU_RUNNER_PLIST_LABEL" ] && [ "$program" = "$HOME/.iphone-use/setup-runner.sh" ]; } \
        || { [ "$label" = "${PLIST_LABEL}.wda" ] && [ "$program" = "$HOME/.iphone-use/setup-wda.sh" ]; }
}

# The installer owns the default loopback supervisor/relay pair. A custom or
# remote runner URL is external by default and must never be stopped or rewritten
# as though this installer owned it. An explicit value always wins.
PRODUCT_RUNNER_SUPERVISOR_OWNED=0
if legacy_product_runner_supervisor_owned; then
    PRODUCT_RUNNER_SUPERVISOR_OWNED=1
fi
IPU_RUNNER_MANAGED="$(env_or_existing IPHONE_USE_RUNNER_MANAGED)"
if [ -z "$IPU_RUNNER_MANAGED" ]; then
    if [ "$PRODUCT_RUNNER_SUPERVISOR_OWNED" = "1" ]; then
        IPU_RUNNER_MANAGED="true"
        [ -n "$IPU_RUNNER_URL" ] || IPU_RUNNER_URL="http://127.0.0.1:8100"
        [ -n "$IPU_RUNNER_MJPEG_URL" ] || IPU_RUNNER_MJPEG_URL="http://127.0.0.1:9100"
        info "Legacy product-owned runner supervisor detected; migrating lifecycle ownership."
    elif [ "$IPU_RUNNER_URL" = "http://127.0.0.1:8100" ] \
        && [ "$IPU_RUNNER_MJPEG_URL" = "http://127.0.0.1:9100" ]; then
        IPU_RUNNER_MANAGED="true"
    else
        IPU_RUNNER_MANAGED="false"
    fi
fi
case "$IPU_RUNNER_MANAGED" in
    1|true|TRUE|yes|YES) IPU_RUNNER_MANAGED="true" ;;
    0|false|FALSE|no|NO) IPU_RUNNER_MANAGED="false" ;;
    *) die "IPHONE_USE_RUNNER_MANAGED must be true or false (got '$IPU_RUNNER_MANAGED')." ;;
esac
if [ "$IPU_RUNNER_MANAGED" = "true" ] \
    && { ! is_loopback_runner_url "$IPU_RUNNER_URL" \
        || ! is_loopback_runner_url "$IPU_RUNNER_MJPEG_URL"; }; then
    die "IPHONE_USE_RUNNER_MANAGED=true requires loopback HTTP control and MJPEG URLs (127.0.0.1 or localhost). Set it to false for external runner."
fi
ok "runner lifecycle managed by iphone-use: $IPU_RUNNER_MANAGED"

# Persist one explicit device target across browser reconnects, idle release,
# daemon upgrades, and multi-device Macs. Accept IPU_RUNNER_UDID as a first-install
# convenience, but store the daemon's canonical IPHONE_USE_UDID key.
DEVICE_UDID="$(env_or_existing IPHONE_USE_UDID "${IPU_RUNNER_UDID:-}")"
if [ -n "$DEVICE_UDID" ] && ! printf '%s' "$DEVICE_UDID" | grep -Eq '^[0-9A-Fa-f-]+$'; then
    die "IPHONE_USE_UDID contains invalid characters (expected hex and dashes)."
fi
[ -z "$DEVICE_UDID" ] || ok "Target iPhone fixed to UDID: $DEVICE_UDID"

# Keep ~/.iphone-use/setup-runner.sh fresh on EVERY install. The daemon's
# POST /agent/mode runs this copy to build/relaunch runner (and relay its MJPEG
# video port). Without this step the script only ever self-installs the OLD copy
# the daemon re-spawns, so setup-runner.sh fixes never reach upgraders. Prefer a
# local checkout, else fetch from the exact release commit selected above.
SETUP_RUNNER_DST="$HOME/.iphone-use/setup-runner.sh"
mkdir -p "$HOME/.iphone-use" 2>/dev/null || true
SETUP_RUNNER_SRC=""
if [ "$SCRIPT_IS_LOCAL" = "1" ] && [ -f "$SCRIPT_DIR/scripts/setup-runner.sh" ]; then
    SETUP_RUNNER_SRC="$SCRIPT_DIR/scripts/setup-runner.sh"
else
    die "Local release is missing setup-runner.sh; network fallback is disabled."
fi

# Stage and syntax-check before touching the fixed hand-off path. Keep a backup
# until the app and generated daemon plist have both passed validation.
SETUP_RUNNER_STAGE="$(mktemp "$HOME/.iphone-use/setup-runner.sh.new.XXXXXX")"
cp -f "$SETUP_RUNNER_SRC" "$SETUP_RUNNER_STAGE"
chmod 700 "$SETUP_RUNNER_STAGE"
/bin/bash -n "$SETUP_RUNNER_STAGE" \
    || die "The release-matched setup-runner.sh failed Bash syntax validation."
if [ -f "$SETUP_RUNNER_DST" ]; then
    SETUP_RUNNER_HAD_EXISTING=1
    SETUP_RUNNER_BACKUP="$(mktemp "$HOME/.iphone-use/setup-runner.sh.backup.XXXXXX")"
    cp -p "$SETUP_RUNNER_DST" "$SETUP_RUNNER_BACKUP"
fi
mv -f "$SETUP_RUNNER_STAGE" "$SETUP_RUNNER_DST"
SETUP_RUNNER_STAGE=""
SETUP_RUNNER_REPLACED=1
ok "runner setup script atomically updated: $SETUP_RUNNER_DST"

# Install the standalone uninstaller from the same local checkout or exact
# release commit as this installer. It participates in the same rollback transaction
# as the app, setup helper, and LaunchAgent plist.
UNINSTALL_DST="$HOME/.iphone-use/uninstall.sh"
UNINSTALL_SRC=""
if [ "$SCRIPT_IS_LOCAL" = "1" ] && [ -f "$SCRIPT_DIR/uninstall.sh" ]; then
    UNINSTALL_SRC="$SCRIPT_DIR/uninstall.sh"
else
    die "Local release is missing uninstall.sh; network fallback is disabled."
fi
UNINSTALL_STAGE="$(mktemp "$HOME/.iphone-use/uninstall.sh.new.XXXXXX")"
cp -f "$UNINSTALL_SRC" "$UNINSTALL_STAGE"
chmod 700 "$UNINSTALL_STAGE"
/bin/bash -n "$UNINSTALL_STAGE" \
    || die "The release-matched uninstall.sh failed Bash syntax validation."
if [ -f "$UNINSTALL_DST" ]; then
    UNINSTALL_HAD_EXISTING=1
    UNINSTALL_BACKUP="$(mktemp "$HOME/.iphone-use/uninstall.sh.backup.XXXXXX")"
    cp -p "$UNINSTALL_DST" "$UNINSTALL_BACKUP"
fi
mv -f "$UNINSTALL_STAGE" "$UNINSTALL_DST"
UNINSTALL_STAGE=""
UNINSTALL_REPLACED=1
ok "Uninstaller atomically updated: $UNINSTALL_DST"

# Device runner sources for setup-runner.sh, from the same checkout or release.
if resolve_runner_source; then
    install_runner_sources "$RUNNER_SOURCE_DIR"
elif runner_tree_valid "$RUNNER_SRC_DST"; then
    warn "Release ${RELEASE_REF:-?} ships no device runner sources; keeping the existing $RUNNER_SRC_DST."
else
    warn "Release ${RELEASE_REF:-?} ships no device runner sources; setup-runner.sh will report them missing until a release that has them is installed."
fi

info "For cross-network access, put an authenticated HTTPS reverse proxy or a trusted VPN/tunnel in front of the daemon; never expose the device runner ports."

# Persist every daemon setting the installer knows about, not just the four
# headline values. This is intentionally an allow-list: it preserves supported
# configuration without copying arbitrary/untrusted LaunchAgent environment.
append_plist_env RUST_LOG "$(env_or_existing RUST_LOG info)"
append_plist_env IPHONE_USE_HOST "$HOST"
append_plist_env IPHONE_USE_PORT "$PORT"
append_plist_env IPHONE_USE_PASSWORD "$PASSWORD"
append_plist_env IPHONE_USE_AGENT_TOKEN "$AGENT_TOKEN"
append_plist_env IPHONE_USE_UDID "$DEVICE_UDID"
append_plist_env IPHONE_USE_RUNNER_URL "$IPU_RUNNER_URL"
append_plist_env IPHONE_USE_RUNNER_MJPEG_URL "$IPU_RUNNER_MJPEG_URL"
append_plist_env IPHONE_USE_RUNNER_MANAGED "$IPU_RUNNER_MANAGED"
for ENV_KEY in \
    IPHONE_USE_REMOTE_ACCESS \
    IPHONE_USE_RELAY_URL \
    IPHONE_USE_PUBLIC_URL \
    IPHONE_USE_TRUSTED_PROXY_IPS \
    IPHONE_USE_BASE_PATH \
    IPHONE_USE_NO_UPDATE_CHECK \
    IPHONE_USE_SECRET \
    IPHONE_USE_SESSION_TTL \
    IPHONE_USE_STATE_DIR \
    IPHONE_USE_TOKEN \
    IPHONE_USE_URL \
    USE_NO_AUTOUPDATE
do
    append_plist_env "$ENV_KEY" "$(env_or_existing "$ENV_KEY")"
done
# Unset means the daemon's default: release the phone after 600 idle seconds
# and bring runner up again on the next request. A stored value (including 0,
# "keep the runner up") is the operator's choice and is carried forward.
IDLE_RELEASE_SECS="$(env_or_existing IPHONE_USE_IDLE_RELEASE_SECS)"
append_plist_env IPHONE_USE_IDLE_RELEASE_SECS "$IDLE_RELEASE_SECS"
# `force`: release idle runners even on a phone whose next start needs a
# person (a passcode phone); carried forward like the window.
append_plist_env IPHONE_USE_IDLE_RELEASE "$(env_or_existing IPHONE_USE_IDLE_RELEASE)"
for ENV_KEY in \
    IPU_RUNNER_TEAM_ID \
    IPU_RUNNER_BUNDLE_ID \
    IPU_RUNNER_SRC \
    IPU_RUNNER_PORT \
    MJPEG_PORT \
    IPU_RUNNER_ALLOW_LAN \
    IPU_RUNNER_TRANSPORT
do
    append_plist_env "$ENV_KEY" "$(runner_env_or_existing "$ENV_KEY")"
done
# App Store Connect API-key signing only works with all three keys, and a
# partial set must never mix with a different saved key: carry them as one
# set from the first source that has all three (#67: an upgrade dropped them).
ASC_SET_SOURCE=""
if [ -n "${IPU_RUNNER_ASC_KEY_PATH:-}${IPU_RUNNER_ASC_KEY_ID:-}${IPU_RUNNER_ASC_ISSUER_ID:-}" ]; then
    [ -n "${IPU_RUNNER_ASC_KEY_PATH:-}" ] && [ -n "${IPU_RUNNER_ASC_KEY_ID:-}" ] && [ -n "${IPU_RUNNER_ASC_ISSUER_ID:-}" ] \
        || die "Set all three of IPU_RUNNER_ASC_KEY_PATH, IPU_RUNNER_ASC_KEY_ID and IPU_RUNNER_ASC_ISSUER_ID, or none."
    for ENV_KEY in IPU_RUNNER_ASC_KEY_PATH IPU_RUNNER_ASC_KEY_ID IPU_RUNNER_ASC_ISSUER_ID; do
        append_plist_env "$ENV_KEY" "$(printenv "$ENV_KEY")"
    done
else
    for ASC_SET_SOURCE in "$PLIST_DST" "$RUNNER_SETTINGS_PLIST"; do
        if [ -n "$(plist_env_get_from "$ASC_SET_SOURCE" IPU_RUNNER_ASC_KEY_PATH)" ] \
            && [ -n "$(plist_env_get_from "$ASC_SET_SOURCE" IPU_RUNNER_ASC_KEY_ID)" ] \
            && [ -n "$(plist_env_get_from "$ASC_SET_SOURCE" IPU_RUNNER_ASC_ISSUER_ID)" ]; then
            for ENV_KEY in IPU_RUNNER_ASC_KEY_PATH IPU_RUNNER_ASC_KEY_ID IPU_RUNNER_ASC_ISSUER_ID; do
                append_plist_env "$ENV_KEY" "$(plist_env_get_from "$ASC_SET_SOURCE" "$ENV_KEY")"
            done
            break
        fi
    done
fi

# The rest of our settings in the previous plist, as they were.
for ENV_KEY in $(plist_own_env_keys "$PLIST_DST" "$OLD_PLIST"); do
    case "$PLIST_ENV_HANDLED" in *" $ENV_KEY "*) continue ;; esac
    append_plist_env "$ENV_KEY" "$(plist_env_get "$ENV_KEY")"
done

# ── Step 7 — Write the LaunchAgent plist ─────────────────────────────────────
mkdir -p "$HOME/Library/LaunchAgents"
BINARY_PATH="$DEST/$BINARY_INSIDE_APP"
BINARY_PATH_XML="$(xml_escape "$BINARY_PATH")"
LOG_DIR_XML="$(xml_escape "$LOG_DIR")"
PLIST_STAGE="$(mktemp "$HOME/Library/LaunchAgents/.${PLIST_LABEL}.new.XXXXXX")"

cat > "$PLIST_STAGE" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
    "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>${PLIST_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>${BINARY_PATH_XML}</string>
        <string>serve</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <!-- Cap the relaunch rate: if startup fails (device not ready, port in use)
         launchd would otherwise relaunch instantly, pegging launchservicesd at
         100% CPU and ballooning the err log (issue #28). The daemon also backs
         off ~30s before exiting unattended; this bounds it at the launchd layer. -->
    <key>ThrottleInterval</key>
    <integer>10</integer>
    <key>StandardOutPath</key>
    <string>${LOG_DIR_XML}/iphone-use.log</string>
    <key>StandardErrorPath</key>
    <string>${LOG_DIR_XML}/iphone-use.err</string>
    <key>ProcessType</key>
    <string>Interactive</string>
    <key>LimitLoadToSessionType</key>
    <string>Aqua</string>
    <key>EnvironmentVariables</key>
    <dict>
${PLIST_ENV_BLOCK}    </dict>
</dict>
</plist>
PLIST

if ! plutil -lint "$PLIST_STAGE" >/dev/null 2>&1; then
    die "Generated LaunchAgent plist is invalid; the previous configuration was left untouched."
fi
[ -x "$BINARY_PATH" ] \
    || die "Installed app is missing its executable: $BINARY_PATH"

# The plist embeds the password in plaintext — lock it to the user only.
chmod 600 "$PLIST_STAGE"
if [ -f "$PLIST_DST" ]; then
    PLIST_HAD_EXISTING=1
    PLIST_BACKUP="$(mktemp "$HOME/Library/LaunchAgents/.${PLIST_LABEL}.backup.XXXXXX")"
    rm -f "$PLIST_BACKUP"
    mv "$PLIST_DST" "$PLIST_BACKUP"
fi
PLIST_REPLACED=1
mv "$PLIST_STAGE" "$PLIST_DST"
PLIST_STAGE=""

ok "LaunchAgent plist written: $PLIST_DST"

# Settle the runner supervisor's enabled state before committing the artifact
# backups, so a failure here restores the previous install.
if [ "$PRODUCT_RUNNER_SUPERVISOR_OWNED" = "1" ] \
    && [ "$IPU_RUNNER_MANAGED" = "true" ]; then
    if [ "$PREINSTALL_RUNNER_DISABLED" = "1" ]; then
        # A disabled supervisor in Direct mode is a released phone, parked on
        # purpose. Enabling it here made the next login start the runner, and
        # iOS then asked for the passcode on a phone nobody had asked for. The
        # daemon enables it again on the next agent request.
        ok "Device runner supervisor stays parked; the daemon starts it on the next agent request"
    else
        if [ "$PREINSTALL_RUNNER_DISABLED" = "1" ]; then
            IPU_RUNNER_RUNTIME_TOUCHED=1
        fi
        launchctl enable "gui/$UID_NUM/$IPU_RUNNER_PLIST_LABEL" 2>/dev/null \
            || die "Could not re-enable the device runner supervisor"
        ok "Device runner supervisor enabled"
    fi
fi

# ── Step 8 — Start or restart the LaunchAgent (no sudo; gui/$UID) ─────────────
# The daemon intentionally starts while runner is down: its HTTP/UI control plane
# explains the missing prerequisite and offers recovery. Keep the product
# reachable instead of turning setup state into a connection-refused page.
DAEMON_SHOULD_START=1
if [ "$PLIST_HAD_EXISTING" = 1 ] && [ "$PREINSTALL_DAEMON_LOADED" = 0 ]; then
    DAEMON_SHOULD_START=0
fi
IPU_RUNNER_READY=0
if command -v curl >/dev/null 2>&1 \
    && curl -fsS --noproxy '*' -m 4 "${IPU_RUNNER_URL%/}/status" >/dev/null 2>&1; then
    IPU_RUNNER_READY=1
    ok "Existing device runner endpoint verified; the direct daemon can start now"
    if [ "$RUNNER_SRC_CHANGED" = "1" ] && [ "$RUNNER_SRC_HAD_EXISTING" = "1" ]; then
        # The reachable runner predates this install: reusing it is fine for
        # now, but its fixes are not on the phone until it is rebuilt.
        warn "The device runner on the phone was built from the previous runner sources."
        warn "Run 'iphone-use setup' to rebuild it now (it is also rebuilt the next time the runner restarts)."
    fi
elif launchctl print "gui/$UID_NUM/$IPU_RUNNER_PLIST_LABEL" >/dev/null 2>&1; then
    info "Existing device runner supervisor found; it can recover the device layer."
else
    info "Direct control plane will start offline; run setup-runner.sh to connect the device layer."
fi

info "Updating LaunchAgent (gui/$UID_NUM) ..."

# Evict any PRIOR-label daemon first. Before v0.2.0 the label/app/bundle-id were
# work.pwtk.iphone-remote / iPhoneRemote.app. A label change means the OLD
# LaunchAgent is NOT superseded by ours — it keeps respawning and squats the
# port, so the new daemon can't bind and the two race (flaky, served the wrong
# build). Boot out the exact launchd-owned label and disable its plist. Do not
# use a global process-name kill: it cannot prove UID, launchd ownership, or
# process start identity and could terminate an unrelated/custom executable.
#
# Moving the old plist is itself transactional. Preserve a pre-existing
# `.disabled` copy and keep both recovery sources until the new job is proven
# loaded; cleanup then puts every file and launchd state back exactly.
if [ -e "$OLD_PLIST_DISABLED" ] && [ ! -f "$OLD_PLIST_DISABLED" ]; then
    die "Legacy disabled-plist path is not a regular file: $OLD_PLIST_DISABLED"
fi
if [ -f "$OLD_PLIST" ]; then
    OLD_PLIST_REPLACED=1
    if [ -f "$OLD_PLIST_DISABLED" ]; then
        OLD_DISABLED_HAD_EXISTING=1
        OLD_DISABLED_BACKUP="$(mktemp "$HOME/Library/LaunchAgents/.${OLD_PLIST_LABEL}.disabled.backup.XXXXXX")"
        rm -f "$OLD_DISABLED_BACKUP"
        mv "$OLD_PLIST_DISABLED" "$OLD_DISABLED_BACKUP" \
            || die "Could not stage the existing disabled legacy plist."
    fi
    OLD_PLIST_STAGED="$(mktemp "$HOME/Library/LaunchAgents/.${OLD_PLIST_LABEL}.active.XXXXXX")"
    rm -f "$OLD_PLIST_STAGED"
    mv "$OLD_PLIST" "$OLD_PLIST_STAGED" \
        || die "Could not stage the active legacy LaunchAgent plist."
    mv "$OLD_PLIST_STAGED" "$OLD_PLIST_DISABLED" \
        || die "Could not disable the legacy LaunchAgent plist."
    OLD_PLIST_STAGED=""
fi

# A first formal install can be launched while the same product is already
# running manually from a checkout. launchctl cannot see or evict that process,
# so the new KeepAlive job otherwise crash-loops on the occupied port and the
# transaction rolls back with an opaque health-check failure. The installed
# binary's `stop` command validates the private pid record, uid, process start
# time, executable, and argv before signaling; it refuses legacy/unsafe records.
#
# Run this only when neither product LaunchAgent was loaded before the install:
# launchd-owned jobs are evicted below and must not be raced by a manual signal.
if [ "$PREINSTALL_DAEMON_LOADED" = "0" ] \
    && [ "$PREINSTALL_OLD_DAEMON_LOADED" = "0" ]; then
    MANUAL_STOP_RESULT=""
    if ! MANUAL_STOP_RESULT="$("$BINARY_PATH" stop 2>&1)"; then
        die "A non-launchd daemon may be occupying the product runtime, but its identity could not be verified safely: $MANUAL_STOP_RESULT"
    fi
    case "$MANUAL_STOP_RESULT" in
        *"sent SIGTERM to verified pid"*)
            PREINSTALL_MANUAL_DAEMON_STOPPED=1
            ok "Verified manual daemon stopped for LaunchAgent takeover"
            ;;
    esac
fi

DAEMON_RUNTIME_TOUCHED=1
if launchctl print "gui/$UID_NUM/$OLD_PLIST_LABEL" >/dev/null 2>&1; then
    warn "Evicting old daemon: $OLD_PLIST_LABEL (configuration already migrated)"
    launchctl bootout "gui/$UID_NUM/$OLD_PLIST_LABEL" 2>/dev/null || true
fi

# Unload OUR label if already running (idempotent). `bootout` is ASYNCHRONOUS —
# it returns before the service is fully torn down, so a bootstrap fired right
# after races the teardown and fails "Bootstrap failed: 5: Input/output error"
# (the exact failure an upgrade hit). Wait for the label to actually disappear.
launchctl bootout "gui/$UID_NUM/$PLIST_LABEL" 2>/dev/null || true
for _ in 1 2 3 4 5 6 7 8 9 10; do
    launchctl print "gui/$UID_NUM/$PLIST_LABEL" >/dev/null 2>&1 || break
    sleep 0.5
done

# Preserve a stopped/disabled existing daemon, while starting a new install.
if [ "$DAEMON_SHOULD_START" = 0 ] && [ "$PREINSTALL_DAEMON_DISABLED" = 1 ]; then
    launchctl disable "gui/$UID_NUM/$PLIST_LABEL" \
        || die "Could not preserve the disabled daemon state."
elif launchctl enable "gui/$UID_NUM/$PLIST_LABEL" 2>/dev/null; then
    ok "LaunchAgent enabled (persists across reboots)"
else
    die "Could not enable the new LaunchAgent; the previous install and daemon state were restored."
fi

DAEMON_LOADED=0
if [ "$DAEMON_SHOULD_START" = "1" ]; then
    # Bootstrap from the new plist; retry once if it still raced the teardown.
    if ! launchctl bootstrap "gui/$UID_NUM" "$PLIST_DST" 2>/dev/null; then
        sleep 1
        launchctl bootout "gui/$UID_NUM/$PLIST_LABEL" 2>/dev/null || true
        sleep 1
        if ! launchctl bootstrap "gui/$UID_NUM" "$PLIST_DST" 2>/dev/null; then
            die "Could not bootstrap the new LaunchAgent after retry; the previous install and daemon state were restored."
        else
            DAEMON_LOADED=1
            ok "LaunchAgent bootstrapped (after retry)"
        fi
    else
        DAEMON_LOADED=1
        ok "LaunchAgent bootstrapped"
    fi

    if [ "$DAEMON_LOADED" = "1" ]; then
        # RunAtLoad already started the job; a `kickstart -k` here killed that
        # fresh daemon mid-startup and restarted the readiness clock.
        if launchctl print "gui/$UID_NUM/$PLIST_LABEL" >/dev/null 2>&1; then
            ok "LaunchAgent job is loaded"
        else
            DAEMON_LOADED=0
            die "The new LaunchAgent did not remain loaded; the previous install and daemon state were restored."
        fi
    fi
fi
DAEMON_HTTP_READY=0
DAEMON_PRODUCT_READY=0
if [ "$DAEMON_SHOULD_START" = 1 ]; then
[ "$DAEMON_LOADED" = "1" ] \
    || die "The new LaunchAgent was not loaded; the previous install and daemon state were restored."

# A loaded KeepAlive job can still be crash-looping or unable to bind its port.
# The browser control plane is designed to work while runner is offline, so
# require that local HTTP endpoint before discarding the previous install.
DAEMON_PROBE_HOST="$(daemon_probe_host "$HOST")"
DAEMON_PROBE_URL="http://${DAEMON_PROBE_HOST}:${PORT}/"
DAEMON_HTTP_READY=0
DAEMON_PID=""
if command -v curl >/dev/null 2>&1; then
    # ~20 s, like the named-instance path: a cold first start (Gatekeeper,
    # TCC, a slow disk) can take well over 5 s to bind and answer.
    for _ in $(seq 1 40); do
        if probe_daemon_control_plane; then
            DAEMON_HTTP_READY=1
            break
        fi
        sleep 0.5
    done
fi
if [ "$DAEMON_HTTP_READY" != "1" ]; then
    die "The new daemon did not prove a stable owned PID, listener, and HTTP response at $DAEMON_PROBE_URL; the previous install and daemon state were restored. Inspect $LOG_DIR."
fi
ok "Daemon identity, listener, and HTTP control plane verified (pid $DAEMON_PID): $DAEMON_PROBE_URL"

# A newly-started daemon begins with a conservative cached runner health
# value and refreshes it in the background. If the installer already proved the
# runner endpoint itself, do not report a ready device layer while the product API
# still says `drivable:false` (the same cold-cache boundary setup-runner.sh gates).
DAEMON_PRODUCT_READY=0
if [ "$IPU_RUNNER_READY" = "1" ] \
    && [ "$DAEMON_HTTP_READY" = "1" ]; then
    DAEMON_AGENT_SECRET="$(plist_env_get IPHONE_USE_AGENT_TOKEN)"
    [ -n "$DAEMON_AGENT_SECRET" ] || DAEMON_AGENT_SECRET="$PASSWORD"
    DAEMON_STATUS_TRIES=0
    while [ "$DAEMON_STATUS_TRIES" -lt 30 ]; do
        DAEMON_STATUS_TRIES=$((DAEMON_STATUS_TRIES + 1))
        if [ -n "$DAEMON_AGENT_SECRET" ]; then
            DAEMON_STATUS="$(curl_auth_config "$DAEMON_AGENT_SECRET" | curl -sS --noproxy '*' -m 2 -K - \
                "${DAEMON_PROBE_URL%/}/agent/status" 2>/dev/null || true)"
        else
            DAEMON_STATUS="$(curl -sS --noproxy '*' -m 2 \
                "${DAEMON_PROBE_URL%/}/agent/status" 2>/dev/null || true)"
        fi
        if printf '%s' "$DAEMON_STATUS" \
            | grep -Eq '"drivable"[[:space:]]*:[[:space:]]*true'; then
            DAEMON_PRODUCT_READY=1
            break
        fi
        sleep 0.5
    done
    DAEMON_STATUS=""
    DAEMON_AGENT_SECRET=""
    [ "$DAEMON_PRODUCT_READY" = "1" ] \
        || die "The device runner answered before install, but the restarted daemon did not report drivable=true within 15s; the previous install and daemon state were restored. Inspect $LOG_DIR."
    ok "Daemon product status verified: drivable=true"
fi
if [ "$PREINSTALL_DAEMON_DISABLED" = 1 ]; then
    launchctl disable "gui/$UID_NUM/$PLIST_LABEL" \
        || die "Could not preserve the disabled daemon state."
fi
else
    ok "Existing daemon remains unloaded; its original enabled state is preserved"
fi

# Commit only after launchd accepts the new definition and the local HTTP
# control plane answers. runner may still be a first-run prerequisite, but a
# broken daemon bootstrap/control plane is an install failure and must never
# be reported as success.
shared_app_start_peers || die "A shared App consumer failed readiness verification."
INSTALL_COMMIT_SIGNAL_PENDING=0
trap 'INSTALL_COMMIT_SIGNAL_PENDING=1' HUP INT TERM
_verify_skill_before_daemon_commit
if _commit_daemon_transaction; then
    :
else
    commit_status=$?
    exit "$commit_status"
fi
[ -z "$APP_BACKUP" ] || rm -rf "$APP_BACKUP" 2>/dev/null || true
APP_BACKUP=""
[ -z "$PLIST_BACKUP" ] || rm -f "$PLIST_BACKUP" 2>/dev/null || true
PLIST_BACKUP=""
[ -z "$SETUP_RUNNER_BACKUP" ] || rm -f "$SETUP_RUNNER_BACKUP" 2>/dev/null || true
SETUP_RUNNER_BACKUP=""
[ -z "$UNINSTALL_BACKUP" ] || rm -f "$UNINSTALL_BACKUP" 2>/dev/null || true
UNINSTALL_BACKUP=""
_finish_runner_sources
[ -z "$OLD_DISABLED_BACKUP" ] || rm -f "$OLD_DISABLED_BACKUP" 2>/dev/null || true
OLD_DISABLED_BACKUP=""
# After the commit, so a rolled-back install keeps the previous release's
# supervisor exactly as it was.
retire_pre_rename_runner "$HOME/.iphone-use" "${PLIST_LABEL}.wda" "$IPU_RUNNER_PLIST_LABEL" \
    || warn "The pre-rename runner supervisor was not fully migrated; rerun install.sh."

# ── Step 8b — Command-line entrypoint (`iphone-use upgrade`) ──────────────────
echo ""
install_cli_link "$DEST/$BINARY_INSIDE_APP"

# ── Step 9 — First-run work ────────────────────────────────────────────────────
echo ""
printf '%b━━━ Device layer (iphone-use device runner) ━━━%b\n' "$BOLD" "$RESET"
echo ""
if [ "$IPU_RUNNER_MANAGED" = "true" ]; then
    printf "  What the iPhone needs (once):\n"
    printf "    • Xcode installed and signed in to an Apple ID (Xcode → Settings → Accounts; a free one works).\n"
    printf "    • Developer Mode on (iPhone Settings → Privacy & Security → Developer Mode).\n"
    printf "    • Plugged in with a cable, unlocked, and this Mac trusted.\n"
    printf "  %biphone-use doctor%b says what is missing; %biphone-use setup%b does the rest.\n" "$BOLD" "$RESET" "$BOLD" "$RESET"
    [ -x "$SETUP_RUNNER_DST" ] \
        || warn "The setup script disappeared after commit; rerun install.sh to restore $SETUP_RUNNER_DST."
else
    info "Using an externally managed device runner endpoint:"
    printf "    control: %s\n" "$IPU_RUNNER_URL"
    printf "    video  : %s\n" "$IPU_RUNNER_MJPEG_URL"
    printf "  The installer will not start, stop, or rewrite that service.\n"
fi
echo ""
if [ "$IPU_RUNNER_READY" = "1" ] && [ "$RUNNER_SRC_CHANGED" = "1" ] && [ "$RUNNER_SRC_HAD_EXISTING" = "1" ]; then
    warn "The device runner was reachable, but it is the previous build; run 'iphone-use setup' to rebuild it from the new sources."
elif [ "$IPU_RUNNER_READY" = "1" ]; then
    ok "The device runner was already reachable during this install."
elif [ "$IPU_RUNNER_MANAGED" = "false" ]; then
    warn "The external device runner endpoint was not reachable; verify it independently."
else
    warn "The phone is not reported ready yet; completion is intentionally deferred to setup-runner.sh."
fi
printf "\n"
printf '%bNOTE (headless):%b LaunchAgents run only after a desktop login (Aqua session).\n' "$YELLOW" "$RESET"

# ── Step 9b — Companion agent skill ──────────────────────────────────────────
echo ""
printf '%b━━━ Agent skill ━━━%b\n' "$BOLD" "$RESET"
if [ "$SKILL_SYNCED" = "1" ]; then
    if [ "$SKILL_SYNC_KIND" = "bootstrap" ]; then
        ok "Release-matched agent skill was verified by the pinned bootstrap."
    else
        ok "Daemon and agent skill were installed from the same source: $SKILL_SYNC_REF ($SKILL_SYNC_COMMIT)"
        info "Verified skill SHA-256: $SKILL_SYNC_SHA256"
    fi
else
    warn "Agent skill synchronization was explicitly skipped."
    warn "Existing skill compatibility is unknown; rerun without IPHONE_USE_SKIP_SKILL=1 to synchronize it."
fi

echo ""
printf '%b━━━ Agents ━━━%b\n' "$BOLD" "$RESET"
register_claude_mcp "$DEST/$MCP_BINARY_INSIDE_APP" "iphone-use"
register_codex_mcp "$DEST/$MCP_BINARY_INSIDE_APP" "iphone-use"
register_desktop_mcp "$DEST/$MCP_BINARY_INSIDE_APP" "iphone-use"
info "Other MCP clients: command $DEST/$MCP_BINARY_INSIDE_APP (no env needed on this Mac)."

echo ""
printf '%b━━━ Upgrade ━━━%b\n' "$BOLD" "$RESET"
info "Check: iphone-use upgrade --check    Upgrade: iphone-use upgrade"
setup_auto_update

# ── Step 10 — Print current status ───────────────────────────────────────────
if command -v curl >/dev/null 2>&1 \
    && curl -fsS --noproxy '*' -m 4 "${IPU_RUNNER_URL%/}/status" >/dev/null 2>&1; then
    IPU_RUNNER_READY=1
fi

echo ""
printf '%b━━━ Current LaunchAgent status ━━━%b\n' "$BOLD" "$RESET"
if launchctl print "gui/$UID_NUM/$PLIST_LABEL" >/dev/null 2>&1; then
    ok "Daemon job loaded: gui/$UID_NUM/$PLIST_LABEL"
else
    info "Daemon job is staged but not loaded."
fi
if [ "$IPU_RUNNER_MANAGED" = "false" ]; then
    info "The device runner endpoint is externally managed; no local supervisor status is asserted."
elif launchctl print "gui/$UID_NUM/$IPU_RUNNER_PLIST_LABEL" >/dev/null 2>&1; then
    ok "Device runner supervisor loaded: gui/$UID_NUM/$IPU_RUNNER_PLIST_LABEL"
else
    info "Device runner supervisor is parked or not set up yet (it starts on the next agent request)."
fi

echo ""
printf '%b━━━ Quick reference ━━━%b\n' "$BOLD" "$RESET"
printf "  Ready?    : iphone-use status         Fix: iphone-use doctor\n"
printf "  Set up    : iphone-use setup          Try: iphone-use try\n"
printf "  Control   : http://%s:%s/phone\n" "$LAN_IP" "$PORT"
printf "  Sign in   : iphone-use login          (one-time link + QR code for the iPhone)\n"
printf "  Password  : IPHONE_USE_PASSWORD in %s\n" "$PLIST_DST"
printf "  Restart   : launchctl kickstart -k gui/%s/%s\n" "$UID_NUM" "$PLIST_LABEL"
printf "  Uninstall : %s\n" "$UNINSTALL_DST"
printf "  Logs      : %s/iphone-use.log, %s/.iphone-use/runner-agent.log\n" "$LOG_DIR" "$HOME"
echo ""
if [ "$DAEMON_HTTP_READY" = "1" ] \
    && [ "$IPU_RUNNER_READY" = "1" ] \
    && [ "$DAEMON_PRODUCT_READY" = "1" ]; then
    ok "Installed; the daemon and the device runner are up, and the iPhone is drivable."
else
    if [ "$DAEMON_HTTP_READY" = 1 ]; then
        ok "Installed; daemon HTTP control plane verified."
    else
        ok "Installed; existing daemon remains unloaded."
    fi
    if [ "$IPU_RUNNER_MANAGED" = "true" ]; then
        info "The device runner is parked or not set up yet."
    fi
fi

# ── Step 11 — First run ──────────────────────────────────────────────────────
# Only a first install, in a terminal: upgrades must not relaunch a parked
# runner on someone's phone (each launch can ask for the passcode) or open
# browser windows from the auto-update job.
if [ "$PLIST_HAD_EXISTING" = "0" ] && first_run_interactive; then
    if [ "$IPU_RUNNER_MANAGED" = "true" ] && [ "$IPU_RUNNER_READY" != "1" ]; then
        first_run_setup "$DEST/$BINARY_INSIDE_APP" ""
    fi
    [ "$DAEMON_HTTP_READY" != "1" ] || first_run_login "$DEST/$BINARY_INSIDE_APP"
fi

# ── Step 12 — Simulator (opt-in) ─────────────────────────────────────────────
if [ -n "${IPHONE_USE_SETUP_SIMULATOR:-}" ]; then
    simulator_setup "$DEST/$BINARY_INSIDE_APP" "$DEST/$MCP_BINARY_INSIDE_APP" || exit 1
fi
}
