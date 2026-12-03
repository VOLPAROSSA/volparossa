#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Non-mutating contract checks for package lifecycle entry points and maintainer scripts.
set -eu

export LC_ALL=C
repository=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd -P)
lifecycle=$repository/tests/packaging/debian13-package-lifecycle.sh
temporary=$(mktemp -d /tmp/volparossa-package-contract.XXXXXX)
case $temporary in /tmp/volparossa-package-contract.??????) ;; *) exit 69 ;; esac
cleanup() {
    status=$?
    trap - EXIT HUP INT TERM
    rm -rf --one-file-system -- "$temporary"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

version_tool=$repository/packaging/debian/version.sh
install -d "$temporary/source/packaging/debian"
printf '%s\n' '[package]' 'version = "9.9.9"' '[workspace.package]' \
    'version = "0.2.3"' '[workspace.dependencies]' >"$temporary/source/Cargo.toml"
printf '%s\n' 5 >"$temporary/source/packaging/debian/revision"
test "$(sh "$version_tool" "$temporary/source")" = 0.2.3-5
for rejected in 0 05 -5 '5/..' '5+replace'; do
    printf '%s\n' "$rejected" >"$temporary/source/packaging/debian/revision"
    if sh "$version_tool" "$temporary/source" >/dev/null 2>&1; then exit 1; fi
done

"$lifecycle" --preview >"$temporary/preview"
grep -F 'PREVIEW ONLY: no package, service, account, file or network state was changed.' \
    "$temporary/preview" >/dev/null
grep -F 'agent_control_socket=/run/volparossa/control/agent.sock' "$lifecycle" >/dev/null
[ "$(grep -Fc 'wait_agent_control_socket' "$lifecycle")" -eq 5 ]
[ "$(grep -Fc -- "--control-socket \"\$agent_control_socket\" status" "$lifecycle")" -eq 1 ]
grep -F '/usr/bin/timeout --signal=KILL 0.2s' "$lifecycle" >/dev/null
grep -F 'volparossa-agent control socket did not become ready' "$lifecycle" >/dev/null
grep -F 'journalctl --no-pager --output=short-iso-precise -n 500' "$lifecycle" >/dev/null
# Match the literal runtime variable rather than expanding it in this contract.
# shellcheck disable=SC2016
grep -F '>"$output_directory/service-journal.log" 2>&1 || true' "$lifecycle" >/dev/null

# Exercise the exact roles-off predicate with synthetic manager properties, not host services.
python3 - "$lifecycle" "$temporary" <<'PY'
from pathlib import Path
import os
import subprocess
import sys

source = Path(sys.argv[1]).read_text()
body = source.split("native_roles_off_idle() {", 1)[1].split("\n}", 1)[0]
socket_root = Path(sys.argv[2]) / "native"
socket_root.mkdir()
body = body.replace("/run/volparossa/native", str(socket_root))
script = "native_roles_off_idle() {" + body + "\n}\n" + '''
systemctl() {
    case $2 in
        --property=ActiveState) printf '%s\\n' "$active" ;;
        --property=Result) printf '%s\\n' "$result" ;;
        --property=MainPID) printf '%s\\n' "$pid" ;;
        --property=ExecMainCode) printf '%s\\n' "$code" ;;
        --property=ExecMainStatus) printf '%s\\n' "$status" ;;
        *) return 99 ;;
    esac
}
native_roles_off_idle
'''
valid = dict(active="inactive", result="success", pid="0", code="1", status="0")
def accepted(change):
    return subprocess.run(["sh", "-c", script], env={**os.environ, **valid, **change}, check=False).returncode == 0
assert accepted({})
for change in (dict(active="active"), dict(result="exit-code"), dict(pid="42"), dict(code="0"), dict(status="203")):
    assert not accepted(change), change
for name in ("mpquic.sock", "mpquic.sock.exit"):
    path = socket_root / name
    path.touch()
    assert not accepted({}), name
    path.unlink()
assert "for unit in $active_services; do wait_active" in source
assert 'native_mpquic_running: false, native_mpquic_roles_off_idle: true' in source
PY

mkdir "$temporary/bin"
log=$temporary/commands
for command in systemd-sysusers systemd-tmpfiles systemctl chown chmod; do
    shim=$temporary/bin/$command
    # shellcheck disable=SC2016
    printf '%s\n' '#!/bin/sh' 'printf "%s %s\\n" "${0##*/}" "$*" >>"$COMMAND_LOG"' \
        'exit 0' >"$shim"
    chmod 0755 "$shim"
done
export COMMAND_LOG="$log"
PATH=$temporary/bin:/usr/bin:/bin
export PATH

: >"$log"
"$repository/packaging/debian/postinst" configure
grep -Fx 'systemd-sysusers /usr/lib/sysusers.d/volparossa.conf' "$log" >/dev/null
grep -Fx 'systemd-tmpfiles --create /usr/lib/tmpfiles.d/volparossa.conf' "$log" >/dev/null
grep -Fx 'systemctl daemon-reload' "$log" >/dev/null
if grep -F 'try-restart' "$log" >/dev/null; then
    printf '%s\n' 'fresh installation unexpectedly restarted a service' >&2
    exit 1
fi

: >"$log"
"$repository/packaging/debian/postinst" configure 0.0.1
grep -Fx 'systemctl try-restart volparossa-helper.service volparossa-mpquic.service volparossa-agent.service' \
    "$log" >/dev/null

: >"$log"
"$repository/packaging/debian/prerm" upgrade 0.1.0
test ! -s "$log"

: >"$log"
"$repository/packaging/debian/prerm" remove
grep -Fx 'systemctl stop volparossa-agent.service volparossa-mpquic.service volparossa-helper.service' \
    "$log" >/dev/null
grep -Fx 'systemctl disable volparossa-agent.service volparossa-mpquic.service volparossa-helper.service' \
    "$log" >/dev/null

printf '%s\n' 'PASS: package lifecycle preview is non-mutating and maintainer actions are bounded.'
