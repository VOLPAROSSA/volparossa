#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
export LC_ALL=C
test "${1:-}" = --disposable-container
test -f /.dockerenv
test "$(id -u)" -eq 0
test "$(dpkg --print-architecture)" = amd64
# shellcheck source=/dev/null
test "$(. /etc/os-release; printf '%s:%s' "$ID" "$VERSION_ID")" = debian:13

stage=extract
work=$(mktemp -d)
cleanup() {
    result=$?
    trap - EXIT
    if [ "$result" -ne 0 ]; then
        printf 'Mail bundle proof failed during %s\n' "$stage" >&2
    fi
    rm -rf -- "$work"
    exit "$result"
}
trap cleanup EXIT
(cd /candidate && sha256sum --check --strict volparossa-mail-debian13-amd64.tar.gz.sha256)
tar -xzf /candidate/volparossa-mail-debian13-amd64.tar.gz -C "$work"
bundle=$work/installer
core_version=$(dpkg-deb --field "$bundle/core.deb" Version)
mail_version=$(dpkg-deb --field "$bundle/app.deb" Version)
test "$(dpkg-deb --field "$bundle/app.deb" Package)" = volparossa-mail

require_absent() {
    if dpkg-query -W "$1" >/dev/null 2>&1; then
        printf 'Unexpected package: %s\n' "$1" >&2
        exit 1
    fi
}

require_installed() {
    test "$(dpkg-query -W -f='${Status} ${Version}' "$1")" = "install ok installed $2"
}

stage=modified-manifest
cp "$bundle/manifest.json" "$work/manifest.json"
printf ' ' >>"$bundle/manifest.json"
if "$bundle/install" --install >"$work/refusal" 2>&1; then exit 1; fi
grep -F 'manifest SHA-256 differs' "$work/refusal"
mv "$work/manifest.json" "$bundle/manifest.json"
require_absent volparossa
require_absent volparossa-private-dns-worker
require_absent volparossa-mail

stage=apt-preview
apt-get -o Acquire::Retries=3 update
"$bundle/volparossa-app-install" --check-core | grep -F '"state":"missing"'
"$bundle/install" >"$work/preview"
for package in volparossa volparossa-private-dns-worker volparossa-mail; do
    grep "^Inst $package " "$work/preview"
    require_absent "$package"
done

stage=install
printf 'y\n' | "$bundle/install" --install
require_installed volparossa "$core_version"
require_installed volparossa-private-dns-worker "$core_version"
require_installed volparossa-mail "$mail_version"
for unit in volparossa-agent.service volparossa-helper.service volparossa-mpquic.service; do
    state=$(systemctl --root=/ is-enabled "$unit" 2>/dev/null || true)
    test "$state" = disabled
done
test ! -e /run/volparossa/control/agent.sock

stage=reuse
sha256sum /usr/bin/volparossa /usr/bin/volparossa-agent >"$work/core.sha256"
rm "$bundle/core.deb" "$bundle/private-dns-worker.deb"
"$bundle/volparossa-app-install" --check-core | grep -F '"state":"compatible"'
"$bundle/install" --install
sha256sum --check --strict "$work/core.sha256"
require_installed volparossa "$core_version"
require_installed volparossa-private-dns-worker "$core_version"

stage=mail-owner-core-status
useradd -m mail-owner
runuser -u mail-owner -- volparossa-mail --help
status=0
runuser -u mail-owner -- python3 -I -B \
    /usr/lib/volparossa-mail/app/scripts/mail_core_setup.py status >"$work/mail-status.json" || status=$?
test "$status" -eq 1
python3 - "$work/mail-status.json" "$core_version" <<'PY'
import json
import sys
from pathlib import Path

report = json.loads(Path(sys.argv[1]).read_text())
assert report == {
    "state": "access_needed",
    "reason": "operator_session_access_needed",
    "package_version": sys.argv[2],
    "network_connected": False,
}, report
print(json.dumps(report, sort_keys=True))
PY
printf 'PASS: Mail %s installed Core %s, refused a modified manifest, reused Core and recognized the missing user grant.\n' \
    "$mail_version" "$core_version"
