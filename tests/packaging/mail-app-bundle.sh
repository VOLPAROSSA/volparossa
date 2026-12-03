#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
export LC_ALL=C
test "${1:-}" = --disposable-container
case "$#:${2:-}" in
    1:) first=mail; second= ;;
    2:--with-cloud) first=mail; second=cloud ;;
    2:--cloud-first) first=cloud; second=mail ;;
    *) exit 64 ;;
esac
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
        printf '%s-first bundle proof failed during %s\n' "$first" "$stage" >&2
    fi
    rm -rf -- "$work"
    exit "$result"
}
trap cleanup EXIT
extract_candidate() {
    archive=volparossa-$1-debian13-amd64.tar.gz
    (cd /candidate && sha256sum --check --strict "$archive.sha256") >&2
    mkdir "$work/$1"
    tar -xzf "/candidate/$archive" -C "$work/$1"
    candidate=$work/$1/installer
    test "$(dpkg-deb --field "$candidate/app.deb" Package)" = "volparossa-$1"
    printf '%s\n' "$candidate"
}

bundle=$(extract_candidate "$first")
core_version=$(dpkg-deb --field "$bundle/core.deb" Version)
first_version=$(dpkg-deb --field "$bundle/app.deb" Version)

require_absent() {
    if dpkg-query -W "$1" >/dev/null 2>&1; then
        printf 'Unexpected package: %s\n' "$1" >&2
        exit 1
    fi
}

require_installed() {
    test "$(dpkg-query -W -f='${Status} ${Version}' "$1")" = "install ok installed $2"
}

require_disabled_core_services() {
    for unit in volparossa-agent.service volparossa-helper.service volparossa-mpquic.service; do
        state=$(systemctl --root=/ is-enabled "$unit" 2>/dev/null || true)
        test "$state" = disabled
    done
    test ! -e /run/volparossa/control/agent.sock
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
require_absent volparossa-cloud

stage=unmanaged-core
manual_core=/usr/local/bin/volparossa
test ! -e "$manual_core"
test ! -L "$manual_core"
dpkg-deb --fsys-tarfile "$bundle/core.deb" | tar -xOf - ./usr/bin/volparossa >"$work/manual-core"
test -s "$work/manual-core"
install -m 0755 "$work/manual-core" "$manual_core"
"$bundle/volparossa-app-install" --check-core >"$work/status"
grep -F '"state":"incompatible"' "$work/status"
grep -F '"reason":"unmanaged_core_installation"' "$work/status"
if "$bundle/install" --install >"$work/refusal" 2>&1; then exit 1; fi
grep -F "unmanaged Core or residual installation at $manual_core" "$work/refusal"
cmp "$work/manual-core" "$manual_core"
require_absent volparossa
require_absent volparossa-private-dns-worker
require_absent "volparossa-$first"
rm "$manual_core"
printf 'PASS: %s reported and preserved a manually installed Core executable.\n' "$first"

stage=apt-preview
apt-get -o Acquire::Retries=3 update
"$bundle/volparossa-app-install" --check-core | grep -F '"state":"missing"'
"$bundle/install" >"$work/preview"
for package in volparossa volparossa-private-dns-worker "volparossa-$first"; do
    grep "^Inst $package " "$work/preview"
    require_absent "$package"
done

stage=install
printf 'y\n' | "$bundle/install" --install
require_installed volparossa "$core_version"
require_installed volparossa-private-dns-worker "$core_version"
require_installed "volparossa-$first" "$first_version"
require_disabled_core_services

stage=reuse
sha256sum /usr/bin/volparossa /usr/bin/volparossa-agent >"$work/core.sha256"
rm "$bundle/core.deb" "$bundle/private-dns-worker.deb"
"$bundle/volparossa-app-install" --check-core | grep -F '"state":"compatible"'
"$bundle/install" --install
sha256sum --check --strict "$work/core.sha256"
require_installed volparossa "$core_version"
require_installed volparossa-private-dns-worker "$core_version"
require_installed "volparossa-$first" "$first_version"
printf 'PASS: %s %s installed Core %s, refused a modified manifest and reused the installed Core.\n' \
    "$first" "$first_version" "$core_version"

if [ -n "$second" ]; then
    stage='second-application'
    next=$(extract_candidate "$second")
    second_version=$(dpkg-deb --field "$next/app.deb" Version)
    sha256sum "/usr/bin/volparossa-$first" >"$work/first-app.sha256"
    rm "$next/core.deb" "$next/private-dns-worker.deb"
    require_absent "volparossa-$second"
    "$next/install" >"$work/second-preview"
    grep "^Inst volparossa-$second " "$work/second-preview"
    if grep -E "^Inst (volparossa|volparossa-private-dns-worker|volparossa-$first) " "$work/second-preview"; then
        exit 1
    fi
    printf 'y\n' | "$next/install" --install
    require_installed "volparossa-$second" "$second_version"
    require_installed volparossa "$core_version"
    require_installed volparossa-private-dns-worker "$core_version"
    sha256sum --check --strict "$work/core.sha256" "$work/first-app.sha256"
    require_disabled_core_services
fi

stage=mail-owner-core-status
useradd -m mail-owner
runuser -u mail-owner -- volparossa-mail --help
if [ -n "$second" ]; then
    runuser -u mail-owner -- volparossa-cloud --help
fi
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

stage=mail-owner-profile
profile=/home/mail-owner/.local/share/volparossa-mail/profile
owner_uid=$(id -u mail-owner)
install -d -m 0700 -o mail-owner -g mail-owner "/run/user/$owner_uid"
test ! -e "$profile"
test "$(dpkg-query -S /usr/share/applications/org.volparossa.Mail.desktop)" = \
    "volparossa-mail: /usr/share/applications/org.volparossa.Mail.desktop"
runuser -u mail-owner -- volparossa-mail --prepare-only
runuser -u mail-owner -- volparossa-mail --prepare-only
runuser -u mail-owner -- python3 - "$profile" <<'PY'
import json
import sys
from pathlib import Path

profile = Path(sys.argv[1])
assert profile.stat().st_mode & 0o777 == 0o700
state, = profile.parent.glob(".volparossa-mail-*")
enrollment = json.loads((state / "enrollment.json").read_text())
assert enrollment["profile"] == str(profile) and enrollment["phase"] == "prepared"
assert (enrollment["profile_device"], enrollment["profile_inode"]) == (profile.stat().st_dev, profile.stat().st_ino)
manifest = state / "home/.mozilla/native-messaging-hosts/org.volparossa.peer_mail.json"
host = json.loads(manifest.read_text())
assert host["path"] == "/usr/lib/volparossa-mail/app/integration/peer-mail/thunderbird-host.py"
assert host["allowed_extensions"] == ["volparossa-peer-draft@volparossa.local"]
PY
printf '%s\n' 'PASS: Mail prepared its default owner profile twice.'

if [ -n "$second" ]; then
    stage=remove-second-application
    apt-get --yes purge "volparossa-$second"
    require_absent "volparossa-$second"
    require_installed "volparossa-$first" "$first_version"
    require_installed volparossa "$core_version"
    require_installed volparossa-private-dns-worker "$core_version"
    sha256sum --check --strict "$work/core.sha256" "$work/first-app.sha256"
    printf 'PASS: installed and removed %s %s after %s %s using the same installed Core %s.\n' \
        "$second" "$second_version" "$first" "$first_version" "$core_version"
fi
