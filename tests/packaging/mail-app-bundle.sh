#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
export LC_ALL=C
test "${1:-}" = --disposable-container
case "$#:${2:-}" in
    1:) first=mail; second= ;;
    2:--with-cloud) first=mail; second=cloud ;;
    2:--cloud-first) first=cloud; second=mail ;;
    2:--upgrade-mail) first=mail; second= ;;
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
    source_directory=${2:-/candidate}
    destination=$work/${3:-$1}
    (cd "$source_directory" && sha256sum --check --strict "$archive.sha256") >&2
    mkdir "$destination"
    tar -xzf "$source_directory/$archive" -C "$destination"
    candidate=$destination/installer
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

if [ "${2:-}" = --upgrade-mail ]; then
    stage=prepare-existing-mail
    previous=$(extract_candidate mail /previous mail-old)
    old_version=$(dpkg-deb --field "$previous/app.deb" Version)
    existing_core_version=$(dpkg-deb --field "$previous/core.deb" Version)
    dpkg --compare-versions "$first_version" gt "$old_version"
    apt-get -o Acquire::Retries=3 update
    printf 'y\n' | "$previous/install" --install
    require_installed volparossa-mail "$old_version"
    require_installed volparossa "$existing_core_version"
    require_installed volparossa-private-dns-worker "$existing_core_version"
    require_disabled_core_services
    useradd -m mail-owner
    owner_uid=$(id -u mail-owner)
    install -d -m 0700 -o mail-owner -g mail-owner "/run/user/$owner_uid"
    runuser -u mail-owner -- volparossa-mail --prepare-only
    profile=/home/mail-owner/.local/share/volparossa-mail/profile
    set -- "${profile%/*}/".volparossa-mail-*
    test "$#" -eq 1
    owner_state=$1
    profile_inode=$(stat -Lc '%d:%i' "$profile")
    runuser -u mail-owner -- python3 - "$profile" "$owner_state" <<'PY'
import json
import os
from pathlib import Path
import secrets
import sys

os.umask(0o077)
profile, state = map(Path, sys.argv[1:])
(profile / "prefs.js").write_text('user_pref("mail.shell.checkDefaultClient", false);\n')
book = state / "config/volparossa/mail"
book.mkdir(parents=True)
(book / "address-book.json").write_text(json.dumps({"address": "previous@example.test", "contacts": [], "version": 1}))
identity = state / "core-test"
identity.mkdir()
(identity / "passphrase").write_text(secrets.token_hex(32))
PY
    runuser -u mail-owner -- volparossa init --identity "$owner_state/core-test/identity.key" \
        --passphrase-file "$owner_state/core-test/passphrase" >/dev/null
    sha256sum /usr/bin/volparossa /usr/bin/volparossa-agent "$profile/prefs.js" "$owner_state/enrollment.json" \
        "$owner_state/config/volparossa/mail/address-book.json" "$owner_state/core-test/identity.key" >"$work/before.sha256"

    stage=upgrade-installed-mail
    rm "$bundle/core.deb" "$bundle/private-dns-worker.deb"
    "$bundle/install" --upgrade >"$work/preview"
    grep '^Inst volparossa-mail ' "$work/preview"
    test "$(grep -c '^Inst ' "$work/preview")" -eq 1
    require_installed volparossa-mail "$old_version"
    printf 'y\n' | "$bundle/install" --upgrade --install
    require_installed volparossa-mail "$first_version"
    require_installed volparossa "$existing_core_version"
    require_installed volparossa-private-dns-worker "$existing_core_version"
    require_disabled_core_services
    runuser -u mail-owner -- volparossa-mail --prepare-only
    test "$profile_inode" = "$(stat -Lc '%d:%i' "$profile")"
    sha256sum --check --strict "$work/before.sha256"
    runuser -u mail-owner -- volparossa-mail --paired contacts list | grep -F '"address": "previous@example.test"'
    "$bundle/install" --upgrade --install
    printf 'PASS: upgraded Mail %s to %s, preserving the enrolled profile, address book, identity and Core %s.\n' \
        "$old_version" "$first_version" "$existing_core_version"
    exit 0
fi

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
