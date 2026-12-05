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
    package_status=$(dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null || true)
    case "$package_status" in
        ''|not-installed) ;;
        *) printf 'Unexpected package state: %s (%s)\n' "$1" "$package_status" >&2; exit 1 ;;
    esac
}

require_installed() {
    test "$(dpkg-query -W -f='${Status} ${Version}' "$1")" = "install ok installed $2"
}

worker=/usr/libexec/volparossa-dns-worker
require_installed_core() {
    require_installed volparossa "$1"
    if [ "$2" = split ]; then
        require_installed volparossa-private-dns-worker "$1"
    else
        require_absent volparossa-private-dns-worker
        test "$(dpkg-query -S "$worker")" = "volparossa: $worker"
        test -x "$worker"
    fi
}

core_layout() {
    if [ -f "$1/private-dns-worker.deb" ]; then
        printf '%s\n' split
    else
        printf '%s\n' integrated
        test "$(dpkg-deb -f "$1/core.deb" Provides | tr ',' '\n' | sed 's/^ *//' \
            | grep -Fx 'volparossa-core-dns (= 1)')" = 'volparossa-core-dns (= 1)'
    fi
}

remove_bundle_core() {
    if [ -f "$1/private-dns-worker.deb" ]; then rm -- "$1/private-dns-worker.deb"; fi
    rm -- "$1/core.deb"
}

configure_mail_owner_install() {
    if ! id mail-owner >/dev/null 2>&1; then useradd -m mail-owner; fi
    apt-get --yes --no-install-recommends install sudo >/dev/null
    chmod 0755 "$work"
    sudo_bundle=${1:-$bundle}
    printf 'mail-owner ALL=(root) NOPASSWD: %s *\n' "$sudo_bundle/volparossa-app-install" \
        >/etc/sudoers.d/volparossa-mail-proof
    chmod 0440 /etc/sudoers.d/volparossa-mail-proof
}

require_local_identity() {
    data=/home/mail-owner/.local/share/volparossa-mail
    set -- "$data"/.volparossa-mail-*/paired-core
    test "$#" -eq 1
    for path in "$1/identity.key" "$1/passphrase" "$1/core.json"; do
        test -s "$path"
        test "$(stat -Lc '%U:%a' "$path")" = mail-owner:600
    done
    printf '%s\n' "$1"
}

layout=$(core_layout "$bundle")
mail_owner_install=no
if [ "$first" = mail ] && dpkg --compare-versions "$first_version" ge 0.1.8-6; then
    mail_owner_install=yes
fi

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
    existing_layout=$(core_layout "$previous")
    dpkg --compare-versions "$first_version" gt "$old_version"
    test "$old_version" = 0.1.8-6
    test "$existing_core_version" = 0.1.0-3
    apt-get -o Acquire::Retries=3 update
    configure_mail_owner_install "$previous"
    printf 'y\n' | runuser -u mail-owner -- "$previous/install" --install
    require_installed volparossa-mail "$old_version"
    require_installed_core "$existing_core_version" "$existing_layout"
    require_disabled_core_services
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
    installed_identity=$(require_local_identity)
    printf '\n# Local operator setting retained during the participant update.\n' >> /etc/volparossa/config.yaml
    sha256sum /etc/volparossa/config.yaml "$profile/prefs.js" "$owner_state/enrollment.json" \
        "$owner_state/config/volparossa/mail/address-book.json" "$owner_state/core-test/identity.key" \
        "$installed_identity/identity.key" "$installed_identity/passphrase" "$installed_identity/core.json" \
        >"$work/before.sha256"

    stage=upgrade-installed-mail
    "$bundle/install" --upgrade >"$work/preview"
    grep '^Inst volparossa-mail ' "$work/preview"
    grep '^Inst volparossa ' "$work/preview"
    test "$(grep -c '^Inst ' "$work/preview")" -eq 2
    require_installed volparossa-mail "$old_version"
    require_installed_core "$existing_core_version" "$existing_layout"
    if [ "$mail_owner_install" = yes ]; then
        configure_mail_owner_install
        printf 'y\n' | runuser -u mail-owner -- "$bundle/install" --upgrade --install
        require_local_identity >/dev/null
    else
        printf 'y\n' | "$bundle/install" --upgrade --install
    fi
    require_installed volparossa-mail "$first_version"
    require_installed_core "$core_version" "$layout"
    participant_unit=/usr/lib/systemd/user/volparossa-participant@.service
    test "$(dpkg-query -S "$participant_unit")" = "volparossa: $participant_unit"
    test "$(cat "$installed_identity/discovery-start-pending")" = 1
    require_disabled_core_services
    runuser -u mail-owner -- volparossa-mail --prepare-only
    test "$profile_inode" = "$(stat -Lc '%d:%i' "$profile")"
    sha256sum --check --strict "$work/before.sha256"
    runuser -u mail-owner -- volparossa-mail --paired contacts list | grep -F '"address": "previous@example.test"'
    "$bundle/install" --upgrade --install
    printf 'PASS: upgraded Mail %s to %s and Core %s to %s while preserving user data and operator settings.\n' \
        "$old_version" "$first_version" "$existing_core_version" "$core_version"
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
for package in volparossa "volparossa-$first"; do
    grep "^Inst $package " "$work/preview"
    require_absent "$package"
done
if [ "$layout" = split ]; then
    grep '^Inst volparossa-private-dns-worker ' "$work/preview"
else
    if grep '^Inst volparossa-private-dns-worker ' "$work/preview"; then exit 1; fi
fi
require_absent volparossa-private-dns-worker

stage=install
if [ "$mail_owner_install" = yes ]; then
    configure_mail_owner_install
    printf 'y\n' | runuser -u mail-owner -- "$bundle/install" --install
    local_core=$(require_local_identity)
    sha256sum "$local_core/identity.key" "$local_core/passphrase" "$local_core/core.json" >"$work/owner.sha256"
else
    printf 'y\n' | "$bundle/install" --install
fi
require_installed_core "$core_version" "$layout"
require_installed "volparossa-$first" "$first_version"
require_disabled_core_services

stage=reuse
sha256sum /usr/bin/volparossa /usr/bin/volparossa-agent >"$work/core.sha256"
remove_bundle_core "$bundle"
"$bundle/volparossa-app-install" --check-core | grep -F '"state":"compatible"'
if [ "$mail_owner_install" = yes ]; then
    runuser -u mail-owner -- "$bundle/install" --install
    sha256sum --check --strict "$work/owner.sha256"
    printf '%s\n' 'PASS: the Mail installer prepared the owner profile and private Core identity and retained them on retry.'
else
    "$bundle/install" --install
fi
sha256sum --check --strict "$work/core.sha256"
require_installed_core "$core_version" "$layout"
require_installed "volparossa-$first" "$first_version"
printf 'PASS: %s %s installed Core %s, refused a modified manifest and reused the installed Core.\n' \
    "$first" "$first_version" "$core_version"

if [ -n "$second" ]; then
    stage='second-application'
    next=$(extract_candidate "$second")
    second_version=$(dpkg-deb --field "$next/app.deb" Version)
    sha256sum "/usr/bin/volparossa-$first" >"$work/first-app.sha256"
    remove_bundle_core "$next"
    require_absent "volparossa-$second"
    "$next/install" >"$work/second-preview"
    grep "^Inst volparossa-$second " "$work/second-preview"
    if grep -E "^Inst (volparossa|volparossa-private-dns-worker|volparossa-$first) " "$work/second-preview"; then
        exit 1
    fi
    printf 'y\n' | "$next/install" --install
    require_installed "volparossa-$second" "$second_version"
    require_installed_core "$core_version" "$layout"
    sha256sum --check --strict "$work/core.sha256" "$work/first-app.sha256"
    require_disabled_core_services
fi

stage=mail-owner-core-status
if ! id mail-owner >/dev/null 2>&1; then useradd -m mail-owner; fi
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
if [ "$mail_owner_install" = yes ]; then
    test -d "$profile"
else
    test ! -e "$profile"
fi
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
    require_installed_core "$core_version" "$layout"
    sha256sum --check --strict "$work/core.sha256" "$work/first-app.sha256"
    printf 'PASS: installed and removed %s %s after %s %s using the same installed Core %s.\n' \
        "$second" "$second_version" "$first" "$first_version" "$core_version"
fi
