#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
export LC_ALL=C
test "${1:-}" = --disposable-container
case "$#:${2:-}" in
    1:) with_cloud=no ;;
    2:--with-cloud) with_cloud=yes ;;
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
printf 'PASS: Mail %s installed and reused Core %s, refused a modified manifest and prepared its default owner profile.\n' \
    "$mail_version" "$core_version"

if [ "$with_cloud" = yes ]; then
    stage=second-application
    mkdir "$work/cloud"
    (cd /candidate && sha256sum --check --strict volparossa-cloud-debian13-amd64.tar.gz.sha256)
    tar -xzf /candidate/volparossa-cloud-debian13-amd64.tar.gz -C "$work/cloud"
    cloud=$work/cloud/installer
    cloud_version=$(dpkg-deb --field "$cloud/app.deb" Version)
    test "$(dpkg-deb --field "$cloud/app.deb" Package)" = volparossa-cloud
    sha256sum /usr/bin/volparossa-mail >"$work/mail.sha256"
    rm "$cloud/core.deb" "$cloud/private-dns-worker.deb"
    require_absent volparossa-cloud
    "$cloud/install" >"$work/cloud-preview"
    grep '^Inst volparossa-cloud ' "$work/cloud-preview"
    if grep -E '^Inst (volparossa|volparossa-private-dns-worker|volparossa-mail) ' "$work/cloud-preview"; then
        exit 1
    fi
    printf 'y\n' | "$cloud/install" --install
    require_installed volparossa-cloud "$cloud_version"
    runuser -u mail-owner -- volparossa-cloud --help
    apt-get --yes purge volparossa-cloud
    require_absent volparossa-cloud
    require_installed volparossa-mail "$mail_version"
    require_installed volparossa "$core_version"
    require_installed volparossa-private-dns-worker "$core_version"
    sha256sum --check --strict "$work/core.sha256" "$work/mail.sha256"
    printf 'PASS: installed and removed Cloud %s after Mail %s using the same installed Core %s.\n' \
        "$cloud_version" "$mail_version" "$core_version"
fi
