#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
export LC_ALL=C
umask 077

test "$#" -eq 5
test "$(id -u)" -eq 0
test "$(hostname)" = volparossa-alpha
test "$(systemd-detect-virt --vm)" = kvm
test "$(dpkg --print-architecture)" = amd64
grep -qx 'ID=debian' /etc/os-release
grep -qxE 'VERSION_ID=(13|"13")' /etc/os-release
output=$5
test ! -e "$output"
test ! -L "$output"

work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT

stage() {
    archive=$1
    expected=$2
    name=$3
    case $expected in ''|*[!0-9a-f]*) exit 64 ;; esac
    test "${#expected}" -eq 64
    test -f "$archive"
    test ! -L "$archive"
    test "$(stat -Lc '%s' "$archive")" -le 536870912
    install -m 0600 -- "$archive" "$work/$name.tar.gz"
    printf '%s  %s\n' "$expected" "$work/$name.tar.gz" | sha256sum --check --strict - >&2
    mkdir "$work/$name"
    tar -xzf "$work/$name.tar.gz" -C "$work/$name"
    test "$(dpkg-deb --field "$work/$name/installer/app.deb" Package)" = "volparossa-$name"
}

for package in volparossa volparossa-private-dns-worker volparossa-mail volparossa-cloud; do
    if dpkg-query -W "$package" >/dev/null 2>&1; then exit 65; fi
done
stage "$1" "$2" mail
stage "$3" "$4" cloud
printf 'y\n' | "$work/mail/installer/install" --install >&2
sha256sum /usr/bin/volparossa /usr/bin/volparossa-agent >"$work/core.sha256"
core=$(dpkg-query -W -f='${Version}' volparossa)
test "$(dpkg-query -W -f='${Status} ${Version}' volparossa-private-dns-worker)" = "install ok installed $core"
rm -- "$work/cloud/installer/core.deb" "$work/cloud/installer/private-dns-worker.deb"
printf 'y\n' | "$work/cloud/installer/install" --install >&2
sha256sum --check --strict "$work/core.sha256" >&2
test "$(dpkg-query -W -f='${Status} ${Version}' volparossa)" = "install ok installed $core"
test "$(dpkg-query -W -f='${Status} ${Version}' volparossa-private-dns-worker)" = "install ok installed $core"
for unit in volparossa-helper.service volparossa-agent.service volparossa-mpquic.service; do
    if systemctl is-active --quiet "$unit"; then exit 1; fi
    test "$(systemctl is-enabled "$unit" 2>/dev/null || true)" = disabled
done
test "$(dpkg-query -S /usr/bin/volparossa-agent)" = 'volparossa: /usr/bin/volparossa-agent'
test "$(dpkg-query -S /usr/bin/volparossa-cloud)" = 'volparossa-cloud: /usr/bin/volparossa-cloud'
mail=$(dpkg-query -W -f='${Version}' volparossa-mail)
cloud=$(dpkg-query -W -f='${Version}' volparossa-cloud)
test "$mail" = "$(dpkg-deb --field "$work/mail/installer/app.deb" Version)"
test "$cloud" = "$(dpkg-deb --field "$work/cloud/installer/app.deb" Version)"
jq -n --arg mail "$mail" --arg cloud "$cloud" --arg core "$core" \
    --arg mail_sha "$2" --arg cloud_sha "$4" \
    --arg agent "$(sha256sum </usr/bin/volparossa-agent | cut -d ' ' -f1)" '
    {schema_version:1,mail:$mail,cloud:$cloud,core:$core,mail_archive_sha256:$mail_sha,
     cloud_archive_sha256:$cloud_sha,agent_sha256:$agent,
     cloud_reused_core:true,production_units_stopped:true}
' >"$output"
