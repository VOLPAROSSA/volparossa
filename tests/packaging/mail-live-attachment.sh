#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
export LC_ALL=C
umask 077

test "$#" -eq 3
test "$(id -u)" -eq 0
test "$(hostname)" = volparossa-alpha
test "$(systemd-detect-virt --vm)" = kvm
test "$(dpkg --print-architecture)" = amd64
# shellcheck source=/dev/null
test "$(. /etc/os-release; printf '%s:%s' "$ID" "$VERSION_ID")" = debian:13
archive=$1
expected=$2
output=$3
case $archive:$output in /*:/*) ;; *) exit 64 ;; esac
case $expected in ''|*[!0-9a-f]*) exit 64 ;; esac
test "${#expected}" -eq 64
test ! -e "$output"
test ! -L "$output"
test -f "$archive"
test ! -L "$archive"
test "$(stat -Lc '%s' "$archive")" -le 536870912

work=$(mktemp -d)
owner=volparossa-mail-qa
home_directory=/home/$owner
owner_created=no
mail_may_be_installed=no
stage=preflight

cleanup() {
    result=$?
    trap - EXIT
    if [ "$result" -ne 0 ]; then
        printf 'Mail live attachment stopped during %s\n' "$stage" >&2
    fi
    if [ "$mail_may_be_installed" = yes ] && dpkg-query -W volparossa-mail >/dev/null 2>&1; then
        apt-get --yes purge volparossa-mail >/dev/null || result=1
    fi
    if [ "$owner_created" = yes ]; then
        userdel -r "$owner" || result=1
    fi
    rm -rf -- "$work"
    exit "$result"
}
trap cleanup EXIT
if getent passwd "$owner" >/dev/null || test -e "$home_directory" || test -L "$home_directory" \
    || dpkg-query -W volparossa-mail >/dev/null 2>&1; then
    exit 65
fi

install -m 0600 -- "$archive" "$work/mail.tar.gz"
printf '%s  %s\n' "$expected" "$work/mail.tar.gz" | sha256sum --check --strict -
tar -xzf "$work/mail.tar.gz" -C "$work"
bundle=$work/installer
mail_version=$(dpkg-deb --field "$bundle/app.deb" Version)
test "$(dpkg-deb --field "$bundle/app.deb" Package)" = volparossa-mail

core=/usr/bin/volparossa
socket=/run/volparossa/control/agent.sock
report=/usr/lib/volparossa-mail/app/scripts/mail_core_setup.py
core_version=$(dpkg-query -W -f='${Version}' volparossa)
core_pid=$(systemctl show --property=MainPID --value volparossa-agent.service)
test "$core_pid" -gt 0
test -S "$socket"
socket_inode=$(stat -Lc '%d:%i' "$socket")
sha256sum "$core" /var/lib/volparossa/identity.key >"$work/core.sha256"

stage=install-mail-with-live-core
rm "$bundle/core.deb"
if [ -f "$bundle/private-dns-worker.deb" ]; then rm "$bundle/private-dns-worker.deb"; fi
mail_may_be_installed=yes
printf 'y\n' | "$bundle/install" --install
test "$(dpkg-query -W -f='${Status} ${Version}' volparossa-mail)" = "install ok installed $mail_version"

stage=operator-access
useradd -m "$owner"
owner_created=yes
status=0
runuser -u "$owner" -- python3 -I -B "$report" status >"$work/denied.json" || status=$?
test "$status" -eq 1
jq -e --arg version "$core_version" '
    . == {state:"access_needed", reason:"operator_session_access_needed",
          package_version:$version, network_connected:false}
' "$work/denied.json" >/dev/null
usermod -aG volparossa-users "$owner"

stage='owner-private-attachment'
private=$home_directory/attachment
install -d -m 0700 -o "$owner" -g "$(id -gn "$owner")" "$private"
od -An -N32 -tx1 /dev/urandom | tr -d ' \n' \
    | runuser -u "$owner" -- dd "of=$private/passphrase" status=none
runuser -u "$owner" -- "$core" init --identity "$private/identity.key" --passphrase-file "$private/passphrase" >/dev/null
runuser -u "$owner" -- python3 -I -B "$report" attach --config "$private/core.json" \
    --identity "$private/identity.key" --passphrase-file "$private/passphrase" >"$work/connected.json"
jq -e --arg version "$core_version" '
    . == {state:"connected", reason:"shared_core_available",
          package_version:$version, network_connected:false}
' "$work/connected.json" >/dev/null
test "$(stat -Lc '%U:%a' "$private/core.json")" = "$owner:600"
jq -e --arg exe "$core" --arg sock "$socket" --arg private "$private" '
    . == {executable:$exe, socket:$sock, identity:($private + "/identity.key"),
          passphrase:($private + "/passphrase")}
' "$private/core.json" >/dev/null

stage=cleanup-and-core-readback
apt-get --yes purge volparossa-mail >/dev/null
if dpkg-query -W volparossa-mail >/dev/null 2>&1; then exit 1; fi
mail_may_be_installed=no
userdel -r "$owner"
if getent passwd "$owner" >/dev/null || test -e "$home_directory"; then exit 1; fi
owner_created=no
test "$(systemctl show --property=MainPID --value volparossa-agent.service)" = "$core_pid"
test "$(stat -Lc '%d:%i' "$socket")" = "$socket_inode"
test "$(dpkg-query -W -f='${Version}' volparossa)" = "$core_version"
sha256sum --check --strict "$work/core.sha256"
jq -n --arg archive_sha256 "$expected" --arg core "$core_version" --arg mail "$mail_version" '
    {schema_version:1, archive_sha256:$archive_sha256, core:$core, mail:$mail,
     attachment:true, unauthorized_owner_denied:true, network_connected:false,
     private_config:true, core_preserved:true, cleanup:true}
' >"$output"
