#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Run only in the proof Docker build with authenticated, read-only inputs.
set -eu
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
test -f /.dockerenv || test -f /run/.containerenv || test "${VOLPAROSSA_DISPOSABLE_BUILD:-}" = hosted
test "$(id -u)" = 0
test "$(dpkg --print-architecture)" = amd64
test "$(. /etc/os-release && echo "$ID:$VERSION_ID")" = debian:13
scenario=$1
case "$scenario" in
    baseline|upgrade) first=mail; second= ;;
    browser-first) first=browser; second=mail ;;
    mail-first) first=mail; second=browser ;;
    *) exit 64 ;;
esac
work=$(mktemp -d)
trap 'rm -rf -- "$work"; rm -f /etc/sudoers.d/volparossa-owner-proof' EXIT
chmod 0755 "$work"
extract() {
    mkdir "$work/$1"
    tar -xzf "/inputs/$1.tar.gz" -C "$work/$1"
    test "$(dpkg-deb -f "$work/$1/installer/app.deb" Package)" = "volparossa-$1"
}
installed() {
    test "$(dpkg-query -W -f='${Status} ${Version}' "$1")" = "install ok installed $2"
}
owner_install() {
    bootstrap="$work/$1/installer/volparossa-app-install"
    printf 'mail-owner ALL=(root) NOPASSWD: %s *\n' "$bootstrap" >/etc/sudoers.d/volparossa-owner-proof
    chmod 0440 /etc/sudoers.d/volparossa-owner-proof
    printf 'y\n' | runuser -u mail-owner -- "$work/$1/installer/install" --install
}
extract "$first"
if [ -n "$second" ]; then extract "$second"; fi
first_bundle=$work/$first/installer
first_core=$(dpkg-deb -f "$first_bundle/core.deb" Version)
first_app=$(dpkg-deb -f "$first_bundle/app.deb" Version)
# Exercise the real installer's incompatible unmanaged executable refusal before APT.
test ! -e /usr/local/bin/volparossa
install -m 0755 /usr/bin/false /usr/local/bin/volparossa
"$first_bundle/volparossa-app-install" --check-core | grep -F '"reason":"unmanaged_core_installation"'
if "$first_bundle/install" --install >"$work/refusal" 2>&1; then exit 1; fi
grep -F 'unmanaged Core or residual installation' "$work/refusal"
cmp /usr/bin/false /usr/local/bin/volparossa
rm /usr/local/bin/volparossa
owner_install "$first"
installed volparossa "$first_core"
installed "volparossa-$first" "$first_app"
sha256sum /usr/bin/volparossa /usr/bin/volparossa-agent /usr/libexec/volparossa-dns-worker >"$work/core.sha256"
if [ -n "$second" ]; then
    next=$work/$second/installer
    second_app=$(dpkg-deb -f "$next/app.deb" Version)
    rm "$next/core.deb"
    "$next/install" >"$work/preview"
    grep "^Inst volparossa-$second " "$work/preview"
    if grep -E "^Inst (volparossa|volparossa-$first) " "$work/preview"; then exit 1; fi
    owner_install "$second"
    installed volparossa "$first_core"
    installed "volparossa-$second" "$second_app"
    sha256sum --strict -c "$work/core.sha256"
fi
mail_data=/home/mail-owner/.local/share/volparossa-mail
set -- "$mail_data"/.volparossa-mail-*/paired-core
test "$#" = 1
for f in identity.key passphrase core.json; do
    test "$(stat -c '%U %a' "$1/$f")" = 'mail-owner 600'
done
final_core=$first_core
if [ "$first_core" = 0.1.0-4 ] && [ "$scenario" != baseline ]; then
    final_core=0.1.0-5
    sha256sum "$1/identity.key" "$1/passphrase" "$1/core.json" >"$work/owner.sha256"
    profile_before=$(stat -c '%d:%i' "$mail_data/profile")
    apt-get --yes --no-install-recommends install /inputs/core.deb
    installed volparossa 0.1.0-5
    sha256sum --strict -c "$work/owner.sha256"
    test "$profile_before" = "$(stat -c '%d:%i' "$mail_data/profile")"
fi
installed volparossa "$final_core"
installed volparossa-mail 0.1.8-7
if [ "$scenario" != baseline ]; then
    test "$final_core" = 0.1.0-5
    test "$(dpkg-query -W -f='${X-Volparossa-Compute}' volparossa)" = excluded
fi
if volparossa compute --help >"$work/rejected" 2>&1; then exit 1; fi
grep -F 'unrecognized subcommand' "$work/rejected"
install -d -m 0700 -o mail-owner -g mail-owner /run/user/10001
runuser -u mail-owner -- volparossa-mail --prepare-only
test "$(dpkg-query -S /usr/libexec/volparossa-dns-worker)" = 'volparossa: /usr/libexec/volparossa-dns-worker'
for unit in volparossa-agent volparossa-helper volparossa-mpquic; do
    test "$(systemctl --root=/ is-enabled "$unit.service" || true)" = disabled
done
volparossa browser grant --help >"$work/grant-help"
for flag in --app-uid --hostname --port --partition --lifetime-seconds --output; do
    grep -F -- "$flag" "$work/grant-help" >/dev/null
done
# No system routing service runs in this install-only guest. A request must
# leave no grant output until a real operator, policy and routing daemon exist.
output=/home/mail-owner/disconnected-grant.json
if runuser -u mail-owner -- volparossa browser grant --app-uid 10001 --hostname example.test \
    --port 443 --partition 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
    --output "$output" >"$work/denied-grant" 2>&1; then exit 1; fi
test ! -e "$output"
test ! -S /run/volparossa/control/agent.sock
printf '%s\n' 'PASS packaged grant CLI present; dormant system service issued no grant.'
printf 'PASS order=%s first_core=%s final_core=%s mail=0.1.8-7\n' "$first/$second" "$first_core" "$final_core"
