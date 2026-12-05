#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
export LC_ALL=C
test "${1:-}" = --disposable-container
test -f /.dockerenv
test "$(id -u)" -eq 0
test "$(dpkg --print-architecture)" = amd64
test "$(find /sys/class/net -mindepth 1 -maxdepth 1 -printf '%f\n')" = lo

work=$(mktemp -d)
stage=build-fixtures
cleanup() {
    result=$?
    trap - EXIT
    if [ "$result" -ne 0 ]; then
        printf 'Installer proof failed during %s\n' "$stage" >&2
        if [ -f "$work/refusal" ]; then tail -n 40 "$work/refusal" >&2; fi
    fi
    rm -rf -- "$work"
    exit "$result"
}
trap cleanup EXIT

build() {
    name=$1
    version=$2
    shift 2
    root=$(mktemp -d "$work/pkg.XXXXXX")
    mkdir "$root/DEBIAN"
    printf '%s\n' "Package: $name" "Version: $version" 'Architecture: amd64' \
        'Maintainer: VOLPAROSSA contributors' 'Description: disposable package fixture' \
        "$@" >"$root/DEBIAN/control"
    case "$name:$version" in
    volparossa:0.1.0-3|volparossa:0.1.0-4)
        mkdir -p "$root/usr/libexec"
        printf '#!/bin/sh\nexit 0\n' >"$root/usr/libexec/volparossa-dns-worker"
        chmod 0755 "$root/usr/libexec/volparossa-dns-worker"
        ;;
    esac
    dpkg-deb --root-owner-group --build "$root" "$work/$name.deb" >/dev/null
}

require_absent() {
    if dpkg-query -W "$1" >/dev/null 2>&1; then
        printf 'Unexpected package: %s\n' "$1" >&2
        exit 1
    fi
}

build volparossa 0.1.0-1 'Provides: volparossa-core-apps (= 1)' \
    'Depends: volparossa-private-dns-worker (= 0.1.0-1)'
build volparossa-private-dns-worker 0.1.0-1

for app in volparossa-fixture-mail volparossa-fixture-cloud; do
    build "$app" 1 'Depends: volparossa, volparossa-core-apps (= 1)'
    inputs=$work/inputs-$app
    mkdir "$inputs" "$work/$app"
    mv "$work/$app.deb" "$inputs/app.deb"
    cp "$work/volparossa.deb" "$inputs/core.deb"
    cp "$work/volparossa-private-dns-worker.deb" "$inputs/private-dns-worker.deb"
    cp /proof/volparossa-app-install "$inputs/"
    sh /proof/build-app-bundle.sh --preview "$inputs" "$work/$app.tar.gz"
    test ! -e "$work/$app.tar.gz"
    sh /proof/build-app-bundle.sh --build "$inputs" "$work/$app.tar.gz"
    tar -xzf "$work/$app.tar.gz" -C "$work/$app"
done

sh /proof/build-app-bundle.sh --build "$work/inputs-volparossa-fixture-mail" "$work/repeat.tar.gz"
cmp "$work/volparossa-fixture-mail.tar.gz" "$work/repeat.tar.gz"
mail=$work/volparossa-fixture-mail/installer
cloud=$work/volparossa-fixture-cloud/installer
bootstrap() {
    candidate=$1
    shift
    "$candidate/install" "$@"
}

confirm_install() {
    printf 'y\n' | bootstrap "$1" --install
}

stage=clean-preview
"$mail/volparossa-app-install" --check-core >"$work/status"
grep -q '"state":"missing"' "$work/status"
bootstrap "$mail" >"$work/preview"
grep -q '^Inst volparossa ' "$work/preview"
grep -q '^Inst volparossa-private-dns-worker ' "$work/preview"
require_absent volparossa
if bootstrap "$mail" --upgrade >"$work/refusal" 2>&1; then exit 1; fi
grep -q 'no application is installed to upgrade' "$work/refusal"

stage=manifest-substitution
cp "$mail/manifest.json" "$work/original-manifest.json"
printf ' ' >>"$mail/manifest.json"
if bootstrap "$mail" --install >"$work/refusal" 2>&1; then exit 1; fi
grep -q 'manifest SHA-256 differs' "$work/refusal"
cp "$work/original-manifest.json" "$mail/manifest.json"
stage=package-substitution
printf 'tampered' >>"$mail/core.deb"
if bootstrap "$mail" --install >"$work/refusal" 2>&1; then exit 1; fi
grep -q 'core.deb SHA-256 differs' "$work/refusal"
require_absent volparossa-fixture-mail
cp "$work/volparossa.deb" "$mail/core.deb"

stage=unmanaged-core
test ! -e /usr/local/bin/volparossa
test ! -L /usr/local/bin/volparossa
ln -sT /opt/manual-core/bin/volparossa /usr/local/bin/volparossa
cp /var/lib/dpkg/status "$work/status-before"
"$mail/volparossa-app-install" --check-core >"$work/status"
grep -q '"state":"incompatible"' "$work/status"
grep -q '"reason":"unmanaged_core_installation"' "$work/status"
if bootstrap "$mail" >"$work/refusal" 2>&1; then exit 1; fi
grep -q 'unmanaged Core or residual installation at /usr/local/bin/volparossa' "$work/refusal"
if bootstrap "$mail" --install >"$work/refusal" 2>&1; then exit 1; fi
grep -q 'unmanaged Core or residual installation at /usr/local/bin/volparossa' "$work/refusal"
test "$(readlink /usr/local/bin/volparossa)" = /opt/manual-core/bin/volparossa
cmp "$work/status-before" /var/lib/dpkg/status
rm /usr/local/bin/volparossa

stage=incompatible-core
build volparossa 0.1.0
dpkg --install "$work/volparossa.deb" >/dev/null
"$mail/volparossa-app-install" --check-core >"$work/status"
grep -q '"state":"incompatible"' "$work/status"
grep -q '"reason":"core_contract_unsupported"' "$work/status"
if bootstrap "$mail" --install >"$work/refusal" 2>&1; then exit 1; fi
grep -q 'installed Core is incompatible' "$work/refusal"
test "$(dpkg-query -W -f='${Version}' volparossa)" = 0.1.0
require_absent volparossa-fixture-mail
dpkg --purge volparossa >/dev/null

stage=clean-installed-core
rm "$work/refusal"
confirm_install "$mail"
test "$(dpkg-query -W -f='${Status} ${Version}' volparossa)" = 'install ok installed 0.1.0-1'
test "$(dpkg-query -W -f='${Status} ${Version}' volparossa-private-dns-worker)" = 'install ok installed 0.1.0-1'
test "$(dpkg-query -W -f='${Status}' volparossa-fixture-mail)" = 'install ok installed'
stage=read-shared-core
"$cloud/volparossa-app-install" --check-core >"$work/status"
grep -q '"schema_version":1' "$work/status"
grep -q '"state":"compatible"' "$work/status"
grep -q '"version":"0.1.0-1"' "$work/status"
grep -q '"socket":"/run/volparossa/control/agent.sock"' "$work/status"
grep -q '"operator_group":"volparossa-users"' "$work/status"
stage=changed-core-during-apt
rm "$cloud/core.deb" "$cloud/private-dns-worker.deb"
cp /var/lib/dpkg/status "$work/status-before"
printf '%s\n' 'sed -i "/^Package: volparossa\$/,/^\$/{s/^Version: 0.1.0-1\$/Version: 0.1.0-2/;}" /var/lib/dpkg/status' \
    >"$work/commit-interleaving"
printf 'DPkg::Pre-Install-Pkgs {"/bin/sh %s";};\n' "$work/commit-interleaving" \
    >/etc/apt/apt.conf.d/99volparossa-interleaving
if confirm_install "$cloud" >"$work/refusal" 2>&1; then exit 1; fi
grep -q 'changed while waiting for APT' "$work/refusal"
rm /etc/apt/apt.conf.d/99volparossa-interleaving
cp "$work/status-before" /var/lib/dpkg/status
require_absent volparossa-fixture-cloud
stage=second-application
rm "$work/refusal"
confirm_install "$cloud"
test "$(dpkg-query -W -f='${Status}' volparossa-fixture-cloud)" = 'install ok installed'

stage=explicit-app-upgrade
build volparossa-fixture-mail 2 'Depends: volparossa, volparossa-core-apps (= 1)'
mkdir "$work/inputs-upgrade" "$work/upgraded-mail"
mv "$work/volparossa-fixture-mail.deb" "$work/inputs-upgrade/app.deb"
cp "$mail/core.deb" "$mail/private-dns-worker.deb" "$mail/volparossa-app-install" "$work/inputs-upgrade/"
sh /proof/build-app-bundle.sh --build "$work/inputs-upgrade" "$work/upgraded-mail.tar.gz"
tar -xzf "$work/upgraded-mail.tar.gz" -C "$work/upgraded-mail"
updated=$work/upgraded-mail/installer
rm "$updated/core.deb" "$updated/private-dns-worker.deb"
cp /var/lib/dpkg/status "$work/status-before-upgrade"
if bootstrap "$updated" --install >"$work/refusal" 2>&1; then exit 1; fi
grep -q 'preview an explicit --upgrade' "$work/refusal"
bootstrap "$updated" --upgrade >"$work/preview"
grep -q '^Inst volparossa-fixture-mail \[1\] (2 ' "$work/preview"
test "$(grep -c '^Inst ' "$work/preview")" -eq 1
cmp "$work/status-before-upgrade" /var/lib/dpkg/status
printf 'y\n' | bootstrap "$updated" --upgrade --install
test "$(dpkg-query -W -f='${Status} ${Version}' volparossa-fixture-mail)" = 'install ok installed 2'
test "$(dpkg-query -W -f='${Status} ${Version}' volparossa-fixture-cloud)" = 'install ok installed 1'
cp /var/lib/dpkg/status "$work/status-after-upgrade"
bootstrap "$updated" --upgrade --install
if bootstrap "$mail" --upgrade --install >"$work/refusal" 2>&1; then exit 1; fi
grep -q 'must be newer than the installed version' "$work/refusal"
cmp "$work/status-after-upgrade" /var/lib/dpkg/status

dpkg --purge volparossa-fixture-mail volparossa-fixture-cloud >/dev/null
test "$(dpkg-query -W -f='${Status} ${Version}' volparossa)" = 'install ok installed 0.1.0-1'
test "$(dpkg-query -W -f='${Status} ${Version}' volparossa-private-dns-worker)" = 'install ok installed 0.1.0-1'
printf '%s\n' 'PASS: preview, integrity and compatibility refusals, clean install, commit-time guard, app-only upgrade and second-app Core reuse.'

stage='integrated-dns-clean-install'
dpkg --purge volparossa volparossa-private-dns-worker >/dev/null
build volparossa 0.1.0-3 'Provides: volparossa-core-apps (= 1), volparossa-core-dns (= 1)'
build volparossa-fixture-mail 2 'Depends: volparossa, volparossa-core-apps (= 1)'
mkdir "$work/inputs-integrated" "$work/integrated"
cp /proof/volparossa-app-install "$work/inputs-integrated/"
mv "$work/volparossa.deb" "$work/inputs-integrated/core.deb"
mv "$work/volparossa-fixture-mail.deb" "$work/inputs-integrated/app.deb"
sh /proof/build-app-bundle.sh --build "$work/inputs-integrated" "$work/integrated.tar.gz"
tar -xzf "$work/integrated.tar.gz" -C "$work/integrated"
integrated=$work/integrated/installer
test ! -e "$integrated/private-dns-worker.deb"
confirm_install "$integrated"
test "$(dpkg-query -W -f='${Status} ${Version}' volparossa)" = 'install ok installed 0.1.0-3'
require_absent volparossa-private-dns-worker
worker=/usr/libexec/volparossa-dns-worker
test "$(dpkg-query -S "$worker")" = "volparossa: $worker"
"$integrated/volparossa-app-install" --check-core | grep -q '"state":"compatible"'
mv "$worker" "$work/embedded-worker"
"$integrated/volparossa-app-install" --check-core | grep -q '"reason":"matching_dns_worker_unavailable"'
mv "$work/embedded-worker" "$worker"

stage=required-participant-upgrade
build volparossa 0.1.0-4 'Provides: volparossa-core-apps (= 1), volparossa-core-dns (= 1), volparossa-core-participant (= 1)'
build volparossa-fixture-mail 3 'Depends: volparossa, volparossa-core-apps (= 1), volparossa-core-participant (= 1)'
mkdir "$work/inputs-participant" "$work/participant"
mv "$work/volparossa.deb" "$work/inputs-participant/core.deb"
mv "$work/volparossa-fixture-mail.deb" "$work/inputs-participant/app.deb"
cp /proof/volparossa-app-install "$work/inputs-participant/"
sh /proof/build-app-bundle.sh --build "$work/inputs-participant" "$work/participant.tar.gz"
tar -xzf "$work/participant.tar.gz" -C "$work/participant"
participant=$work/participant/installer
cp /var/lib/dpkg/status "$work/status-before-participant"
bootstrap "$participant" --upgrade >"$work/preview"
grep -q '^Inst volparossa \[0.1.0-3\] (0.1.0-4 ' "$work/preview"
grep -q '^Inst volparossa-fixture-mail \[2\] (3 ' "$work/preview"
test "$(grep -c '^Inst ' "$work/preview")" -eq 2
cmp "$work/status-before-participant" /var/lib/dpkg/status
printf 'y\n' | bootstrap "$participant" --upgrade --install
test "$(dpkg-query -W -f='${Status} ${Version}' volparossa)" = 'install ok installed 0.1.0-4'
test "$(dpkg-query -W -f='${Status} ${Version}' volparossa-fixture-mail)" = 'install ok installed 3'
require_absent volparossa-private-dns-worker
test "$(dpkg-query -S "$worker")" = "volparossa: $worker"
bootstrap "$participant" --upgrade --install

stage=required-participant-fresh-application
dpkg --purge volparossa-fixture-mail volparossa >/dev/null
dpkg -i "$integrated/core.deb" >/dev/null
confirm_install "$participant"
test "$(dpkg-query -W -f='${Status} ${Version}' volparossa)" = 'install ok installed 0.1.0-4'
test "$(dpkg-query -W -f='${Status} ${Version}' volparossa-fixture-mail)" = 'install ok installed 3'
printf '%s\n' 'PASS: fresh Mail and upgrades can install the exact newer Core required for participant discovery.'

dpkg --purge volparossa-fixture-mail volparossa >/dev/null
test ! -e "$worker"
printf '%s\n' 'PASS: integrated Core installs without a companion, proves worker ownership and refuses an incomplete installation.'
