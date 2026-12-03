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
trap 'rm -rf -- "$work"' EXIT

build() {
    name=$1
    version=$2
    shift 2
    root=$(mktemp -d "$work/pkg.XXXXXX")
    mkdir "$root/DEBIAN"
    printf '%s\n' "Package: $name" "Version: $version" 'Architecture: amd64' \
        'Maintainer: VOLPAROSSA contributors' 'Description: disposable package fixture' \
        "$@" >"$root/DEBIAN/control"
    dpkg-deb --root-owner-group --build "$root" "$work/$name.deb" >/dev/null
}

digest() { sha256sum <"$1" | cut -d ' ' -f1; }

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
    mkdir "$work/$app"
    mv "$work/$app.deb" "$work/$app/app.deb"
    cp "$work/volparossa.deb" "$work/$app/core.deb"
    cp "$work/volparossa-private-dns-worker.deb" "$work/$app/private-dns-worker.deb"
    bundle=$work/$app
    printf '{"version":1,"app_package":"%s","app_sha256":"%s","core_sha256":"%s","dns_sha256":"%s"}\n' \
        "$app" "$(digest "$bundle/app.deb")" "$(digest "$bundle/core.deb")" \
        "$(digest "$bundle/private-dns-worker.deb")" >"$bundle/manifest.json"
done

mail=$work/volparossa-fixture-mail
cloud=$work/volparossa-fixture-cloud
bootstrap() {
    candidate=$1
    shift
    /proof/volparossa-app-install "$candidate" --manifest-sha256 "$(digest "$candidate/manifest.json")" "$@"
}

bootstrap "$mail" >"$work/preview"
grep -q '^Inst volparossa ' "$work/preview"
grep -q '^Inst volparossa-private-dns-worker ' "$work/preview"
require_absent volparossa

printf 'tampered' >>"$mail/core.deb"
if bootstrap "$mail" --install >"$work/refusal" 2>&1; then exit 1; fi
grep -q 'core.deb SHA-256 differs' "$work/refusal"
require_absent volparossa-fixture-mail
cp "$work/volparossa.deb" "$mail/core.deb"

build volparossa 0.1.0
dpkg --install "$work/volparossa.deb" >/dev/null
if bootstrap "$mail" --install >"$work/refusal" 2>&1; then exit 1; fi
grep -q 'installed Core is incompatible' "$work/refusal"
test "$(dpkg-query -W -f='${Version}' volparossa)" = 0.1.0
require_absent volparossa-fixture-mail
dpkg --purge volparossa >/dev/null

bootstrap "$mail" --install
test "$(dpkg-query -W -f='${Status} ${Version}' volparossa)" = 'install ok installed 0.1.0-1'
test "$(dpkg-query -W -f='${Status} ${Version}' volparossa-private-dns-worker)" = 'install ok installed 0.1.0-1'
test "$(dpkg-query -W -f='${Status}' volparossa-fixture-mail)" = 'install ok installed'
rm "$cloud/core.deb" "$cloud/private-dns-worker.deb"
cp /var/lib/dpkg/status "$work/status-before"
printf '%s\n' 'sed -i "/^Package: volparossa\$/,/^\$/{s/^Version: 0.1.0-1\$/Version: 0.1.0-2/;}" /var/lib/dpkg/status' \
    >"$work/commit-interleaving"
printf 'DPkg::Pre-Install-Pkgs {"/bin/sh %s";};\n' "$work/commit-interleaving" \
    >/etc/apt/apt.conf.d/99volparossa-interleaving
if bootstrap "$cloud" --install >"$work/refusal" 2>&1; then exit 1; fi
grep -q 'changed while waiting for APT' "$work/refusal"
rm /etc/apt/apt.conf.d/99volparossa-interleaving
cp "$work/status-before" /var/lib/dpkg/status
require_absent volparossa-fixture-cloud
bootstrap "$cloud" --install
test "$(dpkg-query -W -f='${Status}' volparossa-fixture-cloud)" = 'install ok installed'
dpkg --purge volparossa-fixture-mail volparossa-fixture-cloud >/dev/null
test "$(dpkg-query -W -f='${Status} ${Version}' volparossa)" = 'install ok installed 0.1.0-1'
test "$(dpkg-query -W -f='${Status} ${Version}' volparossa-private-dns-worker)" = 'install ok installed 0.1.0-1'
printf '%s\n' 'PASS: preview, integrity and compatibility refusals, clean install, commit-time guard and second-app Core reuse.'
