#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Extra dns-cache preflight, not normal-route or reciprocal deployment proof.
set -eu
printf '%s\n' \
    'Private DNS preflight: disposable Debian 13 KVM only.' \
    'Installs the two exact SHA-checked libunbound 1.26.1 guest packages and root anchors.' \
    'Builds the fixed native worker without starting a DNS listener.' \
    'Full preflight fetches locked amd64 license inputs, packages exact guest binaries and exercises the lifecycle.' \
    'Queries only iana.org, neverssl.com and dnssec-failed.org using genuine recursion.' \
    'Temporarily mounts an OS-positive hosts sentinel in a PRIVATE guest mount namespace.' \
    'Stops only the probe-owned native child through pidfd to verify timeout/cancel reaping.' \
    'No developer-host networking changes; no Client route or reciprocal privacy claim.'
[ "${1:---preview}" = --execute ] || exit 0
case "$#:${3:-}" in
    2:|3:--dependencies-only|3:--provision-only) ;;
    *) exit 64 ;;
esac
[ "$(id -u)" -ne 0 ] || exit 77
[ "$(hostname)" = volparossa-alpha ] && [ "$(systemd-detect-virt)" = kvm ] || exit 77
# shellcheck source=/dev/null
[ "$(. /etc/os-release; printf '%s:%s' "$ID" "$VERSION_ID")" = debian:13 ] || exit 77
[ "$(dpkg --print-architecture)" = amd64 ] || exit 77
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd -P)
[ "$root" = /home/vpci/source ] || exit 77
revision=$2
case $revision in *[!0-9a-f]*|'') exit 65 ;; esac
[ "${#revision}" -eq 40 ] || exit 65
mkdir -p "$root/build/private-dns-guest-packages"
cd "$root/build/private-dns-guest-packages"
# The moving Debian suite eventually stops indexing old security revisions.
# apt verifies the original SHA-256 while downloading the immutable archive.
snapshot=https://snapshot.debian.org/file
/usr/lib/apt/apt-helper download-file "$snapshot/fffa33bbd0a61f827ee9179d5cba212a2c47a799" \
    libunbound8_1.26.1-0+deb13u1_amd64.deb SHA256:2331c4c305f68aab91dbe16245bd76c0e0edc532353b3ce52accad71d24dfbb3
/usr/lib/apt/apt-helper download-file "$snapshot/a1a39026315f2d89a2cfa2c8e7bebfb49ed7ea81" \
    libunbound-dev_1.26.1-0+deb13u1_amd64.deb SHA256:e909714ea6d39833cf42e8e48f3dbe68a42147d8853850e7848769d7fd5a3d12
sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends \
    ./libunbound8_1.26.1-0+deb13u1_amd64.deb ./libunbound-dev_1.26.1-0+deb13u1_amd64.deb dns-root-data
cd "$root"
[ "${3:-}" != --dependencies-only ] || exit 0
version=$(sh packaging/debian/version.sh "$root")
worker=volparossa-private-dns-worker_${version}_amd64.deb
provision_fixture_worker() {
    SOURCE_DATE_EPOCH=0 sh packaging/build-private-dns-worker-deb.sh --build
    sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends "$root/dist/$worker"
    test "$(dpkg-query -W -f='${Status} ${Version}' volparossa-private-dns-worker)" = "install ok installed $version"
    dpkg-deb --fsys-tarfile "$root/dist/$worker" | tar -xOf - ./usr/libexec/volparossa-dns-worker | cmp - /usr/libexec/volparossa-dns-worker
}
if [ "${3:-}" = --provision-only ]; then
    provision_fixture_worker
    printf '%s\n' 'Pinned private DNS worker provisioned in disposable guest; no resolution or reciprocal proof claimed.'
    exit 0
fi
build_directory=$root/native/volparossa-dns-worker/build
SOURCE_DATE_EPOCH=0 sh packaging/build-private-dns-worker-deb.sh --binary "$build_directory"
cargo fetch --locked --target x86_64-unknown-linux-gnu
CARGO_TARGET_DIR=/home/vpci/target SOURCE_DATE_EPOCH=0 VOLPAROSSA_PACKAGE_SOURCE_REVISION="$revision" \
    VOLPAROSSA_PACKAGE_DNS_WORKER="$build_directory/volparossa-dns-worker" \
    sh packaging/build-deb.sh --stage-built /home/vpci/target/debug /home/vpci/volparossa-mpquic
install -d -m 0700 /home/vpci/private-unbound-package-lifecycle
package_status=0
sudo -n env VOLPAROSSA_PACKAGE_SOURCE_REVISION="$revision" \
    sh tests/packaging/debian13-package-lifecycle.sh --execute --yes \
    --package "$root/dist/volparossa_${version}_amd64.deb" \
    --output /home/vpci/private-unbound-package-lifecycle \
    --private-dns-probe /home/vpci/target/debug/examples/private-unbound-proof || package_status=$?
if [ -f /home/vpci/private-unbound-package-lifecycle/private-unbound-package.json ]; then
    sudo -n install -m 0600 /home/vpci/private-unbound-package-lifecycle/private-unbound-package.json \
        /home/vpci/private-unbound-package.json
fi
if [ -f /home/vpci/private-unbound-package-lifecycle/package-lifecycle.json ]; then
    sudo -n install -m 0600 /home/vpci/private-unbound-package-lifecycle/package-lifecycle.json \
        /home/vpci/private-unbound-package-lifecycle.json
fi
# Preserve both independent outcomes: package startup failure cannot turn a
# genuine resolver pass into a package pass, or suppress its separate report.
provision_fixture_worker
parent_mntns=$(readlink /proc/self/ns/mnt)
resolver_status=0
sudo -n env VOLPAROSSA_PRIVATE_DNS_PARENT_MNTNS="$parent_mntns" \
    unshare --mount --propagation private -- \
    python3 -B tests/integration/private-unbound-proof.py execute \
    /home/vpci/target/debug/examples/private-unbound-proof /home/vpci/private-unbound-proof.json "$revision" \
    || resolver_status=$?
[ "$package_status" -eq 0 ] || exit "$package_status"
exit "$resolver_status"
