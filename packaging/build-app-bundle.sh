#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
export LC_ALL=C TZ=UTC
umask 077

usage() {
    printf '%s\n' \
        'usage: sh packaging/build-app-bundle.sh --preview|--build INPUT_DIRECTORY OUTPUT.tar.gz' \
        'Inputs: verified app.deb, core.deb and volparossa-app-install.' \
        'Only the legacy split Core also requires private-dns-worker.deb.' \
        'Build writes one deterministic installer archive. Authenticate it separately before distribution.'
}

[ "$#" -eq 3 ] || { usage >&2; exit 64; }
case $1 in --preview|--build) mode=$1 ;; *) usage >&2; exit 64 ;; esac
input=$(CDPATH='' cd -- "$2" && pwd -P)
parent=$(CDPATH='' cd -- "$(dirname -- "$3")" && pwd -P)
scripts=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
output=$parent/${3##*/}
case $output in *.tar.gz) ;; *) usage >&2; exit 64 ;; esac

bounded_file() {
    [ -f "$1" ] && [ ! -L "$1" ] && [ -s "$1" ] && [ "$(stat -c %s -- "$1")" -le "$2" ]
}

validate_inputs() {
    for package in app.deb core.deb; do
        bounded_file "$1/$package" 536870912 || { printf 'Invalid input: %s\n' "$package" >&2; exit 65; }
    done
    bounded_file "$1/volparossa-app-install" 134217728
    [ -x "$1/volparossa-app-install" ]
    app_name=$(dpkg-deb -f "$1/app.deb" Package)
    case $app_name in
        volparossa-private-dns-worker|*[!a-z0-9.+-]*) exit 65 ;;
        volparossa-?*) ;;
        *) exit 65 ;;
    esac
    [ "${#app_name}" -le 64 ]
    case $(dpkg-deb -f "$1/app.deb" Architecture) in all|amd64) ;; *) exit 65 ;; esac
    app_dependencies=$(dpkg-deb -f "$1/app.deb" Depends)
    has_relation "$app_dependencies" volparossa
    has_relation "$app_dependencies" 'volparossa-core-apps (= 1)'
    [ "$(dpkg-deb -f "$1/core.deb" Package)" = volparossa ]
    if [ "$app_name" = volparossa-browser ]; then
        [ "$(dpkg-deb -f "$1/core.deb" X-Volparossa-Compute)" = excluded ] || {
            printf '%s\n' 'Browser distribution requires the shared Core built without compute.' >&2
            exit 65
        }
    fi
    core_version=$(dpkg-deb -f "$1/core.deb" Version)
    [ "$(dpkg-deb -f "$1/core.deb" Architecture)" = amd64 ]
    dpkg --validate-version "$core_version"
    core_provides=$(dpkg-deb -f "$1/core.deb" Provides)
    has_relation "$core_provides" 'volparossa-core-apps (= 1)'
    if has_relation "$app_dependencies" 'volparossa-core-participant (= 1)'; then
        has_relation "$core_provides" 'volparossa-core-participant (= 1)'
    fi
    if has_relation "$core_provides" 'volparossa-core-dns (= 1)'; then
        bundle_version=2
        [ ! -e "$1/private-dns-worker.deb" ] && [ ! -L "$1/private-dns-worker.deb" ]
    else
        bundle_version=1
        bounded_file "$1/private-dns-worker.deb" 536870912
        [ "$(dpkg-deb -f "$1/private-dns-worker.deb" Package)" = volparossa-private-dns-worker ]
        [ "$(dpkg-deb -f "$1/private-dns-worker.deb" Version)" = "$core_version" ]
        [ "$(dpkg-deb -f "$1/private-dns-worker.deb" Architecture)" = amd64 ]
        core_dependencies=$(dpkg-deb -f "$1/core.deb" Depends)
        has_relation "$core_dependencies" "volparossa-private-dns-worker (= $core_version)"
    fi
}

has_relation() {
    printf '%s\n' "$1" | tr ',' '\n' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | grep -Fx -- "$2" >/dev/null
}

validate_inputs "$input"
printf 'Build the %s installer with Core %s into %s\n' "$app_name" "$core_version" "$output"
[ "$mode" != --preview ] || exit 0
[ ! -e "$output" ] && [ ! -L "$output" ] || exit 73
epoch=${SOURCE_DATE_EPOCH:-0}
case $epoch in ''|*[!0-9]*) exit 65 ;; esac

work=$(mktemp -d "$parent/.volparossa-app-bundle.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' HUP INT TERM
stage=$work/installer
mkdir "$stage"
for package in app.deb core.deb; do
    install -m 0644 "$input/$package" "$stage/$package"
done
if [ "$bundle_version" -eq 1 ]; then
    install -m 0644 "$input/private-dns-worker.deb" "$stage/"
fi
install -m 0755 "$input/volparossa-app-install" "$stage/"
validate_inputs "$stage"
digest() {
    line=$(sha256sum <"$1")
    sha=${line%% *}
    [ "${#sha}" -eq 64 ] || exit 65
    case $sha in *[!0-9a-f]*) exit 65 ;; esac
    printf '%s\n' "$sha"
}
app_sha=$(digest "$stage/app.deb")
core_sha=$(digest "$stage/core.deb")
{
    printf '{"version":%s,"app_package":"%s","app_sha256":"%s","core_sha256":"%s"' \
        "$bundle_version" "$app_name" "$app_sha" "$core_sha"
    if [ "$bundle_version" -eq 1 ]; then
        printf ',"dns_sha256":"%s"' "$(digest "$stage/private-dns-worker.deb")"
    fi
    printf '}\n'
} >"$stage/manifest.json"
manifest_sha=$(digest "$stage/manifest.json")
chmod 0644 "$stage/manifest.json"
sed -e "s/@MANIFEST_SHA256@/$manifest_sha/" -e "s/@APP_PACKAGE@/$app_name/" \
    "$scripts/app-bundle-launcher.sh.in" >"$stage/install"
chmod 0755 "$stage/install"
chmod 0755 "$stage"
tar --format=ustar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$epoch" \
    -C "$work" -cf "$work/archive.tar" installer
gzip -n -c "$work/archive.tar" >"$work/archive.tar.gz"
chmod 0644 "$work/archive.tar.gz"
ln -T -- "$work/archive.tar.gz" "$output"
