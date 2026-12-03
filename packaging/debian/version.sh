#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu

root=$1
upstream=$(sed -n '/^\[workspace\.package\]$/,/^\[/s/^version = "\([0-9][0-9.]*\)"$/\1/p' "$root/Cargo.toml")
IFS= read -r revision <"$root/packaging/debian/revision"
case $upstream in ''|*[!0-9.]*) exit 65 ;; esac
case $revision in ''|0*|*[!0-9]*) exit 65 ;; esac
version=$upstream-$revision
dpkg --validate-version "$version"
printf '%s\n' "$version"
