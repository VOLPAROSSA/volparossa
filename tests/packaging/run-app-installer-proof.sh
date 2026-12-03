#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
set -euo pipefail

test "$GITHUB_ACTIONS:$RUNNER_ENVIRONMENT:$RUNNER_OS" = true:github-hosted:Linux
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
cargo build --locked --offline -p volparossa --bin volparossa-app-install
target=$(cargo metadata --locked --offline --no-deps --format-version 1 | jq -er .target_directory)
binary=$target/debug/volparossa-app-install
test -f "$binary" && test -x "$binary" && test ! -L "$binary"
docker run --rm --network none --platform linux/amd64 \
    --mount "type=bind,source=$binary,target=/proof/volparossa-app-install,readonly" \
    --mount "type=bind,source=$PWD/tests/packaging/app-installer.sh,target=/proof/test.sh,readonly" \
    --mount "type=bind,source=$PWD/packaging/build-app-bundle.sh,target=/proof/build-app-bundle.sh,readonly" \
    --mount "type=bind,source=$PWD/packaging/app-bundle-launcher.sh.in,target=/proof/app-bundle-launcher.sh.in,readonly" \
    debian:13-slim@sha256:ab3b3c8c5159eebfca4376430132d53c4d425f869c765ecbe47177a030da575d \
    sh /proof/test.sh --disposable-container
printf 'tested_binary=%s\n' "$binary" >>"$GITHUB_OUTPUT"
