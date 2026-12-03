#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
set -euo pipefail
umask 077

test "$GITHUB_ACTIONS:$RUNNER_ENVIRONMENT:$RUNNER_OS" = true:github-hosted:Linux
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
test "$(uname -m)" = x86_64
uid=$(id -u)
gid=$(id -g)
test "$uid" -gt 0

readonly base=debian:13-slim@sha256:ab3b3c8c5159eebfca4376430132d53c4d425f869c765ecbe47177a030da575d
readonly image=volparossa-mail-ai-proof:$GITHUB_RUN_ID
docker build --platform linux/amd64 --tag "$image" \
    --build-arg BASE="$base" --build-arg OWNER_UID="$uid" --build-arg OWNER_GID="$gid" - <<'DOCKERFILE'
ARG BASE
FROM ${BASE}
ARG OWNER_UID
ARG OWNER_GID
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    bubblewrap ca-certificates libgomp1 libstdc++6 passwd python3-venv systemd util-linux \
    && rm -rf /var/lib/apt/lists/*
RUN (getent group "$OWNER_GID" >/dev/null || groupadd --gid "$OWNER_GID" mail-ai-proof) \
    && useradd --uid "$OWNER_UID" --gid "$OWNER_GID" --no-create-home --no-log-init \
       --home-dir /install --shell /usr/sbin/nologin mail-ai-proof
DOCKERFILE

work=$(mktemp -d "$RUNNER_TEMP/mail-ai-offline.XXXXXX")
trap 'rm -rf --one-file-system -- "$work"' EXIT
source_root="$(pwd -P)/workers/volparossa-ml"
budget=3221225472
shared=(--rm --read-only --tmpfs '/tmp:rw,nosuid,nodev,noexec' --user "$uid:$gid"
        --security-opt=no-new-privileges --cap-drop=ALL -v "$source_root:/trusted:ro")

docker run "${shared[@]}" --network bridge -e GITHUB_ACTIONS -e RUNNER_ENVIRONMENT -e RUNNER_OS \
    -e RUNNER_TEMP=/data -e HOME=/data -v "$work:/data" "$image" \
    python3 -I -B /trusted/provision.py --execute --yes --disposable-guest --model-profile smollm2-360m-v1 \
    --root /data/acquired --budget-bytes "$budget"

mkdir -m 0700 -- "$work/input" "$work/install"
mv -- "$work/acquired/model" "$work/acquired/wheels" "$work/input/"

docker run "${shared[@]}" --network none -e HOME=/install \
    -v "$work/input:/input:ro" -v "$work/install:/install" "$image" bash -euc '
    python3 -I -B -c "import socket; assert {name for _, name in socket.if_nameindex()} == {\"lo\"}"
    args=(--install-offline --yes --model-profile smollm2-360m-v1
          --input-root /input --root /install/ai --budget-bytes "$1")
    python3 -I -B /trusted/provision.py "${args[@]}"
    receipt=/install/ai/provision-report.json
    original=$(sha256sum "$receipt")
    if python3 -I -B /trusted/provision.py "${args[@]}"; then
        exit 1
    fi
    test "$(sha256sum "$receipt")" = "$original"
    test "$(stat -c "%a:%u" /install/ai)" = "700:$(id -u)"
    test "$(stat -c "%a:%u" "$receipt")" = "600:$(id -u)"
    /install/ai/venv/bin/python3 -I -B -c "
import sys, torch, transformers
assert sys.prefix == \"/install/ai/venv\"
assert torch.version.cuda is None
"
' bash "$budget"

jq -s -e -c --arg core "$GITHUB_SHA" --arg image "$base" --argjson uid "$uid" '
    .[0] as $input | .[1] as $installed |
    select($installed.format_version == 1 and $installed.success == true and
        $installed.installation == "offline-owner" and $installed.owner_uid == $uid and
        $installed.platform == "cpython-3.13-linux-x86_64" and
        $installed.model_profile == "smollm2-360m-v1" and
        $installed.model_profile == $input.model_profile and
        $installed.model_id == $input.model_id and $installed.revision == $input.revision and
        $installed.input_bytes == $input.download_bytes and $installed.installed_wheels == 38 and
        $installed.model_pins_sha256 == $input.model_pins_sha256 and
        $installed.requirements_sha256 == $input.requirements_sha256 and
        ($installed.wheel_pins_sha256 | test("^[0-9a-f]{64}$")) and
        $installed.runtime_root == "/install/ai/venv" and $installed.model_root == "/install/ai/model" and
        $installed.training_performed == false and $installed.runtime_autofetch_enabled == false and
        $installed.network_required == false) |
    {version:1, success:true, source_revision:$core, debian_image:$image,
        offline_network_namespace:true, nonroot_owner:true, existing_install_preserved:true,
        model_profile:$installed.model_profile, model_revision:$installed.revision,
        model_pins_sha256:$installed.model_pins_sha256, requirements_sha256:$installed.requirements_sha256,
        wheel_pins_sha256:$installed.wheel_pins_sha256, installed_wheels:$installed.installed_wheels}
' "$work/acquired/provision-report.json" "$work/install/ai/provision-report.json" \
    > "$RUNNER_TEMP/mail-ai-offline-runtime.json"
