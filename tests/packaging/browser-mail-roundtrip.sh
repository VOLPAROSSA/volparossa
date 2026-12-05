#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
set -euo pipefail
image=$1
mail_source=$2
stalwart=$3
result_dir=$4
mkdir -p "$result_dir"
files=(tests/debian_first_launch_gui.py tests/debian_mail_roundtrip.py tests/thunderbird_composed_draft.py
       scripts/smoke_stalwart.py scripts/smoke_thunderbird_stalwart.py scripts/stalwart_owner_smtp.py
       scripts/thunderbird_import_ui.py scripts/thunderbird_owner_inbox.py)
mounts=()
for file in "${files[@]}"; do
    mounts+=(--mount "type=bind,src=$mail_source/$file,dst=/qa/${file##*/},readonly")
done
docker run --rm --init --network none --read-only --cap-drop=ALL --security-opt=no-new-privileges \
    --user mail-owner --shm-size 256m --tmpfs /tmp:rw,nosuid,nodev,size=256m \
    --tmpfs /home/mail-owner:rw,nosuid,nodev,size=512m,uid=10001,gid=10001,mode=0700 \
    --tmpfs /run/user/10001:rw,nosuid,nodev,uid=10001,gid=10001,mode=0700 \
    --tmpfs /opt/work:rw,nosuid,nodev,uid=10001,gid=10001,mode=0700 \
    --env HOME=/home/mail-owner --env XDG_RUNTIME_DIR=/run/user/10001 \
    --env GDK_BACKEND=x11 --env MOZ_CRASHREPORTER_DISABLE=1 \
    --mount "type=bind,src=$stalwart,dst=/opt/stalwart,readonly" "${mounts[@]}" \
    "$image" xvfb-run -a -s '-screen 0 1280x960x24 -nolisten tcp' dbus-run-session -- sh -ec '
      openbox --sm-disable >/dev/null 2>&1 &
      manager=$!
      trap "kill $manager; wait $manager || true" EXIT
      python3 -B /qa/debian_mail_roundtrip.py --fresh
    ' | tee "$result_dir/mail.log"
tail -n 1 "$result_dir/mail.log" | jq -e 'select(.smtp_messages_delivered == 1
    and .same_message_opened_over_imap_tls and .untrusted_certificate_rejected
    and .same_package_profile_after_reopen and .gecko_ml_disabled
    and .message_bytes > 0 and .process_groups_joined)' >"$result_dir/receipt.json"
