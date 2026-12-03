#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
umask 077

[ "$#" -eq 6 ] && [ "$(id -u)" -eq 0 ] && [ "$(cat /proc/1/comm)" = systemd ] &&
    [ "$(systemd-detect-virt --vm)" = kvm ] || exit 64
core=$1
control=$2
holder_key=$3
holder_peer=$4
core_revision=$5
mail_revision=$6
runtime=/var/tmp/volparossa-mail-update-runtime
application=/var/tmp/volparossa-mail-scheduled-app
scripts=$(dirname -- "$(realpath -- "$0")")
account=volparossa-mail-trial
owner_home=/home/$account
unit=volparossa-mail-update
base=$owner_home/.local/lib/$unit
units=$owner_home/.config/systemd/user
work=$owner_home/trial
authority=$owner_home/authority
uid=
stage=preflight

owner() {
    runuser -u "$account" -- env HOME="$owner_home" XDG_RUNTIME_DIR="/run/user/$uid" \
        DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" "$@"
}

source_command() {
    unshare --net -- runuser -u "$account" -- /usr/bin/python3 -I -B "$scripts/mail-scheduled-peer-source.py" \
        --runtime "$runtime" --authority "$authority" --core "$core" --control "$control" "$@"
}

fixture() {
    operation=$1
    shift
    owner /usr/bin/python3 -I -B "$scripts/mail-scheduled-peer-fixture.py" "$operation" \
        --runtime "$runtime" --work "$work" --package "$application/mail.tar.gz" \
        --signal-module "$application/libsignal.node" --node "$application/node" "$@"
}

cleanup() {
    status=$?
    trap - 0 HUP INT TERM
    if [ "$status" -ne 0 ]; then
        printf 'Scheduled Mail peer trial failed at %s\n' "$stage" >&2
    fi
    if getent passwd "$account" >/dev/null; then
        if [ -n "$uid" ]; then
            owner systemctl --user stop "$unit.timer" "$unit.service" >/dev/null 2>&1 || :
            loginctl disable-linger "$account" || status=1
            loginctl terminate-user "$account" >/dev/null 2>&1 || :
            systemctl stop "user@$uid.service" "user-runtime-dir@$uid.service" || status=1
        fi
        userdel --remove "$account" >&2 || status=1
    fi
    if getent group "$account" >/dev/null; then
        groupdel "$account" || status=1
    fi
    if getent passwd "$account" >/dev/null || getent group "$account" >/dev/null ||
        [ -e "$owner_home" ] || [ -L "$owner_home" ] ||
        { [ -n "$uid" ] && [ -e "/run/user/$uid" ]; }; then
        status=1
    fi
    if [ "$status" -ne 0 ]; then exit "$status"; fi
    jq -cn --argjson init "$enrollment" --argjson deferred "$deferred" --argjson selected "$selected" \
        --argjson first "$first" --argjson last "$last" --argjson before "$first_trigger" \
        --argjson after "$trigger" --arg core "$core_revision" --arg mail "$mail_revision" \
        --arg holder "$holder_peer" \
        '{version:1,core_revision:$core,mail_revision:$mail,holder_peer:$holder,
          enrollment:$init,deferred:$deferred,selected:$selected,publications:[$first,$last],
          timer_trigger_monotonic:[$before,$after],actual_user_timer:true,
          packaged_socket_access:true,unix_only_service:true,private_runtime_retired:true,disposable_owner_removed:true}'
}

! getent passwd "$account" >/dev/null && ! getent group "$account" >/dev/null &&
    [ ! -e "$owner_home" ] && [ ! -L "$owner_home" ] || exit 65
trap cleanup 0
trap 'exit 130' HUP INT TERM

stage=owner-enrollment
useradd --create-home --user-group --groups volparossa-users --shell /bin/sh "$account"
uid=$(id -u "$account")
owner mkdir -p "$base/scripts" "$units/$unit.timer.d" "$owner_home/.config/volparossa"
owner /usr/bin/python3 -m venv --without-pip "$base/python"
owner cp -R "$runtime/site/." "$base/python/lib/python3.13/site-packages"
for script in mail_update mail_update_tick mail_managed_install peer_draft_install; do
    owner cp "$runtime/$script.py" "$base/scripts/"
done
owner cp "$runtime/$unit.service" "$runtime/$unit.timer" "$units/"
fixture prepare >/dev/null
enrollment=$(source_command initialize --package "$application/mail.tar.gz" \
    --core-revision "$core_revision" --mail-revision "$mail_revision")
publisher=$(printf '%s\n' "$enrollment" | jq -er '.publisher_key')
jq -n --arg trusted "$authority/root.json" --arg state "$work/state" --arg managed "$work/managed" \
    --arg core "$core" --arg control "$control" --arg publisher "$publisher" --arg revision "$core_revision" \
    '{trusted_root:$trusted,state:$state,managed_root:$managed,core_cli:$core,control_socket:$control,
      publisher_key:$publisher,min_feed_revision:1,core_revision:$revision,min_sequence:1}' |
    owner tee "$owner_home/.config/volparossa/mail-update.json" >/dev/null
owner chmod 0600 "$owner_home/.config/volparossa/mail-update.json"

stage=user-manager
loginctl enable-linger "$account"
systemctl start "user@$uid.service"
attempt=0
until owner test -S "/run/user/$uid/bus"; do
    attempt=$((attempt + 1))
    [ "$attempt" -lt 100 ] || exit 1
    sleep 0.1
done
printf '[Timer]\nOnCalendar=\nOnActiveSec=1s\nRandomizedDelaySec=0\nAccuracySec=1ms\nPersistent=false\n' |
    owner tee "$units/$unit.timer.d/trial.conf" >/dev/null
owner systemd-analyze --user verify "$units/$unit.service" "$units/$unit.timer"
owner systemctl --user daemon-reload

timer_tick() {
    expected=$1
    previous=$2
    owner systemctl --user restart "$unit.timer"
    attempt=0
    while [ "$attempt" -lt 450 ]; do
        typed=$(owner busctl --user get-property org.freedesktop.systemd1 \
            /org/freedesktop/systemd1/unit/volparossa_2dmail_2dupdate_2etimer \
            org.freedesktop.systemd1.Timer LastTriggerUSecMonotonic)
        trigger=${typed#t }
        case "$trigger" in ''|*[!0-9]*) return 1 ;; esac
        if [ "$trigger" -gt "$previous" ] &&
            [ "$(owner systemctl --user show "$unit.service" -p ActiveState --value)" = inactive ] &&
            outcome=$(fixture verify --phase "$expected" 2>/dev/null); then
            [ "$(owner systemctl --user show "$unit.service" -p TriggeredBy --value)" = "$unit.timer" ] &&
                [ "$(owner systemctl --user show "$unit.service" -p Result --value)" = success ] &&
                [ "$(owner systemctl --user show "$unit.service" -p ExecMainStatus --value)" = 0 ] &&
                [ "$(owner systemctl --user show "$unit.service" -p RestrictAddressFamilies --value)" = AF_UNIX ] ||
                return 1
            owner systemctl --user stop "$unit.timer"
            owner test ! -e "/run/user/$uid/$unit"
            return
        fi
        attempt=$((attempt + 1))
        sleep 0.25
    done
    return 1
}

stage=rollout-zero-deposit
first=$(source_command publish --revision 1 --holder-key "$holder_key")
stage=rollout-zero-timer
timer_tick deferred 0
deferred=$outcome
first_trigger=$trigger

stage=rollout-full-deposit
last=$(source_command publish --revision 2 --holder-key "$holder_key")
stage=rollout-full-timer
timer_tick selected "$first_trigger"
selected=$outcome
stage=cleanup
