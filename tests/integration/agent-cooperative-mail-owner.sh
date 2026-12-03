#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Sourced only by the disposable KVM topology; the caller stops owner processes first.
# shellcheck disable=SC2154,SC2034

mail_ai_owner_guard() {
    [ "$(id -u)" -eq 0 ] && [ "$(cat /proc/1/comm)" = systemd ] \
        && [ "$(systemd-detect-virt --vm)" = kvm ] || return 77
    case ${RUN_ID:-} in ''|*[!0-9a-f]*) return 77 ;; esac
    [ "${#RUN_ID}" -eq 32 ] || return 77
    case ${WORK:-} in /opt/va."$RUN_ID".??????) ;; *) return 77 ;; esac
    case ${WORK#/opt/} in */*) return 77 ;; esac
    [ -d "$WORK" ] && [ ! -L "$WORK" ] && [ "$(readlink -e -- "$WORK")" = "$WORK" ] \
        && [ "$(stat -c '%u:%a' -- "$WORK")" = 0:755 ] || return 77
}

mail_ai_owner_prepare() {
    PHASE=agent-cooperative-mail-owner-guest
    mail_ai_owner_guard || return "$?"
    PHASE=agent-cooperative-mail-owner-tools
    for mail_ai_tool in groupadd groupdel useradd userdel; do
        command -v "$mail_ai_tool" >/dev/null || return 1
    done
    PHASE=agent-cooperative-mail-owner-preconditions
    [ "${mail_ai_owner_group_created:-no}" = no ] \
        && [ "${mail_ai_owner_account_created:-no}" = no ] \
        && [ "${mail_ai_owner_home_created:-no}" = no ] || return 1
    mail_ai_account=volparossa-mail-ai
    mail_ai_home=$WORK/mail-ai-owner
    mail_ai_uid=
    mail_ai_gid=
    mail_ai_owner_ready=no
    if getent passwd "$mail_ai_account" >/dev/null; then return 1; else
        [ "$?" -eq 2 ] || return 1
    fi
    if getent group "$mail_ai_account" >/dev/null; then return 1; else
        [ "$?" -eq 2 ] || return 1
    fi
    [ ! -e "$mail_ai_home" ] && [ ! -L "$mail_ai_home" ] || return 1
    getent group volparossa-users >/dev/null || return 1
    PHASE=agent-cooperative-mail-owner-group
    groupadd "$mail_ai_account" || return 1
    mail_ai_owner_group_created=yes
    mail_ai_owner_group_entry=$(getent group "$mail_ai_account") || return 1
    mail_ai_gid=$(printf '%s\n' "$mail_ai_owner_group_entry" | cut -d: -f3)
    [ "$mail_ai_gid" -gt 0 ] || return 1
    PHASE=agent-cooperative-mail-owner-account
    useradd --no-create-home --no-log-init --gid "$mail_ai_gid" --groups volparossa-users \
        --home-dir "$mail_ai_home" --shell /usr/sbin/nologin --password '!' \
        --comment "VOLPAROSSA Mail AI $RUN_ID" "$mail_ai_account" || return 1
    mail_ai_owner_account_created=yes
    mail_ai_owner_passwd_entry=$(getent passwd "$mail_ai_account") || return 1
    mail_ai_uid=$(id -u "$mail_ai_account") || return 1
    PHASE=agent-cooperative-mail-owner-groups
    [ "$mail_ai_uid" -gt 0 ] && [ "$(id -g "$mail_ai_account")" = "$mail_ai_gid" ] || return 1
    mail_ai_owner_control_gid=$(getent group volparossa-users | cut -d: -f3)
    mail_ai_owner_expected_groups=$(printf '%s\n' "$mail_ai_gid" "$mail_ai_owner_control_gid" | sort -n)
    [ "$(id -G "$mail_ai_account" | tr ' ' '\n' | sort -n)" = "$mail_ai_owner_expected_groups" ] || return 1
    PHASE=agent-cooperative-mail-owner-home
    mkdir -m 0700 -- "$mail_ai_home" || return 1
    mail_ai_owner_home_created=yes
    mail_ai_owner_home_identity=$(stat -c '%d:%i' -- "$mail_ai_home") || return 1
    chown "$mail_ai_uid:$mail_ai_gid" "$mail_ai_home" || return 1
    [ "$(stat -c '%u:%g:%a' -- "$mail_ai_home")" = "$mail_ai_uid:$mail_ai_gid:700" ] || return 1
    mail_ai_owner_ready=yes
}

mail_ai_as_owner() {
    mail_ai_owner_guard || return "$?"
    [ "${mail_ai_owner_ready:-no}" = yes ] && [ "$#" -gt 0 ] || return 1
    setpriv --reuid="$mail_ai_uid" --regid="$mail_ai_gid" --init-groups \
        --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs \
        -- env HOME="$mail_ai_home" USER="$mail_ai_account" LOGNAME="$mail_ai_account" "$@"
}

mail_ai_owner_cleanup() {
    mail_ai_owner_ready=no
    if [ "${mail_ai_owner_group_created:-no}" = no ] \
        && [ "${mail_ai_owner_account_created:-no}" = no ] \
        && [ "${mail_ai_owner_home_created:-no}" = no ]; then
        return 0
    fi
    mail_ai_owner_guard || return "$?"
    [ "$mail_ai_account" = volparossa-mail-ai ] && [ "$mail_ai_home" = "$WORK/mail-ai-owner" ] || return 1
    if [ -e "$mail_ai_home" ] || [ -L "$mail_ai_home" ]; then
        [ "${mail_ai_owner_home_created:-no}" = yes ] && [ -d "$mail_ai_home" ] && [ ! -L "$mail_ai_home" ] \
            && [ -n "${mail_ai_owner_home_identity:-}" ] \
            && [ "$(stat -c '%d:%i' -- "$mail_ai_home")" = "$mail_ai_owner_home_identity" ] || return 1
    fi
    if [ "${mail_ai_owner_account_created:-no}" = yes ]; then
        if mail_ai_owner_current_entry=$(getent passwd "$mail_ai_account"); then
            [ -n "${mail_ai_owner_passwd_entry:-}" ] \
                && [ "$mail_ai_owner_current_entry" = "$mail_ai_owner_passwd_entry" ] || return 1
            userdel --remove "$mail_ai_account" || return 1
        else
            [ "$?" -eq 2 ] || return 1
        fi
        if getent passwd "$mail_ai_account" >/dev/null; then return 1; else
            [ "$?" -eq 2 ] || return 1
        fi
        mail_ai_owner_account_created=no
    fi
    if [ "${mail_ai_owner_group_created:-no}" = yes ]; then
        if mail_ai_owner_current_entry=$(getent group "$mail_ai_account"); then
            [ -n "${mail_ai_owner_group_entry:-}" ] \
                && [ "$mail_ai_owner_current_entry" = "$mail_ai_owner_group_entry" ] || return 1
            groupdel "$mail_ai_account" || return 1
        else
            [ "$?" -eq 2 ] || return 1
        fi
        if getent group "$mail_ai_account" >/dev/null; then return 1; else
            [ "$?" -eq 2 ] || return 1
        fi
        mail_ai_owner_group_created=no
    fi
    if [ "${mail_ai_owner_home_created:-no}" = yes ]; then
        if [ -e "$mail_ai_home" ] || [ -L "$mail_ai_home" ]; then
            [ -d "$mail_ai_home" ] && [ ! -L "$mail_ai_home" ] \
                && [ -n "${mail_ai_owner_home_identity:-}" ] \
                && [ "$(stat -c '%d:%i' -- "$mail_ai_home")" = "$mail_ai_owner_home_identity" ] || return 1
            rm -rf --one-file-system -- "$mail_ai_home" || return 1
        fi
        [ ! -e "$mail_ai_home" ] && [ ! -L "$mail_ai_home" ] || return 1
        mail_ai_owner_home_created=no
    fi
    return 0
}
