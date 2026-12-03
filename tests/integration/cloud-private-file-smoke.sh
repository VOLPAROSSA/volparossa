#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Sourced only by the explicit disposable KVM topology.
# shellcheck disable=SC2154,SC2034

packaged_cloud_client_identity() {
    package_agent_pid=$(systemctl show --property=MainPID --value volparossa-alpha-agent@client.service)
    case $package_agent_pid in ''|0|*[!0-9]*) return 1 ;; esac
    [ "$(readlink "/proc/$package_agent_pid/exe")" = /usr/bin/volparossa-agent ] || return 1
    package_socket=$WORK/runtime-client/control/agent.sock
    [ -S "$package_socket" ] && [ ! -L "$package_socket" ] || return 1
    printf '%s\n' "$package_agent_pid" "$(stat -Lc '%d:%i' "$package_socket")"
    sha256sum /usr/bin/volparossa /usr/bin/volparossa-agent "$WORK/state-client/identity.key"
}

cloud_private_file_run() {
    # Keep GnuPG's private Unix socket below sockaddr_un's path limit. This is
    # inside the exact disposable WORK tree, never an external /tmp shortcut.
    # WORK is root-owned 0755: the worker cannot rmdir a direct child there.
    # A short private parent lets the same owner remove its complete i tree.
    storage_owner_parent=$WORK/u
    storage_owner_directory=$storage_owner_parent/i
    storage_fixture_driver=cloud-private-file-smoke.py
    storage_restore_flows=48
    storage_phase_timeout_seconds=2400
    if [ -e "$storage_owner_parent" ] || [ -L "$storage_owner_parent" ]; then
        fail CLOUD_OWNER_PARENT_NOT_NEW
    fi
    longest_cloud_socket=$storage_owner_directory/w/catalog-read-xxxxxx/g-xxxxxxxx/S.gpg-agent
    [ "${#longest_cloud_socket}" -lt 104 ] || fail CLOUD_SOCKET_PATH_TOO_LONG
    install -d -o "$WORKER_UID" -g "$WORKER_GID" -m 0700 "$storage_owner_parent"
    [ "$CLOUD_SOURCE" = /opt/volparossa-cloud ] || fail CLOUD_SOURCE_INVALID
    [ "$CLOUD_NODE" = /opt/volparossa-node/bin/node ] || fail CLOUD_NODE_INVALID
    [ "$CLOUD_REVISION" = 63bba5d1163a69e1ee6b4218c9e7462d941f22f7 ] || fail CLOUD_REVISION_INVALID
    if [ ! -f "$CLOUD_SOURCE/provision.json" ] || [ -L "$CLOUD_SOURCE/provision.json" ]; then
        fail CLOUD_PROVISION_MISSING
    fi
    install -o root -g root -m 0600 "$CLOUD_SOURCE/provision.json" "$WORK/cloud-private-file-provision.json"
    case ${CLOUD_PACKAGED_STORAGE:-no} in
        no) ;;
        yes)
            packaged_cloud_client_identity >"$WORK/packaged-cloud-before" \
                || fail PACKAGED_CLOUD_CLIENT_IDENTITY_UNAVAILABLE
            ;;
        *) fail PACKAGED_CLOUD_MODE_INVALID ;;
    esac
    private_storage_fragments_run
    if [ "${CLOUD_PACKAGED_STORAGE:-no}" = yes ]; then
        packaged_cloud_client_identity >"$WORK/packaged-cloud-after" \
            || fail PACKAGED_CLOUD_CLIENT_IDENTITY_UNAVAILABLE
        cmp -s "$WORK/packaged-cloud-before" "$WORK/packaged-cloud-after" \
            || fail PACKAGED_CLOUD_CLIENT_CHANGED
        jq -e '.packaged_mail_attached_to_storage_client == true' \
            "$WORK/private-storage-fragments-prepare.json" >/dev/null || fail PACKAGED_CLOUD_MAIL_UNBOUND
        jq -n --arg agent "$(sha256sum </usr/bin/volparossa-agent | cut -d ' ' -f1)" '
          {schema_version:1,agent_sha256:$agent,same_client_process_and_socket:true,
           core_identity_preserved:true,mail_attached:true,protected_cloud_storage_completed:true}
        ' >"$WORK/cloud-private-file-packaged-shared-core.json"
    fi
    # The worker has proved private cleanup; root removes only the empty parent.
    rmdir "$storage_owner_parent" || fail CLOUD_OWNER_PARENT_CLEANUP_FAILED
}

cloud_private_file_finalize_report() {
    cloud_status=$1
    optional_json_evidence "$WORK/cloud-private-file-evidence.json" >"$WORK/handoff-report-evidence.part"
    optional_json_evidence "$WORK/a15-evidence.json" >"$WORK/handoff-report-host.part"
    jq -cn --arg revision "$expected_commit" --arg run "$RUN_ID" --arg phase "$PHASE" --arg blocker "$OBSERVED_BLOCKER" \
        --argjson status "$cloud_status" --slurpfile evidence "$WORK/handoff-report-evidence.part" \
        --slurpfile host "$WORK/handoff-report-host.part" --argjson complete "$CLEANUP_COMPLETE" \
        --argjson remaining "$REMAINING_OWNED_OBJECTS" '
      {schema_version:3,report_kind:"volparossa-cloud-private-file",source_revision:$revision,run_id:$run,
       phase:$phase,runner_exit_status:$status,cloud:$evidence[0],
       success:($status == 0 and $evidence[0].success == true and $complete and $remaining == 0 and $host[0].unchanged == true),
       observed_blocker:(if $blocker == "NONE" then null else $blocker end),
       cleanup:{complete:$complete,remaining_owned_objects:$remaining},host_state:($host[0] | del(.acceptance_id)),
       scope:"Pinned Cloud synthetic DAV import; source stopped, local ciphertext removed, A offline. Six real protected B/C file reconstructions: direct restore, encrypted catalog creation, actual published Web8 SDK full/range GET and two original Files UI Download actions through the same real owner-private Cloud read CLI. Authentication, metadata listing, ETag, logout, private browser cleanup, nonconsuming reads and all-copy deletion. No full OpenCloud accounts, writing, sharing, synchronization or general serverless availability proof."}' \
        >"$WORK/cloud-private-file-smoke.json" || return 1
    cloud_exports=$(python3 -B "$source_directory/tests/integration/cloud-private-file-smoke.py" export-names) || return 1
    for cloud_name in $cloud_exports; do
        cloud_artifact=$WORK/$cloud_name
        if [ -f "$cloud_artifact" ] && [ ! -L "$cloud_artifact" ]; then
            [ "$(wc -c <"$cloud_artifact")" -le 1048576 ] || return 1
            install -o "$OUTPUT_UID" -g "$OUTPUT_GID" -m 0600 "$cloud_artifact" "$output_directory/$cloud_name"
        fi
    done
    python3 -B "$source_directory/tests/integration/cloud-private-file-smoke.py" report \
        "$WORK/cloud-private-file-smoke.json" "$expected_commit"
}
