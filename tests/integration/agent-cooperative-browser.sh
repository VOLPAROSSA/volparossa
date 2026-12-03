#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# shellcheck disable=SC2154,SC2034

cooperative_proof_name=agent-cooperative-browser
if [ "${agent_cooperative_mail:-no}" = yes ]; then
    cooperative_proof_name=agent-cooperative-mail
fi

agent_cooperative_browser_python() {
    if [ "$cooperative_proof_name" = agent-cooperative-mail ]; then
        set -- --client mail "$@"
    elif [ "${agent_cooperative_browser_discovered:-no}" = yes ]; then
        set -- --trial discovered-360m "$@"
    fi
    python3 -B "$source_directory/tests/integration/agent-cooperative-browser.py" "$@"
}

agent_cooperative_mail_control_underlay() {
    for mail_control_index in 0 1 2; do
        content_provider_node "relay$mail_control_index" || return 1
        mail_control_ns=$provider_ns
        mail_control_ip=$provider_ip
        for mail_provider_slot in 0 1; do
            content_provider_node "relay$((4 + mail_provider_slot))" || return 1
            mail_control_link=cp$mail_provider_slot
            mail_provider_link=mc$mail_control_index$mail_provider_slot
            mail_control_subnet=10.247.$((21 + 2 * mail_control_index + mail_provider_slot))
            mail_control_filter=mail_$mail_control_index$mail_provider_slot
            ip -n "$mail_control_ns" link add "$mail_control_link" type veth \
                peer name "$mail_provider_link" netns "$provider_ns" || return 1
            ip -n "$mail_control_ns" address add "$mail_control_subnet.1/30" dev "$mail_control_link" || return 1
            ip -n "$provider_ns" address add "$mail_control_subnet.2/30" dev "$mail_provider_link" || return 1
            content_provider_filter_link "$mail_control_ns" "$mail_control_filter" "$mail_control_link" \
                "$mail_control_ip" "$provider_ip" || return 1
            content_provider_filter_link "$provider_ns" "$mail_control_filter" "$mail_provider_link" \
                "$provider_ip" "$mail_control_ip" || return 1
            ip -n "$mail_control_ns" link set "$mail_control_link" up || return 1
            ip -n "$provider_ns" link set "$mail_provider_link" up || return 1
            ip -n "$mail_control_ns" route add "$provider_ip/32" \
                via "$mail_control_subnet.2" dev "$mail_control_link" src "$mail_control_ip" || return 1
            ip -n "$provider_ns" route add "$mail_control_ip/32" \
                via "$mail_control_subnet.1" dev "$mail_provider_link" src "$provider_ip" || return 1
        done
    done
}

agent_cooperative_mail_start_control_observers() {
    [ -z "$MAIL_CONTROL_RELAY0_PID$MAIL_CONTROL_RELAY1_PID$MAIL_CONTROL_RELAY2_PID" ] || return 1
    content_provider_node relay4 || return 1
    mail_provider_ips=$provider_ip
    content_provider_node relay5 || return 1
    mail_provider_ips=$mail_provider_ips,$provider_ip
    for mail_control in relay0 relay1 relay2; do
        content_provider_node "$mail_control" || return 1
        mail_capture=$WORK/agent-cooperative-mail-control-$mail_control
        ip netns exec "$provider_ns" python3 "$WORK/bin/privacy-observer.py" \
            content-control "$mail_capture.json" "$mail_capture.ready" --content-providers \
            "--content-control=$provider_ip,$mail_provider_ips" cp0 cp1 \
            >"$mail_capture.log" 2>&1 &
        mail_capture_pid=$!
        case $mail_control in
            relay0) MAIL_CONTROL_RELAY0_PID=$mail_capture_pid ;;
            relay1) MAIL_CONTROL_RELAY1_PID=$mail_capture_pid ;;
            relay2) MAIL_CONTROL_RELAY2_PID=$mail_capture_pid ;;
        esac
        wait_observer "$mail_capture_pid" "$mail_capture.ready" || return 1
    done
}

agent_cooperative_mail_stop_control_observers() {
    set -- "$MAIL_CONTROL_RELAY0_PID" "$MAIL_CONTROL_RELAY1_PID" "$MAIL_CONTROL_RELAY2_PID"
    [ -n "$1" ] && [ -n "$2" ] && [ -n "$3" ] || return 1
    mail_capture_status=0
    kill -TERM "$@" || mail_capture_status=1
    for mail_capture_pid do
        wait "$mail_capture_pid" || mail_capture_status=1
    done
    MAIL_CONTROL_RELAY0_PID=; MAIL_CONTROL_RELAY1_PID=; MAIL_CONTROL_RELAY2_PID=
    [ "$mail_capture_status" -eq 0 ] || return 1
    cp -- "$WORK/agent-cooperative-mail-control-$provider_control_node.json" \
        "$WORK/content-provider-custody-fetch-control.json"
}

agent_cooperative_mail_route_diagnostic() {
    cooperative_control_status=0
    timeout --signal=TERM --kill-after=2s 5s "$binary_directory/volparossa" \
        --control-socket "$WORK/runtime-client/control/agent.sock" content status \
        >"$WORK/$cooperative_proof_name-current-control.private" 2>/dev/null \
        || cooperative_control_status=$?
    set --
    for cooperative_relay in relay0 relay1 relay2 relay3 relay4 relay5; do
        cooperative_relay_status=0
        timeout --signal=TERM --kill-after=2s 5s "$binary_directory/volparossa" \
            --control-socket "$WORK/runtime-$cooperative_relay/control/agent.sock" logs --limit 1000 \
            >"$WORK/$cooperative_proof_name-$cooperative_relay-events.private" 2>/dev/null \
            || cooperative_relay_status=$?
        set -- "$@" "$cooperative_relay_status"
    done
    agent_cooperative_browser_python route-diagnostic "$WORK" "$provider_baseline_ms" \
        "$cooperative_control_status" "$@"
}

agent_cooperative_browser_provision() {
    PHASE=$cooperative_proof_name-provision
    cooperative_root=$jobs_root/browser
    cooperative_state=$jobs_source/public-browser
    cooperative_socket=$jobs_source/public.sock
    cooperative_uid=$AGENT_UID
    cooperative_gid=$AGENT_GID
    cooperative_user=volparossa
    cooperative_group=volparossa
    cooperative_data=$jobs_source
    for cooperative_file in agent-cooperative-browser.py agent-cooperative-browser-pins.json \
        agent-private-task-browser-pins.json agent-public-document-smoke.py agent-document-synthesis.py; do
        install -o root -g root -m 0555 "$source_directory/tests/integration/$cooperative_file" "$WORK/bin/$cooperative_file"
    done
    set --
    if [ "$cooperative_proof_name" = agent-cooperative-mail ]; then
        cooperative_root=$mail_ai_home/browser
        cooperative_state=$mail_ai_home/tasks
        cooperative_socket=$mail_ai_home/public.sock
        cooperative_uid=$mail_ai_uid
        cooperative_gid=$mail_ai_gid
        cooperative_user=$mail_ai_account
        cooperative_group=$mail_ai_account
        cooperative_data=$mail_ai_home
        install -o root -g root -m 0444 "$source_directory/tests/integration/agent-cooperative-mail-pins.json" \
            "$WORK/bin/agent-cooperative-mail-pins.json"
        mail_ai_as_owner python3 -B "$WORK/bin/agent-cooperative-browser.py" --client mail provision "$WORK" \
            >"$WORK/$cooperative_proof_name-input.json" || fail COOPERATIVE_BROWSER_PROVISION_FAILED
    else
        if [ "${agent_cooperative_browser_discovered:-no}" = yes ]; then
            set -- --trial discovered-360m
        fi
        setpriv --reuid="$AGENT_UID" --regid="$AGENT_GID" --clear-groups \
            --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs \
            -- python3 -B "$WORK/bin/agent-cooperative-browser.py" "$@" provision "$WORK" \
            >"$WORK/$cooperative_proof_name-input.json" || fail COOPERATIVE_BROWSER_PROVISION_FAILED
    fi
    install -m 0600 "$cooperative_root/provision.json" "$WORK/$cooperative_proof_name-provision.json"
    for cooperative_part in venv model; do
        cooperative_name=document-model
        [ "$cooperative_part" != venv ] || cooperative_name=document-runtime
        if [ "$cooperative_proof_name" = agent-cooperative-mail ]; then
            cooperative_copy=$cooperative_data/$cooperative_name
            [ ! -e "$cooperative_copy" ] && [ ! -L "$cooperative_copy" ] \
                && cp --archive --reflink=auto -- "$jobs_root/provision/$cooperative_part" "$cooperative_copy" \
                && chown -hR -- "$cooperative_uid:$cooperative_gid" "$cooperative_copy" \
                || fail COOPERATIVE_BROWSER_OWNER_MODEL_FAILED
        else
            setpriv --reuid="$AGENT_UID" --regid="$AGENT_GID" --clear-groups \
                --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs \
                -- cp --archive --reflink=auto -- "$jobs_root/provision/$cooperative_part" "$jobs_source/$cooperative_name" \
                || fail COOPERATIVE_BROWSER_OWNER_MODEL_FAILED
        fi
    done
    install -d -o "$cooperative_uid" -g "$cooperative_gid" -m 0700 "$cooperative_state"
}

agent_cooperative_mail_prepare() {
    PHASE=agent-cooperative-mail-owner
    mail_ai_owner_prepare || fail COOPERATIVE_MAIL_OWNER_SETUP_FAILED
    mail_ai_as_owner sh -ec 'umask 077; set -C; head -c 48 /dev/urandom | base64 >"$1"' \
        sh "$mail_ai_home/passphrase" || fail COOPERATIVE_MAIL_OWNER_SIGNER_FAILED
    mail_ai_as_owner "$binary_directory/volparossa" init --identity "$mail_ai_home/identity.key" \
        --passphrase-file "$mail_ai_home/passphrase" \
        >"$WORK/agent-cooperative-mail-owner-init.private" || fail COOPERATIVE_MAIL_OWNER_SIGNER_FAILED
    mail_ai_as_owner "$binary_directory/volparossa" content recipient-key --identity "$mail_ai_home/identity.key" \
        --passphrase-file "$mail_ai_home/passphrase" \
        >"$WORK/agent-cooperative-mail-owner-key.private" || fail COOPERATIVE_MAIL_OWNER_SIGNER_FAILED
    jobs_publisher=$(jq -er '.identity_public_key_hex | select(test("^[0-9a-f]{64}$"))' \
        "$WORK/agent-cooperative-mail-owner-key.private") || fail COOPERATIVE_MAIL_OWNER_SIGNER_FAILED
    agent_cooperative_browser_provision
}

agent_cooperative_browser_run() {
    if [ "$cooperative_proof_name" != agent-cooperative-mail ]; then
        agent_cooperative_browser_provision
    fi
    cooperative_unit=volparossa-alpha-public-browser.service
    [ "$(unit_load_state "$cooperative_unit")" = not-found ] || fail COOPERATIVE_BROWSER_SERVICE_COLLISION
    jobs_units="$jobs_units $cooperative_unit"
    cooperative_hidden="$WORK/agent-jobs-user"
    for cooperative_node in relay3 relay4 relay5; do
        cooperative_hidden="$cooperative_hidden $WORK/state-$cooperative_node"
    done
    set -- --model-profile smollm2-135m-v1 --provider-key "$jobs_key_a" --provider-key "$jobs_key_b"
    if [ "${agent_cooperative_browser_discovered:-no}" = yes ]; then
        set -- --model-profile smollm2-360m-v1 --discover-peers --refine-incomplete --refinement-levels 4
    fi
    cooperative_network=NetworkNamespacePath=/run/netns/$CLIENT
    if [ "$cooperative_proof_name" = agent-cooperative-mail ]; then
        cooperative_network=PrivateNetwork=yes
        cooperative_hidden="$cooperative_hidden $WORK/state-client $WORK/credential-client"
    fi
    PHASE=$cooperative_proof_name-service
    systemd-run --no-block --unit="$cooperative_unit" --slice=system.slice --service-type=exec \
        --property=CollectMode=inactive --property=Restart=no --property=UMask=0077 \
        --property="User=$cooperative_user" --property="Group=$cooperative_group" --property=NoNewPrivileges=yes \
        --property=CapabilityBoundingSet= --property=AmbientCapabilities= \
        --property="$cooperative_network" \
        --property=PrivateMounts=yes --property=PrivateTmp=yes --property=PrivateDevices=yes \
        --property=ProtectSystem=strict --property=ProtectHome=yes \
        --property="ReadWritePaths=$cooperative_data" --property="InaccessiblePaths=$cooperative_hidden" \
        --property=KillMode=control-group --property=TimeoutStopSec=20s --property=RuntimeMaxSec=2700s \
        --property="StandardOutput=append:$WORK/$cooperative_proof_name-service.log" \
        --property="StandardError=append:$WORK/$cooperative_proof_name-service.err" \
        -- "$binary_directory/volparossa" --control-socket "$WORK/runtime-client/control/agent.sock" \
        compute public-serve --socket "$cooperative_socket" --state-parent "$cooperative_state" \
        --runtime-root "$cooperative_data/document-runtime" --model-root "$cooperative_data/document-model" \
        "$@" --identity "$cooperative_data/identity.key" \
        --passphrase-file "$cooperative_data/passphrase" --publisher-key "$jobs_publisher" \
        --max-seconds 600 --max-task-seconds 2400 --threads 2 --execute \
        || fail COOPERATIVE_BROWSER_SERVICE_FAILED
    cooperative_attempt=0
    while [ ! -S "$cooperative_socket" ]; do
        cooperative_attempt=$((cooperative_attempt + 1))
        [ "$cooperative_attempt" -le 100 ] || fail COOPERATIVE_BROWSER_SOCKET_UNAVAILABLE
        sleep 0.1
    done
    [ "$(stat -Lc '%a:%u' "$cooperative_socket")" = "600:$cooperative_uid" ] || fail COOPERATIVE_BROWSER_SOCKET_AUTHORITY
    PHASE=$cooperative_proof_name-panel
    content_custody_phase_start fetch
    if [ "$cooperative_proof_name" = agent-cooperative-mail ]; then
        set -- --pipe --property=PrivateNetwork=yes --property=PrivateTmp=yes --property=ProtectHome=yes \
            --property=ProtectSystem=strict --property="ReadWritePaths=$cooperative_root/build/cooperative-proof" \
            --property="InaccessiblePaths=$cooperative_data/identity.key $cooperative_data/passphrase" \
            -- python3 -B "$cooperative_root/tests/public_ai_thunderbird.py" \
            --archive "$cooperative_root/thunderbird.tar.xz" --xpi "$cooperative_root/build/volparossa-public-ai.xpi" \
            --core-socket "$cooperative_socket" --public-fixture "$cooperative_root/input.json" \
            --observer-directory "$cooperative_root/build/cooperative-proof"
        cooperative_driver_output=$WORK/$cooperative_proof_name-driver.private
    else
        agent_cooperative_browser_python account-home-prepare "$WORK" || fail COOPERATIVE_BROWSER_HOME_FAILED
        set -- -- python3 -B "$cooperative_root/scripts/smoke_cooperative_compute.py" \
            --stage "$cooperative_root/build/firefox-esr" --output "$cooperative_root/build/cooperative-proof" \
            --socket "$cooperative_socket" --input "$cooperative_root/input.json" --core-revision "$expected_commit"
        cooperative_driver_output=$WORK/$cooperative_proof_name-driver.log
    fi
    cooperative_driver_unit=volparossa-alpha-cooperative-browser.service
    [ "$(unit_load_state "$cooperative_driver_unit")" = not-found ] || fail COOPERATIVE_BROWSER_DRIVER_COLLISION
    jobs_units="$jobs_units $cooperative_driver_unit"
    timeout --signal=INT --kill-after=15s 2520s systemd-run --quiet --wait --collect \
        --unit="$cooperative_driver_unit" --service-type=exec \
        --property="User=$cooperative_user" --property="Group=$cooperative_group" \
        --property=SetLoginEnvironment=yes --property=NoNewPrivileges=yes --property=UMask=0077 \
        --property=CapabilityBoundingSet= --property=AmbientCapabilities= --property=KillMode=control-group \
        --property=TimeoutStopSec=20s --property=RuntimeMaxSec=2520s \
        "$@" >"$cooperative_driver_output" 2>"$WORK/$cooperative_proof_name-driver.err" &
    jobs_batch_pid=$!
    cooperative_observer_status=0
    set -- observe "$WORK" "$jobs_batch_pid"
    if [ "$cooperative_proof_name" = agent-cooperative-mail ]; then
        set -- "$@" "$binary_directory/volparossa" "$provider_baseline_ms"
    fi
    agent_cooperative_browser_python "$@" \
        >"$WORK/$cooperative_proof_name-observer.log" 2>"$WORK/$cooperative_proof_name-observer.err" \
        || cooperative_observer_status=$?
    if [ "$cooperative_observer_status" -ne 0 ]; then
        systemctl kill --signal=INT --kill-whom=all "$cooperative_driver_unit" 2>/dev/null || true
    fi
    cooperative_browser_status=0
    wait "$jobs_batch_pid" || cooperative_browser_status=$?
    jobs_batch_pid=
    # Observe existing fixed stage codes before services/private state are retired.
    # Only closed counts leave the guest; this complete bounded ring is not an export.
    cooperative_rpc_query_status=0
    "$binary_directory/volparossa" --control-socket "$WORK/runtime-client/control/agent.sock" \
        logs --limit 1000 >"$WORK/$cooperative_proof_name-rpc-events.private" \
        || cooperative_rpc_query_status=$?
    agent_cooperative_browser_python diagnostic "$WORK" "$cooperative_browser_status" "$cooperative_observer_status" \
        "$provider_baseline_ms" "$cooperative_rpc_query_status" \
        || fail COOPERATIVE_BROWSER_DIAGNOSTIC_FAILED
    if [ "$cooperative_proof_name" = agent-cooperative-mail ]; then
        agent_cooperative_mail_route_diagnostic || printf '%s\n' 'Mail relay diagnostics unavailable' >&2
    fi
    [ "$cooperative_observer_status" -eq 0 ] || fail COOPERATIVE_BROWSER_PEER_PROOF_FAILED
    [ "$cooperative_browser_status" -eq 0 ] || fail COOPERATIVE_BROWSER_PANEL_FAILED
    if [ "$cooperative_proof_name" = agent-cooperative-browser ]; then
        install -m 0600 "$cooperative_root/build/cooperative-proof/report.json" "$WORK/$cooperative_proof_name-panel.json"
    else
        benchmark_capture_paths content-custody-fetch-live mptcp || fail CUSTODY_LIVE_ROUTE_UNAVAILABLE
        stop_privacy_observers || fail CUSTODY_CAPTURE_INCOMPLETE
        agent_cooperative_mail_stop_control_observers || fail CUSTODY_CONTROL_CAPTURE_INCOMPLETE
    fi
    agent_cooperative_browser_python collect "$WORK" "$expected_commit" || fail COOPERATIVE_BROWSER_RESULT_JOIN_FAILED
    if [ "$cooperative_proof_name" = agent-cooperative-browser ]; then
        content_custody_phase_finish 6
    fi
    benchmark_disconnect_route agent-jobs || fail COOPERATIVE_BROWSER_ROUTE_CLEANUP_FAILED
    agent_jobs_stop || fail COOPERATIVE_BROWSER_SERVICE_CLEANUP_FAILED
    agent_jobs_cleanup || fail COOPERATIVE_BROWSER_PRIVATE_CLEANUP_FAILED
    agent_cooperative_browser_python evidence "$WORK" "$expected_commit" || fail COOPERATIVE_BROWSER_EVIDENCE_FAILED
    OBSERVED_BLOCKER=NONE
    PHASE=$cooperative_proof_name-complete
}

agent_cooperative_browser_finalize_report() {
    agent_cooperative_browser_python finalize "$WORK" "$expected_commit" \
        "$1" "$CLEANUP_COMPLETE" "$REMAINING_OWNED_OBJECTS" "$PHASE" "$OBSERVED_BLOCKER" || return 1
    cooperative_exports=$(agent_cooperative_browser_python export-names) || return 1
    for cooperative_name in $cooperative_exports; do
        cooperative_path=$WORK/$cooperative_name
        if [ -f "$cooperative_path" ] && [ ! -L "$cooperative_path" ]; then
            [ "$(wc -c <"$cooperative_path")" -le 1048576 ] || return 1
            install -o "$OUTPUT_UID" -g "$OUTPUT_GID" -m 0600 "$cooperative_path" "$output_directory/$cooperative_name"
        fi
    done
    agent_cooperative_browser_python report \
        "$WORK/$cooperative_proof_name-smoke.json" "$expected_commit"
}
