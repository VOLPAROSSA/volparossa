#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# A real third executor joins one followed workflow, only in the disposable guest.
# shellcheck disable=SC2154,SC2034

agent_jobs_peer_recovery_cli() {
    recovery_cli_pid=$(systemctl show --property=MainPID --value volparossa-alpha-agent@client.service)
    case $recovery_cli_pid in ''|0|*[!0-9]*) return 1 ;; esac
    # Two independent 600-second leases, bounded initial/replacement discovery,
    # and deterministic fixture cutover. Original worker/source TTLs do not change.
    timeout --signal=INT --kill-after=15s 1800s nsenter --target "$recovery_cli_pid" --mount --net \
        setpriv --reuid="$AGENT_UID" --regid="$AGENT_GID" --clear-groups \
        --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs \
        -- "$binary_directory/volparossa" --control-socket "$WORK/runtime-client/control/agent.sock" "$@"
}

agent_jobs_peer_recovery_filter() {
    printf '%s\n' 'Disposable Client namespace: block direct QUIC discovery to R3/R4/R5; keep R0/R1/R2 eligible control contacts. Three provider control links will carry authenticated discovery through the selected relay.'
    ip netns exec "$CLIENT" nft -f - <<'RULES'
table inet vpa_peer_recovery {
    chain input {
        type filter hook input priority -30; policy accept;
        iifname { "cr3", "cr4", "cr5" } udp sport 41000 drop
        iifname { "cr3", "cr4", "cr5" } udp dport 41000 drop
    }
    chain output {
        type filter hook output priority -30; policy accept;
        oifname { "cr3", "cr4", "cr5" } udp sport 41000 drop
        oifname { "cr3", "cr4", "cr5" } udp dport 41000 drop
    }
}
RULES
}

agent_jobs_peer_recovery_phase_start() {
    recovery_phase=$1
    capture_product_logs
    provider_baseline_ms=$(client_log_baseline_ms) || fail PEER_RECOVERY_BASELINE_MISSING
    start_privacy_observers "content-custody-peer-$recovery_phase-privacy" || fail PEER_RECOVERY_CAPTURE_FAILED
    content_provider_adaptive_start_control_observer "content-provider-adaptive-peer-$recovery_phase-control" \
        || fail PEER_RECOVERY_CONTROL_CAPTURE_FAILED
}

agent_jobs_peer_recovery_phase_finish() {
    benchmark_capture_paths "agent-jobs-peer-recovery-$recovery_phase-live" mptcp || fail PEER_RECOVERY_ROUTE_MISSING
    stop_privacy_observers || fail PEER_RECOVERY_CAPTURE_NOT_DRAINED
    content_provider_stop_control_observer || fail PEER_RECOVERY_CONTROL_NOT_DRAINED
}

# Require the actual default brokers to decline a signed fixed-contract package
# before the workflow creates an enrollment. The ordinary job below then uses them.
agent_jobs_peer_recovery_refusal() {
    refusal_root=$jobs_source/profile-refusal
    setpriv --reuid="$AGENT_UID" --regid="$AGENT_GID" --clear-groups --no-new-privs \
        sh -eu -c 'umask 077; mkdir "$1"; printf %s "Public fixture" >"$1/source"' sh "$refusal_root" || return 1
    agent_jobs_cli client content publish --input "$refusal_root/source" --name disposable-profile-source \
        --revision 1 --content-type text/plain --identity "$jobs_source/identity.key" \
        --passphrase-file "$jobs_source/passphrase" --cache "$refusal_root/source-cache" \
        --manifest "$refusal_root/source.pb" --lifetime-seconds 3600 >/dev/null || return 1
    setpriv --reuid="$AGENT_UID" --regid="$AGENT_GID" --clear-groups --no-new-privs \
        python3 -B - "$refusal_root" "$jobs_publisher" <<'PYTHON' || return 1
import json
from pathlib import Path
import sys
root = Path(sys.argv[1])
source = (root / "source").read_text()
package = {"version": 4, "visibility": "public", "license": "CC0-1.0",
           "source_manifest_hex": (root / "source.pb").read_bytes().hex(),
           "output_contract": "principle_assessment_v1", "inference": [
               {"question": "Assess this public subject.", "context": source,
                "start": 0, "end": len(source.encode())}]}
(root / "package").write_text(json.dumps(package))
(root / "plan").write_text(json.dumps({"version": 1, "packages": [
    {"publisher_key": sys.argv[2], "dataset": str(root / "package"),
     "dataset_manifest": str(root / "package.pb")}]}))
PYTHON
    agent_jobs_cli client content publish --input "$refusal_root/package" --name disposable-profile-task \
        --revision 1 --content-type application/vnd.volparossa.agent-principle.v4+json \
        --identity "$jobs_source/identity.key" --passphrase-file "$jobs_source/passphrase" \
        --cache "$refusal_root/package-cache" --manifest "$refusal_root/package.pb" --lifetime-seconds 1800 \
        >/dev/null || return 1
    capture_product_logs
    refusal_baseline=$(client_log_baseline_ms) || return 1
    if agent_jobs_peer_recovery_cli compute peer workflow --plan "$refusal_root/plan" \
        --discover-peers --directory "$refusal_root/workflow" --execute \
        >"$WORK/agent-jobs-peer-recovery-profile-output" 2>"$WORK/agent-jobs-peer-recovery-profile.err"; then
        return 1
    fi
    grep -Fq CONTENT_UNAVAILABLE "$WORK/agent-jobs-peer-recovery-profile.err" || return 1
    [ ! -e "$refusal_root/workflow" ] || return 1
    capture_product_logs
    awk -v since="$refusal_baseline" '$1 > since && $3 == "event=COMPUTE_DISCOVERY_PROFILE_MISMATCH" { print; matched=1 }
        END { exit !matched }' "$WORK/logs-client.txt" >"$WORK/agent-jobs-peer-recovery-profile-refusal.txt"
}

agent_jobs_peer_recovery_run() {
    recovery_script=$source_directory/tests/integration/agent-jobs-peer-recovery-smoke.py
    PHASE=agent-jobs-peer-recovery-enrollment
    setpriv --reuid="$AGENT_UID" --regid="$AGENT_GID" --clear-groups \
        --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs \
        -- python3 -B "$WORK/bin/agent-jobs-follow-smoke.py" prepare "$jobs_source" "$jobs_publisher" \
        || fail PEER_RECOVERY_PLAN_FAILED
    setpriv --reuid="$AGENT_UID" --regid="$AGENT_GID" --clear-groups \
        --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs \
        -- "$binary_directory/volparossa" content recipient-key --identity "$WORK/state-relay3/identity.key" \
        --passphrase-file "$WORK/credential-relay3/identity-passphrase" \
        >"$WORK/agent-jobs-relay3-public.json" || fail PEER_RECOVERY_NEW_KEY_FAILED
    agent_jobs_peer_recovery_refusal || fail PEER_RECOVERY_PROFILE_REFUSAL_UNPROVEN
    capture_product_logs
    model_baseline=$(client_log_baseline_ms) || fail PEER_RECOVERY_BASELINE_MISSING
    if agent_jobs_peer_recovery_cli compute peer workflow --plan "$jobs_source/follow-plan.json" \
        --discover-peers --model-profile smollm2-360m-v1 --directory "$jobs_source/unavailable-model" --execute \
        >"$WORK/agent-jobs-peer-recovery-other-model.out" 2>"$WORK/agent-jobs-peer-recovery-other-model.err"; then
        fail PEER_RECOVERY_UNAVAILABLE_MODEL_ACCEPTED
    fi
    grep -Fq CONTENT_UNAVAILABLE "$WORK/agent-jobs-peer-recovery-other-model.err" || fail PEER_RECOVERY_MODEL_REFUSAL_MISSING
    [ ! -e "$jobs_source/unavailable-model" ] || fail PEER_RECOVERY_MODEL_REFUSAL_ENROLLED
    capture_product_logs
    awk -v since="$model_baseline" '$1 > since && $3 == "event=COMPUTE_DISCOVERY_PROFILE_MISMATCH" { print; matched=1 }
        END { exit !matched }' "$WORK/logs-client.txt" >"$WORK/agent-jobs-peer-recovery-other-model-mismatch.txt" \
        || fail PEER_RECOVERY_MODEL_MISMATCH_MISSING
    agent_jobs_peer_recovery_phase_start initial
    # A single unchanged owner command discovers the initial two peers and later
    # a new third peer. No provider list or resume command is supplied after launch.
    agent_jobs_peer_recovery_cli compute peer workflow --batch-barrier --plan "$jobs_source/follow-plan.json" \
        --discover-peers --model-profile smollm2-135m-v1 --replace-peers --directory "$jobs_source/follow" \
        --follow --follow-poll-seconds 30 --max-batches 1 --max-seconds 600 --execute \
        >"$WORK/agent-jobs-peer-recovery-output.jsonl" 2>"$WORK/agent-jobs-peer-recovery-result.err" &
    jobs_batch_pid=$!
    PHASE=agent-jobs-peer-recovery-worker-loss
    python3 -B "$recovery_script" pause-after-loss "$WORK" "$jobs_batch_pid" \
        >"$WORK/agent-jobs-peer-recovery-observer.log" 2>"$WORK/agent-jobs-peer-recovery-observer.err" \
        || fail PEER_RECOVERY_ORIGINAL_RECEIPTS_MISSING
    agent_jobs_peer_recovery_phase_finish
    PHASE=agent-jobs-peer-recovery-new-executor
    printf '%s\n' 'Disposable guest: same owner is pidfd-paused after terminal original receipts; stop R4/R5 compute brokers, start real R3 with its original identity, then resume the same owner. This pause is fixture orchestration, not product behavior.'
    for recovery_node in relay4 relay5; do
        systemctl stop "volparossa-alpha-compute@$recovery_node.service" || fail PEER_RECOVERY_OLD_BROKER_STOP_FAILED
    done
    agent_jobs_broker relay3 || fail PEER_RECOVERY_NEW_BROKER_FAILED
    python3 -B "$recovery_script" cutover "$WORK" || fail PEER_RECOVERY_CUTOVER_INVALID
    agent_jobs_peer_recovery_phase_start replacement
    python3 -B "$recovery_script" continue-owner "$WORK" || fail PEER_RECOVERY_OWNER_RESUME_FAILED
    python3 -B "$recovery_script" observe-replacement "$WORK" \
        >>"$WORK/agent-jobs-peer-recovery-observer.log" 2>>"$WORK/agent-jobs-peer-recovery-observer.err" \
        || fail PEER_RECOVERY_NEW_WORKER_NOT_OBSERVED
    wait "$jobs_batch_pid" || fail PEER_RECOVERY_EXECUTION_INCOMPLETE
    jobs_batch_pid=
    python3 -B "$recovery_script" capture "$WORK" || fail PEER_RECOVERY_RETAINED_FILES_INVALID
    agent_jobs_peer_recovery_phase_finish
    benchmark_disconnect_route agent-jobs || fail PEER_RECOVERY_ROUTE_CLEANUP_FAILED
    agent_jobs_cleanup || fail PEER_RECOVERY_PRIVATE_CLEANUP_FAILED
    python3 -B "$recovery_script" evidence "$WORK" "$expected_commit" || fail PEER_RECOVERY_EVIDENCE_INVALID
    OBSERVED_BLOCKER=NONE
    PHASE=agent-jobs-peer-recovery-complete
}

agent_jobs_peer_recovery_finalize_report() {
    for recovery_log in "$WORK"/agent-jobs-peer-recovery-* "$WORK"/content-custody-peer-*-privacy-*.json \
        "$WORK"/content-provider-adaptive-peer-*-control.json "$WORK"/content-provider-adaptive-control-*.json; do
        [ ! -f "$recovery_log" ] || [ -L "$recovery_log" ] || \
            install -o "$OUTPUT_UID" -g "$OUTPUT_GID" -m 0600 "$recovery_log" "$output_directory/$(basename -- "$recovery_log")"
    done
    python3 -B "$source_directory/tests/integration/agent-jobs-peer-recovery-smoke.py" finalize "$WORK" "$expected_commit" \
        "$1" "$CLEANUP_COMPLETE" "$REMAINING_OWNED_OBJECTS" "$PHASE" "$OBSERVED_BLOCKER" || return 1
    install -o "$OUTPUT_UID" -g "$OUTPUT_GID" -m 0600 "$WORK/agent-jobs-peer-recovery-smoke.json" "$output_directory/agent-jobs-peer-recovery-smoke.json"
    python3 -B "$source_directory/tests/integration/agent-jobs-peer-recovery-smoke.py" report "$WORK/agent-jobs-peer-recovery-smoke.json" "$expected_commit"
}
