#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Boot the pinned Debian 13 image and run the production-helper alpha topology inside KVM.
# shellcheck disable=SC2317
set -eu

export LC_ALL=C
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077

mode=preview
approval=no
image_path=
mpquic_path=
package_path=
paired_mail_bundle=
shared_mail_bundle=
shared_mail_sha256=
shared_storage_apps=
shared_storage_mail_sha256=
shared_storage_cloud_sha256=
mail_update_runtime=
mail_update_runtime_sha256=
mail_scheduled_app=
mail_scheduled_app_sha256=
native_runtime_path=
host_tools_directory=
output_directory=
expected_commit=
scenario=alpha
studio_handoff=
studio_evidence_sha256=
image_handoff=
image_return=
image_revision=
code_bundle=
code_manifest_sha256=
browser_native_bundle=
browser_native_manifest_sha256=
browser_filter_bundle=
browser_filter_manifest_sha256=
cloud_owner_resume=no
map_traffic=no
bank_sha256=
weather_client_bundle=
weather_client_manifest_sha256=
weather_android_source=
weather_android_commit=
weather_client_version=
decoder_abi_inputs=
decoder_mode=historical-v1
decoder_mode_set=no
decoder_source=

guest_memory_for_scenario() {
    # These fixtures co-locate two 360M providers in one guest. Production
    # per-worker limits and the owner's spare-memory reserve stay unchanged.
    case $scenario in
        agent-reasoning|agent-private-conversation|agent-native-coding|agent-native-editor|agent-cooperative-code-proposal) printf '8192\n' ;;
        signal-backup|signal-backup-fragments|signal-mailbox) printf '6144\n' ;;
        agent-ready-dag|agent-model-planning|agent-model-task-graph|agent-policy-assessment|cloud-private-file|cloud-private-upload|agent-cooperative-browser|agent-cooperative-browser-discovered|agent-cooperative-mail|agent-cooperative-code) printf '6144\n' ;;
        *) printf '4096\n' ;;
    esac
}

image_input_identity() {
    stat -c '%d:%i:%u:%a:%h:%s:%z' -- "$1" "$1/receipt.json" "$1/snapshot.pgp"
}

release_image_source() {
    [ "$(image_input_identity "$1")" = "$2" ] || return 1
    [ "$(python3 -B "$HERE/image-topology-input.py" verify "$1")" = "$image_handoff_sha256" ] || return 1
    [ "$(sha256sum <"$1/receipt.json" | cut -d ' ' -f1)" = "$image_receipt_sha256" ] || return 1
    [ "$(image_input_identity "$1")" = "$2" ] || return 1
    rm -- "$1/snapshot.pgp" || return 1
    [ ! -e "$1/snapshot.pgp" ] && [ ! -L "$1/snapshot.pgp" ]
}

usage() {
    printf '%s\n' \
        'usage: tests/integration/run-alpha-topology-vm.sh --preview' \
        '       tests/integration/run-alpha-topology-vm.sh --execute --yes' \
        '         --image PATH --mpquic PATH --package PATH --output DIRECTORY' \
        '         --expected-commit SHA [--scenario alpha|datapath|reciprocity|reciprocity-private-dns|local-link|mixed-link|mpquic-growth|mptcp-growth|mptcp-refill|sharing|download-sharing|wifi-mesh|transaction-abci|wifi-link|uplink-link|crash-recovery|content|content-message|content-https|content-provider|protected-quote|private-storage-peer|private-storage-replicas|signal-backup|signal-backup-fragments|signal-mailbox|private-storage-handoff|private-storage-fragments|private-storage-maintenance|image-snapshot|cloud-private-file|cloud-private-upload|content-custody|content-repair|content-replication|content-mailbox|paired-mail|paired-mail-peers|dns-cache|agent-training|agent-owner-priority|agent-owner-cancel|speech-recognition|agent-private-task|agent-private-code|agent-private-conversation|agent-native-coding|agent-native-editor|agent-private-browser|browser-network|agent-reasoning|agent-artifact|agent-train-cycle|agent-train-loop|agent-artifact-quarantine|agent-jobs|agent-jobs-loss|agent-jobs-follow|agent-jobs-peer-recovery|agent-jobs-ready-queue|agent-jobs-package-queue|agent-public-task|agent-public-document|agent-cooperative-browser|agent-cooperative-browser-discovered|agent-cooperative-mail|agent-cooperative-code|agent-cooperative-code-proposal|agent-public-collection|agent-public-network-sources|agent-task-graph|agent-ready-dag|agent-model-planning|agent-model-task-graph|agent-successor-serving|agent-active-recovery|agent-adapter-aggregation|agent-autonomous-aggregation|agent-policy-assessment]' \
        '       paired-mail and paired-mail-peers also require --paired-mail-bundle PATH for its source-bound native Mail runtime.' \
        '       alpha accepts --shared-mail-bundle PATH SHA256 to verify packaged Mail attachment.' \
        '       cloud-private-file accepts --shared-storage-apps DIR MAIL_SHA256 CLOUD_SHA256.' \
        '       content-custody accepts --mail-update-runtime PATH --mail-update-runtime-sha256 SHA256 for the bound Mail trial.' \
        '       Add --mail-scheduled-app PATH --mail-scheduled-app-sha256 SHA256 for the user-timer trial.' \
        '       --package is required only for alpha; --mpquic is unnecessary for standalone Wi-Fi/model/private-browser/transaction-TEST proofs.' \
        '       agent-cooperative-code also requires --code-bundle DIRECTORY --code-manifest-sha256 SHA256.' \
        '       --native-runtime PATH is required for agent-native-coding or agent-native-editor (exact verified bundle).' \
        '       content-repair optionally accepts --studio-handoff DIRECTORY --studio-evidence-sha256 SHA256.' \
        '       image-snapshot optionally accepts --image-handoff DIRECTORY --image-return DIRECTORY --image-revision SHA.' \
        '       content-provider accepts --map-traffic for signed Map cold, offline and expired delivery.' \
        '       content-provider optionally accepts --browser-filter-bundle ARCHIVE --browser-filter-manifest-sha256 SHA256.' \
        '       Or --weather-client-bundle ARCHIVE --weather-client-manifest-sha256 SHA256 (one joined client per run).' \
        '       transaction-abci optionally accepts --bank-authorizer-sha256 SHA256 for the same-run source-built TEST authorizer.' \
        '       cloud-private-upload optionally accepts --cloud-owner-resume to exercise an interrupted real upload.' \
        '       Android profile 6 additionally requires --weather-android-source DIRECTORY (exact prepared hosted source).' \
        '       weather-decoder-abi defaults to historical-v1 with --decoder-abi-inputs DIRECTORY.' \
        '       --decoder-mode source-input-inventory requires --decoder-source DIRECTORY (fixed reviewed Weather source only).' \
        '       Native-editor, cooperative-code, content-provider and weather-decoder-abi accept --host-tools-directory PATH (verified workspace-only QEMU).'
    printf '%s\n' '       browser-network optionally accepts --host-tools-directory PATH --browser-native-bundle PATH'
}

print_plan() {
    printf '%s\n' \
        'VOLPAROSSA disposable alpha topology VM plan:' \
        '  verify the reviewed Debian 13 amd64 image by its pinned SHA-512;' \
        '  archive only the exact clean checked-out Git revision;' \
        '  verify/copy pinned mqvpn/xquic when the selected scenario uses it;' \
        '  boot one temporary KVM-only qcow2 overlay with QEMU user networking;' \
        '  install Debian build/runtime packages and build only required test binaries;' \
        '  run the selected proof in the guest (model jobs stay unprivileged);' \
        '  retrieve bounded non-secret logs and its machine-readable result;' \
        '  power off and discard the overlay, keys, seed and source archive.' \
        'No TAP, bridge, host route, firewall, DNS, sysctl or VPN state is changed.'
    printf 'Guest resources: 4 vCPUs, %s MiB RAM; model-worker limits are unchanged.\n' "$(guest_memory_for_scenario)"
    case $scenario in dns-cache|reciprocity-private-dns)
        printf '%s\n' \
            'Private-DNS outer uplink: read runner IPv6 addresses and one fixed-root route without sending packets;' \
            '  disable only QEMU outer usernet IPv6 if the kernel explicitly reports no route; unknown fails preflight;' \
            '  retain sanitized decision evidence; product and internal overlay IPv6 remain unchanged.'
        ;;
    esac
    if [ "$scenario" = weather-decoder-abi ]; then
        if [ "$decoder_mode" != historical-v1 ]; then
            if [ "$decoder_mode" = source-v1 ]; then
                printf '%s\n' 'Weather source-v1 ABI trial: fixed reviewed14-file payload and source record;' \
                    '  a second clean Debian13 guest prepares the same signed package environment without compilation;' \
                    '  relocated offline ABI, complete input/environment rechecks, no historical artifact fallback.'
                return
            fi
            if [ "$decoder_mode" = source-build ]; then
                printf '%s\n' 'Weather source build: requires the checked-in reviewed environment lock;' \
                    '  exact image/packages/sources, offline unprivileged bwrap build and upstream libaec tests;' \
                    '  bounded runner-local payload readback, metadata-only upload, no decoder admission.'
                return
            fi
            printf '%s\n' 'Weather source inventory: pinned Debian 13 guest and fixed signed snapshot;' \
                '  verify indexes and every .deb before guest-only installation; no compiler execution;' \
                '  export bounded unadmitted metadata and remove the disposable VM, package data and keys.'
            return
        fi
        printf '%s\n' \
            'Weather-decoder ABI: verify only the source-reviewed public artifact members before copying;' \
            '  install minimal Debian guest tools, then execute the admitted decoder unprivileged/offline;' \
            '  require ecCodes 2.44.0 and the exact nonconstant 496-point CCSDS probe (0 and 495);' \
            '  no core build, topology, weather-origin request, browser execution or production decoder admission.'
    elif [ "$scenario" = agent-reasoning ]; then
        printf '%s\n' \
            'Agent-reasoning: one explicit pinned 1.7B BF16 public worker, original 444-byte source/question;' \
            '  two threads, 600s worker deadline, retained actual answer/RSS/CPU and cleanup;' \
            '  separate pending semantic review; no EOS-to-quality or distributed-execution claim.'
    elif [ "$scenario" = agent-native-editor ]; then
        printf '%s\n' \
            'Native-editor: verify installed VSCodium inventory, source-built Codex runtime and exact Code extension;' \
            '  real headless editor command, scope consent and one-shot tool approvals in a disposable guest;' \
            '  private core Qwen inference, actual read/edit/test with independent result validation;' \
            '  no active host editor/profile/display, OpenAI fallback or synthetic model responses.'
    elif [ "$scenario" = agent-native-coding ]; then
        printf '%s\n' \
            'Native-coding: verify exact source-built Codex app-server and Code adapter bundle;' \
            '  preserve full native prompt and original notices; compute the new runtime binary digest;' \
            '  guest-only pinned Qwen, genuine model-chosen read/edit/test loop in a synthetic workspace;' \
            '  private 5GiB service, 2700s lifetime, unchanged 600s per-request limit and closed evidence;' \
            '  no OpenAI fallback, devhost model, remote-private compute or general coding-quality claim.'
    elif [ "$scenario" = agent-cooperative-code-proposal ]; then
        printf '%s\n' \
            'Public-code-proposal: exact committed Node-only owner driver, no local model planner;' \
            '  one real core-discovered Qwen3-0.6B executor, public v6 source and unchanged original tests;' \
            '  original EOS output, owner-approved edit/test, closed receipts and complete guest cleanup;' \
            '  no synthetic model response, private offload or general coding-quality claim.'
    elif [ "$scenario" = agent-cooperative-code ]; then
        printf '%s\n' \
            'Cooperative-code: capture an explicit hash-bound source-built OpenCode/Node bundle;' \
            '  native enrolled public tool -> real core -> two actual 135M peers over protected MPTCP;' \
            '  synthetic private planner only; no model-driven coding or confidential-peer claim;' \
            '  retain closed receipts, original result binding and full owned-state cleanup.'
    elif [ "$scenario" = agent-cooperative-browser-discovered ]; then
        printf '%s\n' \
            'Cooperative-browser-discovered: real Gecko consent UI -> public IPC -> core-discovered 360M peers;' \
            '  authenticated selection before fragment/synthesis work over protected MPTCP;' \
            '  exact browser pins, bounded resources, closed exports and owned-state cleanup; no answer-quality claim.'
    elif [ "$scenario" = agent-cooperative-mail ]; then
        printf '%s\n' \
            'Cooperative Mail: create and retire one disposable desktop account and its private files;' \
            '  pinned Thunderbird and the public compute service run under that account, separate from the network agent;' \
            '  verify package-equivalent control socket permissions, two discovered peers and live cancellation.'
    elif [ "$scenario" = agent-cooperative-browser ]; then
        printf '%s\n' \
            'Cooperative-browser: real Gecko consent UI -> separate public IPC -> two actual 135M peers;' \
            '  real document fragments and hierarchical synthesis over protected MPTCP, scoped live-task cancellation;' \
            '  exact browser source/runtime pins, closed proof exports and full owned-state cleanup.'
    elif [ "$scenario" = agent-private-conversation ]; then
        printf '%s\n' \
            'Private-conversation: exact Code client and pinned Qwen3-0.6B, two genuine model turns;' \
            '  first a model-selected read_file, then its correlated synthetic-file result and canary answer;' \
            '  private 5GiB service with swap disabled; unchanged worker/admission bounds and no forced reclaim;' \
            '  exact isolated inputs, closed diagnostics and full cleanup; not Codex app-server or edit/test proof.'
    elif [ "$scenario" = browser-network ]; then
        printf '%s\n' \
            'Browser-network: pinned Firefox ESR and privileged single-authority adapter, no model;' \
            '  two explicit owner grants over distinct real scoped MPTCP routes, normal origin TLS;' \
            '  exact streaming hashes, independent detach, per-path payload and privacy captures;' \
            '  disposable browser-UID loopback containment, not a product browser kill switch.'
    elif [ "$scenario" = agent-private-code ]; then
        printf '%s\n' \
            'Private-code: exact-commit Node PrivateCompute client to real private-serve and pinned 360M;' \
            '  one model provision, tiny synthetic-code input and actual isolated model worker;' \
            '  existing cancellation/owner controls, cleanup after client completion, no raw answer export;' \
            '  no Codex app-server, editor, tool-calling or general coding-quality claim.'
    elif [ "$scenario" = agent-private-browser ]; then
        printf '%s\n' \
            'Private-browser: exact-commit browser modules, pinned ESR runtime and pinned 360M CPU model;' \
            '  guest-only provisioning; one real sidebar EOS task after actual IPC cancel/disconnect;' \
            '  exact isolated input/model observation, cleanup before panel render and complete owned teardown;' \
            '  bounded sanitized proof only; no raw prompt/answer, native Firefox 157 build or remote-private claim.'
    elif [ "$scenario" = speech-recognition ]; then
        printf '%s\n' 'Isolated Debian 13 KVM guest: transcribe two newly synthesized local WAVs, grade both original responses and cancel a live worker.'
    elif [ "$scenario" = agent-private-task ]; then
        printf '%s\n' \
            'Private-task: v2 owner-local private-serve IPC over explicitly private fixture input;' \
            '  pinned 360M CPU worker with no peer/cache publication, unchanged device limits;' \
            '  one EOS task plus real cancellation/disconnect cleanup before result delivery;' \
            '  retain selected proof and the authorized synthetic test answer; remove guest job/model roots.'
    elif [ "$scenario" = agent-owner-cancel ]; then
        printf '%s\n' \
            'Owner-cancel: explicitly provision an isolated guest model, begin actual training;' \
            '  owner sends SIGINT only to its exact live CLI and observes worker/process teardown;' \
            '  unfinished work never becomes a completed checkpoint; no hardware or all-B01 claim.'
    elif [ "$scenario" = agent-training ] || [ "$scenario" = agent-owner-priority ]; then
        printf '%s\n' \
            'Agent-training scenario: only the CLI, official CPU wheels and pinned SmolLM2 135M;' \
            '  explicit private guest provisioning with a 3GiB budget; eight real LoRA optimizer updates;' \
            '  exact base/adapter hashes and reload, actual isolated worker namespaces and cleanup;' \
            '  no native MPQUIC, overlay topology, distributed training or better-answer claim.'
        if [ "$scenario" = agent-owner-priority ]; then
            printf '%s\n' \
                'Owner-priority: real bounded guest CPU pressure, validated same-worker paused/resumed ACKs;' \
                '  paused CPU ticks and unchanged model step, resumed updates/reload under original600s deadline;' \
                '  no owner-cancel, battery/thermal, all-activity or full-B01 claim.'
        fi
    elif [ "$scenario" = agent-ready-dag ]; then
        printf '%s\n' \
            '  Agent-ready-DAG: one shared dependency queue and explicit pinned 360M profile over a five-node public task graph;' \
            '    cooperatively pause the exact live B worker with its guest-only CPU PSI floor;' \
            '    require C to execute from A while B retains its original Running lease;' \
            '    continue B, require EOS-complete D/E, preserve completed offline receipts and full cleanup.'
    elif [ "$scenario" = agent-model-task-graph ]; then
        printf '%s\n' \
            'Agent-model-task-graph: one actual owner-local model chooses public tasks and their dependencies;' \
            '  validate and retain the exact bounded JSON proposal before protected peer execution;' \
            '  preserve model-selected questions and edges; join terminal answers under the original owner question;' \
            '  retain original planner/worker receipts across completed offline resume and cleanup;' \
            '  1800s owner within 3600s driver; no manual task plan, tools, private offload or quality claim.'
    elif [ "$scenario" = agent-model-planning ]; then
        printf '%s\n' \
            'Agent-model-planning: one actual owner-local model proposes public subquestions;' \
            '  validate and persist the bounded proposal before real protected peer execution;' \
            '  join the generated leaves under the exact original owner question;' \
            '  retain original planner/worker receipts across completed offline resume and cleanup;' \
            '  1800s owner within 3600s driver; no manual task plan, tools, private offload or quality claim.'
    elif [ "$scenario" = agent-policy-assessment ]; then
        printf '%s\n' \
            'Policy-assessment: four real 360M peer assessments of an exact public native subject;' \
            '  preserve original execution receipts, completed offline replay, packet and cleanup evidence;' \
            '  invalid/unknown output fails; no automatic production policy or full-B06 claim.'
    elif [ "$scenario" = agent-autonomous-aggregation ]; then
        printf '%s\n' \
            'Agent-autonomous-aggregation: R3/R4/R5 train and sign three public adapters, explicitly provisioned unchanged to R5;' \
            '  R4 train-loop cold-fetches the enrolled cohort and applies genuine aggregation/heldout comparison;' \
            '  activate only an approved aggregate, serve it and use its exact bytes for the next local training warmstart;' \
            '  preserve originals, damage approved local C extraction, restore original aggregate A and prove protected A inference;' \
            '  then damage A extraction: require blocked resume and withdrawn admission, never a base-model fallback;' \
            '  retain original expiry, source/worker/journal receipts, packets and full private/network cleanup;' \
            '  isolated 135M workers and 7200s driver bound; original worker/source limits remain unchanged.' \
            '  no Sybil, general-quality or complete-B05 claim.'
    elif [ "$scenario" = agent-adapter-aggregation ]; then
        printf '%s\n' \
            'Agent-adapter-aggregation: R3/R4/R5 train and sign three public adapters; unchanged supplier provisioning to R5;' \
            '  R4 cold-fetches and combines them, requires its heldout approval before original-signature publication;' \
            '  Client cold-imports the exact aggregate and performs actual inference, not an additional adoption comparison;' \
            '  isolated 135M workers, complete source/decision/packet receipts and private/network cleanup;' \
            '  3600s driver bound; no Sybil, general-quality or complete-B05 claim.'
    elif [ "$scenario" = agent-active-recovery ]; then
        printf '%s\n' \
            'Agent-active-recovery: train P and distinct-peer Q; compare Q independently before adoption;' \
            '  corrupt only local extracted Q, automatically restore original approved P and preserve the signed Q publication;' \
            '  retain original job receipts/expiry, verify restart idempotence and actual continued P-warmstart training;' \
            '  actual isolated 135M training/inference, protected peer work and full private/network cleanup;' \
            '  3600s driver bound; no classifier-quality, general recovery or full-alpha claim.'
    elif [ "$scenario" = agent-successor-serving ]; then
        printf '%s\n' \
            'Agent-successor-serving: real local learning activates an approved adapter for new protected peer work;' \
            '  require actual base and successor inference, independently copied immutable weights and exact model bindings;' \
            '  retain the original completed job receipt across idle-only activation and preserve original expiry;' \
            '  isolated guest execution, privacy captures and full private/network cleanup;' \
            '  3600s driver bound; no model-quality, global-trust or full-alpha claim.'
    elif [ "$scenario" = agent-task-graph ]; then
        printf '%s\n' \
            'Agent-task-graph: distinct public instructions share one signed original source;' \
            '  source tasks use two protected peer workers and shared provider slots;' \
            '  dependent instructions consume exact completed parent answers, including one-parent steps;' \
            '  retain original receipts across bounded continuation and completed offline resume;' \
            '  1800s owner within 3600s driver; no private tasks, autonomous planning or quality claim.'
    elif [ "$scenario" = agent-public-network-sources ]; then
        printf '%s\n' \
            'Agent-public-network-sources: one local and two exact signed native text sources form one collection;' \
            '  require one source cache hit and one protected fetch with unchanged publisher/name/manifest binding;' \
            '  preserve original-source versus compilation authority and exact byte provenance;' \
            '  execute real tokenizer, two protected peer workers, shared queues and hierarchical synthesis;' \
            '  remove original inputs and stop brokers, then resume complete retained receipts offline;' \
            '  1800s owner within 3600s driver; no external crawl, private-source or answer-quality claim.'
    elif [ "$scenario" = agent-public-collection ]; then
        printf '%s\n' \
            'Agent-public-collection: three explicit public documents become one signed owner compilation;' \
            '  preserve every original byte range separately from generated labels and metadata;' \
            '  execute real tokenizer, two explicit protected peer workers and hierarchical synthesis;' \
            '  remove original inputs and stop peers, then resume complete retained receipts offline;' \
            '  1800s owner within 3600s disposable guest driver; no discovery, private-AI or answer-quality claim.'
    elif [ "$scenario" = agent-public-document ]; then
        printf '%s\n' \
            'Agent-public-document: pinned isolated tokenizer splits an explicitly public document without truncation;' \
            '  sign original source and exact byte ranges; execute one package on two protected peer workers;' \
            '  synthesize one answer through at least two real peer-inference reduction levels, preserving all inputs;' \
            '  resume remaining bounded packages and then completed receipts with brokers and route stopped;' \
            '  actual source/range/result/capture evidence and cleanup, not private documents or answer quality.'
    elif [ "$scenario" = agent-public-task ]; then
        printf '%s\n' \
            'Agent-public-task: retrieve a selected signed source over protected paths into a fresh client cache;' \
            '  distribute one explicit public question over its original contexts on two real node workers;' \
            '  stop brokers and route, then reuse exact retained results with no new model work;' \
            '  real source/task/result/worker/capture evidence and complete cleanup; not full B03 or private AI.'
    elif [ "$scenario" = agent-jobs-package-queue ]; then
        printf '%s\n' \
            'Agent-jobs-package-queue: two signed public two-row packages share two actual protected brokers;' \
            '  pidfd-pause A0; free peer completes B0 then A1 and executes B1 while original A0 stays Running;' \
            '  preserve all source/model/expiry bindings and exact per-package receipts; resume with stopped brokers;' \
            '  fixture-only pause, 1800s owner within 3600s driver, four real workers and complete cleanup.'
    elif [ "$scenario" = agent-jobs-ready-queue ]; then
        printf '%s\n' \
            'Agent-jobs-ready-queue: one four-row public workflow and two actual protected brokers;' \
            '  pidfd-pause one guest worker; observe a free broker take a new row before the slow row finishes;' \
            '  require original Running lease, four exact results and an offline completed resume with no new work;' \
            '  fixture-only pause, 1800s owner within 3600s driver, unchanged worker/source TTL and full cleanup.'
    elif [ "$scenario" = agent-jobs-peer-recovery ]; then
        printf '%s\n' \
            'Agent-jobs-peer-recovery: one unchanged owner discovers two actual protected workers;' \
            '  inject one exact worker loss, retain original terminal receipts and pause owner for fixture cutover;' \
            '  stop original brokers, start a third node with its original identity, then resume the same owner;' \
            '  discover and run only missing work on that new peer; require separate captures and exact receipts;' \
            '  guest-only setup plus 1800s owner window within 3600s driver; no worker/source lease extension.'
    elif [ "$scenario" = agent-jobs-follow ]; then
        printf '%s\n' \
            'Agent-jobs-follow: one public workflow command continues through real worker loss;' \
            '  observe two isolated workers, terminate one exact guest worker through pidfd;' \
            '  retain completed output and immutable original leases, automatically retry only failed rows;' \
            '  observe the actual replacement on a different peer and full host-preserving cleanup;' \
            '  no manual resume, private offload, general planner or exactly-once execution claim.'
    elif [ "$scenario" = agent-jobs-loss ]; then
        printf '%s\n' \
            'Agent-jobs-loss scenario: reuse two provisioned node brokers and the protected public-job graph;' \
            '  pidfd-bound SIGKILL of one observed guest-only Python worker; require actual terminal receipts;' \
            '  explicitly resume only failed rows on the idle survivor, preserve original completed output;' \
            '  require real replacement process/input/lease and cleanup; no automatic or exactly-once claim.'
    elif [ "$scenario" = agent-jobs ]; then
        printf '%s\n' \
            'Agent-jobs scenario: provision once inside guest; two private runtime copies and independent node brokers;' \
            '  distribute disjoint signed public rows over protected paths, observe simultaneous actual workers;' \
            '  exact source/result hashes and cleanup; no automatic reassignment, private offload or full B03 claim.'
    elif [ "$scenario" = agent-artifact-quarantine ]; then
        printf '%s\n' \
            'Agent-artifact-quarantine: real training setup, then separately sign a bad adapter with one NaN value;' \
            '  another node fetches the artifact over protected paths, retains an exact local quarantine record;' \
            '  continue useful base training in the same loop, preserve ordinary updates and owner budgets;' \
            '  require original model/capture evidence and complete cleanup; no broad poisoning or global-ban claim.'
    elif [ "$scenario" = agent-train-loop ]; then
        printf '%s\n' \
            'Agent-train-loop: R5 signed seed/dataset; R4 protected import and two automatic warmstart cycles;' \
            '  pin a separately signed validation source before training, fetching exact bytes through protected paths;' \
            '  run real predecessor and candidate inference on the same second source after each cycle;' \
            '  require source-heldout and second-source improvement before replacing the seed/latest or publishing;' \
            '  require a fresh Client to discover an approved peer update, compare it against the base, adopt and train;' \
            '  five additional isolated workers, protected original transfers and gated Client publication; no copied seed;' \
            '  if any successor is approved, a different Client imports it over protected paths and runs inference;' \
            '  rejected candidates stay local and reclaimable; exact actual outcomes and cleanup are required;' \
            '  repeated training and selection sets, not an independent test benchmark, general quality or full B05.'
    elif [ "$scenario" = agent-train-cycle ]; then
        printf '%s\n' \
            'Agent-train-cycle: complete protected distinct-node adapter transfer, then stop providers;' \
            '  exact chosen unexpired dataset from agent cache plus readonly imported adapter;' \
            '  eight Client warmstart updates, changed local bundle, unchanged base and complete cleanup;' \
            '  no autonomous learning, automatic publication, global freshness or quality claim.'
    elif [ "$scenario" = agent-artifact ]; then
        printf '%s\n' \
            'Agent-artifact scenario: one producer node genuinely trains with pinned private guest model/runtime;' \
            '  its own agent publishes the signed public dataset and adapter; original trainer files/key are removed;' \
            '  restart the producer; a different Client fetches over protected MPTCP and explicitly reuses received weights;' \
            '  exact object/parameter hashes, isolated inference, cache-only replay and cleanup;' \
            '  no distributed optimization, base-model distribution, quality or full-alpha claim.'
    elif [ "$scenario" = dns-cache ]; then
        printf '%s\n' \
            'DNS-cache scenario: download only fresh bounded signed DNS wire data from literal dns.google HTTPS;' \
            '  extra private-Unbound preflight builds a fixed worker from checked guest dependencies;' \
            '  live signed/unsigned/bogus recursion and owned timeout/cancel cleanup, not a normal-route proof;' \
            '  validate built-in roots, then normal Client single-Relay protected DNS to two actual Exits;' \
            '  upstream A, peer B with no recursive upstream, local B after A shutdown, unsigned fallback;' \
            '  exact control-only Exit peer link, 35 drained physical captures and unchanged guest state.'
    elif [ "$scenario" = content-replication ]; then
        printf '%s\n' \
            'Content-replication scenario: Relay4 also consumes P and opportunistically retains unrelated Q;' \
            '  exact two protected relay paths, real physical-interface accounting, fresh private cache;' \
            '  stop the original provider, then Client retrieves Q from Relay4 with independent publisher trust;' \
            '  complete role-specific captures and cleanup; no full C03/C04, browser or speed claim.'
    elif [ "$scenario" = paired-mail-peers ]; then
        printf '%s\n' 'Two independent Core clients exchange paired Mail through separate protected routes and verify both signed provider acknowledgements.'
    elif [ "$scenario" = paired-mail ]; then
        printf '%s\n' 'Run two signed Mail deposit/fetch phases through protected MPTCP routes with native Signal and Stalwart.'
    elif [ "$scenario" = content-mailbox ]; then
        printf '%s\n' \
            'Mailbox scenario: two independently trusted providers; normal invite/enroll/send/receive CLI;' \
            '  remove sender application keys/input, disconnect, reopen one durable provider cache;' \
            '  fresh protected owner route, no manifest/ID input, exact plaintext/two ACKs/empty second receive;' \
            '  both identities share one Client agent; complete privacy and cleanup, no independent sender-node/full-C07 claim.'
    elif [ "$scenario" = protected-quote ]; then
        printf '%s\n' \
            'Protected-quote: real signed device-unavailable refusal through the production provider route;' \
            '  wrong-requester and one-attempt exhaustion guards, physical captures and bounded VM cleanup;' \
            '  no synthetic firmware, positive hardware quote, private work or two-subflow bulk claim.'
    elif [ "$scenario" = content-provider ]; then
        printf '%s\n' \
            'Content-provider scenario: two of Relay3/4/5 serve disjoint caches, excluding the current control relay;' \
            '  two disposable UDP41000-only broker-provider links with exact route and drained capture evidence;' \
            '  actual generic DHT/control-relay discovery and protected MPTCP reconstruction after publisher removal;' \
            '  exact policy-only DNS destinations, isolated Client files, both provider PeerIds and complete privacy/cleanup;' \
            '  separate late complementary-provider phase: first one-offer snapshot, bounded gate, real rediscovery and no retry substitution;' \
            '  cooperative-origin HTTPS same-object complete/missing-ranges cases; no general NAT/browser HTTPS/full-C02 claim.'
    elif [ "$scenario" = cloud-private-upload ]; then
        printf '%s\n' \
            'Cloud-private-upload: pinned original Files/Uppy UI, real encryption and protected fragments;' \
            '  source off, restart owner service, remove local ciphertext, provider A offline;' \
            '  two real UI downloads, exact quota, all-copy retirement and joined private cleanup.'
    elif [ "$scenario" = cloud-private-file ]; then
        printf '%s\n' \
            'Cloud-private-file: pinned Cloud CLI, authenticated synthetic DAV import and real GPG;' \
            '  stop the source, use actual protected fragment providers, remove local ciphertext;' \
            '  stop provider A, restore and decrypt twice, delete every lease and prove cleanup;' \
            '  no running OpenCloud server, web client or general serverless availability claim.'
    elif [ "$scenario" = image-snapshot ]; then
        printf '%s\n' \
            'Image-snapshot: exact-commit Image CLI and pinned Node 24, with guest-only GnuPG;' \
            '  encrypt synthetic quiesced snapshot, spread signed fragments across protected MPTCP providers;' \
            '  lose one provider, restore twice, decrypt into new directories and verify original bytes;' \
            '  owner keys never go to peers; no running Immich/database restore or mobile/web service claim.'
    elif [ "$scenario" = private-storage-maintenance ]; then
        printf '%s\n' \
            'Private-storage-maintenance: finite owner authority and actual idle core turns;' \
            '  renewal, foreground preemption, core restart/reconnect, owner stop/resume;' \
            '  protected repair, two B/C restores, retained charges and exact private/host cleanup.'
    elif [ "$scenario" = private-storage-fragments ]; then
        printf '%s\n' \
            'Private-storage-fragments scenario: four signed fragments, two copies across three protected MPTCP providers;' \
            '  source removal, provider A stopped, two complete B/C reconstructions and unchanged subset-only custody;' \
            '  exact owned-store reopen, explicit all-copy deletion and original private/host cleanup.'
    elif [ "$scenario" = private-storage-handoff ]; then
        printf '%s\n' \
            'Private-storage-handoff scenario: three pinned providers over ordinary protected MPTCP/TLS;' \
            '  retain pending physical charge, resume A/B -> B/C with verified C restore before Delete(A);' \
            '  independently restore B/C after source removal, bounded six-phase captures and exact cleanup.'
    elif [ "$scenario" = signal-mailbox ]; then
        printf '%s\n' 'Stage exact pinned Signal source and run two standalone Desktops over independently served protected mailbox routes.'
    elif [ "$scenario" = signal-backup-fragments ]; then
        printf '%s\n' \
            'Signal-backup-fragments: real Signal encrypted backup export/import with eight encrypted fragment copies;' \
            '  three real providers, source ciphertext removed, provider A stopped before native restore/import;' \
            '  repeated core restoration, physical quota, all-copy retirement and complete private cleanup;' \
            '  exact separate source pins, 32 GiB disposable disk; no server-free messaging claim.'
    elif [ "$scenario" = signal-backup ]; then
        printf '%s\n' \
            'Signal-backup: explicitly provision exact chat/Signal/Node/native inputs only inside the disposable guest;' \
            '  compile offline, run one real Signal encrypted backup export/import under an app UID and Xvfb;' \
            '  use two real storage peers through protected relay paths; no direct provider or Internet app traffic;' \
            '  retain closed sanitized proof only, never raw native logs, grants, keys or backup content;' \
            '  32 GiB disposable disk; no Signal account, independent-hardware or full-alpha claim.'
    elif [ "$scenario" = private-storage-replicas ]; then
        printf '%s\n' \
            'Private-storage-replicas scenario: two independently pinned stores over normal protected MPTCP/TLS;' \
            '  actual first service withdrawal, source removal, two survivor restores and retained 2x payload charge;' \
            '  reopen first store, delete one copy while survivor remains restorable, final zero usage and cleanup.'
    elif [ "$scenario" = private-storage-peer ]; then
        printf '%s\n' \
            'Private-storage-peer scenario: one independent provider over normal protected MPTCP/TLS;' \
            '  explicit owner grant, multi-chunk upload/retry, same-store reopen, two non-consuming restores;' \
            '  renewal/deletion, sanitized evidence and exact cleanup; not Signal encryption or replication.'
    elif [ "$scenario" = content-custody ]; then
        printf '%s\n' \
            'Content-custody scenario: automatic discovery selects two holders from three independent providers;' \
            '  stop one holder service, restore redundancy on the third, retain original signed observations;' \
            '  TERM/reap the owner app, remove original source, then fresh protected name-based retrieval;' \
            '  complete boundary captures/cleanup; Client node stays online, no future availability/full-alpha claim.'
    elif [ "$scenario" = content-repair ]; then
        printf '%s\n' \
            'Content-repair scenario: restart with a healthy partial public replica journal and no route;' \
            '  original source is gone; idle production repair opens a protected route and fills missing chunks;' \
            '  verify fresh retrieval after the supplier stops; not initial network placement or full alpha.'
    elif [ "$scenario" = content-https ]; then
        printf '%s\n' \
            'Content-https scenario: genuine application TLS origin metadata, partial peer chunks and origin fallback;' \
            '  all nine streams traverse existing MPTCP/TLS/WireGuard; fixture-only app trust, no interception CA;' \
            '  exact captures/cleanup, no browser, peer-discovery, speed or full-C08 claim.'
    elif [ "$scenario" = content-message ]; then
        printf '%s\n' \
            'Content-message scenario: temporary application-owned 0600 recipient key, ciphertext-only replicas;' \
            '  two real protected fetches, intended-recipient decryption and wrong-recipient rejection;' \
            '  remove temporary key/plaintext and verify unchanged guest; no mailbox/product-key/C07 claim.'
    elif [ "$scenario" = content ]; then
        printf '%s\n' \
            'Content scenario: two disjoint replica processes, publisher removed before retrieval;' \
            '  native signed chunks through the existing protected MPTCP route and exact authorized destination;' \
            '  separate content-network-smoke.json; no HTTPS, node-diversity or full-alpha claim.'
    elif [ "$scenario" = alpha ]; then
        printf '%s\n' \
            'Alpha scenario: verify/copy the exact candidate Debian package and prove' \
            '  install, doctor, start, upgrade and removal inside the guest first.'
    elif [ "$scenario" = crash-recovery ]; then
        printf '%s\n' \
            'Crash-recovery scenario: real held MPTCP application, exact A14 forced crashes and helper restart;' \
            '  A15 unchanged host state and zero owned references; A01-A13 and packaging are not executed.'
    elif [ "$scenario" = wifi-link ]; then
        printf '%s\n' \
            'Wi-Fi link scenario: exact generic guest kernel and two simulated radios; agent-created mesh;' \
            '  mDNS bootstrap, protected consume/GIVE plus retained Ethernet; no physical radio or capacity claim.'
    elif [ "$scenario" = transaction-abci ]; then
        printf '%s\n' \
            'Transaction TEST scenario: exact source-built Comet and Rust ABCI, four private validators/stores;' \
            '  signed conflicting spends and commit, real 3/1 and 2/2 namespace partitions, rejoin and crash recovery;' \
            '  unchanged 4 CPU / 4096 MiB / 16 GiB guest and 2400s driver budget; complete owned-state cleanup;' \
            '  not Byzantine equivocation, overlay transport, independent clients or real financial settlement.'
    elif [ "$scenario" = wifi-mesh ]; then
        printf '%s\n' \
            'Wi-Fi mesh scenario: install one exact hash-verified official generic guest kernel and reboot once;' \
            '  real MeshOwner hwsim association, UDP/counters and cleanup, not physical Wi-Fi or full overlay proof.'
    elif [ "$scenario" = mptcp-refill ]; then
        printf '%s\n' \
            'MPTCP-refill: one 256 MiB same-socket download; two initial paths and one observed warm path.' \
            'Impair only disposable links, retire the ineffective warm path, then expose R4 capacity 1 to 32 Mbps.' \
            'Require fresh fourth helper path and R4 payload without replacing the MPTCP meta socket; exact hashes/cleanup, no speed claim.'
    elif [ "$scenario" = mptcp-growth ]; then
        printf '%s\n' \
            'MPTCP-growth: one live TCP download over TLS 1.3 and real kernel MPTCP.' \
            'Start two active relay paths plus one reserved warm path; inject loss only on an owned download-direction test link.' \
            'Require two-to-three concurrent data-carrying subflows in the same connection, all six WireGuard legs and the complete payload hash.' \
            'Remove the owned loss qdisc, disconnect, and verify full cleanup and unchanged host state; no throughput or complete-alpha claim.'
    elif [ "$scenario" = mpquic-growth ]; then
        printf '%s\n' \
            'MPQUIC-growth scenario: same-route real HTTP/3, two active paths plus one reserved warm path;' \
            '  fixed 15% loss on one owned Relay veth, actual two-to-three payload growth and all six WireGuard legs;' \
            '  exact hashes, route retirement and unchanged guest state; no speed or full-alpha claim.'
    elif [ "$scenario" = mixed-link ]; then
        printf '%s\n' \
            'Mixed-link scenario: real HTTP/3 over genuine two-path MPQUIC through LAN/public Relays;' \
            '  compare bounded WAN-only and LAN+WAN HTTP/3 throughput with exact paths, hashes and cleanup;' \
            '  no physical-radio, arbitrary-link speed or packaging claim.'
    elif [ "$scenario" = download-sharing ]; then
        printf '%s\n' \
            'Download-sharing scenario: exact Relay receive counters plus authenticated adjacent sender budgets;' \
            '  real protected download, same-link owner contention, recovery, privacy and cleanup;' \
            '  separate download-sharing-smoke.json; no upload-sharing or full-alpha evidence substitution.'
    elif [ "$scenario" = sharing ]; then
        printf '%s\n' \
            'Sharing scenario: genuine Exit contribution and owner upload on one shared veth;' \
            '  actual contention, recovery and exact cleanup; no download/radio or packaging claim.'
    elif [ "$scenario" = uplink-link ]; then
        printf '%s\n' \
            'Uplink-link scenario: same-daemon independent egress loss and restoration, actual fallback UDP;' \
            '  exact new contexts, local contribution, packet/privacy and cleanup proof; no packaging claim.'
    elif [ "$scenario" = local-link ]; then
        printf '%s\n' \
            'Local-link scenario: offline RFC1918 consumer, two LAN Relay contacts and WAN Exit;' \
            '  concurrent real consumption and LAN relay contribution, not radio or aggregate capacity; packaging is skipped.'
    elif [ "$scenario" = reciprocity-private-dns ]; then
        printf '%s\n' \
            'Reciprocity-private-dns: four real simultaneous client/relay/exit nodes;' \
            '  provision private Unbound only inside the guest; no standalone preflight verdict;' \
            '  owned TAP uplinks, authorized lookup/local cache reuse and app DNS escape checks;' \
            '  retain reciprocal and private-DNS reports, cleanup and unchanged host state.'
    elif [ "$scenario" = reciprocity ]; then
        printf '%s\n' \
            'Reciprocity scenario: simultaneous client/relay/exit datapaths;' \
            '  package/release checks are skipped, not reported as passed.'
    else
        printf '%s\n' \
            'Datapath scenario: run the full A01-A15 functional topology;' \
            '  package/release checks are skipped, not reported as passed.'
    fi
}

while [ "$#" -gt 0 ]; do
    case $1 in
        --preview) mode=preview ;;
        --execute) mode=execute ;;
        --yes) approval=yes ;;
        --studio-handoff|--studio-evidence-sha256)
            [ "$#" -ge 2 ] || exit 64
            case $1 in --studio-handoff) studio_handoff=$2 ;; *) studio_evidence_sha256=$2 ;; esac
            shift ;;
        --image-handoff|--image-return|--image-revision)
            [ "$#" -ge 2 ] && [ -n "$2" ] || exit 64
            case $1 in
                --image-handoff) [ -z "$image_handoff" ] || exit 64; image_handoff=$2 ;;
                --image-return) [ -z "$image_return" ] || exit 64; image_return=$2 ;;
                --image-revision) [ -z "$image_revision" ] || exit 64; image_revision=$2 ;;
            esac
            shift ;;
        --scenario)
            [ "$#" -ge 2 ] || { usage >&2; exit 64; }
            scenario=$2
            case $scenario in weather-decoder-abi|alpha|datapath|reciprocity|reciprocity-private-dns|local-link|mixed-link|mpquic-growth|mptcp-growth|mptcp-refill|sharing|download-sharing|wifi-mesh|transaction-abci|wifi-link|uplink-link|crash-recovery|content|content-message|content-https|content-provider|protected-quote|private-storage-peer|private-storage-replicas|signal-backup|signal-backup-fragments|signal-mailbox|private-storage-handoff|private-storage-fragments|private-storage-maintenance|image-snapshot|cloud-private-file|cloud-private-upload|content-custody|content-repair|content-replication|content-mailbox|paired-mail|paired-mail-peers|dns-cache|agent-training|agent-owner-priority|agent-owner-cancel|speech-recognition|agent-private-task|agent-private-code|agent-private-conversation|agent-native-coding|agent-native-editor|agent-private-browser|browser-network|agent-reasoning|agent-artifact|agent-train-cycle|agent-train-loop|agent-artifact-quarantine|agent-jobs|agent-jobs-loss|agent-jobs-follow|agent-jobs-peer-recovery|agent-jobs-ready-queue|agent-jobs-package-queue|agent-public-task|agent-public-document|agent-cooperative-browser|agent-cooperative-browser-discovered|agent-cooperative-mail|agent-cooperative-code|agent-cooperative-code-proposal|agent-public-collection|agent-public-network-sources|agent-task-graph|agent-ready-dag|agent-model-planning|agent-model-task-graph|agent-successor-serving|agent-active-recovery|agent-adapter-aggregation|agent-autonomous-aggregation|agent-policy-assessment) ;; *) usage >&2; exit 64 ;; esac
            shift
            ;;
        --code-bundle)
            if [ "$#" -lt 2 ] || [ -n "$code_bundle" ]; then usage >&2; exit 64; fi
            code_bundle=$2
            shift
            ;;
        --bank-authorizer-sha256)
            [ "$#" -ge 2 ] && [ -z "$bank_sha256" ] || exit 64
            bank_sha256=$2
            case $bank_sha256 in ''|*[!0-9a-f]*) exit 64 ;; esac
            [ "${#bank_sha256}" -eq 64 ] || exit 64
            shift ;;
        --cloud-owner-resume) cloud_owner_resume=yes ;;
        --map-traffic) [ "$map_traffic" = no ] || exit 64; map_traffic=yes ;;
        --browser-filter-bundle)
            if [ "$#" -lt 2 ] || [ -n "$browser_filter_bundle" ] || [ -z "$2" ]; then usage >&2; exit 64; fi
            browser_filter_bundle=$2
            shift
            ;;
        --browser-filter-manifest-sha256)
            if [ "$#" -lt 2 ] || [ -n "$browser_filter_manifest_sha256" ] || [ -z "$2" ]; then usage >&2; exit 64; fi
            browser_filter_manifest_sha256=$2
            shift
            ;;
        --weather-client-bundle)
            if [ "$#" -lt 2 ] || [ -n "$weather_client_bundle" ] || [ -z "$2" ]; then usage >&2; exit 64; fi
            weather_client_bundle=$2
            shift
            ;;
        --weather-client-manifest-sha256)
            if [ "$#" -lt 2 ] || [ -n "$weather_client_manifest_sha256" ] || [ -z "$2" ]; then usage >&2; exit 64; fi
            weather_client_manifest_sha256=$2
            shift
            ;;
        --weather-android-source)
            if [ "$#" -lt 2 ] || [ -n "$weather_android_source" ] || [ -z "$2" ]; then usage >&2; exit 64; fi
            weather_android_source=$2
            shift
            ;;
        --decoder-abi-inputs)
            if [ "$#" -lt 2 ] || [ -n "$decoder_abi_inputs" ] || [ -z "$2" ]; then usage >&2; exit 64; fi
            decoder_abi_inputs=$2
            shift
            ;;
        --decoder-mode)
            [ "$#" -ge 2 ] && [ "$decoder_mode_set" = no ] || exit 64
            case $2 in historical-v1|source-input-inventory|source-build|source-v1) ;; *) exit 64 ;; esac
            decoder_mode=$2
            decoder_mode_set=yes
            shift
            ;;
        --decoder-source)
            [ "$#" -ge 2 ] && [ -z "$decoder_source" ] && [ -n "$2" ] || exit 64
            decoder_source=$2
            shift
            ;;
        --code-manifest-sha256)
            if [ "$#" -lt 2 ] || [ -n "$code_manifest_sha256" ]; then usage >&2; exit 64; fi
            code_manifest_sha256=$2
            shift
            ;;
        --image)
            [ "$#" -ge 2 ] || { usage >&2; exit 64; }
            image_path=$2
            shift
            ;;
        --browser-native-manifest-sha256)
            [ "$#" -ge 2 ] && [ -z "$browser_native_manifest_sha256" ] || { usage >&2; exit 64; }
            browser_native_manifest_sha256=$2
            case $browser_native_manifest_sha256 in *[!0-9a-f]*) exit 64 ;; esac
            [ "${#browser_native_manifest_sha256}" -eq 64 ] || exit 64
            shift
            ;;
        --browser-native-bundle)
            [ "$#" -ge 2 ] || { usage >&2; exit 64; }
            browser_native_bundle=$2
            shift
            ;;
        --mpquic)
            [ "$#" -ge 2 ] || { usage >&2; exit 64; }
            mpquic_path=$2
            shift
            ;;
        --paired-mail-bundle)
            if [ "$#" -lt 2 ] || [ -n "$paired_mail_bundle" ]; then usage >&2; exit 64; fi
            paired_mail_bundle=$2
            shift
            ;;
        --shared-mail-bundle)
            if [ "$#" -lt 3 ] || [ -n "$shared_mail_bundle" ] || [ -z "$2" ] || [ -z "$3" ]; then
                usage >&2
                exit 64
            fi
            shared_mail_bundle=$2
            shared_mail_sha256=$3
            shift 2
            ;;
        --shared-storage-apps)
            [ "$#" -ge 4 ] && [ -z "$shared_storage_apps" ] && [ -n "$2" ] || exit 64
            shared_storage_apps=$2
            shared_storage_mail_sha256=$3
            shared_storage_cloud_sha256=$4
            shift 3
            ;;
        --mail-update-runtime)
            if [ "$#" -lt 2 ] || [ -n "$mail_update_runtime" ] || [ -z "$2" ]; then usage >&2; exit 64; fi
            mail_update_runtime=$2
            shift
            ;;
        --mail-update-runtime-sha256)
            if [ "$#" -lt 2 ] || [ -n "$mail_update_runtime_sha256" ] || [ -z "$2" ]; then usage >&2; exit 64; fi
            mail_update_runtime_sha256=$2
            shift
            ;;
        --mail-scheduled-app)
            if [ "$#" -lt 2 ] || [ -n "$mail_scheduled_app" ] || [ -z "$2" ]; then usage >&2; exit 64; fi
            mail_scheduled_app=$2
            shift
            ;;
        --mail-scheduled-app-sha256)
            if [ "$#" -lt 2 ] || [ -n "$mail_scheduled_app_sha256" ] || [ -z "$2" ]; then usage >&2; exit 64; fi
            mail_scheduled_app_sha256=$2
            shift
            ;;
        --package)
            [ "$#" -ge 2 ] || { usage >&2; exit 64; }
            package_path=$2
            shift
            ;;
        --host-tools-directory)
            if [ "$#" -lt 2 ] || [ -n "$host_tools_directory" ]; then usage >&2; exit 64; fi
            host_tools_directory=$2
            shift
            ;;
        --native-runtime)
            [ "$#" -ge 2 ] || { usage >&2; exit 64; }
            native_runtime_path=$2
            shift
            ;;
        --output)
            [ "$#" -ge 2 ] || { usage >&2; exit 64; }
            output_directory=$2
            shift
            ;;
        --expected-commit)
            [ "$#" -ge 2 ] || { usage >&2; exit 64; }
            expected_commit=$2
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            usage >&2
            exit 64
            ;;
    esac
    shift
done

if [ "$map_traffic" = yes ]; then
    [ "$mode" = execute ] && [ "$scenario" = content-provider ] \
        && [ -z "$browser_filter_bundle$weather_client_bundle" ] || exit 64
fi
if [ "$cloud_owner_resume" = yes ] && [ "$scenario" != cloud-private-upload ]; then
    usage >&2
    exit 64
fi
if [ -n "$bank_sha256" ]; then
    [ "$mode" = execute ] && [ "$scenario" = transaction-abci ] || exit 64
fi
if [ -n "$shared_mail_bundle" ]; then
    [ "$mode" = execute ] && [ "$scenario" = alpha ] || exit 64
    case $shared_mail_bundle in /*) ;; *) exit 64 ;; esac
    case $shared_mail_sha256 in *[!0-9a-f]*) exit 64 ;; esac
    [ "${#shared_mail_sha256}" -eq 64 ] || exit 64
    [ -s "$shared_mail_bundle" ] && [ -f "$shared_mail_bundle" ] && [ ! -L "$shared_mail_bundle" ] || exit 64
    [ "$(readlink -f -- "$shared_mail_bundle")" = "$shared_mail_bundle" ] || exit 64
    [ "$(stat -Lc '%s' "$shared_mail_bundle")" -le 536870912 ] || exit 64
fi
if [ -n "$shared_storage_apps" ]; then
    [ "$mode" = execute ] && [ "$scenario" = cloud-private-file ] || exit 64
    case $shared_storage_apps in /*) ;; *) exit 64 ;; esac
    [ -d "$shared_storage_apps" ] && [ ! -L "$shared_storage_apps" ] || exit 64
    [ "$(readlink -f -- "$shared_storage_apps")" = "$shared_storage_apps" ] || exit 64
    for shared_app in mail cloud; do
        shared_archive=$shared_storage_apps/$shared_app.tar.gz
        [ -s "$shared_archive" ] && [ -f "$shared_archive" ] && [ ! -L "$shared_archive" ] || exit 64
        [ "$(stat -Lc '%s' "$shared_archive")" -le 536870912 ] || exit 64
    done
    for shared_digest in "$shared_storage_mail_sha256" "$shared_storage_cloud_sha256"; do
        case $shared_digest in ''|*[!0-9a-f]*) exit 64 ;; esac
        [ "${#shared_digest}" -eq 64 ] || exit 64
    done
fi
if [ -n "$mail_update_runtime$mail_update_runtime_sha256" ]; then
    [ "$mode" = execute ] && [ "$scenario" = content-custody ] || exit 64
    [ -n "$mail_update_runtime" ] && [ "${#mail_update_runtime_sha256}" -eq 64 ] || exit 64
    case $mail_update_runtime_sha256 in *[!0-9a-f]*) exit 64 ;; esac
fi
if [ -n "$mail_scheduled_app$mail_scheduled_app_sha256" ]; then
    [ -n "$mail_update_runtime" ] && [ -n "$mail_scheduled_app" ] &&
        [ "${#mail_scheduled_app_sha256}" -eq 64 ] || exit 64
    case $mail_scheduled_app_sha256 in *[!0-9a-f]*) exit 64 ;; esac
fi
if [ "$mode" = preview ]; then
    [ "$scenario" = weather-decoder-abi ] || [ "$decoder_mode_set" = no ] || exit 64
    if [ "$approval" != no ] \
        || [ -n "$image_path$mpquic_path$package_path$paired_mail_bundle$native_runtime_path$host_tools_directory$output_directory$expected_commit$code_bundle$code_manifest_sha256$browser_native_bundle$browser_native_manifest_sha256$browser_filter_bundle$browser_filter_manifest_sha256$weather_client_bundle$weather_client_manifest_sha256$weather_android_source$decoder_abi_inputs$decoder_source$studio_handoff$studio_evidence_sha256$image_handoff$image_return$image_revision" ]; then
        usage >&2
        exit 64
    fi
    print_plan
    if [ "$cloud_owner_resume" = yes ]; then
        printf '%s\n' 'Retained-owner profile requires a real interrupted browser upload and offline owner CLI resume.'
    fi
    printf '%s\n' 'PREVIEW ONLY: no image, VM, key, file, service or network state was changed.'
    exit 0
fi

if [ "$approval" != yes ] || [ -z "$image_path" ] \
    || [ -z "$output_directory" ] || [ -z "$expected_commit" ]; then
    usage >&2
    exit 64
fi
case $image_path:$output_directory in
    /*:/*) ;;
    *) exit 64 ;;
esac
if [ -n "$studio_handoff$studio_evidence_sha256" ]; then
    [ "$scenario" = content-repair ] && [ "${studio_handoff##*/}" = studio-topology-handoff ] || exit 64
    case $studio_handoff in /*) ;; *) exit 64 ;; esac
    case $studio_evidence_sha256 in ''|*[!0-9a-f]*) exit 64 ;; esac
    [ "${#studio_evidence_sha256}" -eq 64 ] || exit 64
fi
if [ -n "$image_handoff$image_return$image_revision" ]; then
    [ "$scenario" = image-snapshot ] && [ "$image_revision" = 0da0c35e9372a828553f376c3eb404a6081e0bb8 ] || exit 64
    for directory in "$image_handoff" "$image_return" "$output_directory"; do
        case $directory in /*) ;; *) exit 64 ;; esac
        case $directory in *[[:cntrl:]]*) exit 64 ;; esac
        [ -d "$directory" ] && [ "$(readlink -f -- "$directory")" = "$directory" ] || exit 64
    done
    # Empty return and diagnostic roots must be independent of the private input and one another.
    for directory in "$image_handoff" "$image_return"; do
        [ "$(stat -c '%u:%a' -- "$directory")" = "$(id -u):700" ] || exit 64
        case "$directory/" in "$output_directory/"*) exit 64 ;; esac
        case "$output_directory/" in "$directory/"*) exit 64 ;; esac
    done
    case "$image_handoff/" in "$image_return/"*) exit 64 ;; esac
    case "$image_return/" in "$image_handoff/"*) exit 64 ;; esac
    [ -z "$(find "$image_return" -mindepth 1 -maxdepth 1 -printf x -quit)" ] || exit 64
fi
if [ "$scenario" = alpha ] && [ -z "$package_path" ]; then usage >&2; exit 64; fi
if [ "$scenario" != weather-decoder-abi ] && [ "$scenario" != wifi-mesh ] && [ "$scenario" != transaction-abci ] && [ "$scenario" != agent-training ] && [ "$scenario" != agent-owner-priority ] && [ "$scenario" != agent-owner-cancel ] && [ "$scenario" != speech-recognition ] && [ "$scenario" != agent-private-task ] && [ "$scenario" != agent-private-code ] && [ "$scenario" != agent-private-conversation ] && [ "$scenario" != agent-native-coding ] && [ "$scenario" != agent-native-editor ] && [ "$scenario" != agent-private-browser ] && [ "$scenario" != agent-reasoning ] && [ -z "$mpquic_path" ]; then usage >&2; exit 64; fi
case $mpquic_path in ''|/*) ;; *) exit 64 ;; esac
case $package_path in ''|/*) ;; *) exit 64 ;; esac
if [ "$scenario" = weather-decoder-abi ]; then
    if [ "$decoder_mode" != historical-v1 ]; then
        if [ "$decoder_mode" = source-v1 ]; then
            case $decoder_abi_inputs in /*) ;; *) exit 64 ;; esac
            case $decoder_abi_inputs in /|*/|*//*|*/../*|*/./*|*/..|*/.|*[[:cntrl:]]*) exit 64 ;; esac
            case $decoder_abi_inputs in "$decoder_source"|"$decoder_source"/*) exit 64 ;; esac
            case $decoder_source in "$decoder_abi_inputs"/*) exit 64 ;; esac
        else
            [ -z "$decoder_abi_inputs" ] || exit 64
        fi
        case $decoder_source in /*) ;; *) exit 64 ;; esac
        case $decoder_source in /|*/|*//*|*/../*|*/./*|*/..|*/.|*[[:cntrl:]]*) exit 64 ;; esac
    else
        [ -z "$decoder_source" ] || exit 64
        case $decoder_abi_inputs in /*) ;; *) usage >&2; exit 64 ;; esac
        case $decoder_abi_inputs in /|*/|*//*|*/../*|*/./*|*/..|*/.|*[[:cntrl:]]*) exit 64 ;; esac
    fi
    # This is a distinct source-admitted ABI fixture, never a caller-selected
    # runtime or a disguised content-provider/browser/native scenario.
    [ -z "$mpquic_path$package_path$native_runtime_path$code_bundle$code_manifest_sha256$browser_filter_bundle$browser_filter_manifest_sha256$weather_client_bundle$weather_client_manifest_sha256" ] || exit 64
elif [ -n "$decoder_abi_inputs$decoder_source" ] || [ "$decoder_mode_set" = yes ]; then
    exit 64
fi
if [ "$scenario" = agent-cooperative-code ] || [ "$scenario" = agent-cooperative-code-proposal ]; then
    case $code_bundle in /*) ;; *) exit 64 ;; esac
    case $code_manifest_sha256 in ''|*[!0-9a-f]*) exit 64 ;; esac
    [ "${#code_manifest_sha256}" -eq 64 ] || exit 64
elif [ -n "$code_bundle$code_manifest_sha256" ]; then
    exit 64
fi
if [ -n "$browser_filter_bundle$browser_filter_manifest_sha256" ]; then
    [ "$scenario" = content-provider ] || exit 64
    case $browser_filter_bundle in /*) ;; *) exit 64 ;; esac
    case $browser_filter_manifest_sha256 in ''|*[!0-9a-f]*) exit 64 ;; esac
    [ "${#browser_filter_manifest_sha256}" -eq 64 ] || exit 64
fi
if [ -n "$weather_client_bundle$weather_client_manifest_sha256" ]; then
    [ "$scenario" = content-provider ] && [ -z "$browser_filter_bundle$browser_filter_manifest_sha256" ] || exit 64
    case $weather_client_bundle in /*) ;; *) exit 64 ;; esac
    case $weather_client_bundle in /|*/|*//*|*/../*|*/./*|*/..|*/.|*[[:cntrl:]]*) exit 64 ;; esac
    case $weather_client_manifest_sha256 in ''|*[!0-9a-f]*) exit 64 ;; esac
    [ "${#weather_client_manifest_sha256}" -eq 64 ] || exit 64
fi
if [ -n "$weather_android_source" ]; then
    [ "$scenario" = content-provider ] && [ -n "$weather_client_bundle" ] || exit 64
    case $weather_android_source in /*) ;; *) exit 64 ;; esac
    case $weather_android_source in /|*/|*//*|*/../*|*/./*|*/..|*/.|*[[:cntrl:]]*) exit 64 ;; esac
fi
case $expected_commit in ''|*[!0-9a-f]*) exit 64 ;; esac
case ${#expected_commit} in 40|64) ;; *) exit 64 ;; esac
[ "$(id -u)" -ne 0 ] || { printf '%s\n' 'VM runner must remain unprivileged' >&2; exit 77; }

if [ -n "$host_tools_directory" ]; then
    case $scenario in browser-network|agent-native-editor|agent-cooperative-code|agent-cooperative-code-proposal|content-provider|weather-decoder-abi) ;; *) exit 64 ;; esac
    case $host_tools_directory in /*) ;; *) exit 64 ;; esac
    python3 -B "$(dirname -- "$0")/browser-native-tools.py" --verify --output "$host_tools_directory"
    PATH=$host_tools_directory/bin:$PATH
    export PATH
fi
BROWSER_NATIVE_SHA256=none
[ -z "$browser_native_manifest_sha256" ] || [ -n "$browser_native_bundle" ] || exit 64
if [ -n "$browser_native_bundle" ]; then
    [ "$scenario" = browser-network ] || exit 64
    case $browser_native_bundle in /*) ;; *) exit 64 ;; esac
    [ "$(readlink -f -- "$browser_native_bundle")" = "$browser_native_bundle" ] || exit 64
    [ -f "$browser_native_bundle" ] && [ ! -L "$browser_native_bundle" ] || exit 64
    [ "$(stat -Lc '%s' "$browser_native_bundle")" -le 1073741824 ] || exit 64
    BROWSER_NATIVE_SHA256=$(sha256sum "$browser_native_bundle" | awk '{print $1}')
    if [ -n "$browser_native_manifest_sha256" ]; then
        BROWSER_NATIVE_SHA256=source:$BROWSER_NATIVE_SHA256:$browser_native_manifest_sha256
    fi
fi

for command_name in awk cat chmod cloud-localds cmp cut dpkg-deb find git grep gzip install \
    jq kill mktemp python3 qemu-img qemu-system-x86_64 readlink rm scp sed sha256sum \
    sha512sum sleep ssh ssh-keygen ss stat tail tar timeout; do
    command -v "$command_name" >/dev/null 2>&1 \
        || { printf 'required host tool unavailable: %s\n' "$command_name" >&2; exit 77; }
done
if [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ]; then
    printf '%s\n' 'usable KVM is unavailable' >&2
    exit 77
fi
qemu-system-x86_64 -accel help | grep -Fx kvm >/dev/null \
    || { printf '%s\n' 'QEMU has no KVM accelerator' >&2; exit 77; }

HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
REPOSITORY=$(CDPATH='' cd -- "$HERE/../.." && pwd -P)
if [ -n "${studio_handoff:-}" ]; then
    python3 -B "$HERE/studio-topology-input.py" "$studio_handoff" "$studio_evidence_sha256" "$expected_commit" >/dev/null
fi
if [ -n "$image_handoff" ]; then
    image_original_identity=$(image_input_identity "$image_handoff")
    image_handoff_sha256=$(python3 -B "$HERE/image-topology-input.py" verify "$image_handoff")
    case $image_handoff_sha256 in ''|*[!0-9a-f]*) exit 64 ;; esac
    [ "${#image_handoff_sha256}" -eq 64 ] || exit 64
    image_receipt_sha256=$(sha256sum <"$image_handoff/receipt.json" | cut -d ' ' -f1)
    image_handoff_bytes=$(stat -c %s -- "$image_handoff/snapshot.pgp")
    [ "$(image_input_identity "$image_handoff")" = "$image_original_identity" ] || exit 64
fi
MANIFEST=$REPOSITORY/tests/helper/debian13-amd64-image-v1.json
IMAGE_FILENAME=debian-13-genericcloud-amd64-20260826-2582.qcow2
IMAGE_SHA512=184761b0dad0f9ace02f9298050ca96ce3caa39a461a47706d47ff9698b59933918b91b40177fbd4d392f6446af8b4d18ecb94caca988169b19641606bf34003
MANIFEST_SHA256=c535c54e44f724aa05278fe2bfa7bf607ecd285b83f35e136f16b99d1b99392a

[ "$(git -C "$REPOSITORY" rev-parse --show-toplevel)" = "$REPOSITORY" ] || exit 64
[ "$(git -C "$REPOSITORY" rev-parse 'HEAD^{commit}')" = "$expected_commit" ] || exit 64
[ -z "$(GIT_OPTIONAL_LOCKS=0 git -C "$REPOSITORY" status --porcelain=v1 \
    --untracked-files=normal --ignore-submodules=none)" ] \
    || { printf '%s\n' 'source worktree must be clean' >&2; exit 64; }
if git -C "$REPOSITORY" ls-files --stage \
    | awk '$1 == "160000" { found=1 } END { exit !found }'; then
    printf '%s\n' 'submodules are outside the VM source contract' >&2
    exit 64
fi
[ -f "$MANIFEST" ] && [ ! -L "$MANIFEST" ] || exit 64
printf '%s  %s\n' "$MANIFEST_SHA256" "$MANIFEST" | sha256sum --check --strict -
jq -e --arg filename "$IMAGE_FILENAME" --arg sha512 "$IMAGE_SHA512" \
    '.filename == $filename and .sha512 == $sha512 and .debian_version == "13"
      and .architecture == "amd64" and .systemd_version == 257
      and .format == "qcow2"' "$MANIFEST" >/dev/null || exit 64
[ "$(readlink -f -- "$image_path")" = "$image_path" ] || exit 64
[ "${image_path##*/}" = "$IMAGE_FILENAME" ] || exit 64
[ -f "$image_path" ] && [ ! -L "$image_path" ] || exit 64
printf '%s  %s\n' "$IMAGE_SHA512" "$image_path" | sha512sum --check --strict -
MPQUIC_SHA256=none
if [ -n "$mpquic_path" ]; then
[ "$(readlink -f -- "$mpquic_path")" = "$mpquic_path" ] || exit 64
[ -f "$mpquic_path" ] && [ -x "$mpquic_path" ] && [ ! -L "$mpquic_path" ] || exit 64
MPQUIC_SIZE=$(stat -Lc '%s' "$mpquic_path")
case $MPQUIC_SIZE in ''|0|*[!0-9]*) exit 64 ;; esac
[ "$MPQUIC_SIZE" -le 67108864 ] || exit 64
[ "$("$mpquic_path" --api-version)" = 7 ] || exit 64
MPQUIC_SHA256=$(sha256sum "$mpquic_path" | awk '{ print $1 }')
fi
if [ "$scenario" = paired-mail ] || [ "$scenario" = paired-mail-peers ]; then
    case $paired_mail_bundle in /*) ;; *) exit 64 ;; esac
    [ "$(readlink -f -- "$paired_mail_bundle")" = "$paired_mail_bundle" ] && [ -f "$paired_mail_bundle" ] || exit 64
    [ "$(stat -Lc '%s' "$paired_mail_bundle")" -le 180000000 ] || exit 64
else
    [ -z "$paired_mail_bundle" ] || exit 64
fi
if [ -n "$mail_update_runtime" ]; then
    case $mail_update_runtime in /*) ;; *) exit 64 ;; esac
    [ -f "$mail_update_runtime" ] && [ "$(readlink -f -- "$mail_update_runtime")" = "$mail_update_runtime" ] || exit 64
    [ "$(stat -Lc '%s' "$mail_update_runtime")" -gt 0 ] && [ "$(stat -Lc '%s' "$mail_update_runtime")" -le 33554432 ] || exit 64
fi
if [ -n "$mail_scheduled_app" ]; then
    case $mail_scheduled_app in /*) ;; *) exit 64 ;; esac
    [ -f "$mail_scheduled_app" ] && [ "$(readlink -f -- "$mail_scheduled_app")" = "$mail_scheduled_app" ] || exit 64
    [ "$(stat -Lc '%s' "$mail_scheduled_app")" -gt 0 ] && [ "$(stat -Lc '%s' "$mail_scheduled_app")" -le 167772160 ] || exit 64
fi
PACKAGE_SHA256=none
if [ -n "$package_path" ]; then
[ "$(readlink -f -- "$package_path")" = "$package_path" ] || exit 64
[ -f "$package_path" ] && [ ! -L "$package_path" ] || exit 64
[ "$(dpkg-deb -f "$package_path" Package)" = volparossa ] || exit 64
[ "$(dpkg-deb -f "$package_path" Architecture)" = amd64 ] || exit 64
PACKAGE_SIZE=$(stat -Lc '%s' "$package_path")
case $PACKAGE_SIZE in ''|0|*[!0-9]*) exit 64 ;; esac
[ "$PACKAGE_SIZE" -le 536870912 ] || exit 64
PACKAGE_SHA256=$(sha256sum "$package_path" | awk '{ print $1 }')
fi
[ -d "$output_directory" ] && [ ! -L "$output_directory" ] || exit 64
[ -z "$(find "$output_directory" -mindepth 1 -maxdepth 1 -print -quit)" ] || exit 64
NATIVE_RUNTIME_SHA256=none
if [ "$scenario" = agent-native-coding ] || [ "$scenario" = agent-native-editor ]; then
    case $native_runtime_path in /*) ;; *) exit 64 ;; esac
    [ "$(readlink -f -- "$native_runtime_path")" = "$native_runtime_path" ] || exit 64
    runtime_verifier=native-coding-runtime.py
    [ "$scenario" != agent-native-editor ] || runtime_verifier=native-editor-runtime.py
    python3 -B "$HERE/$runtime_verifier" verify --bundle "$native_runtime_path" --expected-commit "$expected_commit"
    NATIVE_RUNTIME_SHA256=$(sha256sum "$native_runtime_path" | awk '{ print $1 }')
else
    [ -z "$native_runtime_path" ] || exit 64
fi

if ss -H -ltn 2>/dev/null | awk '$4 ~ /:22223$/ { found=1 } END { exit !found }'; then
    printf '%s\n' 'loopback TCP port 22223 is already occupied' >&2
    exit 77
fi

RUN_DIRECTORY_PARENT=/tmp
RUN_DIRECTORY_PREFIX=volparossa-alpha-kvm
if [ "$scenario" = agent-native-editor ]; then
    # Keep this guest's disk on the workspace SSD, outside exported evidence.
    [ "$(readlink -f -- "$output_directory")" = "$output_directory" ] || exit 64
    RUN_DIRECTORY_PARENT=$(dirname -- "$output_directory")
    RUN_DIRECTORY_PREFIX=native-editor-kvm
elif [ "$scenario" = agent-cooperative-code ] || [ "$scenario" = agent-cooperative-code-proposal ]; then
    # Avoid a RAM-backed /tmp overlay competing with the model VM. Scratch is
    # beside the operator-selected evidence, never inside its export surface.
    [ "$(readlink -f -- "$output_directory")" = "$output_directory" ] || exit 64
    RUN_DIRECTORY_PARENT=$(dirname -- "$output_directory")
    RUN_DIRECTORY_PREFIX=cooperative-code-kvm
elif [ "$scenario" = browser-network ] && [ -n "$browser_native_bundle" ]; then
    # Local native trials may run on a host whose /tmp is RAM-backed. Keep the
    # disposable VM disk beside, never inside, the SSD evidence directory:
    # temporary SSH keys must not enter the evidence privacy scan or archive.
    [ "$(readlink -f -- "$output_directory")" = "$output_directory" ] || exit 64
    RUN_DIRECTORY_PARENT=$(dirname -- "$output_directory")
    RUN_DIRECTORY_PREFIX=browser-native-kvm
elif [ "$scenario" = weather-decoder-abi ]; then
    [ "$(readlink -f -- "$output_directory")" = "$output_directory" ] || exit 64
    RUN_DIRECTORY_PARENT=$(dirname -- "$output_directory")
    RUN_DIRECTORY_PREFIX=weather-decoder-abi-kvm
    runner_scratch_filesystem=$(stat -f -c '%T' -- "$RUN_DIRECTORY_PARENT") || exit 69
    case $runner_scratch_filesystem in
        ''|tmpfs|ramfs)
            printf '%s\n' 'Decoder ABI VM scratch requires non-memory-backed workspace storage' >&2
            exit 69 ;;
    esac
elif [ "$scenario" = content-provider ] || [ "$scenario" = protected-quote ] || [ -n "${studio_handoff:-}" ] || [ -n "${image_handoff:-}" ]; then
    # Every provider proof builds Rust in this 4 GiB guest. A growing qcow2
    # overlay on tmpfs otherwise competes directly with the guest's RAM.
    # Keep scratch beside validated workspace evidence, never in its export.
    [ "$(readlink -f -- "$output_directory")" = "$output_directory" ] || exit 64
    RUN_DIRECTORY_PARENT=$(dirname -- "$output_directory")
    RUN_DIRECTORY_PREFIX=content-provider-kvm
    [ -z "${studio_handoff:-}" ] || RUN_DIRECTORY_PREFIX=studio-topology-kvm
    [ -z "${image_handoff:-}" ] || RUN_DIRECTORY_PREFIX=image-topology-kvm
    [ -z "$browser_filter_bundle" ] || RUN_DIRECTORY_PREFIX=browser-filter-kvm
    [ -z "${weather_client_bundle:-}" ] || RUN_DIRECTORY_PREFIX=weather-client-kvm
    runner_scratch_filesystem=$(stat -f -c '%T' -- "$RUN_DIRECTORY_PARENT") || exit 69
    case $runner_scratch_filesystem in
        ''|tmpfs|ramfs)
            printf '%s\n' 'Content-provider VM scratch requires non-memory-backed workspace storage' >&2
            exit 69 ;;
    esac
fi
RUN_DIRECTORY=$(mktemp -d "$RUN_DIRECTORY_PARENT/$RUN_DIRECTORY_PREFIX.XXXXXX")
case $RUN_DIRECTORY in "$RUN_DIRECTORY_PARENT"/"$RUN_DIRECTORY_PREFIX".??????) ;; *) exit 69 ;; esac
chmod 0700 "$RUN_DIRECTORY"
QEMU_PID=
QEMU_STARTED=no
QEMU_JOINED=no
WEATHER_ANDROID_OWNER_PID=
QEMU_BIRTH=
QEMU_STOP_ATTEMPTED=no
FINISHED=no

stop_qemu_child() {
    [ -n "$QEMU_PID" ] || return 0
    # A failed/interrupted shutdown is not retried by EXIT with a fresh budget.
    [ "$QEMU_STOP_ATTEMPTED" = no ] || return 1
    QEMU_STOP_ATTEMPTED=yes
    [ -n "$QEMU_BIRTH" ] || return 1
    if ! timeout --signal=TERM --kill-after=2s 45s \
        python3 -B "$HERE/qemu-child-lifecycle.py" stop "$QEMU_PID" "$$" "$QEMU_BIRTH" "$1"; then
        return 1
    fi
    # The original child is now confirmed terminated, so this is a reap, not
    # an unbounded wait for a live process. Its status is not the guest result.
    wait "$QEMU_PID" 2>/dev/null || true
    QEMU_JOINED=yes
    QEMU_PID=
    return 0
}

copy_vm_console() {
    case $scenario in
        signal-backup|signal-backup-fragments|signal-mailbox|paired-mail|paired-mail-peers) return 0 ;;
    esac
    if [ "$decoder_mode" != historical-v1 ]; then
        tail -c 131072 "$1" >"$output_directory/vm-console.log"
    else
        install -m 0600 "$1" "$output_directory/vm-console.log"
    fi
}

cleanup() {
    status=$?
    trap - EXIT HUP INT TERM
    # A shell-only cancellation must reach the Android owner too. Wait for its
    # bounded child cleanup before destroying the guest or its private files.
    if [ -n "$WEATHER_ANDROID_OWNER_PID" ]; then
        if kill -0 "$WEATHER_ANDROID_OWNER_PID" 2>/dev/null; then
            kill -TERM "$WEATHER_ANDROID_OWNER_PID" 2>/dev/null || true
            owner_wait_attempt=0
            while kill -0 "$WEATHER_ANDROID_OWNER_PID" 2>/dev/null && [ "$owner_wait_attempt" -lt 400 ]; do
                sleep 0.1
                owner_wait_attempt=$((owner_wait_attempt + 1))
            done
            if kill -0 "$WEATHER_ANDROID_OWNER_PID" 2>/dev/null; then
                kill -KILL "$WEATHER_ANDROID_OWNER_PID" 2>/dev/null || true
                status=1
            fi
        fi
        wait "$WEATHER_ANDROID_OWNER_PID" 2>/dev/null || true
        WEATHER_ANDROID_OWNER_PID=
    fi
    if ! stop_qemu_child abort; then
        [ "$status" -ne 0 ] || status=1
        printf '%s\n' 'QEMU exit unconfirmed; private VM scratch retained' >&2
    fi
    if [ "$FINISHED" = no ] && [ -f "$RUN_DIRECTORY/console.log" ]; then
        copy_vm_console "$RUN_DIRECTORY/console.log" 2>/dev/null || true
    fi
    if [ -f "$RUN_DIRECTORY/qemu.stderr" ]; then
        # Preserve startup failures too: there may not be a serial console yet.
        tail -c 131072 "$RUN_DIRECTORY/qemu.stderr" >"$output_directory/qemu.stderr" \
            2>/dev/null || status=1
    fi
    if [ -f "$RUN_DIRECTORY/qemu-outer-uplink.json" ]; then
        # Keep runner-owned provenance even when guest retrieval fails or a
        # guest archive happens to contain the same basename.
        install -m 0600 "$RUN_DIRECTORY/qemu-outer-uplink.json" "$output_directory/qemu-outer-uplink.json" \
            2>/dev/null || status=1
    fi
    if [ -z "$QEMU_PID" ]; then
        case $RUN_DIRECTORY in
            "$RUN_DIRECTORY_PARENT"/"$RUN_DIRECTORY_PREFIX".??????)
                rm -rf --one-file-system -- "$RUN_DIRECTORY" ;;
            *) status=69 ;;
        esac
    fi
    if [ "${weather_client_version:-}" = 6 ]; then
        # Record whether private guest state and temporary SSH keys were removed
        # after the bounded shutdown attempt. The later hosted gate must
        # also validate the exact native/core evidence; cleanup alone is not it.
        android_private_removed=false
        if [ ! -e "$RUN_DIRECTORY" ] && [ ! -L "$RUN_DIRECTORY" ]; then android_private_removed=true; fi
        if [ "$android_private_removed" != true ]; then
            [ "$status" -ne 0 ] || status=1
        fi
        if ! (set -C
            jq -n --arg core_commit "$expected_commit" --arg weather_commit "$weather_android_commit" \
                --arg manifest_sha256 "$WEATHER_CLIENT_MANIFEST_SHA256" \
                --arg driver_finished "$FINISHED" --arg qemu_started "$QEMU_STARTED" --arg qemu_joined "$QEMU_JOINED" \
                --argjson private_guest_state_removed "$android_private_removed" --argjson owner_exit_status "$status" \
                '{schema:6,kind:"weather-android-vm-cleanup",core_commit:$core_commit,weather_commit:$weather_commit,
                  manifest_sha256:$manifest_sha256,driver_finished:($driver_finished == "yes"),
                  qemu_started:($qemu_started == "yes"),qemu_joined:($qemu_joined == "yes"),
                  private_guest_state_removed:$private_guest_state_removed,owner_exit_status:$owner_exit_status,
                  joined_core_acceptance:false}' >"$output_directory/weather-android-vm-cleanup.json"
        ); then status=1; fi
    fi
    if [ "$decoder_mode" != historical-v1 ]; then
        decoder_private_removed=false
        if [ ! -e "$RUN_DIRECTORY" ] && [ ! -L "$RUN_DIRECTORY" ]; then decoder_private_removed=true; fi
        [ "$decoder_private_removed" = true ] || { [ "$status" -ne 0 ] || status=1; }
        if ! (set -C
            jq -n --arg revision "$expected_commit" --arg started "$QEMU_STARTED" --arg joined "$QEMU_JOINED" \
                --arg mode "$decoder_mode" --argjson removed "$decoder_private_removed" --argjson status "$status" \
                '{schema:1,kind:(if $mode == "source-build" then "weather-source-build-vm-cleanup" elif $mode == "source-v1" then "weather-source-trial-abi-vm-cleanup" else "weather-source-inventory-vm-cleanup" end),core_commit:$revision,
                  qemu_started:($started == "yes"),qemu_joined:($joined == "yes"),
                  private_guest_state_removed:$removed,owner_exit_status:$status,admitted:false,
                  compiled:(if $mode == "source-build" then null else false end)}' \
                >"$output_directory/inventory-vm-cleanup.json"); then status=1; fi
    fi
    if [ "$scenario" = protected-quote ] || [ -n "${studio_handoff:-}" ] || [ -n "${image_handoff:-}" ]; then
        cleanup_report=protected-quote-vm-cleanup.json
        [ -z "${studio_handoff:-}" ] || cleanup_report=studio-vm-cleanup.json
        [ -z "${image_handoff:-}" ] || cleanup_report=image-vm-cleanup.json
        quote_private_removed=false
        if [ ! -e "$RUN_DIRECTORY" ] && [ ! -L "$RUN_DIRECTORY" ]; then quote_private_removed=true; fi
        [ "$quote_private_removed" = true ] || { [ "$status" -ne 0 ] || status=1; }
        if ! (set -C
            jq -n --arg revision "$expected_commit" --arg started "$QEMU_STARTED" --arg joined "$QEMU_JOINED" \
                --argjson removed "$quote_private_removed" \
                '{schema_version:1,source_revision:$revision,qemu_started:($started == "yes"),
                  qemu_joined:($joined == "yes"),private_guest_state_removed:$removed}' \
                >"$output_directory/$cleanup_report"); then
            [ "$status" -ne 0 ] || status=1
        fi
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

if [ -n "$image_handoff" ]; then
    image_stage=$RUN_DIRECTORY/image-input
    mkdir -m 0700 -- "$image_stage"
    cp --no-dereference --preserve=mode -- "$image_handoff/snapshot.pgp" "$image_handoff/receipt.json" "$image_stage/"
    [ "$(python3 -B "$HERE/image-topology-input.py" verify "$image_stage")" = "$image_handoff_sha256" ] || exit 64
    [ "$(sha256sum <"$image_stage/receipt.json" | cut -d ' ' -f1)" = "$image_receipt_sha256" ] || exit 64
    image_stage_identity=$(image_input_identity "$image_stage")
fi

SOURCE_ARCHIVE=$RUN_DIRECTORY/source.tar.gz
git -C "$REPOSITORY" archive --format=tar --prefix=source/ "$expected_commit" \
    | gzip -9 >"$SOURCE_ARCHIVE"
[ "$(stat -Lc '%s' "$SOURCE_ARCHIVE")" -gt 0 ] || exit 69
[ "$(stat -Lc '%s' "$SOURCE_ARCHIVE")" -le 536870912 ] || exit 69
SOURCE_SHA256=$(sha256sum "$SOURCE_ARCHIVE" | awk '{ print $1 }')
if [ -n "$shared_mail_bundle" ]; then
    SHARED_MAIL_BUNDLE=$RUN_DIRECTORY/shared-mail.tar.gz
    install -m 0600 "$shared_mail_bundle" "$SHARED_MAIL_BUNDLE"
    [ "$(stat -Lc '%s' "$SHARED_MAIL_BUNDLE")" -le 536870912 ] || exit 64
    printf '%s  %s\n' "$shared_mail_sha256" "$SHARED_MAIL_BUNDLE" | sha256sum --check --strict -
fi
if [ -n "$shared_storage_apps" ]; then
    SHARED_STORAGE_MAIL=$RUN_DIRECTORY/shared-storage-mail.tar.gz
    SHARED_STORAGE_CLOUD=$RUN_DIRECTORY/shared-storage-cloud.tar.gz
    install -m 0600 "$shared_storage_apps/mail.tar.gz" "$SHARED_STORAGE_MAIL"
    install -m 0600 "$shared_storage_apps/cloud.tar.gz" "$SHARED_STORAGE_CLOUD"
    printf '%s  %s\n' "$shared_storage_mail_sha256" "$SHARED_STORAGE_MAIL" \
        "$shared_storage_cloud_sha256" "$SHARED_STORAGE_CLOUD" | sha256sum --check --strict -
fi
MAIL_UPDATE_ARCHIVE_SHA256=none
MAIL_SCHEDULED_APP_SHA256=none
if [ -n "$mail_update_runtime" ]; then
    MAIL_UPDATE_ARCHIVE=$RUN_DIRECTORY/mail-update-runtime.tar
    install -m 0600 "$mail_update_runtime" "$MAIL_UPDATE_ARCHIVE"
    [ "$(stat -Lc '%s' "$MAIL_UPDATE_ARCHIVE")" -le 33554432 ] || exit 64
    [ "$(sha256sum <"$MAIL_UPDATE_ARCHIVE" | cut -d' ' -f1)" = "$mail_update_runtime_sha256" ] || exit 64
    MAIL_UPDATE_ARCHIVE_SHA256=$mail_update_runtime_sha256
fi
if [ -n "$mail_scheduled_app" ]; then
    MAIL_SCHEDULED_APP=$RUN_DIRECTORY/mail-scheduled-app.tar.gz
    install -m 0600 "$mail_scheduled_app" "$MAIL_SCHEDULED_APP"
    [ "$(stat -Lc '%s' "$MAIL_SCHEDULED_APP")" -le 167772160 ] || exit 64
    [ "$(sha256sum <"$MAIL_SCHEDULED_APP" | cut -d' ' -f1)" = "$mail_scheduled_app_sha256" ] || exit 64
    MAIL_SCHEDULED_APP_SHA256=$mail_scheduled_app_sha256
fi
BROWSER_FILTER_ARCHIVE=$RUN_DIRECTORY/browser-filter.tar
BROWSER_FILTER_ARCHIVE_SHA256=none
BROWSER_FILTER_MANIFEST_SHA256=none
if [ -n "$browser_filter_bundle" ]; then
    python3 -B "$HERE/browser-filter-bundle.py" verify "$browser_filter_bundle" "$browser_filter_manifest_sha256"
    install -m 0600 "$browser_filter_bundle" "$BROWSER_FILTER_ARCHIVE"
    python3 -B "$HERE/browser-filter-bundle.py" verify "$BROWSER_FILTER_ARCHIVE" "$browser_filter_manifest_sha256"
    BROWSER_FILTER_ARCHIVE_SHA256=$(sha256sum "$BROWSER_FILTER_ARCHIVE" | awk '{ print $1 }')
    BROWSER_FILTER_MANIFEST_SHA256=$browser_filter_manifest_sha256
    printf '%s\n' 'Additional proof: exact Browser/ESR/signed-addons bundle, real core filter broker, uBO engine probes and revocation.'
fi
CODE_ARCHIVE=$RUN_DIRECTORY/cooperative-code.tar
WEATHER_CLIENT_ARCHIVE=$RUN_DIRECTORY/weather-client.tar
WEATHER_CLIENT_ARCHIVE_SHA256=none
WEATHER_CLIENT_MANIFEST_SHA256=none
if [ -n "$weather_client_bundle" ]; then
    python3 -B "$HERE/weather-client-bundle.py" verify-runtime "$weather_client_bundle" "$weather_client_manifest_sha256"
    install -m 0600 "$weather_client_bundle" "$WEATHER_CLIENT_ARCHIVE"
    python3 -B "$HERE/weather-client-bundle.py" verify-runtime "$WEATHER_CLIENT_ARCHIVE" "$weather_client_manifest_sha256"
    WEATHER_CLIENT_ARCHIVE_SHA256=$(sha256sum "$WEATHER_CLIENT_ARCHIVE" | awk '{ print $1 }')
    WEATHER_CLIENT_MANIFEST_SHA256=$weather_client_manifest_sha256
    weather_client_version=$(python3 -B "$HERE/weather-client-bundle.py" runtime-version \
        "$WEATHER_CLIENT_ARCHIVE" "$WEATHER_CLIENT_MANIFEST_SHA256" | jq -er '.bundle_version')
    if [ "${weather_client_version:-}" = 6 ]; then
        [ -n "$weather_android_source" ] || exit 64
        weather_android_commit=$(jq -er '.sources.weather.commit' "$HERE/weather-public-android-v6.json")
        # Native compilation and immutable preparation happened earlier on the
        # hosted runner, never inside the publication's finite lifetime.
        python3 -B "$HERE/weather-android-owner.py" preflight --weather-root "$weather_android_source" \
            --core-commit "$expected_commit" --weather-commit "$weather_android_commit" --kvm-output "$output_directory" \
            --kvm-baseline "$RUN_DIRECTORY/kvm-before-vm.json"
    else
        [ -z "$weather_android_source" ] || exit 64
    fi
    printf '%s\n' 'Additional proof: public model HTTPS acquisition (ECMWF, plus NOAA for the two-product profiles), protected peer transfer and the exact bundled Drizz.li or Overmorrow UI; origin acquisition is not an overlay claim.'
fi
CODE_ARCHIVE_SHA256=none
CODE_MANIFEST_SHA256=none
if [ "$scenario" = agent-cooperative-code ] || [ "$scenario" = agent-cooperative-code-proposal ]; then
    python3 -B "$HERE/cooperative-code-bundle.py" capture "$code_bundle" "$CODE_ARCHIVE" "$code_manifest_sha256" "$scenario"
    CODE_ARCHIVE_SHA256=$(sha256sum "$CODE_ARCHIVE" | awk '{ print $1 }')
    CODE_MANIFEST_SHA256=$code_manifest_sha256
fi
DECODER_ABI_DIRECTORY=$RUN_DIRECTORY/weather-decoder-inputs
DECODER_TRIAL_PAYLOAD_DIRECTORY=$RUN_DIRECTORY/weather-decoder-source-trial-inputs
if [ "$scenario" = weather-decoder-abi ]; then
    # The reviewed source record, not a CLI hash or artifact receipt, chooses
    # every admitted byte. These operations never execute an input binary.
    if [ "${decoder_mode:-historical-v1}" != historical-v1 ]; then
        if [ "$decoder_mode" = source-build ]; then
            python3 -B "$HERE/weather-decoder-abi.py" stage-build-source "$decoder_source" "$DECODER_ABI_DIRECTORY"
            python3 -B "$HERE/weather-decoder-abi.py" verify-build-source "$DECODER_ABI_DIRECTORY"
        else
            python3 -B "$HERE/weather-decoder-abi.py" stage-source "$decoder_source" "$DECODER_ABI_DIRECTORY"
            python3 -B "$HERE/weather-decoder-abi.py" verify-source "$DECODER_ABI_DIRECTORY"
            if [ "$decoder_mode" = source-v1 ]; then
                python3 -B "$HERE/weather-decoder-abi.py" stage-source-trial-inputs "$decoder_abi_inputs" "$DECODER_TRIAL_PAYLOAD_DIRECTORY"
                python3 -B "$HERE/weather-decoder-abi.py" verify-source-trial-inputs "$DECODER_TRIAL_PAYLOAD_DIRECTORY"
            fi
        fi
    else
        python3 -B "$HERE/weather-decoder-abi.py" verify-inputs "$decoder_abi_inputs"
        python3 -B "$HERE/weather-decoder-abi.py" stage-inputs "$decoder_abi_inputs" "$DECODER_ABI_DIRECTORY"
        python3 -B "$HERE/weather-decoder-abi.py" verify-inputs "$DECODER_ABI_DIRECTORY"
    fi
fi

OVERLAY=$RUN_DIRECTORY/overlay.qcow2
SEED=$RUN_DIRECTORY/seed.img
SSH_KEY=$RUN_DIRECTORY/guest-key
HOST_KEY=$RUN_DIRECTORY/host-key
KNOWN_HOSTS=$RUN_DIRECTORY/known-hosts
USER_DATA=$RUN_DIRECTORY/user-data
META_DATA=$RUN_DIRECTORY/meta-data
GUEST_DRIVER=$RUN_DIRECTORY/guest-driver.sh
GUEST_DIAGNOSTICS=$RUN_DIRECTORY/guest-diagnostics.py
CONSOLE=$RUN_DIRECTORY/console.log

guest_disk_size=16G
[ "$scenario" != signal-backup ] || guest_disk_size=32G
[ "$scenario" != signal-backup-fragments ] || guest_disk_size=32G
[ "$scenario" != signal-mailbox ] || guest_disk_size=32G
qemu-img create -q -f qcow2 -F qcow2 -b "$image_path" "$OVERLAY" "$guest_disk_size"
ssh-keygen -q -t ed25519 -N '' -C volparossa-alpha-kvm-user -f "$SSH_KEY"
ssh-keygen -q -t ed25519 -N '' -C volparossa-alpha-kvm-host -f "$HOST_KEY"
GUEST_PUBLIC_KEY=$(cat "$SSH_KEY.pub")
GUEST_HOST_PUBLIC_KEY=$(cat "$HOST_KEY.pub")
printf '[127.0.0.1]:22223 %s\n' "$GUEST_HOST_PUBLIC_KEY" >"$KNOWN_HOSTS"
chmod 0600 "$KNOWN_HOSTS"

{
    printf '%s\n' '#cloud-config' \
        'users:' \
        '  - name: vpci' \
        '    gecos: VOLPAROSSA alpha KVM runner' \
        '    groups: [sudo]' \
        '    sudo: "ALL=(ALL) NOPASSWD:ALL"' \
        '    shell: /bin/bash' \
        '    lock_passwd: true' \
        '    ssh_authorized_keys:'
    printf '      - %s\n' "$GUEST_PUBLIC_KEY"
    printf '%s\n' \
        'ssh_pwauth: false' \
        'disable_root: true' \
        'ssh_deletekeys: true' \
        'ssh_keys:' \
        '  ed25519_private: |'
    sed 's/^/    /' "$HOST_KEY"
    printf '  ed25519_public: %s\n' "$GUEST_HOST_PUBLIC_KEY"
    printf '%s\n' \
        'growpart:' \
        '  mode: auto' \
        '  devices: [/]' \
        'resize_rootfs: true'
} >"$USER_DATA"
printf 'instance-id: volparossa-alpha-%s\nlocal-hostname: volparossa-alpha\n' \
    "$(printf '%.12s' "$expected_commit")" >"$META_DATA"
cloud-localds "$SEED" "$USER_DATA" "$META_DATA"

cat >"$GUEST_DIAGNOSTICS" <<'GUEST_DIAGNOSTICS_PYTHON'
#!/usr/bin/env python3
"""Bounded, incomplete evidence only; never clean up or mutate guest networking."""
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile

FILE_LIMIT = 131072
TOTAL_LIMIT = 8388608
FILE_COUNT_LIMIT = 64
NODES = ("client", "bootstrap1", "bootstrap2", "relay0", "relay1", "relay2",
         "relay3", "relay4", "relay5", "exit", "exit2")
SAFE_NAMES = {"runner.stdout", "runner.stderr", "guest-exit-status", "current-phase",
              "reciprocity-private-dns-smoke.json",
              "private-unbound-proof.json", "private-unbound-build.log",
              "private-unbound-package.json", "private-unbound-package-lifecycle.json",
              "worker-network-diagnostics.txt", "host-state-before.json", "host-state-after.json",
              "content-provider-adaptive-worker-budget.json", "content-provider-adaptive-https-worker-budget.json",
              "content-provider-adaptive-continuation.json", "content-provider-adaptive-https-continuation.json",
              "content-provider-adaptive-resource-ready.json", "content-provider-adaptive-https-resource-ready.json",
              "report.json", "local-link-smoke.json", "wifi-link-smoke.json",
              "reciprocity-smoke.json", "mixed-link-smoke.json", "mpquic-growth-smoke.json", "mptcp-growth-smoke.json", "mptcp-refill-smoke.json", "sharing-smoke.json", "download-sharing-smoke.json",
              "uplink-link-smoke.json", "crash-recovery.json", "content-network-smoke.json", "content-message-smoke.json", "content-https-smoke.json", "content-provider-smoke.json", "content-replication-smoke.json", "content-mailbox-smoke.json", "dns-cache-smoke.json",
              "content-custody-smoke.json", "content-custody-evidence.json", "content-custody-git-recovery.json",
              "content-custody-readiness.json",
              "content-custody-mail-update.json", "content-custody-mail-update-gates.json", "content-custody-mail-scheduled.json",
              "private-storage-peer-smoke.json", "private-storage-peer-evidence.json",
              "private-storage-replicas-smoke.json", "private-storage-replicas-evidence.json",
              "private-storage-handoff-smoke.json", "private-storage-handoff-evidence.json",
              "content-custody-initial.json", "content-custody-replacement.json", "content-custody-final-state.json",
              "content-custody-process-start.json", "content-custody-process.json", "content-custody-stopped.json",
              "content-custody-owner.err", "content-custody-withdrawal.json", "content-custody-withdrawn-service.json",
              "content-custody-source-removed.json", "content-custody-fetch-start.json", "content-custody-fetch.json",
              "content-custody-fetch.err", "content-custody-layout.json", "content-custody-publish.json",
              "content-repair-smoke.json", "content-repair-evidence.json",
              "agent-training-smoke.json", "agent-training-evidence.json",
              "agent-owner-priority-smoke.json", "agent-owner-priority-pressure.json",
              "agent-owner-priority-pressure.stderr",
              "agent-owner-cancel-smoke.json", "agent-owner-cancel-provision.json",
              "agent-owner-cancel-public-dataset.json", "agent-owner-cancel-isolation.json",
              "agent-owner-cancel-signal.json", "agent-owner-cancel-state.json",
              "agent-owner-cancel-worker.stdout", "agent-owner-cancel-worker.stderr",
              "agent-owner-cancel-observer.stderr", "agent-owner-cancel-provision.log",
              "agent-owner-cancel-training-prefix.stderr",
              "agent-training-worker.json", "agent-training-isolation.json",
              "agent-training-provision.json", "agent-training-observer.stderr",
              "agent-jobs-smoke.json", "agent-jobs-evidence.json", "agent-jobs-observation.json",
              "agent-public-task-smoke.json", "agent-public-task-evidence.json",
              "agent-public-task-result.json", "agent-public-task-result.err",
              "agent-public-task-resume.json", "agent-public-task-resume.err",
              "agent-public-document-smoke.json", "agent-public-document-evidence.json",
              "agent-public-collection-smoke.json", "agent-public-collection-evidence.json",
              "agent-task-graph-smoke.json", "agent-task-graph-evidence.json",
              "agent-ready-dag-smoke.json", "agent-ready-dag-evidence.json",
              "agent-model-planning-smoke.json", "agent-model-planning-evidence.json",
              "agent-model-task-graph-smoke.json", "agent-model-task-graph-evidence.json",
              "agent-successor-serving-smoke.json", "agent-successor-serving-evidence.json",
              "agent-active-recovery-smoke.json", "agent-active-recovery-evidence.json",
              "agent-adapter-aggregation-smoke.json", "agent-adapter-aggregation-evidence.json",
              "agent-autonomous-aggregation-smoke.json", "agent-autonomous-aggregation-evidence.json",
              "agent-policy-assessment-smoke.json", "agent-policy-assessment-evidence.json",
              "agent-public-document-first.json", "agent-public-document-first.err",
              "agent-public-document-result.json", "agent-public-document-result.err",
              "agent-public-document-resume.json", "agent-public-document-resume.err",
              "agent-jobs-loss-smoke.json", "agent-jobs-loss-evidence.json", "agent-jobs-loss-control.json",
              "agent-jobs-follow-smoke.json", "agent-jobs-follow-evidence.json",
              "agent-jobs-peer-recovery-smoke.json", "agent-jobs-peer-recovery-evidence.json",
              "agent-jobs-ready-queue-smoke.json", "agent-jobs-ready-queue-evidence.json",
              "agent-jobs-package-queue-smoke.json", "agent-jobs-package-queue-evidence.json",
              "agent-jobs-follow-result.json", "agent-jobs-follow-result.err",
              "agent-jobs-follow-files.json", "agent-jobs-follow-observer.err",
              "agent-jobs-follow-output.jsonl", "agent-jobs-follow-owner.json", "agent-jobs-follow-observer.log",
              "agent-jobs-replacement-observation.json", "agent-jobs-resume-result.json", "agent-jobs-resume-result.err",
              "agent-jobs-loss-plan.json", "agent-jobs-loss-injection.log", "agent-jobs-loss-injection.err",
              "agent-jobs-resume-ready.json", "agent-jobs-resume-files.json", "agent-jobs-replacement-observer.err",
              "agent-jobs-status-0.json", "agent-jobs-status-1.json", "agent-jobs-replacement-status.json", "agent-jobs-retained-status.json",
              "agent-jobs-result.json", "agent-jobs-result.err", "agent-jobs-provision.json", "agent-jobs-provision.err",
              "agent-jobs-aggregation-source.json", "agent-jobs-aggregation-source.err",
              "agent-jobs-aggregation-backend.json", "agent-jobs-aggregation-backend.err",
              "agent-jobs-aggregation-backend.log", "agent-jobs-aggregation-unit.json",
              "agent-artifact-smoke.json", "agent-artifact-evidence.json",
              "agent-train-cycle-smoke.json", "agent-train-cycle-evidence.json",
              "agent-train-loop-smoke.json", "agent-train-loop-evidence.json", "agent-train-loop-loop.json",
              "agent-train-loop-summary.json", "agent-train-loop-worker.err", "agent-train-loop-observer.err",
              "agent-peer-learning-smoke.json", "agent-peer-learning-evidence.json", "agent-peer-learning-files.json",
              "agent-artifact-quarantine-smoke.json", "agent-artifact-quarantine-evidence.json",
              "agent-artifact-quarantine-publish.json", "agent-artifact-quarantine-publish.err",
              "agent-peer-learning-selected.json", "agent-peer-learning-summary.json", "agent-peer-learning-cleanup.json",
              "agent-peer-learning-initial-fetch.json", "agent-peer-learning-worker.err", "agent-peer-learning-observer.err",
              "agent-train-loop-fetch.json", "agent-train-loop-fetch.err", "agent-train-loop-initial-fetch.err",
              "agent-artifact-cycle-result.json", "agent-artifact-cycle-training.json",
              "agent-artifact-cycle-isolation.json", "agent-artifact-cycle-files.json",
              "agent-artifact-cycle.err", "agent-artifact-cycle-observer.err",
              "agent-artifact-training.json", "agent-artifact-inference.json",
              "agent-artifact-provision.json", "agent-artifact-provision.err",
              "agent-artifact-training.err", "agent-artifact-inference.err",
              "a14-evidence.json", "a15-evidence.json"}
SAFE_NAMES.update(f"{kind}-{node}.{extension}" for node in NODES
                  for kind, extension in (("agent", "log"), ("helper", "log"),
                                           ("logs", "txt"), ("status", "txt"),
                                           ("peers", "txt"), ("roles", "txt")))
HANDOFF_DIAGNOSTIC_NAMES = {
    "runner.stdout", "runner.stderr", "guest-exit-status", "current-phase",
    "worker-network-diagnostics.txt", "host-state-before.json", "host-state-after.json",
} | {f"{kind}-{node}.{extension}" for node in NODES
     for kind, extension in (("agent", "log"), ("helper", "log"), ("logs", "txt"),
                             ("status", "txt"), ("peers", "txt"), ("roles", "txt"))}
REPLICA_NAMES = {"a01-expected-peers.json"} | {
    f"private-storage-replicas-{name}.json" for name in (
        "smoke", "evidence", "prepare", "upload", "failover", "finish", "withdrawal",
        "deleted_usage", "private_cleanup", "isolation", "layout")
} | {name for phase in ("upload", "failover", "finish") for name in (
    f"private-storage-replicas-{phase}-live-selection.json",
    f"private-storage-replicas-{phase}-gates.json",
    f"content-provider-private-storage-replicas-{phase}-control.json",
    *(f"private-storage-replicas-{phase}-privacy-{role}.json"
      for role in ("client", "relay0", "relay1", "relay2", "exit")),
)}
HANDOFF_NAMES = {"a01-expected-peers.json"} | {
    f"private-storage-handoff-{name}.json" for name in (
        "smoke", "evidence", "prepare", "upload", "pending", "complete", "restore_b", "restore_c",
        "finish", "withdrawal", "isolation", "layout", "pending_usage", "complete_usage",
        "deleted_usage", "private_cleanup")
} | {name for phase in ("upload", "pending", "complete", "restore_b", "restore_c", "finish") for name in (
    f"private-storage-handoff-{phase}-live-selection.json",
    f"private-storage-handoff-{phase}-gates.json",
    f"content-provider-adaptive-private-storage-handoff-{phase}-control.json",
    *(f"private-storage-handoff-{phase}-privacy-{role}.json"
      for role in ("client", "relay0", "relay1", "relay2", "exit")),
)}
PAIRED_MAIL_PEERS_NAMES = {
    "paired-mail-peers-smoke.json", "paired-mail-supply.json", "paired-mail-peers-lifecycle.json",
    "a01-expected-peers.json", "host-state-before.json", "host-state-after.json", "guest-exit-status", "current-phase",
} | {
    f"paired-mail-peers-{role}-{step}.json" for role in ("sender", "recipient") for step in ("init", "pair")
} | {
    name for phase in ("enroll", "send", "receive") for name in (
        f"paired-mail-peers-{phase}.json", f"paired-mail-peers-{phase}-live-selection.json",
        f"paired-mail-peers-{phase}-route-diagnostic.json", f"paired-mail-peers-{phase}-preselection.json",
        f"paired-mail-peers-{phase}-gates.json",
        f"content-provider-mail-peers-{phase}-control.json",
        *(f"paired-mail-peers-{phase}-{role}.json" for role in ("client", "relay4", "exit")),
    )
}
PAIRED_MAIL_NAMES = {"paired-mail-smoke.json", "paired-mail-supply.json", "content-mailbox-smoke.json",
                     "host-state-before.json", "host-state-after.json", "guest-exit-status", "current-phase"} | {
    n for phase in ("send", "receive") for n in (
        f"paired-mail-{phase}.json", f"paired-mail-{phase}-route-diagnostic.json", f"content-mailbox-paired-{phase}-live-selection.json",
        f"content-mailbox-paired-{phase}-gates.json", f"content-provider-mailbox-paired-{phase}-control.json",
        *(f"content-mailbox-paired-{phase}-privacy-{r}.json" for r in ("client","relay0","relay1","relay2","exit")))}
SIGNAL_MAILBOX_NAMES = {"signal-backup-provision.json", "host-state-before.json", "host-state-after.json",
                        "guest-exit-status", "current-phase", "signal-mailbox-smoke.json", "signal-mailbox-native.json",
                        "content-mailbox-smoke.json", "content-mailbox-desktop-live-selection.json",
                        "content-mailbox-desktop-gates.json", "content-provider-mailbox-desktop-control.json",
         "signal-mailbox-send-route-diagnostic.json", "signal-mailbox-receive-route-diagnostic.json"} | {
    f"content-mailbox-desktop-privacy-{role}.json" for role in ("client", "relay0", "relay1", "relay2", "exit")}
SIGNAL_NAMES = {"a01-expected-peers.json", "signal-backup-provision.json",
                "host-state-before.json", "host-state-after.json", "guest-exit-status", "current-phase"} | {
    f"signal-backup-{name}.json" for name in (
        "smoke", "evidence", "prepare", "native", "finish", "deleted_usage", "private_cleanup",
        "isolation", "layout", "guard", "native-live-selection", "native-gates")
} | {"content-provider-signal-backup-native-control.json"} | {
    f"signal-backup-native-privacy-{role}.json" for role in ("client", "relay0", "relay1", "relay2", "exit")
}


FRAGMENTS_NAMES = {"a01-expected-peers.json"} | {
    f"private-storage-fragments-{name}.json" for name in (
        "smoke", "evidence", "prepare", "upload", "restore", "finish", "withdrawal",
        "isolation", "layout", "uploaded_usage", "restored_usage", "deleted_usage", "private_cleanup")
} | {name for phase in ("upload", "restore", "finish") for name in (
    f"private-storage-fragments-{phase}-live-selection.json",
    f"private-storage-fragments-{phase}-gates.json",
    f"content-provider-adaptive-private-storage-fragments-{phase}-control.json",
    *(f"private-storage-fragments-{phase}-privacy-{role}.json"
      for role in ("client", "relay0", "relay1", "relay2", "exit")),
)}

MAINTENANCE_NAMES = (FRAGMENTS_NAMES - {"private-storage-fragments-smoke.json", "private-storage-fragments-evidence.json"}) | {
    "private-storage-maintenance-smoke.json", "private-storage-maintenance-evidence.json",
    "private-storage-maintenance-lifecycle.json",
    "private-storage-maintenance-lifecycle-failure.json",
    "private-storage-maintenance-route-diagnostic.json",
    "private-storage-maintenance-provider-events.json",
    "private-storage-maintenance-helper-acquire.json",
    "private-storage-provider-activity.json",
    "private-storage-fixture-correlation.json",
    "storage-consumer-provider-usage.json",
    "storage-consumer-failure-boundary.json",
    "private-storage-maintenance-inventory.json",
    "private-storage-maintenance-supervisor.json",
    "private-storage-maintenance-control-transition.json",
    *(f"private-storage-fragments-{phase}-layout.json"
      for phase in ("upload", "lifecycle", "restore", "finish")),
    "private-storage-fragments-lifecycle-live-selection.json",
    "private-storage-fragments-lifecycle-gates.json",
    "content-provider-adaptive-private-storage-fragments-lifecycle-control.json",
    *(f"private-storage-fragments-lifecycle-privacy-{role}.json"
      for role in ("client", "relay0", "relay1", "relay2", "exit")),
}
MAINTENANCE_NAMES |= {f"storage-consumer-{name}.json" for name in (
    "provision", "prepare", "publish", "exercise", "finish", "withdrawal",
    "private-cleanup", "evidence", "isolation")
} | {f"private-storage-fragments-consumer_{name}_usage.json" for name in (
    "uploaded", "restored", "deleted")
} | {name for phase in ("publish", "exercise", "finish") for name in (
    f"private-storage-fragments-consumer-{phase}-layout.json",
    f"private-storage-fragments-consumer-{phase}-live-selection.json",
    f"private-storage-fragments-consumer-{phase}-gates.json",
    f"content-provider-adaptive-private-storage-fragments-consumer-{phase}-control.json",
    *(f"private-storage-fragments-consumer-{phase}-privacy-{role}.json"
      for role in ("client", "relay0", "relay1", "relay2", "exit")),
)}
MAINTENANCE_LARGE_NAMES = {
    "private-storage-maintenance-smoke.json", "private-storage-maintenance-evidence.json",
    "storage-consumer-evidence.json",
}
CONSUMER_CONTROL_NAMES = {"storage-consumer-control-underlay.json"} | {
    f"storage-consumer-{phase}-control-{suffix}.json"
    for phase in ("publish", "exercise", "finish")
    for suffix in ("before", "after", "relay0", "relay1", "relay2")
}
MAINTENANCE_NAMES |= CONSUMER_CONTROL_NAMES
MAINTENANCE_PRIORITY_NAMES = {
    name for name in MAINTENANCE_NAMES if name not in CONSUMER_CONTROL_NAMES and (
    name.startswith("storage-consumer-") or name.startswith("private-storage-maintenance-")
    or name.endswith("_usage.json") or name.endswith("private_cleanup.json"))
} | {"host-state-before.json", "host-state-after.json", "guest-exit-status", "current-phase",
     "private-storage-provider-activity.json", "private-storage-fixture-correlation.json"}

SIGNAL_FRAGMENT_NAMES = {"a01-expected-peers.json", "signal-backup-provision.json", "signal-backup-fragments-route-diagnostic.json",
    "signal-backup-private_cleanup.json", "host-state-before.json", "host-state-after.json",
    "guest-exit-status", "current-phase"} | {
    f"signal-backup-fragments-{name}.json" for name in (
        "smoke", "evidence", "prepare", "native", "uploaded", "refusal", "restore", "finish", "withdrawal",
        "uploaded_usage", "restored_usage", "deleted_usage", "isolation", "layout", "guard")
} | {name for phase in ("upload", "restore", "finish") for name in (
    f"private-storage-fragments-{phase}-live-selection.json",
    f"private-storage-fragments-{phase}-gates.json",
    f"content-provider-adaptive-private-storage-fragments-{phase}-control.json",
    *(f"private-storage-fragments-{phase}-privacy-{role}.json"
      for role in ("client", "relay0", "relay1", "relay2", "exit")),
)}


IMAGE_NAMES = (FRAGMENTS_NAMES - {"private-storage-fragments-smoke.json", "private-storage-fragments-evidence.json"}) | {
    "image-snapshot-smoke.json", "image-snapshot-evidence.json", "image-snapshot-provision.json",
    "image-snapshot-route-diagnostic.json",
}

CLOUD_NAMES = (FRAGMENTS_NAMES - {"private-storage-fragments-smoke.json", "private-storage-fragments-evidence.json"}) | {
    "cloud-private-file-smoke.json", "cloud-private-file-evidence.json", "cloud-private-file-provision.json",
    "cloud-private-file-route-diagnostic.json", "cloud-private-file-packaged-install.json",
    "cloud-private-file-packaged-shared-core.json",
}

UPLOAD_NAMES = (FRAGMENTS_NAMES - {"private-storage-fragments-smoke.json", "private-storage-fragments-evidence.json"}) | {
    "cloud-private-upload-smoke.json", "cloud-private-upload-evidence.json", "cloud-private-upload-provision.json",
    "cloud-private-upload-route-diagnostic.json",
    "cloud-private-upload-readiness.json",
}


COOPERATIVE_BROWSER_NAMES = {f"agent-cooperative-browser-{name}.json" for name in (
    "smoke", "evidence", "provision", "panel", "observation", "result", "cleanup", "input", "diagnostic",
    "route-diagnostic")
} | {"a01-expected-peers.json", "agent-jobs-layout.json", "agent-jobs-provision.json",
     "agent-jobs-private-cleanup.json", "content-custody-fetch-live-selection.json",
     "content-custody-fetch-gates.json", "content-provider-custody-fetch-control.json",
     "host-state-before.json", "host-state-after.json", "guest-exit-status", "current-phase"
} | {f"content-custody-fetch-privacy-{role}.json" for role in ("client", "relay0", "relay1", "relay2", "exit")}

COOPERATIVE_MAIL_NAMES = {name.replace("agent-cooperative-browser-", "agent-cooperative-mail-", 1)
                          for name in COOPERATIVE_BROWSER_NAMES} | {"agent-jobs-selection.json",
    "agent-cooperative-mail-route-coverage.json", "agent-cooperative-mail-route-sampler-failure.json",
} | {
    f"agent-cooperative-mail-control-{relay}.json" for relay in ("relay0", "relay1", "relay2")
}
COOPERATIVE_CODE_NAMES = {name.replace("agent-cooperative-browser-", "agent-cooperative-code-")
                          for name in COOPERATIVE_BROWSER_NAMES
                          if name != "agent-cooperative-browser-panel.json"} | {"agent-cooperative-code-driver.json"}
COOPERATIVE_CODE_PROPOSAL_NAMES = {f"agent-cooperative-code-proposal-{name}.json" for name in (
    "smoke", "evidence", "provision", "driver", "observation", "result", "diagnostic", "capacity", "discovery", "discovery-drain", "control", "editor")
} | {name for name in COOPERATIVE_BROWSER_NAMES if not name.startswith("agent-cooperative-browser-")}
COOPERATIVE_CODE_PROPOSAL_NAMES |= {
    "content-custody-executor-discovery-live-selection.json", "content-custody-executor-discovery-gates.json",
    "content-provider-custody-executor-discovery-control.json",
} | {f"content-custody-executor-discovery-privacy-{role}.json" for role in ("client", "relay0", "relay1", "relay2", "exit")}

BROWSER_FILTER_NAMES = {f"browser-filter-delivery-{suffix}.json" for suffix in (
    "original-report", "original-outer-cleanup", "original-diagnostic", "evidence", "prepared", "cache-before", "cache-after",
    "launch", "tree-before", "tree-after", "input-cleanup", "retained", "artifacts")}
BROWSER_FILTER_HELPERS = ("browser-filter-delivery.py", "browser-filter-bundle.py",
    "content-provider-filter-smoke.py", "content-provider-site-smoke.py",
    "content-network-smoke.py", "content-provider-https-smoke.py")
WEATHER_CLIENT_NAMES = {f"weather-client-delivery-{suffix}.json" for suffix in (
    "cold-evidence", "evidence", "acquisition", "original-report", "tree-before", "tree-after",
    "cache-before", "cache-after", "input-cleanup")}
WEATHER_CLIENT_HELPERS = ("weather-client-delivery.py", "weather-client-bundle.py",
    "browser-filter-bundle.py", "content-provider-https-smoke.py", "content-network-smoke.py")
WEATHER_PRODUCTS_NAMES = {name.replace("weather-client-delivery-", "weather-products-delivery-", 1)
    for name in WEATHER_CLIENT_NAMES}
WEATHER_PRODUCTS_FAILURE_NAMES = {f"weather-products-delivery-{suffix}.json" for suffix in (
    "acquisition-failure", "export-status", "tree-before", "input-cleanup")}
WEATHER_PRODUCTS_HELPERS = ("weather-products-delivery.py", "weather-source-observer.mjs",
    "weather-public-drizzli-v4.json", *WEATHER_CLIENT_HELPERS)
WEATHER_PRODUCTS_V5_ADMISSION = "weather-public-overmorrow-v5.json"
WEATHER_ANDROID_NAMES = {"weather-android-delivery-evidence.json"}
WEATHER_ANDROID_HELPERS = ("weather-android-evidence.py", "weather-android-api.py",
    "weather-android-delivery.py", "weather-android-control.py", "weather-public-android-v6.json",
    *WEATHER_PRODUCTS_HELPERS)
LATE_PROVIDER_NAMES = {f"content-provider-late-recovery-{suffix}.json" for suffix in (
    "first-snapshot", "final-snapshot", "object", "run-cleanup", "cleanup", "evidence", "failure", "readiness")}
PRESSURE_PROVIDER_NAMES = {f"content-provider-pressure-{suffix}.json" for suffix in (
    "worker-budget", "continuation", "resource-ready", "evidence", "ready", "controller", "cleanup",
    "object", "fetch", "selection", "live-selection", "status-before", "status-after",
    "qdisc-before", "qdisc-limited", "qdisc-after", "qdisc-profile", "control-privacy")}
PRESSURE_PROVIDER_NAMES.update(f"content-provider-pressure-privacy-{node}.json"
    for node in ("client", "relay0", "relay1", "relay2", "exit"))
PRESSURE_PROVIDER_NAMES.update(f"content-provider-pressure-{node}-{operation}.json"
    for node in ("relay3", "relay4", "relay5") for operation in ("reset", "serve", "status", "stop"))
PRESSURE_PRIORITY_NAMES = {f"content-provider-pressure-{suffix}.json" for suffix in (
    "worker-budget", "continuation", "resource-ready", "evidence", "ready", "controller", "cleanup", "object", "fetch")}


def joined_client_helper(work, names, entrypoint):
    """Trust only the topology's immutable root-staged validation closure."""
    try:
        directory = work / "bin"
        if directory.resolve(strict=True) != directory:
            return None
        for parent in (directory, *directory.parents):
            info = parent.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                return None
        for name in names:
            path = directory / name
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                    or info.st_mode & 0o022 or not 0 < info.st_size <= 262144):
                return None
        return directory / entrypoint
    except OSError:
        return None


def browser_filter_helper(work):
    return joined_client_helper(work, BROWSER_FILTER_HELPERS, "browser-filter-delivery.py")


def weather_client_helper(work):
    # An Android closure never falls back to browser evidence or exports its
    # private receipt/configuration files, including after an interrupted run.
    try:
        (work / "bin/weather-android-evidence.py").lstat()
    except FileNotFoundError:
        pass
    except OSError:
        return None
    else:
        return joined_client_helper(work, WEATHER_ANDROID_HELPERS, "weather-android-evidence.py")
    # A present v2 entrypoint selects the complete v2 validation closure. If
    # unsafe, reject it rather than silently interpreting v2 evidence as v1.
    try:
        (work / "bin/weather-products-delivery.py").lstat()
    except FileNotFoundError:
        return joined_client_helper(work, WEATHER_CLIENT_HELPERS, "weather-client-delivery.py")
    except OSError:
        return None
    names = WEATHER_PRODUCTS_HELPERS
    # A v5 run stages its extra authority beside the immutable helpers. Check
    # it when present (including unsafe links), without requiring it for v1-4.
    # The evidence helper still requires the exact admission for a v5 manifest.
    try:
        (work / "bin" / WEATHER_PRODUCTS_V5_ADMISSION).lstat()
    except FileNotFoundError:
        pass
    except OSError:
        return None
    else:
        names = (*names, WEATHER_PRODUCTS_V5_ADMISSION)
    return joined_client_helper(work, names, "weather-products-delivery.py")


def weather_client_candidates(root, label, helper, target):
    # No raw forecast, request/config, CLI receipt or process log is exported.
    names = {"weather-client-delivery.py": WEATHER_CLIENT_NAMES,
        "weather-products-delivery.py": WEATHER_PRODUCTS_NAMES,
        "weather-android-evidence.py": WEATHER_ANDROID_NAMES}.get(helper.name)
    if names is None:
        return []
    action = "copy-artifacts"
    if helper.name == "weather-products-delivery.py":
        try:
            (root / "weather-products-delivery-acquisition-failure.json").lstat()
        except FileNotFoundError:
            pass
        except OSError:
            return []
        else:
            # Marker trust is checked by the immutable helper, never inferred
            # from existence; unsafe markers have no success-export fallback.
            action = "copy-failure-artifacts"
    validated = Path(tempfile.mkdtemp(prefix="weather-client-validated.", dir=target))
    export_status = 0
    try:
        subprocess.run(["/usr/bin/python3", "-I", "-B", str(helper), action, str(root),
                        str(validated), str(os.getuid()), str(os.getgid())],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       cwd="/", env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, timeout=3, check=True)
    except subprocess.CalledProcessError as error:
        if action != "copy-failure-artifacts" or error.returncode != 1:
            return []
        export_status = 1
    except (OSError, subprocess.SubprocessError):
        return []
    if action == "copy-failure-artifacts":
        names = weather_failure_exports(validated, export_status)
    return [(validated / name, f"{label}/{name}") for name in sorted(names)
            if (validated / name).is_file() and not (validated / name).is_symlink()]


def weather_failure_exports(validated, returncode):
    """Keep only a completed dedicated failure export, never a crashed partial write."""
    status_name = "weather-products-delivery-export-status.json"

    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate status key")
            value[key] = item
        return value

    def safe_file(path):
        info = path.lstat()
        return (stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_uid == os.getuid() and info.st_gid == os.getgid()
                and stat.S_IMODE(info.st_mode) == 0o600 and 0 < info.st_size <= 65536)

    try:
        status_path = validated / status_name
        if not safe_file(status_path):
            return set()
        observed = read_tail(status_path, 65536)
        if observed is None or observed[1] > 65536:
            return set()
        value = json.loads(observed[0], object_pairs_hook=unique)
        if (type(value) is not dict or set(value) != {"schema", "kind", "complete", "success", "exported", "rejected"}
                or type(value["schema"]) is not int or value["schema"] != 2
                or value["kind"] != "weather-products-failure-export"
                or value["complete"] is not True or value["success"] is not (returncode == 0)):
            return set()
        allowed = {"acquisition-failure", "tree-before", "input-cleanup"}
        exported, rejected = value["exported"], value["rejected"]
        if (type(exported) is not list or type(rejected) is not list
                or not all(type(item) is str for item in exported + rejected)
                or len(exported) != len(set(exported)) or len(rejected) != len(set(rejected))
                or not set(exported) <= allowed or not set(rejected) <= allowed | {"acquisition"}
                or set(exported) & set(rejected) or "acquisition-failure" not in exported
                or value["success"] is not (not rejected)):
            return set()
        names = {f"weather-products-delivery-{suffix}.json" for suffix in exported} | {status_name}
        if not names <= WEATHER_PRODUCTS_FAILURE_NAMES or not all(safe_file(validated / name) for name in names):
            return set()
        return names
    except (OSError, ValueError, TypeError):
        return set()


def browser_filter_candidates(root, label, helper, target):
    # Reuse the closed recursive JSON validator, never import the worker's
    # Browser tree or copy its logs. A failed/missing validator yields no files.
    validated = Path(tempfile.mkdtemp(prefix="browser-filter-validated.", dir=target))
    try:
        subprocess.run(["/usr/bin/python3", "-I", "-B", str(helper), "copy-artifacts", str(root),
                        str(validated), str(os.getuid()), str(os.getgid())],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       cwd="/", env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, timeout=3, check=True)
    except (OSError, subprocess.SubprocessError):
        return []
    return [(validated / name, f"{label}/{name}") for name in sorted(BROWSER_FILTER_NAMES)
            if (validated / name).is_file() and not (validated / name).is_symlink()]


def read_tail(path, limit=FILE_LIMIT):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                return None
            stream.seek(max(0, info.st_size - limit))
            return stream.read(limit), info.st_size
    except OSError:
        return None


def phase_at(path):
    observed = read_tail(path, 65)
    if observed is None or observed[1] > 65:
        return None
    value = observed[0].strip().decode("ascii", errors="replace")
    return value if re.fullmatch(r"[a-z0-9-]{1,64}", value) else None


def helper_processes(cgroups, proc):
    processes = []
    for node in NODES:
        unit = f"volparossa-alpha-helper@{node}.service"
        members = read_tail(cgroups / unit / "cgroup.procs", 8192)
        if members is None:
            continue
        for raw_pid in members[0].split()[:64]:
            if not raw_pid.isdigit() or len(raw_pid) > 10 or len(processes) >= 128:
                continue
            pid = raw_pid.decode("ascii")
            directory = proc / pid
            identity = read_tail(directory / "cgroup", 8192)
            if identity is None or f"0::/system.slice/{unit}".encode() not in identity[0].splitlines():
                continue
            record = {"node": node, "pid": int(pid)}
            for field in ("stat", "wchan", "syscall"):
                observed = read_tail(directory / field, 1024)
                record[field] = None if observed is None else observed[0].decode("ascii", errors="replace").strip()
            try:
                namespace = os.readlink(directory / "ns/net")
                record["netns"] = namespace if re.fullmatch(r"net:\[[0-9]+\]", namespace) else None
            except OSError:
                record["netns"] = None
            processes.append(record)
    return processes


def collect(home, opt, revision, scenario, guest_status,
            cgroups=Path("/sys/fs/cgroup/system.slice"), proc=Path("/proc")):
    target = Path(tempfile.mkdtemp(prefix="alpha-incomplete.", dir=home))
    entries = []
    seen_sources = set()
    seen_maintenance_bytes = set()
    total = 0
    browser_names = set()
    if scenario == "browser-network":
        # The exact source archive supplies a closed metadata-only export list;
        # never fall back to the generic agent/content log globs for this scenario.
        browser_names = {"browser-network-smoke.json"}
        try:
            result = subprocess.run(["/usr/bin/python3", "-B", str(home / "source/tests/integration/browser-network-smoke.py"),
                                     "export-names"], capture_output=True, timeout=5, check=True)
            names = result.stdout.decode("ascii").splitlines()
            if (len(result.stdout) <= 4096 and 1 <= len(names) <= 32 and len(set(names)) == len(names)
                    and all(re.fullmatch(r"browser-network-[a-z0-9-]+\.json", name) for name in names)):
                browser_names.update(names)
        except (OSError, UnicodeError, subprocess.SubprocessError):
            pass
    file_count_limit = 128 if scenario in ("agent-task-graph", "agent-ready-dag", "agent-model-planning", "agent-model-task-graph", "agent-successor-serving", "agent-active-recovery", "agent-adapter-aggregation", "agent-autonomous-aggregation", "agent-policy-assessment") else FILE_COUNT_LIMIT
    if scenario == "agent-autonomous-aggregation":
        file_count_limit = 192
    if scenario in ("reciprocity-private-dns", "private-storage-handoff", "private-storage-fragments", "private-storage-maintenance", "image-snapshot", "cloud-private-file", "cloud-private-upload"):
        # Bounded DNS and six-phase custody evidence exceed the default file count.
        file_count_limit = 128
    candidates = [(home / name, f"driver/{name}") for name in
                  ("guest-phase.txt", "cargo-build.log", "egress-netns-test.log",
                   "package-lifecycle.stdout", "package-lifecycle.stderr")]
    if scenario in ("agent-cooperative-browser", "agent-cooperative-browser-discovered", "agent-cooperative-mail", "agent-cooperative-code", "agent-cooperative-code-proposal"):
        candidates = [(home / "guest-phase.txt", "driver/guest-phase.txt")]
    if scenario in ("paired-mail", "paired-mail-peers"):
        candidates = [(home / "guest-phase.txt", "driver/guest-phase.txt")]
    if scenario in ("signal-backup", "signal-backup-fragments", "signal-mailbox"):
        # Never collect raw native/runner/build logs or arbitrary content-* files.
        candidates = [(home / "guest-phase.txt", "driver/guest-phase.txt"),
                      (home / "signal-backup-runtime/provision.json", "driver/signal-backup-provision.json")]
    if scenario in ("agent-private-conversation", "agent-native-coding", "agent-native-editor"):
        candidates = [(home / name, f"driver/{name}") for name in ("guest-phase.txt", "cargo-build.log")]
    if scenario == "weather-decoder-abi":
        candidates = [(home / "guest-phase.txt", "driver/guest-phase.txt")]
    if scenario in ("private-storage-fragments", "private-storage-maintenance", "image-snapshot", "cloud-private-file", "cloud-private-upload"):
        candidates = [(home / "guest-phase.txt", "driver/guest-phase.txt")]
        if scenario == "image-snapshot":
            candidates.append((opt / "volparossa-image/provision.json", "driver/image-snapshot-provision.json"))
        elif scenario in ("cloud-private-file", "cloud-private-upload"):
            candidates.append((opt / "volparossa-cloud/provision.json", f"driver/{scenario}-provision.json"))
        elif scenario == "private-storage-maintenance":
            candidates.append((opt / "volparossa-storage-consumers/provision.json", "driver/storage-consumer-provision.json"))
    roots = [(home / "alpha-output", "published")]
    pattern = "vu.*" if scenario == "cloud-private-upload" else "va.*"
    name_pattern = r"vu\.[A-Za-z0-9]{6}" if scenario == "cloud-private-upload" else r"va\.[0-9a-f]{32}\.[A-Za-z0-9]{6}"
    for path in sorted(opt.glob(pattern))[:32]:
        if not path.is_symlink() and path.is_dir() and re.fullmatch(name_pattern, path.name):
            roots.append((path, f"work-{len(roots)}"))
            if len(roots) == 5:
                break
    if scenario == "private-storage-maintenance":
        # Keep terminal receipts before packet evidence across both published
        # and interrupted work roots, under the existing 128-file/byte bounds.
        for root, label in roots:
            if root.is_dir() and not root.is_symlink():
                candidates.extend((root / name, f"{label}/{name}")
                    for name in sorted(MAINTENANCE_PRIORITY_NAMES))
    if scenario == "content-provider":
        # Keep the aggregate outcome/terminal phase even if later diagnostics
        # fill the unchanged emergency file budget.
        for root, label in roots:
            if root.is_dir() and not root.is_symlink():
                candidates.extend((root / name, f"{label}/{name}")
                    for name in ("content-provider-smoke.json", "current-phase"))
        # Prioritize already validated exact Browser receipts before generic
        # diagnostics consume the existing file-count/byte limits. This is
        # recovery evidence only, even when an inner receipt says passed=true.
        helper = next((found for root, _ in roots[1:]
                       if (found := browser_filter_helper(root)) is not None), None)
        if helper is not None:
            for root, label in roots:
                if root.is_dir() and not root.is_symlink():
                    candidates.extend(browser_filter_candidates(root, label, helper, target))
        helper = next((found for root, _ in roots[1:]
                       if (found := weather_client_helper(root)) is not None), None)
        if helper is not None:
            for root, label in roots:
                if root.is_dir() and not root.is_symlink():
                    candidates.extend(weather_client_candidates(root, label, helper, target))
        # Preserve the small, exact late-provider diagnostic set before older
        # content globs exhaust the unchanged bounds. These are incomplete-run
        # observations, never proof of successful cleanup or live acceptance.
        for root, label in roots:
            if root.is_dir() and not root.is_symlink():
                candidates.extend((root / name, f"{label}/{name}") for name in sorted(LATE_PROVIDER_NAMES))
        # Preserve the closed pressure outcome first; the remaining exact raw
        # evidence is best effort under the same 64-file/8MiB emergency bounds.
        for names in (PRESSURE_PRIORITY_NAMES, PRESSURE_PROVIDER_NAMES - PRESSURE_PRIORITY_NAMES):
            for root, label in roots:
                if root.is_dir() and not root.is_symlink():
                    candidates.extend((root / name, f"{label}/{name}") for name in sorted(names))
    for root, label in roots:
        if root.is_symlink() or not root.is_dir():
            continue
        if scenario in ("agent-cooperative-browser", "agent-cooperative-browser-discovered", "agent-cooperative-mail", "agent-cooperative-code", "agent-cooperative-code-proposal"):
            names = COOPERATIVE_CODE_NAMES if scenario == "agent-cooperative-code" else COOPERATIVE_BROWSER_NAMES
            if scenario == "agent-cooperative-code-proposal":
                names = COOPERATIVE_CODE_PROPOSAL_NAMES
            elif scenario == "agent-cooperative-mail":
                names = COOPERATIVE_MAIL_NAMES
            candidates.extend((root / name, f"{label}/{name}") for name in sorted(names))
            continue
        if scenario in ("paired-mail", "paired-mail-peers"):
            names = PAIRED_MAIL_PEERS_NAMES if scenario == "paired-mail-peers" else PAIRED_MAIL_NAMES
            candidates.extend((root / name, f"{label}/{name}") for name in sorted(names))
            continue
        if scenario in ("signal-backup", "signal-backup-fragments", "signal-mailbox"):
            candidates.extend((root / name, f"{label}/{name}") for name in sorted(
                SIGNAL_MAILBOX_NAMES if scenario == "signal-mailbox" else SIGNAL_FRAGMENT_NAMES if scenario == "signal-backup-fragments" else SIGNAL_NAMES))
            continue
        if scenario == "transaction-abci":
            # Closed receipts only: never scan validator stores, account seeds or logs.
            if label == "published":
                candidates.extend((root / name, f"{label}/{name}") for name in (
                    "transaction-abci-build.json", "transaction-abci-inner.json",
                    "transaction-abci-acceptance.json", "guest-exit-status", "guest-phase"))
            continue
        if scenario == "weather-decoder-abi":
            # Only this synthetic public probe's bounded named outputs; never
            # copy admitted tools, source archives, private scratch or raw keys.
            if label == "published":
                candidates.extend((root / name, f"{label}/{name}") for name in (
                    "report.json", "elf.log", "sandbox.log", "version.log", "decode-first.log",
                    "decode-last.log", "current-phase", "guest-exit-status"))
            continue
        if scenario in ("agent-private-conversation", "agent-native-coding", "agent-native-editor"):
            # The owned private root, prompts, raw model answers and client logs are never scanned.
            if label == "published":
                candidates.extend((root / name, f"{label}/{name}") for name in (
                    f"{scenario}-smoke.json", "host-state-before.json", "host-state-after.json",
                    "current-phase", "guest-exit-status", "runner.stdout", "runner.stderr"))
            continue
        if scenario == "browser-network":
            selected = browser_names | {"current-phase", "guest-exit-status",
                                        "host-state-before.json", "host-state-after.json"}
            candidates.extend((root / name, f"{label}/{name}") for name in sorted(selected))
            continue
        if scenario in ("private-storage-fragments", "private-storage-maintenance", "image-snapshot", "cloud-private-file", "cloud-private-upload"):
            names = MAINTENANCE_NAMES if scenario == "private-storage-maintenance" else UPLOAD_NAMES if scenario == "cloud-private-upload" else CLOUD_NAMES if scenario == "cloud-private-file" else IMAGE_NAMES if scenario == "image-snapshot" else FRAGMENTS_NAMES
            candidates.extend((root / name, f"{label}/{name}") for name in sorted(names))
            candidates.extend((root / name, f"{label}/{name}") for name in
                              ("host-state-before.json", "host-state-after.json", "guest-exit-status"))
            continue  # No raw logs, generic globs, private journals, grants or owner data.
        if scenario == "private-storage-handoff":
            candidates.extend((root / name, f"{label}/{name}") for name in sorted(HANDOFF_NAMES))
            candidates.extend((root / name, f"{label}/{name}") for name in sorted(HANDOFF_DIAGNOSTIC_NAMES))
            # No generic content-* glob: this fixture owns private grants, requests and journals.
            continue
        if scenario == "private-storage-replicas":
            # Prioritize only exact sanitized source files within the existing count/byte caps.
            candidates.extend((root / name, f"{label}/{name}") for name in sorted(REPLICA_NAMES))
        for name in sorted(SAFE_NAMES):
            candidates.append((root / name, f"{label}/{name}"))
        if scenario == "reciprocity-private-dns":
            # Fixed JSON-only fixture observations; never export raw DNS packets.
            candidates.extend((path, f"{label}/{path.name}") for path in
                              sorted(root.glob("reciprocity-private-dns-*.json"))[:48]
                              if re.fullmatch(r"reciprocity-private-dns-[a-z0-9-]+\.json", path.name))
        if scenario == "content-custody":
            custody_phases = [path for path in sorted(root.glob("content-custody-*.json"))
                              if re.fullmatch(r"content-custody-(initial|replacement|fetch)-(privacy-(client|relay0|relay1|relay2|exit)|live-selection|gates)\.json", path.name)]
            candidates.extend((path, f"{label}/{path.name}") for path in custody_phases[:21])
            custody_control = [path for path in sorted(root.glob("content-provider-adaptive-*.json"))
                               if re.fullmatch(r"content-provider-adaptive-(custody-(initial|replacement|fetch)-control|control-(filter|relay[345]-(out|back)))\.json", path.name)]
            candidates.extend((path, f"{label}/{path.name}") for path in custody_control[:10])
        if scenario == "agent-jobs-peer-recovery":
            candidates.extend((path, f"{label}/{path.name}") for path in sorted(root.glob("agent-jobs-peer-recovery-*"))[:32]
                              if re.fullmatch(r"agent-jobs-peer-recovery-[a-z0-9-]+\.(json|jsonl|err|log)", path.name))
            candidates.extend((path, f"{label}/{path.name}") for path in sorted(root.glob("content-custody-peer-*-privacy-*.json"))[:24]
                              if re.fullmatch(r"content-custody-peer-(initial|replacement)-privacy-[a-z0-9-]+\.json", path.name))
            candidates.extend((path, f"{label}/{path.name}") for path in sorted(root.glob("content-provider-adaptive-peer-*-control.json"))[:2]
                              if re.fullmatch(r"content-provider-adaptive-peer-(initial|replacement)-control\.json", path.name))
        if scenario == "agent-jobs-ready-queue":
            candidates.extend((path, f"{label}/{path.name}") for path in sorted(root.glob("agent-jobs-ready-queue-*"))[:32]
                              if re.fullmatch(r"agent-jobs-ready-queue-[a-z0-9-]+\.(json|jsonl|err|log)", path.name))
        if scenario == "agent-jobs-package-queue":
            candidates.extend((path, f"{label}/{path.name}") for path in sorted(root.glob("agent-jobs-package-queue-*"))[:32]
                              if re.fullmatch(r"agent-jobs-package-queue-[a-z0-9-]+\.(json|jsonl|err|log)", path.name))
        if scenario in ("agent-public-collection", "agent-public-network-sources"):
            candidates.extend((path, f"{label}/{path.name}") for path in sorted(root.glob("agent-public-collection-*"))[:64]
                              if re.fullmatch(r"agent-public-collection-[a-z0-9-]+\.(json|jsonl|err|log)", path.name))
        if scenario == "agent-task-graph":
            candidates.extend((path, f"{label}/{path.name}") for path in sorted(root.glob("agent-task-graph-*"))[:128]
                              if re.fullmatch(r"agent-task-graph-[a-z0-9-]+\.(json|jsonl|err|log)", path.name))
        if scenario == "agent-ready-dag":
            candidates.extend((path, f"{label}/{path.name}") for path in sorted(root.glob("agent-ready-dag-*"))[:128]
                              if re.fullmatch(r"agent-ready-dag-[a-z0-9-]+\.(json|jsonl|err|log)", path.name))
        if scenario == "agent-model-planning":
            candidates.extend((path, f"{label}/{path.name}") for path in sorted(root.glob("agent-model-planning-*"))[:128]
                              if re.fullmatch(r"agent-model-planning-[a-z0-9-]+\.(json|jsonl|err|log)", path.name))
        if scenario == "agent-model-task-graph":
            candidates.extend((path, f"{label}/{path.name}") for path in sorted(root.glob("agent-model-task-graph-*"))[:128]
                              if re.fullmatch(r"agent-model-task-graph-[a-z0-9-]+\.(json|jsonl|err|log)", path.name))
        if scenario == "agent-successor-serving":
            candidates.extend((path, f"{label}/{path.name}") for path in sorted(root.glob("agent-successor-serving-*"))[:128]
                              if re.fullmatch(r"agent-successor-serving-[a-z0-9-]+\.(json|jsonl|err|log)", path.name))
        if scenario == "agent-active-recovery":
            candidates.extend((path, f"{label}/{path.name}") for path in sorted(root.glob("agent-active-recovery-*"))[:128]
                              if re.fullmatch(r"agent-active-recovery-[a-z0-9-]+\.(json|jsonl|err|log)", path.name))
        if scenario in ("agent-adapter-aggregation", "agent-autonomous-aggregation"):
            candidates.extend((path, f"{label}/{path.name}") for path in sorted(root.glob("agent-adapter-aggregation-*"))[:128]
                              if re.fullmatch(r"agent-adapter-aggregation-[a-z0-9-]+\.(json|jsonl|err|log)", path.name))
        if scenario == "agent-autonomous-aggregation":
            candidates.extend((path, f"{label}/{path.name}") for path in sorted(root.glob("agent-autonomous-aggregation-*"))[:128]
                              if re.fullmatch(r"agent-autonomous-aggregation-[a-z0-9-]+\.(json|jsonl|err|log)", path.name))
            candidates.extend((path, f"{label}/{path.name}") for path in sorted(root.glob("agent-aggregate-recovery-*"))[:64]
                              if re.fullmatch(r"agent-aggregate-recovery-[a-z0-9-]+\.(json|jsonl|err|log)", path.name))
        if scenario == "agent-policy-assessment":
            candidates.extend((path, f"{label}/{path.name}") for path in sorted(root.glob("agent-policy-assessment-*"))[:128]
                              if re.fullmatch(r"agent-policy-assessment-[a-z0-9-]+\.(json|jsonl|err|log)", path.name))
        if scenario == "agent-reasoning":
            candidates.extend((root / name, f"{label}/{name}") for name in (
                "agent-reasoning-smoke.json", "agent-reasoning-provision.json", "agent-reasoning-provision.log",
                "agent-reasoning-isolation.json", "agent-reasoning-cpu.json", "agent-reasoning-worker.json",
                "agent-reasoning-limits.json",
                "agent-reasoning-worker.stderr", "agent-reasoning-observer.stderr", "agent-reasoning-source.txt",
                "agent-reasoning-dataset.json", "agent-reasoning-answer.json", "agent-reasoning-semantic_review.json",
                "agent-reasoning-framework.json", "agent-reasoning-context.txt", "agent-reasoning-context.manifest",
                "agent-reasoning-dataset.manifest", "agent-reasoning-context-publication.json",
                "agent-reasoning-dataset-publication.json", "agent-reasoning-source.manifest",
                "agent-reasoning-source-publication.json"))
        if scenario == "speech-recognition":
            candidates.extend((root / name, f"{label}/{name}") for name in (
                "speech-recognition-smoke.json", "speech-synthesis-smoke.json", "speech-reference.json", "speech-bicycle.json", "speech-station.json"))
        if scenario == "agent-private-task":
            # Exact synthetic-fixture proof only, never arbitrary private input,
            # model reports or a prefix glob over the owner's work area.
            candidates.extend((root / name, f"{label}/{name}") for name in (
                "agent-private-task-smoke.json", "agent-private-task-provision.json",
                "agent-private-task-isolation.json", "agent-private-task-snapshot.json",
                "agent-private-task-answer.json", "agent-private-task-owner_controls.json",
                "agent-private-task-stdout_boundary.json", "agent-private-task-provision.log",
                "agent-private-task-result_boundary.json", "agent-private-task-private_service.json"))
        if scenario == "agent-private-code":
            candidates.extend((root / name, f"{label}/{name}") for name in (
                "agent-private-code-smoke.json", "agent-private-code-provision.json",
                "agent-private-code-client.json", "agent-private-code-answer.json",
                "agent-private-task-provision.json", "agent-private-task-provision.log",
                "agent-private-task-isolation.json", "agent-private-task-snapshot.json",
                "agent-private-task-owner_controls.json", "agent-private-task-result_boundary.json",
                "agent-private-task-private_service.json"))
        if scenario == "agent-private-browser":
            # Only the separate empty-profile startup log is public diagnostic data.
            # Never export the combined private session's log/profile or raw answer.
            candidates.extend((root / name, f"{label}/{name}") for name in (
                "agent-private-browser-smoke.json", "agent-private-browser-panel.json",
                "agent-private-browser-preflight.json", "agent-private-browser-startup-only.log",
                "agent-private-browser-provision.json", "agent-private-task-provision.json",
                "agent-private-task-isolation.json", "agent-private-task-snapshot.json",
                "agent-private-task-owner_controls.json", "agent-private-task-provision.log",
                "agent-private-task-result_boundary.json", "agent-private-task-private_service.json"))
        candidates.extend((path, f"{label}/{path.name}") for path in sorted(root.glob("wifi-link-*"))[:64]
                          if re.fullmatch(r"wifi-link-[a-z0-9-]+\.(json|txt|log)", path.name))
        candidates.extend((path, f"{label}/{path.name}") for path in sorted(root.glob("download-sharing-*"))[:64]
                          if re.fullmatch(r"download-sharing-[a-z0-9-]+\.(json|txt|log)", path.name))
        candidates.extend((path, f"{label}/{path.name}") for path in sorted(root.glob("content-*"))[:48]
                          if re.fullmatch(r"content-[a-z0-9-]+\.(json|txt|log|err|out)", path.name)
                          and (not path.name.startswith("content-provider-late-recovery-")
                               or scenario == "content-provider" and path.name in LATE_PROVIDER_NAMES)
                          and (not path.name.startswith("content-provider-pressure-")
                               or scenario == "content-provider" and path.name in PRESSURE_PROVIDER_NAMES))
        candidates.extend((path, f"{label}/{path.name}") for path in sorted(root.glob("agent-public-task-*"))[:32]
                          if re.fullmatch(r"agent-public-task-[a-z0-9-]+\.(json|err|log)", path.name))
        candidates.extend((path, f"{label}/{path.name}") for path in sorted(root.glob("agent-public-document-*"))[:32]
                          if re.fullmatch(r"agent-public-document-[a-z0-9-]+\.(json|err|log)", path.name))
        candidates.extend((path, f"{label}/{path.name}") for path in sorted(root.glob("agent-owner-cancel-*"))[:32]
                          if re.fullmatch(r"agent-owner-cancel-[a-z0-9-]+\.(json|stdout|stderr|log)", path.name))
    if scenario == "protected-quote":
        # Do not recover raw service logs, quote inputs or report files. Only
        # the original closed guest projection can survive an early retrieval.
        candidates = [(root / "protected-quote-route.json", f"{label}/protected-quote-route.json")
                      for root, label in roots]
    for path, relative in candidates:
        if len(entries) >= file_count_limit or total >= TOTAL_LIMIT:
            break
        if path in seen_sources:
            continue
        seen_sources.add(path)
        per_file = 1048576 if scenario == "browser-network" and path.name == "browser-network-evidence.json" else FILE_LIMIT
        if scenario == "private-storage-maintenance" and path.name in MAINTENANCE_LARGE_NAMES:
            # These aggregates embed the original bounded control-transition
            # readbacks. Match the normal export ceiling for only these names;
            # standalone receipts and the total byte/file bounds are unchanged.
            per_file = 1048576
        if scenario == "protected-quote" and path.name == "protected-quote-route.json":
            per_file = 262144
        if scenario == "paired-mail-peers" and relative == "published/paired-mail-peers-smoke.json":
            per_file = 262144
        observed = read_tail(path, min(per_file, TOTAL_LIMIT - total))
        if observed is None:
            continue
        data, original_size = observed
        if path.name == "storage-consumer-failure-boundary.json":
            if original_size > 131072 or original_size != len(data):
                continue
            try:
                subprocess.run(["/usr/bin/python3", "-I", "-B", str(home / "source/tests/integration/storage-consumer-failure-boundary.py"),
                    "validate-stdin"], input=data, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=2, check=True, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
            except (OSError, subprocess.SubprocessError):
                continue
        if path.name == "storage-consumer-provider-usage.json":
            if original_size > 4096 or original_size != len(data):
                continue
            try:
                subprocess.run(["/usr/bin/python3", "-I", "-B", str(home / "source/tests/integration/storage-consumer-provider-usage.py"),
                    "validate-stdin"], input=data, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=2, check=True, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
            except (OSError, subprocess.SubprocessError):
                continue
        if path.name == "private-storage-fixture-correlation.json":
            if original_size > 16384 or original_size != len(data):
                continue
            try:
                subprocess.run(["/usr/bin/python3", "-I", "-B", str(home / "source/tests/integration/storage-fixture-correlation-sampler.py"),
                    "validate-stdin"], input=data, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=2, check=True, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
            except (OSError, subprocess.SubprocessError):
                continue  # Missing/invalid closed projection is never raw export authority.
        if path.name == "private-storage-maintenance-helper-acquire.json":
            if original_size > 16384 or original_size != len(data):
                continue
            try:
                subprocess.run(["/usr/bin/python3", "-I", "-B", str(home / "source/tests/integration/storage-acquire-diagnostic.py"),
                    "validate-stdin"], input=data, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=2, check=True, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
            except (OSError, subprocess.SubprocessError):
                continue  # A filename alone never authorizes arbitrary log fields.
        if scenario == "private-storage-maintenance":
            if original_size > len(data):
                continue  # A truncated JSON tail is not structured evidence.
            if relative.endswith(".json"):
                try:
                    json.loads(data)
                except (ValueError, UnicodeError, RecursionError):
                    continue
            # Published and work copies of the same original bytes need only
            # one slot. Never deduplicate different contents or different names.
            identity = (Path(relative).name, data)
            if identity in seen_maintenance_bytes:
                continue
            seen_maintenance_bytes.add(identity)
        if scenario == "protected-quote" and original_size > len(data):
            continue  # Never turn a closed quote receipt into an unvalidated raw tail.
        if path.name in BROWSER_FILTER_NAMES | WEATHER_CLIENT_NAMES | WEATHER_PRODUCTS_NAMES | WEATHER_PRODUCTS_FAILURE_NAMES | WEATHER_ANDROID_NAMES | LATE_PROVIDER_NAMES | PRESSURE_PROVIDER_NAMES and original_size > len(data):
            continue  # Preserve complete validated original bytes, never a JSON tail.
        if path.name in PRESSURE_PROVIDER_NAMES:
            try:
                json.loads(data)
            except (ValueError, UnicodeError, RecursionError):
                continue  # Interrupted/malformed pressure JSON is not raw-log authority.
        if scenario == "browser-network" and path.name in browser_names and original_size > len(data):
            # A truncated JSON tail is not reconstructible structured evidence.
            continue
        # Retain only the explicitly allowlisted non-secret fixture outputs, never keys/configs.
        if re.search(br"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", data):
            continue
        if original_size > len(data):
            relative += ".tail"
        destination = target / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open("xb") as stream:
            stream.write(data)
        entries.append({"file": relative, "original_bytes": original_size,
                        "captured_bytes": len(data), "truncated": original_size > len(data)})
        total += len(data)
    summary = {"schema_version": 1, "report_kind": "volparossa-incomplete-vm-diagnostics",
               "source_revision": revision, "scenario": scenario, "success": False,
               "guest_exit_status": guest_status,
               "observed_blocker": "GUEST_EXECUTION_TIMEOUT" if guest_status in (124, 137)
                                   else "GUEST_OUTPUT_UNAVAILABLE",
               "driver_phase": phase_at(home / "guest-phase.txt"),
               "topology_phase": phase_at(home / "alpha-output/current-phase"),
               "cleanup": {"complete": False, "verified": False},
               "host_state": {"unchanged": None, "verified": False},
               "helper_processes": helper_processes(cgroups, proc),
               "diagnostics": {"available": True, "partial": True,
                               "captured_bytes": total, "files": entries}}
    (target / "vm-incomplete.json").write_text(json.dumps(summary, sort_keys=True) + "\n")
    archive = target / "snapshot.tar.gz"
    with tarfile.open(archive, "w:gz") as bundle:
        for entry in entries:
            bundle.add(target / entry["file"], arcname=entry["file"], recursive=False)
        bundle.add(target / "vm-incomplete.json", arcname="vm-incomplete.json", recursive=False)
    return archive


if __name__ == "__main__":
    if len(sys.argv) != 4 or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", sys.argv[1]):
        raise SystemExit(64)
    if sys.argv[2] not in ("weather-decoder-abi", "alpha", "datapath", "reciprocity", "reciprocity-private-dns", "local-link", "mixed-link", "mpquic-growth", "mptcp-growth", "mptcp-refill",
                           "sharing", "download-sharing", "wifi-mesh", "transaction-abci", "wifi-link", "uplink-link", "crash-recovery", "content", "content-message", "content-https", "content-provider", "protected-quote", "private-storage-peer", "private-storage-replicas", "signal-backup", "signal-backup-fragments", "signal-mailbox", "private-storage-handoff", "private-storage-fragments", "private-storage-maintenance", "image-snapshot", "cloud-private-file", "cloud-private-upload", "content-custody", "content-repair", "content-replication", "content-mailbox", "paired-mail", "paired-mail-peers", "dns-cache", "agent-training", "agent-owner-priority", "agent-owner-cancel", "speech-recognition", "agent-private-task", "agent-private-code", "agent-private-conversation", "agent-native-coding", "agent-native-editor", "agent-private-browser", "browser-network", "agent-reasoning", "agent-artifact", "agent-train-cycle", "agent-train-loop", "agent-artifact-quarantine", "agent-jobs", "agent-jobs-loss", "agent-jobs-follow", "agent-jobs-peer-recovery", "agent-jobs-ready-queue", "agent-jobs-package-queue", "agent-public-task", "agent-public-document", "agent-cooperative-browser", "agent-cooperative-browser-discovered", "agent-cooperative-mail", "agent-cooperative-code", "agent-cooperative-code-proposal", "agent-public-collection", "agent-public-network-sources", "agent-task-graph", "agent-ready-dag", "agent-model-planning", "agent-model-task-graph", "agent-successor-serving", "agent-active-recovery", "agent-adapter-aggregation", "agent-autonomous-aggregation", "agent-policy-assessment"):
        raise SystemExit(64)
    status_code = int(sys.argv[3])
    if not 0 <= status_code <= 255 or socket.gethostname() != "volparossa-alpha" or os.geteuid() != 0:
        raise SystemExit(77)
    virtual = subprocess.run(["systemd-detect-virt"], capture_output=True, timeout=2, check=False)
    if virtual.stdout.strip() != b"kvm" or virtual.returncode != 0:
        raise SystemExit(77)
    result = collect(Path("/home/vpci"), Path("/opt"), sys.argv[1], sys.argv[2], status_code)
    account = pwd.getpwnam("vpci")
    os.chown(result, account.pw_uid, account.pw_gid)
    os.chmod(result, 0o600)
    os.replace(result, "/home/vpci/alpha-incomplete-output.tar.gz")
    print("bounded incomplete guest diagnostics exported; cleanup remains unverified")
GUEST_DIAGNOSTICS_PYTHON
chmod 0700 "$GUEST_DIAGNOSTICS"

cat >"$GUEST_DRIVER" <<'GUEST_DRIVER_SCRIPT'
#!/bin/sh
set -eu
export LC_ALL=C
umask 077
expected_commit=$1
source_sha256=$2
mpquic_sha256=$3
package_sha256=$4
scenario=$5
native_runtime_sha256=none
browser_native_sha256=none
cloud_owner_resume=no
browser_source_manifest=
map_traffic=no
bank_sha256=
code_archive_sha256=none
code_manifest_sha256=none
mail_update_archive_sha256=none
mail_scheduled_app_sha256=none
shared_mail_sha256=none
shared_storage_mail_sha256=none
shared_storage_cloud_sha256=none
mail_update_profile=staging
browser_filter_archive_sha256=none
browser_filter_manifest_sha256=none
weather_client_archive_sha256=none
weather_client_manifest_sha256=none
decoder_mode=historical-v1
# Native, browser and cooperative bundles share positions only in disjoint scenarios.
studio_evidence_sha256=
image_handoff_sha256=
image_receipt_sha256=
image_revision=
case $scenario in
    alpha)
        case $# in
            5) ;;
            7)
                [ "$6" = shared-mail-bundle ] || exit 64
                shared_mail_sha256=$7
                case $shared_mail_sha256 in ''|*[!0-9a-f]*) exit 64 ;; esac
                [ "${#shared_mail_sha256}" -eq 64 ] || exit 64
                ;;
            *) exit 64 ;;
        esac
        ;;
    content-repair)
        case $# in
            5) ;;
            6) studio_evidence_sha256=$6
               case $studio_evidence_sha256 in ''|*[!0-9a-f]*) exit 64 ;; esac
               [ "${#studio_evidence_sha256}" -eq 64 ] || exit 64 ;;
            *) exit 64 ;;
        esac
        ;;
    cloud-private-file)
        case $# in
            5) ;;
            8)
                [ "$6" = shared-storage-apps ] || exit 64
                shared_storage_mail_sha256=$7
                shared_storage_cloud_sha256=$8
                for shared_digest in "$shared_storage_mail_sha256" "$shared_storage_cloud_sha256"; do
                    case $shared_digest in ''|*[!0-9a-f]*) exit 64 ;; esac
                    [ "${#shared_digest}" -eq 64 ] || exit 64
                done
                ;;
            *) exit 64 ;;
        esac
        ;;
    transaction-abci)
        if [ "$#" -eq 6 ]; then
            bank_sha256=$6
            case $bank_sha256 in ''|*[!0-9a-f]*) exit 64 ;; esac
            [ "${#bank_sha256}" -eq 64 ] || exit 64
        else
            [ "$#" -eq 5 ] || exit 64
        fi
        ;;
    weather-decoder-abi)
        if [ "$#" -eq 6 ]; then
            case $6 in source-input-inventory|source-build|source-v1) ;; *) exit 64 ;; esac
            decoder_mode=$6
        else
            [ "$#" -eq 5 ] || exit 64
        fi
        ;;
    image-snapshot)
        case $# in
            5) ;;
            8) image_revision=$6; image_handoff_sha256=$7; image_receipt_sha256=$8
               [ "$image_revision" = 0da0c35e9372a828553f376c3eb404a6081e0bb8 ] || exit 64
               for digest in "$image_handoff_sha256" "$image_receipt_sha256"; do
                   case $digest in ''|*[!0-9a-f]*) exit 64 ;; esac
                   [ "${#digest}" -eq 64 ] || exit 64
               done ;;
            *) exit 64 ;;
        esac
        ;;
    agent-native-coding|agent-native-editor)
        [ "$#" -eq 6 ] || exit 64
        native_runtime_sha256=${6:-none}
        ;;
    agent-cooperative-code|agent-cooperative-code-proposal)
        [ "$#" -eq 7 ] || exit 64
        code_archive_sha256=${6:-none}
        code_manifest_sha256=${7:-none}
        ;;
    browser-network)
        [ "$#" -eq 6 ] || exit 64
        browser_native_sha256=${6:-none}
        case $browser_native_sha256 in
            source:*)
                hashes=${browser_native_sha256#source:}
                browser_native_sha256=${hashes%%:*}
                browser_source_manifest=${hashes#*:}
                [ "$hashes" = "$browser_native_sha256:$browser_source_manifest" ] || exit 64
                case $browser_native_sha256$browser_source_manifest in *[!0-9a-f]*) exit 64 ;; esac
                [ "${#browser_native_sha256}" -eq 64 ] && [ "${#browser_source_manifest}" -eq 64 ] || exit 64
                ;;
        esac
        ;;
    content-provider)
        if [ "$#" -eq 8 ]; then
            [ "$6" = weather-client ] || exit 64
            weather_client_archive_sha256=$7
            weather_client_manifest_sha256=$8
            case $weather_client_archive_sha256:$weather_client_manifest_sha256 in *[!0-9a-f:]*) exit 64 ;; esac
            [ "${#weather_client_archive_sha256}" -eq 64 ] && [ "${#weather_client_manifest_sha256}" -eq 64 ] || exit 64
        elif [ "$#" -eq 6 ]; then
            [ "$6" = map-traffic ] || exit 64
            map_traffic=yes
        elif [ "$#" -eq 7 ]; then
            browser_filter_archive_sha256=$6
            browser_filter_manifest_sha256=$7
            case $browser_filter_archive_sha256:$browser_filter_manifest_sha256 in *[!0-9a-f:]*) exit 64 ;; esac
            [ "${#browser_filter_archive_sha256}" -eq 64 ] && [ "${#browser_filter_manifest_sha256}" -eq 64 ] || exit 64
        else
            [ "$#" -eq 5 ] || exit 64
        fi
        ;;
    content-custody)
        if [ "$#" -eq 6 ] || [ "$#" -eq 7 ]; then
            mail_update_archive_sha256=$6
            case $mail_update_archive_sha256 in ''|*[!0-9a-f]*) exit 64 ;; esac
            [ "${#mail_update_archive_sha256}" -eq 64 ] || exit 64
            if [ "$#" -eq 7 ]; then
                mail_scheduled_app_sha256=$7
                case $mail_scheduled_app_sha256 in ''|*[!0-9a-f]*) exit 64 ;; esac
                [ "${#mail_scheduled_app_sha256}" -eq 64 ] || exit 64
                mail_update_profile=scheduled
            fi
        else
            [ "$#" -eq 5 ] || exit 64
        fi
        ;;
    cloud-private-upload)
        case $# in
            5) ;;
            6) [ "$6" = retained-owner ] || exit 64; cloud_owner_resume=yes ;;
            *) exit 64 ;;
        esac
        ;;
    *) [ "$#" -eq 5 ] || exit 64 ;;
esac
case $scenario in weather-decoder-abi|alpha|datapath|reciprocity|reciprocity-private-dns|local-link|mixed-link|mpquic-growth|mptcp-growth|mptcp-refill|sharing|download-sharing|wifi-mesh|transaction-abci|wifi-link|uplink-link|crash-recovery|content|content-message|content-https|content-provider|protected-quote|private-storage-peer|private-storage-replicas|signal-backup|signal-backup-fragments|signal-mailbox|private-storage-handoff|private-storage-fragments|private-storage-maintenance|image-snapshot|cloud-private-file|cloud-private-upload|content-custody|content-repair|content-replication|content-mailbox|paired-mail|paired-mail-peers|dns-cache|agent-training|agent-owner-priority|agent-owner-cancel|speech-recognition|agent-private-task|agent-private-code|agent-private-conversation|agent-native-coding|agent-native-editor|agent-private-browser|browser-network|agent-reasoning|agent-artifact|agent-train-cycle|agent-train-loop|agent-artifact-quarantine|agent-jobs|agent-jobs-loss|agent-jobs-follow|agent-jobs-peer-recovery|agent-jobs-ready-queue|agent-jobs-package-queue|agent-public-task|agent-public-document|agent-cooperative-browser|agent-cooperative-browser-discovered|agent-cooperative-mail|agent-cooperative-code|agent-cooperative-code-proposal|agent-public-collection|agent-public-network-sources|agent-task-graph|agent-ready-dag|agent-model-planning|agent-model-task-graph|agent-successor-serving|agent-active-recovery|agent-adapter-aggregation|agent-autonomous-aggregation|agent-policy-assessment) ;; *) exit 64 ;; esac
cd /home/vpci
guest_phase() { printf '%s\n' "$1" >/home/vpci/guest-phase.txt; }
prepare_current_compiler() {
    # Drop only metadata added by the fixed no-TTY, no-agent SSH transport.
    # Keep other SSH/Git variables for the source policy to reject.
    unset SSH_CLIENT SSH_CONNECTION
    python3 -B scripts/provision-rust189.py alpha-guest
    export CARGO_HOME=/home/vpci/.local/volparossa-cargo-public-v1
    export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_SYSTEM=/dev/null GIT_CONFIG_GLOBAL=/dev/null GIT_ALLOW_PROTOCOL=https GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=/usr/bin/false
    export PATH="/home/vpci/.local/volparossa-rust-1.89.0/bin:$PATH"
}
guest_phase verify-source
printf '%s  source.tar.gz\n' "$source_sha256" | sha256sum --check --strict -
if [ "$scenario" = weather-decoder-abi ]; then
    # A standalone ABI proof exits before the general native/core build path.
    test "$(id -un)" = vpci
    test "$(id -u)" -ne 0
    test "$(hostname)" = volparossa-alpha
    test "$(systemd-detect-virt --vm)" = kvm
    test "$(. /etc/os-release; printf '%s:%s' "$ID" "$VERSION_ID")" = debian:13
    test "$(dpkg --print-architecture)" = amd64
    tar -xzf source.tar.gz
    cd source
    if [ "$decoder_mode" != historical-v1 ]; then
        decoder_inventory_output=/home/vpci/alpha-output
        decoder_inventory_finalize() {
            decoder_inventory_status=$?
            trap - EXIT HUP INT TERM
            set +e
            decoder_export=export-source-inventory
            if [ "$decoder_mode" = source-build ]; then decoder_export=export-source-build; fi
            if [ "$decoder_mode" = source-v1 ]; then decoder_export=export-source-trial; fi
            python3 -B tests/integration/weather-decoder-abi.py "$decoder_export" "$decoder_inventory_output" || exit 1
            printf '%s\n' "$decoder_inventory_status" >"$decoder_inventory_output/guest-exit-status" || exit 1
            cp /home/vpci/guest-phase.txt "$decoder_inventory_output/current-phase" || exit 1
            : >/home/vpci/weather-source-export.list || exit 1
            if [ "$decoder_mode" = source-build ]; then
                python3 -B tests/integration/weather-decoder-abi.py source-build-export-names >/home/vpci/weather-source-allowed.list || exit 1
            elif [ "$decoder_mode" = source-v1 ]; then
                python3 -B tests/integration/weather-decoder-abi.py source-trial-export-names >/home/vpci/weather-source-allowed.list || exit 1
            else
                printf '%s\n' candidate.json base-files.json before.tsv after.tsv resolver.log apt-update.log apt-install.log \
                inventory-commands.json source-binding.json inventory-report.json inventory-export.json \
                debian.InRelease debian-security.InRelease guest-exit-status current-phase >/home/vpci/weather-source-allowed.list || exit 1
            fi
            while IFS= read -r name; do
                path=$decoder_inventory_output/$name
                if [ -e "$path" ] || [ -L "$path" ]; then
                    [ -f "$path" ] && [ ! -L "$path" ] && [ "$(stat -c '%u:%h' "$path")" = "$(id -u):1" ] || exit 1
                    printf '%s\n' "$name" >>/home/vpci/weather-source-export.list || exit 1
                fi
            done </home/vpci/weather-source-allowed.list
            tar --no-recursion -C "$decoder_inventory_output" -czf /home/vpci/alpha-output.tar.gz \
                -T /home/vpci/weather-source-export.list || exit 1
            exit "$decoder_inventory_status"
        }
        trap decoder_inventory_finalize EXIT
        trap 'exit 129' HUP
        trap 'exit 130' INT
        trap 'exit 143' TERM
        guest_phase weather-source-verify
        if [ "$decoder_mode" = source-build ]; then
            python3 -B tests/integration/weather-decoder-abi.py verify-build-source /home/vpci/weather-decoder-source
            timeout --signal=TERM --kill-after=10s 2340s python3 -B tests/integration/weather-decoder-abi.py \
                source-build --expected-commit "$expected_commit"
        elif [ "$decoder_mode" = source-v1 ]; then
            python3 -B tests/integration/weather-decoder-abi.py source-admission-info
            python3 -B tests/integration/weather-decoder-abi.py verify-source /home/vpci/weather-decoder-source
            python3 -B tests/integration/weather-decoder-abi.py verify-source-trial-inputs /home/vpci/weather-decoder-source-trial-inputs
            timeout --signal=TERM --kill-after=10s 1110s python3 -B tests/integration/weather-decoder-abi.py \
                source-trial --expected-commit "$expected_commit"
        else
            python3 -B tests/integration/weather-decoder-abi.py verify-source /home/vpci/weather-decoder-source
            timeout --signal=TERM --kill-after=10s 900s python3 -B tests/integration/weather-decoder-abi.py \
                source-input-inventory --expected-commit "$expected_commit"
        fi
        exit 0
    fi
    decoder_abi_output=/home/vpci/alpha-output
    test ! -e "$decoder_abi_output" && test ! -L "$decoder_abi_output"
    decoder_abi_finalize() {
        decoder_abi_status=$?
        trap - EXIT HUP INT TERM
        set +e
        if [ ! -e "$decoder_abi_output" ] && [ ! -L "$decoder_abi_output" ]; then
            mkdir -m 0700 "$decoder_abi_output" || exit 1
        fi
        [ -d "$decoder_abi_output" ] && [ ! -L "$decoder_abi_output" ] \
            && [ "$(stat -c '%u:%a' "$decoder_abi_output")" = "$(id -u):700" ] || exit 1
        # A missing report cannot turn a successful command into ABI evidence.
        if [ "$decoder_abi_status" -eq 0 ] && { [ ! -f "$decoder_abi_output/report.json" ] || [ -L "$decoder_abi_output/report.json" ]; }; then
            decoder_abi_status=1
        fi
        printf '%s\n' "$decoder_abi_status" >"$decoder_abi_output/guest-exit-status" || exit 1
        cp /home/vpci/guest-phase.txt "$decoder_abi_output/current-phase" || exit 1
        : >/home/vpci/weather-decoder-export.list || exit 1
        for decoder_abi_name in report.json elf.log sandbox.log version.log decode-first.log decode-last.log current-phase guest-exit-status; do
            decoder_abi_file=$decoder_abi_output/$decoder_abi_name
            if [ -e "$decoder_abi_file" ] || [ -L "$decoder_abi_file" ]; then
                [ -f "$decoder_abi_file" ] && [ ! -L "$decoder_abi_file" ] \
                    && [ "$(stat -c '%u:%h' "$decoder_abi_file")" = "$(id -u):1" ] \
                    && [ "$(stat -c '%s' "$decoder_abi_file")" -le 65536 ] || exit 1
                chmod 0600 "$decoder_abi_file" || exit 1
                printf '%s\n' "$decoder_abi_name" >>/home/vpci/weather-decoder-export.list || exit 1
            fi
        done
        tar --no-recursion -C "$decoder_abi_output" -czf /home/vpci/alpha-output.tar.gz \
            -T /home/vpci/weather-decoder-export.list || exit 1
        exit "$decoder_abi_status"
    }
    trap decoder_abi_finalize EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    guest_phase weather-decoder-inputs
    python3 -B tests/integration/weather-decoder-abi.py verify-inputs /home/vpci/weather-decoder-inputs
    guest_phase weather-decoder-packages
    timeout --signal=TERM --kill-after=10s 240s sudo -n env DEBIAN_FRONTEND=noninteractive apt-get update
    timeout --signal=TERM --kill-after=10s 240s sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install \
        --yes --no-install-recommends python3 bubblewrap binutils util-linux libc6 libstdc++6
    guest_phase weather-decoder-offline
    timeout --signal=TERM --kill-after=5s 150s python3 -B tests/integration/weather-decoder-abi.py execute \
        --inputs /home/vpci/weather-decoder-inputs --output "$decoder_abi_output" --expected-commit "$expected_commit"
    guest_phase weather-decoder-complete
    exit 0
fi
if [ "$scenario" = agent-native-editor ]; then
    guest_phase agent-native-editor-stage
    test "$(hostname)" = volparossa-alpha
    test "$(systemd-detect-virt --vm)" = kvm
    printf '%s  native-runtime.tar.gz\n' "$native_runtime_sha256" | sha256sum --check --strict -
    tar -xzf source.tar.gz
    cd source
    sudo -n python3 -B tests/integration/native-editor-runtime.py stage --yes \
        --bundle /home/vpci/native-runtime.tar.gz --expected-commit "$expected_commit"
    exec sh tests/integration/agent-native-editor.sh --execute --yes --expected-commit "$expected_commit"
fi
if [ "$scenario" = agent-native-coding ]; then
    guest_phase agent-native-coding-stage
    test "$(hostname)" = volparossa-alpha
    test "$(systemd-detect-virt)" = kvm
    printf '%s  native-runtime.tar.gz\n' "$native_runtime_sha256" | sha256sum --check --strict -
    tar -xzf source.tar.gz
    cd source
    sudo -n python3 -B tests/integration/native-coding-runtime.py stage --yes \
        --bundle /home/vpci/native-runtime.tar.gz --expected-commit "$expected_commit"
    exec sh tests/integration/agent-native-coding.sh --execute --yes --expected-commit "$expected_commit"
fi
if [ "$scenario" = agent-reasoning ]; then
    guest_phase agent-reasoning
    test "$(hostname)" = volparossa-alpha
    test "$(systemd-detect-virt)" = kvm
    tar -xzf source.tar.gz
    cd source
    prepare_current_compiler
    exec sh tests/integration/agent-reasoning-smoke.sh --execute --yes --expected-commit "$expected_commit"
fi
if [ "$scenario" = agent-private-conversation ]; then
    guest_phase agent-private-conversation
    test "$(hostname)" = volparossa-alpha
    test "$(systemd-detect-virt)" = kvm
    tar -xzf source.tar.gz
    cd source
    prepare_current_compiler
    exec sh tests/integration/agent-private-conversation.sh --execute --yes --expected-commit "$expected_commit"
fi
if [ "$scenario" = agent-private-code ]; then
    guest_phase agent-private-code
    test "$(hostname)" = volparossa-alpha
    test "$(systemd-detect-virt)" = kvm
    tar -xzf source.tar.gz
    cd source
    prepare_current_compiler
    exec sh tests/integration/agent-private-task-smoke.sh --execute --yes --expected-commit "$expected_commit" --code
fi
if [ "$scenario" = agent-private-browser ]; then
    guest_phase agent-private-browser
    test "$(hostname)" = volparossa-alpha
    test "$(systemd-detect-virt)" = kvm
    tar -xzf source.tar.gz
    cd source
    prepare_current_compiler
    exec sh tests/integration/agent-private-task-smoke.sh --execute --yes --expected-commit "$expected_commit" --browser
fi
if [ "$scenario" = speech-recognition ]; then
    guest_phase speech-recognition
    tar -xzf source.tar.gz
    cd source
    prepare_current_compiler
    exec sh tests/integration/speech-recognition-smoke.sh "$expected_commit"
fi
if [ "$scenario" = agent-private-task ]; then
    guest_phase agent-private-task
    test "$(hostname)" = volparossa-alpha
    test "$(systemd-detect-virt)" = kvm
    tar -xzf source.tar.gz
    cd source
    prepare_current_compiler
    exec sh tests/integration/agent-private-task-smoke.sh --execute --yes --expected-commit "$expected_commit"
fi
if [ "$scenario" = agent-training ] || [ "$scenario" = agent-owner-priority ] || [ "$scenario" = agent-owner-cancel ]; then
    guest_phase agent-training
    test "$(hostname)" = volparossa-alpha
    test "$(systemd-detect-virt)" = kvm
    tar -xzf source.tar.gz
    cd source
    prepare_current_compiler
    exec sh tests/integration/agent-training-smoke.sh --execute --yes --expected-commit "$expected_commit" --scenario "$scenario"
fi
if [ "$scenario" = transaction-abci ]; then
    guest_phase transaction-abci
    test "$(hostname)" = volparossa-alpha
    test "$(systemd-detect-virt)" = kvm
    tar -xzf source.tar.gz
    cd source
    prepare_current_compiler
    exec sh tests/integration/transaction-abci-vm-guest.sh "$expected_commit" trial "$bank_sha256"
fi
if [ "$scenario" = wifi-mesh ]; then
    guest_phase wifi-mesh-backend
    test "$(hostname)" = volparossa-alpha
    test "$(systemd-detect-virt)" = kvm
    tar -xzf source.tar.gz
    cd source
    prepare_current_compiler
    exec sh tests/integration/wifi-mesh-vm-guest.sh "$expected_commit"
fi
if [ "$scenario" = wifi-link ]; then
    guest_phase wifi-kernel
    tar -xzf source.tar.gz
    (cd source && prepare_current_compiler && sh tests/integration/wifi-mesh-vm-guest.sh "$expected_commit" kernel-only)
fi
printf '%s  volparossa-mpquic\n' "$mpquic_sha256" | sha256sum --check --strict -
[ "$(stat -Lc '%s' volparossa-mpquic)" -le 67108864 ]
if [ "$scenario" = alpha ]; then
    printf '%s  volparossa.deb\n' "$package_sha256" | sha256sum --check --strict -
    [ "$(stat -Lc '%s' volparossa.deb)" -le 536870912 ]
fi
chmod 0555 volparossa-mpquic
guest_phase packages
sudo -n env DEBIAN_FRONTEND=noninteractive apt-get update
sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install \
    --yes --no-install-recommends \
    build-essential ca-certificates cargo cmake dbus git iproute2 iputils-ping jq \
    nftables pkg-config python3 rustc sudo util-linux wireguard-tools
if [ "$scenario" = browser-network ] && [ -n "$browser_source_manifest" ]; then
    sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends xvfb xauth x11-utils libxtst6
fi
if [ "$scenario" = browser-network ] && [ -f tests/packaging/browser-installer-pin.json ]; then
    sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends \
        bubblewrap xvfb xauth x11-utils libxtst6 fonts-dejavu-core
fi
if [ "$scenario" = agent-cooperative-mail ]; then
    sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends \
        xvfb x11-utils x11-xkb-utils libxtst6 libdbus-glib-1-2 libnss3 fonts-dejavu-core
fi
if [ "$scenario" = signal-backup ] || [ "$scenario" = signal-backup-fragments ] || [ "$scenario" = signal-mailbox ]; then
    sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends \
        bubblewrap xvfb xauth libgtk-3-0t64 libnss3 libnspr4 libgbm1 libasound2t64 \
        libpulse0 libatk-bridge2.0-0t64 libatk1.0-0t64 libatspi2.0-0t64 libcups2t64 \
        libx11-6 libxcomposite1 libxdamage1 libxext6 libxfixes3 libxrandr2 libxcb1 \
        libxkbcommon0 libdrm2 libxshmfence1 fonts-dejavu-core
fi
if [ "$scenario" = agent-artifact ] || [ "$scenario" = agent-train-cycle ] || [ "$scenario" = agent-train-loop ] || [ "$scenario" = agent-artifact-quarantine ] || [ "$scenario" = agent-jobs ] || [ "$scenario" = agent-jobs-loss ] || [ "$scenario" = agent-jobs-follow ] || [ "$scenario" = agent-jobs-peer-recovery ] || [ "$scenario" = agent-jobs-ready-queue ] || [ "$scenario" = agent-jobs-package-queue ] || [ "$scenario" = agent-public-task ] || [ "$scenario" = agent-public-document ] || [ "$scenario" = agent-cooperative-browser ] || [ "$scenario" = agent-cooperative-browser-discovered ] || [ "$scenario" = agent-cooperative-mail ] || [ "$scenario" = agent-cooperative-code ] || [ "$scenario" = agent-cooperative-code-proposal ] || [ "$scenario" = agent-public-collection ] || [ "$scenario" = agent-public-network-sources ] || [ "$scenario" = agent-task-graph ] || [ "$scenario" = agent-ready-dag ] || [ "$scenario" = agent-model-planning ] || [ "$scenario" = agent-model-task-graph ] || [ "$scenario" = agent-successor-serving ] || [ "$scenario" = agent-active-recovery ] || [ "$scenario" = agent-adapter-aggregation ] || [ "$scenario" = agent-autonomous-aggregation ] || [ "$scenario" = agent-policy-assessment ]; then
    sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends python3-venv bubblewrap
fi
if [ "$scenario" = agent-public-network-sources ]; then
    sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends openssl
fi
if [ "$scenario" = image-snapshot ] || [ "$scenario" = cloud-private-file ] || [ "$scenario" = cloud-private-upload ] || [ "$scenario" = private-storage-maintenance ]; then
    sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends gpg gpg-agent gpgconf tar
fi
if [ "$scenario" = agent-cooperative-browser ] || [ "$scenario" = agent-cooperative-browser-discovered ] || [ "$scenario" = agent-cooperative-mail ] || [ "$scenario" = browser-network ] || [ "$scenario" = cloud-private-file ] || [ "$scenario" = cloud-private-upload ] || [ -n "$studio_evidence_sha256" ] || [ "$browser_filter_manifest_sha256" != none ] || [ "$weather_client_manifest_sha256" != none ]; then
    # Exact pinned ESR is extracted separately, not installed; these are its
    # ordinary Debian dependencies plus the isolated browser/HTTPS fixture tools.
    sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends \
        bubblewrap openssl libasound2t64 libatk1.0-0t64 libc6 libcairo-gobject2 libcairo2 libdbus-1-3 \
        libevent-2.1-7t64 libffi8 libfontconfig1 libfreetype6 libgcc-s1 libgdk-pixbuf-2.0-0 \
        libglib2.0-0t64 libgtk-3-0t64 libnspr4 libpango-1.0-0 libstdc++6 libvpx9 libx11-6 \
        libx11-xcb1 libxcb-shm0 libxcb1 libxcomposite1 libxdamage1 libxext6 libxfixes3 \
        libxrandr2 zlib1g fontconfig procps debianutils
fi
if [ "$scenario" = agent-task-graph ] || [ "$scenario" = agent-ready-dag ] || [ "$scenario" = agent-successor-serving ] || [ "$scenario" = agent-active-recovery ] || [ "$scenario" = agent-adapter-aggregation ] || [ "$scenario" = agent-autonomous-aggregation ]; then
    sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends openssl
fi
if [ "$scenario" = agent-model-planning ] || [ "$scenario" = agent-model-task-graph ] || [ "$scenario" = agent-policy-assessment ]; then
    sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends openssl
fi
[ "$(./volparossa-mpquic --api-version)" = 7 ]
test "$(. /etc/os-release; printf '%s:%s' "$ID" "$VERSION_ID")" = debian:13
test "$(dpkg --print-architecture)" = amd64
test "$(uname -m)" = x86_64
test "$(sed -n '1p' /proc/1/comm)" = systemd
test "$(systemctl show --property=Version --value | sed 's/[^0-9].*$//')" = 257
test "$(systemd-detect-virt)" = kvm
if [ "$scenario" = reciprocity-private-dns ]; then
    sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends slirp4netns
fi
tar -xzf source.tar.gz
cd source
if [ "$mail_update_archive_sha256" != none ]; then
    guest_phase mail-update-runtime
    sudo -n -- /usr/bin/python3 -I -B tests/integration/mail-update-runtime.py stage \
        /home/vpci/mail-update-runtime.tar /var/tmp/volparossa-mail-update-runtime "$mail_update_archive_sha256" --profile "$mail_update_profile"
    rm -- /home/vpci/mail-update-runtime.tar
fi
if [ "$mail_scheduled_app_sha256" != none ]; then
    guest_phase mail-scheduled-app
    sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends dbus-user-session python3-venv
    sudo -n -- /usr/bin/python3 -I -B tests/integration/mail-scheduled-peer-app.py stage \
        /home/vpci/mail-scheduled-app.tar.gz /var/tmp/volparossa-mail-scheduled-app "$mail_scheduled_app_sha256"
    rm -- /home/vpci/mail-scheduled-app.tar.gz
fi
if [ "$scenario" = paired-mail ] || [ "$scenario" = paired-mail-peers ]; then
    guest_phase paired-mail-runtime
    sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends bubblewrap ca-certificates
    python3 -I -B tests/integration/paired-mail-bundle.py stage /home/vpci/paired-mail-transfer.tar /var/tmp/volparossa-paired-mail-runtime
fi
prepare_current_compiler
test -x tests/integration/kvm-alpha-topology.sh
if [ "$browser_filter_manifest_sha256" != none ]; then
    guest_phase browser-filter-inputs
    printf '%s  /home/vpci/browser-filter.tar\n' "$browser_filter_archive_sha256" | sha256sum --check --strict -
    python3 -B tests/integration/browser-filter-bundle.py verify /home/vpci/browser-filter.tar "$browser_filter_manifest_sha256"
fi
if [ "$weather_client_manifest_sha256" != none ]; then
    guest_phase weather-client-inputs
    printf '%s  /home/vpci/weather-client.tar\n' "$weather_client_archive_sha256" | sha256sum --check --strict -
    python3 -B tests/integration/weather-client-bundle.py verify-runtime /home/vpci/weather-client.tar "$weather_client_manifest_sha256"
    weather_guest_profile=$(python3 -B tests/integration/weather-client-bundle.py runtime-version \
        /home/vpci/weather-client.tar "$weather_client_manifest_sha256" | jq -er '.bundle_version')
    if [ "$weather_guest_profile" = 6 ]; then
        # Fixed API-only doorway. It accepts no arbitrary root operation or
        # user-supplied socket path; the controller publishes the sole endpoint.
        sudo -n install -d -o root -g root -m 0755 /usr/local/libexec
        test ! -e /usr/local/libexec/volparossa-weather-android-tunnel.py
        test ! -L /usr/local/libexec/volparossa-weather-android-tunnel.py
        sudo -n install -o root -g root -m 0555 tests/integration/weather-android-tunnel.py \
            /usr/local/libexec/volparossa-weather-android-tunnel.py
    fi
fi
if [ "$scenario" = agent-cooperative-code ] || [ "$scenario" = agent-cooperative-code-proposal ]; then
    guest_phase code-inputs
    case $code_archive_sha256:$code_manifest_sha256 in *[!0-9a-f:]*) exit 64 ;; esac
    [ "${#code_archive_sha256}" -eq 64 ] && [ "${#code_manifest_sha256}" -eq 64 ] || exit 64
    printf '%s  /home/vpci/cooperative-code.tar\n' "$code_archive_sha256" | sha256sum --check --strict -
    python3 -B tests/integration/cooperative-code-bundle.py unpack \
        /home/vpci/cooperative-code.tar /home/vpci/cooperative-code-inputs "$code_manifest_sha256" "$scenario"
    if [ "$scenario" = agent-cooperative-code-proposal ] && \
            jq -e '.frontend == "vscodium"' /home/vpci/cooperative-code-inputs/INPUTS.json >/dev/null; then
        # This input was authenticated by the exact Core fixture during unpack.
        sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends \
            libgtk-3-0t64 libnss3 libnspr4 libatk-bridge2.0-0t64 libasound2t64 libgbm1 \
            libxkbcommon0 libcups2t64 libxdamage1 libxrandr2 fonts-dejavu-core
    fi
fi
test -x tests/packaging/debian13-package-lifecycle.sh
if [ "$scenario" = signal-backup ] || [ "$scenario" = signal-backup-fragments ] || [ "$scenario" = signal-mailbox ]; then
    guest_phase signal-backup-provision
    set --
    [ "$scenario" != signal-backup-fragments ] || set -- --trial fragments
    [ "$scenario" != signal-mailbox ] || set -- --trial mailbox
    python3 -B tests/integration/signal-backup-provision.py provision \
        /home/vpci/signal-backup-runtime --download "$@"
elif [ "$scenario" = image-snapshot ]; then
    guest_phase image-runtime-provision
    if [ -n "$image_revision" ]; then
        sudo -n python3 -B tests/integration/image-snapshot-provision.py provision --download --revision "$image_revision"
    else
        sudo -n python3 -B tests/integration/image-snapshot-provision.py provision --download
    fi
elif [ "$scenario" = private-storage-maintenance ]; then
    guest_phase storage-consumer-runtime-provision
    sudo -n python3 -B tests/integration/storage-consumer-maintenance-provision.py provision --download --profile-version 10
    /opt/volparossa-node/bin/node --test tests/integration/test-storage-consumer-maintenance.mjs
elif [ "$scenario" = cloud-private-upload ]; then
    guest_phase cloud-upload-runtime-provision
    if [ "$cloud_owner_resume" = yes ]; then
        sudo -n python3 -B tests/integration/cloud-private-upload-provision.py --owner-resume provision --download
    else
        sudo -n python3 -B tests/integration/cloud-private-upload-provision.py provision --download
    fi
elif [ "$scenario" = cloud-private-file ]; then
    guest_phase cloud-runtime-provision
    sudo -n python3 -B tests/integration/cloud-private-file-provision.py provision --download
elif [ "$scenario" = browser-network ] || [ -n "$studio_evidence_sha256" ]; then
    guest_phase browser-network-provision
    if [ "$browser_native_sha256" = none ]; then
        sudo -n runuser -u vpci -- python3 -B tests/integration/browser-network-provision.py \
            provision /home/vpci/browser-network-runtime
    elif [ -f tests/packaging/browser-installer-pin.json ] && [ -z "$browser_source_manifest" ]; then
        guest_phase browser-package-installation
        dist=/home/vpci/browser-native-runtime.tar.gz
        test "$(sha256sum "$dist" | cut -d' ' -f1)" = "$browser_native_sha256"
        mkdir /home/vpci/browser-install
        tar -xzf "$dist" -C /home/vpci/browser-install
        installer=/home/vpci/browser-install/installer
        test "$(dpkg-deb -f "$installer/app.deb" Package)" = volparossa-browser
        test "$(dpkg-deb -f "$installer/core.deb" X-Volparossa-Compute)" = excluded
        printf 'y\n' | sudo -n "$installer/install" --install
        test "$(dpkg-query -W -f='${Status} ${Version}' volparossa)" = 'install ok installed 0.1.0-5'
        test "$(dpkg-query -W -f='${Status} ${Version}' volparossa-browser)" = \
            "install ok installed $(dpkg-deb -f "$installer/app.deb" Version)"
        expected_files=$(mktemp -d)
        dpkg-deb --extract "$installer/app.deb" "$expected_files"
        dpkg-deb --extract "$installer/core.deb" "$expected_files"
        for file in /usr/lib/volparossa-browser/volparossa-browser /usr/lib/volparossa-browser/libxul.so \
            /usr/lib/volparossa-browser/application.ini /usr/lib/volparossa-browser/omni.ja \
            /usr/lib/volparossa-browser/browser/omni.ja /usr/bin/volparossa /usr/bin/volparossa-agent \
            /usr/libexec/volparossa/volparossa-helper /usr/libexec/volparossa/volparossa-mpquic; do
            cmp "$expected_files$file" "$file"
        done
        rm -r -- "$expected_files"
        sudo -n runuser -u vpci -- python3 -B tests/integration/browser-installed-runtime.py "$dist"
    else
        set -- provision /home/vpci/browser-native-runtime.tar.gz "$browser_native_sha256"
        if [ -n "$browser_source_manifest" ]; then set -- "$@" --source-manifest-sha256 "$browser_source_manifest"; fi
        sudo -n runuser -u vpci -- python3 -B tests/integration/browser-native-runtime.py "$@"
    fi
    if [ -n "$studio_evidence_sha256" ]; then
        test ! -e /opt/volparossa-studio-browser
        test ! -L /opt/volparossa-studio-browser
        sudo -n mv -T -- /home/vpci/browser-network-runtime /opt/volparossa-studio-browser
    fi
fi
guest_phase build
if [ "$scenario" = private-storage-maintenance ]; then
    # Reduce test compiler/linker memory pressure in the single-job 4-GiB guest.
    # Reuse these profiles for the following binaries without changing assertions.
    export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
    guest_phase storage-maintenance-targeted-tests
    # Both the actual cargo exit and bounded executed-test output must pass.
    # A stale libtest filter otherwise exits successfully with zero tests.
    test ! -e /home/vpci/storage-maintenance-tests.status
    (
        maintenance_tests_status=0
        CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR=/home/vpci/target timeout --signal=TERM --kill-after=15s 1200s \
            cargo test --locked -p volparossa --bin volparossa storage::peer::replicas::fragments::maintenance \
            -- --color never || maintenance_tests_status=$?
        printf '%s\n' "$maintenance_tests_status" >/home/vpci/storage-maintenance-tests.status
        exit "$maintenance_tests_status"
    ) | python3 -B tests/integration/private-storage-maintenance-smoke.py owner-test-output
    test "$(cat /home/vpci/storage-maintenance-tests.status)" = 0
    CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR=/home/vpci/target timeout --signal=TERM --kill-after=15s 900s \
        cargo test --locked -p volparossa-agent --lib maintenance
    CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR=/home/vpci/target timeout --signal=TERM --kill-after=15s 600s \
        cargo test --locked -p volparossa-content --lib private_storage::wire
    guest_phase build
fi
# The 4-GiB guest cannot compile three large Rust crates concurrently. This bounds
# build resources only; runtime limits and the storage acceptance checks are unchanged.
export CARGO_BUILD_JOBS=2
CARGO_TARGET_DIR=/home/vpci/target cargo build --locked \
    -p volparossa --bin volparossa \
    -p volparossa-agent --bin volparossa-agent \
    -p volparossa-helper-entry --bin volparossa-helper \
    -p volparossa-policy --example acceptance-policy-fixture \
    -p volparossa-test-support --example http3-acceptance-fixture \
    -p volparossa-test-support --example tls-policy-acceptance-fixture \
    >/home/vpci/cargo-build.log 2>&1 || {
        tail -c 131072 /home/vpci/cargo-build.log >&2
        exit 1
    }
if [ "$scenario" = dns-cache ]; then
    CARGO_TARGET_DIR=/home/vpci/target cargo build --locked \
        -p volparossa-udp --example dns-cache-proof --example private-unbound-proof >>/home/vpci/cargo-build.log 2>&1 || {
            tail -c 131072 /home/vpci/cargo-build.log >&2
            exit 1
        }
fi
if [ "$scenario" = content ] || [ "$scenario" = content-message ] || [ "$scenario" = content-provider ] \
    || [ "$scenario" = content-replication ] || [ "$scenario" = content-repair ]; then
    CARGO_TARGET_DIR=/home/vpci/target cargo build --locked \
        -p volparossa-content --example content-acceptance-fixture \
        >>/home/vpci/cargo-build.log 2>&1 || {
            tail -c 131072 /home/vpci/cargo-build.log >&2
            exit 1
        }
fi
if [ "$scenario" = content-https ] || [ "$scenario" = content-provider ]; then
    CARGO_TARGET_DIR=/home/vpci/target cargo build --locked \
        -p volparossa-content --example https-content-acceptance-fixture \
        >>/home/vpci/cargo-build.log 2>&1 || {
            tail -c 131072 /home/vpci/cargo-build.log >&2
            exit 1
        }
fi
if [ "$scenario" = uplink-link ]; then
    guest_phase egress-netns-test
    if ! VOLPAROSSA_REQUIRE_EGRESS_NETNS_PROOF=1 CARGO_TARGET_DIR=/home/vpci/target \
        cargo test --locked -p volparossa-linux-uapi --lib \
        egress::tests::egress_disposable_link_loss_return_and_capless_first_bind \
        -- --exact --nocapture --test-threads=1 >/home/vpci/egress-netns-test.log 2>&1; then
        tail -c 131072 /home/vpci/egress-netns-test.log >&2
        exit 1
    fi
    tail -c 131072 /home/vpci/egress-netns-test.log
fi
mkdir /home/vpci/alpha-output
if [ "$shared_storage_mail_sha256" != none ]; then
    guest_phase packaged-cloud-install
    sudo -n sh ./tests/packaging/stage-shared-storage-apps.sh \
        /home/vpci/shared-storage-mail.tar.gz "$shared_storage_mail_sha256" \
        /home/vpci/shared-storage-cloud.tar.gz "$shared_storage_cloud_sha256" \
        /home/vpci/alpha-output/cloud-private-file-packaged-install.json \
        >/home/vpci/packaged-cloud-install.stdout 2>/home/vpci/packaged-cloud-install.stderr || {
            tail -c 8192 /home/vpci/packaged-cloud-install.stderr >&2
            exit 1
        }
    sudo -n chmod 0644 /home/vpci/alpha-output/cloud-private-file-packaged-install.json
fi
private_dns_status=0
if [ "$scenario" = dns-cache ] || [ "$scenario" = reciprocity-private-dns ] || [ "$scenario" = alpha ]; then
    guest_phase private-unbound-preflight
    set --
    [ "$scenario" != reciprocity-private-dns ] || set -- --provision-only
    [ "$scenario" != alpha ] || set -- --dependencies-only
    set +e
    sh tests/integration/private-unbound-vm-guest.sh --execute "$expected_commit" "$@" \
        >/home/vpci/private-unbound-build.log 2>&1
    private_dns_status=$?
    set -e
    if [ "$private_dns_status" -ne 0 ]; then
        tail -c 131072 /home/vpci/private-unbound-build.log >&2
    fi
fi

# The package lifecycle requires a pristine VM, including an absent
# /run/volparossa. Exercise it before the topology's transient units can create
# that bind-mount target; successful package removal leaves no active services
# or installed binaries that could affect the later datapath evidence.
package_status=0
if [ "$scenario" = alpha ]; then
    guest_phase package-lifecycle
    package_output=/home/vpci/alpha-output/package
    mkdir "$package_output"
    if [ "$private_dns_status" -eq 0 ]; then
        package_stdout=/home/vpci/package-lifecycle.stdout
        package_stderr=/home/vpci/package-lifecycle.stderr
        set --
        if [ "$shared_mail_sha256" != none ]; then
            set -- --mail-bundle /home/vpci/shared-mail.tar.gz "$shared_mail_sha256"
        fi
        sudo -n -- ./tests/packaging/debian13-package-lifecycle.sh \
            --execute --yes \
            --package /home/vpci/volparossa.deb \
            --output "$package_output" \
            "$@" \
            >"$package_stdout" 2>"$package_stderr" || package_status=$?
        mv -- "$package_stdout" "$package_output/runner.stdout"
        mv -- "$package_stderr" "$package_output/runner.stderr"
    else
        tail -c 32768 /home/vpci/private-unbound-build.log >"$package_output/worker-provision.log"
        package_status=$private_dns_status
    fi
    printf '%s\n' "$private_dns_status" >"$package_output/worker-provision-status"
    printf '%s\n' "$package_status" >"$package_output/guest-exit-status"
fi

topology_scenario=alpha
case $scenario in reciprocity|reciprocity-private-dns|local-link|mixed-link|mpquic-growth|mptcp-growth|mptcp-refill|sharing|download-sharing|wifi-link|uplink-link|crash-recovery|content|content-message|content-https|content-provider|protected-quote|private-storage-peer|private-storage-replicas|signal-backup|signal-backup-fragments|signal-mailbox|private-storage-handoff|private-storage-fragments|private-storage-maintenance|image-snapshot|cloud-private-file|cloud-private-upload|content-custody|content-repair|content-replication|content-mailbox|paired-mail|paired-mail-peers|dns-cache|agent-training|agent-owner-priority|agent-owner-cancel|speech-recognition|agent-private-task|agent-private-code|agent-private-conversation|agent-native-coding|agent-native-editor|agent-private-browser|browser-network|agent-reasoning|agent-artifact|agent-train-cycle|agent-train-loop|agent-artifact-quarantine|agent-jobs|agent-jobs-loss|agent-jobs-follow|agent-jobs-peer-recovery|agent-jobs-ready-queue|agent-jobs-package-queue|agent-public-task|agent-public-document|agent-cooperative-browser|agent-cooperative-browser-discovered|agent-cooperative-mail|agent-cooperative-code|agent-cooperative-code-proposal|agent-public-collection|agent-public-network-sources|agent-task-graph|agent-ready-dag|agent-model-planning|agent-model-task-graph|agent-successor-serving|agent-active-recovery|agent-adapter-aggregation|agent-autonomous-aggregation|agent-policy-assessment) topology_scenario=$scenario ;; esac
guest_phase topology
set --
if [ -n "$studio_evidence_sha256" ]; then
    guest_phase studio-handoff-admission
    site_input=/home/vpci/studio-topology-handoff
    python3 -B tests/integration/studio-topology-input.py "$site_input" "$studio_evidence_sha256" "$expected_commit" >/dev/null
    sudo -n chown root:root -- "$site_input" "$site_input/site.vps" "$site_input/manifest.bin" "$site_input/evidence.json"
    test ! -e /run/volparossa-studio-handoff
    test ! -L /run/volparossa-studio-handoff
    sudo -n mv -T -- "$site_input" /run/volparossa-studio-handoff
    set -- STUDIO_EVIDENCE_SHA256="$studio_evidence_sha256"
elif [ "$scenario" = image-snapshot ] && [ -n "${image_handoff_sha256:-}" ]; then
    guest_phase image-handoff-admission
    image_input=/home/vpci/image-peer-handoff
    [ "$(python3 -B tests/integration/image-topology-input.py verify "$image_input")" = "$image_handoff_sha256" ]
    [ "$(sha256sum <"$image_input/receipt.json" | cut -d ' ' -f1)" = "$image_receipt_sha256" ]
    image_handoff_bytes=$(stat -c %s -- "$image_input/snapshot.pgp")
    test ! -e /run/volparossa-image-handoff
    test ! -L /run/volparossa-image-handoff
    sudo -n chown root:root -- "$image_input" "$image_input/snapshot.pgp" "$image_input/receipt.json"
    sudo -n mv -T -- "$image_input" /run/volparossa-image-handoff
    set -- IMAGE_SOURCE=/opt/volparossa-image IMAGE_NODE=/opt/volparossa-node/bin/node \
        IMAGE_REVISION="$image_revision" IMAGE_HANDOFF_SHA256="$image_handoff_sha256"
elif [ "$scenario" = image-snapshot ]; then
    set -- IMAGE_SOURCE=/opt/volparossa-image IMAGE_NODE=/opt/volparossa-node/bin/node \
        IMAGE_REVISION=e177afebabd99ac0773de2a73d60275346a5de52
elif [ "$scenario" = cloud-private-upload ]; then
    set -- CLOUD_SOURCE=/opt/volparossa-cloud CLOUD_NODE=/opt/volparossa-node/bin/node \
        CLOUD_REVISION=ffdcfaa15cdd2a029dae545904b0a58603da4e17
    if [ "$cloud_owner_resume" = yes ]; then
        set -- CLOUD_SOURCE=/opt/volparossa-cloud CLOUD_NODE=/opt/volparossa-node/bin/node \
            CLOUD_UPLOAD_PROFILE=retained-owner CLOUD_REVISION=396d5d4907f4859437b69b88943c18fefba9a2e8
    fi
elif [ "$scenario" = cloud-private-file ]; then
    set -- CLOUD_SOURCE=/opt/volparossa-cloud CLOUD_NODE=/opt/volparossa-node/bin/node \
        CLOUD_REVISION=63bba5d1163a69e1ee6b4218c9e7462d941f22f7
    [ "${shared_storage_mail_sha256:-none}" = none ] || set -- "$@" CLOUD_PACKAGED_STORAGE=yes
elif [ "$scenario" = content-custody ] && [ "${mail_update_archive_sha256:-none}" != none ]; then
    if [ "${mail_update_profile:-staging}" = scheduled ]; then
        mail_update_revision=$(python3 -I -B tests/integration/mail-update-runtime.py revision --profile scheduled)
        set -- MAIL_UPDATE_CUSTODY=yes MAIL_UPDATE_REVISION="$mail_update_revision" MAIL_UPDATE_PROFILE=scheduled
    else
        mail_update_revision=$(python3 -I -B tests/integration/mail-update-runtime.py revision)
        set -- MAIL_UPDATE_CUSTODY=yes MAIL_UPDATE_REVISION="$mail_update_revision"
    fi
fi
if [ "$scenario" = browser-network ] && [ -f /home/vpci/browser-network-runtime/scripts/browser-installed-runtime.py ]; then
    guest_phase bind-installed-core
    for name in volparossa volparossa-agent volparossa-helper volparossa-mpquic; do
        case "$name" in
            volparossa|volparossa-agent) installed=/usr/bin/$name ;;
            *) installed=/usr/libexec/volparossa/$name ;;
        esac
        target=/home/vpci/target/debug/$name
        if [ "$name" = volparossa-mpquic ]; then target=/home/vpci/volparossa-mpquic; fi
        test "$(dpkg-query -S "$installed")" = "volparossa: $installed"
        if [ "$name" != volparossa-mpquic ]; then sudo -n install -m 0555 "$installed" "$target"; fi
        cmp "$installed" "$target"
    done
fi
set +e
if [ "$scenario" = agent-cooperative-code ] || [ "$scenario" = agent-cooperative-code-proposal ]; then
    set -- ./tests/integration/kvm-alpha-topology.sh --code-bundle /home/vpci/cooperative-code-inputs \
        --code-manifest-sha256 "$code_manifest_sha256"
elif [ "${map_traffic:-no}" = yes ]; then
    sh tests/integration/map-traffic-sources.sh download /home/vpci/map-traffic || exit 1
    set -- ./tests/integration/kvm-alpha-topology.sh --map-traffic
elif [ "$browser_filter_manifest_sha256" != none ]; then
    set -- ./tests/integration/kvm-alpha-topology.sh --browser-filter-bundle /home/vpci/browser-filter.tar \
        --browser-filter-manifest-sha256 "$browser_filter_manifest_sha256"
elif [ "$weather_client_manifest_sha256" != none ]; then
    set -- ./tests/integration/kvm-alpha-topology.sh --weather-client-bundle /home/vpci/weather-client.tar \
        --weather-client-manifest-sha256 "$weather_client_manifest_sha256"
else
    set -- env "$@" ./tests/integration/kvm-alpha-topology.sh
fi
sudo -n -- "$@" \
    --execute --yes \
    --source /home/vpci/source \
    --bin /home/vpci/target/debug \
    --mpquic /home/vpci/volparossa-mpquic \
    --scenario "$topology_scenario" \
    --output /home/vpci/alpha-output \
    --expected-commit "$expected_commit" \
    >/home/vpci/alpha-output/runner.stdout \
    2>/home/vpci/alpha-output/runner.stderr
topology_status=$?
set -e
if [ "$mail_update_archive_sha256" != none ]; then
    sudo -n rm -r -- /var/tmp/volparossa-mail-update-runtime
fi
if [ "$mail_scheduled_app_sha256" != none ]; then
    sudo -n rm -r -- /var/tmp/volparossa-mail-scheduled-app
fi
guest_phase archive
if [ "$scenario" = image-snapshot ]; then
    sudo -n cp -- /opt/volparossa-image/provision.json /home/vpci/alpha-output/image-snapshot-provision.json
elif [ "$scenario" = cloud-private-upload ]; then
    sudo -n cp -- /opt/volparossa-cloud/provision.json /home/vpci/alpha-output/cloud-private-upload-provision.json
elif [ "$scenario" = cloud-private-file ]; then
    sudo -n cp -- /opt/volparossa-cloud/provision.json /home/vpci/alpha-output/cloud-private-file-provision.json
fi
if [ "$scenario" = dns-cache ] || [ "$scenario" = reciprocity-private-dns ]; then
    for retained in private-unbound-proof.json private-unbound-build.log \
        private-unbound-package.json private-unbound-package-lifecycle.json; do
        if [ -f "/home/vpci/$retained" ]; then
            sudo -n cp -- "/home/vpci/$retained" "/home/vpci/alpha-output/$retained"
        fi
    done
fi
printf '%s\n' "$topology_status" >/home/vpci/alpha-output/guest-exit-status
sudo -n chown -R vpci:vpci /home/vpci/alpha-output
find /home/vpci/alpha-output -type d -exec chmod 0700 {} +
find /home/vpci/alpha-output -type f -exec chmod 0600 {} +
if [ "$scenario" = protected-quote ]; then
    # Only the fixed closed guest projection is retrieved. The runner creates
    # its independent VM-cleanup receipt after actual pidfd-confirmed shutdown.
    quote_export=/home/vpci/protected-quote-export.list
    : >"$quote_export"
    if [ -f /home/vpci/alpha-output/protected-quote-route.json ] \
        && [ ! -L /home/vpci/alpha-output/protected-quote-route.json ]; then
        [ "$(stat -Lc '%s' /home/vpci/alpha-output/protected-quote-route.json)" -le 262144 ] || exit 69
        printf '%s\n' protected-quote-route.json >>"$quote_export"
    fi
    tar -C /home/vpci/alpha-output -czf /home/vpci/alpha-output.tar.gz -T "$quote_export"
elif [ "$scenario" = agent-cooperative-browser ] || [ "$scenario" = agent-cooperative-browser-discovered ] || [ "$scenario" = agent-cooperative-mail ] || [ "$scenario" = agent-cooperative-code ] || [ "$scenario" = agent-cooperative-code-proposal ]; then
    if [ "$scenario" = agent-cooperative-browser-discovered ]; then
        python3 -B tests/integration/agent-cooperative-browser.py --trial discovered-360m \
            export-names >/home/vpci/cooperative-export.list
    elif [ "$scenario" = agent-cooperative-mail ]; then
        python3 -B tests/integration/agent-cooperative-browser.py --client mail \
            export-names >/home/vpci/cooperative-export.list
    else
        python3 -B "tests/integration/$scenario.py" export-names >/home/vpci/cooperative-export.list
    fi
    printf '%s\n' host-state-before.json host-state-after.json guest-exit-status current-phase >>/home/vpci/cooperative-export.list
    export_list=/home/vpci/cooperative-export-existing.list
    : >"$export_list"
    while IFS= read -r export_name; do
        export_path=/home/vpci/alpha-output/$export_name
        if [ -f "$export_path" ] && [ ! -L "$export_path" ]; then
            [ "$(stat -Lc '%s' "$export_path")" -le 1048576 ] || exit 69
            printf '%s\n' "$export_name" >>"$export_list"
        fi
    done </home/vpci/cooperative-export.list
    tar -C /home/vpci/alpha-output -czf /home/vpci/alpha-output.tar.gz -T "$export_list"
elif [ "$scenario" = signal-backup ] || [ "$scenario" = signal-backup-fragments ] || [ "$scenario" = signal-mailbox ] || [ "$scenario" = paired-mail ] || [ "$scenario" = paired-mail-peers ]; then
    # The exact closed receipt files are the entire artifact surface, on failure too.
    if [ "$scenario" = paired-mail ] || [ "$scenario" = paired-mail-peers ]; then
        provision_name=paired-mail-supply.json
    else
        provision_name=signal-backup-provision.json
        cp -- /home/vpci/signal-backup-runtime/provision.json "/home/vpci/alpha-output/$provision_name"
    fi
    {
        python3 -B "tests/integration/$scenario-smoke.py" export-names
        printf '%s\n' "$provision_name" host-state-before.json host-state-after.json guest-exit-status current-phase
    } | sort -u | while IFS= read -r name; do
        case $name in ''|*[!a-z0-9_.-]*) exit 1 ;; esac
        candidate=/home/vpci/alpha-output/$name
        if [ -f "$candidate" ] && [ ! -L "$candidate" ]; then
            size=$(stat -Lc '%s' "$candidate") || exit 1
            case $scenario:$name in
                paired-mail-peers:paired-mail-peers-smoke.json) [ "$size" -le 262144 ] || exit 1 ;;
                *) [ "$size" -le 131072 ] || exit 1 ;;
            esac
            printf '%s\n' "$name"
        fi
    done >/home/vpci/signal-backup-export.list
    tar -C /home/vpci/alpha-output -czf /home/vpci/alpha-output.tar.gz -T /home/vpci/signal-backup-export.list
elif [ "$scenario" = private-storage-fragments ] || [ "$scenario" = private-storage-maintenance ] || [ "$scenario" = image-snapshot ] || [ "$scenario" = cloud-private-file ] || [ "$scenario" = cloud-private-upload ]; then
    {
        python3 -B "tests/integration/$scenario-smoke.py" export-names
        printf '%s\n' host-state-before.json host-state-after.json guest-exit-status
    } | while IFS= read -r retained; do
        case $retained in */*|'') exit 1 ;; esac
        retained_path=/home/vpci/alpha-output/$retained
        if [ -f "$retained_path" ] && [ ! -L "$retained_path" ]; then
            if [ "$retained" = storage-consumer-failure-boundary.json ]; then
                python3 -I -B tests/integration/storage-consumer-failure-boundary.py validate-stdin \
                    <"$retained_path" >/dev/null 2>&1 || continue
            fi
            if [ "$retained" = storage-consumer-provider-usage.json ]; then
                python3 -I -B tests/integration/storage-consumer-provider-usage.py validate-stdin \
                    <"$retained_path" >/dev/null 2>&1 || continue
            fi
            if [ "$retained" = private-storage-fixture-correlation.json ]; then
                python3 -I -B tests/integration/storage-fixture-correlation-sampler.py validate-stdin \
                    <"$retained_path" >/dev/null 2>&1 || continue
            fi
            if [ "$retained" = private-storage-maintenance-helper-acquire.json ]; then
                python3 -I -B tests/integration/storage-acquire-diagnostic.py validate-stdin \
                    <"$retained_path" >/dev/null 2>&1 || continue
            fi
            [ "$(wc -c <"$retained_path")" -le 1048576 ] || exit 1
            printf '%s\n' "$retained"
        fi
    done >/home/vpci/fragment-export.list
    tar -C /home/vpci/alpha-output -czf /home/vpci/alpha-output.tar.gz -T /home/vpci/fragment-export.list
else
    tar -C /home/vpci/alpha-output -czf /home/vpci/alpha-output.tar.gz .
fi
if [ -n "$image_handoff_sha256" ] && [ "$topology_status" -eq 0 ]; then
    guest_phase image-peer-return
    # Claim the fixed worker directory after topology cleanup and verify the restored ciphertext
    # before making the separate, private vpci return file available to the host.
    image_private=/run/volparossa-image-handoff
    image_peer_return=/home/vpci/image-peer-return
    [ "$(readlink -f -- "$image_private")" = "$image_private" ]
    [ "$(stat -c '%u:%a:%F' -- "$image_private")" = "$(id -u volparossa-worker):700:directory" ]
    sudo -n chown --no-dereference root:root -- "$image_private"
    [ -z "$(sudo -n find "$image_private" -mindepth 1 -maxdepth 1 ! -name snapshot.pgp -printf x -quit)" ]
    [ "$(sudo -n stat -c '%u:%a:%h:%s:%F' -- "$image_private/snapshot.pgp")" = \
        "$(id -u volparossa-worker):600:1:$image_handoff_bytes:regular file" ]
    mkdir -m 0700 -- "$image_peer_return"
    sudo -n install -o vpci -g vpci -m 0600 -- "$image_private/snapshot.pgp" "$image_peer_return/snapshot.pgp"
    (cd "$image_peer_return" && printf '%s  snapshot.pgp\n' "$image_handoff_sha256" | sha256sum --check --status --strict -)
    sudo -n rm -- "$image_private/snapshot.pgp"
    sudo -n rmdir -- "$image_private"
fi
guest_phase driver-finished
if [ "$package_status" -ne 0 ]; then exit "$package_status"; fi
if [ "$private_dns_status" -ne 0 ]; then exit "$private_dns_status"; fi
exit "$topology_status"
GUEST_DRIVER_SCRIPT
chmod 0700 "$GUEST_DRIVER"

set -- -no-reboot
case $scenario in wifi-mesh|wifi-link) set -- ;; esac
guest_memory_mib=$(guest_memory_for_scenario)
runner_reserve_mib=1024
if [ "$scenario" = content-provider ] || [ "$scenario" = weather-decoder-abi ]; then
    runner_reserve_mib=2048
fi
if [ "${weather_client_version:-}" = 6 ]; then
    # Simultaneous 4-GiB guest and 4-GiB Android emulator, plus 2-GiB owner
    # reserve. This read-only admission is not a host-memory configuration.
    runner_reserve_mib=6144
fi
if [ "$guest_memory_mib" -gt 4096 ] || [ "$runner_reserve_mib" -ge 2048 ]; then
    # A read-only preflight snapshot, not a host memory reservation. Refuse
    # before QEMU unless the guest plus its selected host reserve fits. The
    # standalone and joined provider proofs require 2 GiB reserve; larger model
    # fixtures keep their existing 1 GiB reserve. No guest/model limit increases.
    runner_available_kib=$(awk '$1 == "MemAvailable:" && $3 == "kB" {print $2; found++} END {if (found != 1) exit 1}' /proc/meminfo)
    case $runner_available_kib in ''|*[!0-9]*) exit 69 ;; esac
    if [ "$runner_available_kib" -lt "$(((guest_memory_mib + runner_reserve_mib) * 1024))" ]; then
        printf '%s\n' 'insufficient runner memory for the selected isolated fixture plus host reserve' >&2
        exit 69
    fi
fi
qemu_usernet=user,id=net0,hostfwd=tcp:127.0.0.1:22223-:22
case $scenario in dns-cache|reciprocity-private-dns)
    command -v python3 >/dev/null 2>&1 || { printf '%s\n' 'private DNS uplink preflight requires Python 3' >&2; exit 77; }
    uplink_preflight_status=0
    python3 -B "$HERE/qemu-outer-uplink.py" "$scenario" "$expected_commit" \
        >"$RUN_DIRECTORY/qemu-outer-uplink.json" || uplink_preflight_status=$?
    install -m 0600 "$RUN_DIRECTORY/qemu-outer-uplink.json" "$output_directory/qemu-outer-uplink.json"
    [ "$uplink_preflight_status" -eq 0 ] || { printf '%s\n' 'private DNS runner IPv6 observation unknown; QEMU not started' >&2; exit 77; }
    qemu_outer_ipv6=$(jq -r '.qemu_option' "$RUN_DIRECTORY/qemu-outer-uplink.json")
    case $qemu_outer_ipv6 in ipv6=on|ipv6=off) ;; *) exit 77 ;; esac
    qemu_usernet=$qemu_usernet,$qemu_outer_ipv6
    ;;
esac
qemu_vga_device=VGA,id=video0,bus=pcie.0,addr=0x1
if [ -n "$host_tools_directory" ]; then
    # The verified Debian tools receipt includes this separate ROM package.
    qemu_vga_device=$qemu_vga_device,romfile=$host_tools_directory/root/usr/share/seabios/vgabios-stdvga.bin
fi
{ [ "$scenario" != agent-cooperative-code ] && [ "$scenario" != agent-cooperative-code-proposal ]; } || print_plan
timeout --signal=TERM --kill-after=2s 5s python3 -B "$HERE/qemu-child-lifecycle.py" preflight
qemu-system-x86_64 \
    -name volparossa-alpha-topology \
    -no-user-config -nodefaults \
    -machine q35,accel=kvm -cpu host -smp 4 -m "$guest_memory_mib" \
    -device "$qemu_vga_device" \
    -drive "if=virtio,format=qcow2,file=$OVERLAY" \
    -drive "if=virtio,format=raw,readonly=on,file=$SEED" \
    -device virtio-rng-pci \
    -device virtio-net-pci,netdev=net0 \
    -netdev "$qemu_usernet" \
    -display none -monitor none -serial "file:$CONSOLE" "$@" \
    -sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny \
    </dev/null >/dev/null 2>"$RUN_DIRECTORY/qemu.stderr" &
QEMU_PID=$!
QEMU_STARTED=yes
QEMU_BIRTH=$(timeout --signal=TERM --kill-after=2s 5s \
    python3 -B "$HERE/qemu-child-lifecycle.py" birth "$QEMU_PID" "$$")

ssh_bounded() {
    ssh_time_bound=$1
    shift
    timeout --signal=TERM --kill-after=10s "$ssh_time_bound" ssh \
        -F /dev/null -i "$SSH_KEY" -p 22223 \
        -o BatchMode=yes -o ConnectTimeout=5 \
        -o ClearAllForwardings=yes -o ControlMaster=no -o ControlPath=none \
        -o ForwardAgent=no -o GlobalKnownHostsFile=/dev/null \
        -o HostKeyAlgorithms=ssh-ed25519 -o IdentitiesOnly=yes \
        -o IdentityAgent=none -o KbdInteractiveAuthentication=no \
        -o PasswordAuthentication=no -o ProxyCommand=none -o ProxyJump=none \
        -o RequestTTY=no -o StrictHostKeyChecking=yes -o Tunnel=no \
        -o UserKnownHostsFile="$KNOWN_HOSTS" vpci@127.0.0.1 "$@"
}

ssh_base() { ssh_bounded 2400s "$@"; }

scp_to() {
    timeout --signal=TERM --kill-after=10s 600s scp \
        -F /dev/null -i "$SSH_KEY" -P 22223 \
        -o BatchMode=yes -o ConnectTimeout=5 \
        -o ClearAllForwardings=yes -o ControlMaster=no -o ForwardAgent=no \
        -o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519 \
        -o IdentitiesOnly=yes -o IdentityAgent=none \
        -o KbdInteractiveAuthentication=no -o PasswordAuthentication=no \
        -o ProxyCommand=none -o ProxyJump=none -o RequestTTY=no \
        -o StrictHostKeyChecking=yes -o Tunnel=no \
        -o UserKnownHostsFile="$KNOWN_HOSTS" "$1" "vpci@127.0.0.1:$2"
}

scp_from_bounded() {
    scp_time_bound=$1
    shift
    timeout --signal=TERM --kill-after=10s "$scp_time_bound" scp \
        -F /dev/null -i "$SSH_KEY" -P 22223 \
        -o BatchMode=yes -o ConnectTimeout=5 \
        -o ClearAllForwardings=yes -o ControlMaster=no -o ForwardAgent=no \
        -o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519 \
        -o IdentitiesOnly=yes -o IdentityAgent=none \
        -o KbdInteractiveAuthentication=no -o PasswordAuthentication=no \
        -o ProxyCommand=none -o ProxyJump=none -o RequestTTY=no \
        -o StrictHostKeyChecking=yes -o Tunnel=no \
        -o UserKnownHostsFile="$KNOWN_HOSTS" "vpci@127.0.0.1:$1" "$2"
}

scp_from() { scp_from_bounded 600s "$@"; }

scp_decoder_abi_inputs() {
    # Only the private, already source-verified snapshot is copied recursively;
    # no arbitrary caller directory reaches scp or executes in the guest.
    [ "$scenario" = weather-decoder-abi ] || return 64
    decoder_guest_target=/home/vpci/weather-decoder-inputs
    if [ "$decoder_mode" != historical-v1 ]; then decoder_guest_target=/home/vpci/weather-decoder-source; fi
    ssh_bounded 15s test ! -e /home/vpci/weather-decoder-inputs
    ssh_bounded 15s test ! -L /home/vpci/weather-decoder-inputs
    ssh_bounded 15s test ! -e "$decoder_guest_target"
    ssh_bounded 15s test ! -L "$decoder_guest_target"
    timeout --signal=TERM --kill-after=10s 600s scp -r \
        -F /dev/null -i "$SSH_KEY" -P 22223 \
        -o BatchMode=yes -o ConnectTimeout=5 \
        -o ClearAllForwardings=yes -o ControlMaster=no -o ForwardAgent=no \
        -o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519 \
        -o IdentitiesOnly=yes -o IdentityAgent=none \
        -o KbdInteractiveAuthentication=no -o PasswordAuthentication=no \
        -o ProxyCommand=none -o ProxyJump=none -o RequestTTY=no \
        -o StrictHostKeyChecking=yes -o Tunnel=no \
        -o UserKnownHostsFile="$KNOWN_HOSTS" "$DECODER_ABI_DIRECTORY" \
        "vpci@127.0.0.1:$decoder_guest_target" || return
    if [ "$decoder_mode" = source-v1 ]; then
        ssh_bounded 15s test ! -e /home/vpci/weather-decoder-source-trial-inputs
        ssh_bounded 15s test ! -L /home/vpci/weather-decoder-source-trial-inputs
        timeout --signal=TERM --kill-after=10s 600s scp -r \
            -F /dev/null -i "$SSH_KEY" -P 22223 \
            -o BatchMode=yes -o ConnectTimeout=5 \
            -o ClearAllForwardings=yes -o ControlMaster=no -o ForwardAgent=no \
            -o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519 \
            -o IdentitiesOnly=yes -o IdentityAgent=none \
            -o KbdInteractiveAuthentication=no -o PasswordAuthentication=no \
            -o ProxyCommand=none -o ProxyJump=none -o RequestTTY=no \
            -o StrictHostKeyChecking=yes -o Tunnel=no \
            -o UserKnownHostsFile="$KNOWN_HOSTS" "$DECODER_TRIAL_PAYLOAD_DIRECTORY" \
            "vpci@127.0.0.1:/home/vpci/weather-decoder-source-trial-inputs" || return
    fi
}

retrieve_incomplete_output() {
    # This record remains even when the guest is unreachable. It is never a success report.
    jq -cn --arg revision "$expected_commit" --arg scenario "$scenario" \
        --argjson status "$GUEST_STATUS" \
        '{schema_version:1,report_kind:"volparossa-incomplete-vm-diagnostics",
          source_revision:$revision,scenario:$scenario,success:false,guest_exit_status:$status,
          observed_blocker:(if $status==124 or $status==137 then "GUEST_EXECUTION_TIMEOUT"
                            else "GUEST_OUTPUT_UNAVAILABLE" end),
          driver_phase:null,topology_phase:null,cleanup:{complete:false,verified:false},
          host_state:{unchanged:null,verified:false},diagnostics:{available:false,partial:true}}' \
        >"$output_directory/vm-incomplete.json"
    if ssh_bounded 30s sudo -n python3 /home/vpci/guest-diagnostics.py \
        "$expected_commit" "$scenario" "$GUEST_STATUS" \
        >"$output_directory/vm-diagnostics.log" 2>"$output_directory/vm-diagnostics.stderr" \
        && scp_from_bounded 30s /home/vpci/alpha-incomplete-output.tar.gz \
            "$RUN_DIRECTORY/alpha-incomplete-output.tar.gz"; then
        [ "$(stat -Lc '%s' "$RUN_DIRECTORY/alpha-incomplete-output.tar.gz")" -le 9437184 ] \
            || return 1
        tar -C "$output_directory" -xzf "$RUN_DIRECTORY/alpha-incomplete-output.tar.gz"
    fi
}

ssh_attempt=0
while [ "$ssh_attempt" -lt 240 ]; do
    kill -0 "$QEMU_PID" 2>/dev/null || { tail -c 131072 "$CONSOLE" >&2; exit 1; }
    if ssh_base true >/dev/null 2>&1; then break; fi
    sleep 1
    ssh_attempt=$((ssh_attempt + 1))
done
[ "$ssh_attempt" -lt 240 ] || { tail -c 131072 "$CONSOLE" >&2; exit 1; }
ssh_base sudo -n cloud-init status --wait >/dev/null
scp_to "$SOURCE_ARCHIVE" /home/vpci/source.tar.gz
if [ -n "$shared_mail_bundle" ]; then scp_to "$SHARED_MAIL_BUNDLE" /home/vpci/shared-mail.tar.gz; fi
if [ -n "$shared_storage_apps" ]; then
    scp_to "$SHARED_STORAGE_MAIL" /home/vpci/shared-storage-mail.tar.gz
    scp_to "$SHARED_STORAGE_CLOUD" /home/vpci/shared-storage-cloud.tar.gz
fi
if [ -n "$mail_update_runtime" ]; then scp_to "$MAIL_UPDATE_ARCHIVE" /home/vpci/mail-update-runtime.tar; fi
if [ -n "$mail_scheduled_app" ]; then scp_to "$MAIL_SCHEDULED_APP" /home/vpci/mail-scheduled-app.tar.gz; fi
if [ "$scenario" = paired-mail ] || [ "$scenario" = paired-mail-peers ]; then scp_to "$paired_mail_bundle" /home/vpci/paired-mail-transfer.tar; fi
if [ -n "${studio_handoff:-}" ]; then
    ssh_base mkdir -m 0700 /home/vpci/studio-topology-handoff
    for studio_file in site.vps manifest.bin evidence.json; do
        scp_to "$studio_handoff/$studio_file" "/home/vpci/studio-topology-handoff/$studio_file"
        ssh_base chmod 0600 "/home/vpci/studio-topology-handoff/$studio_file"
    done
fi
if [ -n "$bank_sha256" ]; then
    bank_binary=$(dirname -- "$image_path")/bank-ordered-authorizer
    [ -f "$bank_binary" ] && [ ! -L "$bank_binary" ] || exit 1
    [ "$(stat -c '%u:%a:%h' -- "$bank_binary")" = "$(id -u):500:1" ] || exit 1
    [ "$(stat -c '%s' -- "$bank_binary")" -le 33554432 ] || exit 1
    [ "$(sha256sum <"$bank_binary" | cut -d' ' -f1)" = "$bank_sha256" ] || exit 1
    scp_to "$bank_binary" /home/vpci/bank-ordered-authorizer
fi
if [ -n "$image_handoff" ]; then
    ssh_base mkdir -m 0700 /home/vpci/image-peer-handoff
    for image_file in snapshot.pgp receipt.json; do
        scp_to "$image_stage/$image_file" "/home/vpci/image-peer-handoff/$image_file"
        ssh_base chmod 0600 "/home/vpci/image-peer-handoff/$image_file"
    done
    # Verify the exact privately owned pair as vpci before releasing either host source.
    [ "$(ssh_bounded 30s python3 -I -B - verify /home/vpci/image-peer-handoff <"$HERE/image-topology-input.py")" = \
        "$image_handoff_sha256" ] || exit 1
    [ "$(ssh_base sha256sum /home/vpci/image-peer-handoff/receipt.json)" = \
        "$image_receipt_sha256  /home/vpci/image-peer-handoff/receipt.json" ] || exit 1
    release_image_source "$image_stage" "$image_stage_identity"
    release_image_source "$image_handoff" "$image_original_identity"
fi
if [ "$scenario" = weather-decoder-abi ]; then scp_decoder_abi_inputs; fi
if [ -n "$browser_filter_bundle" ]; then scp_to "$BROWSER_FILTER_ARCHIVE" /home/vpci/browser-filter.tar; fi
if [ -n "$weather_client_bundle" ]; then scp_to "$WEATHER_CLIENT_ARCHIVE" /home/vpci/weather-client.tar; fi
if [ -n "$native_runtime_path" ]; then scp_to "$native_runtime_path" /home/vpci/native-runtime.tar.gz; fi
if [ "$scenario" = agent-cooperative-code ] || [ "$scenario" = agent-cooperative-code-proposal ]; then scp_to "$CODE_ARCHIVE" /home/vpci/cooperative-code.tar; fi
if [ -n "$mpquic_path" ]; then scp_to "$mpquic_path" /home/vpci/volparossa-mpquic; fi
if [ -n "$package_path" ]; then scp_to "$package_path" /home/vpci/volparossa.deb; fi
if [ -n "$browser_native_bundle" ]; then scp_to "$browser_native_bundle" /home/vpci/browser-native-runtime.tar.gz; fi
scp_to "$GUEST_DRIVER" /home/vpci/guest-driver.sh
scp_to "$GUEST_DIAGNOSTICS" /home/vpci/guest-diagnostics.py
ssh_base chmod 0700 /home/vpci/guest-driver.sh

set +e
driver_time_bound=2400s
# Candidate compilation precedes the unchanged finite-authority peer trial.
[ "$scenario" != private-storage-maintenance ] || driver_time_bound=7200s
[ "$scenario" != weather-decoder-abi ] || driver_time_bound=720s
[ "$decoder_mode" != source-input-inventory ] || driver_time_bound=960s
[ "$decoder_mode" != source-build ] || driver_time_bound=2400s
[ "$decoder_mode" != source-v1 ] || driver_time_bound=1500s
# Includes source-building the original UI and two extra real peer-backed downloads.
# Application exchange/lease bounds remain unchanged.
[ "$scenario" != cloud-private-file ] || driver_time_bound=3600s
[ "$scenario" != cloud-private-upload ] || driver_time_bound=3600s
# This scenario has a 1800s owner bound plus actual isolated guest provisioning/build.
# Only the enclosing VM-driver window changes, never worker or source authorization.
[ "$scenario" != agent-jobs-peer-recovery ] || driver_time_bound=3600s
[ "$scenario" != agent-jobs-ready-queue ] || driver_time_bound=3600s
[ "$scenario" != agent-jobs-package-queue ] || driver_time_bound=3600s
[ "$scenario" != agent-public-collection ] || driver_time_bound=3600s
[ "$scenario" != agent-public-network-sources ] || driver_time_bound=3600s
[ "$scenario" != agent-task-graph ] || driver_time_bound=3600s
[ "$scenario" != agent-ready-dag ] || driver_time_bound=3600s
[ "$scenario" != agent-model-planning ] || driver_time_bound=3600s
[ "$scenario" != agent-model-task-graph ] || driver_time_bound=3600s
[ "$scenario" != agent-successor-serving ] || driver_time_bound=3600s
[ "$scenario" != agent-active-recovery ] || driver_time_bound=3600s
[ "$scenario" != agent-adapter-aggregation ] || driver_time_bound=3600s
[ "$scenario" != agent-autonomous-aggregation ] || driver_time_bound=7200s
[ "$scenario" != speech-recognition ] || driver_time_bound=3600s
[ "$scenario" != agent-private-task ] || driver_time_bound=3600s
[ "$scenario" != agent-private-code ] || driver_time_bound=4200s
[ "$scenario" != agent-private-conversation ] || driver_time_bound=3900s
[ "$scenario" != agent-native-coding ] || driver_time_bound=6000s
[ "$scenario" != agent-native-editor ] || driver_time_bound=6000s
[ "$scenario" != agent-private-browser ] || driver_time_bound=4200s
[ "$scenario" != agent-cooperative-browser ] || driver_time_bound=4800s
[ "$scenario" != agent-cooperative-browser-discovered ] || driver_time_bound=4800s
[ "$scenario" != agent-cooperative-mail ] || driver_time_bound=4800s
{ [ "$scenario" != agent-cooperative-code ] && [ "$scenario" != agent-cooperative-code-proposal ]; } || driver_time_bound=4800s
[ "$scenario" != agent-reasoning ] || driver_time_bound=4200s
[ "$scenario" != agent-policy-assessment ] || driver_time_bound=3600s
[ "$scenario" != signal-backup ] || driver_time_bound=7200s
[ "$scenario" != signal-backup-fragments ] || driver_time_bound=7200s
[ "$scenario" != signal-mailbox ] || driver_time_bound=7200s
case $scenario in
    transaction-abci)
        set --
        [ -z "$bank_sha256" ] || set -- "$bank_sha256"
        ssh_bounded "$driver_time_bound" /home/vpci/guest-driver.sh "$expected_commit" "$SOURCE_SHA256" \
            "$MPQUIC_SHA256" "$PACKAGE_SHA256" "$scenario" "$@"
        ;;
    weather-decoder-abi)
        if [ "$decoder_mode" != historical-v1 ]; then
            ssh_bounded "$driver_time_bound" /home/vpci/guest-driver.sh "$expected_commit" "$SOURCE_SHA256" \
                "$MPQUIC_SHA256" "$PACKAGE_SHA256" "$scenario" "$decoder_mode"
        else
            ssh_bounded "$driver_time_bound" /home/vpci/guest-driver.sh "$expected_commit" "$SOURCE_SHA256" \
                "$MPQUIC_SHA256" "$PACKAGE_SHA256" "$scenario"
        fi
        ;;
    image-snapshot)
        set --
        [ -z "$image_handoff" ] || set -- "$image_revision" "$image_handoff_sha256" "$image_receipt_sha256"
        ssh_bounded "$driver_time_bound" /home/vpci/guest-driver.sh "$expected_commit" "$SOURCE_SHA256" \
            "$MPQUIC_SHA256" "$PACKAGE_SHA256" "$scenario" "$@"
        ;;
    content-provider)
        if [ "$weather_client_version" = 6 ]; then
            # Own the driver and Android/tunnel children in one bounded process.
            # No shell-selected command or remote endpoint is given to Android.
            WEATHER_ANDROID_CONFIG=$RUN_DIRECTORY/android-owner-input.json
            jq -n --arg core_commit "$expected_commit" --arg weather_commit "$weather_android_commit" \
                --arg weather_root "$weather_android_source" --arg run_directory "$RUN_DIRECTORY" \
                --arg output_directory "$output_directory" --arg source_sha256 "$SOURCE_SHA256" \
                --arg mpquic_sha256 "$MPQUIC_SHA256" --arg package_sha256 "$PACKAGE_SHA256" \
                --arg weather_archive_sha256 "$WEATHER_CLIENT_ARCHIVE_SHA256" \
                --arg weather_manifest_sha256 "$WEATHER_CLIENT_MANIFEST_SHA256" \
                '{schema:6,core_commit:$core_commit,weather_commit:$weather_commit,
                  weather_root:$weather_root,run_directory:$run_directory,output_directory:$output_directory,
                  source_sha256:$source_sha256,mpquic_sha256:$mpquic_sha256,package_sha256:$package_sha256,
                  weather_archive_sha256:$weather_archive_sha256,weather_manifest_sha256:$weather_manifest_sha256}' \
                >"$WEATHER_ANDROID_CONFIG"
            # Waiting on an owned background child lets POSIX sh run its TERM
            # trap immediately instead of deferring it until Python returns.
            python3 -B "$HERE/weather-android-owner.py" run --config "$WEATHER_ANDROID_CONFIG" &
            WEATHER_ANDROID_OWNER_PID=$!
            wait "$WEATHER_ANDROID_OWNER_PID"
            android_owner_status=$?
            WEATHER_ANDROID_OWNER_PID=
            (exit "$android_owner_status")
        elif [ -n "$weather_client_bundle" ]; then
            ssh_bounded "$driver_time_bound" /home/vpci/guest-driver.sh "$expected_commit" "$SOURCE_SHA256" \
                "$MPQUIC_SHA256" "$PACKAGE_SHA256" "$scenario" weather-client "$WEATHER_CLIENT_ARCHIVE_SHA256" "$WEATHER_CLIENT_MANIFEST_SHA256"
        elif [ "${map_traffic:-no}" = yes ]; then
            ssh_bounded "$driver_time_bound" /home/vpci/guest-driver.sh "$expected_commit" "$SOURCE_SHA256" \
                "$MPQUIC_SHA256" "$PACKAGE_SHA256" "$scenario" map-traffic
        elif [ -n "$browser_filter_bundle" ]; then
            ssh_bounded "$driver_time_bound" /home/vpci/guest-driver.sh "$expected_commit" "$SOURCE_SHA256" \
                "$MPQUIC_SHA256" "$PACKAGE_SHA256" "$scenario" "$BROWSER_FILTER_ARCHIVE_SHA256" "$BROWSER_FILTER_MANIFEST_SHA256"
        else
            ssh_bounded "$driver_time_bound" /home/vpci/guest-driver.sh "$expected_commit" "$SOURCE_SHA256" \
                "$MPQUIC_SHA256" "$PACKAGE_SHA256" "$scenario"
        fi
        ;;
    alpha)
        set --
        [ -z "${shared_mail_bundle:-}" ] || set -- shared-mail-bundle "$shared_mail_sha256"
        ssh_bounded "$driver_time_bound" /home/vpci/guest-driver.sh "$expected_commit" "$SOURCE_SHA256" \
            "$MPQUIC_SHA256" "$PACKAGE_SHA256" "$scenario" "$@"
        ;;
    content-custody)
        set --
        [ -z "$mail_update_runtime" ] || set -- "$MAIL_UPDATE_ARCHIVE_SHA256"
        [ -z "$mail_scheduled_app" ] || set -- "$@" "$MAIL_SCHEDULED_APP_SHA256"
        ssh_bounded "$driver_time_bound" /home/vpci/guest-driver.sh "$expected_commit" "$SOURCE_SHA256" \
            "$MPQUIC_SHA256" "$PACKAGE_SHA256" "$scenario" "$@"
        ;;
    content-repair)
        set --
        [ -z "$studio_evidence_sha256" ] || set -- "$studio_evidence_sha256"
        ssh_bounded "$driver_time_bound" /home/vpci/guest-driver.sh "$expected_commit" "$SOURCE_SHA256" \
            "$MPQUIC_SHA256" "$PACKAGE_SHA256" "$scenario" "$@"
        ;;
    cloud-private-upload)
        set --
        [ "$cloud_owner_resume" = no ] || set -- retained-owner
        ssh_bounded "$driver_time_bound" /home/vpci/guest-driver.sh "$expected_commit" "$SOURCE_SHA256" \
            "$MPQUIC_SHA256" "$PACKAGE_SHA256" "$scenario" "$@"
        ;;
    cloud-private-file)
        set --
        [ -z "$shared_storage_apps" ] || set -- shared-storage-apps "$shared_storage_mail_sha256" "$shared_storage_cloud_sha256"
        ssh_bounded "$driver_time_bound" /home/vpci/guest-driver.sh "$expected_commit" "$SOURCE_SHA256" \
            "$MPQUIC_SHA256" "$PACKAGE_SHA256" "$scenario" "$@"
        ;;
    agent-native-coding|agent-native-editor)
        ssh_bounded "$driver_time_bound" /home/vpci/guest-driver.sh "$expected_commit" "$SOURCE_SHA256" \
            "$MPQUIC_SHA256" "$PACKAGE_SHA256" "$scenario" "$NATIVE_RUNTIME_SHA256"
        ;;
    agent-cooperative-code|agent-cooperative-code-proposal)
        ssh_bounded "$driver_time_bound" /home/vpci/guest-driver.sh "$expected_commit" "$SOURCE_SHA256" \
            "$MPQUIC_SHA256" "$PACKAGE_SHA256" "$scenario" "$CODE_ARCHIVE_SHA256" "$CODE_MANIFEST_SHA256"
        ;;
    browser-network)
        ssh_bounded "$driver_time_bound" /home/vpci/guest-driver.sh "$expected_commit" "$SOURCE_SHA256" \
            "$MPQUIC_SHA256" "$PACKAGE_SHA256" "$scenario" "$BROWSER_NATIVE_SHA256"
        ;;
    *)
        ssh_bounded "$driver_time_bound" /home/vpci/guest-driver.sh "$expected_commit" "$SOURCE_SHA256" \
            "$MPQUIC_SHA256" "$PACKAGE_SHA256" "$scenario"
        ;;
esac
GUEST_STATUS=$?
set -e
if { [ "$scenario" = wifi-mesh ] || [ "$scenario" = wifi-link ]; } && [ "$GUEST_STATUS" -eq 194 ]; then
    # Only the Wi-Fi guest stage may request this one exact-kernel reboot.
    old_boot=$(ssh_base cat /proc/sys/kernel/random/boot_id)
    ssh_base sudo -n systemctl reboot >/dev/null 2>&1 || true
    reboot_attempt=0
    while [ "$reboot_attempt" -lt 120 ]; do
        kill -0 "$QEMU_PID" 2>/dev/null || exit 1
        new_boot=$(ssh_base cat /proc/sys/kernel/random/boot_id 2>/dev/null) || new_boot=
        if [ -n "$new_boot" ] && [ "$new_boot" != "$old_boot" ]; then break; fi
        sleep 1
        reboot_attempt=$((reboot_attempt + 1))
    done
    [ "$reboot_attempt" -lt 120 ] || exit 1
    [ "$(ssh_base uname -r)" = 6.12.107+deb13-amd64 ] || exit 1
    set +e
    ssh_base /home/vpci/guest-driver.sh "$expected_commit" "$SOURCE_SHA256" \
        "$MPQUIC_SHA256" "$PACKAGE_SHA256" "$scenario"
    GUEST_STATUS=$?
    set -e
fi
retrieval_bound=600s
[ "$GUEST_STATUS" -eq 0 ] || retrieval_bound=30s
if ! scp_from_bounded "$retrieval_bound" /home/vpci/alpha-output.tar.gz "$RUN_DIRECTORY/alpha-output.tar.gz"; then
    retrieve_incomplete_output || true
    tail -c 131072 "$CONSOLE" >&2
    [ "$GUEST_STATUS" -ne 0 ] || GUEST_STATUS=1
    exit "$GUEST_STATUS"
fi
tar -C "$output_directory" -xzf "$RUN_DIRECTORY/alpha-output.tar.gz"
if [ -n "${image_handoff:-}" ] && [ "$GUEST_STATUS" -eq 0 ]; then
    # Reject overlong private transfers even if the guest return changes after its verification.
    (ulimit -f "$(( (image_handoff_bytes + 511) / 512 ))"
     scp_from_bounded 60s /home/vpci/image-peer-return/snapshot.pgp "$RUN_DIRECTORY/image-peer-restored.pgp")
    [ "$(stat -c %s -- "$RUN_DIRECTORY/image-peer-restored.pgp")" -eq "$image_handoff_bytes" ] || exit 1
    [ "$(sha256sum <"$RUN_DIRECTORY/image-peer-restored.pgp" | cut -d ' ' -f1)" = "$image_handoff_sha256" ] || exit 1
fi
if [ "$decoder_mode" = source-build ] && [ "$GUEST_STATUS" -eq 0 ]; then
    if python3 -B "$HERE/weather-decoder-abi.py" readback-source-payload --source "$decoder_source" \
        --run-directory "$RUN_DIRECTORY" --output "$output_directory.payload" >"$RUN_DIRECTORY/readback-report.json"; then
        install -m 0600 "$RUN_DIRECTORY/readback-report.json" "$output_directory/readback-report.json"
    else
        GUEST_STATUS=1
    fi
fi
if [ "$weather_client_version" = 6 ] && [ "$GUEST_STATUS" -eq 0 ]; then
    python3 -B "$HERE/weather-android-owner.py" join --config "$WEATHER_ANDROID_CONFIG" || GUEST_STATUS=1
fi
if grep -aERq -- '-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY-----' "$output_directory"; then
    printf '%s\n' 'refusing topology output containing private-key material' >&2
    exit 1
fi
copy_vm_console "$CONSOLE"
ssh_bounded 15s sudo -n systemctl poweroff >/dev/null 2>&1 || true
if ! stop_qemu_child normal; then
    [ "$GUEST_STATUS" -ne 0 ] || GUEST_STATUS=1
    exit "$GUEST_STATUS"
fi
printf '%s  %s\n' "$IMAGE_SHA512" "$image_path" | sha512sum --check --strict -
if [ -n "${image_handoff:-}" ] && [ "$GUEST_STATUS" -eq 0 ]; then
    [ "$(readlink -f -- "$image_return")" = "$image_return" ] || exit 1
    [ "$(stat -c '%u:%a:%F' -- "$image_return")" = "$(id -u):700:directory" ] || exit 1
    [ -z "$(find "$image_return" -mindepth 1 -maxdepth 1 -printf x -quit)" ] || exit 1
    (
        returned=$(mktemp -- "$image_return/.snapshot.XXXXXXXX")
        trap 'rm -f -- "$returned"' EXIT
        install -m 0600 -- "$RUN_DIRECTORY/image-peer-restored.pgp" "$returned"
        ln -T -- "$returned" "$image_return/snapshot.pgp"
    )
fi
FINISHED=yes
exit "$GUEST_STATUS"
