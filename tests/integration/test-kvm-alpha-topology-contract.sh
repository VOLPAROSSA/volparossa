#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Cheap static contract for the manually dispatched KVM alpha runner.
# shellcheck disable=SC2016
set -eu

export LC_ALL=C
umask 077
HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
GUEST=$HERE/kvm-alpha-topology.sh
HOST=$HERE/run-alpha-topology-vm.sh
GENERATOR=$HERE/generate-alpha-acceptance-report.sh
WORKFLOW=$HERE/../../.github/workflows/alpha-topology.yml
RECIPROCITY=$HERE/reciprocity-smoke.sh
RECIPROCITY_PY=$HERE/reciprocity-smoke.py

# Pure decisions and preview wiring only: never run a runner network probe here.
# Every canonical single-purpose scenario uses its own gate. Both full-suite
# checks must still run for the default, explicit alpha and unclassified inputs.
python3 -B - "$WORKFLOW" <<'ACCEPTANCE_SCENARIOS'
import json
import re
import sys
from pathlib import Path

workflow = Path(sys.argv[1]).read_text()
events = workflow.split("\non:\n", 1)[1].split("\n\n", 1)[0]
assert re.findall(r"^  (\w+):", events, re.MULTILINE) == ["workflow_dispatch"]
options = re.search(r"        options:\n((?:          - [a-z0-9-]+\n)+)", workflow)[1]
dispatch = re.findall(r"          - ([a-z0-9-]+)", options)
normalize = next(line for line in workflow.splitlines() if line.startswith("  VOLPAROSSA_ALPHA_SCENARIO:"))
aliases = dict(re.findall(r"inputs.scenario == '([^']+)' && '([^']+)'", normalize))
canonical = {aliases.get(option, option) for option in dispatch}
focused = json.loads(workflow.split("      FOCUSED_SCENARIOS: >-\n", 1)[1].split("\n\n", 1)[0])
assert len(focused) == len(set(focused))
assert set(focused) == canonical - {"alpha", "datapath", "image-immich", "browser-native-capacity", "mail-offline-runtime"}
assert "inputs.scenario || 'datapath'" in normalize
assert "uses: ./.github/workflows/image-immich-peer.yml" in workflow
guard = "!contains(fromJSON(env.FOCUSED_SCENARIOS), env.VOLPAROSSA_ALPHA_SCENARIO)"
for name, prefix in (("Validate normative acceptance report before upload", "always() && "),
                     ("Require successful A01-A15 evidence", "")):
    step = workflow.split("      - name: " + name + "\n", 1)[1]
    assert step.splitlines()[0].strip() == "if: ${{ " + prefix + guard + " }}"
ACCEPTANCE_SCENARIOS

python3 -B "$HERE/test-qemu-outer-uplink.py"
python3 -B "$HERE/test-protected-quote-route.py"
python3 -B "$HERE/test-protected-quote-route-wiring.py"

# This pressure fixture requires actual nonshared mounts; PrivateMounts alone
# intentionally keeps systemd's inbound/slave propagation. Other fixtures do not.
grep -F 'jobs_mount_flags=shared' "$HERE/agent-jobs-smoke.sh" >/dev/null
grep -F 'jobs_mount_flags=private' "$HERE/agent-jobs-smoke.sh" >/dev/null
grep -F -- '--property="MountFlags=$jobs_mount_flags"' "$HERE/agent-jobs-smoke.sh" >/dev/null

for script in "$GUEST" "$HOST"; do
    [ -f "$script" ] && [ -x "$script" ] && [ ! -L "$script" ]
    sh -n "$script"
    "$script" --preview | grep -F 'PREVIEW ONLY:' >/dev/null
    "$script" --preview --scenario reciprocity | grep -Fi 'recipro' >/dev/null
    "$script" --preview --scenario reciprocity-private-dns | grep -Fi 'Reciprocity-private-dns' >/dev/null
    "$script" --preview --scenario local-link | grep -Fi 'local-link' >/dev/null
    "$script" --preview --scenario mixed-link | grep -Fi 'mixed-link' >/dev/null
    "$script" --preview --scenario mpquic-growth | grep -Fi 'MPQUIC' >/dev/null
    "$script" --preview --scenario mptcp-growth | grep -Fi 'MPTCP' >/dev/null
    "$script" --preview --scenario mptcp-refill | grep -Fi 'refill' >/dev/null
    "$script" --preview --scenario sharing | grep -Fi 'sharing' >/dev/null
    "$script" --preview --scenario uplink-link | grep -Fi 'uplink-link' >/dev/null
    "$script" --preview --scenario crash-recovery | grep -Fi 'crash-recovery' >/dev/null
    "$script" --preview --scenario content | grep -Fi 'content' >/dev/null
    "$script" --preview --scenario content-message | grep -Fi 'content-message' >/dev/null
    "$script" --preview --scenario content-https | grep -Fi 'content-https' >/dev/null
    "$script" --preview --scenario content-provider | grep -Fi 'content-provider' >/dev/null
    "$script" --preview --scenario private-storage-peer | grep -Fi 'private-storage-peer' >/dev/null
    "$script" --preview --scenario private-storage-replicas | grep -Fi 'private-storage-replicas' >/dev/null
    "$script" --preview --scenario private-storage-handoff | grep -Fi 'private-storage-handoff' >/dev/null
    "$script" --preview --scenario private-storage-fragments | grep -Fi 'private-storage-fragments' >/dev/null
    "$script" --preview --scenario content-replication | grep -Fi 'content-replication' >/dev/null
    "$script" --preview --scenario dns-cache | grep -Fi 'DNS-cache' >/dev/null
    "$script" --preview --scenario agent-artifact-quarantine | grep -Fi 'quarantine' >/dev/null
    "$script" --preview --scenario agent-jobs-ready-queue | grep -Fi 'queue' >/dev/null
    "$script" --preview --scenario agent-jobs-package-queue | grep -Fi 'package' >/dev/null
    "$script" --preview --scenario agent-public-collection | grep -Fi 'collection' >/dev/null
    "$script" --preview --scenario agent-public-network-sources | grep -Ei 'network.sources' >/dev/null
    "$script" --preview --scenario agent-task-graph | grep -Ei 'task.graph' >/dev/null
    "$script" --preview --scenario agent-ready-dag | grep -Ei 'ready.DAG' >/dev/null
    if "$script" --preview --scenario agent-ready-dag --scenario agent-task-graph \
        | grep -Ei 'ready.DAG' >/dev/null; then exit 1; fi
    if "$script" --preview --scenario agent-task-graph --scenario agent-ready-dag \
        | grep -Ei 'explicit public task graph|Agent-task-graph:' >/dev/null; then exit 1; fi
    "$script" --preview --scenario agent-model-planning | grep -Ei 'model.planning' >/dev/null
    "$script" --preview --scenario agent-model-task-graph | grep -Ei 'model.task.graph|model-selected task graph' >/dev/null
    if "$script" --preview --scenario agent-model-task-graph --scenario agent-model-planning \
        | grep -Ei 'model.task.graph|model-selected task graph' >/dev/null; then exit 1; fi
    if "$script" --preview --scenario agent-model-planning --scenario agent-model-task-graph \
        | grep -Ei 'Model-planning:|public model planning plan' >/dev/null; then exit 1; fi
    if "$script" --preview --scenario agent-model-planning --scenario agent-task-graph \
        | grep -Ei 'model.planning' >/dev/null; then exit 1; fi
    if "$script" --preview --scenario agent-task-graph --scenario agent-model-planning \
        | grep -Ei 'explicit public task graph|Agent-task-graph:' >/dev/null; then exit 1; fi
    "$script" --preview --scenario agent-active-recovery | grep -Fi 'active-recovery' >/dev/null
    "$script" --preview --scenario agent-adapter-aggregation | grep -Fi 'agent-adapter-aggregation' >/dev/null
    "$script" --preview --scenario agent-autonomous-aggregation | grep -Fi 'agent-autonomous-aggregation' >/dev/null
    if "$script" --preview --scenario agent-autonomous-aggregation --scenario agent-adapter-aggregation \
        | grep -Fi 'agent-autonomous-aggregation' >/dev/null; then exit 1; fi
    if "$script" --preview --scenario agent-adapter-aggregation --scenario agent-autonomous-aggregation \
        | grep -Fi 'agent-adapter-aggregation' >/dev/null; then exit 1; fi
    if "$script" --preview --scenario agent-adapter-aggregation --scenario agent-active-recovery \
        | grep -Fi 'agent-adapter-aggregation' >/dev/null; then exit 1; fi
    if "$script" --preview --scenario agent-active-recovery --scenario agent-adapter-aggregation \
        | grep -Fi 'active-recovery' >/dev/null; then exit 1; fi
    if "$script" --preview --scenario agent-active-recovery --scenario agent-successor-serving \
        | grep -Fi 'active-recovery' >/dev/null; then exit 1; fi
    if "$script" --preview --scenario agent-successor-serving --scenario agent-active-recovery \
        | grep -Fi 'successor-serving' >/dev/null; then exit 1; fi
    if "$script" --preview --scenario agent-active-recovery --scenario agent-policy-assessment \
        | grep -Fi 'active-recovery' >/dev/null; then exit 1; fi
    "$script" --preview --scenario agent-successor-serving | grep -Fi 'successor-serving' >/dev/null
    if "$script" --preview --scenario agent-successor-serving --scenario agent-public-collection \
        | grep -Fi 'successor-serving' >/dev/null; then exit 1; fi
    if "$script" --preview --scenario agent-model-planning --scenario agent-successor-serving \
        | grep -Ei 'model.planning' >/dev/null; then exit 1; fi
    if "$script" --preview --scenario agent-successor-serving --scenario agent-model-planning \
        | grep -Fi 'successor-serving' >/dev/null; then exit 1; fi
    if "$script" --preview --scenario agent-task-graph --scenario agent-public-collection \
        | grep -Ei 'task.graph' >/dev/null; then exit 1; fi
    if "$script" --preview --scenario agent-public-network-sources --scenario agent-public-collection \
        | grep -Ei 'network.sources' >/dev/null; then exit 1; fi
    set +e
    "$script" --preview --scenario unsupported >/dev/null 2>&1
    invalid_scenario_status=$?
    set -e
    [ "$invalid_scenario_status" -eq 64 ]
    set +e
    "$script" --execute >/dev/null 2>&1
    invalid_status=$?
    set -e
    [ "$invalid_status" -eq 64 ]
done
[ -f "$GENERATOR" ] && [ -x "$GENERATOR" ] && [ ! -L "$GENERATOR" ]
sh -n "$GENERATOR"

# Public reasoning is a separate one-worker guest proof, never routed through
# the older multi-peer or private-input scenario and never a semantic PASS.
"$HOST" --preview --scenario agent-reasoning | grep -F 'Agent-reasoning:' >/dev/null
"$HOST" --preview --scenario agent-reasoning | grep -F 'Guest resources: 4 vCPUs, 8192 MiB RAM;' >/dev/null
if "$HOST" --preview --scenario agent-reasoning --scenario agent-private-task \
    | grep -F 'Agent-reasoning:' >/dev/null; then exit 1; fi
if "$HOST" --preview --scenario agent-private-task --scenario agent-reasoning \
    | grep -F 'Private-task:' >/dev/null; then exit 1; fi
sh -n "$HERE/agent-reasoning-smoke.sh"
sh "$HERE/agent-reasoning-smoke.sh" --preview | grep -F 'PREVIEW ONLY:' >/dev/null
grep -F 'exec sh tests/integration/agent-reasoning-smoke.sh --execute --yes --expected-commit "$expected_commit"' "$HOST" >/dev/null
grep -F '[ "$scenario" != agent-reasoning ] || driver_time_bound=4200s' "$HOST" >/dev/null
grep -F "if: always() && env.VOLPAROSSA_ALPHA_SCENARIO == 'agent-reasoning'" "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/agent-reasoning-smoke.py report "$report" "$GITHUB_SHA"' "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/agent-reasoning-smoke.py self-test' "$WORKFLOW" >/dev/null
python3 -B "$HERE/agent-reasoning-smoke.py" self-test

# The private-input proof is standalone: no overlay roles, native MPQUIC or
# public broker is started merely to exercise one owner-local model worker.
"$HOST" --preview --scenario agent-private-task | grep -Fi 'Private-task:' >/dev/null
"$HOST" --preview --scenario agent-private-task | grep -F 'Guest resources: 4 vCPUs, 4096 MiB RAM;' >/dev/null
if "$HOST" --preview --scenario agent-private-task --scenario agent-model-planning \
    | grep -Fi 'Private-task:' >/dev/null; then exit 1; fi
if "$HOST" --preview --scenario agent-model-planning --scenario agent-private-task \
    | grep -Ei 'Model-planning:' >/dev/null; then exit 1; fi
sh -n "$HERE/agent-private-task-smoke.sh"
sh "$HERE/agent-private-task-smoke.sh" --preview | grep -F 'PREVIEW ONLY:' >/dev/null
grep -F 'exec sh tests/integration/agent-private-task-smoke.sh --execute --yes --expected-commit "$expected_commit"' "$HOST" >/dev/null
grep -F '[ "$scenario" != agent-private-task ] || driver_time_bound=3600s' "$HOST" >/dev/null
grep -F "if: always() && env.VOLPAROSSA_ALPHA_SCENARIO == 'agent-private-task'" "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/agent-private-task-smoke.py report "$report" "$GITHUB_SHA"' "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/agent-private-task-smoke.py self-test' "$WORKFLOW" >/dev/null
python3 -B - "$HOST" <<'PYTHON_PRIVATE_EXPORT'
from pathlib import Path
import json
import sys
import tempfile

text = Path(sys.argv[1]).read_text()
driver = text.split("<<'GUEST_DRIVER_SCRIPT'\n", 1)[1].split('\nGUEST_DRIVER_SCRIPT', 1)[0]
private = driver.index('if [ "$scenario" = agent-private-task ]; then')
assert private < driver.index('printf \'%s  volparossa-mpquic\\n\'')
code = text.split("<<'GUEST_DIAGNOSTICS_PYTHON'\n", 1)[1].split('\nGUEST_DIAGNOSTICS_PYTHON', 1)[0]
module = dict(__name__='private_fixture_contract')
exec(compile(code, 'private_fixture_diagnostics', 'exec'), module)
with tempfile.TemporaryDirectory(prefix='volparossa-private-export-') as directory:
    base = Path(directory)
    home = base / 'home'; published = home / 'alpha-output'
    published.mkdir(parents=True)
    safe = ('agent-private-task-smoke.json', 'agent-private-task-snapshot.json',
            'agent-private-task-answer.json', 'agent-private-task-owner_controls.json',
            'agent-private-task-stdout_boundary.json', 'agent-private-task-provision.log',
            'agent-private-task-result_boundary.json', 'agent-private-task-private_service.json')
    unsafe = ('agent-private-task-input.json', 'agent-private-task-report.json',
              'agent-private-task-arbitrary.json', 'agent-private-task-private.stderr',
              'agent-private-task-request.json')
    for name in safe + unsafe:
        (published / name).write_text('{}')
    archive = module['collect'](home, base / 'opt', 'a' * 40, 'agent-private-task', 1,
                                cgroups=base / 'cgroups', proc=base / 'proc')
    captured = json.loads((archive.parent / 'vm-incomplete.json').read_text())
    names = {entry['file'] for entry in captured['diagnostics']['files']}
    assert {f'published/{name}' for name in safe} <= names
    assert not {f'published/{name}' for name in unsafe} & names
    assert captured['success'] is False and captured['cleanup']['verified'] is False
PYTHON_PRIVATE_EXPORT

# The Code client reuses the same single model provision, but keeps its later
# completion boundary and sanitized answer facts separate from first-byte proof.
"$HOST" --preview --scenario agent-private-code | grep -F 'Private-code:' >/dev/null
sh "$HERE/agent-private-task-smoke.sh" --preview --code | grep -F 'no second model download' >/dev/null
if sh "$HERE/agent-private-task-smoke.sh" --preview --code --browser >/dev/null 2>&1; then exit 1; fi
grep -F 'exec sh tests/integration/agent-private-task-smoke.sh --execute --yes --expected-commit "$expected_commit" --code' "$HOST" >/dev/null
grep -F "if: always() && env.VOLPAROSSA_ALPHA_SCENARIO == 'agent-private-code'" "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/agent-private-task-smoke.py report-code "$report" "$GITHUB_SHA"' "$WORKFLOW" >/dev/null
python3 -B "$HERE/agent-private-task-code.py" self-test
python3 -B - "$HOST" <<'PYTHON_CODE_EXPORT'
from pathlib import Path
import json
import sys
import tempfile

text = Path(sys.argv[1]).read_text()
driver = text.split("<<'GUEST_DRIVER_SCRIPT'\n", 1)[1].split('\nGUEST_DRIVER_SCRIPT', 1)[0]
assert driver.index('if [ "$scenario" = agent-private-code ]; then') < driver.index('printf \'%s  volparossa-mpquic\\n\'')
code = text.split("<<'GUEST_DIAGNOSTICS_PYTHON'\n", 1)[1].split('\nGUEST_DIAGNOSTICS_PYTHON', 1)[0]
module = dict(__name__='code_fixture_contract')
exec(compile(code, 'code_fixture_diagnostics', 'exec'), module)
with tempfile.TemporaryDirectory(prefix='volparossa-code-export-') as directory:
    base = Path(directory)
    home = base / 'home'
    published = home / 'alpha-output'
    published.mkdir(parents=True)
    safe = ('agent-private-code-smoke.json', 'agent-private-code-provision.json',
            'agent-private-code-client.json', 'agent-private-code-answer.json',
            'agent-private-task-provision.json', 'agent-private-task-provision.log',
            'agent-private-task-isolation.json', 'agent-private-task-snapshot.json',
            'agent-private-task-owner_controls.json', 'agent-private-task-result_boundary.json',
            'agent-private-task-private_service.json')
    unsafe = ('agent-private-code-input.json', 'agent-private-code-runner.log',
              'agent-private-code-raw-answer.json', 'agent-private-task-answer.json',
              'agent-private-task-input.json', 'agent-private-task-report.json')
    for name in safe + unsafe:
        (published / name).write_text('{}')
    archive = module['collect'](home, base / 'opt', 'a' * 40, 'agent-private-code', 1,
                                cgroups=base / 'cgroups', proc=base / 'proc')
    captured = json.loads((archive.parent / 'vm-incomplete.json').read_text())
    names = {entry['file'] for entry in captured['diagnostics']['files']}
    assert {f'published/{name}' for name in safe} <= names
    assert not {f'published/{name}' for name in unsafe} & names
    assert captured['success'] is False and captured['cleanup']['verified'] is False
PYTHON_CODE_EXPORT

# The browser scenario is separate from the original first-byte v2 proof. It keeps
# model/control/cleanup checks and exports only exact sanitized panel provenance.
"$HOST" --preview --scenario agent-private-browser | grep -F 'Private-browser:' >/dev/null
sh "$HERE/agent-private-task-smoke.sh" --preview --browser | grep -F 'no system Firefox installation' >/dev/null
grep -F 'exec sh tests/integration/agent-private-task-smoke.sh --execute --yes --expected-commit "$expected_commit" --browser' "$HOST" >/dev/null
grep -F "if: always() && env.VOLPAROSSA_ALPHA_SCENARIO == 'agent-private-browser'" "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/agent-private-task-smoke.py report-browser "$report" "$GITHUB_SHA"' "$WORKFLOW" >/dev/null
python3 -B "$HERE/agent-private-task-browser.py" self-test
python3 -B - "$HOST" <<'PYTHON_PRIVATE_BROWSER_EXPORT'
from pathlib import Path
import json
import sys
import tempfile

text = Path(sys.argv[1]).read_text()
driver = text.split("<<'GUEST_DRIVER_SCRIPT'\n", 1)[1].split('\nGUEST_DRIVER_SCRIPT', 1)[0]
assert driver.index('if [ "$scenario" = agent-private-browser ]; then') < driver.index('printf \'%s  volparossa-mpquic\\n\'')
code = text.split("<<'GUEST_DIAGNOSTICS_PYTHON'\n", 1)[1].split('\nGUEST_DIAGNOSTICS_PYTHON', 1)[0]
module = dict(__name__='private_browser_fixture_contract')
exec(compile(code, 'private_browser_fixture_diagnostics', 'exec'), module)
with tempfile.TemporaryDirectory(prefix='volparossa-private-browser-export-') as directory:
    base = Path(directory)
    home = base / 'home'; published = home / 'alpha-output'
    published.mkdir(parents=True)
    safe = ('agent-private-browser-smoke.json', 'agent-private-browser-panel.json',
            'agent-private-browser-preflight.json', 'agent-private-browser-startup-only.log',
            'agent-private-browser-provision.json', 'agent-private-task-provision.json',
            'agent-private-task-isolation.json', 'agent-private-task-snapshot.json',
            'agent-private-task-owner_controls.json', 'agent-private-task-provision.log',
            'agent-private-task-result_boundary.json', 'agent-private-task-private_service.json')
    unsafe = ('agent-private-task-answer.json', 'agent-private-browser-answer.json',
              'agent-private-browser-input.json', 'agent-private-browser-firefox.log',
              'agent-private-browser-profile.json', 'agent-private-browser-arbitrary.json')
    for name in safe + unsafe:
        (published / name).write_text('{}')
    archive = module['collect'](home, base / 'opt', 'a' * 40, 'agent-private-browser', 1,
                                cgroups=base / 'cgroups', proc=base / 'proc')
    captured = json.loads((archive.parent / 'vm-incomplete.json').read_text())
    names = {entry['file'] for entry in captured['diagnostics']['files']}
    assert {f'published/{name}' for name in safe} <= names
    assert not {f'published/{name}' for name in unsafe} & names
print('Private-browser exact source/runtime and privacy export contract PASS; no browser/model executed')
PYTHON_PRIVATE_BROWSER_EXPORT

[ -f "$WORKFLOW" ] && [ ! -L "$WORKFLOW" ]
grep -F "if: always() && env.VOLPAROSSA_ALPHA_SCENARIO == 'private-storage-peer'" "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/private-storage-peer-smoke.py report "$report" "$GITHUB_SHA"' "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/test-private-storage-peer-smoke.py' "$WORKFLOW" >/dev/null
grep -F "if: always() && env.VOLPAROSSA_ALPHA_SCENARIO == 'private-storage-replicas'" "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/private-storage-replicas-smoke.py report "$report" "$GITHUB_SHA"' "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/test-private-storage-replicas-smoke.py' "$WORKFLOW" >/dev/null
grep -F "if: always() && env.VOLPAROSSA_ALPHA_SCENARIO == 'private-storage-handoff'" "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/private-storage-handoff-smoke.py report "$report" "$GITHUB_SHA"' "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/test-private-storage-handoff-smoke.py' "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/test-private-storage-handoff-wiring.py' "$WORKFLOW" >/dev/null
grep -F "if: always() && env.VOLPAROSSA_ALPHA_SCENARIO == 'private-storage-fragments'" "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/private-storage-fragments-smoke.py report "$report" "$GITHUB_SHA"' "$WORKFLOW" >/dev/null
grep -F 'agent-public-collection) scenario=agent-jobs; agent_public_collection=yes; wifi_link=no; uplink_link=no ;;' "$GUEST" >/dev/null
grep -F '. "$source_directory/tests/integration/agent-public-collection-smoke.sh"' "$GUEST" >/dev/null
grep -F 'agent-public-collection-smoke.py agent-public-document-smoke.py agent-document-synthesis.py' "$GUEST" >/dev/null
grep -F '[ "$scenario" != agent-public-collection ] || driver_time_bound=3600s' "$HOST" >/dev/null
grep -F 'root.glob("agent-public-collection-*")' "$HOST" >/dev/null
grep -F "if: always() && env.VOLPAROSSA_ALPHA_SCENARIO == 'agent-public-collection'" "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/agent-public-collection-smoke.py report "$report" "$GITHUB_SHA"' "$WORKFLOW" >/dev/null
grep -F 'agent-public-network-sources) scenario=agent-jobs; agent_public_collection=yes; agent_public_network_sources=yes; wifi_link=no; uplink_link=no ;;' "$GUEST" >/dev/null
grep -F '[ "$scenario" != agent-public-network-sources ] || driver_time_bound=3600s' "$HOST" >/dev/null
grep -F 'if scenario in ("agent-public-collection", "agent-public-network-sources"):' "$HOST" >/dev/null
grep -F "if: always() && env.VOLPAROSSA_ALPHA_SCENARIO == 'agent-public-network-sources'" "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/agent-public-collection-smoke.py report "$report" "$GITHUB_SHA" --network' "$WORKFLOW" >/dev/null
grep -F 'command -v openssl >/dev/null 2>&1 || exit 69' "$GUEST" >/dev/null
grep -F 'install -o root -g root -m 0555 "$source_directory/tests/integration/agent-train-loop-catalog.py" "$WORK/bin/agent-train-loop-catalog.py"' "$GUEST" >/dev/null
grep -F 'agent-task-graph) scenario=agent-jobs; agent_task_graph=yes; wifi_link=no; uplink_link=no ;;' "$GUEST" >/dev/null
grep -F '. "$source_directory/tests/integration/agent-task-graph-smoke.sh"' "$GUEST" >/dev/null
grep -F 'agent-task-graph-smoke.py agent-public-document-smoke.py agent-document-synthesis.py agent-public-collection-smoke.py' "$GUEST" >/dev/null
grep -F '[ "$scenario" != agent-task-graph ] || driver_time_bound=3600s' "$HOST" >/dev/null
grep -F 'root.glob("agent-task-graph-*")' "$HOST" >/dev/null
grep -F 'file_count_limit = 128 if scenario in ("agent-task-graph", "agent-ready-dag", "agent-model-planning", "agent-model-task-graph", "agent-successor-serving", "agent-active-recovery", "agent-adapter-aggregation", "agent-autonomous-aggregation", "agent-policy-assessment") else FILE_COUNT_LIMIT' "$HOST" >/dev/null
grep -F "if: always() && env.VOLPAROSSA_ALPHA_SCENARIO == 'agent-task-graph'" "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/agent-task-graph-smoke.py report "$report" "$GITHUB_SHA"' "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/agent-task-graph-smoke.py self-test' "$WORKFLOW" >/dev/null
grep -F 'agent_task_graph_run' "$HERE/agent-jobs-smoke.sh" >/dev/null
grep -F 'agent_task_graph_finalize_report "$jobs_status"' "$HERE/agent-jobs-smoke.sh" >/dev/null
grep -F 'agent-ready-dag) scenario=agent-jobs; agent_ready_dag=yes; wifi_link=no; uplink_link=no ;;' "$GUEST" >/dev/null
grep -F '. "$source_directory/tests/integration/agent-ready-dag-smoke.sh"' "$GUEST" >/dev/null
grep -F 'agent-ready-dag-smoke.py agent-jobs-ready-queue-smoke.py agent-jobs-follow-smoke.py' "$GUEST" >/dev/null
grep -F '[ "$scenario" != agent-ready-dag ] || driver_time_bound=3600s' "$HOST" >/dev/null
grep -F 'root.glob("agent-ready-dag-*")' "$HOST" >/dev/null
grep -F "if: always() && env.VOLPAROSSA_ALPHA_SCENARIO == 'agent-ready-dag'" "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/agent-ready-dag-smoke.py report "$report" "$GITHUB_SHA"' "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/agent-ready-dag-smoke.py self-test' "$WORKFLOW" >/dev/null
grep -F 'agent_ready_dag_run' "$HERE/agent-jobs-smoke.sh" >/dev/null
grep -F 'agent_ready_dag_finalize_report "$jobs_status"' "$HERE/agent-jobs-smoke.sh" >/dev/null
grep -F 'agent-ready-dag-smoke.py" cleanup-worker "$WORK"' "$HERE/agent-jobs-smoke.sh" >/dev/null
grep -F 'agent-model-planning) scenario=agent-jobs; agent_model_planning=yes; wifi_link=no; uplink_link=no ;;' "$GUEST" >/dev/null
grep -F '. "$source_directory/tests/integration/agent-model-planning-smoke.sh"' "$GUEST" >/dev/null
grep -F 'agent-model-planning-smoke.py agent-task-graph-smoke.py agent-public-document-smoke.py agent-document-synthesis.py agent-public-collection-smoke.py' "$GUEST" >/dev/null
grep -F '[ "$scenario" != agent-model-planning ] || driver_time_bound=3600s' "$HOST" >/dev/null
grep -F 'root.glob("agent-model-planning-*")' "$HOST" >/dev/null
grep -F "if: always() && env.VOLPAROSSA_ALPHA_SCENARIO == 'agent-model-planning'" "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/agent-model-planning-smoke.py report "$report" "$GITHUB_SHA"' "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/agent-model-planning-smoke.py self-test' "$WORKFLOW" >/dev/null
grep -F 'agent_model_planning_run' "$HERE/agent-jobs-smoke.sh" >/dev/null
grep -F 'agent_model_planning_finalize_report "$jobs_status"' "$HERE/agent-jobs-smoke.sh" >/dev/null
grep -F 'agent-model-task-graph) scenario=agent-jobs; agent_model_planning=yes; agent_model_task_graph=yes; wifi_link=no; uplink_link=no ;;' "$GUEST" >/dev/null
grep -F '[ "$scenario" != agent-model-task-graph ] || driver_time_bound=3600s' "$HOST" >/dev/null
for model_scenario in agent-ready-dag agent-model-planning agent-model-task-graph agent-policy-assessment; do
    "$HOST" --preview --scenario "$model_scenario" | grep -F 'Guest resources: 4 vCPUs, 6144 MiB RAM;' >/dev/null
done
"$HOST" --preview --scenario alpha | grep -F 'Guest resources: 4 vCPUs, 4096 MiB RAM;' >/dev/null
"$HOST" --preview --scenario agent-model-task-graph --scenario agent-task-graph \
    | grep -F 'Guest resources: 4 vCPUs, 4096 MiB RAM;' >/dev/null
grep -F -- '-machine q35,accel=kvm -cpu host -smp 4 -m "$guest_memory_mib"' "$HOST" >/dev/null
grep -F 'runner_available_kib=$(awk' "$HOST" >/dev/null
grep -F 'root.glob("agent-model-task-graph-*")' "$HOST" >/dev/null
grep -F "if: always() && env.VOLPAROSSA_ALPHA_SCENARIO == 'agent-model-task-graph'" "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/agent-model-planning-smoke.py --task-graph report "$report" "$GITHUB_SHA"' "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/agent-model-planning-smoke.py --task-graph self-test' "$WORKFLOW" >/dev/null
python3 -B - "$HERE" <<'PYTHON_MODEL_PROFILE'
from pathlib import Path
import shlex
import sys

root = Path(sys.argv[1])
for name, expected_resumes in (("agent-model-planning", 2), ("agent-ready-dag", 1)):
    script = (root / f"{name}-smoke.sh").read_text().replace("\\\n", " ")
    command = name.replace("-", "_") + "_cli compute peer document "
    commands = [shlex.split(line.strip()) for line in script.splitlines() if line.strip().startswith(command)]
    fresh = [args for args in commands if "--resume" not in args]
    resumed = [args for args in commands if "--resume" in args]
    assert len(fresh) == 1 and len(resumed) == expected_resumes, name
    assert fresh[0][fresh[0].index("--model-profile") + 1] == "smollm2-360m-v1", name
    assert all("--model-profile" not in args for args in resumed), name
jobs = (root / "agent-jobs-smoke.sh").read_text()
profile_gate = 'if [ "${agent_model_planning:-no}" = yes ] || [ "${agent_ready_dag:-no}" = yes ] || [ "${agent_policy_assessment:-no}" = yes ] || [ "${agent_cooperative_browser_discovered:-no}" = yes ]; then'
assert jobs.count(profile_gate) == 2
decoder_gate = 'if [ "${agent_model_task_graph:-no}" = yes ] || [ "${agent_policy_assessment:-no}" = yes ]; then'
assert jobs.count(decoder_gate) == 1
assert decoder_gate + '\n        set -- "$@" --task-graph-decoder\n    fi' in jobs
assert ('if [ "${agent_policy_assessment:-no}" = yes ]; then\n'
        '        # Explicit owner opt-in; no other fixture advertises structured principle inference.\n'
        '        set -- "$@" --principle-inference-v4\n    fi') in jobs
assert jobs.count('--principle-inference-v4') == 1
guest = (root / "kvm-alpha-topology.sh").read_text()
assert guest.count('if [ "$agent_model_planning" = yes ] || [ "$agent_ready_dag" = yes ] || [ "$agent_policy_assessment" = yes ] || [ "$agent_cooperative_browser_discovered" = yes ]; then') == 2
assert guest.count('if [ "$agent_model_task_graph" = yes ] || [ "$agent_policy_assessment" = yes ]; then') == 2
dag = (root / "agent-ready-dag-smoke.sh").read_text()
assert dag.count('"$dag_script" collect-failure "$WORK"') == 2
for phase, failure in (("pause", "READY_DAG_INITIAL_WORKERS_NOT_OBSERVED"),
                       ("observe-ready", "READY_DAG_C_DID_NOT_FINISH_BEFORE_B")):
    expected = ('"$dag_script" collect-failure "$WORK" ' + phase + ' \\\n'
                '                2>"$WORK/agent-ready-dag-failure-files.err" || true\n'
                '            fail ' + failure)
    assert expected in dag, "failure diagnostic must precede unchanged failure: " + phase
PYTHON_MODEL_PROFILE
grep -F 'agent-successor-serving) scenario=agent-jobs; agent_successor_serving=yes; wifi_link=no; uplink_link=no ;;' "$GUEST" >/dev/null
grep -F '. "$source_directory/tests/integration/agent-successor-serving-smoke.sh"' "$GUEST" >/dev/null
grep -F 'agent-successor-serving-smoke.py agent-public-document-smoke.py agent-document-synthesis.py agent-public-collection-smoke.py' "$GUEST" >/dev/null
grep -F '[ "$scenario" != agent-successor-serving ] || driver_time_bound=3600s' "$HOST" >/dev/null
grep -F 'root.glob("agent-successor-serving-*")' "$HOST" >/dev/null
grep -F "if: always() && env.VOLPAROSSA_ALPHA_SCENARIO == 'agent-successor-serving'" "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/agent-successor-serving-smoke.py report "$report" "$GITHUB_SHA"' "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/agent-successor-serving-smoke.py self-test' "$WORKFLOW" >/dev/null
grep -F 'agent_successor_serving_run' "$HERE/agent-jobs-smoke.sh" >/dev/null
grep -F 'agent_successor_serving_finalize_report "$jobs_status"' "$HERE/agent-jobs-smoke.sh" >/dev/null
grep -F 'agent-active-recovery) scenario=agent-jobs; agent_active_recovery=yes; wifi_link=no; uplink_link=no ;;' "$GUEST" >/dev/null
grep -F '. "$source_directory/tests/integration/agent-active-recovery-smoke.sh"' "$GUEST" >/dev/null
grep -F 'install -o root -g root -m 0555 "$source_directory/tests/integration/agent-active-recovery-smoke.py" "$WORK/bin/agent-active-recovery-smoke.py"' "$GUEST" >/dev/null
grep -F '[ "$scenario" != agent-active-recovery ] || driver_time_bound=3600s' "$HOST" >/dev/null
grep -F 'root.glob("agent-active-recovery-*")' "$HOST" >/dev/null
grep -F "if: always() && env.VOLPAROSSA_ALPHA_SCENARIO == 'agent-active-recovery'" "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/agent-active-recovery-smoke.py report "$report" "$GITHUB_SHA"' "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/agent-active-recovery-smoke.py self-test' "$WORKFLOW" >/dev/null
grep -F 'agent_active_recovery_run' "$HERE/agent-jobs-smoke.sh" >/dev/null
grep -F 'agent_active_recovery_finalize_report "$jobs_status"' "$HERE/agent-jobs-smoke.sh" >/dev/null
"$HOST" --preview --scenario agent-active-recovery | grep -F 'Guest resources: 4 vCPUs, 4096 MiB RAM;' >/dev/null
python3 -B - "$HERE" <<'PYTHON_ACTIVE_RECOVERY'
from pathlib import Path
import sys

root = Path(sys.argv[1])
guest = (root / "kvm-alpha-topology.sh").read_text()
host = (root / "run-alpha-topology-vm.sh").read_text()
workflow = (root / "../../.github/workflows/alpha-topology.yml").resolve().read_text()
assert guest.count("agent_active_recovery=no") == 2
assert 'if { [ "$agent_successor_serving" = yes ] || [ "$agent_active_recovery" = yes ] || [ "$agent_adapter_aggregation" = yes ] || [ "$agent_autonomous_aggregation" = yes ]; } && [ "$node" = relay4 ]; then' in guest
assert 'if [ "$agent_active_recovery" = yes ] && [ "$node" = relay5 ]; then' in guest
assert '''if [ "$agent_active_recovery" = yes ]; then
    grep -Fx 'client: true' "$WORK/roles-relay5.txt" >/dev/null || fail RELAY5_CLIENT_ROLE_INVALID
else
    grep -Fx 'client: false' "$WORK/roles-relay5.txt" >/dev/null || fail RELAY5_CLIENT_ROLE_INVALID
fi''' in guest
fixture = (root / "agent-active-recovery-smoke.sh").read_text()
assert '--cache "$recovery_source/catalog-$recovery_catalog_revision-cache"' in fixture
assert '--min-revision "$recovery_cache_revision"' in fixture
assert '[ "$recovery_cache_node" = relay5 ] || fail RECOVERY_LEARNER_CACHE_RELOCATION_FORBIDDEN' in fixture
assert 'nsenter --target "$recovery_node_pid" --mount --net' in fixture
for phase in ('relay4 p', 'relay4 adoption', 'relay4 continued', 'client job-p', 'client job-q', 'client job-restored'):
    assert 'agent_active_recovery_network_start ' + phase in fixture
assert 'agent_active_recovery_python await "$WORK" armed "$jobs_batch_pid"' in fixture
assert '[ "$agent_train_loop" = yes ] || [ "$agent_active_recovery" = yes ] || [ "$agent_adapter_aggregation" = yes ] || [ "$agent_autonomous_aggregation" = yes ]; then\n    content_replication_extend_network' in guest
assert '[ "$agent_train_loop" = yes ] || [ "$agent_active_recovery" = yes ] || [ "$agent_adapter_aggregation" = yes ] || [ "$agent_autonomous_aggregation" = yes ]; then\n        content_replication_configure_node' in guest
assert '''if [ "$agent_active_recovery" = yes ] || [ "$agent_adapter_aggregation" = yes ] || [ "$agent_autonomous_aggregation" = yes ]; then
    # Existing disposable R4 client legs and R5 generic-control-only links.
    # shellcheck source=tests/integration/content-replication-smoke.sh
    . "$source_directory/tests/integration/content-replication-smoke.sh"''' in guest
assert '"--property=InaccessiblePaths=$WORK/state-client $WORK/state-relay3 $WORK/state-relay5"' in guest
jobs = (root / "agent-jobs-smoke.sh").read_text()
setup = jobs[jobs.index('agent_jobs_setup() {'):jobs.index('agent_jobs_run() {')]
assert setup.index('if [ "${agent_active_recovery:-no}" = yes ] || [ "${agent_adapter_aggregation:-no}" = yes ] || [ "${agent_autonomous_aggregation:-no}" = yes ]; then') < setup.index('content_provider_control_underlay')
for line in guest.splitlines():
    if line.startswith('if [ "$agent_model_planning" = yes ]') or line.startswith('if [ "$agent_model_task_graph" = yes ]'):
        assert "agent_active_recovery" not in line, "135M recovery must not stage 360M/decoder"
for line in workflow.splitlines():
    if 'test "$VOLPAROSSA_ALPHA_SCENARIO" = agent-successor-serving' in line:
        assert 'test "$VOLPAROSSA_ALPHA_SCENARIO" = agent-active-recovery' in line
for line in host.splitlines():
    if "|agent-successor-serving|" in line:
        assert "|agent-successor-serving|agent-active-recovery|" in line
PYTHON_ACTIVE_RECOVERY

# The new aggregation scenario reuses only existing replication topology and
# public model provisioning; it neither enables the recovery scenario nor adds
# R5 client legs. Its own fixture supplies the real training and evidence.
grep -F 'agent-adapter-aggregation) scenario=agent-jobs; agent_adapter_aggregation=yes; wifi_link=no; uplink_link=no ;;' "$GUEST" >/dev/null
grep -F '. "$source_directory/tests/integration/agent-adapter-aggregation-smoke.sh"' "$GUEST" >/dev/null
grep -F 'install -o root -g root -m 0555 "$source_directory/tests/integration/agent-adapter-aggregation-smoke.py" "$WORK/bin/agent-adapter-aggregation-smoke.py"' "$GUEST" >/dev/null
grep -F '[ "$scenario" != agent-adapter-aggregation ] || driver_time_bound=3600s' "$HOST" >/dev/null
grep -F 'root.glob("agent-adapter-aggregation-*")' "$HOST" >/dev/null
grep -F "if: always() && env.VOLPAROSSA_ALPHA_SCENARIO == 'agent-adapter-aggregation'" "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/agent-adapter-aggregation-smoke.py report "$report" "$GITHUB_SHA"' "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/agent-adapter-aggregation-smoke.py self-test' "$WORKFLOW" >/dev/null
grep -F 'agent_adapter_aggregation_run' "$HERE/agent-jobs-smoke.sh" >/dev/null
grep -F 'agent_adapter_aggregation_finalize_report "$jobs_status"' "$HERE/agent-jobs-smoke.sh" >/dev/null
"$HOST" --preview --scenario agent-adapter-aggregation | grep -F 'Guest resources: 4 vCPUs, 4096 MiB RAM;' >/dev/null
python3 -B - "$HERE" <<'PYTHON_ADAPTER_AGGREGATION'
from pathlib import Path
import sys

root = Path(sys.argv[1])
guest = (root / "kvm-alpha-topology.sh").read_text()
jobs = (root / "agent-jobs-smoke.sh").read_text()
workflow = (root / "../../.github/workflows/alpha-topology.yml").resolve().read_text()
assert guest.count("agent_adapter_aggregation=no") == 2
assert '''[ "$agent_active_recovery" = yes ] || [ "$agent_adapter_aggregation" = yes ] || [ "$agent_autonomous_aggregation" = yes ]; then
    install -o root -g root -m 0555 "$source_directory/tests/integration/agent-active-recovery-smoke.py"''' in guest
for node, others in (("relay3", "relay4 $WORK/state-relay5"),
                     ("relay4", "relay3 $WORK/state-relay5"),
                     ("relay5", "relay3 $WORK/state-relay4")):
    assert node + ') set -- "--property=InaccessiblePaths=$WORK/state-client $WORK/state-' + others + '" ;;' in guest
for line in guest.splitlines():
    if line.startswith('if [ "$agent_model_planning" = yes ]') or line.startswith('if [ "$agent_model_task_graph" = yes ]'):
        assert "agent_adapter_aggregation" not in line
stop = jobs[jobs.index('agent_jobs_stop() {'):jobs.index('agent_jobs_cleanup() {')]
assert stop.index('agent_jobs_stop_unit "$jobs_stop_unit"') < stop.index('agent_adapter_aggregation_python cleanup-workers "$WORK"')
assert '[ "${agent_active_recovery:-no}" = yes ] || return 1' in jobs
for line in workflow.splitlines():
    if 'test "$VOLPAROSSA_ALPHA_SCENARIO" = agent-active-recovery' in line:
        assert 'test "$VOLPAROSSA_ALPHA_SCENARIO" = agent-adapter-aggregation' in line
PYTHON_ADAPTER_AGGREGATION
grep -F 'agent-autonomous-aggregation) scenario=agent-jobs; agent_autonomous_aggregation=yes; wifi_link=no; uplink_link=no ;;' "$GUEST" >/dev/null
grep -F '. "$source_directory/tests/integration/agent-autonomous-aggregation-smoke.sh"' "$GUEST" >/dev/null
grep -F 'install -o root -g root -m 0555 "$source_directory/tests/integration/agent-autonomous-aggregation-smoke.py" "$WORK/bin/agent-autonomous-aggregation-smoke.py"' "$GUEST" >/dev/null
grep -F '[ "$scenario" != agent-autonomous-aggregation ] || driver_time_bound=7200s' "$HOST" >/dev/null
grep -F 'root.glob("agent-autonomous-aggregation-*")' "$HOST" >/dev/null
grep -F "if: always() && env.VOLPAROSSA_ALPHA_SCENARIO == 'agent-autonomous-aggregation'" "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/agent-autonomous-aggregation-smoke.py report "$report" "$GITHUB_SHA"' "$WORKFLOW" >/dev/null
grep -F 'python3 -B tests/integration/agent-autonomous-aggregation-smoke.py self-test' "$WORKFLOW" >/dev/null
grep -F 'agent_autonomous_aggregation_run' "$HERE/agent-jobs-smoke.sh" >/dev/null
grep -F 'agent_autonomous_aggregation_finalize_report "$jobs_status"' "$HERE/agent-jobs-smoke.sh" >/dev/null
"$HOST" --preview --scenario agent-autonomous-aggregation | grep -F 'Guest resources: 4 vCPUs, 4096 MiB RAM;' >/dev/null
python3 -B - "$HERE" <<'PYTHON_AUTONOMOUS_AGGREGATION'
from pathlib import Path
import sys

root = Path(sys.argv[1])
guest = (root / "kvm-alpha-topology.sh").read_text()
jobs = (root / "agent-jobs-smoke.sh").read_text()
workflow = (root / "../../.github/workflows/alpha-topology.yml").resolve().read_text()
assert guest.count("agent_autonomous_aggregation=no") == 2
scenario_selector = next(line.strip() for line in workflow.splitlines()
    if line.strip().startswith("VOLPAROSSA_ALPHA_SCENARIO:"))
assert scenario_selector == (
    "VOLPAROSSA_ALPHA_SCENARIO: ${{ inputs.scenario == 'transaction-abci-bank' && 'transaction-abci' || "
    "inputs.scenario == 'cloud-private-upload-resume' && 'cloud-private-upload' || "
    "inputs.scenario == 'cloud-packaged-storage' && 'cloud-private-file' || "
    "inputs.scenario == 'content-provider-map' && 'content-provider' || "
    "inputs.scenario == 'content-custody-mail-update' && 'content-custody' || "
    "inputs.scenario == 'content-custody-mail-scheduled' && 'content-custody' || "
    "inputs.scenario == 'browser-native-source' && 'browser-network' || inputs.scenario || 'datapath' }}")
topology_job = workflow.split('\n  alpha-topology:\n', 1)[1]
dispatch = (
    "if: (!inputs.mail_release || inputs.scenario == 'alpha')"
    " && inputs.scenario != 'image-immich' && inputs.scenario != 'browser-native-capacity'"
    " && inputs.scenario != 'mail-offline-runtime'")
assert next(line.strip() for line in topology_job.splitlines() if line.strip().startswith("if:")) == dispatch
for choice in ("image-immich", "browser-native-capacity", "mail-offline-runtime"):
    assert f"if: inputs.scenario == '{choice}'" in workflow
offline_job = workflow.split('\n  mail-offline-runtime:\n', 1)[1].split('\n  alpha-topology:\n', 1)[0]
assert "run: bash tests/integration/mail-offline-runtime.sh" in offline_job
timeout_line = next(line.strip() for line in topology_job.splitlines() if line.strip().startswith('timeout-minutes:'))
# Native Codex is built from pinned source before the guest trial; only that
# scenario gets a 240-minute window. Keep all existing scenario bounds intact.
# The native Signal scenarios retain their 150-minute window alongside maintenance.
# Compare the whole closed expression: the former single-clause regex did not
# understand main's parenthesized Signal alternatives and dropped their bound.
assert timeout_line == (
    "timeout-minutes: ${{ inputs.scenario == 'browser-native-source' && 360 || "
    "inputs.scenario == 'agent-native-coding' && 240 || "
    "inputs.scenario == 'agent-autonomous-aggregation' && 180 || "
    "(inputs.scenario == 'signal-backup' || inputs.scenario == 'signal-backup-fragments' "
    "|| inputs.scenario == 'signal-mailbox' || inputs.scenario == 'private-storage-maintenance') "
    "&& 150 || 120 }}")
host = (root / "run-alpha-topology-vm.sh").read_text()
assert 'if scenario == "agent-autonomous-aggregation":\n        file_count_limit = 192' in host
assert 'if scenario in ("agent-adapter-aggregation", "agent-autonomous-aggregation"):' in host
shared = '. "$source_directory/tests/integration/agent-adapter-aggregation-smoke.sh"'
wrapper = '. "$source_directory/tests/integration/agent-autonomous-aggregation-smoke.sh"'
assert guest.index(shared) < guest.index(wrapper)
recovery = '. "$source_directory/tests/integration/agent-aggregate-recovery-smoke.sh"'
assert guest.index(wrapper) < guest.index(recovery)
assert '"$WORK/bin/agent-aggregate-recovery-smoke.py"' in guest
assert 'root.glob("agent-aggregate-recovery-*")' in host
autonomous = (root / "agent-autonomous-aggregation-smoke.sh").read_text()
run = autonomous[autonomous.index('agent_autonomous_aggregation_run() {'):]
assert run.index('agent_autonomous_aggregation_receiver_inference') < run.index('agent_aggregate_recovery_run') < run.index('agent_jobs_cleanup')
assert 'resume|recovery-local|recovery-resume|recovery-blocked) auto_bound=150s' in autonomous
assert '''if [ "$agent_adapter_aggregation" = yes ] || [ "$agent_autonomous_aggregation" = yes ]; then
    install -o root -g root -m 0555 "$source_directory/tests/integration/agent-adapter-aggregation-smoke.py"''' in guest
assert '[ "$agent_adapter_aggregation" = yes ] || [ "$agent_autonomous_aggregation" = yes ]; then\n    content_replication_extend_network' in guest
assert '[ "$agent_adapter_aggregation" = yes ] || [ "$agent_autonomous_aggregation" = yes ]; then\n        content_replication_configure_node' in guest
assert 'if { [ "${agent_successor_serving:-no}" = yes ] || [ "${agent_active_recovery:-no}" = yes ] || [ "${agent_autonomous_aggregation:-no}" = yes ]; } && [ "$jobs_node" = "$provider_node_a" ]; then' in jobs
stop = jobs[jobs.index('agent_jobs_stop() {'):jobs.index('agent_jobs_cleanup() {')]
assert stop.index('agent_jobs_stop_unit "$jobs_stop_unit"') < stop.index('agent_adapter_aggregation_python cleanup-workers "$WORK"') < stop.index('agent_autonomous_aggregation_python cleanup-workers "$WORK"')
assert stop.index('agent_autonomous_aggregation_python cleanup-workers "$WORK"') < stop.index('agent_aggregate_recovery_python cleanup-workers "$WORK"')
for line in guest.splitlines():
    if line.startswith('if [ "$agent_model_planning" = yes ]') or line.startswith('if [ "$agent_model_task_graph" = yes ]'):
        assert "agent_autonomous_aggregation" not in line
    if '[ "$node" = relay5 ]' in line:
        assert "agent_autonomous_aggregation" not in line
for line in workflow.splitlines():
    if 'test "$VOLPAROSSA_ALPHA_SCENARIO" = agent-adapter-aggregation' in line:
        assert 'test "$VOLPAROSSA_ALPHA_SCENARIO" = agent-autonomous-aggregation' in line
PYTHON_AUTONOMOUS_AGGREGATION
grep -F 'native/volparossa-mpquic/scripts/fetch-upstream.sh --yes' "$WORKFLOW" \
    >/dev/null
grep -F 'native/volparossa-mpquic/scripts/build-upstream.sh' "$WORKFLOW" >/dev/null
grep -F 'VMP_BUILD_JOBS=2 VMP_RUN_TESTS=no' "$WORKFLOW" >/dev/null
grep -F -- '--mpquic "$VOLPAROSSA_ALPHA_MPQUIC"' "$WORKFLOW" >/dev/null
grep -F -- '--package "$VOLPAROSSA_ALPHA_PACKAGE"' "$WORKFLOW" >/dev/null
grep -F 'MAIL_RELEASE: ${{ inputs.mail_release }}' "$WORKFLOW" >/dev/null
grep -Fx '          build_mode=--build' "$WORKFLOW" >/dev/null
grep -Fx '          if [[ $MAIL_RELEASE == true ]]; then build_mode=--build-apps; fi' "$WORKFLOW" >/dev/null
[ "$(grep -Fc './packaging/build-deb.sh "$build_mode"' "$WORKFLOW")" -eq 2 ]
grep -F 'volparossa-package-target-rebuild' "$WORKFLOW" >/dev/null
grep -F 'cmp -- "$first_package" "$package"' "$WORKFLOW" >/dev/null
grep -F "test \"\$first_sha256\" = \"\$second_sha256\"" "$WORKFLOW" >/dev/null
grep -F 'scp_to "$mpquic_path" /home/vpci/volparossa-mpquic' "$HOST" >/dev/null
grep -F 'scp_to "$package_path" /home/vpci/volparossa.deb' "$HOST" >/dev/null
grep -F -- '--mpquic /home/vpci/volparossa-mpquic' "$HOST" >/dev/null
grep -F -- './tests/packaging/debian13-package-lifecycle.sh' "$HOST" >/dev/null
grep -F -- '--package /home/vpci/volparossa.deb' "$HOST" >/dev/null
grep -F -- '-p volparossa-test-support --example http3-acceptance-fixture' "$HOST" \
    >/dev/null
grep -F -- '-p volparossa-test-support --example tls-policy-acceptance-fixture' "$HOST" \
    >/dev/null

[ "$(grep -Fc 'launch_helper client "$CLIENT"' "$GUEST")" -eq 1 ]
[ "$(grep -Fc 'launch_helper bootstrap1 "$B1"' "$GUEST")" -eq 1 ]
[ "$(grep -Fc 'launch_helper bootstrap2 "$B2"' "$GUEST")" -eq 1 ]
[ "$(grep -Fc 'launch_helper relay0 "$R0"' "$GUEST")" -eq 1 ]
[ "$(grep -Fc 'launch_helper relay1 "$R1"' "$GUEST")" -eq 1 ]
[ "$(grep -Fc 'launch_helper relay2 "$R2"' "$GUEST")" -eq 1 ]
[ "$(grep -Fc 'launch_helper relay3 "$R3"' "$GUEST")" -eq 1 ]
[ "$(grep -Fc 'launch_helper relay4 "$R4"' "$GUEST")" -eq 1 ]
[ "$(grep -Fc 'launch_helper relay5 "$R5"' "$GUEST")" -eq 1 ]
[ "$(grep -Fc 'launch_helper exit "$EXIT_NODE"' "$GUEST")" -eq 1 ]
[ "$(grep -Fc 'launch_helper exit2 "$EXIT2_NODE"' "$GUEST")" -eq 1 ]
[ "$(grep -Fc 'launch_agent relay0 "$R0"' "$GUEST")" -eq 1 ]
grep -F 'launch_agent bootstrap1 "$B1"' "$GUEST" >/dev/null
grep -F 'launch_agent bootstrap2 "$B2"' "$GUEST" >/dev/null
grep -F 'verify_helper relay0 "$R0"' "$GUEST" >/dev/null
grep -F 'for cleanup_ns in "$DEST" "$EXIT2_NODE" "$EXIT_NODE" "$R5" "$R4" "$R3"' \
    "$GUEST" >/dev/null
grep -F 'helper_unit=volparossa-alpha-helper@$node.service' "$GUEST" >/dev/null
grep -F 'agent_unit=volparossa-alpha-agent@$node.service' "$GUEST" >/dev/null
grep -F -- '--property="NetworkNamespacePath=/run/netns/$namespace"' "$GUEST" >/dev/null
grep -F 'GetUnitByPID u "$helper_pid"' "$GUEST" >/dev/null
grep -F -- '--property=NotifyAccess=main' "$GUEST" >/dev/null
grep -F -- '--property=FileDescriptorStoreMax=128' "$GUEST" >/dev/null
grep -F -- '--property=FileDescriptorStorePreserve=yes' "$GUEST" >/dev/null
grep -F -- '--property="BindPaths=$WORK/runtime-$node:/run/volparossa"' "$GUEST" >/dev/null
grep -F 'VOLPAROSSA_HELPER_SOCKET=/run/volparossa/helper.sock' "$GUEST" >/dev/null
grep -F 'launch_mpquic client "$CLIENT" client' "$GUEST" >/dev/null
grep -F 'launch_mpquic exit "$EXIT_NODE" exit' "$GUEST" >/dev/null
grep -F 'launch_mpquic exit2 "$EXIT2_NODE" exit' "$GUEST" >/dev/null
if grep -Eq 'launch_mpquic relay[012]' "$GUEST"; then exit 1; fi
grep -F 'native_socket=/run/volparossa/native/mpquic.sock' "$GUEST" >/dev/null
grep -F -- '--socket "$native_socket"' "$GUEST" >/dev/null
grep -F 'native_mpquic:{ready:$mpquic,api_version:7,instances:$mpquic_records}' \
    "$GUEST" >/dev/null
grep -F 'and ($destination.peer_completion_observed == true)' "$GUEST" >/dev/null
grep -F 'DIRECT_CLIENT_EXIT_REACHABLE' "$GUEST" >/dev/null
grep -F 'ip -n "$underlay_ns" link add underlay type dummy' "$GUEST" >/dev/null
grep -F 'ip -n "$underlay_ns" route add default dev underlay scope global' "$GUEST" >/dev/null
[ "$(grep -Fc 'add_public_underlay ' "$GUEST")" -eq 11 ]
grep -F 'ip -n "$CLIENT" route add unreachable "$forbidden/32"' "$GUEST" >/dev/null
grep -F 'for forbidden in 10.241.20.2 10.241.21.2 10.241.22.2 10.241.23.2' \
    "$GUEST" >/dev/null
grep -F '10.241.32.1 10.241.32.2 46.162.3.1 47.163.4.1 51.167.7.1' \
    "$GUEST" >/dev/null
grep -F 'link_nodes "$CLIENT" cr0 10.241.10.1/30 "$R0" r0c 10.241.10.2/30' \
    "$GUEST" >/dev/null
grep -F 'link_nodes "$R0" r0x 10.241.20.1/30 "$EXIT_NODE" xr0 10.241.20.2/30' \
    "$GUEST" >/dev/null
grep -F 'write_config bootstrap1 null false false 40.156.1.1 none none none' \
    "$GUEST" >/dev/null
grep -F 'write_config bootstrap2 null false false 41.157.2.1 none none none' \
    "$GUEST" >/dev/null
grep -F 'write_config relay0 acceptance-relay-zero true false 42.158.0.1' \
    "$GUEST" >/dev/null
grep -F 'relay0) advertised_asn=64511; advertised_prefix=42.158.0.0/24' \
    "$GUEST" >/dev/null
grep -F '/ip4/42.158.0.1/udp/41000/quic-v1/p2p/$R0_PEER' "$GUEST" >/dev/null
grep -F '/ip4/40.156.1.1/udp/41000/quic-v1/p2p/$B1_PEER' "$GUEST" >/dev/null
grep -F '/ip4/41.157.2.1/udp/41000/quic-v1/p2p/$B2_PEER' "$GUEST" >/dev/null
grep -F 'write_config exit acceptance-exit false true 46.162.3.1' "$GUEST" >/dev/null
grep -F 'eligible_control_and_data_relays:["relay0","relay1","relay2"]' \
    "$GUEST" >/dev/null
grep -F 'bootstrap1|bootstrap2) required_active_peers=7' "$GUEST" >/dev/null
grep -F 'relay0) required_active_peers=4' "$GUEST" >/dev/null
grep -F 'relay1|relay2|relay3|relay4|relay5) required_active_peers=2' "$GUEST" >/dev/null
grep -F 'node_count:12,relay_count:6,exit_count:2,physical_network_count:29' \
    "$GUEST" >/dev/null
grep -F 'production_helpers:11,production_agents:11,native_mpquic_processes:3' \
    "$GUEST" >/dev/null
grep -F '.network_namespace_count == 12' "$GUEST" >/dev/null
grep -F '.runtime_socket_count >= 25' "$GUEST" >/dev/null
grep -F 'length == 25 and' "$GUEST" >/dev/null
if grep -E 'ip -n "\$CLIENT" route add (unicast )?46\.162\.3\.1' "$GUEST"; then exit 1; fi
if grep -F 'link_nodes "$CLIENT"' "$GUEST" | grep -F '"$EXIT_NODE"'; then
    exit 1
fi
if grep -F 'link_nodes "$CLIENT"' "$GUEST" | grep -F '"$EXIT2_NODE"'; then
    exit 1
fi
grep -F 'payload, source = udp.recvfrom(2048)' "$GUEST" >/dev/null
grep -F 'sent = udp.sendto(payload, source)' "$GUEST" >/dev/null
grep -F 'ip netns exec "$CLIENT" setpriv --reuid="$WORKER_UID"' "$GUEST" >/dev/null
grep -F 'application.sendto(payload, destination)' "$GUEST" >/dev/null
grep -F 'response, source = application.recvfrom(2048)' "$GUEST" >/dev/null
grep -F 'direct_client_exit_packets' "$GUEST" >/dev/null
grep -F 'relay0_wireguard_data_datagrams' "$GUEST" >/dev/null
grep -F '"$DOWNLOAD_MARKER" --benchmark-relays "$BENCH_INDEX1" "$BENCH_INDEX2"' "$GUEST" >/dev/null
grep -F '"$BENCH_CLIENT_IF1" "$BENCH_CLIENT_IF2" underlay' "$GUEST" >/dev/null
grep -F '"$BENCH_EXIT_IF1" "$BENCH_EXIT_IF2" xd' "$GUEST" >/dev/null
grep -F 'start_privacy_observers mptcp-privacy' "$GUEST" >/dev/null
grep -F 'relay0 "$WORK/$privacy_prefix-relay0.json"' "$GUEST" >/dev/null
grep -F 'mptcp_privacy:$mptcp[0]' "$GUEST" >/dev/null
grep -F 'client "$WORK/a05-client-capture.json" "$WORK/a05-client-capture.ready"' \
    "$GUEST" >/dev/null
grep -F 'exit "$WORK/a05-exit-capture.json" "$WORK/a05-exit-capture.ready"' \
    "$GUEST" >/dev/null
grep -F 'selected_relay:$selected' "$GUEST" >/dev/null
grep -F 'acceptance_id:"A05",success:$success' "$GUEST" >/dev/null
grep -F 'a05_udp_echo:{requested:$a05_requested,succeeded:$a05_succeeded' "$GUEST" \
    >/dev/null
grep -F 'tcp.bind(("47.163.4.2", 18080))' "$GUEST" >/dev/null
grep -F 'socket.create_connection(destination, timeout=60)' "$GUEST" >/dev/null
grep -F '"relay1_wireguard_data_datagrams": 0' "$GUEST" >/dev/null
grep -F 'wireguard_message_type == 4 and udp_length > 40' "$GUEST" >/dev/null
grep -F 'tcp_payload_bytes = 4 * 1024 * 1024' "$GUEST" >/dev/null
grep -F 'source:"production MPTCP_INFO gate before payload"' "$GUEST" >/dev/null
grep -F 'required_subflows:2,gate_passed:true' "$GUEST" >/dev/null
grep -F 'if observed_frames > 131072:' "$GUEST" >/dev/null
grep -F 'destination_evidence="$WORK/destination/tcp-evidence-$attempt.json"' "$GUEST" \
    >/dev/null
grep -F '"$WORK/destination/udp-evidence.json"' "$GUEST" >/dev/null
grep -F 'and ($app.attempt == $destination.attempt)' "$GUEST" >/dev/null
grep -F 'destination_stop_attempt=0' "$GUEST" >/dev/null
grep -F 'event=INGRESS_TCP_STREAM_COMPLETED' "$GUEST" >/dev/null
grep -F 'event=MPTCP_EXIT_FLOW_COMPLETED' "$GUEST" >/dev/null
grep -F 'ordinary_tcp_fallback_allowed:false' "$GUEST" >/dev/null
grep -F 'acceptance_id:"A02",success:$success' "$GUEST" >/dev/null
grep -F 'a02_transparent_tcp:{requested:$a02_requested,succeeded:$a02_succeeded' "$GUEST" \
    >/dev/null
grep -F 'rate 8mbit burst 128kb latency 250ms' "$GUEST" >/dev/null
grep -F 'start_mptcp_download a03-single a03-single' "$GUEST" >/dev/null
grep -F 'start_mptcp_download a03-aggregate a03-aggregate' "$GUEST" >/dev/null
grep -F 'measured_throughput_gain_ratio:' "$GUEST" >/dev/null
grep -F 'acceptance_id:"A03",success:$success' "$GUEST" >/dev/null
grep -F 'a03_mptcp_aggregation:{requested:$a03_requested,succeeded:$a03_succeeded' "$GUEST" \
    >/dev/null
grep -F 'ip -n "$BENCH_NS1" link set "$BENCH_RELAY_IF1" down' "$GUEST" >/dev/null
grep -F 'ip -n "$BENCH_NS1" link set "$BENCH_EXIT_LEG1" down' "$GUEST" >/dev/null
grep -F 'process_active_at_removal:$process_active_at_removal' "$GUEST" >/dev/null
grep -F 'after_marker.relay2_wireguard_data_datagrams > 0' "$GUEST" >/dev/null
grep -F 'acceptance_id:"A04",success:$success' "$GUEST" >/dev/null
grep -F 'a04_mptcp_relay_failover:{requested:$a04_requested,succeeded:$a04_succeeded' "$GUEST" \
    >/dev/null
grep -F 'benchmark_select_route a05 single-path-udp' "$GUEST" >/dev/null
grep -F 'benchmark_select_route a02 mptcp' "$GUEST" >/dev/null
grep -F 'DOWNLOAD_EXPECTED_CONTEXT=' "$GUEST" >/dev/null
grep -F '"$DOWNLOAD_DESTINATION_CANCEL"' "$GUEST" >/dev/null
grep -F 'http3-acceptance-fixture" server' "$GUEST" >/dev/null
grep -F 'http3-acceptance-fixture" client a06' "$GUEST" >/dev/null
grep -F 'http3-acceptance-fixture" client a07' "$GUEST" >/dev/null
grep -F '43.159.1.1:52006 47.163.4.2:443' "$GUEST" >/dev/null
grep -F '43.159.1.1:52007 47.163.4.2:443' "$GUEST" >/dev/null
grep -F '"$WORK/client-fixtures/http3-cert.der"' "$GUEST" >/dev/null
grep -F 'connected: false' "$HERE/benchmark-selection.sh" >/dev/null
grep -F 'active contexts: 0' "$HERE/benchmark-selection.sh" >/dev/null
grep -F 'PHASE=a06-preconnect-multipath-route' "$GUEST" >/dev/null
grep -F 'benchmark_select_route a06 multipath-quic' "$GUEST" >/dev/null
grep -F 'wait_active_native_mpquic_paths a06-preconnect-native-paths' \
    "$GUEST" >/dev/null
grep -F 'all(.paths[]; .state == 3)' "$GUEST" >/dev/null
grep -F 'preestablished_before_http3_client:true' "$GUEST" >/dev/null
grep -F '($preconnect.route_context_id == $native.route_context_id)' "$GUEST" >/dev/null
preconnect_line=$(grep -nF 'PHASE=a06-preconnect-multipath-route' "$GUEST" \
    | cut -d: -f1)
disconnect_line=$(grep -nF 'PHASE=a06-reset-single-path-route' "$GUEST" \
    | cut -d: -f1)
a06_client_line=$(grep -nF '"$WORK/bin/examples/http3-acceptance-fixture" client a06' \
    "$GUEST" | cut -d: -f1)
[ "$disconnect_line" -lt "$preconnect_line" ]
[ "$preconnect_line" -lt "$a06_client_line" ]
grep -F 'destination == "47.163.4.2" and destination_port == 443' "$GUEST" \
    >/dev/null
grep -F 'capture_native_mpquic_paths()' "$GUEST" >/dev/null
# Counter semantics are exercised by test-benchmark-selection.py below, not comment wording.
grep -F 'native_acked_bytes=int(acked_count or "0")' "$HERE/benchmark-paths.py" >/dev/null
grep -F 'agent local-control native MPQUIC status' "$HERE/benchmark-paths.py" >/dev/null
grep -F 'native_bind_slots "$WORK/a06-selection.json"' "$GUEST" >/dev/null
grep -F 'acceptance_id:"A06",success:$success' "$GUEST" >/dev/null
grep -F 'hostname_policy:{hostname:$app.hostname,transport:"udp",port:443' "$GUEST" \
    >/dev/null
grep -F 'client_initial_inspected_before_route:true' "$GUEST" >/dev/null
grep -F 'exit_initial_reverified_before_egress:true' "$GUEST" >/dev/null
grep -F 'a06_http3_mpquic:{requested:$a06_requested,succeeded:$a06_succeeded' "$GUEST" \
    >/dev/null
grep -F 'ip -n "$NATIVE_NS1" link set "$NATIVE_RELAY_IF1" down' "$GUEST" >/dev/null
grep -F 'a07-active.ready' "$GUEST" >/dev/null
grep -F 'ordinary_quic_fallback_allowed:false' "$GUEST" >/dev/null
grep -F 'acceptance_id:"A07",success:$success' "$GUEST" >/dev/null
grep -F 'a07_http3_relay_failover:{requested:$a07_requested,succeeded:$a07_succeeded' "$GUEST" \
    >/dev/null
grep -F 'tls-policy-acceptance-fixture" allowed' "$GUEST" >/dev/null
grep -F 'tls-policy-acceptance-fixture" denied' "$GUEST" >/dev/null
grep -F '47.163.4.2:18443' "$GUEST" >/dev/null
grep -F '"$WORK/tls-policy/tls-policy-cert.der"' "$GUEST" >/dev/null
grep -F 'destination.volparossa.test' "$GUEST" >/dev/null
grep -F '"$WORK/bin/dns-policy-client.py" udp "$RUN_ID"' "$GUEST" >/dev/null
grep -F '"$WORK/bin/dns-policy-client.py" tcp "$RUN_ID"' "$GUEST" >/dev/null
grep -F "'47.163.4.2 destination.volparossa.test destination.volparossa.test.'" "$GUEST" >/dev/null
grep -F 'getent ahostsv4 destination.volparossa.test. |' "$GUEST" >/dev/null
# setpriv executes this fixture directly: without a shebang it becomes shell input.
awk '
    /^cat >"\$WORK\/bin\/dns-policy-client\.py"/ {
        if (getline <= 0 || $0 != "#!/usr/bin/python3") exit 1
        found = 1
    }
    END { if (!found) exit 1 }
' "$GUEST"
grep -F 'INGRESS_DNS_QUERY_COMPLETED "$WORK/a08-dns-udp-completion-events.txt"' "$GUEST" >/dev/null
grep -F 'INGRESS_DNS_TCP_QUERY_COMPLETED "$WORK/a08-dns-tcp-completion-events.txt"' "$GUEST" >/dev/null
grep -F 'INGRESS_TCP_STREAM_COMPLETED "$WORK/a08-tls-completion-events.txt"' "$GUEST" >/dev/null
# Failed TLS attempts must retain real diagnostics even when no success JSON exists.
(
    WORK=$(mktemp -d -t volparossa-a08-tls-contract.XXXXXX)
    trap 'rm -rf -- "$WORK"' EXIT HUP INT TERM
    mkdir "$WORK/tls-policy" "$WORK/destination"
    printf '%s\n' 'fixture I/O failed' >"$WORK/tls-policy/a08-client.err"
    printf '%s\n' '{"successful_exchanges":0}' >"$WORK/destination/tls-policy.json"
    sed -n '/^capture_a08_tls_diagnostics() {$/,/^}$/p' "$GUEST" >"$WORK/capture.sh"
    [ -s "$WORK/capture.sh" ]
    # Preserve the real copy, but do not require root ownership in this pure contract.
    # shellcheck disable=SC2317
    install() { while [ "$#" -gt 2 ]; do shift; done; cp -- "$1" "$2"; }
    # shellcheck disable=SC1091
    . "$WORK/capture.sh"
    A08_STATUS=1
    capture_a08_tls_diagnostics
    [ "$A08_STATUS" -eq 1 ]
    [ ! -e "$WORK/a08-client.json" ]
    cmp "$WORK/tls-policy/a08-client.err" "$WORK/a08-client.err"
    cmp "$WORK/destination/tls-policy.json" "$WORK/a08-destination.json"
    printf '%s\n' '{"case":"allowed-domain"}' >"$WORK/tls-policy/a08-client.json"
    A08_STATUS=0
    capture_a08_tls_diagnostics
    [ "$A08_STATUS" -eq 0 ]
    cmp "$WORK/tls-policy/a08-client.json" "$WORK/a08-client.json"
)
grep -F -A1 'capture_a08_tls_diagnostics' "$GUEST" \
    | grep -F 'if [ "$A08_STATUS" -eq 0 ]; then' >/dev/null
# Exercise the real bounded-log helpers without sourcing the privileged fixture.
(
    WORK=$(mktemp -d -t volparossa-a08-log-contract.XXXXXX)
    trap 'rm -f "$WORK/logs-client.txt" "$WORK/events.txt"; rmdir "$WORK"' 0
    trap 'exit 1' HUP INT TERM
    eval "$(awk '
        /^client_log_baseline_ms\(\) \{$/ || /^client_event_count_after\(\) \{$/ { copy = 1 }
        copy { print }
        copy && /^\}$/ { copy = 0 }
    ' "$GUEST")"
    # A fresh event replaces an older event in a full 400-record retained window:
    # aggregate count remains one, but the fresh interval contains one completion.
    for event_ms in 1788631765000 1788631766720; do
        awk -v event_ms="$event_ms" 'BEGIN {
            print event_ms " level=1 event=INGRESS_TCP_STREAM_COMPLETED session= path="
            for (i = 1; i < 400; i++) print "1788631766001 level=1 event=OTHER session= path="
        }' >"$WORK/logs-client.txt"
        [ "$(wc -l <"$WORK/logs-client.txt")" -eq 400 ]
        [ "$(grep -Fc event=INGRESS_TCP_STREAM_COMPLETED "$WORK/logs-client.txt")" -eq 1 ]
        fresh=$(client_event_count_after 1788631766000 INGRESS_TCP_STREAM_COMPLETED "$WORK/events.txt")
        if [ "$event_ms" -lt 1788631766000 ]; then
            [ "$fresh" -eq 0 ] && [ ! -s "$WORK/events.txt" ]
        else
            [ "$fresh" -eq 1 ] && [ "$(wc -l <"$WORK/events.txt")" -eq 1 ]
            grep -F "$event_ms level=1 event=INGRESS_TCP_STREAM_COMPLETED" "$WORK/events.txt" >/dev/null
        fi
    done
    # Same-baseline timestamps, invalid timestamps and partial event names cannot
    # pass. Two genuine records in the same later millisecond remain two records.
    printf '%s\n' \
        '1788631765999 level=1 event=INGRESS_TCP_STREAM_COMPLETED' \
        '1788631766000 level=1 event=INGRESS_TCP_STREAM_COMPLETED' \
        'invalid level=1 event=INGRESS_TCP_STREAM_COMPLETED' \
        '1788631766001 level=1 event=INGRESS_TCP_STREAM_COMPLETED_EXTRA' \
        '1788631766001 level=1 event=OTHER note=event=INGRESS_TCP_STREAM_COMPLETED' \
        '1788631766001 level=1 event=INGRESS_TCP_STREAM_COMPLETED' \
        '1788631766001 level=1 event=INGRESS_TCP_STREAM_COMPLETED' >"$WORK/logs-client.txt"
    [ "$(client_event_count_after 1788631766000 INGRESS_TCP_STREAM_COMPLETED "$WORK/events.txt")" -eq 2 ]
    [ "$(wc -l <"$WORK/events.txt")" -eq 2 ]
    [ "$(client_event_count_after 1788631766001 INGRESS_TCP_STREAM_COMPLETED "$WORK/events.txt")" -eq 0 ]
    [ ! -s "$WORK/events.txt" ]
    baseline=$(client_log_baseline_ms)
    [ "$(date +%s%3N)" -gt "$baseline" ]
    (
        # The extracted function invokes these clock fakes indirectly.
        # shellcheck disable=SC2317
        date() { printf '%s\n' 100; }
        # shellcheck disable=SC2317
        sleep() { :; }
        # Wall clock behind the already captured records fails closed.
        if client_log_baseline_ms; then exit 1; fi
        printf '%s\n' '100 level=1 event=OTHER' >"$WORK/logs-client.txt"
        # A clock that does not cross the millisecond boundary is bounded too.
        if client_log_baseline_ms; then exit 1; fi
    )
)
printf '%s\n' 'A08 bounded-log rollover and timestamp contract passed'
python3 -B "$HERE/test-privacy-observer.py"
python3 -B "$HERE/test-http3-observer.py"
grep -F 'denial_baseline_ms=$(client_log_baseline_ms) || return 1' "$GUEST" >/dev/null
grep -F '"$denial_event" "$WORK/$denial_output-rejection-events.txt"' "$GUEST" >/dev/null
if grep -F 'tls_policy_event_count' "$GUEST" >/dev/null; then exit 1; fi
for evidence_file in a08-dns-udp-completion-events.txt a08-dns-tcp-completion-events.txt \
    a08-tls-completion-events.txt a09-unlisted-domain-rejection-events.txt \
    a09-raw-ip-server-name-rejection-events.txt a09-missing-server-name-rejection-events.txt \
    a09-mismatched-destination-rejection-events.txt a09-forbidden-port-rejection-events.txt \
    a10-ech-rejection-events.txt a10-unverifiable-rejection-events.txt; do
    # The output is an explicit artifact allowlist, not every WORK file.
    awk '/^copy_artifacts\(\)/ { copy = 1 } copy { print } copy && /^}/ { copy = 0 }' \
        "$GUEST" | grep -F "$evidence_file" >/dev/null
done
grep -F 'and ($dns_udp.response_source == $dns_udp.resolver)' "$GUEST" >/dev/null
grep -F 'and ($dns_tcp.response_source == $dns_tcp.resolver)' "$GUEST" >/dev/null
grep -F 'and ($dns_udp.answer_addresses == ["47.163.4.2"])' "$GUEST" >/dev/null
grep -F 'INGRESS_TCP_POLICY_DENIED' "$GUEST" >/dev/null
grep -F 'INGRESS_TCP_ECH_DENIED' "$GUEST" >/dev/null
grep -F 'INGRESS_TCP_CLIENT_HELLO_DENIED' "$GUEST" >/dev/null
grep -F 'INGRESS_TCP_STREAM_FAILED' "$GUEST" >/dev/null
grep -F 'acceptance_id:"A08",success:$success' "$GUEST" >/dev/null
grep -F 'acceptance_id:"A09",success:$success' "$GUEST" >/dev/null
grep -F 'acceptance_id:"A10",success:$success' "$GUEST" >/dev/null
grep -F 'a08_allowed_destination:{requested:$a08_requested,succeeded:$a08_succeeded' \
    "$GUEST" >/dev/null
grep -F 'a09_forbidden_destinations:{requested:$a09_requested,succeeded:$a09_succeeded' \
    "$GUEST" >/dev/null
grep -F 'a10_unverifiable_ech:{requested:$a10_requested,succeeded:$a10_succeeded' \
    "$GUEST" >/dev/null
grep -F 'block_bootstrap_contact "$B1"' "$GUEST" >/dev/null
grep -F 'block_bootstrap_contact "$B2"' "$GUEST" >/dev/null
grep -F 'restart_advertiser relay2' "$GUEST" >/dev/null
grep -F 'restart_advertiser relay1' "$GUEST" >/dev/null
grep -F 'wait_fresh_advertisement "$R2_PEER"' "$GUEST" >/dev/null
grep -F 'wait_fresh_advertisement "$R1_PEER"' "$GUEST" >/dev/null
grep -F 'a01_select_route bootstrap1' "$GUEST" >/dev/null
grep -F 'a01_select_route bootstrap2' "$GUEST" >/dev/null
grep -F 'NATIVE_PROBE_PROOF_UNAVAILABLE' "$HERE/benchmark-selection.sh" >/dev/null
grep -F 'acceptance_id:"A01",success:$success' "$GUEST" >/dev/null
grep -F 'a01_bootstrap_resilience:{requested:$a01_requested' "$GUEST" >/dev/null
grep -F 'Require successful A01-A15 evidence' "$WORKFLOW" >/dev/null
grep -F '.a01_bootstrap_resilience.evidence.bootstrap1_removed.fresh_advertisement.sequence_after' \
    "$WORKFLOW" >/dev/null
grep -F '.a06_http3_mpquic.evidence.native_mpquic.required_path_count == 2' "$WORKFLOW" \
    >/dev/null
grep -F '.a06_http3_mpquic.evidence.hostname_policy.hostname == "destination.volparossa.test"' \
    "$WORKFLOW" >/dev/null
grep -F '.a07_http3_relay_failover.evidence.application_flow_completed == true' "$WORKFLOW" \
    >/dev/null
grep -F '.a08_allowed_destination.evidence.protected_flow.tls_handshake_and_payload_completed == true' \
    "$WORKFLOW" >/dev/null
grep -F '.a08_allowed_destination.evidence.dns.udp.mode == "udp"' "$WORKFLOW" >/dev/null
grep -F '.a08_allowed_destination.evidence.dns.tcp.mode == "tcp"' "$WORKFLOW" >/dev/null
grep -F '.a08_allowed_destination.evidence.dns.answer_addresses == ["47.163.4.2"]' \
    "$WORKFLOW" >/dev/null
grep -F '.a09_forbidden_destinations.evidence.destination_egress_connections_for_denials == 0' \
    "$WORKFLOW" >/dev/null
grep -F '.a10_unverifiable_ech.evidence.destination_egress_connections_for_denials == 0' \
    "$WORKFLOW" >/dev/null
grep -F 'relay1_wireguard_data_bytes > 1048576' "$GUEST" >/dev/null
grep -F 'after_marker.relay2_wireguard_data_bytes > 1048576' "$GUEST" >/dev/null
grep -F 'def is_ipv4_multicast(address):' "$GUEST" >/dev/null
grep -F 'not is_ipv4_multicast(destination)' "$GUEST" >/dev/null
grep -F 'is_outbound_client_discovery_attempt = (' "$GUEST" >/dev/null
grep -F 'and interface == "underlay"' "$GUEST" >/dev/null
grep -F 'and source == "46.162.3.1"' "$GUEST" >/dev/null
grep -F 'and destination == "43.159.1.1"' "$GUEST" >/dev/null
grep -F 'and destination_port == 41000' "$GUEST" >/dev/null
grep -F 'outbound_client_discovery_attempt_packets"] += 1' "$GUEST" >/dev/null
grep -F 'topology_control_public = {' "$GUEST" >/dev/null
grep -F 'allowed = topology_control_public | {' "$GUEST" >/dev/null
for scaled_public in 48.164.4.1 49.165.5.1 50.166.6.1 51.167.7.1; do
    grep -F "\"$scaled_public\"," "$GUEST" >/dev/null
done
grep -F '47.163.4.2 whose appearance in an outer header is counted separately above' "$GUEST" \
    >/dev/null
grep -F 'cr0 cr1 cr2 cr3 cr4 cr5 cb1 cb2 underlay' "$GUEST" >/dev/null
grep -F 'xr0 xr1 xr2 xr3 xr4 xr5 xd underlay' "$GUEST" >/dev/null
grep -F '"10.241.23.2/32","10.241.24.2/32","10.241.25.2/32"' "$GUEST" \
    >/dev/null
grep -F '"51.167.7.1/32","52.168.8.1/32","52.168.8.2/32"' "$GUEST" >/dev/null
grep -F 'IN("cr0","cr1","cr2","cr3","cr4","cr5","cb1","cb2","underlay")' \
    "$GUEST" >/dev/null
grep -F 'acceptance_id:"A11",success:$success' "$GUEST" >/dev/null
grep -F 'acceptance_id:"A12",success:$success' "$GUEST" >/dev/null
grep -F 'acceptance_id:"A13",success:$success' "$GUEST" >/dev/null
grep -F 'refresh_a14_live_custody()' "$GUEST" >/dev/null
grep -F -- '--transport mptcp >"$WORK/a14-refresh-connect.out"' "$GUEST" >/dev/null
grep -F 'refresh_a14_live_custody || fail A14_LIVE_CUSTODY_REFRESH_FAILED' "$GUEST" \
    >/dev/null
grep -F 'start_mptcp_download a14-custody a14-custody 0 - || return 1' "$GUEST" >/dev/null
grep -F 'live_application_flow:$live_flow' "$GUEST" >/dev/null
python3 -B - "$GUEST" <<'PYTHON'
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

source_path = Path(sys.argv[1])
source = source_path.read_text(encoding="utf-8")

def function(name):
    start = source.index(name + "() {\n")
    return source[start:source.index("\n}\n", start) + 3]

reader = function("optional_json_evidence")
report = function("write_report")
cleanup = function("cleanup")
assert cleanup.index("copy_artifacts || original_status=1") < cleanup.index("a14_success=false")
assert '--slurpfile helper_restarts "$WORK/a14-helper-restarts.json"' not in cleanup
assert '[ "$original_status" -eq 0 ]' in cleanup
with tempfile.TemporaryDirectory(prefix="a14-report-test-", dir=source_path.parent) as raw:
    directory = Path(raw)
    specimen = directory / "specimen.json"
    cases = [(None, None), ("", None), ("{broken", None),
             ('{"success":true}', {"success": True}), ('{}\n{}', None)]
    for payload, expected in cases:
        if payload is not None:
            specimen.write_text(payload, encoding="ascii")
        result = subprocess.run(["sh", "-eu", "-c", reader + '\noptional_json_evidence "$1"',
                                 "a14-test", str(specimen)], capture_output=True, text=True, check=True)
        assert json.loads(result.stdout) == expected
    (directory / "a01-evidence.json").write_text('{"success":true}', encoding="ascii")
    (directory / "a14-evidence.json").write_text("{truncated", encoding="ascii")
    environment = os.environ.copy()
    for name in re.findall(r'--argjson \S+ "\$([A-Za-z_][A-Za-z_0-9]*)"', report):
        environment[name] = "false"
    for name in re.findall(r'--arg \S+ "\$([A-Za-z_][A-Za-z_0-9]*)"', report):
        environment[name] = "a14-test"
    environment.update(WORK=str(directory), output_directory=str(directory),
                       OUTPUT_UID=str(os.getuid()), OUTPUT_GID=str(os.getgid()),
                       A01_REQUESTED="true", A01_SUCCEEDED="true", A01_STATUS="0")
    subprocess.run(["sh", "-eu", "-c", reader + "\n" + report + "\nwrite_report 1"],
                   env=environment, capture_output=True, text=True, check=True)
    result = json.loads((directory / "report.json").read_text(encoding="ascii"))
    assert result["a01_bootstrap_resilience"]["evidence"]["success"]
    assert result["a14_forced_crash_cleanup"]["evidence"] is None
    assert result["runner_exit_status"] == 1
print("A14 missing/malformed evidence preserves a failed report and earlier proof")
PYTHON
grep -F 'systemctl kill --kill-whom=all --signal=KILL "$crash_unit"' "$GUEST" \
    >/dev/null
grep -F 'active_control_path_records:$control_path_records' "$GUEST" >/dev/null
grep -F 'record_a14_worker_custody_inventory()' "$GUEST" >/dev/null
grep -F 'scan_a14_worker_namespace_references()' "$GUEST" >/dev/null
grep -F 'remaining_a14_helper_fdstore_descriptors()' "$GUEST" >/dev/null
grep -F '.helper_worker_custody.worker_process_count >= 4' "$GUEST" >/dev/null
grep -F '.helper_worker_custody.helper_fdstore_descriptors >=' "$GUEST" >/dev/null
grep -F '(.helper_worker_custody.durable_route_namespace_count * 2)' "$GUEST" >/dev/null
grep -F 'nsenter --net=/proc/self/fd/9 -- ip -j -details address show' "$GUEST" >/dev/null
python3 -B "$HERE/test-a14-worker-inventory.py"
python3 -B "$HERE/test-crash-recovery.py"
grep -F 'cleanup:{worker_custody_after:$worker_after' "$GUEST" >/dev/null
grep -F 'remaining_worker_network_namespaces:$worker_namespaces' "$GUEST" >/dev/null
grep -F 'remaining_worker_namespace_references:$worker_references' "$GUEST" >/dev/null
grep -F 'remaining_helper_fdstore_descriptors:$fdstore' "$GUEST" >/dev/null
grep -F '([.namespaces[] | select(.nftables_rules > 0)] | length) >= 1' "$GUEST" \
    >/dev/null
if grep -F '.active_mpquic_path_records >= 2' "$GUEST" >/dev/null; then
    printf '%s\n' 'A14 must not require a retired MPQUIC route after A08 switched to MPTCP' >&2
    exit 1
fi
grep -F 'acceptance_id:"A14",success:$success' "$GUEST" >/dev/null
grep -F 'capture_host_state "$WORK/host-state-before.json"' "$GUEST" >/dev/null
grep -F 'capture_host_state "$WORK/host-state-after.json"' "$GUEST" >/dev/null
grep -F 'acceptance_id:"A15",success:$unchanged' "$GUEST" >/dev/null
grep -F '.a14_forced_crash_cleanup.evidence.cleanup.remaining_owned_objects == 0' \
    "$WORKFLOW" >/dev/null
grep -F '.a14_forced_crash_cleanup.evidence.cleanup.worker_custody_after.referenced_namespace_count == 0' \
    "$WORKFLOW" >/dev/null
grep -F '.a14_forced_crash_cleanup.evidence.cleanup.remaining_helper_fdstore_descriptors == 0' \
    "$WORKFLOW" >/dev/null
grep -F '.a15_host_state_unchanged.evidence.before_sha256 ==' "$WORKFLOW" \
    >/dev/null
grep -F 'generate-alpha-acceptance-report.sh' "$GUEST" >/dev/null
grep -F '"$output_directory/acceptance-report.json"' "$GUEST" >/dev/null
grep -F 'Validate normative acceptance report before upload' "$WORKFLOW" >/dev/null
grep -F 'tests/integration/validate-report.sh "$report"' "$WORKFLOW" >/dev/null

[ -f "$RECIPROCITY" ] && [ ! -L "$RECIPROCITY" ]
"$HOST" --preview --scenario datapath | grep -F 'full A01-A15 functional topology' >/dev/null
grep -F 'default: datapath' "$WORKFLOW" >/dev/null
[ -f "$RECIPROCITY_PY" ] && [ ! -L "$RECIPROCITY_PY" ]
sh -n "$RECIPROCITY"
grep -F 'for native_node in client relay0 relay2 exit; do' "$GUEST" >/dev/null
grep -F 'launch_mpquic "$native_node" "$native_namespace" client' "$GUEST" >/dev/null
grep -F 'launch_mpquic "$native_node" "$native_namespace" exit' "$GUEST" >/dev/null
grep -F 'reciprocity_finalize_report "$original_status"' "$GUEST" >/dev/null
grep -F 'report_kind:"volparossa-reciprocal-node-runtime"' "$RECIPROCITY" >/dev/null
grep -F 'connect --transport single-path-udp' "$RECIPROCITY" >/dev/null
grep -F 'reciprocity_agent_snapshot before' "$RECIPROCITY" >/dev/null
grep -F 'reciprocity_agent_snapshot after' "$RECIPROCITY" >/dev/null
grep -F 'Require real reciprocal runtime evidence' "$WORKFLOW" >/dev/null

# Pure parser/report tests: synthetic evidence stays in a temporary directory and is not a live
# datapath result. Corrupting each essential witness must fail the same production report gate.
python3 - "$RECIPROCITY_PY" <<'PYTHON'
import copy
import hashlib
import pathlib
import socket
import struct
import sys
import tempfile

source = pathlib.Path(sys.argv[1])
fixture = {"__name__": "reciprocity_contract"}
exec(compile(source.read_text(encoding="utf-8"), str(source), "exec"), fixture)
nodes = fixture["NODES"]
run_id = "a" * 32
peers = {node: "peer-" + node for node in nodes}
records = {"a01-expected-peers.json": peers, "mpquic-units.json": [
    {"node": node, "mode": mode, "main_pid": index + 100, "socket_verified": True}
    for index, (node, mode) in enumerate((node, mode) for node in nodes for mode in ("client", "exit"))]}
echoes = {}
paths = {}
for index, (node, metadata) in enumerate(nodes.items()):
    for stage in ("before", "after"):
        records[f"reciprocity-node-{node}-{stage}.json"] = {
            "agent_pid": 1000 + index, "roles": {"client": True, "relay": True, "exit": True}}
    records[f"reciprocity-capture-{node}.json"] = {
        "truncated": False, "packet_socket_drops": 0, "direct_client_exit_packets": 0,
        "plaintext_leaks": 0, "wireguard_edges": {
            left["public"] + ">" + right["public"]: 4 for left in nodes.values() for right in nodes.values()},
        "destination_requests": {name: 4 for name in nodes},
        "destination_responses": {name: 4 for name in nodes}}
    payload = fixture["payload_for"](run_id, node)
    digest = hashlib.sha256(payload).hexdigest()
    records[f"reciprocity-app/{node}.json"] = {
        "success": True, "datagrams": 3, "destination": list(fixture["DESTINATION"]),
        "sent_sha256": digest, "response_sha256": digest, "sent_bytes": len(payload),
        "response_bytes": len(payload), "first_echo_ns": 100, "last_echo_ns": 3_000_000_100}
    echoes[node] = {"datagrams": 3, "sha256": digest, "bytes": len(payload),
                    "source_ips": [nodes[metadata["exit"]]["uplink"]]}
    paths[node] = f'context={index + 1:032x} path=1 relay={peers[metadata["relays"][0]]} exit={peers[metadata["exit"]]} state=2 rtt_us=1 bytes=300\n'
records["reciprocity-app/server.json"] = {"destination": list(fixture["DESTINATION"]), "flows": echoes}

with tempfile.TemporaryDirectory(prefix="volparossa-reciprocity-contract-") as temporary:
    root = pathlib.Path(temporary)
    (root / "reciprocity-app").mkdir()
    def evaluate(changed):
        for name, record in changed.items():
            fixture["write_json"](root / name, record)
        for node, path in paths.items():
            (root / f"reciprocity-paths-{node}.txt").write_text(path, encoding="ascii")
        return fixture["build_evidence"](root, run_id)
    result = evaluate(records)
    assert result["success"] and len(result["flows"]) == 4 and result["reciprocal_witnesses"]
    def rejected(name, mutate):
        changed = copy.deepcopy(records)
        mutate(changed)
        try:
            evaluate(changed)
        except ValueError:
            return
        raise AssertionError("accepted missing reciprocal evidence: " + name)
    rejected("PID replacement", lambda data: data["reciprocity-node-client-after.json"].update(agent_pid=99))
    rejected("role removed", lambda data: data["reciprocity-node-client-after.json"]["roles"].update(exit=False))
    rejected("echo substitution", lambda data: data["reciprocity-app/client.json"].update(response_sha256="bad"))
    rejected("direct source", lambda data: data["reciprocity-app/server.json"]["flows"]["client"].update(source_ips=[nodes["client"]["uplink"]]))
    rejected("native workers missing", lambda data: data["mpquic-units.json"].pop())
    rejected("native worker reused", lambda data: data["mpquic-units.json"][0].update(main_pid=data["mpquic-units.json"][1]["main_pid"]))
    rejected("one WireGuard leg missing", lambda data: data["reciprocity-capture-client.json"].update(wireguard_edges={}))
    rejected("nonconcurrent flows", lambda data: data["reciprocity-app/client.json"].update(first_echo_ns=3_000_000_000))
    for field in ("truncated", "packet_socket_drops", "direct_client_exit_packets", "plaintext_leaks"):
        rejected(field, lambda data, key=field: data["reciprocity-capture-client.json"].update({key: 1}))

assert fixture["parse_path"](paths["client"].replace("bytes=300", "bytes=0"))["native_reported_delivered_bytes"] == 0
for bad in ("", "context=" + "0" * 32 + " path=1 relay=a exit=b state=2 rtt_us=1 bytes=1", paths["client"].replace("path=1", "path=9"), paths["client"] * 2):
    try:
        fixture["parse_path"](bad)
    except ValueError:
        continue
    raise AssertionError("accepted invalid or ambiguous live path")

def frame(payload):
    udp = struct.pack("!HHHH", 50000, 50001, 8 + len(payload), 0) + payload
    ipv4 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                       socket.inet_aton("43.159.1.1"), socket.inet_aton("42.158.0.1"))
    return bytes(12) + b"\x08\x00" + ipv4 + udp
assert fixture["decode_frame"](frame(b"\x04\0\0\0" + bytes(40)))["wireguard_data"]
assert not fixture["decode_frame"](frame(b"\x04\0\0\0" + bytes(28)))["wireguard_data"]
assert not fixture["decode_frame"](frame(b"\x01\0\0\0" + bytes(40)))["wireguard_data"]
assert fixture["decode_frame"](frame(bytes(48))[:-1]) is None
assert fixture["decode_frame"](bytes(12)) is None
print("Reciprocity pure evidence/parser contract passed; no live datapath claim")
PYTHON

sh -n "$HERE/local-link-smoke.sh"
grep -F 'uplink=local_only; exit_role=false; exit_capacity=0' "$GUEST" >/dev/null
grep -F 'volparossa-local-link-runtime' "$WORKFLOW" >/dev/null
grep -F 'local_link_finalize_report' "$GUEST" >/dev/null
python3 -B "$HERE/test-local-link-smoke.py"
sh -n "$HERE/sharing-smoke.sh"
grep -F 'sharing_verify_cleanup || original_status=1' "$GUEST" >/dev/null
grep -F 'sharing_finalize_report "$original_status"' "$GUEST" >/dev/null
grep -F 'volparossa-owner-priority-uplink' "$WORKFLOW" >/dev/null
python3 -B - "$HERE/sharing-smoke.py" <<'PYTHON'
import ast
import copy
from pathlib import Path
import runpy
import sys

source = Path(sys.argv[1])
tree = ast.parse(source.read_text(encoding="ascii"))
fixture = runpy.run_path(str(source))
assert len(fixture["payload_for"]("ab" * 16, "client")) == 1150
pipeline = fixture["FirstEchoGate"]()
flow_source = ("10.241.36.1", 45001)
assert pipeline.receive(flow_source) == 0
assert pipeline.receive(flow_source) == 2
assert pipeline.requests_before_first_echo == 2
assert pipeline.receive(flow_source) == 1
assert pipeline.requests_before_first_echo == 2
wrong_pipeline = fixture["FirstEchoGate"]()
assert wrong_pipeline.receive(flow_source) == 0
try:
    wrong_pipeline.receive(("10.241.36.1", 45002))
except ValueError:
    pass
else:
    raise AssertionError("pipeline gate accepted a substituted Exit source tuple")
# Contribution never sets a test-only priority1/mark; only owner priority0 is explicit.
for node in ast.walk(tree):
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "setsockopt":
        assert len(node.args) == 3 and isinstance(node.args[2], ast.Constant) and node.args[2].value == 0
snapshots = {}
for phase, rates in {"idle": (9.2, .1, 9), "owner": (11.2, 10.8, .4), "recovery": (8.3, .1, 8)}.items():
    for stage, scale in (("before", 0), ("after", 1)):
        snapshots[phase + "-" + stage] = {
            "monotonic_ns": (1 + 5 * scale) * 1_000_000_000, "egress_ifindex": 7,
            "physical_tx_bytes": round(rates[0] * 125_000 * 5 * scale),
            "queues": {name: {"bytes": round(rate * 125_000 * 5 * scale)}
                       for name, rate in zip(("total", "owner", "contribution"), rates)}}
assert fixture["evaluate_windows"](snapshots)["owner"]["queue_mbps"]["owner"] > 8
for name, modify in (
    ("no owner priority", lambda data: data["owner-after"]["queues"]["contribution"].update(bytes=5_625_000)),
    ("no owner traffic", lambda data: data["owner-after"]["queues"]["owner"].update(bytes=1)),
    ("no recovery", lambda data: data["recovery-after"]["queues"]["contribution"].update(bytes=0)),
    ("physical TX absent", lambda data: data["idle-after"].update(physical_tx_bytes=0)),
    ("counter reset", lambda data: data["idle-before"]["queues"]["total"].update(bytes=99_000_000)),
    ("egress changed", lambda data: data["owner-after"].update(egress_ifindex=8)),
):
    wrong = copy.deepcopy(snapshots)
    modify(wrong)
    try:
        fixture["evaluate_windows"](wrong)
    except ValueError:
        continue
    raise AssertionError("accepted invalid sharing evidence: " + name)
records = [
    {"kind":"tbf", "handle":"7000:", "root":True},
    {"kind":"prio", "handle":"7001:", "parent":"7000:1"},
    {"kind":"bfifo", "handle":"7002:", "parent":"7001:1"},
    {"kind":"tbf", "handle":"7003:", "parent":"7001:2"},
    {"kind":"fq_codel", "handle":"7004:", "parent":"7003:1",
     "options":{"limit":64, "flows":64, "memory_limit":262144}}]
for record in records:
    record.update(bytes=10, packets=1, drops=0, overlimits=0)
assert fixture["queue_snapshot"](records)["contribution"]["bytes"] == 10
for wrong in (records[:-1], records + records[:1]):
    try:
        fixture["queue_snapshot"](wrong)
    except ValueError:
        continue
    raise AssertionError("accepted incomplete/nonunique queue tree")
assert fixture["baseline_shape"]([{"kind":"noqueue", "handle":"0:", "root":True, "bytes":0}]) == fixture["baseline_shape"]([{"kind":"noqueue", "handle":"0:", "root":True, "bytes":100}])
print("Sharing pure evidence contract passed; no live datapath claim")
PYTHON
sh -n "$HERE/mixed-link-smoke.sh"
grep -F 'volparossa-mixed-link-runtime' "$WORKFLOW" >/dev/null
grep -F 'mixed_link_validate_evidence' "$GUEST" >/dev/null
python3 -B "$HERE/test-mixed-link-smoke.py"
python3 -B "$HERE/test-benchmark-selection.py"
sh -n "$HERE/mptcp-growth-smoke.sh"
grep -F 'mptcp_growth_run' "$GUEST" >/dev/null
grep -F 'mptcp_growth_cleanup' "$GUEST" >/dev/null
grep -F 'Require real two-to-three MPTCP payload growth' "$WORKFLOW" >/dev/null
python3 -B "$HERE/test-mptcp-growth-smoke.py"
sh -n "$HERE/mptcp-refill-smoke.sh"
python3 -B "$HERE/test-mptcp-refill-smoke.py"
python3 -B "$HERE/test-wifi-link-smoke.py"
sh -n "$HERE/uplink-link-smoke.sh"
python3 -B "$HERE/test-uplink-link-smoke.py"
python3 -B "$HERE/test-alpha-vm-diagnostics.py"
python3 -B "$HERE/test-qemu-child-lifecycle.py"
sh -n "$HERE/content-network-smoke.sh"
grep -F 'content_network_run' "$GUEST" >/dev/null
grep -F -- '-p volparossa-content --example content-acceptance-fixture' "$HOST" >/dev/null
grep -F 'Require real native content replica transfer evidence' "$WORKFLOW" >/dev/null
python3 -B "$HERE/test-content-network-smoke.py"
sh -n "$HERE/content-https-smoke.sh"
grep -F 'content_https_run' "$GUEST" >/dev/null
grep -F -- '-p volparossa-content --example https-content-acceptance-fixture' "$HOST" >/dev/null
grep -F 'Require genuine origin-authenticated HTTPS content evidence' "$WORKFLOW" >/dev/null
python3 -B "$HERE/test-content-https-smoke.py"
sh -n "$HERE/content-provider-smoke.sh"
sh -n "$HERE/content-provider-https-smoke.sh"
grep -F 'content_provider_run' "$GUEST" >/dev/null
grep -F 'Require actual native provider discovery and protected fetch' "$WORKFLOW" >/dev/null
python3 -B "$HERE/test-content-provider-smoke.py"
python3 -B "$HERE/test-content-cancellation-smoke.py"
python3 -B "$HERE/test-content-provider-https-smoke.py"
printf '%s\n' 'KVM alpha, reciprocity, local-link, mixed-link, sharing, wifi-link and uplink-link topology static contract passed'

# The private resolver variant is additive: it cannot stand in for the four
# original same-daemon routes or inherit a standalone DNS preflight verdict.
python3 -B - "$GUEST" "$HOST" "$WORKFLOW" <<'RECIPROCAL_PRIVATE_DNS_CONTRACT'
from pathlib import Path
import sys

guest, host, workflow = (Path(name).read_text() for name in sys.argv[1:])
assert 'reciprocity-private-dns) scenario=reciprocity; reciprocal_private_dns=yes;' in guest
for hook in ("start", "stop", "config", "finalize_report"):
    assert f"reciprocity_private_dns_{hook}" in guest
assert guest.index('reciprocity_extend_network\n    [ "$reciprocal_private_dns"') < guest.index("TOPOLOGY_READY=true")
assert guest.index('reciprocity_private_dns_stop || original_status=1') < guest.index("        reciprocity_stop_processes")
assert guest.index('reciprocity_finalize_report "$original_status"') < guest.index('reciprocity_private_dns_finalize_report "$original_status"')
assert '[ "$scenario" = dns-cache ] || [ "$reciprocal_private_dns" = yes ]' in guest
assert 'case $node in\n                client|relay0|relay2|exit) printf' in guest
assert '[ "$scenario" != reciprocity-private-dns ] || set -- --provision-only' in host
assert 'private-unbound-vm-guest.sh --execute "$expected_commit" "$@"' in host
assert 'reciprocity-private-dns-[a-z0-9-]+\\.json' in host
assert 'test-reciprocity-private-dns.py' in workflow
assert 'reciprocity-private-dns.py check "$report" "$GITHUB_SHA"' in workflow
assert "env.VOLPAROSSA_ALPHA_SCENARIO == 'reciprocity' || env.VOLPAROSSA_ALPHA_SCENARIO == 'reciprocity-private-dns'" in workflow
print("reciprocal private DNS wrapper contract passed (static only)")
RECIPROCAL_PRIVATE_DNS_CONTRACT

# Execute only the inert guest argument parser and a mocked outer SSH call.
# Native and cooperative-code hashes must never acquire each other's meaning.
python3 -B - "$HOST" <<'DISJOINT_RUNTIME_ARGUMENTS'
from pathlib import Path
import subprocess
import sys

host = Path(sys.argv[1]).read_text()
driver = host.split("<<'GUEST_DRIVER_SCRIPT'\n", 1)[1].split("\nGUEST_DRIVER_SCRIPT\n", 1)[0]
parser = driver.split('scenario=$5\n', 1)[1].split('\ncd /home/vpci\n', 1)[0]
guest_end = '\nGUEST_DRIVER_SCRIPT\n'
dispatch_end = '\nesac\nGUEST_STATUS=$?\nset -e\n'

def outer_dispatch(source):
    # Bind the host call outside the heredoc, independently of case-arm ordering.
    # Never fall back to the similar argument parser embedded in the guest script.
    assert source.count(guest_end) == 1, 'guest-driver boundary must be unique'
    assert source.count(dispatch_end) == 1, 'host dispatch boundary must be unique'
    tail = source.split(guest_end, 1)[1]
    assert dispatch_end in tail, 'host dispatch must follow the guest heredoc'
    before = tail.split(dispatch_end, 1)[0]
    start = '\ncase $scenario in\n'
    assert before.count(start) == 1, 'host dispatch case must be unambiguous'
    return 'case $scenario in\n' + before.split(start, 1)[1] + '\nesac\n'

outer = outer_dispatch(host)
for invalid_source in (
    host.replace(guest_end, '', 1),
    host + guest_end,
    host + dispatch_end,
    host.replace(dispatch_end, '', 1).replace(guest_end, dispatch_end + guest_end, 1),
):
    try:
        outer_dispatch(invalid_source)
    except AssertionError:
        pass
    else:
        raise AssertionError('ambiguous or embedded dispatch must not be selected')
base = ['expected', 'source', 'mpquic', 'package']
for scenario, extra, hashes in (
    ('agent-native-coding', ['native'], ['native', 'none', 'none']),
    ('agent-native-editor', ['native'], ['native', 'none', 'none']),
    ('agent-cooperative-code', ['code', 'manifest'], ['none', 'code', 'manifest']),
    ('agent-cooperative-browser-discovered', [], ['none', 'none', 'none']),
    ('signal-backup', [], ['none', 'none', 'none']),
):
    script = 'set -eu\nscenario=$5\n' + parser + '\nprintf "%s\\n" "$native_runtime_sha256" "$code_archive_sha256" "$code_manifest_sha256"\n'
    result = subprocess.run(['sh', '-c', script, 'test', *base, scenario, *extra],
                            capture_output=True, text=True, timeout=5)
    assert result.returncode == 0 and result.stdout.splitlines() == hashes, (scenario, result)
    for invalid in ([*extra, 'unexpected'], extra[:-1] if extra else ['native']):
        result = subprocess.run(['sh', '-c', script, 'test', *base, scenario, *invalid],
                                capture_output=True, text=True, timeout=5)
        assert result.returncode == 64 and not result.stdout, (scenario, invalid, result)
    harness = '\n'.join(['set -eu', 'scenario=$1', 'driver_time_bound=6000s', 'expected_commit=expected',
                         'SOURCE_SHA256=source', 'MPQUIC_SHA256=mpquic', 'PACKAGE_SHA256=package',
                         'NATIVE_RUNTIME_SHA256=native', 'CODE_ARCHIVE_SHA256=code', 'CODE_MANIFEST_SHA256=manifest',
                         'ssh_bounded() { printf "%s\\n" "$@"; }', outer])
    sent = subprocess.run(['sh', '-c', harness, 'test', scenario], capture_output=True, text=True, timeout=5)
    assert sent.returncode == 0 and sent.stdout.splitlines() == [
        '6000s', '/home/vpci/guest-driver.sh', *base, scenario, *extra], (scenario, sent)
print('native/cooperative runtime arguments are scenario-disjoint (no VM or SSH executed)')
DISJOINT_RUNTIME_ARGUMENTS
