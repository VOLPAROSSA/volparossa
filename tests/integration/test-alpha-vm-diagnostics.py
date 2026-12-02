#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Execute the real embedded timeout collector against disposable local files, without a VM."""
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import tarfile
import tempfile
import unittest

RUNNER = Path(__file__).with_name("run-alpha-topology-vm.sh")
SOURCE = RUNNER.read_text()
COLLECTOR = SOURCE.split("<<'GUEST_DIAGNOSTICS_PYTHON'\n", 1)[1].split(
    "\nGUEST_DIAGNOSTICS_PYTHON\n", 1)[0]
MODULE = {"__name__": "fixture_test"}
exec(compile(COLLECTOR, str(RUNNER) + ":diagnostics", "exec"), MODULE)


class VmFailureDiagnostics(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="volparossa-vm-diagnostics-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.guest = self.root / "guest"
        self.opt = self.root / "opt"
        self.guest.mkdir()
        self.opt.mkdir()
        self.work = self.opt / ("va." + "a" * 32 + ".ABCdef")
        self.work.mkdir()
        (self.guest / "alpha-output").mkdir()

    def snapshot(self, scenario="wifi-link"):
        archive = MODULE["collect"](self.guest, self.opt, "b" * 40, scenario, 124,
                                    self.root / "cgroups", self.root / "proc")
        with tarfile.open(archive) as bundle:
            contents = {member.name: bundle.extractfile(member).read()
                        for member in bundle.getmembers()}
        return contents, json.loads(contents["vm-incomplete.json"])

    def test_timeout_retains_present_evidence_without_promoting_it_to_success(self):
        (self.guest / "guest-phase.txt").write_text("topology\n")
        (self.guest / "alpha-output/current-phase").write_text("local-link-discovery\n")
        (self.guest / "alpha-output/runner.stderr").write_text("last bounded runner diagnostic\n")
        (self.work / "helper-client.log").write_text("last actual helper operation\n")
        (self.work / "wifi-link-smoke.json").write_text('{"success":true}\n')
        (self.work / "config.yaml").write_text("private configuration, never export\n")
        (self.work / "identity.key").write_text("private key, never export\n")
        unit = "volparossa-alpha-helper@client.service"
        group = self.root / "cgroups" / unit
        process = self.root / "proc/123"
        group.mkdir(parents=True)
        (process / "ns").mkdir(parents=True)
        (group / "cgroup.procs").write_text("123\n")
        (process / "cgroup").write_text(f"0::/system.slice/{unit}\n")
        (process / "stat").write_text("123 (volparossa-help) S 1\n")
        (process / "wchan").write_text("skb_wait_for_more_packets\n")
        (process / "ns/net").symlink_to("net:[12345]")
        files, summary = self.snapshot()
        self.assertEqual(summary["source_revision"], "b" * 40)
        self.assertEqual(summary["guest_exit_status"], 124)
        self.assertEqual(summary["observed_blocker"], "GUEST_EXECUTION_TIMEOUT")
        self.assertEqual(summary["driver_phase"], "topology")
        self.assertEqual(summary["topology_phase"], "local-link-discovery")
        self.assertFalse(summary["success"])
        self.assertEqual(summary["helper_processes"][0]["wchan"], "skb_wait_for_more_packets")
        self.assertEqual(summary["helper_processes"][0]["netns"], "net:[12345]")
        self.assertIsNone(summary["helper_processes"][0]["syscall"])
        self.assertEqual(summary["cleanup"], {"complete": False, "verified": False})
        self.assertIsNone(summary["host_state"]["unchanged"])
        self.assertIn("work-1/helper-client.log", files)
        self.assertIn("work-1/wifi-link-smoke.json", files)
        self.assertNotIn("wifi-link-smoke.json", files)
        self.assertFalse(any("config" in name or "identity" in name for name in files))
        self.assertEqual(sum(name.endswith("wifi-link-smoke.json") for name in files), 1)

    def test_bounds_symlinks_special_files_and_unavailable_phase(self):
        limit = MODULE["FILE_LIMIT"]
        (self.work / "helper-client.log").write_bytes(b"x" * (limit + 17))
        (self.work / "secret").write_text("not an allowlisted output")
        (self.work / "agent-client.log").symlink_to(self.work / "secret")
        os.mkfifo(self.guest / "alpha-output/runner.stdout")
        for index in range(80):
            (self.work / f"wifi-link-{index}.txt").write_text("bounded fixture data\n")
        files, summary = self.snapshot()
        self.assertEqual(len(files["work-1/helper-client.log.tail"]), limit)
        self.assertNotIn("work-1/agent-client.log", files)
        self.assertNotIn("published/runner.stdout", files)
        self.assertIsNone(summary["driver_phase"])
        self.assertIsNone(summary["topology_phase"])
        self.assertLessEqual(len(summary["diagnostics"]["files"]), MODULE["FILE_COUNT_LIMIT"])
        self.assertLessEqual(summary["diagnostics"]["captured_bytes"], MODULE["TOTAL_LIMIT"])

    def test_missing_archive_and_unreachable_guest_keep_failure_and_original_status(self):
        function = re.search(r"^retrieve_incomplete_output\(\) \{\n.*?^\}", SOURCE,
                             re.MULTILINE | re.DOTALL).group()
        recovery = SOURCE.split("retrieval_bound=600s\n", 1)[1].split(
            '\ntar -C "$output_directory" -xzf "$RUN_DIRECTORY/alpha-output.tar.gz"', 1)[0]
        script = "\n".join([
            "set -eu", "expected_commit=" + "b" * 40, "scenario=$2", "decoder_mode=historical-v1", "GUEST_STATUS=124",
            'output_directory=$1', 'RUN_DIRECTORY=$1', 'CONSOLE=$1/console.log',
            'ssh_bounded() { test "$1" = 30s || exit 99; return 1; }',
            'scp_from_bounded() { test "$1" = 30s || exit 99; return 1; }',
            function, "retrieval_bound=600s", recovery,
        ])
        (self.root / "console.log").write_text("bounded console\n")
        for scenario, stderr in (("wifi-link", b"bounded console\n"), ("agent-public-answer-facts", b"")):
            with self.subTest(scenario=scenario):
                outcome = subprocess.run(["sh", "-c", script, "test", str(self.root), scenario],
                                         capture_output=True, timeout=3, check=False)
                self.assertEqual(outcome.returncode, 124, outcome.stderr)
                self.assertEqual(outcome.stderr, stderr)
                report = json.loads((self.root / "vm-incomplete.json").read_text())
                self.assertFalse(report["success"])
                self.assertFalse(report["diagnostics"]["available"])
                self.assertFalse(report["cleanup"]["verified"])
        self.assertIn('ssh_base() { ssh_bounded 2400s "$@"; }', SOURCE)

    def test_maintenance_keeps_exact_transition_and_phase_layouts(self):
        names = {"private-storage-maintenance-control-transition.json"} | {
            f"private-storage-fragments-{phase}-layout.json"
            for phase in ("upload", "lifecycle", "restore", "finish")}
        self.assertTrue(names <= MODULE["MAINTENANCE_NAMES"])
        for name in names:
            (self.work / name).write_text('{"closed_fixture":true}\n')
        (self.work / "private-storage-maintenance-control-private.json").write_text('{"not_public":true}')
        files, summary = self.snapshot("private-storage-maintenance")
        for name in names:
            self.assertEqual(files["work-1/" + name], b'{"closed_fixture":true}\n')
        self.assertFalse(any("control-private" in name for name in files))
        self.assertFalse(summary["success"])
        self.assertLessEqual(len(summary["diagnostics"]["files"]), 128)
        self.assertLessEqual(summary["diagnostics"]["captured_bytes"], MODULE["TOTAL_LIMIT"])

    def test_only_three_maintenance_aggregates_get_normal_one_mib_ceiling(self):
        names = {"private-storage-maintenance-smoke.json", "private-storage-maintenance-evidence.json",
            "storage-consumer-evidence.json"}
        self.assertEqual(MODULE["MAINTENANCE_LARGE_NAMES"], names)
        payload = json.dumps({"inert": "x" * (MODULE["FILE_LIMIT"] + 1)}).encode()
        for name in names | {"private-storage-maintenance-control-transition.json"}:
            (self.work / name).write_bytes(payload)
        files, summary = self.snapshot("private-storage-maintenance")
        for name in names:
            self.assertEqual(files["work-1/" + name], payload)
        self.assertFalse(any("control-transition" in name for name in files))
        self.assertFalse(any(entry["truncated"] for entry in summary["diagnostics"]["files"]))
        self.assertEqual(MODULE["FILE_LIMIT"], 131072)
        self.assertEqual(MODULE["TOTAL_LIMIT"], 8 * 1024 * 1024)

    def test_consumer_matrix_exact_exports_are_whole_bounded_json_not_private_inputs(self):
        names = {'storage-consumer-control-underlay.json'} | {
            f'storage-consumer-{phase}-control-{suffix}.json'
            for phase in ('publish', 'exercise', 'finish')
            for suffix in ('before', 'after', 'relay0', 'relay1', 'relay2')}
        self.assertEqual(len(names), 16)
        self.assertTrue(names <= MODULE['MAINTENANCE_NAMES'])
        for name in names: (self.work / name).write_bytes(b'{"synthetic":true}')
        (self.work / 'consumer-control-raw.private').write_bytes(b'PRIVATE')
        (self.work / 'storage-consumer-publish-control-relay0.log').write_bytes(b'PRIVATE')
        files, summary = self.snapshot('private-storage-maintenance')
        self.assertTrue(all(files['work-1/' + name] == b'{"synthetic":true}' for name in names))
        self.assertFalse(any(b'PRIVATE' in raw for raw in files.values()))
        self.assertFalse(summary['success'])
        for name in names: (self.work / name).unlink()
        (self.work / 'storage-consumer-control-underlay.json').write_bytes(b'"' + b'x' * 131072 + b'"')
        (self.work / 'storage-consumer-publish-control-before.json').symlink_to(self.work / 'consumer-control-raw.private')
        os.mkfifo(self.work / 'storage-consumer-publish-control-after.json')
        files, _ = self.snapshot('private-storage-maintenance')
        self.assertFalse(any(name.startswith('work-1/') for name in files))

    def test_mail_timeout_retains_three_control_captures_without_private_logs(self):
        captures = {f"agent-cooperative-mail-control-{relay}.json"
                    for relay in ("relay0", "relay1", "relay2")}
        captures.update(("agent-jobs-selection.json", "agent-cooperative-mail-route-coverage.json",
                         "agent-cooperative-mail-route-sampler-failure.json"))
        for name in captures:
            (self.work / name).write_bytes(b'{"synthetic":true}')
        (self.work / "agent-cooperative-mail-control-relay0.log").write_bytes(b"PRIVATE")
        (self.work / "agent-cooperative-mail-relay0-events.private").write_bytes(b"PRIVATE")
        files, summary = self.snapshot("agent-cooperative-mail")
        self.assertTrue(all(files["work-1/" + name] == b'{"synthetic":true}' for name in captures))
        self.assertFalse(any(b"PRIVATE" in raw for raw in files.values()))
        self.assertFalse(summary["success"])

    def test_maintenance_rejects_oversized_or_broken_json_and_unsafe_aggregate_files(self):
        (self.work / "private-storage-maintenance-smoke.json").write_bytes(
            json.dumps({"inert": "x" * 1048576}).encode())
        (self.work / "private-storage-maintenance-evidence.json").write_bytes(b'{"incomplete":')
        (self.work / "secret").write_text('{"not_public":true}')
        (self.work / "storage-consumer-evidence.json").symlink_to(self.work / "secret")
        os.mkfifo(self.work / "private-storage-maintenance-control-transition.json")
        files, summary = self.snapshot("private-storage-maintenance")
        self.assertFalse(any(name.startswith("work-1/") for name in files))
        self.assertFalse(summary["success"])

    def test_helper_acquire_sidecar_exports_only_valid_closed_whole_json(self):
        helper = RUNNER.with_name('storage-acquire-diagnostic.py')
        module = runpy.run_path(str(helper))
        staged = self.guest / 'source/tests/integration/storage-acquire-diagnostic.py'
        staged.parent.mkdir(parents=True)
        staged.write_bytes(helper.read_bytes())
        payload = module['empty']('absent')
        encoded = module['encoded'](payload)
        path = self.work / module['NAME']
        path.write_bytes(encoded)
        (self.work / 'helper-client.log').write_bytes(b'PRIVATE_HELPER_LOG')
        files, summary = self.snapshot('private-storage-maintenance')
        self.assertEqual(files['work-1/' + module['NAME']], encoded)
        self.assertFalse(any(b'PRIVATE_HELPER_LOG' in raw for raw in files.values()))
        self.assertFalse(summary['success'])
        invalid = [dict(payload, private='PRIVATE_CANARY'),
                   dict(payload, causal_attribution=True), dict(payload, event_absence_proven=True),
                   dict(payload, records=[dict(operation='connect', failure_class='io', errno=0)])]
        for value in invalid:
            with self.subTest(value=value):
                path.write_text(json.dumps(value))
                files, _ = self.snapshot('private-storage-maintenance')
                self.assertNotIn('work-1/' + module['NAME'], files)
                self.assertFalse(any(b'PRIVATE_CANARY' in raw for raw in files.values()))
        path.write_bytes(b' ' * module['MAX_BYTES'] + encoded)
        files, _ = self.snapshot('private-storage-maintenance')
        self.assertNotIn('work-1/' + module['NAME'], files)

    def test_helper_acquire_sidecar_requires_original_validator_and_safe_file(self):
        helper = runpy.run_path(str(RUNNER.with_name('storage-acquire-diagnostic.py')))
        path = self.work / helper['NAME']
        path.write_bytes(helper['encoded'](helper['empty']('absent')))
        files, _ = self.snapshot('private-storage-maintenance')
        self.assertNotIn('work-1/' + helper['NAME'], files)
        path.unlink()
        path.symlink_to(self.work / 'secret')
        (self.work / 'secret').write_bytes(b'PRIVATE_CANARY')
        files, _ = self.snapshot('private-storage-maintenance')
        self.assertFalse(any(b'PRIVATE_CANARY' in raw for raw in files.values()))
        path.unlink()
        os.mkfifo(path)
        files, _ = self.snapshot('private-storage-maintenance')
        self.assertNotIn('work-1/' + helper['NAME'], files)

    def test_uplink_guest_requires_actual_egress_namespace_proof(self):
        driver = SOURCE.split("<<'GUEST_DRIVER_SCRIPT'\n", 1)[1].split("\nGUEST_DRIVER_SCRIPT\n", 1)[0]
        syntax = subprocess.run(["sh", "-n"], input=driver, text=True, capture_output=True,
                                timeout=3, check=False)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)
        block = SOURCE.split('if [ "$scenario" = uplink-link ]; then\n    guest_phase egress-netns-test', 1)[1]
        block = block.split("\nfi", 1)[0]
        self.assertIn("VOLPAROSSA_REQUIRE_EGRESS_NETNS_PROOF=1", block)
        self.assertIn("egress::tests::egress_disposable_link_loss_return_and_capless_first_bind", block)
        self.assertIn("-- --exact --nocapture --test-threads=1", block)
        self.assertIn("exit 1", block)


if __name__ == "__main__":
    unittest.main()
