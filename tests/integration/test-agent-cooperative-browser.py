#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Pure synthetic proof-boundary controls; no browser, peer or model execution."""
import copy
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).parent
CHECK = runpy.run_path(str(HERE / "agent-cooperative-browser.py"))
BASE = runpy.run_path(str(HERE / "test-private-storage-replicas-smoke.py"))
REVISION = "a" * 40


def bounded_selector(source, start, stop):
    """Reject changed boundaries/commands before executing argument selection."""
    if source.count(start) != 1 or source.count(stop) != 1:
        raise AssertionError("argument selector boundaries changed")
    _before, _start, tail = source.partition(start)
    body, found, _after = tail.partition(stop)
    if not found:
        raise AssertionError("argument selector boundaries reversed")
    selector = start + body
    condition = r'\[ "\$\{agent_[a-z_]+:-no\}" = yes \]'
    allowed = re.compile(
        r'set --(?: "\$(?:@|jobs_root|jobs_key_[ab])"| [a-z0-9.-]+)*'
        r'|if ' + condition + r'(?: \|\| ' + condition + r')*; then'
        r'|fi|jobs_prepare_command=prepare(?:-code-proposal)?')
    if len(selector) > 4096 or any(not allowed.fullmatch(line.strip())
                                  for line in selector.strip().splitlines()):
        raise AssertionError("argument selector contains non-selection commands")
    subprocess.run(["sh", "-n"], input=selector, text=True, timeout=3, check=True)
    return selector


def fixture():
    base = BASE["fixture"]()
    layout = base["layout"]
    keys = ["1" * 64, "2" * 64]
    layout["provider_keys"] = dict(zip(layout["provider_nodes"], keys))
    selected = CHECK["pins"]()
    value = dict(source_revision=REVISION, success=True, provision=selected,
        input=dict(context_bytes=3840, context_sha256="c" * 64, readme_sha256="d" * 64,
                   explicit_public_source=True, license="GPL-3.0-only"),
        result=dict(source_sha256="c" * 64, source_manifest_id="e" * 64, context_bytes=3840,
            total_parts=8, package_count=2, synthesis_levels=2, provider_keys=keys, jobs=8,
            output_sha256="f" * 64, execution_complete=True, answer_complete=True,
            semantic_completeness_proven=False, exact_native_receipts_verified=True),
        cleanup=dict(public_service_stopped=True, peer_brokers_stopped=True, browser_root_removed=True,
                     public_receipts_removed=True, socket_removed=True),
        private_cleanup=dict(observed_compute_processes_ended=True, model_runtime_removed=True,
                             private_job_roots_removed=True, publisher_key_removed=True),
        peers=base["expected_peers"], layout=layout, path=base["network"]["upload"],
        **dict.fromkeys(CHECK["FALSE_SCOPE"], False))
    workers = [dict(node=node, level=None, provider_key=key, dataset_sha256="a" * 64,
                    isolated_live_worker=True, base_model_sha256=CHECK["JOBS"]["TRAIN"]["WEIGHT_HASH"])
               for node, key in zip(layout["provider_nodes"], keys)]
    value["observation"] = dict(no_dispatch_before_consent=True, real_fragment_peers=sorted(layout["provider_nodes"]),
        observed_synthesis_levels=[0, 1], completed_workers=workers, cancelled_workers=workers[:1],
        cancel_target_had_live_peer_worker=True, observed_workers_ended=True)
    result = value["result"]
    displayed = {name: result[name] for name in ("source_manifest_id", "package_count", "total_parts",
                 "synthesis_levels", "output_sha256", "provider_keys", "execution_complete")}
    displayed["joining"] = "hierarchical_peer_synthesis"
    value["panel"] = dict(version=1, kind="real-gecko-cooperative-public-peers", passed=True,
        browser_source_sha256={name: record["sha256"] for name, record in selected["files"].items()},
        runtime_version=selected["runtime"]["version"], runtime_source_stamp=selected["runtime"]["source_stamp"],
        runtime_sha256=selected["runtime"]["files"], interfaces=["lo"], host_read_only=True, same_owner_socket_mode=0o600,
        core_revision=REVISION, temporary_browser_data_removed=True, observed=dict(prefill_no_dispatch=True,
            explicit_consent=True, text_only=True, scoped_cancel_confirmed=True, first_task_id=1,
            cancel_task_id=2, first_result=displayed))
    return value


def discovered_fixture(client="browser"):
    check = runpy.run_path(str(HERE / "agent-cooperative-browser.py"))
    if client == "mail":
        with mock.patch("builtins.print"):
            check["main"](["--client", "mail", "export-names"])
    else:
        check["select_trial"]("discovered-360m")
    value = fixture()
    fields, profile = check["trial_fields"](), check["selected_model"]()
    for item in (value, value["input"], value["result"]):
        item.update(fields)
    for item in (value["input"], value["result"]):
        item["context_bytes"] = 4096
    value["result"].update(total_parts=2, package_count=1, synthesis_levels=1, jobs=3,
        selected_provider_keys=list(reversed(value["result"]["provider_keys"])), model_fingerprint=profile["fingerprint"],
        refinement=dict(version=1, enabled=True, applied=False, original_parts=2, refined_leaves=0,
            effective_parts=2, original_token_limited_outputs=0, exact_frontier_verified=True))
    value["observation"]["observed_synthesis_levels"] = [1]
    for row in value["observation"]["completed_workers"] + value["observation"]["cancelled_workers"]:
        row["base_model_sha256"] = profile["model"]["base_weights"]["sha256"]
    displayed = value["panel"]["observed"]["first_result"]
    for key in ("total_parts", "package_count", "synthesis_levels", "selected_provider_keys"):
        displayed[key] = value["result"][key]
    pin_root = HERE.parents[1] / "workers/volparossa-ml"
    pins = json.loads((pin_root / "model-pins.json").read_bytes())
    pins.update(json.loads((pin_root / "model-pins-360m.json").read_bytes()))
    value["model_provision"] = dict(success=True, installed_wheels=38, model_profile=profile["name"],
        model_id=profile["model"]["model_id"], revision=profile["model"]["model_revision"],
        download_bytes=sum(row["bytes"] for row in pins["files"] + pins["wheels"]),
        model_pins_sha256=check["sha"]((json.dumps(pins, indent=2) + "\n").encode()),
        requirements_sha256=check["sha"]((pin_root / "requirements.lock").read_bytes()),
        budget_bytes=3 * 1024**3, runtime_autofetch_enabled=False, training_performed=False)
    return check, value


def retained_refinement_fixture(root, helpers=None):
    """Synthetic retained-tree/parser exercise only; no signature/model/peer proof."""
    check, evidence = discovered_fixture()
    wire = runpy.run_path(str(HERE / "test-content-custody-smoke.py"))["wire"]
    encode, sha = check["encoded"], check["sha"]
    profile, layout = check["selected_model"](), evidence["layout"]
    keys = [layout["provider_keys"][node] for node in layout["provider_nodes"]]
    source = b"Public left and right context.\n" * 8
    split = len(source) // 2
    enrollment = dict(provider_keys=keys, model_fingerprint=profile["fingerprint"], publisher_key="9" * 64,
        selected_at_unix_seconds=1000, expires_at_unix_seconds=3000, synthesize=True, refine_incomplete=True,
        license="GPL-3.0-only", public_question=check["QUESTION"], replace_peers=False, packages=[])
    def save(path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = value if isinstance(value, bytes) else encode(value)
        path.write_bytes(raw)
        path.chmod(0o600)
        return raw
    def signed(raw, name, mime):
        digest = bytes.fromhex(sha(raw))
        payload = wire({1: name.encode(), 2: 1, 3: mime.encode(), 4: len(raw),
                        5: wire({1: digest, 2: len(raw)}), 6: digest})
        body = wire({1: 1, 2: bytes.fromhex(enrollment["publisher_key"]), 3: 1000, 4: 3000,
                     5: b"n" * 32, 6: 1, 7: bytes.fromhex(sha(payload)), 8: payload})
        return wire({1: body, 2: b"s" * 64})
    save(root / "source.txt", source)
    source_manifest = signed(source, "document-source", "text/plain")
    save(root / "source.manifest", source_manifest)
    enrollment["source_manifest_id"] = sha(source_manifest)
    supervisor = dict(child_reaped=True, network_access=False, gpu_access=False,
                      max_observed_rss_bytes=100, rss_limit_bytes=3 * 1024**3)
    def plan_for(text, ranges):
        return dict(version=1, source_bytes=len(text), source_sha256=sha(text),
            question_sha256=sha(check["QUESTION"].encode()), model_id=profile["model"]["model_id"],
            model_revision=profile["model"]["model_revision"], tokenizer_sha256=check["DOCUMENT"]["TOKENIZER"],
            prompt_limit=1024, parts=[dict(start=start, end=end, prompt_tokens=20) for start, end in ranges])
    plan = plan_for(source, [(0, split), (split, len(source))])
    save(root / "document-plan.json", plan)
    def dataset(ranges):
        return dict(version=2, visibility="public", license=enrollment["license"],
            source_manifest_hex=source_manifest.hex(), inference=[dict(question=check["QUESTION"],
                context=source[start:end].decode(), start=start, end=end) for start, end in ranges])
    def publication(path, data, name, mime=None):
        raw = save(path / "dataset.json", data)
        manifest = signed(raw, name, mime or check["DOCUMENT"]["PROFILE"])
        save(path / "dataset.manifest", manifest)
        save(path / "work/package-0000/dataset.json", raw)
        save(path / "work/package-0000/manifest.bin", manifest)
        save(path / "work/workflow.json", dict(provider_keys=keys, model_fingerprint=profile["fingerprint"]))
        return sha(manifest)
    observed = {}
    def job(path, data, manifest_id, number, provider, row, start, end, reason="eos", level=None):
        output = dict(sample_index=0, text=f"Synthetic output {number}", text_truncated=False,
            generated_tokens=256 if reason == "token_limit" else 3,
            generation=dict(version=1, stop_reason=reason, max_new_tokens=256, model_profile=profile["name"]))
        derived = dict(data, inference=[data["inference"][row]])
        binding = dict(job_id=f"{number:032x}", dataset_manifest_id=manifest_id, dataset_sha256=sha(encode(derived)),
            row_indices=[row], expires_unix_seconds=2000, task=dict(kind="answer_public_question_v1", question=check["QUESTION"]),
            model_fingerprint=profile["fingerprint"])
        handle = dict(provider_key=keys[provider], binding=binding,
            capabilities=dict(model=profile["model"], max_rows=1, max_job_seconds=600,
                model_fingerprint=profile["fingerprint"], public_inference_only=True))
        report = dict(mode="infer", status="ok", device="cpu", threads=2,
            dataset=dict(version=data["version"], sha256=binding["dataset_sha256"], source_manifest_sha256=sha(source_manifest)),
            model=dict(id=profile["model"]["model_id"], revision=profile["model"]["model_revision"],
                       files={"model.safetensors": profile["model"]["base_weights"]}),
            supervisor=supervisor, outputs=[output])
        report_json = encode(report).decode()
        status = dict(state="complete", binding=binding, report_json=report_json, report_sha256=sha(report_json.encode()))
        attempt = path / "work/package-0000/attempt-0000"
        save(attempt / f"job-{provider}.json", handle)
        save(attempt / f"receipt-{binding['job_id']}.json", dict(handle=handle, status=status))
        observed[binding["job_id"]] = dict(node=layout["provider_nodes"][provider], level=level)
        return dict(text=output["text"], provider_key=keys[provider], job_id=binding["job_id"],
            report_sha256=status["report_sha256"], package_manifest_id=manifest_id, model_fingerprint=profile["fingerprint"],
            output_index=0, source_start=start, source_end=end, generated_tokens=output["generated_tokens"],
            text_truncated=False, generation=output["generation"])
    data = dataset([(0, split), (split, len(source))])
    package = root / "package-0000"
    package_id = publication(package, data, "document-package-0000")
    enrollment["packages"].append(dict(manifest_id=package_id, dataset_sha256=sha(encode(data)), first_part=0, rows=2))
    originals = [job(package, data, package_id, 1, 0, 0, 0, split, "token_limit"),
                 job(package, data, package_id, 2, 1, 1, split, len(source))]
    parent = originals[0]
    parent_root = root / "refinement/leaf-0000"
    ranges = [(0, split // 2), (split // 2, split)]
    intent = dict(version=1, part_index=0, parent_sha256=sha(check["answer_bytes"](parent)),
        parent_report_sha256=parent["report_sha256"], parent_job_id=parent["job_id"],
        parent_source_start=0, parent_source_end=split, source_manifest_id=sha(source_manifest), source_sha256=sha(source),
        source_bytes=len(source), model_profile=profile["name"], model_fingerprint=profile["fingerprint"],
        publisher_key=enrollment["publisher_key"], provider_keys=keys, selected_at_unix_seconds=1000,
        expires_at_unix_seconds=3000, license=enrollment["license"], question_sha256=sha(check["QUESTION"].encode()),
        children=[dict(start=start, end=end, source_sha256=sha(source[start:end])) for start, end in ranges])
    save(parent_root / "intent.json", intent)
    children, replacements = [], []
    for index, (start, end) in enumerate(ranges):
        child_root = parent_root / f"child-{index}"
        child_plan = plan_for(source[start:end], [(0, end - start)])
        input_raw = save(child_root / "planner-input.json", dict(version=1, model_profile=profile["name"],
            visibility="public", license=enrollment["license"], document=source[start:end].decode(), question=check["QUESTION"]))
        save(child_root / "document-plan.json", child_plan)
        artifact = save(child_root / "tokenizer/document-plan.json", child_plan)
        save(child_root / "tokenizer-report.json", dict(mode="plan_document", status="ok", device="cpu",
            model_weights_loaded=False, updates_completed=0, dataset=dict(sha256=sha(input_raw)), supervisor=supervisor,
            artifacts=[dict(relative_path="document-plan.json", bytes=len(artifact), sha256=sha(artifact))]))
        child_data = dataset([(start, end)])
        child_id = publication(child_root, child_data, f"refined-leaf-0000-child-{index}")
        replacements.append(job(child_root, child_data, child_id, 3 + index, index, 0, start, end))
        children.append(dict(start=start, end=end, complete=True, answer_complete=True, package_manifest_id=child_id))
    frontier = replacements + originals[1:]
    group = root / "synthesis/level-01-group-0000"
    combined = "".join(answer["text"] + "\n" for answer in frontier).encode()
    synthesis_plan = plan_for(combined, [(0, len(combined))])
    _text, rows = check["DOCUMENT"]["SYNTHESIS"]["expected_rows"](frontier, synthesis_plan["parts"], check["QUESTION"], 0)
    save(group / "document-plan.json", synthesis_plan)
    parent_bytes = save(group / "parents.json", frontier)
    save(group / "group.json", dict(parents_sha256=sha(parent_bytes), source_manifest_id=sha(source_manifest), parent_offset=0, level=1))
    synthesis_data = dict(version=3, visibility="public", license=enrollment["license"], source_manifest_hex=source_manifest.hex(),
        level=1, claim_scope=check["DOCUMENT"]["SYNTHESIS"]["CLAIM"], model_profile=profile["name"], inference=rows)
    synthesis_id = publication(group / "package-0000", synthesis_data, "derived-l01-g0000-p0000",
                                check["DOCUMENT"]["SYNTHESIS"]["PROFILE"])
    final = job(group / "package-0000", synthesis_data, synthesis_id, 5, 0, 0, 0, len(source), level=1)
    original_answers = [dict(source_part=index, start=answer["source_start"], end=answer["source_end"],
        context_sha256=sha(source[answer["source_start"]:answer["source_end"]]),
        answer_status=answer["generation"]["stop_reason"], answer_complete=answer["generation"]["stop_reason"] == "eos",
        **{key: answer[key] for key in ("text", "provider_key", "job_id", "report_sha256", "package_manifest_id",
                                       "generated_tokens", "text_truncated", "generation")}) for index, answer in enumerate(originals)]
    result = dict(joining="hierarchical_peer_synthesis", execution_complete=True, complete=True, answer_complete=True,
        semantic_completeness_proven=False, source_sha256=sha(source), source_manifest_id=sha(source_manifest),
        license=enrollment["license"], public_question=check["QUESTION"], total_parts=2, packages=[{}], answers=original_answers,
        synthesized_answer=final, synthesis=dict(levels=[dict(level=1, complete=True, parents=3, answers=[final],
            groups=[dict(parts=1, input_sha256=sha(combined))])]),
        refinement=dict(version=1, enabled=True, complete=True, reason="complete", maximum_refined_leaves=16, split_levels=1,
            original_parts=2, eligible_leaves=1, refined_leaves=1, answers=frontier, parents=[dict(part_index=0,
                parent_report_sha256=parent["report_sha256"], parent_job_id=parent["job_id"], parent_source_start=0,
                parent_source_end=split, intent_sha256=sha(encode(intent)), complete=True, children=children)]))
    save(root / "document.json", enrollment)
    save(root / "result.json", result)
    fixture_input = dict(context=source.decode(), question=check["QUESTION"], license=enrollment["license"])
    if helpers is not None:
        helpers.update(source=source, source_manifest=source_manifest, enrollment=enrollment, profile=profile,
                       plan_for=plan_for, dataset=dataset, publication=publication, job=job, supervisor=supervisor)
    return check, fixture_input, layout, observed, save


def retained_deep_refinement_fixture(root):
    """Two-level synthetic retained receipts; deliberately not model/signature proof."""
    helper = {}
    check, fixture_input, layout, observed, save = retained_refinement_fixture(root, helper)
    source, enrollment, profile = helper["source"], helper["enrollment"], helper["profile"]
    encode, sha = check["encoded"], check["sha"]
    read = lambda path: json.loads(path.read_bytes())
    result = read(root / "result.json")
    parent_root = root / "refinement/leaf-0000"
    child_root = parent_root / "child-0"
    original_child = result["refinement"]["answers"][0]
    end = original_child["source_end"]
    failed = helper["job"](child_root, read(child_root / "dataset.json"), original_child["package_manifest_id"],
                           3, 0, 0, 0, end, "token_limit")
    nested = child_root / "refinement"
    ranges = [(0, end // 2), (end // 2, end)]
    intent = read(parent_root / "intent.json")
    intent.update(parent_sha256=sha(check["answer_bytes"](failed)), parent_report_sha256=failed["report_sha256"],
                  parent_job_id=failed["job_id"], parent_source_start=0, parent_source_end=end,
                  children=[dict(start=start, end=finish, source_sha256=sha(source[start:finish])) for start, finish in ranges])
    save(nested / "intent.json", intent)
    children, answers = [], []
    for index, (start, finish) in enumerate(ranges):
        destination = nested / f"child-{index}"
        plan = helper["plan_for"](source[start:finish], [(0, finish - start)])
        input_raw = save(destination / "planner-input.json", dict(version=1, model_profile=profile["name"],
            visibility="public", license=enrollment["license"], document=source[start:finish].decode(), question=check["QUESTION"]))
        save(destination / "document-plan.json", plan)
        raw = save(destination / "tokenizer/document-plan.json", plan)
        save(destination / "tokenizer-report.json", dict(mode="plan_document", status="ok", device="cpu",
            model_weights_loaded=False, updates_completed=0, dataset=dict(sha256=sha(input_raw)),
            artifacts=[dict(relative_path="document-plan.json", bytes=len(raw), sha256=sha(raw))], supervisor=helper["supervisor"]))
        data = helper["dataset"]([(start, finish)])
        manifest = helper["publication"](destination, data, f"refined-leaf-0000-child-{index}")
        answer = helper["job"](destination, data, manifest, 6 + index, index, 0, start, finish)
        answers.append(answer)
        children.append(dict(start=start, end=finish, complete=True, answer_complete=True, package_manifest_id=manifest,
            **{key: answer[key] for key in ("generation", "generated_tokens", "text_truncated")}))
    old_frontier = result["refinement"]["answers"]
    frontier = answers + old_frontier[1:]
    parent = result["refinement"]["parents"][0]
    parent.update(address=[], level=1, complete=False)
    for index, answer in enumerate((failed, old_frontier[1])):
        parent["children"][index].update(answer_complete=index == 1,
            **{key: answer[key] for key in ("generation", "generated_tokens", "text_truncated")})
    descendant = dict(part_index=0, address=[0], level=2, parent_report_sha256=failed["report_sha256"],
        parent_job_id=failed["job_id"], parent_source_start=0, parent_source_end=end,
        intent_sha256=sha(encode(intent)), complete=True, children=children)
    result["refinement"].update(version=2, split_levels=4, maximum_child_jobs=32, retained_splits=2,
        remaining_splits=14, remaining_rounds=30, deepest_level=2, unresolved_leaves=0, stop_reasons=[],
        source_admission_expires_unix_seconds=enrollment["expires_at_unix_seconds"], answers=frontier,
        descendants=[descendant])
    enrollment["refinement_levels"] = 4
    group = root / "synthesis/level-01-group-0000"
    combined = "".join(answer["text"] + "\n" for answer in frontier).encode()
    plan = helper["plan_for"](combined, [(0, len(combined))])
    _text, rows = check["DOCUMENT"]["SYNTHESIS"]["expected_rows"](frontier, plan["parts"], check["QUESTION"], 0)
    save(group / "document-plan.json", plan)
    parent_bytes = save(group / "parents.json", frontier)
    save(group / "group.json", dict(parents_sha256=sha(parent_bytes), source_manifest_id=enrollment["source_manifest_id"],
                                   parent_offset=0, level=1))
    data = dict(version=3, visibility="public", license=enrollment["license"], source_manifest_hex=helper["source_manifest"].hex(),
        level=1, claim_scope=check["DOCUMENT"]["SYNTHESIS"]["CLAIM"], model_profile=profile["name"], inference=rows)
    manifest = helper["publication"](group / "package-0000", data, "derived-l01-g0000-p0000", check["DOCUMENT"]["SYNTHESIS"]["PROFILE"])
    final = helper["job"](group / "package-0000", data, manifest, 5, 0, 0, 0, len(source), level=1)
    result.update(synthesized_answer=final, synthesis=dict(levels=[dict(level=1, complete=True, parents=4, answers=[final],
        groups=[dict(parts=1, input_sha256=sha(combined))])]))
    save(root / "document.json", enrollment)
    save(root / "result.json", result)
    return check, fixture_input, layout, observed, save


class CooperativeInventoryReadiness(unittest.TestCase):
    def setUp(self):
        self.check = runpy.run_path(str(HERE / "agent-cooperative-browser.py"))
        names = ("client", "bootstrap1", "bootstrap2", *(f"relay{i}" for i in range(6)), "exit", "exit2")
        self.peers = {name: "A" * 31 + chr(66 + i) for i, name in enumerate(names)}
        # Base58 excludes I; these are parser fixture identities, not real peers.
        self.peers["relay4"] = "Z" * 32
        self.expected = self.check["expected_inventory"](self.peers)
        self.lines = [f"{peer}\troles={role}\treachability=0" for peer, role in self.expected.items()]
        self.complete = ("\n".join(self.lines) + "\n").encode()

    def test_inventory_requires_all_exact_roles_without_claiming_reachability(self):
        ready = self.check["inventory_ready"]
        self.assertTrue(ready(self.complete, self.expected))
        bootstrap = f'{self.peers["bootstrap1"]}\troles=0b000\treachability=1\n'.encode()
        self.assertTrue(ready(self.complete + bootstrap, self.expected))
        for index in range(8):
            with self.subTest(index=index):
                self.assertFalse(ready("\n".join(self.lines[:index] + self.lines[index + 1:]).encode(), self.expected))
                mutated = self.lines.copy()
                mutated[index] = mutated[index].replace("roles=0b010", "roles=0b100") if index < 6 else mutated[index].replace("roles=0b100", "roles=0b010")
                self.assertFalse(ready("\n".join(mutated).encode(), self.expected))

    def test_inventory_rejects_duplicates_malformed_and_oversized_input(self):
        for raw in (self.complete + self.lines[0].encode(), self.complete + b"unstructured\n",
                    self.complete + b"\xff", b"x" * 1048577, self.complete.decode(),
                    self.complete.replace(b"\troles=", b"\tunknown=")):
            with self.subTest(kind=type(raw), length=len(raw)):
                self.assertFalse(self.check["inventory_ready"](raw, self.expected))
        for peers in ({}, dict(self.peers, exit=self.peers["relay0"]),
                      dict(self.peers, exit="bad/identity")):
            with self.assertRaises(ValueError):
                self.check["expected_inventory"](peers)

    def run_wait(self, responses, discovered=True):
        if discovered:
            self.check["select_trial"]("discovered-360m")
        elapsed, calls = [0.0], []
        def sleep(seconds):
            elapsed[0] += seconds
        def run(command, **options):
            calls.append((command, options))
            item = responses.pop(0) if len(responses) > 1 else responses[0]
            if item == "timeout":
                elapsed[0] += options["timeout"]
                raise subprocess.TimeoutExpired(command, options["timeout"])
            code, output, delay = item
            elapsed[0] += delay
            return subprocess.CompletedProcess(command, code, output)
        globals_ = self.check["await_inventory"].__globals__
        guard = mock.Mock()
        self.inventory_write = mock.Mock()
        with mock.patch.dict(globals_, read=lambda *_args: self.peers,
                             write=self.inventory_write,
                             JOBS=dict(self.check["JOBS"], guest_work=guard)), \
             mock.patch.object(self.check["time"], "monotonic", side_effect=lambda: elapsed[0]), \
             mock.patch.object(self.check["time"], "sleep", side_effect=sleep), \
             mock.patch.object(self.check["subprocess"], "run", side_effect=run):
            error = None
            try:
                self.check["await_inventory"](Path("/opt/va.inventory-unit-test"))
            except ValueError as caught:
                error = caught
        guard.assert_called_once()
        if discovered:
            self.inventory_write.assert_called_once()
            self.assertEqual(self.inventory_write.call_args.args[0],
                             Path("/opt/va.inventory-unit-test/agent-cooperative-browser-inventory.private"))
            self.inventory_record = self.inventory_write.call_args.args[1]
            self.assertIs(self.check["closed_inventory"](self.inventory_record), self.inventory_record)
        return error, elapsed[0], calls

    def test_readiness_waits_for_inventory_and_queries_only_client_peers(self):
        error, elapsed, calls = self.run_wait([(0, b"", 0), (0, self.lines[0].encode(), 0),
                                              (1, self.complete, 0), (0, self.complete, 0)])
        self.assertIsNone(error)
        self.assertEqual(len(calls), 4)
        self.assertAlmostEqual(elapsed, 0.3)
        self.assertTrue(self.inventory_record["ready"])
        self.assertEqual(self.inventory_record["query_nonzero"], 1)
        for command, options in calls:
            self.assertEqual(command, ["/opt/va.inventory-unit-test/bin/volparossa", "--control-socket",
                "/opt/va.inventory-unit-test/runtime-client/control/agent.sock", "peers"])
            self.assertEqual(options, dict(stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False, timeout=2))

    def test_query_timeouts_and_incomplete_inventory_do_not_extend_deadline(self):
        for response in ("timeout", (0, b"", 0), (1, self.complete, 0)):
            with self.subTest(response=response):
                self.check = runpy.run_path(str(HERE / "agent-cooperative-browser.py"))
                error, elapsed, calls = self.run_wait([response])
                self.assertIsInstance(error, ValueError)
                self.assertAlmostEqual(elapsed, 60)
                self.assertTrue(all(0 < options["timeout"] <= 2 for _, options in calls))
                self.assertLessEqual(len(calls), 601)
                self.assertFalse(self.inventory_record["ready"])
                self.assertEqual(self.inventory_record["attempts"], len(calls))

    def test_closed_inventory_exposes_only_fixed_role_presence_and_query_outcomes(self):
        incomplete = "\n".join(self.lines[:-1]).encode()
        error, _, _ = self.run_wait([(0, incomplete, 60)])
        self.assertIsInstance(error, ValueError)
        value = self.inventory_record
        self.assertEqual(value["last_query_outcome"], "partial")
        self.assertEqual(value["last_valid_presence"], dict.fromkeys(
            [f"relay{i}" for i in range(6)] + ["exit"], True) | {"exit2": False})
        encoded = json.dumps(value)
        self.assertTrue(all(peer not in encoded for peer in self.peers.values()))
        for change in ({"raw_stderr": "private"}, {"last_query_outcome": "private"},
                       {"attempts": 602}, {"last_valid_presence": {"unrecognized": True}},
                       {"last_valid_presence": {name: "private" for name in self.check["INVENTORY_ROLES"]}}):
            self.assertIsNone(self.check["closed_inventory"](dict(value, **change)))

    def test_late_complete_inventory_cannot_pass_and_legacy_does_not_query(self):
        error, elapsed, calls = self.run_wait([(0, self.complete, 60)])
        self.assertIsInstance(error, ValueError)
        self.assertEqual(elapsed, 60)
        self.check = runpy.run_path(str(HERE / "agent-cooperative-browser.py"))
        error, elapsed, calls = self.run_wait([(0, self.complete, 0)], discovered=False)
        self.assertIsInstance(error, ValueError)
        self.assertEqual((elapsed, calls), (0, []))

    def test_fixture_gate_precedes_connect_without_changing_its_retry_allowlist(self):
        jobs = (HERE / "agent-jobs-smoke.sh").read_text()
        gate = '''if [ "${agent_cooperative_browser_discovered:-no}" = yes ]; then
        # Unlike the full A01 scenario, agent-jobs skips its discovery barrier.'''
        start = jobs.index(gate)
        end = jobs.index("\n    fi", start)
        self.assertIn('agent_cooperative_browser_python await-inventory "$WORK"', jobs[start:end])
        self.assertTrue(jobs[end:].startswith("\n    fi\n    benchmark_select_route agent-jobs mptcp || fail JOBS_ROUTE_UNAVAILABLE"))
        selection = (HERE / "benchmark-selection.sh").read_text()
        retry = selection.split("a01_transient_connect_unavailable() {", 1)[1].split("\n}", 1)[0]
        self.assertEqual(re.findall(r"\b[A-Z_]+_UNAVAILABLE\b", retry), ["PRESELECTION_UNAVAILABLE",
            "NATIVE_PERMIT_UNAVAILABLE", "NATIVE_RELAY_READY_UNAVAILABLE", "NATIVE_HELPER_COMMIT_UNAVAILABLE",
            "NATIVE_PROBE_START_UNAVAILABLE", "NATIVE_PROBE_PROOF_UNAVAILABLE", "ROUTE_ADMISSION_UNAVAILABLE"])
        self.assertNotIn("NO_ELIGIBLE_PATHS", retry)

    def test_unavailable_inventory_exits_fixture_before_connect(self):
        jobs = (HERE / "agent-jobs-smoke.sh").read_text()
        start = jobs.index('    if [ "${agent_cooperative_browser_discovered:-no}" = yes ]; then',
                           jobs.index("agent_jobs_setup() {"))
        end = jobs.index("\n    benchmark_bind_slots", start)
        # Execute only the fixture's actual gate with fake read-only inventory
        # and Connect commands; no runner, network, root action or model starts.
        harness = '''set -eu
WORK=/unused
agent_cooperative_browser_discovered=$1
agent_cooperative_browser_python() { printf 'inventory\n'; return 1; }
fail() { printf '%s\n' "$1"; exit 86; }
benchmark_select_route() { printf 'connect\n'; }
'''
        for scenario, status, output in (("yes", 86, "inventory\nCOOPERATIVE_BROWSER_INVENTORY_UNAVAILABLE\n"),
                                          ("no", 0, "connect\n")):
            result = subprocess.run(["sh", "-c", harness + jobs[start:end], "inventory-gate-test", scenario],
                                    capture_output=True, text=True, check=False, timeout=5)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (status, output, ""))


class CooperativeBrowserProof(unittest.TestCase):
    def test_service_credentials_join_actual_mainpid_to_a_stable_proc_snapshot(self):
        raw = b"Name:\tfixture\nUid:\t1500 1500 1500 1500\nGid:\t1501 1501 1501 1501\nGroups:\t1501 1502\n"
        identity = dict(pid=75, start_ticks=99)
        with mock.patch.object(Path, "read_bytes", return_value=raw), \
                mock.patch.dict(CHECK["JOBS"], identity=mock.Mock(return_value=identity)), \
                mock.patch("subprocess.check_output", side_effect=["75\n", "75\n"]):
            self.assertEqual(CHECK["service_credentials"]("fixture.service"),
                             dict(Uid=(1500,) * 4, Gid=(1501,) * 4, Groups=(1501, 1502)))
        for pids, identities in ((["0\n"], [identity]),
                                 (["75\n", "76\n"], [identity, identity]),
                                 (["75\n"], [identity, dict(pid=75, start_ticks=100)])):
            with self.subTest(pids=pids, identities=identities), \
                    mock.patch.object(Path, "read_bytes", return_value=raw), \
                    mock.patch.dict(CHECK["JOBS"], identity=mock.Mock(side_effect=identities)), \
                    mock.patch("subprocess.check_output", side_effect=pids):
                with self.assertRaises(ValueError) as caught:
                    CHECK["service_credentials"]("fixture.service")
                self.assertEqual(CHECK["observer_invariant_reason"](caught.exception),
                                 "desktop_service_absent" if pids == ["0\n"] else "desktop_service_changed")

    def test_desktop_owner_receipt_is_closed_and_legacy_evidence_remains_readable(self):
        value = fixture()
        CHECK["check_evidence"](value, REVISION, value["provision"])
        owner = dict(version=1, separate_operator_uid=True, driver_operator_uid=True, broker_operator_uid=True,
            operator_groups_limited=True, core_service_uid=True, core_socket_policy=True,
            nonmember_core_socket_denied=True, operator_socket_private=True, core_signer_denied=True,
            core_passphrase_denied=True, core_task_input_denied=True, operator_account_removed=True,
            operator_group_removed=True, operator_home_removed=True, operator_socket_removed=True)
        value["desktop_owner"] = owner
        CHECK["check_evidence"](value, REVISION, value["provision"])
        invalid = [None, dict(owner, version=True), dict(owner, version=2), dict(owner, raw_path="private")]
        for key in owner.keys() - {"version"}:
            invalid.extend((dict(owner, **{key: False}), dict(owner, **{key: 1}),
                            {name: flag for name, flag in owner.items() if name != key}))
        for receipt in invalid:
            with self.subTest(receipt=receipt):
                value["desktop_owner"] = receipt
                with self.assertRaises(ValueError):
                    CHECK["check_evidence"](value, REVISION, value["provision"])

    def test_mail_worker_runtime_summarizes_verified_rows_by_stage(self):
        root = Path("/synthetic/task")
        reports = {
            index: dict(path=root / stage / "attempt-0000/receipt-0.json",
                        report=dict(elapsed_ms=elapsed, outputs=[dict(generated_tokens=tokens,
                                                                      text="private fixture")]))
            for index, (stage, elapsed, tokens) in enumerate((
                ("package-0000", 30, 20), ("refinement/leaf-0001", 40, 35),
                ("refinement/leaf-0002", 100, 50), ("synthesis/level-01-group-0000", 60, 10)))
        }
        summarize = CHECK["mail_worker_runtime"]
        validate = CHECK["check_mail_worker_runtime"]
        summary = summarize(root, reports)
        self.assertEqual(summary, dict(version=1, state="available", stages={
            "initial": dict(jobs=1, total_elapsed_ms=30, longest_elapsed_ms=30, generated_tokens=20),
            "refinement": dict(jobs=2, total_elapsed_ms=140, longest_elapsed_ms=100, generated_tokens=85),
            "synthesis": dict(jobs=1, total_elapsed_ms=60, longest_elapsed_ms=60, generated_tokens=10),
        }))
        validate(summary, len(reports), 512)
        for elapsed in (None, True, -1, 600_001):
            reports[0]["report"]["elapsed_ms"] = elapsed
            unavailable = summarize(root, reports)
            self.assertEqual(unavailable, dict(version=1, state="unavailable"))
            validate(unavailable, len(reports), 512)
        with self.assertRaises(ValueError):
            validate(summary, len(reports) + 1, 512)
        for mutation in (dict(longest_elapsed_ms=141), dict(generated_tokens=1025),
                         dict(jobs=True), dict(text="private fixture")):
            invalid = copy.deepcopy(summary)
            invalid["stages"]["refinement"].update(mutation)
            with self.assertRaises(ValueError):
                validate(invalid, len(reports), 512)

    def test_mail_evidence_binds_native_answer_source_providers_and_cleanup(self):
        check, value = discovered_fixture(client="mail")
        path, peers = value["path"], value["peers"]
        sampler = check["mail_route_sampler"]()
        initial = path["selected_route"]
        initial.update(exact_selected_exit=peers["exit"],
                       exact_selected_relays=[leg["relay_peer_id"] for leg in initial["paths"]])
        for leg, slot in zip(initial["paths"], initial["benchmark_slots"], strict=True):
            leg["state"] = 1
            slot["path_id"] = leg["path_id"]
        final = copy.deepcopy(initial)
        final["route_context_id"] = "c" * 32
        final["exact_selected_relays"][1] = peers["relay2"]
        final["benchmark_slots"][1].update(relay_node="relay2", relay_peer_id=peers["relay2"])
        final["paths"][1]["relay_peer_id"] = peers["relay2"]
        for leg in final["paths"]:
            leg["route_context_id"] = final["route_context_id"]
        path.update(initial_route=initial, selected_route=final)
        path["privacy"]["relay2"].update(client_leg_wireguard_data_datagrams=21, exit_leg_wireguard_data_datagrams=21)
        policy = check["mail_route_policy"](peers)
        coverage = sampler["Coverage"](10, policy)
        events = b"9\tlevel=1\tevent=TEST\tsession=\tpath=-\n"
        coverage.add(events)
        for index, (selection, broker) in enumerate(((initial, "relay2"), (final, "relay1"))):
            raw = "".join(f"context={leg['route_context_id']} path={leg['path_id']} relay={leg['relay_peer_id']} "
                          f"exit={leg['exit_peer_id']} state=1 rtt_us=0 bytes=0\n" for leg in selection["paths"]).encode()
            coverage.route(raw, json.dumps({"control_relay_peer_id": peers[broker]}).encode(), raw)
            for stamp in range(11 + 3 * index, 14 + 3 * index):
                events += (f"{stamp}\tlevel=1\tevent=MPTCP_EXIT_FLOW_COMPLETED\tsession="
                           f"{selection['route_context_id']}\tpath=-\n").encode()
            coverage.add(events)
        path["route_coverage"] = dict(version=1, gates=coverage.report(True), final_context_id=coverage.current_context,
            milestones_ms={name: i for i, name in enumerate(check["MAIL_ROUTE_MILESTONES"])})
        provider_fixture = BASE["BASE"]["fixture"]
        captures = {node: provider_fixture(control_node=node)["cases"]["complete"]["control"]
                    for node in ("relay0", "relay1", "relay2")}
        inactive = captures["relay0"]
        inactive["observed_frames"] = 0
        for stats in inactive["interface_statistics"].values():
            stats.update(observed_frames=0, packet_socket_packets=0)
        for stats in inactive["content_control_packets"].values():
            stats.update(inbound=0, outbound=0)
        value["path"]["control_candidates"] = captures
        result = value["result"]
        pins = check["mail_pins"]()
        xpi = "a" * 64
        value["provision"] = dict(pins, xpi_sha256=xpi)
        del value["cleanup"]["browser_root_removed"]
        value["cleanup"]["mail_root_removed"] = True
        fields = ("source_manifest_id", "package_count", "total_parts", "synthesis_levels",
                  "provider_keys", "execution_complete")
        value["panel"] = dict(broker="core-public-service", real_peer_execution=False, passed=True,
            native_answer=True, native_cancel=True, profile_removed=True, cleanup_confirmed=True,
            no_unapproved_connection=False, first_task_id="1" * 32, cancel_task_id="2" * 32,
            xpi_sha256=xpi, question_sha256=check["sha"](check["QUESTION"].encode()),
            context_sha256=result["source_sha256"], answer_sha256=result["output_sha256"],
            synthesis_levels=result["synthesis_levels"], contributing_peers=2,
            first_result=dict({name: result[name] for name in fields},
                selected_provider_keys=list(reversed(result["provider_keys"])), joining="hierarchical_peer_synthesis"))
        check["check_evidence"](value, REVISION)
        result["worker_runtime"] = dict(version=1, state="unavailable")
        check["check_evidence"](value, REVISION)
        for mutation in (
            lambda v: v["panel"].update(broker="synthetic-public-wire-fixture"),
            lambda v: v["panel"].update(answer_sha256="b" * 64),
            lambda v: v["panel"].update(cancel_task_id=v["panel"]["first_task_id"]),
            lambda v: v["panel"].update(private_data="message fixture"),
            lambda v: v["panel"]["first_result"].update(selected_provider_keys=["c" * 64, "d" * 64]),
            lambda v: v["provision"].update(revision="3" * 40),
            lambda v: v["observation"].update(observed_workers_ended=False),
            lambda v: v.update(scenario="agent-cooperative-browser-discovered"),
            lambda v: v["result"]["refinement"].update(exact_frontier_verified=False),
            lambda v: v["result"]["worker_runtime"].update(private_time_source="raw diagnostic"),
            lambda v: v["path"]["control_candidates"].pop("relay0"),
            lambda v: v["path"]["control_candidates"]["relay0"].update(packet_socket_drops=1),
            lambda v: v["path"]["control_candidates"]["relay1"].update(unexpected_provider_application_packets=1),
            lambda v: v["path"]["control_candidates"]["relay1"].update(
                content_control_pairs=v["path"]["control_candidates"]["relay2"]["content_control_pairs"]),
            lambda v: v["path"]["control_candidates"]["relay2"].update(truncated=True),
            lambda v: v["path"]["selected_route"].update(route_context_id="b" * 32),
            lambda v: v["path"]["initial_route"].update(route_context_id="b" * 32),
            lambda v: v["path"]["privacy"]["relay2"].update(exit_leg_wireguard_data_datagrams=0),
            lambda v: v["path"]["route_coverage"]["milestones_ms"].update(result_received=20),
            lambda v: v["path"]["route_coverage"].update(final_context_id=v["layout"]["route_context_id"]),
            lambda v: v["path"]["route_coverage"]["gates"]["exit_flow_contexts"][1].update(route_context_id="b" * 32),
            lambda v: v["path"]["route_coverage"]["gates"].update(exit_log_overlap_verified=False),
        ):
            bad = copy.deepcopy(value)
            mutation(bad)
            with self.assertRaises(ValueError):
                check["check_evidence"](bad, REVISION)
        with self.assertRaises(ValueError):
            check["check_evidence"](fixture(), REVISION)

    def test_mail_control_underlay_connects_both_suppliers_with_filters_installed_before_link_up(self):
        shell = (
            "set -eu\nR0=relay0 R1=relay1 R2=relay2 R4=relay4 R5=relay5\n"
            '. "$1/content-provider-smoke.sh"\n. "$1/agent-cooperative-browser.sh"\n'
            'ip() { printf \'ip %s\\n\' "$*"; }\n'
            'content_provider_filter_link() { printf \'filter %s\\n\' "$*"; }\n'
            "agent_cooperative_mail_control_underlay\n"
        )
        proc = subprocess.run(["sh", "-c", shell, "test", str(HERE.resolve())],
                              capture_output=True, text=True, timeout=3, check=True)
        lines = proc.stdout.splitlines()
        links = [line.split() for line in lines if "link add" in line]
        self.assertEqual(len(links), 6)
        self.assertEqual({(link[2], link[-1]) for link in links},
                         {(relay, peer) for relay in ("relay0", "relay1", "relay2") for peer in ("relay4", "relay5")})
        self.assertEqual(len({link[-3] for link in links}), 6)
        for _, _, relay, _, _, left, _, _, _, _, right, _, peer in links:
            for node, link in ((relay, left), (peer, right)):
                up = lines.index(f"ip -n {node} link set {link} up")
                filters = [index for index, line in enumerate(lines) if line.startswith(f"filter {node} ")
                           and line.split()[3] == link]
                self.assertEqual(len(filters), 1)
                self.assertLess(filters[0], up)
                self.assertTrue(any(f" dev {link} src " in line and line.startswith(f"ip -n {node} route add ")
                                    for line in lines[up + 1:]))

    def test_discovered_synthesis_requires_exact_nondefault_serialized_profile(self):
        # DerivedDataset serializes Smol360 explicitly; omission belongs only to
        # the historical 135M schema. Keep exact equality, not a subset check.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            check, fixture_input, layout, observed, save = retained_refinement_fixture(root)
            summary = check["retained_result"](root, fixture_input, layout, observed)
            self.assertTrue(summary["exact_native_receipts_verified"])
            dataset = root / "synthesis/level-01-group-0000/package-0000/dataset.json"
            original = json.loads(dataset.read_bytes())
            self.assertEqual(original["model_profile"], "smollm2-360m-v1")
            for profile in (None, "smollm2-135m-v1", "smollm2-1700m-v1"):
                changed = copy.deepcopy(original)
                if profile is None:
                    changed.pop("model_profile")
                else:
                    changed["model_profile"] = profile
                save(dataset, changed)
                with self.subTest(profile=profile), self.assertRaisesRegex(
                        ValueError, "synthesis published different frontier rows") as caught:
                    check["retained_result"](root, fixture_input, layout, observed)
                self.assertEqual(check["observer_invariant_reason"](caught.exception), "synthesis_dataset_binding")

    def test_deeper_refinement_requires_each_real_shaped_receipt_and_exact_descendant_intent(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            check, fixture_input, layout, observed, save = retained_deep_refinement_fixture(root)
            initial = {path: path.read_bytes() for path in root.rglob("*") if path.is_file()}
            summary = check["retained_result"](root, fixture_input, layout, observed)
            self.assertEqual(summary["refinement"], dict(version=2, enabled=True, applied=True, original_parts=2,
                refined_leaves=1, effective_parts=4, original_token_limited_outputs=1, exact_frontier_verified=True,
                retained_splits=2, deepest_level=2, intermediate_token_limited_outputs=1))
            self.assertEqual(summary["jobs"], 7)
            _check, evidence = discovered_fixture()
            evidence["result"]["refinement"] = summary["refinement"]
            evidence["result"]["jobs"] = summary["jobs"]
            check["check_evidence"](evidence, REVISION, evidence["provision"])
            wrong = copy.deepcopy(evidence)
            wrong["result"]["refinement"]["intermediate_token_limited_outputs"] = 0
            with self.assertRaises(ValueError):
                check["check_evidence"](wrong, REVISION, wrong["provision"])
            for path, raw in initial.items():
                self.assertEqual(path.read_bytes(), raw)
            for relative, change in (
                ("document.json", lambda value: value.update(refinement_levels=1)),
                ("result.json", lambda value: value["refinement"]["descendants"].clear()),
                ("result.json", lambda value: value["refinement"]["descendants"][0].update(address=[1])),
                ("result.json", lambda value: value["refinement"]["parents"][0]["children"][0].update(answer_complete=True)),
                ("result.json", lambda value: value["refinement"]["parents"][0].update(complete=True)),
                ("result.json", lambda value: value["refinement"].update(retained_splits=3)),
                ("refinement/leaf-0000/child-0/refinement/intent.json", lambda value: value.update(parent_report_sha256="0" * 64)),
                ("refinement/leaf-0000/child-0/refinement/intent.json", lambda value: value.update(expires_at_unix_seconds=4000)),
            ):
                for path, raw in initial.items():
                    save(path, raw)
                target = root / relative
                changed = json.loads(target.read_bytes())
                change(changed); save(target, changed)
                with self.subTest(relative=relative), self.assertRaises((ValueError, KeyError)):
                    check["retained_result"](root, fixture_input, layout, observed)

    def test_refinement_joins_real_shaped_receipts_without_relabelling_original_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            check, fixture_input, layout, observed, _save = retained_refinement_fixture(root)
            originals = {path: path.read_bytes() for path in (root / "package-0000").rglob("receipt-*.json")}
            summary = check["retained_result"](root, fixture_input, layout, observed)
            self.assertEqual(summary["refinement"], dict(version=1, enabled=True, applied=True,
                original_parts=2, refined_leaves=1, effective_parts=3, original_token_limited_outputs=1,
                exact_frontier_verified=True))
            self.assertEqual(summary["jobs"], 5)
            self.assertTrue(summary["answer_complete"])
            self.assertNotIn("Synthetic output", json.dumps(summary))
            result = json.loads((root / "result.json").read_bytes())
            self.assertEqual(result["answers"][0]["answer_status"], "token_limit")
            self.assertFalse(result["answers"][0]["answer_complete"])
            for path, raw in originals.items():
                self.assertEqual(path.read_bytes(), raw)

    def test_refinement_rejects_missing_or_mutated_frontier_receipts_and_authority(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            check, fixture_input, layout, observed, save = retained_refinement_fixture(root)
            initial = {path: path.read_bytes() for path in root.rglob("*") if path.is_file()}
            def modify(relative, mutation):
                path = root / relative
                value = json.loads(path.read_bytes())
                mutation(value)
                save(path, value)
            child = "refinement/leaf-0000/child-0"
            receipt = child + "/work/package-0000/attempt-0000/receipt-00000000000000000000000000000003.json"
            cases = [
                ("result.json", lambda v: v.pop("refinement")),
                ("result.json", lambda v: v["answers"][0].update(answer_complete=True, answer_status="eos")),
                ("result.json", lambda v: v["answers"][0].update(report_sha256="0" * 64)),
                ("result.json", lambda v: v["refinement"]["parents"].clear()),
                ("result.json", lambda v: v["refinement"]["parents"][0]["children"].pop()),
                ("result.json", lambda v: v["refinement"]["parents"][0].update(parent_job_id="f" * 32)),
                ("result.json", lambda v: v["refinement"]["parents"][0]["children"][0].update(answer_complete=False)),
                ("result.json", lambda v: v["refinement"]["answers"][0].update(source_start=1)),
                ("result.json", lambda v: v["refinement"]["answers"][1].update(source_start=0)),
                ("result.json", lambda v: v["refinement"]["answers"][0].update(provider_key="0" * 64)),
                ("result.json", lambda v: v["refinement"]["answers"][0].update(model_fingerprint="0" * 64)),
                ("result.json", lambda v: v["synthesized_answer"].update(text="invented answer")),
                ("document.json", lambda v: v.update(refine_incomplete=False)),
                ("refinement/leaf-0000/intent.json", lambda v: v.update(parent_sha256="0" * 64)),
                ("refinement/leaf-0000/intent.json", lambda v: v.update(expires_at_unix_seconds=4000)),
                (child + "/planner-input.json", lambda v: v.update(document="omitted original bytes")),
                (child + "/document-plan.json", lambda v: v.update(prompt_limit=2048)),
                (child + "/tokenizer-report.json", lambda v: v.update(model_weights_loaded=True)),
                (child + "/tokenizer-report.json", lambda v: v["artifacts"][0].update(sha256="0" * 64)),
                (child + "/work/workflow.json", lambda v: v["provider_keys"].reverse()),
                (child + "/work/package-0000/dataset.json", lambda v: v["inference"][0].update(start=1)),
                (receipt, lambda v: v["status"].update(state="cancelled")),
                (receipt, lambda v: v["status"].update(report_sha256="0" * 64)),
                ("synthesis/level-01-group-0000/parents.json", lambda v: v[0].update(text="failed parent substituted")),
                ("synthesis/level-01-group-0000/package-0000/dataset.json", lambda v: v["inference"][0].update(context="other source")),
            ]
            for relative, mutation in cases:
                with self.subTest(relative=relative, mutation=mutation):
                    for path, raw in initial.items():
                        save(path, raw)
                    modify(relative, mutation)
                    with self.assertRaises((ValueError, KeyError, IndexError)):
                        check["retained_result"](root, fixture_input, layout, observed)
            for path, raw in initial.items():
                save(path, raw)
            (root / receipt).unlink()
            with self.assertRaises((ValueError, KeyError, FileNotFoundError)):
                check["retained_result"](root, fixture_input, layout, observed)

    def test_refinement_rejects_an_actual_token_limited_child_despite_complete_flags(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            check, fixture_input, layout, observed, save = retained_refinement_fixture(root)
            path = root / "refinement/leaf-0000/child-0/work/package-0000/attempt-0000/receipt-00000000000000000000000000000003.json"
            receipt = json.loads(path.read_bytes())
            report = json.loads(receipt["status"]["report_json"])
            report["outputs"][0]["generation"]["stop_reason"] = "token_limit"
            report["outputs"][0]["generated_tokens"] = 256
            receipt["status"]["report_json"] = check["encoded"](report).decode()
            receipt["status"]["report_sha256"] = check["sha"](receipt["status"]["report_json"].encode())
            save(path, receipt)
            result = json.loads((root / "result.json").read_bytes())
            child = result["refinement"]["answers"][0]
            child.update(generation=report["outputs"][0]["generation"], generated_tokens=256,
                         report_sha256=receipt["status"]["report_sha256"])
            save(root / "result.json", result)
            with self.assertRaisesRegex(ValueError, "token-limited answer"):
                check["retained_result"](root, fixture_input, layout, observed)

    def test_discovered_source_is_a_longer_literal_prefix_without_changing_legacy_input(self):
        check, _value = discovered_fixture()
        source = (HERE.parents[1] / "README.md").read_bytes()
        for current, limit in ((CHECK, 3840), (check, 4096)):
            selected = current["source_excerpt"](source)
            expected = source[:limit].decode("utf-8", errors="ignore")
            self.assertEqual(selected, expected)
            self.assertEqual(selected.encode(), source[:len(selected.encode())])
            self.assertEqual(current["QUESTION"], CHECK["DOCUMENT"]["QUESTION"])
            with self.assertRaises(ValueError):
                current["source_excerpt"](source[:limit - 1])
        self.assertTrue(check["source_excerpt"](source).startswith(CHECK["source_excerpt"](source)))
        # An incomplete final code point is excluded, not replaced or padded.
        multibyte = b"a" * 4095 + "\u20ac".encode() + b"tail"
        self.assertEqual(check["source_excerpt"](multibyte).encode(), multibyte[:4095])
        self.assertEqual(CHECK["source_excerpt"](multibyte).encode(), multibyte[:3840])

    def test_discovered_trial_has_separate_profile_shape_and_unchanged_required_proofs(self):
        check, value = discovered_fixture()
        check["check_evidence"](value, REVISION, value["provision"])
        with self.assertRaises(ValueError):
            CHECK["check_evidence"](value, REVISION, value["provision"])
        with self.assertRaises(ValueError):
            check["check_evidence"](fixture(), REVISION, value["provision"])
        # Removing provenance must not reinterpret a smaller trial as the historical proof.
        without_contract = copy.deepcopy(value)
        for row in (without_contract, without_contract["input"], without_contract["result"]):
            for key in check["trial_fields"]():
                row.pop(key)
        with self.assertRaises(ValueError):
            CHECK["check_evidence"](without_contract, REVISION, value["provision"])
        for mutation in (
            lambda v: v.update(trial_contract="fixed-135m"),
            lambda v: v["input"].update(scenario="agent-cooperative-browser"),
            lambda v: v["result"].update(answer_complete=False),
            lambda v: v["result"].update(execution_complete=False),
            lambda v: v["result"].update(source_sha256="0" * 64),
            lambda v: v["result"].update(provider_keys=["1" * 64]),
            lambda v: v["result"].update(selected_provider_keys=["1" * 64, "3" * 64]),
            lambda v: v["result"].update(model_fingerprint="0" * 64),
            lambda v: v["result"].update(synthesis_levels=0),
            lambda v: v["result"].update(total_parts=1),
            lambda v: v["result"]["refinement"].update(exact_frontier_verified=False),
            lambda v: v["result"]["refinement"].update(original_token_limited_outputs=1),
            lambda v: v["panel"]["observed"].update(explicit_consent=False),
            lambda v: v["panel"]["observed"].update(scoped_cancel_confirmed=False),
            lambda v: v["model_provision"].update(download_bytes=523040250),
            lambda v: v["observation"]["completed_workers"][0].update(base_model_sha256=CHECK["JOBS"]["TRAIN"]["WEIGHT_HASH"]),
            lambda v: v["cleanup"].update(peer_brokers_stopped=False),
        ):
            bad = copy.deepcopy(value)
            mutation(bad)
            with self.assertRaises(ValueError):
                check["check_evidence"](bad, REVISION, value["provision"])

    def test_discovered_plan_preserves_exact_original_source_and_existing_profile_limits(self):
        check, _value = discovered_fixture()
        source = b"Explicit public source.\n" * 8
        model = check["selected_model"]()["model"]
        split = len(source) // 2
        plan = dict(version=1, source_bytes=len(source), source_sha256=check["sha"](source),
            question_sha256=check["sha"](check["QUESTION"].encode()), model_id=model["model_id"],
            model_revision=model["model_revision"], tokenizer_sha256=check["DOCUMENT"]["TOKENIZER"],
            prompt_limit=1024, parts=[dict(start=0, end=split, prompt_tokens=100),
                                     dict(start=split, end=len(source), prompt_tokens=100)])
        check["check_trial_plan"](plan, source)
        for mutation in (
            lambda v: v.update(prompt_limit=2048),
            lambda v: v.update(model_id="HuggingFaceTB/SmolLM2-135M-Instruct"),
            lambda v: v["parts"][1].update(start=split + 1),
            lambda v: v["parts"][1].update(end=len(source) - 1),
            lambda v: v["parts"][0].update(prompt_tokens=1025),
            lambda v: v.update(parts=[dict(start=0, end=len(source), prompt_tokens=100)]),
        ):
            bad = copy.deepcopy(plan)
            mutation(bad)
            with self.assertRaises(ValueError):
                check["check_trial_plan"](bad, source)
        # Real output is not involved: this is a rejection test for the selected EOS contract.
        output = dict(text="Fixture", text_truncated=False, generated_tokens=256,
            generation=dict(version=1, stop_reason="token_limit", max_new_tokens=256, model_profile="smollm2-360m-v1"))
        with self.assertRaises(ValueError):
            check["JOBS"]["TRAIN"]["check_generation"](output, require_eos=True, model_profile="smollm2-360m-v1")

    def test_discovered_selector_is_explicit_and_service_argv_has_no_fixed_peers(self):
        source = (HERE / "agent-cooperative-browser.sh").read_text()
        selector = bounded_selector(source, '\n    set -- --model-profile', '    cooperative_network=NetworkNamespacePath=')
        for flag, expected in (("no", ["--model-profile", "smollm2-135m-v1", "--provider-key", "peer-a", "--provider-key", "peer-b"]),
                               ("yes", ["--model-profile", "smollm2-360m-v1", "--discover-peers", "--refine-incomplete", "--refinement-levels", "4"])):
            inert = 'jobs_key_a=peer-a\njobs_key_b=peer-b\nagent_cooperative_browser_discovered="$1"\n' + selector + '\nprintf "%s\\0" "$@"\n'
            result = subprocess.run(["sh", "-c", inert, "test", flag], capture_output=True, timeout=3, check=True)
            self.assertEqual(result.stdout.decode().split("\0")[:-1], expected)
        for selector in ([], ["--trial", "discovered-360m"]):
            result = subprocess.run(["python3", "-B", str(HERE / "agent-cooperative-browser.py"), *selector, "export-names"],
                                    capture_output=True, text=True, timeout=5, check=True)
            self.assertEqual(result.stdout.splitlines(), list(CHECK["EXPORT_NAMES"]))
        rejected = subprocess.run(["python3", "-B", str(HERE / "agent-cooperative-browser.py"),
                                  "--trial", "arbitrary-model", "export-names"], capture_output=True, timeout=5)
        self.assertNotEqual(rejected.returncode, 0)

    def test_real_provision_and_broker_selectors_choose_one_unchanged_model_cohort(self):
        shell = (HERE / "agent-jobs-smoke.sh").read_text()
        prepare = bounded_selector(shell, '    set -- "$jobs_root"\n',
                                   '    agent_jobs_private "$jobs_prepare_command" "$@"')
        broker_body = shell.split('agent_jobs_broker() {', 1)[1].split('\n}\n', 1)[0]
        broker = bounded_selector(broker_body, '    set --\n',
                                  '    if [ "${agent_policy_assessment:-no}" = yes ]; then')
        for scenario in ("agent-cooperative-browser", "agent-cooperative-browser-discovered", "agent-cooperative-mail",
                         "agent-cooperative-code", "agent-cooperative-code-proposal"):
            discovered = scenario in ("agent-cooperative-browser-discovered", "agent-cooperative-mail")
            proposal = scenario == "agent-cooperative-code-proposal"
            initial = ('jobs_root=/fixture/jobs\nagent_cooperative_browser_discovered="$1"\n'
                       'agent_cooperative_code_proposal="$2"\n')
            expected = ["prepare-code-proposal" if proposal else "prepare", "/fixture/jobs"]
            if discovered:
                expected.append("smollm2-360m-v1")
            broker_expected = (["--model-profile", "smollm2-360m-v1"] if discovered else
                               ["--model-profile", "qwen3-0.6b-v1", "--code-proposal-v6"] if proposal else [])
            for selector, wanted in ((prepare + '\nprintf "%s\\0" "$jobs_prepare_command"\n', expected),
                                     (broker, broker_expected)):
                # Only execute actual argument-selection text, never install/systemd/model commands.
                command = initial + selector + '\nfor value do printf "%s\\0" "$value"; done\n'
                result = subprocess.run(["sh", "-c", command, "test", "yes" if discovered else "no",
                                         "yes" if proposal else "no"], env={"PATH": os.defpath},
                                        capture_output=True, timeout=3, check=True)
                got = result.stdout.decode().split("\0")[:-1] if result.stdout else []
                self.assertEqual(got, wanted)

    def test_argument_selector_rejects_missing_duplicate_and_executable_boundaries(self):
        start, stop = '    set -- "$jobs_root"\n', '    agent_jobs_private "$jobs_prepare_command" "$@"'
        source = (HERE / "agent-jobs-smoke.sh").read_text()
        for bad in (source.replace(start, ''), source.replace(stop, ''), source + start,
                    source + stop, stop + '\n' + start,
                    source.replace(start, start + '    install -d /must-not-run\n'),
                    source.replace(start, start + '    set -- "$(must-not-run)"\n')):
            with self.subTest(source=bad[:80]), mock.patch.object(subprocess, "run") as run:
                with self.assertRaises(AssertionError):
                    bounded_selector(bad, start, stop)
                run.assert_not_called()

    def test_observer_failure_is_retained_before_driver_interrupt_without_private_details(self):
        self.assertEqual(CHECK["observer_invariant_reason"](ValueError("actual worker mounts not isolated")),
                         "worker_mounts")
        self.assertEqual(CHECK["observer_invariant_reason"](ValueError("observed task workers still alive")),
                         "worker_cleanup")
        self.assertEqual(CHECK["observer_invariant_reason"](ValueError("observed worker ownership differs")),
                         "worker_ownership")
        self.assertIsNone(CHECK["observer_invariant_reason"](ValueError("PRIVATE_PROMPT /private/path")))
        self.assertIsNone(CHECK["observer_invariant_reason"](OSError("actual worker mounts not isolated")))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "agent-jobs-user/browser/build/cooperative-proof"
            output.mkdir(parents=True)
            (output / "pre-consent.json").write_text("{}")
            first = root / "synthetic-task"
            original = ValueError("PRIVATE_PROMPT /private/code.py key=do-not-export")
            def fail_scan(_work, _document, _layout, _brokers, observed):
                observed["PRIVATE_JOB_ID"] = {"private_path": "/private/code.py"}
                raise original
            jobs = dict(CHECK["JOBS"], guest_work=lambda _work: None,
                        identity=lambda pid: {"pid": pid}, broker_pid=lambda _node: 2,
                        alive=lambda _owner: True, worker_snapshot=lambda *_args: None)
            # Synthetic observer inputs only: no /proc, systemd, browser or worker is touched.
            with mock.patch.dict(CHECK["observe"].__globals__, {
                "JOBS": jobs, "read": lambda *_args: {"provider_nodes": ["peer-a"]},
                "marker": lambda *_args: None, "authorize": lambda *_args: None,
                "task_roots": mock.Mock(side_effect=[[], [first]]), "scan_workers": fail_scan,
            }):
                with self.assertRaises(ValueError) as raised:
                    CHECK["observe"](root, 1)
                self.assertIs(raised.exception, original)
            status_path = root / "agent-cooperative-browser-observer-status.private"
            expected = dict(version=1, phase="worker_scan", failure="invariant_or_unknown",
                            invariant_reason=None,
                            task_count=1, observed_workers=1, cancel_workers=0,
                            counts_saturated=False, driver_alive=True)
            self.assertEqual(CHECK["closed_observer"](status_path), dict(state="valid", status=expected))
            self.assertFalse((root / "agent-cooperative-browser-observation.json").exists())
            self.assertNotIn("PRIVATE", status_path.read_text())
            self.assertNotIn("/private", status_path.read_text())
            for mutation in (
                lambda value: value.update(phase="PRIVATE_PROMPT"),
                lambda value: value.update(failure="PRIVATE_PROMPT"),
                lambda value: value.update(invariant_reason="PRIVATE_PROMPT"),
                lambda value: value.update(private_path="/private/code.py"),
                lambda value: value.update(observed_workers=129),
                lambda value: value.update(task_count=True),
            ):
                invalid = dict(expected)
                mutation(invalid)
                status_path.write_text(json.dumps(invalid))
                self.assertEqual(CHECK["closed_observer"](status_path), dict(state="invalid"))
            # Failed diagnostic I/O must not replace the original observer failure.
            with mock.patch.dict(CHECK["observe"].__globals__, {
                "JOBS": jobs, "observe_inner": mock.Mock(side_effect=original),
                "write": mock.Mock(side_effect=OSError("PRIVATE_DIAGNOSTIC_PATH")),
            }):
                with self.assertRaises(ValueError) as raised:
                    CHECK["observe"](root, 1)
                self.assertIs(raised.exception, original)
        self.assertEqual(CHECK["closed_observer"](Path(temporary) / "absent"), dict(state="absent"))
        self.assertNotIn("agent-cooperative-browser-observer-status.private", CHECK["EXPORT_NAMES"])

    def test_preselection_allowlist_matches_exactly_five_existing_emitter_codes(self):
        source = (HERE.parents[1] / 'crates/volparossa-agent/src/discovery.rs').read_text()
        expected = {
            'PRESELECTION_SAMPLE_NO_EXIT', 'PRESELECTION_SAMPLE_INSUFFICIENT_RELAYS',
            'PRESELECTION_SAMPLE_INVALID_POLICY', 'PRESELECTION_SAMPLE_INVALID_SNAPSHOT',
            'PRESELECTION_SAMPLE_ENTROPY',
        }
        self.assertEqual(set(re.findall(r'"(PRESELECTION_SAMPLE_[A-Z_]+)"', source)), expected)
        self.assertEqual(set(CHECK['PRESELECTION_REASON_CODES']), expected)
        self.assertEqual(len(CHECK['PRESELECTION_REASON_CODES']), 5)

    def test_preselection_capture_is_closed_bounded_and_never_promotes_a_failed_run(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / 'logs-client.txt'
            parse = lambda: CHECK['closed_preselection_events'](path)
            self.assertEqual(parse()['uncertainty'], 'absent')
            def event(code):
                return f'101\tlevel=1\tevent={code}\tsession={"a" * 64}\tpath=2\n'
            no_exit, relays = 'PRESELECTION_SAMPLE_NO_EXIT', 'PRESELECTION_SAMPLE_INSUFFICIENT_RELAYS'
            path.write_text(event(no_exit) * 2 + event('UNRELATED_PRIVATE_SENTINEL'))
            path.chmod(0o600)
            value = parse()
            self.assertEqual(set(value), {'version', 'state', 'observed_reason', 'uncertainty',
                'scope', 'limit', 'records', 'counts', 'unrecognized_reason_records'})
            self.assertEqual(value['state'], 'known')
            self.assertEqual(value['observed_reason'], no_exit)
            self.assertEqual(value['records'], 3)
            self.assertEqual(value['counts'], dict.fromkeys(CHECK['PRESELECTION_REASON_CODES'], 0) | {no_exit: 2})
            self.assertEqual(value['unrecognized_reason_records'], 0)
            self.assertEqual(value['scope'], 'retained_client_log_ring_not_last_attempt_proof')
            self.assertNotIn('PRIVATE_SENTINEL', json.dumps(value))
            self.assertNotIn('a' * 64, json.dumps(value))
            for code in CHECK['PRESELECTION_REASON_CODES']:
                with self.subTest(reason=code):
                    path.write_text(event(code))
                    value = parse()
                    self.assertEqual(value['state'], 'known')
                    self.assertEqual(value['observed_reason'], code)
                    self.assertIsNone(value['uncertainty'])
                    self.assertEqual(value['counts'], dict.fromkeys(CHECK['PRESELECTION_REASON_CODES'], 0) | {code: 1})
                    self.assertEqual(value['unrecognized_reason_records'], 0)
                    self.assertEqual(value['scope'], 'retained_client_log_ring_not_last_attempt_proof')
                    self.assertNotIn('a' * 64, json.dumps(value))
            for content, uncertainty in (
                ('', 'no_signal'),
                (event(no_exit) + event(relays), 'ambiguous'),
                (event(no_exit) + event('PRESELECTION_SAMPLE_INVALID_SNAPSHOT'), 'ambiguous'),
                (event(no_exit) + event('PRESELECTION_SAMPLE_PRIVATE_SENTINEL'), 'unrecognized'),
                (event(no_exit) * 400, 'ring_at_capacity'),
                (event(no_exit) * 401, 'invalid'),
                ('PRIVATE_RAW_URL_OR_KEY', 'invalid'),
            ):
                with self.subTest(uncertainty=uncertainty):
                    path.write_text(content)
                    value = parse()
                    self.assertEqual(value['state'], 'unknown')
                    self.assertEqual(value['observed_reason'], 'unknown')
                    self.assertEqual(value['uncertainty'], uncertainty)
                    self.assertNotIn('PRIVATE', json.dumps(value))
            path.write_text(event(relays))
            CHECK['finalize'](root, REVISION, 1, True, 0, 'agent-jobs-source', 'JOBS_ROUTE_UNAVAILABLE')
            report = json.loads((root / 'agent-cooperative-browser-smoke.json').read_text())
            self.assertEqual(report['preselection_diagnostic']['observed_reason'], relays)
            self.assertFalse(report['success'])
            self.assertEqual(report['observed_blocker'], 'JOBS_ROUTE_UNAVAILABLE')
            with self.assertRaises(ValueError):
                CHECK['check_report'](report, REVISION)
        shell = (HERE / 'kvm-alpha-topology.sh').read_text()
        self.assertLess(shell.index('logs --limit 400 >"$WORK/logs-$cleanup_node.txt"'),
                        shell.index('agent_jobs_finalize_report "$original_status"'))
        self.assertNotIn('logs-client.txt', CHECK['EXPORT_NAMES'])

    def test_rpc_stage_counts_are_allowlisted_bounded_and_keep_ring_coverage_explicit(self):
        source = (HERE.parents[1] / 'crates/volparossa-agent/src/content/compute_remote.rs').read_text()
        self.assertEqual(CHECK['RPC_EVENT_CODES'], set(re.findall(r'COMPUTE_RPC_[A-Z_]+_FAILED', source)))
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'rpc-events.private'
            parse = lambda: CHECK['closed_rpc_events'](path, 100, 0)
            self.assertEqual(parse(), dict(state='absent'))
            def event(stamp, code):
                return f'{stamp}\tlevel=1\tevent={code}\tsession={"a" * 64}\tpath=2\n'
            text = event(99, 'COMPUTE_RPC_ROUTE_FLOW_FAILED') + event(101, 'COMPUTE_RPC_ROUTE_FLOW_FAILED')
            text += event(102, 'PRIVATE_UNKNOWN_CODE') + event(103, 'COMPUTE_RPC_ROUTE_SETUP_FAILED')
            path.write_text(text)
            path.chmod(0o600)
            value = parse()
            self.assertEqual(value['state'], 'valid')
            self.assertTrue(value['window_covers_baseline'])
            self.assertEqual(value['records'], 4)
            self.assertEqual(value['matching_failures'], 2)
            self.assertEqual(value['counts']['COMPUTE_RPC_ROUTE_FLOW_FAILED'], 1)
            self.assertEqual(value['counts']['COMPUTE_RPC_ROUTE_SETUP_FAILED'], 1)
            self.assertNotIn('PRIVATE', json.dumps(value))
            self.assertNotIn('a' * 64, json.dumps(value))
            path.write_text(event(101, 'COMPUTE_RPC_ROUTE_FLOW_FAILED'))
            self.assertFalse(parse()['window_covers_baseline'])
            self.assertEqual(CHECK['closed_rpc_events'](path, 100, 1), dict(state='query_failed'))
            for invalid in ('PRIVATE_DATA', event(101, 'COMPUTE_RPC_ROUTE_FLOW_FAILED') + event(100, 'COMPUTE_RPC_ROUTE_FLOW_FAILED'),
                            event(101, 'COMPUTE_RPC_ROUTE_FLOW_FAILED') * 1001, 'x' * 262145):
                path.write_text(invalid)
                self.assertEqual(parse(), dict(state='invalid'))
            path.write_text(text)
            path.chmod(0o644)
            self.assertEqual(parse(), dict(state='invalid'))
        shell = (HERE / 'agent-cooperative-browser.sh').read_text()
        self.assertLess(shell.index('logs --limit 1000'), shell.index('diagnostic "$WORK"'))
        self.assertNotIn('agent-cooperative-browser-rpc-events.private', CHECK['EXPORT_NAMES'])

    def test_discovery_diagnostic_keeps_expiry_connection_and_target_failures_distinct(self):
        # Synthetic producer events exercise the closed exporter, not a live lookup.
        # The Rust lookup retains its own authority/connection/target enforcement.
        cases = (
            'CONTENT_DISCOVERY_CONTROL_EXPIRED',
            'CONTENT_DISCOVERY_CONTROL_LIFETIME_SHORT',
            'CONTENT_DISCOVERY_CONTROL_CONNECTION_LOST',
            'CONTENT_DISCOVERY_RESPONSE_AUTHORITY_REJECTED',
            'CONTENT_DISCOVERY_CONNECTION_ABSENT',
            'CONTENT_DISCOVERY_RESPONSE_TARGETS_UNAVAILABLE',
            'CONTENT_EXACT_ADDRESS_UNAVAILABLE',
        )
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'rpc-events.private'
            def event(stamp, code):
                return f'{stamp}\tlevel=1\tevent={code}\tsession={"b" * 64}\tpath=2\n'
            for cause in cases:
                with self.subTest(cause=cause):
                    path.write_text(event(99, cause) + event(101, cause)
                        + event(102, 'COMPUTE_RPC_DISCOVERY_FAILED')
                        + event(103, 'CONTENT_DISCOVERY_COMPLETED')
                        + event(104, 'CONTENT_DISCOVERY_PRIVATE_UNKNOWN')
                        + event(105, 'CONTENT_PROVIDER_REGISTERED')
                        + event(106, 'CONTENT_PROVIDER_WITHDRAWN')
                        + event(107, 'CONTENT_PROVIDER_REGISTRATION_EXPIRED')
                        + event(108, 'CONTENT_PROVIDER_REGISTRATION_RETRY_PENDING')
                        + event(109, 'CONTENT_PROVIDER_REGISTRATION_RECOVERED')
                        + event(110, 'CONTENT_PROVIDER_REGISTRATION_FAILED'))
                    path.chmod(0o600)
                    value = CHECK['closed_rpc_events'](path, 100, 0)
                    self.assertEqual(value['state'], 'valid')
                    self.assertEqual(value['matching_failures'], 1)
                    self.assertEqual(value['counts']['COMPUTE_RPC_DISCOVERY_FAILED'], 1)
                    self.assertEqual(value['discovery_failure_events'], 1)
                    self.assertEqual({key: count for key, count in value['discovery_counts'].items() if count},
                                     {cause: 1})
                    self.assertEqual(value['provider_lifecycle_counts'], {
                        'CONTENT_PROVIDER_REGISTERED': 1, 'CONTENT_PROVIDER_WITHDRAWN': 1,
                        'CONTENT_PROVIDER_REGISTRATION_EXPIRED': 1,
                        'CONTENT_PROVIDER_REGISTRATION_RETRY_PENDING': 1,
                        'CONTENT_PROVIDER_REGISTRATION_RECOVERED': 1,
                        'CONTENT_PROVIDER_REGISTRATION_FAILED': 1})
                    self.assertNotIn('PRIVATE', json.dumps(value))
                    self.assertNotIn('b' * 64, json.dumps(value))
                    self.assertNotIn('CONTENT_DISCOVERY_COMPLETED', json.dumps(value))
            discovery = HERE.parents[1] / 'crates/volparossa-agent/src/discovery'
            producer_source = ((discovery / 'content.rs').read_text()
                + (discovery / 'content/exact.rs').read_text()
                + (discovery.parent / 'content.rs').read_text())
            producer_events = set(re.findall(r'"(CONTENT_[A-Z_]+)"', producer_source))
            self.assertTrue(CHECK['DISCOVERY_FAILURE_EVENT_CODES'] <= producer_events)
            self.assertTrue(CHECK['PROVIDER_LIFECYCLE_EVENT_CODES'] <= producer_events)
            self.assertTrue(set(cases) <= CHECK['DISCOVERY_FAILURE_EVENT_CODES'])
            self.assertTrue(CHECK['DISCOVERY_FAILURE_EVENT_CODES'].isdisjoint(CHECK['RPC_EVENT_CODES']))
            self.assertTrue(CHECK['PROVIDER_LIFECYCLE_EVENT_CODES'].isdisjoint(CHECK['DISCOVERY_FAILURE_EVENT_CODES']))

    def test_mail_relay_diagnostic_distinguishes_control_and_retained_exact_outcomes(self):
        project = CHECK["mail_route_diagnostic"]
        nodes = CHECK["MAIL_RELAYS"]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            peers = {node: f"PRIVATE_PEER_{node}" for node in nodes}
            status_path = root / "agent-cooperative-mail-current-control.private"
            (root / "a01-expected-peers.json").write_text(json.dumps(peers))
            (root / "agent-jobs-layout.json").write_text(json.dumps({"control_relay_peer_id": peers["relay0"]}))
            status_path.write_text(json.dumps({"control_relay_peer_id": peers["relay1"]}))

            def event(stamp, code):
                return f'{stamp}\tlevel=1\tevent={code}\tsession={"a" * 64}\tpath=2\n'

            for relay, records in (
                ("relay0", event(99, "CONTENT_EXACT_OFFER_ABSENT") + event(101, "CONTENT_EXACT_LOOKUP_DEADLINE")),
                ("relay1", event(102, "CONTENT_EXACT_OFFER_ABSENT") + event(103, "PRIVATE_UNKNOWN_CODE")),
                ("relay2", event(104, "CONTENT_EXACT_RPC_IO_FAILED")),
            ):
                path = root / f"agent-cooperative-mail-{relay}-events.private"
                path.write_text(records)
                path.chmod(0o600)
            jobs = dict(CHECK["JOBS"], guest_work=lambda _work: None)
            with mock.patch.dict(project.__globals__, JOBS=jobs):
                project(root, 100, 0, (0, 0, 124, 0, 0, 0))
            report = (root / "agent-cooperative-mail-route-diagnostic.json").read_text()
            value = json.loads(report)
            self.assertEqual(value["control_at_collection"], dict(
                state="observed", initial_relay="relay0", current_relay="relay1", initial_control_matches_current=False))
            self.assertEqual(tuple(value["relays"]), nodes)
            first = value["relays"]["relay0"]
            second = value["relays"]["relay1"]
            self.assertTrue(first["window_covers_baseline"])
            self.assertEqual(first["exact_lookup_counts"]["CONTENT_EXACT_OFFER_ABSENT"], 0)
            self.assertEqual(first["exact_lookup_counts"]["CONTENT_EXACT_LOOKUP_DEADLINE"], 1)
            self.assertFalse(second["window_covers_baseline"])
            self.assertEqual(second["exact_lookup_counts"]["CONTENT_EXACT_OFFER_ABSENT"], 1)
            self.assertEqual(value["relays"]["relay2"], dict(state="query_failed"))
            self.assertEqual(value["relays"]["relay3"], dict(state="absent"))
            self.assertNotIn("PRIVATE", report)
            self.assertNotIn("a" * 64, report)
            read_control = CHECK["closed_mail_control"]
            for peer, state in ((peers["relay0"], "observed"), ("PRIVATE_UNKNOWN_PEER", "outside_fixture"),
                                ("", "no_current_control"), (None, "invalid")):
                status_path.write_text(json.dumps({"control_relay_peer_id": peer}))
                control = read_control(root, 0)
                self.assertEqual(control["state"], state)
                if state == "observed":
                    self.assertIs(control["initial_control_matches_current"], True)
                self.assertNotIn("PRIVATE", json.dumps(control))
            self.assertEqual(read_control(root, 124), dict(state="query_failed", initial_relay="relay0"))

    def test_coordinator_diagnostic_retains_only_closed_stage_and_cleanup_facts(self):
        value = dict(version=1, phase='tokenization', execution_ok=False,
            error_class='io_permission', rpc=None, local_cleanup_confirmed=False,
            receipts=dict(phase='complete', handles=0, receipts=0, terminal=0, error='none', confirmed=True),
            cleanup_confirmed=False)
        CHECK['check_execution_diagnostic'](value)
        CHECK['check_execution_diagnostic'](dict(value, phase='refinement'))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / 'execution-diagnostic.json'
            self.assertEqual(CHECK['closed_execution'](path), dict(state='absent'))
            path.write_text(json.dumps(value))
            path.chmod(0o600)
            self.assertEqual(CHECK['closed_execution'](path), dict(state='valid', status=value))
            for mutation in (
                lambda v: v.update(question='PRIVATE_PROMPT'),
                lambda v: v.update(phase='PRIVATE_PROMPT'),
                lambda v: v.update(error_class='PRIVATE_PROMPT'),
                lambda v: v.update(cleanup_confirmed=True),
                lambda v: v['receipts'].update(handles=16385),
                lambda v: v['receipts'].update(path='/private/secret'),
                lambda v: v.update(rpc=dict(category='exchange_unconfirmed', phase='poll', raw='PRIVATE_PROMPT')),
            ):
                bad = copy.deepcopy(value)
                mutation(bad)
                path.write_text(json.dumps(bad))
                captured = CHECK['closed_execution'](path)
                self.assertEqual(captured, dict(state='invalid'))
                self.assertNotIn('PRIVATE_PROMPT', json.dumps(captured))
        peer = dict(value, phase='peer_execution', error_class='peer_rpc',
                    rpc=dict(category='broker_rejected', phase='submit', code='busy'))
        CHECK['check_execution_diagnostic'](peer)
        recovered = dict(value, version=2, phase='complete', execution_ok=True, execution_complete=False,
            answer_complete=False, reconciliation=dict(attempted=1, terminal_persisted=0, deadline_reached=True,
                error='peer_rpc', rpc=dict(category='exchange_unconfirmed', phase='poll')))
        CHECK['check_execution_diagnostic'](recovered)
        # A returned Result::Ok is not complete inference and expiry is not cleanup.
        self.assertTrue(recovered['execution_ok'])
        self.assertFalse(recovered['execution_complete'])
        self.assertFalse(recovered['cleanup_confirmed'])
        for mutate in (
            lambda v: v['reconciliation'].update(raw='PRIVATE_PROMPT'),
            lambda v: v['reconciliation'].update(terminal_persisted=2),
            lambda v: v['reconciliation']['rpc'].update(path='/private/secret'),
            lambda v: v.update(answer_complete=True),
        ):
            bad = copy.deepcopy(recovered)
            mutate(bad)
            with self.assertRaises(ValueError):
                CHECK['check_execution_diagnostic'](bad)

    def test_answer_counts_distinguish_execution_from_generation_without_exporting_content(self):
        row = dict(text="PRIVATE_ANSWER", generated_tokens=64, text_truncated=False,
                   generation=dict(version=1, stop_reason="eos", max_new_tokens=64))
        rows = [row, dict(row, generation=dict(row["generation"], stop_reason="token_limit")),
                dict(row, text_truncated=True), dict(row, text=" "), dict(text="PRIVATE_LEGACY"),
                dict(row, generation=dict(row["generation"], stop_reason="json_boundary"))]
        result = CHECK["answer_status_counts"](rows)
        self.assertEqual(result["state"], "valid")
        self.assertEqual(result["observed"], 6)
        self.assertEqual(result["counts"], dict(eos=1, token_limit=1, wire_truncated=1, empty=1,
                                               legacy_unknown=1, json_boundary=1, invalid_or_unknown=0))
        rows += [dict(row, answer_status="token_limit"), dict(row, generation={"stop_reason": "PRIVATE_REASON"})]
        result = CHECK["answer_status_counts"](rows)
        self.assertEqual(result["state"], "incomplete")
        self.assertEqual(result["counts"]["invalid_or_unknown"], 2)
        self.assertNotIn("PRIVATE", json.dumps(result))
        self.assertEqual(CHECK["answer_status_counts"](None), dict(state="absent"))
        self.assertEqual(CHECK["answer_status_counts"]({}), dict(state="invalid"))
        self.assertEqual(CHECK["answer_status_counts"]([row] * 16385), dict(state="invalid"))

    def test_pending_synthesis_diagnostic_keeps_submit_and_poll_without_job_data(self):
        synthesis = dict(reason="peer_work_pending", pending_work=dict(package=0),
                         levels=[dict(level=1, groups=[dict(group=0, complete=False)])])
        initial = dict(category="exchange_unconfirmed", phase="submit")
        observed = dict(category="broker_rejected", phase="poll", code="missing")
        with tempfile.TemporaryDirectory() as temporary:
            document = Path(temporary)
            project = lambda: CHECK["closed_first_synthesis_attempt"](document, synthesis, document.stat().st_uid)
            self.assertEqual(project(), dict(state="absent"))
            directory = document
            for name in ("synthesis", "level-01-group-0000", "package-0000", "work", "package-0000", "attempt-0000"):
                directory /= name
                directory.mkdir(mode=0o700)
            report = directory / "result.json"
            report.write_text(json.dumps(dict(version=1, operation="compute_ready_queue", never_submitted_rows=[1],
                jobs=[dict(state="unconfirmed", new_submission=True, diagnostic=observed,
                           submit_exchange_diagnostic=initial, handle="PRIVATE_JOB"),
                      dict(state="complete", new_submission=True, text="PRIVATE_ANSWER")])))
            report.chmod(0o600)
            self.assertEqual(project(), dict(state="valid", never_submitted_rows=1,
                             unconfirmed_new_handles=[dict(submit_exchange=initial, last=observed)]))
            report.chmod(0o640)
            self.assertEqual(project(), dict(state="invalid"))

    def test_retained_answer_diagnostic_is_additive_closed_and_explicit_about_missing_data(self):
        row = dict(text="PRIVATE_ANSWER", generated_tokens=64, text_truncated=False,
                   generation=dict(version=1, stop_reason="token_limit", max_new_tokens=64))
        value = dict(version=2, operation="compute_public_document", complete=False,
            execution_complete=True, answer_complete=False, interrupted=False,
            joining="hierarchical_peer_synthesis_incomplete", answers=[row],
            public_question="PRIVATE_QUESTION", provider_key="PRIVATE_ID", private_path="/PRIVATE_PATH",
            synthesis=dict(reason="worker_output_hit_token_limit", levels=[dict(level=1, answers=[row])]))
        with tempfile.TemporaryDirectory() as temporary:
            task = Path(temporary)
            project = lambda: CHECK["closed_answer_diagnostic"](task)
            self.assertEqual(project(), dict(state="absent"))
            document = task / "document"
            document.mkdir(mode=0o700)
            self.assertEqual(project(), dict(state="absent"))
            path = document / "result.json"
            def save(report):
                path.write_text(json.dumps(report))
                path.chmod(0o600)
            save(value)
            projected = project()
            self.assertEqual(projected["state"], "valid")
            status = projected["status"]
            self.assertTrue(status["execution_complete"])
            self.assertFalse(status["answer_complete"])
            self.assertEqual(status["synthesis"]["reason"], "worker_output_hit_token_limit")
            self.assertEqual(status["leaf_answers"]["counts"]["token_limit"], 1)
            self.assertEqual(status["synthesis"]["levels"][0]["answers"]["counts"]["token_limit"], 1)
            self.assertNotIn("PRIVATE", json.dumps(projected))
            # Existing consumers keep their exact execution status schema and meaning.
            original = dict(state="valid", status={"existing": "unchanged"})
            with mock.patch.dict(CHECK["coordinator_diagnostic"].__globals__, {
                    "task_roots": lambda _state: [task], "closed_execution": lambda _path: original}):
                entry = CHECK["coordinator_diagnostic"](task)["tasks"][0]
            self.assertEqual({key: entry[key] for key in original}, original)
            self.assertEqual(entry["answer_diagnostic"], projected)
            partial = copy.deepcopy(value)
            partial.pop("interrupted")
            partial["joining"] = "PRIVATE_JOINING"
            partial["synthesis"]["reason"] = "PRIVATE_REASON"
            partial["synthesis"]["levels"][0].pop("answers")
            save(partial)
            projected = project()
            self.assertEqual(projected["state"], "incomplete")
            self.assertIsNone(projected["status"]["interrupted"])
            self.assertIsNone(projected["status"]["joining"])
            self.assertIsNone(projected["status"]["synthesis"]["reason"])
            self.assertEqual(projected["status"]["synthesis"]["levels"][0]["answers"], dict(state="absent"))
            self.assertNotIn("PRIVATE", json.dumps(projected))
            for mutation in (lambda bad: bad.update(operation="PRIVATE_OPERATION"),
                             lambda bad: bad["synthesis"].update(levels=[dict(level=17)]),
                             lambda bad: bad["synthesis"].update(levels=[dict(level=1)] * 17)):
                bad = copy.deepcopy(value)
                mutation(bad)
                save(bad)
                self.assertEqual(project(), dict(state="invalid"))
            save(value)
            path.chmod(0o644)
            self.assertEqual(project(), dict(state="invalid"))
            path.unlink()
            outside = task / "outside.json"
            outside.write_text(json.dumps(value))
            outside.chmod(0o600)
            path.symlink_to(outside)
            self.assertEqual(project(), dict(state="invalid"))

    def test_refinement_diagnostic_keeps_original_failure_and_actual_child_metadata_distinct(self):
        generation = dict(version=1, stop_reason="token_limit", max_new_tokens=256, model_profile="smollm2-360m-v1")
        row = dict(text="PRIVATE_ANSWER", text_truncated=False, generation=generation)
        children = [dict(complete=True, answer_complete=False, generation=generation,
                         package_manifest_id="PRIVATE_MANIFEST", text_truncated=False),
                    dict(complete=True, answer_complete=True, generation=dict(generation, stop_reason="eos"))]
        refinement = dict(version=2, enabled=True, complete=False, reason="split_level_exhausted",
            stop_reasons=["split_level_exhausted"], split_levels=4, answers=[],
            parents=[dict(level=1, complete=False, parent_job_id="PRIVATE_JOB", children=children)],
            descendants=[dict(level=2, address=[0], complete=False, children=copy.deepcopy(children))])
        value = dict(version=2, operation="compute_public_document", complete=False, execution_complete=True,
            answer_complete=False, interrupted=False, joining="incomplete_fragment_answers",
            answers=[row, dict(row, generation=dict(generation, stop_reason="eos"))], refinement=refinement)
        with tempfile.TemporaryDirectory() as temporary:
            task = Path(temporary)
            (task / "document").mkdir(mode=0o700)
            path = task / "document/result.json"
            path.write_text(json.dumps(value)); path.chmod(0o600)
            original = path.read_bytes()
            projected = CHECK["closed_answer_diagnostic"](task)
            self.assertEqual(projected["state"], "valid")
            self.assertFalse(projected["status"]["answer_complete"])
            self.assertEqual(projected["status"]["leaf_answers"]["counts"]["token_limit"], 1)
            repair = projected["status"]["refinement"]["status"]
            self.assertEqual(repair["reason"], "split_level_exhausted")
            self.assertFalse(repair["complete"])
            self.assertEqual(repair["children_observed"], 4)
            self.assertEqual(repair["child_generation_counts"], dict(eos=2, json_boundary=0, token_limit=2,
                                                                     absent=0, invalid_or_unknown=0))
            self.assertEqual(repair["child_answer_complete"], dict(complete=2, incomplete=2, unknown=0))
            self.assertFalse(repair["nodes"][0]["children"][0]["answer_complete"])
            self.assertNotIn("PRIVATE", json.dumps(projected))
            self.assertNotIn("address", json.dumps(projected))
            self.assertEqual(path.read_bytes(), original)

    def test_refinement_diagnostic_absent_unknown_or_oversized_is_never_success(self):
        legacy = dict(version=1, enabled=True, complete=False, reason="children_incomplete", split_levels=1,
            answers=[], parents=[dict(complete=False, children=[dict(complete=True, answer_complete=False)])])
        self.assertEqual(CHECK["closed_refinement"](None), dict(state="absent"))
        projected = CHECK["closed_refinement"](legacy)
        self.assertEqual(projected["state"], "incomplete")
        self.assertEqual(projected["status"]["child_generation_counts"]["absent"], 1)
        self.assertFalse(projected["status"]["complete"])
        changed = copy.deepcopy(legacy)
        changed["reason"] = "PRIVATE_REASON"
        changed["parents"][0]["children"][0].update(answer_complete="true", generation={"stop_reason": "PRIVATE_END"})
        projected = CHECK["closed_refinement"](changed)
        self.assertEqual(projected["state"], "incomplete")
        self.assertIsNone(projected["status"]["reason"])
        self.assertEqual(projected["status"]["child_answer_complete"]["unknown"], 1)
        self.assertEqual(projected["status"]["child_generation_counts"]["invalid_or_unknown"], 1)
        self.assertNotIn("PRIVATE", json.dumps(projected))
        for changed in (dict(legacy, version=True), dict(legacy, parents=legacy["parents"] * 17),
                        dict(legacy, parents=[dict(children=[{}] * 3)])):
            self.assertEqual(CHECK["closed_refinement"](changed), dict(state="invalid"))

    def test_guest_account_home_is_created_only_when_absent_and_removed_only_when_owned_and_empty(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            home = root / "account-home"
            marker = CHECK["prepare_account_home"](home, os.geteuid(), os.getegid())
            self.assertTrue(marker["created"])
            self.assertEqual(home.stat().st_mode & 0o777, 0o700)
            existing = CHECK["prepare_account_home"](home, os.geteuid(), os.getegid())
            self.assertFalse(existing["created"])
            CHECK["cleanup_account_home"](home, existing)
            self.assertTrue(home.is_dir())
            keep = home / "do-not-remove"
            keep.write_text("unrelated data")
            with self.assertRaises(OSError):
                CHECK["cleanup_account_home"](home, marker)
            self.assertEqual(keep.read_text(), "unrelated data")
            keep.unlink()
            CHECK["cleanup_account_home"](home, marker)
            CHECK["cleanup_account_home"](home, marker)
            self.assertFalse(home.exists())
            home.symlink_to(root, target_is_directory=True)
            with self.assertRaises(ValueError):
                CHECK["prepare_account_home"](home, os.geteuid(), os.getegid())
            with self.assertRaises(ValueError):
                CHECK["cleanup_account_home"](home, marker)
            self.assertTrue(home.is_symlink())
        shell = (HERE / "agent-cooperative-browser.sh").read_text()
        self.assertLess(shell.index('account-home-prepare "$WORK"'), shell.index("--property=SetLoginEnvironment=yes"))
        cleanup = (HERE / "agent-jobs-smoke.sh").read_text().split("agent_jobs_cleanup() {", 1)[1]
        self.assertLess(cleanup.index("agent_jobs_stop"), cleanup.index("account-home-cleanup"))

    def test_failure_metadata_is_closed_and_account_transition_is_explicit(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "browser-status.json"
            self.assertEqual(CHECK["closed_status"](path), dict(state="absent"))
            value = dict(version=1, phase="wrapper-launch", failure="OS_ERROR")
            path.write_text(json.dumps(value))
            self.assertEqual(CHECK["closed_status"](path), dict(state="valid", status=value))
            for bad in (dict(value, context="PRIVATE"), dict(value, failure="PRIVATE"),
                        dict(value, phase="PRIVATE")):
                path.write_text(json.dumps(bad))
                self.assertEqual(CHECK["closed_status"](path), dict(state="invalid"))
        shell = (HERE / "agent-cooperative-browser.sh").read_text()
        self.assertIn("--property=SetLoginEnvironment=yes", shell)
        self.assertIn("--property=CapabilityBoundingSet= --property=AmbientCapabilities=", shell)
        self.assertIn('diagnostic "$WORK" "$cooperative_browser_status"', shell)
        jobs = (HERE / "agent-jobs-smoke.sh").read_text()
        stop = "agent_jobs_stop_unit() {" + jobs.split("agent_jobs_stop_unit() {", 1)[1].split("\n}\n", 1)[0] + "\n}\n"
        # Exercise the real allowlist without invoking host systemd or touching cgroups.
        doubles = '''
systemctl() {
    case "$*" in
        "show --property=LoadState --value "*) printf 'not-found\\n' ;;
        "show --property=ActiveState --value "*) printf 'inactive\\n' ;;
        "show --property=MainPID --value "*) printf '0\\n' ;;
        "reset-failed "*) return 0 ;;
        *) return 99 ;;
    esac
}
agent_jobs_cgroup_empty() { return 0; }
'''
        for unit, expected in (("volparossa-alpha-public-browser.service", 0),
                               ("volparossa-alpha-cooperative-browser.service", 0),
                               ("volparossa-agent.service", 1),
                               ("volparossa-alpha-public-browser-other.service", 1)):
            result = subprocess.run(["sh", "-c", doubles + stop + 'agent_jobs_stop_unit "$1"', "test", unit],
                                    capture_output=True, text=True, timeout=3, check=False)
            self.assertEqual(result.returncode, expected)

    def test_receipts_consent_and_two_real_peer_levels_cannot_be_substituted(self):
        value = fixture()
        CHECK["check_evidence"](value, REVISION, value["provision"])
        for mutation in (
            lambda e: e["panel"]["observed"].update(explicit_consent=False),
            lambda e: e["panel"]["observed"].update(scoped_cancel_confirmed=False),
            lambda e: e["panel"]["observed"].update(cancel_task_id=1),
            lambda e: e["panel"]["observed"]["first_result"].update(output_sha256="0" * 64),
            lambda e: e["observation"].update(no_dispatch_before_consent=False),
            lambda e: e["observation"].update(cancelled_workers=[]),
            lambda e: e["observation"].update(observed_synthesis_levels=[0]),
            lambda e: e["observation"]["completed_workers"][0].update(base_model_sha256="0" * 64),
            lambda e: e["result"].update(exact_native_receipts_verified=False),
            lambda e: e["panel"].update(browser_source_sha256={}),
            lambda e: e["panel"].update(interfaces=["lo", "eth0"]),
            lambda e: e["path"]["privacy"]["client"].update(direct_client_exit_packets=1),
            lambda e: e["path"]["gates"].update(exit_mptcp_tls_completed=0),
            lambda e: e["cleanup"].update(public_service_stopped=False),
            lambda e: e["private_cleanup"].update(publisher_key_removed=False),
            lambda e: e.update(answer_correctness_proven=True),
        ):
            bad = copy.deepcopy(value); mutation(bad)
            with self.assertRaises(ValueError):
                CHECK["check_evidence"](bad, REVISION, value["provision"])

    def test_exact_export_set_matches_closed_timeout_collector(self):
        source = (HERE / "run-alpha-topology-vm.sh").read_text()
        collector = source.split("<<'GUEST_DIAGNOSTICS_PYTHON'\n", 1)[1].split("\nGUEST_DIAGNOSTICS_PYTHON\n", 1)[0]
        module = {"__name__": "cooperative_collect_test"}
        exec(compile(collector, "guest_diagnostics", "exec"), module)
        names = set(CHECK["EXPORT_NAMES"])
        self.assertIn("agent-cooperative-browser-route-diagnostic.json", names)
        extras = {"host-state-before.json", "host-state-after.json", "guest-exit-status", "current-phase"}
        self.assertEqual(names | extras, module["COOPERATIVE_BROWSER_NAMES"])
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); home = root / "home"; out = home / "alpha-output"
            out.mkdir(parents=True)
            (home / "guest-phase.txt").write_text("topology\n")
            for name in names | extras:
                (out / name).write_text("{}\n")
            for name in ("runner.stdout", "agent-jobs-private.log", "agent-cooperative-browser-driver.log",
                         "agent-cooperative-browser-rpc-events.private",
                         "agent-jobs-connect.err", "agent-jobs-paths.txt",
                         "agent-cooperative-browser-route-diagnostic.part",
                         "input.json", "identity.key", "passphrase"):
                (out / name).write_text("PRIVATE_DO_NOT_EXPORT\n")
            for scenario in ("agent-cooperative-browser", "agent-cooperative-browser-discovered"):
                archive = module["collect"](home, root / "absent", REVISION, scenario, 1,
                                            root / "cgroups", root / "proc")
                with tarfile.open(archive) as bundle:
                    self.assertEqual(set(bundle.getnames()), {f"published/{name}" for name in names | extras}
                                     | {"driver/guest-phase.txt", "vm-incomplete.json"})
                    for member in bundle.getmembers():
                        self.assertNotIn(b"PRIVATE_DO_NOT_EXPORT", bundle.extractfile(member).read())

    def test_preview_and_inner_driver_are_nonmutating_and_syntactically_valid(self):
        for name in ("run-alpha-topology-vm.sh", "kvm-alpha-topology.sh"):
            for scenario in ("agent-cooperative-browser", "agent-cooperative-browser-discovered", "agent-cooperative-mail"):
                result = subprocess.run(["sh", str(HERE / name), "--preview", "--scenario", scenario],
                                        capture_output=True, text=True, timeout=5, check=True)
                self.assertIn("PREVIEW ONLY", result.stdout)
                self.assertIn("cooperative", result.stdout.lower())
        source = (HERE / "run-alpha-topology-vm.sh").read_text()
        driver = source.split("<<'GUEST_DRIVER_SCRIPT'\n", 1)[1].split("\nGUEST_DRIVER_SCRIPT\n", 1)[0]
        subprocess.run(["sh", "-n"], input=driver, text=True, check=True)
        export_blocks = re.findall(r'^((?:if|elif) [^\n]+; then)\n(.*?)(?=^elif |^fi$)', driver,
                                   re.MULTILINE | re.DOTALL)
        matching = [(gate, body) for gate, body in export_blocks if 'cooperative-export.list' in body]
        self.assertEqual(len(matching), 1)
        gate, selected_export = matching[0]
        # Execute this branch independently even when another closed exporter
        # precedes it in the guest driver's existing if/elif chain.
        gate = re.sub(r'^elif ', 'if ', gate, count=1)
        condition = r'\[ "\$scenario" = [a-z-]+ \]'
        self.assertRegex(gate, r'^if ' + condition + r'(?: \|\| ' + condition + r')*; then$')
        cohorts = {"agent-cooperative-browser", "agent-cooperative-browser-discovered", "agent-cooperative-mail",
                   "agent-cooperative-code", "agent-cooperative-code-proposal"}
        selected_cohorts = re.findall(r'= ([a-z-]+) \]', gate)
        self.assertEqual(len(selected_cohorts), len(cohorts))
        self.assertEqual(set(selected_cohorts), cohorts)
        for scenario in sorted(cohorts) + ["protected-quote", "transaction-abci", "agent-public-document", "agent-jobs", "unknown", ""]:
            script = 'set -eu\nscenario=$1\n' + gate + '\n printf selected\nelse\n printf rejected\nfi\n'
            result = subprocess.run(["sh", "-c", script, "test", scenario], env={"PATH": os.defpath},
                                    capture_output=True, text=True, timeout=3, check=True)
            self.assertEqual(result.stdout, "selected" if scenario in cohorts else "rejected")
        self.assertIn('"tests/integration/$scenario.py" export-names', selected_export)
        self.assertIn('agent-cooperative-browser.py --trial discovered-360m', selected_export)
        self.assertIn('agent-cooperative-browser.py --client mail', selected_export)
        self.assertIn("libgtk-3-0t64", driver)
        selector = runpy.run_path(str(HERE / "test-cooperative-code-vm-contract.py"))["selected_topology_argv"]
        for scenario in ("agent-cooperative-browser", "agent-cooperative-browser-discovered", "agent-cooperative-mail"):
            argv = selector(scenario)
            self.assertEqual(argv[argv.index("--scenario") + 1], scenario)
            self.assertNotIn("--code-bundle", argv)
        workflow = (HERE.parents[1] / ".github/workflows/alpha-topology.yml").read_text()
        self.assertIn('agent-cooperative-browser.py --trial discovered-360m report "$report" "$GITHUB_SHA"', workflow)


if __name__ == "__main__":
    unittest.main()
