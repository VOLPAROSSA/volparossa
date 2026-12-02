# SPDX-License-Identifier: GPL-3.0-only

import copy
import hashlib
import json
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CHECK = runpy.run_path(str(HERE / "agent-public-answer-facts.py"))
SMOKE = runpy.run_path(str(HERE / "agent-public-answer-facts-smoke.py"))
WORKER = runpy.run_path(str(ROOT / "workers/volparossa-ml/worker.py"))
CORPUS = CHECK["read_json"](HERE / "public-answer-facts.json", 16384)
PINS = CHECK["read_json"](ROOT / "workers/volparossa-ml/model-pins-360m.json", 65536)
REVISION = "a" * 40


class PublicAnswerFacts(unittest.TestCase):
    def test_incomplete_collection_excludes_generic_logs_from_archive(self):
        source = (HERE / "run-alpha-topology-vm.sh").read_text()
        code = source.split("<<'GUEST_DIAGNOSTICS_PYTHON'\n", 1)[1].split("\nGUEST_DIAGNOSTICS_PYTHON", 1)[0]
        module = dict(__name__="public_answer_facts_diagnostics")
        exec(compile(code, "public_answer_facts_diagnostics", "exec"), module)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            home = root / "home"
            published = home / "alpha-output"
            published.mkdir(parents=True)
            (home / "cargo-build.log").write_text("discarded driver output")
            (home / "guest-phase.txt").write_text("agent-public-answer-facts\n")
            (published / "current-phase").write_text("cli-build\n")
            (published / "runner.stderr").write_text("discarded runner output")
            (published / "host-state-before.json").write_text("{}")
            archive = module["collect"](home, root / "opt", REVISION, "agent-public-answer-facts", 1,
                                        cgroups=root / "cgroups", proc=root / "proc")
            with tarfile.open(archive, "r:gz") as evidence:
                self.assertEqual(set(evidence.getnames()), {
                    "driver/guest-phase.txt", "published/current-phase", "vm-incomplete.json"})

    def test_only_closed_failure_evidence_can_be_exported_without_passing(self):
        report = dict(SMOKE["identity"](REVISION), success=False, phase="cli-build")
        SMOKE["check_report"](report, REVISION, allow_failure=True)
        with self.assertRaises(ValueError):
            SMOKE["check_report"](report, REVISION)
        for mutation in (dict(answer="private text"), dict(phase="unknown")):
            with self.assertRaises(ValueError):
                SMOKE["check_report"](dict(report, **mutation), REVISION, allow_failure=True)

    def test_artifact_verifier_rejects_answer_text_and_mismatched_runtime_identity(self):
        fixed_revision = SMOKE["FIXTURE_REVISION"]
        model_sha = CHECK["files_identity"](CHECK["model_files"](PINS))
        cases = [
            dict(case=case["id"], dataset_sha256=hashlib.sha256(CHECK["dataset"](case, fixed_revision)).hexdigest(),
                 answer_sha256="b" * 64, model_files_sha256=model_sha,
                 prompt_revision=WORKER["ANSWER_PROMPT_REVISION"], generated_tokens=100, status="scored",
                 fields=dict.fromkeys(case["expected"], "correct"))
            for case in CORPUS["cases"]
        ]
        artifact = dict(SMOKE["identity"](REVISION), success=True, cases=cases,
                        host_state={"before_sha256": "c" * 64, "after_sha256": "c" * 64})
        SMOKE["check_report"](artifact, REVISION)
        for mutation in (dict(answer="private text"), dict(model_files_sha256="0" * 64),
                         dict(prompt_revision="different")):
            changed = copy.deepcopy(artifact)
            changed["cases"][0].update(mutation)
            with self.assertRaises(ValueError):
                SMOKE["check_report"](changed, REVISION)

    def test_exact_inputs_pass_the_real_worker_validator_without_reference_labels(self):
        for case in CORPUS["cases"]:
            with self.subTest(case=case["id"]):
                prepared = json.loads(CHECK["dataset"](case, REVISION))
                WORKER["validate_dataset"](prepared, "infer", CHECK["PROFILE"])
                self.assertEqual(prepared["inference"][0]["context"], case["source"])
                self.assertEqual(prepared["train"], [])
                self.assertNotIn("expected", prepared["inference"][0])

    def test_grade_distinguishes_unknown_false_zero_missing_and_bad_shape(self):
        expected = {"quantity": 0, "eligible": False, "price": None}
        grade = CHECK["scores"]
        self.assertEqual(grade('{"quantity":false,"eligible":false}', expected),
                         {"quantity": "incorrect", "eligible": "correct", "price": "missing"})
        self.assertEqual(grade('{"quantity":0,"eligible":0,"price":0}', expected),
                         {"quantity": "correct", "eligible": "incorrect", "price": "incorrect"})
        self.assertIsNone(grade('{"price":null,"price":0}', expected))
        self.assertIsNone(grade('{"price":NaN}', expected))
        self.assertIsNone(grade('{"private":"not a requested field"}', expected))

    def test_report_binds_dataset_and_model_and_exports_no_answer_text(self):
        case = CORPUS["cases"][-1]
        raw = CHECK["dataset"](case, REVISION)
        files = {row["path"]: {key: row[key] for key in ("bytes", "sha256")} for row in PINS["files"]}
        raw_answer = '{"packed_bookmarks":46,"includes_loose":false,"spending":null,"purchase_prices_available":false}'
        report = dict(version=1, kind="result", mode="infer", status="ok", device="cpu", threads=2,
            dataset=dict(sha256=hashlib.sha256(raw).hexdigest(), bytes=len(raw), visibility="public", license="GPL-3.0-only",
                         source_revision=REVISION, training_examples=0, heldout_examples=1, inference_examples=1),
            model=dict(id=PINS["model_id"], revision=PINS["revision"], files=files),
            backend_versions=dict(CHECK["BACKENDS"]), updates_completed=0,
            supervisor=dict(version=1, sandbox="bubblewrap-private-user-net-pid-ipc-mount",
                child_reaped=True, network_access=False, gpu_access=False, spare_capacity=False,
                pause_extends_deadline=False, deadline_seconds=600, rss_limit_bytes=3 * 1024**3,
                max_observed_rss_bytes=1024**3),
            answer_prompt_revision="public-source-parts-v2",
            outputs=[dict(sample_index=0, text=raw_answer, text_truncated=False, generated_tokens=100,
                generation=dict(version=1, stop_reason="eos", model_profile=CHECK["PROFILE"], max_new_tokens=256))])
        assessment = CHECK["assess"](case, REVISION, report, PINS)
        self.assertEqual(assessment["status"], "scored")
        self.assertEqual(set(assessment["fields"].values()), {"correct"})
        self.assertNotIn("text", assessment)
        self.assertNotIn(raw_answer, json.dumps(assessment))
        report["outputs"][0]["generation"]["stop_reason"] = "token_limit"
        report["outputs"][0]["generated_tokens"] = 256
        stopped = CHECK["assess"](case, REVISION, report, PINS)
        self.assertEqual((stopped["status"], stopped["fields"]), ("token_limit", None))
        with self.assertRaises(ValueError):
            CHECK["assess"](case, "b" * 40, report, PINS)
        for mutate in (
            lambda value: value["supervisor"].update(network_access=True),
            lambda value: value["supervisor"].update(deadline_seconds=601),
            lambda value: value["supervisor"].update(rss_limit_bytes=4 * 1024**3),
            lambda value: value["backend_versions"].update(torch="other"),
            lambda value: value["model"]["files"]["tokenizer.json"].update(sha256="0" * 64),
            lambda value: value["outputs"][0]["generation"].update(version=True),
        ):
            changed = copy.deepcopy(report)
            mutate(changed)
            with self.assertRaises(ValueError):
                CHECK["assess"](case, REVISION, changed, PINS)


if __name__ == "__main__":
    unittest.main()
