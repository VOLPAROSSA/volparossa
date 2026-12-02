# SPDX-License-Identifier: GPL-3.0-only

import copy
import hashlib
import json
from pathlib import Path
import runpy
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CHECK = runpy.run_path(str(HERE / "agent-public-answer-facts.py"))
WORKER = runpy.run_path(str(ROOT / "workers/volparossa-ml/worker.py"))
CORPUS = CHECK["read_json"](HERE / "public-answer-facts.json", 16384)
PINS = CHECK["read_json"](ROOT / "workers/volparossa-ml/model-pins-360m.json", 65536)
REVISION = "a" * 40


class PublicAnswerFacts(unittest.TestCase):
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
