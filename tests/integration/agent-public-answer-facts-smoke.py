# SPDX-License-Identifier: GPL-3.0-only

import hashlib
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SCORE = runpy.run_path(str(HERE / "agent-public-answer-facts.py"))
TRAIN = runpy.run_path(str(HERE / "agent-training-smoke.py"))
FIXTURE_REVISION = "6723ec28087661752f8742f504dca28c2e23c2cb"
CORPUS_SHA256 = "c290fbff80c51b62128e78af57f92fa7cf800f85c649cefd4a1da5d38906dc77"
BUDGET_BYTES = 3 * 1024**3
PROFILE = SCORE["PROFILE"]
FILENAME = "agent-public-answer-facts-smoke.json"
OUTPUT = Path("/home/vpci/alpha-output")
CLI = "/home/vpci/target/debug/volparossa"
MODEL_PINS = ROOT / "workers/volparossa-ml/model-pins-360m.json"
PHASES = ("guest-packages", "cli-build", "public-answer-facts")
require = TRAIN["require"]


def fixtures() -> dict:
    path = HERE / "public-answer-facts.json"
    require(TRAIN["file_hash"](path, 16384)["sha256"] == CORPUS_SHA256, "frozen corpus changed")
    return SCORE["read_json"](path, 16384)


def sha256(value: dict) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def identity(revision: str) -> dict:
    require(re.fullmatch(r"[a-f0-9]{40}", revision) is not None, "invalid source revision")
    return dict(report_kind="volparossa-public-answer-facts", version=1, source_revision=revision,
                fixture_revision=FIXTURE_REVISION, corpus_sha256=CORPUS_SHA256)


def failure(output: Path, revision: str, phase: str) -> None:
    TRAIN["guest_guard"]()
    require(phase in PHASES and output == OUTPUT, "invalid failure scope")
    TRAIN["write"](output / FILENAME, dict(identity(revision), success=False, phase=phase))


def check_report(value: dict, revision: str, *, allow_failure: bool = False) -> None:
    expected = identity(revision)
    if allow_failure and value.get("success") is False:
        require(value.get("phase") in PHASES and value == dict(expected, success=False, phase=value["phase"]),
                "invalid fact evaluation failure evidence")
        return
    require(set(value) == {*expected, "success", "host_state", "cases"}
            and all(value[key] == item for key, item in expected.items()) and value["success"] is True,
            "wrong fact evaluation report")
    host = value["host_state"]
    require(set(host) == {"before_sha256", "after_sha256"} and host["before_sha256"] == host["after_sha256"]
            and re.fullmatch(r"[a-f0-9]{64}", host["before_sha256"]) is not None, "changed guest state")
    results = value["cases"]
    cases = fixtures()["cases"]
    require(len(results) == len(cases), "missing fact cases")
    model_sha = SCORE["files_identity"](SCORE["model_files"](SCORE["read_json"](MODEL_PINS, 65536)))
    worker = (MODEL_PINS.parent / "worker.py").read_text(encoding="utf-8")
    prompts = re.findall(r'^ANSWER_PROMPT_REVISION = "(public-source-parts-v[12])"$', worker, re.MULTILINE)
    require(len(prompts) == 1, "invalid source prompt revision")
    for case, result in zip(cases, results, strict=True):
        require(set(result) == {"case", "dataset_sha256", "answer_sha256", "model_files_sha256",
                               "prompt_revision", "generated_tokens", "status", "fields"}
                and result["case"] == case["id"]
                and result["dataset_sha256"] == hashlib.sha256(SCORE["dataset"](case, FIXTURE_REVISION)).hexdigest()
                and re.fullmatch(r"[a-f0-9]{64}", result["answer_sha256"]) is not None
                and result["model_files_sha256"] == model_sha and result["prompt_revision"] == prompts[0]
                and type(result["generated_tokens"]) is int and 1 <= result["generated_tokens"] <= 256,
                "invalid fact case evidence")
        status, scores = result["status"], result["fields"]
        if status == "scored":
            require(type(scores) is dict and scores.keys() == case["expected"].keys()
                    and all(score in ("correct", "incorrect", "missing") for score in scores.values()),
                    "invalid scored answers")
        else:
            require(scores is None and (status == "unscorable"
                    or (status == "token_limit" and result["generated_tokens"] == 256)),
                    "invalid incomplete answer evidence")


def execute(output: Path, revision: str) -> None:
    TRAIN["guest_guard"]()
    require(output == OUTPUT, "unexpected guest output")
    before = sha256(TRAIN["snapshot"]())
    report = identity(revision)
    cases = fixtures()["cases"]
    pins = SCORE["read_json"](MODEL_PINS, 65536)
    with tempfile.TemporaryDirectory(prefix="public-answer-facts-", dir="/home/vpci") as tmp:
        root = Path(tmp)
        provision = root / "provision"
        subprocess.run([sys.executable, "-B", str(TRAIN["ML"] / "provision.py"), "--execute", "--yes",
            "--disposable-guest", "--model-profile", PROFILE, "--root", str(provision),
            "--budget-bytes", str(BUDGET_BYTES)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            check=True, timeout=1800)
        scores = []
        for case in cases:
            name = case["id"]
            dataset = root / f"{name}.json"
            dataset.write_bytes(SCORE["dataset"](case, FIXTURE_REVISION))
            receipt = root / f"{name}-worker.json"
            with receipt.open("xb") as stream:
                subprocess.run([CLI, "compute", "run", "--mode", "infer", "--runtime-root", str(provision / "venv"),
                    "--model-root", str(provision / "model"), "--model-profile", PROFILE, "--dataset", str(dataset),
                    "--output", str(root / name), "--steps", "1", "--threads", "2", "--max-seconds", "600", "--execute"],
                    stdout=stream, stderr=subprocess.DEVNULL, check=True, timeout=610)
            scores.append(SCORE["assess"](case, FIXTURE_REVISION, SCORE["read_json"](receipt, 65536), pins))
    report.update(success=True, host_state={"before_sha256": before, "after_sha256": sha256(TRAIN["snapshot"]())},
                  cases=scores)
    check_report(report, revision)
    TRAIN["write"](output / FILENAME, report)


if __name__ == "__main__":
    try:
        cmd, path, revision, *rest = sys.argv[1:]
        if cmd == "execute" and not rest:
            execute(Path(path), revision)
        elif cmd in ("report", "export") and not rest:
            check_report(SCORE["read_json"](Path(path), 65536), revision, allow_failure=cmd == "export")
        elif cmd == "failure" and len(rest) == 1:
            failure(Path(path), revision, rest[0])
        else:
            raise ValueError("unknown fixture command")
    except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError):
        print("public answer facts fixture failed validation", file=sys.stderr)
        sys.exit(1)
