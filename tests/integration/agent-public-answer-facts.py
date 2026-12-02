#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
PROFILE = "smollm2-360m-v1"
MAX_GENERATED_TOKENS = 256
BACKENDS = {"torch": "2.14.0+cpu", "transformers": "5.16.1", "peft": "0.20.0"}
RSS_LIMIT_BYTES = 3 * 1024**3
DEADLINE_SECONDS = 600
CASE_IDS = ("seed_table", "craft_cupboard", "reading_circle")


def no_duplicate_keys(pairs: list[tuple]) -> dict:
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate key")
        value[key] = item
    return value


def reject_constant(_value: str) -> None:
    raise ValueError("nonfinite JSON value")


def read_json(path: Path, limit: int) -> dict:
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("oversized JSON")
    return json.loads(raw, object_pairs_hook=no_duplicate_keys, parse_constant=reject_constant)


def dataset(case: dict, revision: str) -> bytes:
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("invalid fixture revision")
    fields = ", ".join(f"{name} ({kind})" for name, kind in case["fields"].items())
    question = f"{case['question']} Return one JSON object with {fields}."
    if len(question.encode()) > 512 or len(case["source"].encode()) > 4096:
        raise ValueError("fixture exceeds worker input bounds")
    canary = dict(context="The practice card is red.", question="What colour is the practice card?", answer="Red.")
    value = dict(version=1, visibility="public", license="GPL-3.0-only", source_revision=revision,
                 train=[], heldout=[canary], inference=[dict(context=case["source"], question=question)])
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"


def model_files(pins: dict) -> dict:
    return {entry["path"]: {"bytes": entry["bytes"], "sha256": entry["sha256"]} for entry in pins["files"]}


def files_identity(files: dict) -> str:
    return hashlib.sha256(json.dumps(files, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def scores(text: str, expected: dict) -> dict[str, str] | None:
    try:
        answer = json.loads(text, object_pairs_hook=no_duplicate_keys, parse_constant=reject_constant)
    except (ValueError, RecursionError):
        return None
    if type(answer) is not dict or set(answer) - set(expected):
        return None
    results = {}
    for field, value in expected.items():
        if field not in answer:
            results[field] = "missing"
        elif type(answer[field]) is type(value) and answer[field] == value:
            results[field] = "correct"
        else:
            results[field] = "incorrect"
    return results


def assess(case: dict, revision: str, report: dict, pins: dict) -> dict:
    raw = dataset(case, revision)
    input_sha = hashlib.sha256(raw).hexdigest()
    identity = dict(sha256=input_sha, bytes=len(raw), visibility="public", license="GPL-3.0-only",
                    source_revision=revision, training_examples=0, heldout_examples=1, inference_examples=1)
    files = model_files(pins)
    model = dict(id=pins["model_id"], revision=pins["revision"], files=files)
    supervisor = report["supervisor"]
    if (
        type(report["version"]) is not int or report["version"] != 1 or report["kind"] != "result"
        or report["mode"] != "infer" or report["status"] != "ok" or report["device"] != "cpu"
        or report["threads"] != 2 or report["dataset"] != identity or report["model"] != model
        or report["backend_versions"] != BACKENDS or report["updates_completed"] != 0
        or len(report["outputs"]) != 1
        or type(supervisor["version"]) is not int or supervisor["version"] != 1
        or supervisor["sandbox"] != "bubblewrap-private-user-net-pid-ipc-mount"
        or supervisor["child_reaped"] is not True
        or supervisor["network_access"] is not False or supervisor["gpu_access"] is not False
        or supervisor["spare_capacity"] is not False or supervisor["pause_extends_deadline"] is not False
        or supervisor["deadline_seconds"] != DEADLINE_SECONDS or supervisor["rss_limit_bytes"] != RSS_LIMIT_BYTES
        or type(supervisor["max_observed_rss_bytes"]) is not int
        or not 0 < supervisor["max_observed_rss_bytes"] <= RSS_LIMIT_BYTES
    ):
        raise ValueError("worker report does not match fixture")
    answer, = report["outputs"]
    generation = answer["generation"]
    stop = generation["stop_reason"]
    text = answer["text"]
    tokens = answer["generated_tokens"]
    if (
        type(text) is not str or len(text.encode()) > 4096 or answer["text_truncated"] is not False
        or type(generation["version"]) is not int
        or generation != dict(version=1, stop_reason=stop, model_profile=PROFILE, max_new_tokens=MAX_GENERATED_TOKENS)
        or answer["sample_index"] != 0
        or stop not in ("eos", "token_limit") or type(tokens) is not int or not 1 <= tokens <= MAX_GENERATED_TOKENS
        or (stop == "token_limit" and tokens != MAX_GENERATED_TOKENS)
        or report["answer_prompt_revision"] not in ("public-source-parts-v1", "public-source-parts-v2")
    ):
        raise ValueError("invalid worker output metadata")
    result = dict(case=case["id"], dataset_sha256=input_sha, answer_sha256=hashlib.sha256(text.encode()).hexdigest(),
                  model_files_sha256=files_identity(files),
                  prompt_revision=report["answer_prompt_revision"], generated_tokens=tokens)
    if stop == "token_limit":
        return dict(result, status="token_limit", fields=None)
    outcomes = scores(text, case["expected"])
    return dict(result, status="scored" if outcomes is not None else "unscorable", fields=outcomes)


def main() -> None:
    parser = argparse.ArgumentParser(description="Prepare fixed public worker inputs and score facts without exporting answers.")
    parser.add_argument("case", choices=CASE_IDS)
    parser.add_argument("fixture_revision")
    parser.add_argument("--score", type=Path, help="score an isolated worker report")
    args = parser.parse_args()
    try:
        corpus = read_json(HERE / "public-answer-facts.json", 16384)
        if corpus["version"] != 1 or tuple(row["id"] for row in corpus["cases"]) != CASE_IDS:
            raise ValueError("invalid fact cases")
        case = next(row for row in corpus["cases"] if row["id"] == args.case)
        if args.score is None:
            sys.stdout.buffer.write(dataset(case, args.fixture_revision))
        else:
            pins = read_json(HERE.parents[1] / "workers/volparossa-ml/model-pins-360m.json", 65536)
            print(json.dumps(assess(case, args.fixture_revision, read_json(args.score, 65536), pins)))
    except (OSError, ValueError, KeyError, TypeError, RecursionError, StopIteration):
        parser.exit(1, "public-answer fixture or worker report failed validation\n")


if __name__ == "__main__":
    main()
