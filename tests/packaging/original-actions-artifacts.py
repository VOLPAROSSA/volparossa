#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Stage exact files from successful, explicitly pinned GitHub Actions producers."""

import argparse
import hashlib
import json
import resource
import shutil
import stat
import subprocess
import tempfile
import zipfile
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def github_api(repository, endpoint):
    return ["gh", "api", f"repos/{repository}/actions/{endpoint}"]


def metadata(repository, endpoint):
    return json.loads(subprocess.check_output(
        github_api(repository, endpoint), stdin=subprocess.DEVNULL, timeout=30
    ))


def verify_producer(pin):
    repository = pin["repository"]
    run = metadata(repository, f"runs/{pin['run']}/attempts/{pin['attempt']}")
    artifact = metadata(repository, f"artifacts/{pin['artifact']}")
    require(
        run["id"] == pin["run"] and run["path"] == pin["workflow"]
        and run["head_repository"]["full_name"] == repository
        and run["head_sha"] == pin["revision"] and run["run_attempt"] == pin["attempt"]
        and run["status"] == "completed" and run["conclusion"] == "success",
        f"producer run differs from its pin: {repository} / {pin['run']}",
    )
    require(
        artifact["id"] == pin["artifact"] and not artifact["expired"]
        and artifact["workflow_run"]["id"] == pin["run"]
        and artifact["workflow_run"]["head_sha"] == pin["revision"]
        and artifact["name"] == pin["name"] and artifact["size_in_bytes"] == pin["bytes"]
        and artifact["digest"] == "sha256:" + pin["sha256"],
        f"original artifact differs from its pin: {repository} / {pin['artifact']}",
    )


def download(pin, archive):
    size = pin["bytes"]
    require(0 < size <= 512 * 1024 * 1024, "ZIP size exceeds the download limit")

    def limit_file_size():
        resource.setrlimit(resource.RLIMIT_FSIZE, (size, size))

    with archive.open("xb") as target:
        subprocess.run(
            github_api(pin["repository"], f"artifacts/{pin['artifact']}/zip"),
            stdin=subprocess.DEVNULL, stdout=target, timeout=240, check=True,
            preexec_fn=limit_file_size,
        )
    require(archive.stat().st_size == size and sha256(archive) == pin["sha256"],
            f"original ZIP failed integrity verification: {pin['name']}")


def extract(pin, archive, stage):
    files = pin["files"]
    with zipfile.ZipFile(archive) as zipped:
        require(sorted(zipped.namelist()) == sorted(files), f"unexpected ZIP inventory: {pin['name']}")
        for name, file in files.items():
            member = zipped.getinfo(name)
            kind = stat.S_IFMT(member.external_attr >> 16)
            require(not member.is_dir() and kind in (0, stat.S_IFREG)
                    and 0 < file["bytes"] == member.file_size <= 512 * 1024 * 1024,
                    f"unexpected ZIP member type or size: {name}")
            output = file.get("output")
            if output is None:
                # The authenticated outer ZIP already covers accompanying receipts.
                continue
            require(Path(output).name == output and output not in ("", ".", ".."),
                    "staging requires a plain output filename")
            target = stage / output
            with zipped.open(member) as source, target.open("xb") as destination:
                shutil.copyfileobj(source, destination)
            require(sha256(target) == file["sha256"], f"staged digest differs: {name}")
            target.chmod(0o755 if file.get("executable", False) else 0o644)


def stage_originals(pins, destination):
    require(not destination.exists() and not destination.is_symlink(),
            "staging requires a fresh destination")
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        workspace = Path(tmp)
        stage = workspace / "verified"
        stage.mkdir(mode=0o700)
        for pin in pins:
            verify_producer(pin)
            archive = workspace / "original.zip"
            download(pin, archive)
            extract(pin, archive, stage)
            archive.unlink()
            print(f"Verified original {pin['repository']} artifact {pin['artifact']}", flush=True)
        stage.rename(destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pins", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    stage_originals(json.loads(args.pins.read_bytes()), args.destination)
