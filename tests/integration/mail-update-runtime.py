#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only

import argparse
from collections.abc import Iterator
from contextlib import contextmanager
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from typing import Final, TypedDict
import zipfile

MAIL_REVISION: Final = "00bcec4168fe7834db389b91a8d91c875aabcfde"
MAIL_SOURCE_SHA256: Final = "1baf9f0a9be24043af6105ee1bcae525b2aec5024621191223d3250c162e5ec5"
MAIL_LOCK_SHA256: Final = "e7d6d89d517e628fdbd4c2e7eaae3bdaff336f3b2ff7958d82f0c31277833531"
CFFI_CP313_SHA256: Final = "a931079504ecc49efed7744c476a5c343a92fabf66dec2db95edb1b2fdc770e2"
MAX_BYTES: Final = 32 * 1024 * 1024
MAX_FILES: Final = 4096
DISTRIBUTIONS: Final = {"tuf", "securesystemslib", "urllib3", "cryptography", "cffi", "pycparser"}


class RuntimeArchiveError(ValueError):
    pass


class FileRecord(TypedDict):
    bytes: int
    sha256: str


def require(value: bool, message: str) -> None:
    if not value:
        raise RuntimeArchiveError(message)


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def safe_name(name: str) -> bool:
    path = PurePosixPath(name)
    return bool(name) and name == path.as_posix() and not path.is_absolute() and ".." not in path.parts


def selected_source(checkout: Path, relative: str, expected: str) -> bytes:
    source = subprocess.run(
        ["git", "-C", str(checkout), "show", f"{MAIL_REVISION}:{relative}"],
        check=True, stdout=subprocess.PIPE, timeout=30,
    ).stdout
    require(hashlib.sha256(source).hexdigest() == expected, "pinned Mail source differs")
    require((checkout / relative).is_file() and (checkout / relative).read_bytes() == source,
            "checked-out Mail source differs")
    return source


def unpack_wheels(wheels: Path, site: Path, allowed_hashes: set[str]) -> None:
    packages = list(wheels.glob("*.whl"))
    require(len(packages) == len(DISTRIBUTIONS)
            and {path.name.split("-")[0] for path in packages} == DISTRIBUTIONS, "unexpected wheel inventory")
    count, total = 0, 0
    for package in sorted(packages):
        require(digest(package) in allowed_hashes, "wheel digest differs from the locked inputs")
        with zipfile.ZipFile(package) as wheel:
            for entry in wheel.infolist():
                count += 1
                total += entry.file_size
                require(count <= MAX_FILES and total <= MAX_BYTES, "wheel inventory exceeds its bound")
                if entry.is_dir():
                    require(safe_name(entry.filename.rstrip("/")) and entry.file_size == 0
                            and stat.S_IFMT(entry.external_attr >> 16) in (0, stat.S_IFDIR),
                            "invalid wheel directory")
                    continue
                require(safe_name(entry.filename) and entry.file_size <= MAX_BYTES
                        and stat.S_IFMT(entry.external_attr >> 16) in (0, stat.S_IFREG)
                        and not entry.filename.endswith(".pth")
                        and not any(part.endswith(".data") for part in PurePosixPath(entry.filename).parts),
                        "invalid wheel member")
                output = site / entry.filename
                output.parent.mkdir(parents=True, exist_ok=True)
                with wheel.open(entry) as source, output.open("xb") as target:
                    shutil.copyfileobj(source, target, 64 * 1024)


def pack(checkout: Path, output: Path) -> None:
    require(not os.path.lexists(output), "fresh runtime archive required")
    head = subprocess.run(["git", "-C", str(checkout), "rev-parse", "HEAD"], check=True,
                          stdout=subprocess.PIPE, text=True, timeout=30).stdout.strip()
    require(head == MAIL_REVISION, "Mail checkout is not the selected revision")
    source = selected_source(checkout, "scripts/mail_update.py", MAIL_SOURCE_SHA256)
    original_lock = selected_source(checkout, "tests/update/requirements.txt", MAIL_LOCK_SHA256)
    require(original_lock.count(b"cffi==2.1.1 ") == 1, "unexpected cffi lock entry")
    lock = original_lock.replace(b"cffi==2.1.1 ", f"cffi==2.1.1 --hash=sha256:{CFFI_CP313_SHA256} ".encode())
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        work = Path(temp)
        requirements = work / "requirements.txt"
        requirements.write_bytes(lock)
        wheels = work / "wheels"
        subprocess.run(
            [sys.executable, "-m", "pip", "download", "--disable-pip-version-check", "--only-binary=:all:",
             "--require-hashes", "--no-deps", "--implementation", "cp", "--python-version", "3.13",
             "--abi", "cp313", "--abi", "abi3", "--platform", "manylinux_2_34_x86_64",
             "--platform", "manylinux_2_28_x86_64", "--platform", "manylinux2014_x86_64",
             "--dest", str(wheels), "-r", str(requirements)],
            check=True, stdout=sys.stderr, timeout=240,
        )
        staging = work / "runtime"
        staging.mkdir()
        (staging / "site").mkdir()
        (staging / "mail_update.py").write_bytes(source)
        unpack_wheels(wheels, staging / "site", set(re.findall(r"--hash=sha256:([0-9a-f]{64})", lock.decode())))
        files: dict[str, FileRecord] = {
            entry.relative_to(staging).as_posix(): {"bytes": entry.stat().st_size, "sha256": digest(entry)}
            for entry in sorted(staging.rglob("*")) if entry.is_file()
        }
        manifest = {"schema": 1, "mail_revision": MAIL_REVISION, "python": "3.13", "files": files}
        (staging / "runtime.json").write_text(json.dumps(manifest, sort_keys=True) + "\n")
        archive = work / "runtime.tar"
        with tarfile.open(archive, "w", format=tarfile.USTAR_FORMAT) as tar:
            for entry in sorted(staging.rglob("*")):
                if entry.is_file():
                    member = tarfile.TarInfo(entry.relative_to(staging).as_posix())
                    member.size, member.mode = entry.stat().st_size, 0o444
                    with entry.open("rb") as stream:
                        tar.addfile(member, stream)
        require(0 < archive.stat().st_size <= MAX_BYTES, "runtime archive exceeds its bound")
        sha256 = digest(archive)
        os.link(archive, output)
    print(json.dumps({"mail_revision": MAIL_REVISION, "mail_source_sha256": MAIL_SOURCE_SHA256,
                      "archive_sha256": sha256}, sort_keys=True))


@contextmanager
def checked_archive(archive: Path, expected: str) -> Iterator[tarfile.TarFile]:
    require(bool(re.fullmatch(r"[0-9a-f]{64}", expected)), "invalid runtime archive digest")
    fd = os.open(archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_BYTES, "invalid runtime archive")
        require(hashlib.file_digest(stream, "sha256").hexdigest() == expected, "runtime archive digest differs")
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode="r:") as tar:
            yield tar


def stage(archive: Path, destination: Path, expected: str) -> None:
    require(os.geteuid() == 0 and destination.parent == Path("/var/tmp")
            and destination.name not in ("", ".", "..") and not os.path.lexists(destination),
            "fresh root-owned staging target under /var/tmp required")
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        staging = Path(temp) / "runtime"
        staging.mkdir()
        observed: dict[str, FileRecord] = {}
        manifest = None
        total = 0
        with checked_archive(archive, expected) as tar:
            for member in tar:
                total += member.size
                require(member.isfile() and safe_name(member.name) and member.name not in observed
                        and 0 <= member.size <= MAX_BYTES and total <= MAX_BYTES
                        and len(observed) < MAX_FILES
                        and (member.name in ("mail_update.py", "runtime.json") or member.name.startswith("site/")),
                        "invalid runtime archive member")
                source = tar.extractfile(member)
                require(source is not None, "runtime file body missing")
                output = staging / member.name
                output.parent.mkdir(parents=True, exist_ok=True)
                with source, output.open("xb") as target:
                    shutil.copyfileobj(source, target, 64 * 1024)
                observed[member.name] = {"bytes": member.size, "sha256": digest(output)}
                output.chmod(0o444)
                if member.name == "runtime.json":
                    require(member.size <= 1024 * 1024, "runtime manifest exceeds its bound")
                    manifest = json.loads(output.read_bytes())
        require(manifest is not None and set(manifest) == {"schema", "mail_revision", "python", "files"}
                and manifest["schema"] == 1 and manifest["mail_revision"] == MAIL_REVISION
                and manifest["python"] == "3.13", "runtime identity differs")
        observed.pop("runtime.json")
        require(manifest["files"] == observed and observed.get("mail_update.py", {}).get("sha256") == MAIL_SOURCE_SHA256
                and any(name.startswith("site/tuf/") for name in observed)
                and any(name.startswith("site/cryptography/") for name in observed), "runtime file inventory differs")
        for directory, _, _ in os.walk(staging):
            Path(directory).chmod(0o555)
        staging.rename(destination)
    print(json.dumps({"mail_revision": MAIL_REVISION, "archive_sha256": expected,
                      "files": len(observed), "staged": True}, sort_keys=True))


def main() -> None:
    parser = argparse.ArgumentParser(description="Prepare the pinned Python runtime for the Mail peer-update trial.")
    sub = parser.add_subparsers(dest="operation", required=True)
    package = sub.add_parser("pack")
    package.add_argument("checkout", type=Path)
    package.add_argument("output", type=Path)
    guest = sub.add_parser("stage")
    guest.add_argument("archive", type=Path)
    guest.add_argument("destination", type=Path)
    guest.add_argument("sha256")
    sub.add_parser("revision")
    args = parser.parse_args()
    match args.operation:
        case "pack":
            pack(args.checkout, args.output)
        case "stage":
            stage(args.archive, args.destination, args.sha256)
        case "revision":
            print(MAIL_REVISION)


if __name__ == "__main__":
    main()
