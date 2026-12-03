#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only

import argparse
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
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
SCHEDULED_MAIL_REVISION: Final = "496a03e21654bc3b93855d5960ee579398a6bfca"
CFFI_CP313_SHA256: Final = "a931079504ecc49efed7744c476a5c343a92fabf66dec2db95edb1b2fdc770e2"
MAX_BYTES: Final = 32 * 1024 * 1024
MAX_FILES: Final = 4096
DISTRIBUTIONS: Final = {"tuf", "securesystemslib", "urllib3", "cryptography", "cffi", "pycparser"}


class RuntimeArchiveError(ValueError):
    pass


class FileRecord(TypedDict):
    bytes: int
    sha256: str


@dataclass(frozen=True, slots=True)
class RuntimeProfile:
    name: str
    revision: str
    schema: int
    sources: dict[str, str]


PROFILES: Final = {
    "staging": RuntimeProfile("staging", MAIL_REVISION, 1, {"scripts/mail_update.py": MAIL_SOURCE_SHA256}),
    "scheduled": RuntimeProfile("scheduled", SCHEDULED_MAIL_REVISION, 2, {
        "scripts/mail_update.py": "4f8a8ad1cd0ce15fd9a48720e2a9830d215db109d5d0e5e3da4b4d0693eb74fd",
        "scripts/mail_update_tick.py": "efe89784f7242307b77fa895a64c92e144248b72596cedbe6e150160a581fadf",
        "scripts/mail_update_feed.py": "ba4b49b4406d4e782a03de26899b386c3a89590d15c5c02b4738d57d981dca1a",
        "scripts/mail_managed_install.py": "0be0bb9980d60ad0e829b676ff79dcc429e4d2861043cea009c6eb4dccc0cbfc",
        "scripts/peer_draft_install.py": "4ac7d4177682523007ba8e28b6a8a19acaf2f61862e38816a4ed96d8ba815c7c",
        "packaging/systemd/user/volparossa-mail-update.service": "2be01cff06157cc2603595629fd4924d7ac5422aa24b6c445037f5c42dc0ab6d",
        "packaging/systemd/user/volparossa-mail-update.timer": "0890b8a5047ec4dc41994ac569c7aae7ba8b226249b65079f1ccf7bebd4ca9e6",
    }),
}


def require(value: bool, message: str) -> None:
    if not value:
        raise RuntimeArchiveError(message)


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def safe_name(name: str) -> bool:
    path = PurePosixPath(name)
    return bool(name) and name == path.as_posix() and not path.is_absolute() and ".." not in path.parts


def selected_source(checkout: Path, relative: str, profile: RuntimeProfile) -> bytes:
    source = subprocess.run(
        ["git", "-C", str(checkout), "show", f"{profile.revision}:{relative}"],
        check=True, stdout=subprocess.PIPE, timeout=30,
    ).stdout
    expected = MAIL_LOCK_SHA256 if relative == "tests/update/requirements.txt" else profile.sources[relative]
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


def pack(checkout: Path, output: Path, profile: str = "staging") -> None:
    selected = PROFILES[profile]
    require(not os.path.lexists(output), "fresh runtime archive required")
    head = subprocess.run(["git", "-C", str(checkout), "rev-parse", "HEAD"], check=True,
                          stdout=subprocess.PIPE, text=True, timeout=30).stdout.strip()
    require(head == selected.revision, "Mail checkout is not the selected revision")
    sources = {Path(relative).name: selected_source(checkout, relative, selected) for relative in selected.sources}
    original_lock = selected_source(checkout, "tests/update/requirements.txt", selected)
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
        for name, source in sources.items():
            (staging / name).write_bytes(source)
        unpack_wheels(wheels, staging / "site", set(re.findall(r"--hash=sha256:([0-9a-f]{64})", lock.decode())))
        files: dict[str, FileRecord] = {
            entry.relative_to(staging).as_posix(): {"bytes": entry.stat().st_size, "sha256": digest(entry)}
            for entry in sorted(staging.rglob("*")) if entry.is_file()
        }
        manifest = {"schema": selected.schema, "mail_revision": selected.revision, "python": "3.13", "files": files}
        if selected.name == "scheduled":
            manifest["profile"] = selected.name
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
    report = {"mail_revision": selected.revision, "mail_source_sha256": selected.sources["scripts/mail_update.py"],
              "archive_sha256": sha256}
    if selected.name == "scheduled":
        report["profile"] = selected.name
    print(json.dumps(report, sort_keys=True))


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


def stage_files(tar: tarfile.TarFile, staging: Path, selected: RuntimeProfile) -> int:
    pinned = {Path(relative).name: sha256 for relative, sha256 in selected.sources.items()}
    observed: dict[str, FileRecord] = {}
    manifest = None
    total = 0
    for member in tar:
        total += member.size
        require(member.isfile() and safe_name(member.name) and member.name not in observed
                and 0 <= member.size <= MAX_BYTES and total <= MAX_BYTES
                and len(observed) < MAX_FILES
                and (member.name in {*pinned, "runtime.json"} or member.name.startswith("site/")),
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
    identity = {"schema": selected.schema, "mail_revision": selected.revision, "python": "3.13"}
    if selected.name == "scheduled":
        identity["profile"] = selected.name
    require(isinstance(manifest, dict) and set(manifest) == {*identity, "files"}
            and all(manifest[key] == value for key, value in identity.items()), "runtime identity differs")
    observed.pop("runtime.json")
    require(manifest["files"] == observed
            and all(observed.get(name, {}).get("sha256") == sha256 for name, sha256 in pinned.items())
            and any(name.startswith("site/tuf/") for name in observed)
            and any(name.startswith("site/cryptography/") for name in observed), "runtime file inventory differs")
    for directory, _, _ in os.walk(staging):
        Path(directory).chmod(0o555)
    return len(observed)


def stage(archive: Path, destination: Path, expected: str, profile: str = "staging") -> None:
    selected = PROFILES[profile]
    require(os.geteuid() == 0 and destination.parent == Path("/var/tmp")
            and destination.name not in ("", ".", "..") and not os.path.lexists(destination),
            "fresh root-owned staging target under /var/tmp required")
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        staging = Path(temp) / "runtime"
        staging.mkdir()
        with checked_archive(archive, expected) as tar:
            count = stage_files(tar, staging, selected)
        staging.rename(destination)
    report = {"mail_revision": selected.revision, "archive_sha256": expected, "files": count, "staged": True}
    if selected.name == "scheduled":
        report["profile"] = selected.name
    print(json.dumps(report, sort_keys=True))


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
    revision = sub.add_parser("revision")
    for operation in (package, guest, revision):
        operation.add_argument("--profile", choices=PROFILES, default="staging")
    args = parser.parse_args()
    match args.operation:
        case "pack":
            pack(args.checkout, args.output, args.profile)
        case "stage":
            stage(args.archive, args.destination, args.sha256, args.profile)
        case "revision":
            print(PROFILES[args.profile].revision)


if __name__ == "__main__":
    main()
