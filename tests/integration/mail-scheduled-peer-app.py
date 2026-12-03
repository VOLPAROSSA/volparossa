#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only

import argparse
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tarfile
import tempfile
from typing import BinaryIO, Final

MAX_ARCHIVE_BYTES: Final = 160 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES: Final = 256 * 1024 * 1024
DESTINATION: Final = Path("/var/tmp/volparossa-mail-scheduled-app")


class AppArchiveError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Asset:
    sha256: str
    maximum: int
    mode: int


ASSETS: Final = {
    "mail.tar.gz": Asset("f36eae54c5184ba0efb4d8494e65dbb60d7c3d070218cb98d4fb750b13e69ee2", 16 * 1024 * 1024, 0o444),
    "node": Asset("bc17c508ffeed0ec622934f9b7fa72f8e78da65350e63c3eceb56fa688aa5e12", 192 * 1024 * 1024, 0o555),
    "libsignal.node": Asset("e24a9e4c701686327d602944de2fc383bccf1b93c371661dd5998f97d8aed7d4", 128 * 1024 * 1024, 0o444),
}


def require(value: bool, message: str) -> None:
    if not value:
        raise AppArchiveError(message)


@contextmanager
def checked_file(path: Path, maximum: int, expected: str) -> Iterator[BinaryIO]:
    require(bool(re.fullmatch(r"[0-9a-f]{64}", expected)), "invalid application asset digest")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        before = os.fstat(source.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= maximum,
                "invalid application asset file")
        require(hashlib.file_digest(source, "sha256").hexdigest() == expected, "application asset digest differs")
        source.seek(0)
        yield source
        after = os.fstat(source.fileno())
        require((before.st_size, before.st_mtime_ns, before.st_ctime_ns, before.st_nlink)
                == (after.st_size, after.st_mtime_ns, after.st_ctime_ns, after.st_nlink),
                "application asset changed while reading")


def pack(inputs: Mapping[str, Path], output: Path) -> None:
    require(set(inputs) == set(ASSETS) and not os.path.lexists(output), "fresh output and exact application assets required")
    with tempfile.TemporaryDirectory(dir=output.parent) as temporary:
        archive = Path(temporary) / "application.tar.gz"
        with archive.open("xb") as raw:
            with gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as compressed:
                with tarfile.open(fileobj=compressed, mode="w|", format=tarfile.USTAR_FORMAT) as tar:
                    total = 0
                    for name, asset in ASSETS.items():
                        with checked_file(inputs[name], asset.maximum, asset.sha256) as source:
                            member = tarfile.TarInfo(name)
                            member.size, member.mode = os.fstat(source.fileno()).st_size, asset.mode
                            total += 512 + ((member.size + 511) // 512) * 512
                            expanded = ((total + 1024 + 10239) // 10240) * 10240
                            require(expanded <= MAX_UNCOMPRESSED_BYTES, "application archive exceeds its uncompressed bound")
                            tar.addfile(member, source)
        require(0 < archive.stat().st_size <= MAX_ARCHIVE_BYTES, "application archive exceeds its compressed bound")
        with archive.open("rb") as raw:
            sha256 = hashlib.file_digest(raw, "sha256").hexdigest()
        os.link(archive, output)
    print(json.dumps({"archive_sha256": sha256, "files": len(ASSETS)}, sort_keys=True))


def expand(source: BinaryIO, target: BinaryIO) -> None:
    total = 0
    with gzip.GzipFile(fileobj=source, mode="rb") as compressed:
        while chunk := compressed.read(64 * 1024):
            total += len(chunk)
            require(total <= MAX_UNCOMPRESSED_BYTES, "application archive exceeds its uncompressed bound")
            target.write(chunk)
    require(total % 512 == 0, "application tar size is not block aligned")
    target.seek(0)


def stage_files(source: BinaryIO, destination: Path) -> None:
    seen = set()
    expected_offset = 0
    with tarfile.open(fileobj=source, mode="r:") as tar:
        for member in tar:
            require(member.name in ASSETS and member.name not in seen and member.type == tarfile.REGTYPE
                    and not member.pax_headers and not member.linkname and member.offset == expected_offset
                    and member.offset_data == expected_offset + 512,
                    "invalid application archive member")
            asset = ASSETS[member.name]
            require(0 < member.size <= asset.maximum, "application member exceeds its bound")
            payload = tar.extractfile(member)
            require(payload is not None, "application member body missing")
            output = destination / member.name
            with payload, output.open("xb") as target:
                shutil.copyfileobj(payload, target, 64 * 1024)
            with checked_file(output, asset.maximum, asset.sha256):
                pass
            output.chmod(asset.mode)
            expected_offset = member.offset_data + ((member.size + 511) // 512) * 512
            seen.add(member.name)
        require(seen == set(ASSETS) and not tar.pax_headers, "application archive inventory differs")
    source.seek(expected_offset)
    padding = 0
    while chunk := source.read(64 * 1024):
        require(not any(chunk), "unexpected data follows the application tar members")
        padding += len(chunk)
    require(padding >= 1024, "application tar end markers missing")


def stage(archive: Path, destination: Path, expected: str) -> None:
    require(os.geteuid() == 0 and destination == DESTINATION and not os.path.lexists(destination),
            "fresh fixed root-owned application staging target required")
    created, complete = False, False
    try:
        with checked_file(archive, MAX_ARCHIVE_BYTES, expected) as compressed:
            with tempfile.TemporaryFile(dir=destination.parent) as expanded:
                expand(compressed, expanded)
                destination.mkdir(mode=0o700)
                created = True
                stage_files(expanded, destination)
                destination.chmod(0o555)
        complete = True
    finally:
        if created and not complete:
            destination.chmod(0o700)
            shutil.rmtree(destination)
    print(json.dumps({"archive_sha256": expected, "files": len(ASSETS), "staged": True}, sort_keys=True))


def main() -> None:
    parser = argparse.ArgumentParser(description="Transfer the pinned scheduled Mail application assets")
    sub = parser.add_subparsers(dest="operation", required=True)
    package = sub.add_parser("pack")
    for name in ("package", "node", "libsignal", "output"):
        package.add_argument(name, type=Path)
    guest = sub.add_parser("stage")
    guest.add_argument("archive", type=Path)
    guest.add_argument("destination", type=Path)
    guest.add_argument("sha256")
    args = parser.parse_args()
    match args.operation:
        case "pack":
            pack({"mail.tar.gz": args.package, "node": args.node, "libsignal.node": args.libsignal}, args.output)
        case "stage":
            stage(args.archive, args.destination, args.sha256)


if __name__ == "__main__":
    main()
