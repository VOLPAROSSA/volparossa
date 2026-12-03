#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only

from contextlib import redirect_stdout
from dataclasses import replace
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

SCRIPT = Path(__file__).with_name("mail-update-runtime.py")
spec = importlib.util.spec_from_file_location("mail_update_runtime", SCRIPT)
runtime = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = runtime
spec.loader.exec_module(runtime)

SCHEDULED_FILES = (
    "scripts/mail_update_feed.py",
    "scripts/mail_update.py", "scripts/mail_update_tick.py", "scripts/mail_managed_install.py",
    "scripts/peer_draft_install.py", "packaging/systemd/user/volparossa-mail-update.service",
    "packaging/systemd/user/volparossa-mail-update.timer",
)


class RuntimeProfiles(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.checkout = self.root / "checkout"
        self.checkout.mkdir()
        self.wheels = self.root / "wheel-fixtures"
        self.wheels.mkdir()
        self.lock = b""
        for name in sorted(runtime.DISTRIBUTIONS):
            wheel = self.wheels / f"{name}-1.0-py3-none-any.whl"
            with zipfile.ZipFile(wheel, "w") as archive:
                archive.writestr(f"{name}/__init__.py", b"offline wheel fixture\n")
            version = "2.1.1" if name == "cffi" else "1.0"
            self.lock += f"{name}=={version} --hash=sha256:{runtime.digest(wheel)}\n".encode()
        self.original_run = subprocess.run
        self.profiles = {}
        self.sources = {}
        for name, selected in runtime.PROFILES.items():
            required = SCHEDULED_FILES if name == "scheduled" else ("scripts/mail_update.py",)
            sources = {relative: ("offline source for " + relative).encode() for relative in required}
            self.sources[name] = sources
            self.profiles[name] = replace(selected, sources={relative: hashlib.sha256(sources[relative]).hexdigest()
                                                            for relative in selected.sources})
        self.enterContext(patch.object(runtime, "MAIL_LOCK_SHA256", hashlib.sha256(self.lock).hexdigest()))
        self.enterContext(patch.dict(runtime.PROFILES, self.profiles))
        self.serial = 0

    def pack_fixture(self, profile):
        selected = self.profiles[profile]
        contents = {**self.sources[profile], "tests/update/requirements.txt": self.lock}
        for relative, data in contents.items():
            path = self.checkout / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

        def commands(command, **options):
            if command[0] == "git":
                if command[-2:] == ["rev-parse", "HEAD"]:
                    return subprocess.CompletedProcess(command, 0, stdout=selected.revision + "\n")
                self.assertEqual(command[-2], "show")
                revision, relative = command[-1].split(":", 1)
                self.assertEqual(revision, selected.revision)
                return subprocess.CompletedProcess(command, 0, stdout=contents[relative])
            self.assertEqual(command[:4], [sys.executable, "-m", "pip", "download"])
            self.assertIn("--require-hashes", command)
            self.assertIn("--no-deps", command)
            self.assertEqual(command[command.index("--python-version") + 1], "3.13")
            destination = Path(command[command.index("--dest") + 1])
            destination.mkdir()
            for wheel in self.wheels.iterdir():
                (destination / wheel.name).write_bytes(wheel.read_bytes())
            return subprocess.CompletedProcess(command, 0)

        self.serial += 1
        archive = self.root / f"runtime-{self.serial}.tar"
        output = io.StringIO()
        with patch.object(runtime.subprocess, "run", side_effect=commands), redirect_stdout(output):
            runtime.pack(self.checkout, archive, profile)
        return archive, json.loads(output.getvalue())

    def stage_fixture(self, archive, profile):
        self.serial += 1
        destination = self.root / f"staged-{self.serial}"
        destination.mkdir()
        with runtime.checked_archive(archive, runtime.digest(archive)) as tar:
            runtime.stage_files(tar, destination, self.profiles[profile])
        return destination

    def rewritten_archive(self, original, changes=None, extra=None):
        with tarfile.open(original, "r:") as source:
            members = {member.name: source.extractfile(member).read() for member in source}
        members.update(changes or {})
        manifest = json.loads(members["runtime.json"])
        manifest["files"] = {name: {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                             for name, data in members.items() if name != "runtime.json"}
        members["runtime.json"] = json.dumps(manifest).encode()
        self.serial += 1
        archive = self.root / f"rewritten-{self.serial}.tar"
        with tarfile.open(archive, "w") as target:
            for name, data in members.items():
                member = tarfile.TarInfo(name)
                member.size = len(data)
                target.addfile(member, io.BytesIO(data))
            if extra is not None:
                target.addfile(extra, io.BytesIO(b""))
        return archive

    def test_profiles_pack_and_stage_bound_inputs_with_offline_downloads(self):
        for profile in ("staging", "scheduled"):
            with self.subTest(profile=profile):
                archive, report = self.pack_fixture(profile)
                destination = self.stage_fixture(archive, profile)
                names = {path.name for path in destination.iterdir()}
                expected = {Path(relative).name for relative in self.sources[profile]}
                self.assertEqual(names, expected | {"runtime.json", "site"})
                for relative, data in self.sources[profile].items():
                    self.assertEqual((destination / Path(relative).name).read_bytes(), data)
                for path in destination.rglob("*"):
                    self.assertEqual(path.stat().st_mode & 0o777, 0o555 if path.is_dir() else 0o444)
                self.assertEqual(destination.stat().st_mode & 0o777, 0o555)
                self.assertEqual(report["archive_sha256"], runtime.digest(archive))
                manifest = json.loads((destination / "runtime.json").read_bytes())
                self.assertEqual(manifest["schema"], 2 if profile == "scheduled" else 1)
                self.assertEqual(set(report), {"mail_revision", "mail_source_sha256", "archive_sha256"}
                                 | ({"profile"} if profile == "scheduled" else set()))
                self.assertEqual(set(manifest), {"schema", "mail_revision", "python", "files"}
                                 | ({"profile"} if profile == "scheduled" else set()))

    def test_stage_rejects_each_changed_source_even_with_a_self_consistent_manifest(self):
        archive, _ = self.pack_fixture("scheduled")
        for relative in SCHEDULED_FILES:
            with self.subTest(relative=relative):
                changed = self.rewritten_archive(archive, {Path(relative).name: b"substituted source"})
                with self.assertRaisesRegex(runtime.RuntimeArchiveError, "file inventory differs"):
                    self.stage_fixture(changed, "scheduled")

    def test_profiles_are_not_interchangeable(self):
        for source, target in (("staging", "scheduled"), ("scheduled", "staging")):
            with self.subTest(source=source):
                archive, _ = self.pack_fixture(source)
                with self.assertRaises(runtime.RuntimeArchiveError):
                    self.stage_fixture(archive, target)

    def test_stage_rejects_unexpected_paths_links_duplicates_and_archive_substitution(self):
        archive, _ = self.pack_fixture("scheduled")
        for name in ("extra.py", "site/../outside", "mail_update.py"):
            with self.subTest(name=name):
                changed = self.rewritten_archive(archive, extra=tarfile.TarInfo(name))
                with self.assertRaisesRegex(runtime.RuntimeArchiveError, "invalid runtime archive member"):
                    self.stage_fixture(changed, "scheduled")
        link = tarfile.TarInfo("site/foreign")
        link.type, link.linkname = tarfile.SYMTYPE, "/outside"
        with self.assertRaises(runtime.RuntimeArchiveError):
            self.stage_fixture(self.rewritten_archive(archive, extra=link), "scheduled")
        with self.assertRaisesRegex(runtime.RuntimeArchiveError, "digest differs"):
            with runtime.checked_archive(archive, "0" * 64):
                self.fail("a substituted archive reached the parser")

    def test_wheel_digest_and_runtime_bounds_remain_enforced(self):
        archive, _ = self.pack_fixture("scheduled")
        wheel = next(self.wheels.iterdir())
        wheel.write_bytes(wheel.read_bytes() + b"changed")
        with self.assertRaisesRegex(runtime.RuntimeArchiveError, "wheel digest differs"):
            self.pack_fixture("scheduled")
        with patch.object(runtime, "MAX_FILES", 2):
            with self.assertRaisesRegex(runtime.RuntimeArchiveError, "invalid runtime archive member"):
                self.stage_fixture(archive, "scheduled")
        with patch.object(runtime, "MAX_BYTES", 1):
            with self.assertRaisesRegex(runtime.RuntimeArchiveError, "invalid runtime archive"):
                self.stage_fixture(archive, "scheduled")

    def test_cli_revision_defaults_and_explicit_profiles(self):
        for args, profile in (([], "staging"), (["--profile", "staging"], "staging"), (["--profile", "scheduled"], "scheduled")):
            result = self.original_run([sys.executable, "-I", "-B", SCRIPT, "revision", *args],
                                       check=True, capture_output=True, timeout=10)
            self.assertEqual(result.stdout.decode().strip(), self.profiles[profile].revision)


if __name__ == "__main__":
    unittest.main()
