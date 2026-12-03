#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only

from contextlib import redirect_stdout
from dataclasses import replace
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("mail_scheduled_app", Path(__file__).with_name("mail-scheduled-peer-app.py"))
app = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = app
spec.loader.exec_module(app)


class ScheduledApplicationArchive(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.payloads = {"mail.tar.gz": b"inert Mail archive fixture", "node": b"inert Node fixture",
                         "libsignal.node": b"inert Signal fixture"}
        self.inputs = {}
        fixtures = {}
        for name, payload in self.payloads.items():
            path = self.root / name
            path.write_bytes(payload)
            self.inputs[name] = path
            fixtures[name] = replace(app.ASSETS[name], sha256=hashlib.sha256(payload).hexdigest())
        self.enterContext(patch.dict(app.ASSETS, fixtures))
        self.destination = self.root / "staged"
        self.enterContext(patch.object(app, "DESTINATION", self.destination))

    def pack(self, name="application.tar.gz"):
        archive = self.root / name
        output = io.StringIO()
        with redirect_stdout(output):
            app.pack(self.inputs, archive)
        return archive, json.loads(output.getvalue())["archive_sha256"]

    def stage(self, archive, sha=None):
        if sha is None:
            sha = hashlib.sha256(archive.read_bytes()).hexdigest()
        output = io.StringIO()
        with patch.object(app.os, "geteuid", return_value=0), redirect_stdout(output):
            app.stage(archive, self.destination, sha)
        return json.loads(output.getvalue())

    def archive(self, *, changed=None, extra=None, trailer=b""):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for name, payload in self.payloads.items():
                if extra is not None and extra.name == name and extra.issym():
                    tar.addfile(extra)
                    extra = None
                    continue
                payload = changed.get(name, payload) if changed else payload
                member = tarfile.TarInfo(name)
                member.size = len(payload)
                tar.addfile(member, io.BytesIO(payload))
            if extra is not None:
                tar.addfile(extra, io.BytesIO(b""))
        archive = self.root / "modified.tar.gz"
        archive.write_bytes(gzip.compress(raw.getvalue() + trailer, mtime=0))
        return archive

    def test_exact_assets_pack_reproducibly_and_stage_read_only(self):
        first, sha = self.pack()
        second, second_sha = self.pack("repeat.tar.gz")
        self.assertEqual((first.read_bytes(), sha), (second.read_bytes(), second_sha))
        self.assertEqual(self.stage(first, sha), {"archive_sha256": sha, "files": 3, "staged": True})
        self.assertEqual(set(path.name for path in self.destination.iterdir()), set(self.payloads))
        for name, payload in self.payloads.items():
            staged = self.destination / name
            self.assertEqual(staged.read_bytes(), payload)
            self.assertEqual(staged.stat().st_nlink, 1)
            self.assertEqual(staged.stat().st_mode & 0o777, 0o555 if name == "node" else 0o444)
        self.assertEqual(self.destination.stat().st_mode & 0o777, 0o555)

    def test_any_substituted_asset_is_rejected_and_partial_staging_is_removed(self):
        for name in self.payloads:
            with self.subTest(name=name):
                archive = self.archive(changed={name: b"substituted bytes"})
                with self.assertRaisesRegex(app.AppArchiveError, "asset digest differs"):
                    self.stage(archive)
                self.assertFalse(self.destination.exists())

    def test_extra_names_links_duplicates_and_hidden_trailing_archive_are_rejected(self):
        for name in ("../outside", "unexpected", "node"):
            with self.subTest(name=name):
                with self.assertRaisesRegex(app.AppArchiveError, "invalid application archive member"):
                    self.stage(self.archive(extra=tarfile.TarInfo(name)))
                self.assertFalse(self.destination.exists())
        link = tarfile.TarInfo("node")
        link.type, link.linkname = tarfile.SYMTYPE, "/outside"
        with self.assertRaisesRegex(app.AppArchiveError, "invalid application archive member"):
            self.stage(self.archive(extra=link))
        with self.assertRaisesRegex(app.AppArchiveError, "unexpected data follows"):
            self.stage(self.archive(trailer=b"x" * 512))
        self.assertFalse(self.destination.exists())

    def test_archive_digest_and_both_resource_bounds_are_enforced_before_publication(self):
        archive, _ = self.pack()
        with self.assertRaisesRegex(app.AppArchiveError, "asset digest differs"):
            self.stage(archive, "0" * 64)
        with patch.object(app, "MAX_ARCHIVE_BYTES", 1):
            with self.assertRaisesRegex(app.AppArchiveError, "invalid application asset file"):
                self.stage(archive)
        with patch.object(app, "MAX_UNCOMPRESSED_BYTES", 64):
            with self.assertRaisesRegex(app.AppArchiveError, "uncompressed bound"):
                self.stage(archive)
        self.assertFalse(self.destination.exists())

    def test_single_link_inputs_and_fresh_outputs_are_required(self):
        existing, _ = self.pack()
        original = existing.read_bytes()
        with self.assertRaisesRegex(app.AppArchiveError, "fresh output"):
            app.pack(self.inputs, existing)
        self.assertEqual(existing.read_bytes(), original)
        alias = self.root / "node-hardlink"
        os.link(self.inputs["node"], alias)
        with self.assertRaisesRegex(app.AppArchiveError, "invalid application asset file"):
            self.pack("linked.tar.gz")
        self.assertFalse((self.root / "linked.tar.gz").exists())
        alias.unlink()
        alias.symlink_to(self.inputs["node"])
        self.inputs["node"] = alias
        with self.assertRaises(OSError):
            self.pack("symlinked.tar.gz")
        self.assertFalse((self.root / "symlinked.tar.gz").exists())

    def test_asset_mutation_after_hashing_is_refused_on_the_same_descriptor(self):
        node = self.inputs["node"]
        asset = app.ASSETS["node"]
        with self.assertRaisesRegex(app.AppArchiveError, "asset changed while reading"):
            with app.checked_file(node, asset.maximum, asset.sha256) as opened:
                node.write_bytes(b"changed after verification")
                self.assertEqual(opened.read(), b"changed after verification")

    def test_existing_destination_survives_and_unprivileged_stage_is_refused(self):
        archive, sha = self.pack()
        with patch.object(app.os, "geteuid", return_value=1000):
            with self.assertRaisesRegex(app.AppArchiveError, "fresh fixed root-owned"):
                app.stage(archive, self.destination, sha)
        self.destination.mkdir()
        owner_file = self.destination / "owner-file"
        owner_file.write_bytes(b"preserve")
        with self.assertRaises(app.AppArchiveError):
            self.stage(archive)
        self.assertEqual(owner_file.read_bytes(), b"preserve")


if __name__ == "__main__":
    unittest.main()
