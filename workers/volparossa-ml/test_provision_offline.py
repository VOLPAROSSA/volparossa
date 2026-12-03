#!/usr/bin/env python3

import argparse
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock
import zipfile


SPEC = importlib.util.spec_from_file_location("provision_offline", Path(__file__).with_name("provision.py"))
PROVISION = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROVISION)


def fixture(parent):
    source = parent / "raw"
    source.mkdir()
    pins = copy.deepcopy(PROVISION.load_pins(PROVISION.LARGE_MODEL_PROFILE))
    for folder, group in (("model", "files"), ("wheels", "wheels")):
        (source / folder).mkdir()
        for item in pins[group]:
            body = ("public fixture " + item["path"]).encode()
            if group == "wheels":
                with io.BytesIO() as buffer:
                    with zipfile.ZipFile(buffer, "w") as archive:
                        archive.writestr("fixture.txt", body)
                    body = buffer.getvalue()
            item["bytes"], item["sha256"] = len(body), hashlib.sha256(body).hexdigest()
            (source / folder / item["path"]).write_bytes(body)
    (source / "untrusted-provenance.json").write_bytes(b"not trusted or executed")
    root = parent / "installed"
    args = argparse.Namespace(yes=True, disposable_guest=False, root=str(root), input_root=str(source),
        budget_bytes=PROVISION.download_total(pins) + PROVISION.RESERVE_BYTES + 1048576,
        timeout_seconds=30, model_profile=PROVISION.LARGE_MODEL_PROFILE, task_graph_decoder=False,
        native_cpu_source=None, native_cpu_build=None)
    return args, pins, source, root


class OfflineTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(mock.patch.object(PROVISION, "offline_platform"))
        self.stack.enter_context(mock.patch.object(PROVISION.urllib.request, "build_opener",
            side_effect=AssertionError("offline installation attempted network")))
        self.stack.enter_context(mock.patch.object(PROVISION.subprocess, "run",
            side_effect=AssertionError("inert test attempted runtime execution")))

    def test_verified_private_copies_precede_runtime_and_receipt_binds_final_roots(self):
        with tempfile.TemporaryDirectory() as temporary:
            args, pins, source, root = fixture(Path(temporary))
            originals = {path: path.read_bytes() for path in source.rglob("*") if path.is_file()}
            expanded = sum(PROVISION.wheel_expanded_bytes(source / "wheels" / item["path"])
                           for item in pins["wheels"])

            def runtime(checked_pins, destination, _deadline, _budget):
                self.assertEqual(checked_pins, pins)
                self.assertEqual(destination, root)
                self.assertFalse((root / "provision-report.json").exists())
                for folder, group in (("model", "files"), ("wheels", "wheels")):
                    for item in pins[group]:
                        original, copied = source / folder / item["path"], root / folder / item["path"]
                        self.assertEqual(copied.read_bytes(), originals[original])
                        self.assertNotEqual(copied.stat().st_ino, original.stat().st_ino)
                        self.assertEqual(copied.stat().st_nlink, 1)
                        self.assertEqual(copied.stat().st_mode & 0o777, 0o600)
                (root / "venv").mkdir(mode=0o700)
                return root / "venv", expanded, {}

            with mock.patch.object(PROVISION, "install_runtime", side_effect=runtime), \
                    contextlib.redirect_stdout(io.StringIO()):
                PROVISION.install_offline(args, pins)
            receipt = root / "provision-report.json"
            report = json.loads(receipt.read_bytes())
            self.assertTrue(report["success"])
            self.assertEqual(report["installation"], "offline-owner")
            self.assertEqual(report["owner_uid"], os.geteuid())
            self.assertEqual(report["runtime_root"], str(root / "venv"))
            self.assertEqual(report["model_root"], str(root / "model"))
            self.assertEqual(report["installed_wheels"], 38)
            self.assertEqual(report["model_pins_sha256"], hashlib.sha256((root / "model-pins.json").read_bytes()).hexdigest())
            self.assertEqual(report["requirements_sha256"], hashlib.sha256((root / "requirements.lock").read_bytes()).hexdigest())
            self.assertEqual(json.loads((root / "model-pins.json").read_bytes())["wheels"], pins["wheels"])
            self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)
            self.assertEqual(root.stat().st_mode & 0o777, 0o700)
            self.assertFalse((root / "untrusted-provenance.json").exists())
            self.assertFalse(report["network_required"] or report["runtime_autofetch_enabled"])
            self.assertEqual({path: path.read_bytes() for path in originals}, originals)

    def test_untrusted_inputs_refuse_before_any_runtime_or_success_receipt(self):
        for fault in ("corrupt", "size", "extra", "missing", "symlink", "hardlink", "fifo", "directory"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as temporary:
                args, pins, source, root = fixture(Path(temporary))
                file = source / "wheels" / pins["wheels"][-1]["path"]
                body = file.read_bytes()
                if fault == "corrupt":
                    file.write_bytes(bytes([body[0] ^ 1]) + body[1:])
                elif fault == "size":
                    file.write_bytes(body + b"x")
                elif fault == "extra":
                    (file.parent / "unexpected.whl").write_bytes(b"extra")
                else:
                    file.unlink()
                    if fault == "symlink":
                        original = Path(temporary) / "outside"
                        original.write_bytes(body)
                        file.symlink_to(original)
                    elif fault == "hardlink":
                        original = Path(temporary) / "outside"
                        original.write_bytes(body)
                        os.link(original, file)
                    elif fault == "fifo":
                        os.mkfifo(file)
                    elif fault == "directory":
                        file.mkdir()
                with mock.patch.object(PROVISION.venv.EnvBuilder, "create") as create, \
                        self.assertRaises((PROVISION.ProvisionError, OSError)):
                    PROVISION.install_offline(args, pins)
                create.assert_not_called()
                self.assertFalse((root / "provision-report.json").exists())
                if fault in ("symlink", "hardlink"):
                    self.assertEqual(original.read_bytes(), body)

    def test_root_scope_existing_data_and_confirmation_fail_without_installation(self):
        with tempfile.TemporaryDirectory() as temporary:
            args, _pins, source, root = fixture(Path(temporary))
            root.mkdir()
            retained = root / "existing"
            retained.write_bytes(b"owner data")
            with self.assertRaisesRegex(PROVISION.ProvisionError, "already exist"):
                PROVISION.offline_install_root(args)
            self.assertEqual(retained.read_bytes(), b"owner data")
            args.root = str(Path(temporary) / "other")
            for name, value in (("yes", False), ("disposable_guest", True), ("task_graph_decoder", True),
                                ("model_profile", PROVISION.DEFAULT_MODEL_PROFILE)):
                changed = copy.copy(args)
                setattr(changed, name, value)
                with self.subTest(name=name), self.assertRaises(PROVISION.ProvisionError):
                    PROVISION.offline_install_root(changed)
            alias = Path(temporary) / "alias"
            alias.symlink_to(source, target_is_directory=True)
            args.input_root = str(alias)
            with self.assertRaisesRegex(PROVISION.ProvisionError, "canonical"):
                PROVISION.offline_install_root(args)

    def test_expanded_budget_and_runtime_failure_never_publish_success(self):
        for fault in ("budget", "runtime"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as temporary:
                args, pins, _source, root = fixture(Path(temporary))
                if fault == "budget":
                    args.budget_bytes = PROVISION.download_total(pins) + PROVISION.RESERVE_BYTES
                expected = PROVISION.ProvisionError if fault == "budget" else subprocess.CalledProcessError
                with mock.patch.object(PROVISION.venv.EnvBuilder, "create",
                        side_effect=lambda runtime: runtime.mkdir(mode=0o700)) as create, \
                        mock.patch.object(PROVISION, "run_checked", side_effect=subprocess.CalledProcessError(
                            1, "synthetic runtime boundary")), self.assertRaises(expected):
                    PROVISION.install_offline(args, pins)
                if fault == "budget":
                    create.assert_not_called()
                else:
                    self.assertTrue((root / "venv").is_dir())
                self.assertFalse((root / "provision-report.json").exists())

    def test_input_directory_descriptors_survive_replaced_source_path(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            args, pins, source, root = fixture(parent)
            original = PROVISION.input_directory
            retained = parent / "original"
            decoy = parent / "decoy"
            decoy.mkdir()
            renamed = False

            def open_original(directory, name, names):
                nonlocal renamed
                if not renamed:
                    source.rename(retained)
                    source.symlink_to(decoy, target_is_directory=True)
                    renamed = True
                return original(directory, name, names)

            with mock.patch.object(PROVISION, "input_directory", side_effect=open_original), \
                    mock.patch.object(PROVISION, "install_runtime", return_value=(root / "venv", 0, {})), \
                    contextlib.redirect_stdout(io.StringIO()):
                PROVISION.install_offline(args, pins)
            self.assertEqual((root / "model" / "LICENSE").read_bytes(),
                             (retained / "model" / "LICENSE").read_bytes())
            self.assertEqual(list(decoy.iterdir()), [])

    def test_nonprivate_parent_and_symlinked_input_directory_are_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            args, pins, source, root = fixture(parent)
            parent.chmod(0o755)
            try:
                with self.assertRaisesRegex(PROVISION.ProvisionError, "private owner"):
                    PROVISION.offline_install_root(args)
            finally:
                parent.chmod(0o700)
            (source / "model").rename(source / "original-model")
            (source / "model").symlink_to(source / "original-model", target_is_directory=True)
            with self.assertRaises(OSError):
                PROVISION.install_offline(args, pins)
            self.assertFalse(root.exists())

    def test_writable_nonsticky_ancestor_cannot_hide_above_private_final_parent(self):
        for mode in (0o770, 0o777):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temporary:
                parent = Path(temporary)
                args, pins, _source, _root = fixture(parent)
                ancestor = parent / "unsafe"
                ancestor.mkdir()
                ancestor.chmod(mode)
                private = ancestor / "private"
                private.mkdir(mode=0o700)
                args.root = str(private / "new")
                with self.assertRaisesRegex(PROVISION.ProvisionError, "foreign replacement"):
                    PROVISION.install_offline(args, pins)
                self.assertFalse(Path(args.root).exists())

    def test_cli_preview_stays_inert_and_offline_does_not_authorize_guest_execution(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "untouched"
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(PROVISION.main(["--preview", "--root", str(root)]), 0)
            self.assertEqual(json.loads(output.getvalue())["mode"], "preview")
            self.assertFalse(root.exists())
            for extra in ([], ["--disposable-guest", "--yes"]):
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(PROVISION.main(["--install-offline", "--model-profile",
                        PROVISION.LARGE_MODEL_PROFILE, "--root", str(root), *extra]), 1)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(PROVISION.main(["--execute", "--yes", "--root", str(root)]), 1)
            self.assertFalse(root.exists())


class PlatformTests(unittest.TestCase):
    def test_offline_host_gate_refuses_root_wrong_python_or_non_debian(self):
        for failure in ("root", "python", "distribution"):
            with self.subTest(failure=failure), \
                    mock.patch.object(PROVISION.os, "getuid", return_value=0 if failure == "root" else 1000), \
                    mock.patch.object(PROVISION.os, "geteuid", return_value=0 if failure == "root" else 1000), \
                    mock.patch.object(PROVISION.sys, "version_info", (3, 12) if failure == "python" else (3, 13)), \
                    mock.patch.object(PROVISION.platform, "system", return_value="Linux"), \
                    mock.patch.object(PROVISION.platform, "machine", return_value="x86_64"), \
                    mock.patch.object(PROVISION.platform, "freedesktop_os_release", return_value={
                        "ID": "ubuntu" if failure == "distribution" else "debian", "VERSION_ID": "13"}), \
                    self.assertRaises(PROVISION.ProvisionError):
                PROVISION.offline_platform()


if __name__ == "__main__":
    unittest.main()
