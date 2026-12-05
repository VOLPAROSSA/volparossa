#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Bind a disposable guest's installed browser, packaged Core and test-only driver."""
import configparser
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path("/home/vpci/browser-network-runtime")
APP = Path("/usr/bin/volparossa-browser")
LIB = Path("/usr/lib/volparossa-browser")
VERSION = "161.0.1"
FIREFOX_SOURCE_STAMP = "7a5e357cc05ed44e67d9b67ab2b68a53af1df835"
TOOLS = ("smoke_browser_startup", "smoke_compute_model", "smoke_network",
         "smoke_network_core", "smoke_privacy", "stage_firefox")


def require(ok):
    if not ok:
        raise ValueError("installed browser identity check failed")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def installed_files():
    ini = configparser.ConfigParser(interpolation=None)
    require(ini.read(LIB / "application.ini"))
    require(ini["App"]["Name"] == "VolparossaBrowser" and ini["App"]["Version"] == VERSION)
    require(ini["App"]["SourceStamp"] == FIREFOX_SOURCE_STAMP)
    exe = APP.resolve(strict=True)
    require(exe == LIB / "volparossa-browser" and os.access(exe, os.X_OK))
    paths = [exe, LIB / "libxul.so", LIB / "application.ini", LIB / "omni.ja", LIB / "browser/omni.ja"]
    for path in [APP, *paths]:
        require(subprocess.check_output(["dpkg-query", "-S", str(path)], text=True).strip() ==
                f"volparossa-browser: {path}")
    return {"build_id": ini["App"]["BuildID"], "source_stamp": ini["App"]["SourceStamp"],
            "files": {str(path): digest(path) for path in paths}}


def provision(bundle):
    require(ROOT.parent == Path.home() and not ROOT.exists() and os.getuid() != 0)
    require(subprocess.check_output(["systemd-detect-virt"], text=True).strip() == "kvm")
    os.umask(0o022)
    pins = json.loads((HERE / "browser-native-tab-pins.json").read_bytes())
    fetch = runpy.run_path(str(HERE / "browser-network-provision.py"))["fetch"]
    (ROOT / "build/firefox-native").mkdir(parents=True)
    for tool in TOOLS:
        name = f"scripts/{tool}.py"
        url = f"https://raw.githubusercontent.com/VOLPAROSSA/volparossa-browser/{pins['revision']}/{name}"
        fetch(url, ROOT / name, pins["files"][name])
    for src, dst in (("browser-native-core.py", "browser_native_core.py"),
                     ("browser-native-runtime.py", "browser_native_runtime.py"),
                     ("browser-native-ui.py", "browser-native-ui.py"),
                     ("browser-installed-runtime.py", "browser-installed-runtime.py")):
        (ROOT / "scripts" / dst).write_bytes((HERE / src).read_bytes())
    app_pin, = json.loads((HERE.parent / "packaging/browser-native-app-pin.json").read_bytes())
    archive_pin, = json.loads((HERE.parent / "packaging/browser-installer-pin.json").read_bytes())
    expected, = [v for v in archive_pin["files"].values() if v.get("output") == "browser.tar.gz"]
    require(digest(bundle) == expected["sha256"])
    core_pin, = json.loads((HERE.parent / "packaging/browser-shared-core-pin.json").read_bytes())
    core_archive, = [v for v in core_pin["files"].values() if v.get("output") == "core.deb"]
    core_paths = [Path("/usr/bin/volparossa"), Path("/usr/bin/volparossa-agent"),
                  Path("/usr/libexec/volparossa/volparossa-helper"), Path("/usr/libexec/volparossa/volparossa-mpquic")]
    installed = installed_files()
    record = dict(kind="installed-browser-debian", browser_revision=app_pin["revision"],
                  runtime_version=VERSION, runtime_source_stamp=installed["source_stamp"], installed=installed,
                  installer_sha256=expected["sha256"], javascript_overlay=None,
                  shared_core=dict(source=core_pin["revision"], package_sha256=core_archive["sha256"],
                                   files={str(path): digest(path) for path in core_paths}))
    (ROOT / "native-bundle.json").write_text(json.dumps(record, sort_keys=True) + "\n")


if __name__ == "__main__":
    provision(Path(sys.argv[1]))
