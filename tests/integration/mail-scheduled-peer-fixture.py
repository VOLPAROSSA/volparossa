#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only

import argparse
from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import stat
import sys
from typing import Final
import zipfile

MAX_ARCHIVE: Final = 8 * 1024 * 1024
MAX_MODULE: Final = 128 * 1024 * 1024
MAX_NODE: Final = 192 * 1024 * 1024
DRAFT: Final = b"Subject: Scheduled peer update trial\r\n\r\nSaved owner draft.\r\n"
NAME: Final = "org.volparossa.peer_mail"
ADDON: Final = "volparossa-peer-draft@volparossa.local"
PRIOR_VERSION: Final = "0.1.6"
TARGET_VERSION: Final = "0.1.7"


class FixtureError(ValueError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise FixtureError(message)


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def canonical(path: Path) -> None:
    require(path.is_absolute() and path.resolve() == path, "canonical absolute fixture paths required")


def readonly_input(path: Path, maximum: int) -> None:
    canonical(path)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o222
            and info.st_nlink == 1 and 0 < info.st_size <= maximum, "bounded read-only guest input required")


@dataclass(frozen=True, slots=True)
class Inputs:
    work: Path
    package: Path
    node: Path
    signal_module: Path
    runtime: Path

    def validate(self) -> None:
        require(os.getuid() != 0, "an unprivileged fixture owner is required")
        canonical(self.work)
        home = Path.home().resolve(strict=True)
        require(self.work != home and self.work.is_relative_to(home), "fixture work must be inside the owner home")
        readonly_input(self.package, MAX_ARCHIVE)
        readonly_input(self.signal_module, MAX_MODULE)
        readonly_input(self.node, MAX_NODE)
        require(os.access(self.node, os.X_OK), "selected Node input must be executable")
        canonical(self.runtime)
        info = self.runtime.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o222,
                "the staged update runtime must be read-only")
        for source in ("peer_draft_install.py", "mail_managed_install.py"):
            readonly_input(self.runtime / source, 256 * 1024)
        sys.path[:0] = [str(self.runtime), str(self.runtime / "site")]


def inventory(package: Path) -> dict[str, str]:
    entries = {}
    for entry in (package, *sorted(package.rglob("*"))):
        info = entry.lstat()
        require(info.st_uid == os.getuid(), "the installed package has a different owner")
        relative = entry.relative_to(package).as_posix()
        if stat.S_ISDIR(info.st_mode):
            require(stat.S_IMODE(info.st_mode) == 0o700, "the installed package directory mode differs")
            entries[relative] = "directory"
        else:
            expected_mode = 0o500 if relative == "integration/peer-mail/thunderbird-host.py" else 0o400
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == expected_mode,
                    "the installed package file type or protected mode differs")
            entries[relative] = digest(entry)
    return entries


def prepare(inputs: Inputs) -> dict[str, str | bool]:
    from peer_draft_install import XPI_NAME, check_update_xpi, prepare_verified_bundle
    from mail_managed_install import SIGNAL_MODULE, SIGNAL_MODULE_SHA256, enroll

    require(not os.path.lexists(inputs.work), "a fresh fixture work directory is required")
    require(digest(inputs.signal_module) == SIGNAL_MODULE_SHA256, "selected Signal module digest differs")
    registration = Path.home() / ".mozilla/native-messaging-hosts" / (NAME + ".json")
    require(all(not os.path.lexists(registration.with_suffix(suffix)) for suffix in (".json", ".node", ".lock")),
            "the isolated owner already has a paired Mail registration")
    inputs.work.mkdir(mode=0o700)
    archive = inputs.work / "package.tar.gz"
    shutil.copyfile(inputs.package, archive)
    archive.chmod(0o600)
    archive_sha = digest(archive)
    managed = inputs.work / "managed"
    managed.mkdir(mode=0o700)
    (managed / "current").mkdir(mode=0o700)
    current = managed / "current/package"
    prepare_verified_bundle(archive, current, archive_sha, archive.stat().st_size)
    xpi = current / XPI_NAME
    target_xpi = xpi.read_bytes()
    require(check_update_xpi(target_xpi) == TARGET_VERSION, "the fixture target must be paired Mail 0.1.7")
    xpi.unlink()
    with zipfile.ZipFile(io.BytesIO(target_xpi)) as source, zipfile.ZipFile(xpi, "x") as previous:
        for member in source.infolist():
            data = source.read(member)
            if member.filename == "manifest.json":
                data = json.dumps({**json.loads(data), "version": PRIOR_VERSION}).encode()
            previous.writestr(member, data)
    xpi.chmod(0o400)
    require(check_update_xpi(xpi.read_bytes()) == PRIOR_VERSION, "the prior add-on identity differs")
    module = managed / SIGNAL_MODULE
    module.parent.mkdir(mode=0o700, parents=True)
    shutil.copyfile(inputs.signal_module, module)
    module.chmod(0o400)
    profile = inputs.work / "profile"
    profile.mkdir(mode=0o700)
    (profile / "saved-draft.eml").write_bytes(DRAFT)
    policy = inputs.work / "policies.json"
    policy.write_text(json.dumps({"policies": {"ExtensionSettings": {ADDON: {
        "installation_mode": "normal_installed", "install_url": xpi.as_uri(), "updates_disabled": True}}}}))
    policy.chmod(0o600)
    installer = runpy.run_path(str(current / "scripts/peer_draft_install.py"))
    installer["register"](inputs.node)
    enroll(managed, profile, policy)
    before = {"archive_sha256": archive_sha, "target_xpi_sha256": hashlib.sha256(target_xpi).hexdigest(),
              "prior_inventory": inventory(current), "policy_sha256": digest(policy),
              "registration_sha256": digest(registration), "node_binding": str(registration.with_suffix(".node").readlink()),
              "profile_device": profile.stat().st_dev, "profile_inode": profile.stat().st_ino}
    (inputs.work / "before.json").write_text(json.dumps(before, sort_keys=True))
    return {"prepared": True, "archive_sha256": archive_sha, "prior_version": PRIOR_VERSION,
            "target_version": TARGET_VERSION}


def verify(inputs: Inputs, phase: str) -> dict[str, str | bool]:
    from peer_draft_install import XPI_NAME, read_owner_file, update_members
    from mail_managed_install import SIGNAL_MODULE, SIGNAL_MODULE_SHA256

    before = json.loads(read_owner_file(inputs.work / "before.json", 16 * 1024, private=True))
    archive_sha = digest(inputs.package)
    require(before["archive_sha256"] == archive_sha and digest(inputs.work / "package.tar.gz") == archive_sha,
            "the enrolled candidate archive differs")
    attempt = json.loads(read_owner_file(inputs.work / "state/last-attempt.json", 4096, private=True))
    profile = inputs.work / "profile"
    identity = profile.lstat()
    require(stat.S_ISDIR(identity.st_mode) and (identity.st_dev, identity.st_ino)
            == (before["profile_device"], before["profile_inode"]), "the enrolled profile was replaced")
    require((profile / "saved-draft.eml").read_bytes() == DRAFT, "the saved owner draft differs")
    require(digest(inputs.work / "policies.json") == before["policy_sha256"], "the enrolled policy differs")
    registration = Path.home() / ".mozilla/native-messaging-hosts" / (NAME + ".json")
    require(digest(registration) == before["registration_sha256"]
            and str(registration.with_suffix(".node").readlink()) == before["node_binding"],
            "the native registration or selected Node binding differs")
    managed = inputs.work / "managed"
    require(digest(managed / SIGNAL_MODULE) == SIGNAL_MODULE_SHA256, "the enrolled Signal module differs")
    current = managed / "current/package"
    match phase:
        case "deferred":
            require(attempt == {"state": "deferred", "reason": "outside_rollout"}, "the timer did not defer rollout")
            require(inventory(current) == before["prior_inventory"], "a deferred timer changed the installed package")
            require(not os.path.lexists(managed / "current/release.json"), "a deferred timer selected a release")
        case "selected":
            require(attempt == {"state": "selected", "sha256": archive_sha}, "the timer selected another release")
            selected = json.loads(read_owner_file(managed / "current/release.json", 4096, private=True))
            require(selected["sha256"] == archive_sha and selected["addon_version"] == TARGET_VERSION
                    and selected["xpi_sha256"] == before["target_xpi_sha256"], "the selected release record differs")
            expected = update_members(inputs.package.read_bytes())
            expected_inventory = {name: hashlib.sha256(data).hexdigest() for name, data in expected.items()}
            for name in expected:
                expected_inventory.update({parent.as_posix(): "directory" for parent in Path(name).parents})
            require(inventory(current) == expected_inventory,
                    "the installed package differs from the signed candidate")
            require(digest(current / XPI_NAME) == before["target_xpi_sha256"], "the selected XPI differs")
            retained = managed / ("previous-for-" + archive_sha) / "package"
            require(inventory(retained) == before["prior_inventory"], "the original retained package differs")
        case _:
            raise FixtureError("unsupported fixture verification phase")
    return {"phase": phase, "archive_sha256": archive_sha, "saved_draft_preserved": True,
            "profile_and_policy_preserved": True, "registration_and_runtime_preserved": True,
            "installed_package_verified": True}


def main() -> None:
    parser = argparse.ArgumentParser(description="Prepare and verify the owner-side scheduled peer Mail trial")
    parser.add_argument("operation", choices=("prepare", "verify"))
    for name in ("work", "package", "node", "signal-module", "runtime"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--phase", choices=("deferred", "selected"))
    args = parser.parse_args()
    require((args.operation == "verify") == (args.phase is not None), "verification requires its phase")
    os.umask(0o077)
    inputs = Inputs(args.work, args.package, args.node, args.signal_module, args.runtime)
    inputs.validate()
    report = prepare(inputs) if args.operation == "prepare" else verify(inputs, args.phase)
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
