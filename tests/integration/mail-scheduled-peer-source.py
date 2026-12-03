#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import socket
import stat
import subprocess
import sys
import tempfile
import time
import zipfile

ROLLOUT = {1: 0, 2: 100}
ROLES = ("root", "targets", "snapshot", "timestamp")
TARGET = "volparossa-paired-mail-linux-x86_64-alpha.tar.gz"
FEED_NAME = "volparossa-mail-linux-x86_64-alpha-update"
FEED_TYPE = "application/vnd.volparossa.mail-tuf+zip"
PACKAGE_SHA256 = "f36eae54c5184ba0efb4d8494e65dbb60d7c3d070218cb98d4fb750b13e69ee2"
NATIVE_CHUNK_BYTES = 256 * 1024


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def varint(value: int) -> bytes:
    encoded = bytearray()
    while value >= 128:
        encoded.append((value & 127) | 128)
        value >>= 7
    encoded.append(value)
    return bytes(encoded)


def field(number: int, value: str | bytes | int) -> bytes:
    if isinstance(value, int):
        return varint(number << 3) + varint(value)
    raw = value.encode() if isinstance(value, str) else value
    return varint(number << 3 | 2) + varint(len(raw)) + raw


def native_payload(feed: bytes, revision: int) -> tuple[bytes, int]:
    chunks = [feed[offset:offset + NATIVE_CHUNK_BYTES] for offset in range(0, len(feed), NATIVE_CHUNK_BYTES)]
    chunk_hashes = [hashlib.sha256(chunk).digest() for chunk in chunks]
    encoded_chunks = b"".join(field(5, field(1, chunk_hash) + field(2, len(chunk)))
                              for chunk_hash, chunk in zip(chunk_hashes, chunks, strict=True))
    payload = (field(1, FEED_NAME) + field(2, revision) + field(3, FEED_TYPE) + field(4, len(feed))
               + encoded_chunks + field(6, bytes.fromhex(digest(feed))))
    return payload, len(set(chunk_hashes))


def encoded_feed(payload: bytes, metadata: dict[str, bytes], revision: int) -> bytes:
    members = {f"metadata/{revision}.targets.json": metadata["targets"],
               f"metadata/{revision}.snapshot.json": metadata["snapshot"],
               "metadata/timestamp.json": metadata["timestamp"], f"targets/{digest(payload)}.{TARGET}": payload}
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in sorted(members.items()):
            item = zipfile.ZipInfo(name, date_time=(2001, 1, 1, 0, 0, 0))
            item.external_attr = (stat.S_IFREG | 0o644) << 16
            archive.writestr(item, data)
    return buffer.getvalue()


def signed_feeds(runtime: Path, package: Path, mail_revision: str, core_revision: str, authority: Path) -> bytes:
    sys.path[:0] = [str(runtime), str(runtime / "site")]
    import mail_update
    import mail_update_feed
    from securesystemslib.signer import CryptoSigner
    from tuf.api.metadata import MetaFile, Metadata, Root, Snapshot, TargetFile, Targets, Timestamp

    with package.open("rb") as stream:
        payload = stream.read(1024 * 1024)
    require(mail_update.TARGET == TARGET and 0 < len(payload) < 1024 * 1024 and digest(payload) == PACKAGE_SHA256,
            "invalid scheduled package identity")
    require(Path(mail_update_feed.__file__).resolve() == runtime / "mail_update_feed.py",
            "scheduled trial needs the enrolled Mail feed exporter")
    expiry = datetime.now(timezone.utc) + timedelta(hours=2)
    signers = {role: CryptoSigner.generate_ed25519() for role in ROLES}

    def sign(payload, role: str) -> bytes:
        metadata = Metadata(payload)
        metadata.sign(signers[role])
        return metadata.to_bytes()

    root = Root(version=1, expires=expiry)
    for role, signer in signers.items():
        root.add_key(signer.public_key, role)
    bootstrap = sign(root, "root")
    root_path = authority / "root.json"
    root_path.write_bytes(bootstrap)
    for revision, percentage in ROLLOUT.items():
        target = TargetFile.from_data(TARGET, payload, ["sha256"])
        target.unrecognized_fields["custom"] = dict(
            sequence=1, source_revision=mail_revision, core_revision=core_revision,
            managed_protocol=1, rollout_percent=percentage,
        )
        targets = sign(Targets(revision, expires=expiry, targets={TARGET: target}), "targets")
        snapshot = sign(Snapshot(revision, expires=expiry,
                                meta={"targets.json": MetaFile.from_data(revision, targets, ["sha256"])}), "snapshot")
        timestamp = sign(Timestamp(revision, expires=expiry,
                                  snapshot_meta=MetaFile.from_data(revision, snapshot, ["sha256"])), "timestamp")
        with tempfile.TemporaryDirectory(prefix="mail-signing-", dir=authority) as source:
            feed = Path(source)
            (feed / "metadata").mkdir()
            (feed / "targets").mkdir()
            (feed / f"metadata/{revision}.targets.json").write_bytes(targets)
            (feed / f"metadata/{revision}.snapshot.json").write_bytes(snapshot)
            (feed / "metadata/timestamp.json").write_bytes(timestamp)
            (feed / f"targets/{PACKAGE_SHA256}.{TARGET}").write_bytes(payload)
            expected = mail_update_feed.ExpectedRelease(core_revision, mail_revision, 1, percentage,
                                                       PACKAGE_SHA256, None)
            receipt = mail_update_feed.prepare_feed(root_path, feed, authority / f"feed-{revision}.zip", expected)
        (authority / f"feed-{revision}.json").write_text(json.dumps(receipt, sort_keys=True))
    return bootstrap


def core_command(core: Path, control: Path, arguments: list[str | Path]) -> bytes:
    result = subprocess.run([core, "--control-socket", control, *arguments],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=180, check=True).stdout
    require(len(result) <= 131072, "Core receipt exceeds trial bound")
    return result


def initialize(args: argparse.Namespace) -> dict:
    require(re.fullmatch(r"[a-f0-9]{40}", args.mail_revision) is not None
            and re.fullmatch(r"[a-f0-9]{40}", args.core_revision) is not None, "invalid source pin")
    args.authority.mkdir(mode=0o700)
    root = signed_feeds(args.runtime, args.package, args.mail_revision, args.core_revision, args.authority)
    (args.authority / "passphrase").write_text(secrets.token_hex(24) + "\n")
    unlock = ["--identity", args.authority / "identity.key", "--passphrase-file", args.authority / "passphrase"]
    core_command(args.core, args.control, ["init", *unlock])
    publisher = json.loads(core_command(args.core, args.control, ["content", "recipient-key", *unlock]))
    key = publisher["identity_public_key_hex"]
    require(re.fullmatch(r"[a-f0-9]{64}", key) is not None, "wrong Core publisher key")
    (args.authority / "publisher").write_text(key)
    return {"publisher_key": key, "root_hex": root.hex(), "root_sha256": digest(root),
            "archive_sha256": PACKAGE_SHA256,
            "exporter_sha256": digest((args.runtime / "mail_update_feed.py").read_bytes())}


def publish(args: argparse.Namespace) -> dict:
    sys.path[:0] = [str(args.runtime), str(args.runtime / "site")]
    from mail_update import PEER_FEED_NAME, PEER_FEED_TYPE

    require((PEER_FEED_NAME, PEER_FEED_TYPE) == (FEED_NAME, FEED_TYPE), "Mail named feed differs from trial pin")
    revision = args.revision
    require(re.fullmatch(r"[a-f0-9]{64}", args.holder_key) is not None, "invalid holder pin")
    bundle = args.authority / f"feed-{revision}.zip"
    receipt_path = args.authority / f"feed-{revision}.json"
    operator_export = json.loads(receipt_path.read_bytes())
    payload = bundle.read_bytes()
    require(operator_export["feed_bytes"] == len(payload) and operator_export["feed_sha256"] == digest(payload),
            "Mail feed differs from the operator export")
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        public_metadata = dict(targets=archive.read(f"metadata/{revision}.targets.json").hex(),
                               snapshot=archive.read(f"metadata/{revision}.snapshot.json").hex(),
                               timestamp=archive.read("metadata/timestamp.json").hex())
    publisher = (args.authority / "publisher").read_text()
    unlock = ["--identity", args.authority / "identity.key", "--passphrase-file", args.authority / "passphrase"]
    with tempfile.TemporaryDirectory(prefix="mail-publish-", dir=args.authority) as source:
        manifest, cache = Path(source) / "manifest.bin", Path(source) / "chunks"
        publication = json.loads(core_command(args.core, args.control, [
            "content", "publish", "--input", bundle, "--expected-input-sha256", digest(payload),
            "--expected-publisher-key", publisher, "--cache", cache, "--manifest", manifest,
            "--name", FEED_NAME, "--content-type", FEED_TYPE, "--revision", str(revision),
            "--lifetime-seconds", "7200", *unlock,
        ]))
        signed_manifest = manifest.read_bytes()
        require(publication["manifest_id"] == digest(signed_manifest)
                and publication["publisher_key_hex"] == publisher, "Core publication identity differs")
        deposit = json.loads(core_command(args.core, args.control, [
            "content", "custody", "deposit", "--manifest", manifest, "--cache", cache,
            "--provider-key", args.holder_key, *unlock,
        ]))
        observed_at = int(time.time())
        observers = deposit["observations"]
        require(deposit["manifest_id"] == publication["manifest_id"] and deposit["complete"] is True
                and deposit["confirmed_complete_providers"] == 1 and len(observers) == 1
                and observers[0]["provider_key_hex"] == args.holder_key and observers[0]["state"] == "complete",
                "selected provider did not retain the scheduled feed")
    bundle.unlink()
    receipt_path.unlink()
    require(not Path(source).exists() and not bundle.exists(), "publication source remains present")
    return dict(publisher_key=publisher, holder_key=args.holder_key, revision=revision,
                rollout_percent=ROLLOUT[revision], feed_sha256=digest(payload), feed_bytes=len(payload),
                manifest_hex=signed_manifest.hex(), custody_receipt_hex=observers[0]["signed_receipt_hex"],
                metadata=public_metadata, observed_at=observed_at, source_removed=True, operator_export=operator_export)


def verify_host(report: dict, topology: dict, core_revision: str, mail_revision: str, package: Path) -> None:
    payload = package.read_bytes()
    require(len(payload) < 1024 * 1024 and digest(payload) == PACKAGE_SHA256, "package identity differs from trial pin")
    version = report["version"]
    require(version in (1, 2) and (report["core_revision"], report["mail_revision"]) == (core_revision, mail_revision)
            and topology["success"] is True and topology["source_revision"] == core_revision
            and all(report[key] is True for key in ("actual_user_timer", "packaged_socket_access", "unix_only_service",
                                                    "private_runtime_retired", "disposable_owner_removed")),
            "scheduled trial revision or lifecycle differs")
    prior, next_trigger = report["timer_trigger_monotonic"]
    require(type(prior) is type(next_trigger) is int and 0 < prior < next_trigger,
            "scheduled trial did not observe two timer firings")
    for phase in ("deferred", "selected"):
        outcome = report[phase]
        require(outcome["phase"] == phase and outcome["archive_sha256"] == PACKAGE_SHA256
                and all(outcome[key] is True for key in ("saved_draft_preserved", "profile_and_policy_preserved",
                        "registration_and_runtime_preserved", "installed_package_verified")),
                "Mail selections or private state differ")
    custody = topology["custody"]
    route = custody["phases"]["mail-update"]
    require(route["gates"]["exit_mptcp_tls_completed"] >= 2,
            "protected route did not complete the Mail phase")
    holder = custody["replacement"]["state"]["confirmed_holders"][0]
    nodes = [node for node, key in custody["layout"]["provider_keys"].items() if key == holder]
    checks = runpy.run_path(str(Path(__file__).with_name("content-retain-smoke.py")))
    fields = checks["fields"]
    peer = report["holder_peer"]
    require(len(nodes) == 1 and custody["expected_peers"][nodes[0]] == peer and checks["C"]["peer_key"](peer) == holder,
            "scheduled feed provider differs from topology enrollment")
    enrollment = report["enrollment"]
    if version == 2:
        profiles = runpy.run_path(str(Path(__file__).with_name("mail-update-runtime.py")))["PROFILES"]
        scheduled = profiles["scheduled"]
        require(scheduled.revision == mail_revision
                and enrollment["exporter_sha256"] == scheduled.sources["scripts/mail_update_feed.py"],
                "Mail operator exporter differs from the enrolled source")
    bootstrap = bytes.fromhex(enrollment["root_hex"])
    root = json.loads(bootstrap)["signed"]
    publisher = bytes.fromhex(enrollment["publisher_key"])
    require(0 < len(bootstrap) <= 16384 and digest(bootstrap) == enrollment["root_sha256"]
            and enrollment["archive_sha256"] == PACKAGE_SHA256 and len(publisher) == 32
            and root["_type"] == "root" and root["version"] == 1 and root["consistent_snapshot"] is True
            and set(root["roles"]) == set(ROLES) and len(root["keys"]) == 4, "incorrect TUF enrollment")
    keys = root["keys"]
    require(all(key["keytype"] == key["scheme"] == "ed25519" and set(key["keyval"]) == {"public"}
                and re.fullmatch(r"[a-f0-9]{64}", key["keyval"]["public"]) for key in keys.values())
            and len({key["keyval"]["public"] for key in keys.values()}) == 4
            and publisher.hex() not in {key["keyval"]["public"] for key in keys.values()}, "TUF authorities overlap")

    def verified(raw: bytes, role: str, revision: int, at: int) -> dict:
        require(0 < len(raw) <= 16384, "TUF metadata exceeds its bound")
        document = json.loads(raw)
        signed = document["signed"]
        signature, = document["signatures"]
        key_id, = root["roles"][role]["keyids"]
        require(root["roles"][role]["threshold"] == 1 and signature["keyid"] == key_id
                and signed["_type"] == role and signed["version"] == revision
                and datetime.fromisoformat(signed["expires"].replace("Z", "+00:00")).timestamp() > at,
                "TUF metadata role, version, or expiry differs")
        checks["verify_signature"](json.dumps(signed, sort_keys=True, separators=(",", ":")).encode(),
            bytes.fromhex(signature["sig"]), bytes.fromhex(keys[key_id]["keyval"]["public"]), b"")
        return signed

    require(len(report["publications"]) == 2, "expected two scheduled publications")
    for revision, case in enumerate(report["publications"], 1):
        percentage, at = ROLLOUT[revision], case["observed_at"]
        require(case["holder_key"] == holder and case["publisher_key"] == publisher.hex()
                and case["revision"] == revision and case["rollout_percent"] == percentage
                and case["source_removed"] is True, "publication or source removal evidence differs")
        verified(bootstrap, "root", 1, at)
        raw = {role: bytes.fromhex(case["metadata"][role]) for role in ROLES if role != "root"}
        targets, snapshot, timestamp = (verified(raw[role], role, revision, at)
                                         for role in ("targets", "snapshot", "timestamp"))
        require(targets["targets"] == {TARGET: {"length": len(payload), "hashes": {"sha256": PACKAGE_SHA256},
                    "custom": dict(sequence=1, source_revision=mail_revision, core_revision=core_revision,
                                   managed_protocol=1, rollout_percent=percentage)}}
                and snapshot["meta"] == {"targets.json": dict(version=revision, length=len(raw["targets"]),
                                                               hashes={"sha256": digest(raw["targets"])})}
                and timestamp["meta"] == {"snapshot.json": dict(version=revision, length=len(raw["snapshot"]),
                                                                 hashes={"sha256": digest(raw["snapshot"])})},
                "the signed feeds do not authorize the same archive with different percentages")
        feed = encoded_feed(payload, raw, revision)
        require(len(feed) == case["feed_bytes"] and digest(feed) == case["feed_sha256"], "peer feed bytes differ")
        if version == 2:
            require(case["operator_export"] == dict(name=FEED_NAME, content_type=FEED_TYPE, feed_bytes=len(feed),
                    feed_sha256=digest(feed), archive_sha256=PACKAGE_SHA256, sequence=1, rollout_percent=percentage,
                    mail_revision=mail_revision, core_revision=core_revision, recovery_for=None),
                    "operator export does not bind the exact signed Core publication")
        manifest = bytes.fromhex(case["manifest_hex"])
        outer = fields(manifest, 4096)
        body = fields(outer[1], 4096)
        exact_payload, unique_chunks = native_payload(feed, revision)
        require(set(outer) == {1, 2} and set(body) == set(range(1, 9)) and body[1] == body[6] == 1
                and body[2] == publisher and len(body[5]) == 32 and body[3] <= at < body[4]
                and body[4] - body[3] == 7200 and body[7].hex() == digest(body[8]) and body[8] == exact_payload,
                "signed Core envelope differs")
        checks["verify_signature"](outer[1], outer[2], publisher, b"VOLPAROSSA/native-content-manifest/v1\0")
        _, claim = checks["envelope"](bytes.fromhex(case["custody_receipt_hex"]), holder, 3, at)
        require(set(claim) == {1, 2, 3, 4, 6, 7, 8, 9, 10, 11} and claim[3].hex() == holder
                and claim[4] == publisher and claim[6] == 2 and claim[7].hex() == digest(manifest)
                and claim[8].hex() == digest(feed) and claim[9] == len(feed) and claim[10] == unique_chunks
                and claim[11] == body[4], "signed custody receipt does not bind the exact peer feed")
    provider = route["privacy"]["exit"]["provider_application"][nodes[0]]
    require(provider["response_payload_bytes"] >= sum(case["feed_bytes"] for case in report["publications"]),
            "protected provider responses did not carry both feed sizes")


def main() -> None:
    parser = argparse.ArgumentParser(description="Publish the disposable scheduled Mail feeds to real Core custody")
    for name in ("authority", "runtime", "core", "control"):
        parser.add_argument("--" + name, type=Path, required=True)
    commands = parser.add_subparsers(dest="action", required=True)
    prepare = commands.add_parser("initialize")
    prepare.add_argument("--package", type=Path, required=True)
    prepare.add_argument("--mail-revision", required=True)
    prepare.add_argument("--core-revision", required=True)
    deposit = commands.add_parser("publish")
    deposit.add_argument("--revision", type=int, choices=ROLLOUT, required=True)
    deposit.add_argument("--holder-key", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    require(os.getuid() != 0 and {name for _, name in socket.if_nameindex()} == {"lo"},
            "requires an unprivileged test publisher without external interfaces")
    print(json.dumps(initialize(args) if args.action == "initialize" else publish(args), sort_keys=True))


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["verify-host", receipt, topology, core_revision, mail_revision, package]:
            verify_host(json.loads(Path(receipt).read_bytes()), json.loads(Path(topology).read_bytes()),
                        core_revision, mail_revision, Path(package))
        case _:
            main()
