#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only

from dataclasses import dataclass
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

NAME = "volparossa-mail-linux-x86_64-alpha-update"
CONTENT_TYPE = "application/vnd.volparossa.mail-tuf+zip"
TARGET = "volparossa-paired-mail-linux-x86_64-alpha.tar.gz"
ROLES = ("root", "targets", "snapshot", "timestamp")
HEX40 = re.compile(r"[0-9a-f]{40}")
HEX64 = re.compile(r"[0-9a-f]{64}")
FETCH_FIELDS = ("operation", "publisher_key", "name", "revision", "manifest_id", "sha256", "bytes",
                "peer_bytes", "provider_peer_ids", "providers_used", "publication_expires_unix_seconds",
                "origin_body_bytes", "origin_range_requests", "origin_authenticated", "local_delivery", "cache_only")


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def package(sequence: int) -> bytes:
    return f"VOLPAROSSA synthetic Mail update staging fixture version {sequence}\n".encode()


def feed_archive(metadata: dict[str, bytes], sequence: int) -> bytes:
    members = {f"metadata/{sequence}.{role}.json": metadata[role] for role in ("targets", "snapshot")}
    members["metadata/timestamp.json"] = metadata["timestamp"]
    payload = package(sequence)
    members[f"targets/{sha(payload)}.{TARGET}"] = payload
    result = io.BytesIO()
    with zipfile.ZipFile(result, "w") as archive:
        for name, raw in sorted(members.items()):
            info = zipfile.ZipInfo(name, date_time=(2001, 1, 1, 0, 0, 0))
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            archive.writestr(info, raw, compress_type=zipfile.ZIP_STORED)
    return result.getvalue()


@dataclass(frozen=True)
class Invocation:
    core: Path
    control: Path
    worker_parent: Path
    cache_parent: Path
    holder_key: str
    holder_peer: str
    runtime: Path
    core_revision: str
    mail_revision: str


def trial(args: Invocation) -> dict:
    require(os.geteuid() != 0 and [name for _, name in socket.if_nameindex()] == ["lo"],
            "requires an unprivileged receiver without an external interface")
    require(HEX40.fullmatch(args.core_revision) and HEX40.fullmatch(args.mail_revision)
            and HEX64.fullmatch(args.holder_key) and args.holder_peer
            and all(path.is_absolute() for path in (args.core, args.control, args.worker_parent,
                                                    args.cache_parent, args.runtime)), "invalid enrolled trial inputs")
    sys.path[:0] = [str(args.runtime), str(args.runtime / "site")]
    import mail_update
    from securesystemslib.signer import CryptoSigner
    from tuf.api import exceptions
    from tuf.api.metadata import MetaFile, Metadata, Root, Snapshot, TargetFile, Targets, Timestamp
    script = args.runtime / "mail_update.py"
    require(Path(mail_update.__file__).resolve() == script.resolve()
            and (mail_update.PEER_FEED_NAME, mail_update.PEER_FEED_TYPE, mail_update.TARGET) == (NAME, CONTENT_TYPE, TARGET),
            "trial did not load the enrolled Mail update adapter")
    started = int(time.time())
    signers = {role: CryptoSigner.generate_ed25519() for role in ROLES}
    wrong_signer = CryptoSigner.generate_ed25519()
    expiry = datetime.now(timezone.utc) + timedelta(hours=2)

    def signed(payload, role: str, signer=None) -> bytes:
        document = Metadata(payload)
        document.sign(signers[role] if signer is None else signer)
        return document.to_bytes()

    root = Root(version=1, expires=expiry)
    for role, signer in signers.items():
        root.add_key(signer.public_key, role)
    bootstrap = signed(root, "root")
    tuf_keys = {signer.public_key.keyval["public"] for signer in (*signers.values(), wrong_signer)}

    def command(*command_args: str | Path) -> bytes:
        raw = subprocess.run([args.core, "--control-socket", args.control, *command_args],
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=240, check=True).stdout
        require(len(raw) <= 131072, "Core trial response exceeded its bound")
        return raw

    cases = []
    cache_token = secrets.token_hex(16)
    with tempfile.TemporaryDirectory(prefix="mail-update-peer-", dir=args.worker_parent) as work:
        work_root = Path(work)
        trusted = work_root / "trusted-root.json"
        trusted.write_bytes(bootstrap)
        state = work_root / "update-state"
        for sequence in (1, 2):
            target = TargetFile.from_data(TARGET, package(sequence), ["sha256"])
            target.unrecognized_fields["custom"] = dict(sequence=sequence, source_revision=args.mail_revision,
                                                        core_revision=args.core_revision)
            targets = signed(Targets(sequence, expires=expiry, targets={TARGET: target}), "targets",
                             signers["targets"] if sequence == 1 else wrong_signer)
            snapshot = signed(Snapshot(sequence, expires=expiry,
                              meta={"targets.json": MetaFile.from_data(sequence, targets, ["sha256"])}), "snapshot")
            timestamp = signed(Timestamp(sequence, expires=expiry,
                               snapshot_meta=MetaFile.from_data(sequence, snapshot, ["sha256"])), "timestamp")
            metadata = dict(targets=targets, snapshot=snapshot, timestamp=timestamp)
            archive = feed_archive(metadata, sequence)
            require(len(archive) <= 65536, "synthetic feed exceeded one native chunk")
            with tempfile.TemporaryDirectory(dir=work_root) as origin:
                source = Path(origin)
                bundle, identity, secret = (source / name for name in ("feed.zip", "identity.key", "passphrase"))
                bundle.write_bytes(archive)
                secret.write_text(secrets.token_hex(24) + "\n")
                secret.chmod(0o600)
                unlock = ["--identity", identity, "--passphrase-file", secret]
                command("init", *unlock)
                publisher = json.loads(command("content", "recipient-key", *unlock))["identity_public_key_hex"]
                require(publisher not in tuf_keys, "transport publisher reused TUF signing authority")
                manifest, store = source / "manifest.bin", source / "chunks"
                publication = json.loads(command("content", "publish", "--input", bundle, "--expected-input-sha256", sha(archive),
                    "--expected-publisher-key", publisher, "--cache", store, "--manifest", manifest, "--name", NAME,
                    "--content-type", CONTENT_TYPE, "--revision", "1", "--lifetime-seconds", "7200", *unlock))
                manifest_raw = manifest.read_bytes()
                require(publication["manifest_id"] == sha(manifest_raw)
                        and publication["publisher_key_hex"] == publisher, "Core publication enrollment differs")
                deposit = json.loads(command("content", "custody", "deposit", "--manifest", manifest, "--cache", store,
                                             "--provider-key", args.holder_key, *unlock))
                observed_at = int(time.time())
                require(deposit["manifest_id"] == sha(manifest_raw) and deposit["complete"] is True
                        and deposit["confirmed_complete_providers"] == 1 and len(deposit["observations"]) == 1
                        and deposit["observations"][0]["provider_key_hex"] == args.holder_key
                        and deposit["observations"][0]["state"] == "complete", "selected holder did not confirm the feed")
            require(not source.exists(), "feed publisher survived source removal")
            reports = []

            class ObservedFeed(mail_update.PeerFeed):
                def fetch(self, output: Path) -> dict:
                    report = super().fetch(output)
                    reports.append(report)
                    return report

            feed = ObservedFeed(args.core, args.control, args.cache_parent / f"mail-update-{cache_token}-{sequence}",
                                publisher, 1)
            if sequence == 1:
                retained = mail_update.stage_update(trusted, feed, state, args.core_revision, 1)
                original_receipt = (state / "staged.json").read_bytes()
                require(retained == dict(sequence=1, source_revision=args.mail_revision, core_revision=args.core_revision,
                                         sha256=sha(package(1)), length=len(package(1)))
                        and json.loads(original_receipt) == retained, "Mail did not stage the authorized release")
            else:
                try:
                    mail_update.stage_update(trusted, feed, state, args.core_revision, 1)
                except exceptions.UnsignedMetadataError:
                    rejected = True
                else:
                    raise ValueError("a different TUF targets signer authorized an update")
            require(len(reports) == 1, "Mail did not perform exactly one real Core retrieval")
            fetched = {field: reports[0][field] for field in FETCH_FIELDS}
            require(fetched["manifest_id"] == sha(manifest_raw) and fetched["sha256"] == sha(archive)
                    and fetched["provider_peer_ids"] == [args.holder_peer] and fetched["providers_used"] == 1
                    and fetched["bytes"] == fetched["peer_bytes"] == len(archive) and fetched["cache_only"] is False
                    and fetched["origin_body_bytes"] == fetched["origin_range_requests"] == 0,
                    "Mail feed did not arrive entirely from the selected peer")
            cases.append(dict(sequence=sequence, publisher_key=publisher, manifest_hex=manifest_raw.hex(),
                custody_receipt_hex=deposit["observations"][0]["signed_receipt_hex"], observed_at=observed_at,
                metadata={role: raw.hex() for role, raw in metadata.items()}, fetch=fetched, publisher_removed=True))
        require((state / "staged.json").read_bytes() == original_receipt
                and (state / f"{retained['sha256']}.tar.gz").read_bytes() == package(1)
                and not (state / f"{sha(package(2))}.tar.gz").exists(), "rejected feed changed the staged release")
        retained_receipt_sha256 = sha(original_receipt)
    finished = int(time.time())
    require(not work_root.exists() and 0 <= finished - started <= 900, "trial cleanup or deadline failed")
    return dict(version=1, core_revision=args.core_revision, mail_revision=args.mail_revision,
        mail_script_sha256=sha(script.read_bytes()), trusted_root_hex=bootstrap.hex(),
        trusted_root_sha256=sha(bootstrap), wrong_target_key=wrong_signer.public_key.to_dict(),
        holder_key=args.holder_key, holder_peer=args.holder_peer, cases=cases, retained_release=retained,
        retained_receipt_sha256=retained_receipt_sha256, negative_exception="UnsignedMetadataError",
        wrong_signer_rejected=rejected, staged_release_preserved=True, receiver_isolated=True,
        fixture_removed=True, started_unix_seconds=started, finished_unix_seconds=finished)


def verify_host(report: dict, topology: dict, revisions: tuple[str, str]) -> None:
    require(set(report) == {"version", "core_revision", "mail_revision", "mail_script_sha256", "trusted_root_hex",
        "trusted_root_sha256", "wrong_target_key", "holder_key", "holder_peer", "cases", "retained_release",
        "retained_receipt_sha256", "negative_exception", "wrong_signer_rejected", "staged_release_preserved",
        "receiver_isolated", "fixture_removed", "started_unix_seconds", "finished_unix_seconds"}, "trial schema differs")
    require(report["version"] == 1 and (report["core_revision"], report["mail_revision"]) == revisions
            and topology["source_revision"] == revisions[0] and topology["success"] is True
            and all(report[key] is True for key in ("wrong_signer_rejected", "staged_release_preserved",
                                                  "receiver_isolated", "fixture_removed"))
            and report["negative_exception"] == "UnsignedMetadataError"
            and 0 <= report["finished_unix_seconds"] - report["started_unix_seconds"] <= 900
            and HEX64.fullmatch(report["mail_script_sha256"]), "trial identity, outcome or timing differs")
    checks = runpy.run_path(str(Path(__file__).with_name("content-retain-smoke.py")))
    fields = checks["fields"]
    custody = topology["custody"]
    require("mail-update" in custody["phases"]
            and custody["phases"]["mail-update"]["gates"]["exit_mptcp_tls_completed"] >= 2,
            "separate protected Mail update phase lacks two completed flows")
    holder = custody["replacement"]["state"]["confirmed_holders"][0]
    nodes = [node for node, key in custody["layout"]["provider_keys"].items() if key == holder]
    require(len(nodes) == 1 and holder == report["holder_key"], "holder differs from topology enrollment")
    peer = custody["expected_peers"][nodes[0]]
    require(peer == report["holder_peer"] and holder == checks["C"]["peer_key"](peer), "custody peer identity differs")
    bootstrap = bytes.fromhex(report["trusted_root_hex"])
    require(len(bootstrap) <= 16384 and sha(bootstrap) == report["trusted_root_sha256"], "TUF root digest differs")
    root = json.loads(bootstrap)
    trusted = root["signed"]
    require(trusted["_type"] == "root" and trusted["version"] == 1 and trusted["consistent_snapshot"] is True
            and set(trusted["roles"]) == set(ROLES) and len(trusted["keys"]) == 4, "TUF fixture root differs")
    keys = trusted["keys"]
    wrong = report["wrong_target_key"]
    require(all(set(key) == {"keytype", "scheme", "keyval"} and set(key["keyval"]) == {"public"}
                and key["keytype"] == key["scheme"] == "ed25519"
                and HEX64.fullmatch(key["keyval"]["public"]) for key in (*keys.values(), wrong)),
            "TUF fixture must contain public Ed25519 keys only")
    wrong_id = sha(json.dumps(wrong, sort_keys=True, separators=(",", ":")).encode())
    require(wrong_id not in keys and len({key["keyval"]["public"] for key in keys.values()}) == 4,
            "TUF fixture authorities overlap")

    def verify_tuf(raw: bytes, role: str, key_override: dict | None = None) -> dict:
        document = json.loads(raw)
        signatures = document["signatures"]
        role_keys = trusted["roles"][role]
        require(set(document) == {"signed", "signatures"} and len(signatures) == 1
                and role_keys["threshold"] == 1 and len(role_keys["keyids"]) == 1, "TUF role threshold differs")
        expected = role_keys["keyids"][0] if key_override is None else wrong_id
        key = keys[expected] if key_override is None else key_override
        require(signatures[0]["keyid"] == expected and key["keytype"] == key["scheme"] == "ed25519"
                and HEX64.fullmatch(key["keyval"]["public"]), "TUF role signer differs")
        checks["verify_signature"](json.dumps(document["signed"], sort_keys=True, separators=(",", ":")).encode(),
            bytes.fromhex(signatures[0]["sig"]), bytes.fromhex(key["keyval"]["public"]), b"")
        return document["signed"]

    verify_tuf(bootstrap, "root")
    require(len(report["cases"]) == 2, "expected one accepted and one rejected feed")
    for sequence, case in enumerate(report["cases"], 1):
        require(set(case) == {"sequence", "publisher_key", "manifest_hex", "custody_receipt_hex", "observed_at",
                             "metadata", "fetch", "publisher_removed"}
                and case["sequence"] == sequence and case["publisher_removed"] is True
                and report["started_unix_seconds"] <= case["observed_at"] <= report["finished_unix_seconds"]
                and case["publisher_key"] not in {key["keyval"]["public"] for key in (*keys.values(), wrong)}
                and set(case["metadata"]) == {"targets", "snapshot", "timestamp"}, "feed case differs")
        metadata = {role: bytes.fromhex(raw) for role, raw in case["metadata"].items()}
        require(all(len(raw) <= 16384 for raw in metadata.values()), "TUF fixture metadata exceeds bound")
        target = verify_tuf(metadata["targets"], "targets", wrong if sequence == 2 else None)
        snapshot, timestamp = (verify_tuf(metadata[role], role) for role in ("snapshot", "timestamp"))
        require(target["_type"] == "targets" and snapshot["_type"] == "snapshot"
                and timestamp["_type"] == "timestamp" and target["version"] == snapshot["version"] == timestamp["version"] == sequence
                and target["targets"] == {TARGET: dict(length=len(package(sequence)), hashes={"sha256": sha(package(sequence))},
                    custom=dict(sequence=sequence, source_revision=revisions[1], core_revision=revisions[0]))}
                and snapshot["meta"] == {"targets.json": dict(version=sequence, length=len(metadata["targets"]),
                    hashes={"sha256": sha(metadata["targets"])})}
                and timestamp["meta"] == {"snapshot.json": dict(version=sequence, length=len(metadata["snapshot"]),
                    hashes={"sha256": sha(metadata["snapshot"])})}, "TUF target or metadata chain differs")
        require(all(datetime.fromisoformat(value["expires"].replace("Z", "+00:00")).timestamp()
                    > report["finished_unix_seconds"] for value in (trusted, target, snapshot, timestamp)), "TUF fixture expired")
        archive = feed_archive(metadata, sequence)
        original = bytes.fromhex(case["manifest_hex"])
        require(len(original) <= 4096 and len(archive) <= 65536, "native feed fixture exceeds bound")
        envelope = fields(original, 4096)
        body = fields(envelope[1], 4096)
        publisher, at = bytes.fromhex(case["publisher_key"]), case["observed_at"]
        require(set(envelope) == {1, 2} and set(body) == set(range(1, 9)) and body[1] == body[6] == 1
                and body[2] == publisher and len(body[5]) == 32 and body[3] <= at < body[4]
                and body[4] - body[3] == 7200 and sha(body[8]) == body[7].hex(), "native publication fields differ")
        checks["verify_signature"](envelope[1], envelope[2], publisher, b"VOLPAROSSA/native-content-manifest/v1\0")
        native = fields(body[8], 4096)
        digest, mid = hashlib.sha256(archive).digest(), hashlib.sha256(original).digest()
        require(native == {1: NAME.encode(), 2: 1, 3: CONTENT_TYPE.encode(), 4: len(archive), 5: native[5], 6: digest}
                and fields(native[5], 256) == {1: digest, 2: len(archive)}, "native manifest differs from exact TUF feed")
        _, claim = checks["envelope"](bytes.fromhex(case["custody_receipt_hex"]), holder, 3, at)
        require(set(claim) == {1, 2, 3, 4, 6, 7, 8, 9, 10, 11} and len(claim[1]) == len(claim[2]) == 32
                and claim[3] == bytes.fromhex(holder) and claim[4] == publisher and claim[6] == 2
                and claim[7] == mid and claim[8] == digest and claim[9] == len(archive)
                and claim[10] == 1 and claim[11] == body[4], "custody receipt differs from exact feed")
        require(case["fetch"] == dict(operation="named_content_download", publisher_key=publisher.hex(), name=NAME,
            revision=1, manifest_id=mid.hex(), sha256=digest.hex(), bytes=len(archive), peer_bytes=len(archive),
            provider_peer_ids=[peer], providers_used=1, publication_expires_unix_seconds=body[4],
            origin_body_bytes=0, origin_range_requests=0, origin_authenticated=False, local_delivery=True, cache_only=False),
            "Core fetch differs from enrolled holder and signed feed")
    expected = dict(sequence=1, source_revision=revisions[1], core_revision=revisions[0],
                    sha256=sha(package(1)), length=len(package(1)))
    require(report["retained_release"] == expected
            and report["retained_receipt_sha256"] == sha(json.dumps(expected, sort_keys=True).encode())
            and report["cases"][0]["publisher_key"] != report["cases"][1]["publisher_key"], "retained staged release differs")


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["trial", core, control, parent, cache, holder, peer, runtime, core_revision, mail_revision]:
            os.umask(0o077)
            value = trial(Invocation(Path(core), Path(control), Path(parent), Path(cache), holder, peer,
                                     Path(runtime), core_revision, mail_revision))
            encoded = json.dumps(value, sort_keys=True)
            require(len(encoded.encode()) <= 131072, "Mail update trial report exceeds its bound")
            print(encoded)
        case ["verify-host", receipt, topology, core_revision, mail_revision]:
            require(0 < Path(receipt).stat().st_size <= 131072, "oversized Mail update trial receipt")
            verify_host(json.loads(Path(receipt).read_bytes()), json.loads(Path(topology).read_bytes()),
                        (core_revision, mail_revision))
        case _:
            raise SystemExit("expected trial CORE CONTROL WORKER_PARENT CACHE_PARENT HOLDER_KEY HOLDER_PEER RUNTIME CORE_REVISION MAIL_REVISION or verify-host REPORT TOPOLOGY CORE_REVISION MAIL_REVISION")
