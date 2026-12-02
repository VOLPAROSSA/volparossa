#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Disposable real Gecko/gateway/MPTCP proof; no direct fallback or full-browser claim."""

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import socket
import ssl
import shutil
import stat
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
MPTCP = runpy.run_path(str(HERE / "mptcp-growth-smoke.py"))
COMMON = MPTCP["COMMON"]
read, require, command = MPTCP["read"], MPTCP["require"], MPTCP["command"]
PREFIX = "browser-network"
BODY_BYTES = 32 * 1024 * 1024
HOST = "destination.volparossa.test"
PORT = 18443
ROLES = ("client", "relay0", "relay1", "relay2", "exit")
PHASES = ("first", "second")
EXPORT_NAMES = (
    f"{PREFIX}-smoke.json", f"{PREFIX}-evidence.json", f"{PREFIX}-provision.json",
    f"{PREFIX}-browser.json", f"{PREFIX}-origin.json", f"{PREFIX}-isolation.json",
    f"{PREFIX}-driver.json", f"{PREFIX}-readiness.json",
    f"{PREFIX}-detach.json", f"{PREFIX}-private-cleanup.json",
    *(f"{PREFIX}-{phase}-{part}.json" for phase in PHASES for part in ("baseline", "progress")),
    *(f"{PREFIX}-{phase}-privacy-{role}.json" for phase in PHASES for role in ROLES),
)
DRIVER_PHASES = frozenset((
    "wrapper-start", "runtime-validation", "isolated-home", "wrapper-launch", "child-validation",
    "grant-validation", "control-namespace", "socket-path", "socket-owner", "socket-access", "profile-init", "browser-start", "marionette-connect", "marionette-session",
    "script-start", "import", "attach-a", "attach-b", "wrong-scope", "request-a", "request-b",
    "detach-a", "finish-b", "result-validation", "browser-stop", "complete",
))
ATTACH_STAGES = frozenset(("process-gate", "unix-transport", "constructor", "transport-timeout", "input-stream",
    "output-stream", "input-pump", "input-listen", "proxy-filter", "bootstrap-write", "bootstrap-wait",
    "bootstrap-reply", "bootstrap-read", "ready-validate", "ready-proxy", "bootstrap-eof", "bootstrap-timeout"))
REQUEST_STAGES = frozenset(("channel-create", "hash-init", "channel-open", "stream-start",
    "stream-data", "stream-stop", "body-integrity"))
ROUTE_ERRORS = frozenset(("Busy", "InvalidProfile", "PreselectionUnavailable", "NoEligiblePaths", "NativePermitUnavailable",
    "NativeRelayUnavailable", "NativeHelperPrepareUnavailable", "NativeAuthorizationUnavailable",
    "NativeHelperActivateUnavailable", "NativeStartUnavailable", "NativeHelperCommitUnavailable",
    "NativeProofUnavailable", "NativeSamplerRetirementUnavailable", "NativeRemoteRetirementUnavailable",
    "NativeTransportIdentityUnavailable", "RouteAdmissionUnavailable", "MptcpExitListenerSignalUnavailable",
    "TransportRuntimeUnavailable", "UdpExitSessionSignalUnavailable", "UdpIngressUnavailable"))
PRESELECTION_ERRORS = frozenset(("Busy", "Closed", "Timeout", "InvalidParameters", "NoEligiblePaths",
    "AwaitingPublication", "Unavailable", "Invalidated", "Transport"))
GATEWAY_CODES = {
    "preselection": PRESELECTION_ERRORS,
    "attachment_route": ROUTE_ERRORS | {"preparing", "ready", "timeout", "revoked", "shutdown"},
    "connect_header": frozenset(("received", "timeout", "invalid", "accepted")),
    "policy_before_route": frozenset(("denied",)),
    "route": ROUTE_ERRORS | {"ready"},
    "policy_before_flow": frozenset(("denied",)),
    "flow": ROUTE_ERRORS,
    "policy_after_flow": frozenset(("denied",)),
    "acknowledgement": frozenset(("write_failed", "forwarding_started")),
}
EXIT_CODES = {"egress": frozenset(("encrypted_client_hello", "missing_server_name", "sni_mismatch",
    "inspection", "resolution", "timeout", "io", "stream", "policy", "other"))}
ORIGIN_PHASES = frozenset(("setup", "accept-first", "accept-second", "tls-handshake", "request",
    "wait-release", "transfer", "wait-continue", "complete"))
ORIGIN_ERRORS = frozenset(("timeout", "tls", "io", "request_rejected", "other"))
MAX_NATIVE_AUXILIARY_CONNECTIONS = 4
NATIVE_ORIGIN_ERRORS = frozenset(("empty_request", "incomplete_header", "header_bounds", "header_format",
    "authority", "proxy_header", "unexpected_target", "auxiliary_limit"))
ORIGIN_INITIAL_ACCEPT_SECONDS = 270  # 40s browser launch + two 90s route admissions + fixture margin.
READINESS_ROLES = ("client", *(f"relay{i}" for i in range(6)), "exit", "exit2")
READINESS_CODES = frozenset((
    "PRESELECTION_OWNER_BUSY", "PRESELECTION_SNAPSHOT_INVALID_LIMIT", "PRESELECTION_SNAPSHOT_UNAVAILABLE",
    "PRESELECTION_SAMPLE_INVALID_POLICY", "PRESELECTION_SAMPLE_INVALID_SNAPSHOT", "PRESELECTION_SAMPLE_NO_EXIT",
    "PRESELECTION_SNAPSHOT_TIME", "PRESELECTION_SNAPSHOT_POLICY", "PRESELECTION_SNAPSHOT_RELAY_COUNT",
    "PRESELECTION_SNAPSHOT_NO_FORWARDED_EXIT", "PRESELECTION_SNAPSHOT_CANDIDATE_BOUND",
    "PRESELECTION_SNAPSHOT_SUBJECT_SET", "PRESELECTION_SNAPSHOT_DIRECT_BINDING", "PRESELECTION_SNAPSHOT_FORWARDED_BINDING",
    "PRESELECTION_SAMPLE_INSUFFICIENT_RELAYS", "PRESELECTION_SAMPLE_ENTROPY", "PRESELECTION_GATE_BEGIN_FAILED",
    "PRESELECTION_INITIAL_DISPATCH_FAILED", "PRESELECTION_RESPONSE_REJECTED", "PRESELECTION_CLOCK_UNAVAILABLE",
    "PRESELECTION_REDISPATCH_FAILED", "PRESELECTION_ATTEMPT_TERMINATED", "PRESELECTION_FINISH_FAILED",
    "PRESELECTION_EXACT_SET_JOIN_FAILED", "PRESELECTION_FRESH_EVIDENCE_REJECTED",
    "PRESELECTION_OUTBOUND_DIAL_FAILED", "PRESELECTION_OUTBOUND_TIMED_OUT", "PRESELECTION_OUTBOUND_CONNECTION_CLOSED",
    "ADVERTISEMENT_PUBLISH_FAILED", "ADVERTISEMENT_PROVIDER_FAILED", "ADVERTISEMENT_PROVENANCE_MISMATCH",
    "ADVERTISEMENT_PEER_MISMATCH", "ADVERTISEMENT_SIGNATURE_VERIFY_FAILED", "ADVERTISEMENT_CORE_REJECTED",
    "ADVERTISEMENT_STORE_REJECTED", "ADVERTISEMENT_FORWARDED_REPLAY_REJECTED", "ADVERTISEMENT_DIRECT_REPLAY_REJECTED",
    "ADVERTISEMENT_PROVENANCE_CAPACITY", "PEERSTORE_PRUNE_FAILED", "DISCOVERY_CONNECTION_FAILED",
    "EXIT_FORWARD_CLIENT_RESPONSE_INVALID", "EXIT_FORWARD_CLIENT_INGEST_REJECTED", "EXIT_FORWARD_CLIENT_COMPLETED",
    "EXIT_FORWARD_RELAY_FRAME_REJECTED", "EXIT_FORWARD_RELAY_LOCAL_ADVERTISEMENT_UNAVAILABLE",
    "EXIT_FORWARD_RELAY_SCOPE_REJECTED", "EXIT_FORWARD_RELAY_PROVIDER_UNAVAILABLE",
    "EXIT_FORWARD_RELAY_EXIT_AUTHORITY_UNAVAILABLE", "EXIT_FORWARD_RELAY_RETRY_CONFLICT",
    "EXIT_FORWARD_RELAY_RETRY_EXHAUSTED", "EXIT_FORWARD_RELAY_CONTROL_AUTHORITY_UNAVAILABLE",
    "EXIT_FORWARD_RELAY_CAPACITY", "EXIT_FORWARD_RELAY_RETIREMENT_SCOPE_REJECTED",
    "EXIT_FORWARD_RELAY_TRANSPORT_UNAVAILABLE", "EXIT_FORWARD_RELAY_DISPATCHED",
    "EXIT_FORWARD_RELAY_RESPONSE_INVALID", "EXIT_FORWARD_RELAY_COMPLETED",
    "EXIT_FORWARD_EXIT_FRAME_REJECTED", "EXIT_FORWARD_EXIT_RETIRED_CONTEXT", "EXIT_FORWARD_EXIT_SCOPE_REJECTED",
    "EXIT_FORWARD_EXIT_RESPONDED", "EXIT_FORWARD_EXIT_RESPONSE_UNAVAILABLE",
))


def readiness_diagnostic(root):
    """Project existing bounded CLI rings/statuses; never export timestamps, IDs or raw lines."""
    result = dict(version=1, scope="actor-status-and-last-400-events-not-route-readiness-proof", nodes={})
    fields = {"active peers": "active_peers", "candidate pool": "candidate_pool",
              "active contexts": "active_contexts", "MPTCP subflows": "mptcp_subflows", "MPQUIC paths": "mpquic_paths"}
    for role in READINESS_ROLES:
        node = dict(events_available=False, events_truncated=False, unknown_event=False, counts={}, status=None)
        log = root / f"logs-{role}.txt"
        if log.is_file() and not log.is_symlink():
            with log.open("rb") as source:
                raw = source.read(65537)
            rows = raw[:65536].splitlines()
            node.update(events_available=True, events_truncated=len(raw) > 65536 or len(rows) >= 400)
            for row in rows[:400]:
                match = re.fullmatch(rb"[0-9]{1,20}\tlevel=[0-9]{1,2}\tevent=([A-Z0-9_]{1,100})\tsession=[a-f0-9]*\tpath=(?:-|[0-9]+)", row)
                if not match:
                    node["unknown_event"] = True
                    continue
                code = match[1].decode("ascii")
                if code in READINESS_CODES:
                    node["counts"][code] = node["counts"].get(code, 0) + 1
                elif code.startswith(("PRESELECTION_", "ADVERTISEMENT_", "EXIT_FORWARD_")):
                    node["unknown_event"] = True
        status = root / f"status-{role}.txt"
        if status.is_file() and not status.is_symlink():
            with status.open("rb") as source:
                rows = source.read(1025)
            if len(rows) <= 1024:
                values = {}
                for row in rows.splitlines():
                    for label, key in fields.items():
                        match = re.fullmatch(re.escape(label.encode()) + rb": ([0-9]{1,10})", row)
                        if match and key not in values:
                            values[key] = int(match[1])
                if set(values) == set(fields.values()):
                    node["status"] = values
        result["nodes"][role] = node
    return result


def validate_request(value):
    require(value is None or type(value) is dict and set(value) == {
        "stage", "nsresult", "proxy_status", "http_status", "received_body"}
        and value["stage"] in REQUEST_STAGES and type(value["received_body"]) is bool
        and (value["nsresult"] is None or type(value["nsresult"]) is int and 0 <= value["nsresult"] <= 0xffffffff)
        and all(value[key] is None or type(value[key]) is int and (value[key] == 0 or 100 <= value[key] <= 599)
                for key in ("proxy_status", "http_status")), "request diagnostic is not closed metadata")


def gateway_diagnostic(path, *, target="volparossa_agent::browser_gateway::connect",
                       message="browser_gateway_observation", codes=GATEWAY_CODES):
    """Only fixed codes from the fixture-enabled target; never export a raw log line."""
    result = dict(available=False, truncated=False, events=[], unknown_event=False)
    if path is None or not path.is_file() or path.is_symlink():
        return result
    with path.open("rb") as source:
        info = os.fstat(source.fileno())
        require(stat.S_ISREG(info.st_mode), "gateway diagnostic input is not a regular file")
        offset = max(0, info.st_size - 65536)
        source.seek(offset)
        raw = source.read(65536)
    result.update(available=True, truncated=bool(offset))
    lines = raw.splitlines()
    if offset and lines:
        lines = lines[1:]  # The bounded window may begin in the middle of a JSON record.
    for line in lines:
        if len(line) > 8192:
            result["truncated"] = True
            continue
        try:
            value = json.loads(line)
        except (ValueError, UnicodeError):
            continue
        if type(value) is not dict or value.get("target") != target:
            continue
        fields = value.get("fields")
        if type(fields) is not dict or fields.get("message") != message:
            continue
        stage, code = fields.get("stage"), fields.get("code")
        if type(stage) is not str or type(code) is not str or code not in codes.get(stage, ()):
            result["unknown_event"] = True
            continue
        result["events"].append(dict(stage=stage, code=code))
        if len(result["events"]) > 64:
            result["events"].pop(0)
            result["truncated"] = True
    return result


def origin_diagnostic(path):
    if path is None or not path.is_file() or path.is_symlink():
        return None
    require(path.stat().st_size <= 2048, "origin diagnostic exceeds bound")
    value = read(path)
    require(type(value) is dict and type(value.get("version")) is int and value["version"] in (1, 2),
        "origin diagnostic version")
    native = value["version"] == 2
    fields = {"version", "kind", "phase", "status", "error", "accepted_connections",
        "tls_completed", "requests_ready", "initial_accept_seconds"}
    auxiliary = 0
    if native:
        fields.update(("empty_connections", "favicon_requests"))
        require(all(type(value.get(key)) is int and 0 <= value[key] <= MAX_NATIVE_AUXILIARY_CONNECTIONS
            for key in ("empty_connections", "favicon_requests")), "origin auxiliary counts")
        auxiliary = value["empty_connections"] + value["favicon_requests"]
    limit = len(PHASES) + (MAX_NATIVE_AUXILIARY_CONNECTIONS if native else 0)
    errors = ORIGIN_ERRORS | NATIVE_ORIGIN_ERRORS if native else ORIGIN_ERRORS
    require(set(value) == fields and value["kind"] == "browser-network-origin-diagnostic"
        and value["phase"] in ORIGIN_PHASES and value["status"] in ("running", "failed", "complete")
        and (value["error"] is None or value["error"] in errors)
        and value["initial_accept_seconds"] == ORIGIN_INITIAL_ACCEPT_SECONDS
        and all(type(value[key]) is int and 0 <= value[key] <= limit
            for key in ("accepted_connections", "tls_completed", "requests_ready"))
        and value["requests_ready"] <= len(PHASES) and auxiliary <= MAX_NATIVE_AUXILIARY_CONNECTIONS
        and value["requests_ready"] + auxiliary <= value["tls_completed"] <= value["accepted_connections"],
        "origin diagnostic is not closed metadata")
    return value


def validate_attachment(value):
    require(value is None or type(value) is dict and set(value) == {"stage", "nsresult"}
        and value["stage"] in ATTACH_STAGES and (value["nsresult"] is None
            or type(value["nsresult"]) is int and 0 <= value["nsresult"] <= 0xffffffff),
        "attachment diagnostic is not closed metadata")
DRIVER_ERRORS = frozenset((
    "OS_ERROR", "CHECK_FAILED", "SUBPROCESS_FAILED", "RUNTIME_FAILED", "SCRIPT_FAILED",
    "invalid_contract", "invalid_scope", "scope_unavailable", "invalid_channel",
    "unsupported_runtime", "unavailable", "request_failed", "detached",
))


def write(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n", encoding="ascii")
    path.chmod(0o600)


def directory_creation_targets(lines, home=None, work=None):
    """Match exact fixture destinations; export no path fragments or raw errno text."""
    targets = {"browser_home": home, "browser_appdata": None if home is None else home / ".mozilla",
               "browser_work": work, "temporary_directory": Path("/tmp"),
               "proc_directory": Path("/proc"), "device_directory": Path("/dev"),
               "filesystem_root": Path("/")}
    result = dict.fromkeys((*targets, "sandbox_newroot", "sandbox_oldroot", "sandbox_proc", "unknown"), False)
    for line in lines:
        for prefix, name in ((b"creating newroot failed", "sandbox_newroot"),
                             (b"creating oldroot failed", "sandbox_oldroot"),
                             (b"creating proc failed", "sandbox_proc")):
            if line.startswith(prefix):
                result[name] = True
        prefix = b"can't mkdir parents for "
        if not line.startswith(prefix):
            continue
        # bwrap's fixed diagnostic is "Can't mkdir parents for %s: %s".
        # Accept only an exact destination, optionally prefixed by its newroot;
        # unusual/error-containing paths remain unknown rather than being echoed.
        destination, separator, _ = line[len(prefix):].rpartition(b": ")
        matched = False
        if separator:
            for name, path in targets.items():
                if path is None:
                    continue
                exact = os.fsencode(path).lower()
                if destination in (exact, b"newroot" + exact, b"/newroot" + exact):
                    result[name] = True
                    matched = True
        if not matched:
            result["unknown"] = True
    return result


def driver_diagnostic(status, stderr, home=None, work=None, gateway_log=None, exit_log=None, origin_status=None):
    """Export only fixed driver stages, errno and classified local stderr signals."""
    result = dict(version=1, status_available=False, status=None, stderr_available=False,
                  stderr_truncated=False, stderr_signals={}, gateway=gateway_diagnostic(gateway_log),
                  exit=gateway_diagnostic(exit_log, target="volparossa_agent::mptcp_flow_runtime",
                    message="mptcp_exit_egress_observation", codes=EXIT_CODES),
                  origin=origin_diagnostic(origin_status))
    if status.is_file() and not status.is_symlink():
        require(status.stat().st_size <= 2048, "driver status exceeds bound")
        value = read(status)
        legacy = {"version", "kind", "phase", "error_code", "errno", "child_exit_code"}
        require(set(value) in (legacy, legacy | {"attachment"}, legacy | {"attachment", "request"})
            and value["version"] == 1 and value["kind"] == "real-gecko-core-gateway-driver-status"
            and value["phase"] in DRIVER_PHASES
            and (value["error_code"] is None or value["error_code"] in DRIVER_ERRORS)
            and (value["errno"] is None or type(value["errno"]) is int and 0 < value["errno"] < 4096)
            and (value["child_exit_code"] is None or type(value["child_exit_code"]) is int
                 and -255 <= value["child_exit_code"] <= 255), "driver status is not closed metadata")
        validate_attachment(value.get("attachment"))
        validate_request(value.get("request"))
        result.update(status_available=True, status=value)
    if stderr.is_file() and not stderr.is_symlink():
        with stderr.open("rb") as source:
            info = os.fstat(source.fileno())
            require(stat.S_ISREG(info.st_mode), "driver stderr is not a regular file")
            source.seek(max(0, info.st_size - 16384))
            raw = source.read(16384).lower()
        # A generic permission flag cannot distinguish bwrap's source lookup,
        # destination setup, remount or exec failures. Match only fixed operation
        # prefixes; never publish the following path, argv, payload or raw line.
        bwrap_lines = [line.removeprefix(b"bwrap: ") for line in raw.splitlines()
                       if line.startswith(b"bwrap: ")]
        bwrap_operations = {
            "source_lookup": (b"can't find source path ", b"can't open source ",
                              b"can't get type of source "),
            "destination_lookup": (b"unable to open destination o_path fd ", b"can't get type of dest "),
            "directory_creation": (b"can't mkdir parents for ", b"creating newroot failed",
                                   b"creating oldroot failed", b"creating proc failed"),
            "file_creation": (b"can't create file ", b"can't create symlink ",
                              b"can't make symlink at ", b"can't create tmpfile for "),
            "readonly_remount": (b"can't remount readonly on ", b"unable to remount destination ",
                                 b"unable to apply mount flags: remount ", b"can't remount "),
            "mount_application": (b"unable to mount source on destination", b"setting up newroot bind",
                                  b"failed to make old root rprivate"),
            "exec": (b"execvp ",),
            "identity_mapping": (b"setting up uid map", b"setting up gid map", b"error writing to setgroups"),
            "security_setup": (b"prctl(", b"prctl:", b"no permissions to create a new namespace"),
            "proc_access": (b"can't open /proc", b"open /proc/", b"can't read /proc/", b"can't parse /proc/"),
            "root_pivot": (b"pivot_root", b"unmount old root", b"umount old root"),
            "path_access": (b"can't access ", b"can't reopen ", b"can't stat "),
            "permission_change": (b"can't chmod ",),
        }
        result.update(stderr_available=True, stderr_truncated=info.st_size > 16384,
            bwrap_directory_targets=directory_creation_targets(bwrap_lines, home, work),
            bwrap_operations={name: any(line.startswith(prefix) for line in bwrap_lines for prefix in prefixes)
                              for name, prefixes in bwrap_operations.items()},
            bwrap_operation_unknown=any(not any(line.startswith(prefix)
                for prefixes in bwrap_operations.values() for prefix in prefixes) for line in bwrap_lines),
            stderr_signals={name: any(pattern in raw for pattern in patterns) for name, patterns in {
                "module_missing": (b"modulenotfounderror:",),
                "permission_denied": (b"permission denied",),
                "read_only_filesystem": (b"read-only file system",),
                "namespace_setup": (b"creating new namespace", b"failed to make / slave", b"setting up uid map"),
                "working_directory": (b"can't chdir", b"chdir base_path", b"chdir /", b"fchdir to oldroot"),
                "mount_setup": (b"can't bind mount", b"can't mount", b"mounting proc", b"creating mount point"),
                "driver_failed": (b"core network browser driver failed",),
                "traceback": (b"traceback (most recent call last):",),
            }.items()})
    return result


def block(run_id, *, native_tabs=False):
    require(re.fullmatch(r"[a-f0-9]{32}", run_id), "invalid synthetic run identity")
    # Ordinary tabs need genuine text. Random decoded bytes may contain NUL/control bytes;
    # Firefox correctly sniffs those as binary even when mislabeled text/plain.
    seed = b"volparossa-browser-network:" + (run_id.encode("ascii") + b"\n" if native_tabs else bytes.fromhex(run_id))
    return (seed * (65536 // len(seed) + 1))[:65536]


def body_hash(run_id, *, native_tabs=False):
    return hashlib.sha256(block(run_id, native_tabs=native_tabs) * (BODY_BYTES // 65536)).hexdigest()


def wait_file(path, seconds=60):
    end = time.monotonic() + seconds
    while not path.exists():
        require(time.monotonic() < end, "bounded fixture gate unavailable")
        time.sleep(.05)
    require(not path.is_symlink() and path.is_file() and path.stat().st_size <= 4096,
            "invalid fixture gate")


def seed(root, run_id, *, native_tabs=False):
    require(not root.exists() and not root.is_symlink(), "fixture origin already exists")
    root.mkdir(mode=0o700)
    # Test trust exists only in the disposable browser profile; never disable TLS verification.
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=VOLPAROSSA disposable browser test CA", "-keyout", str(root / "ca.key"),
        "-out", str(root / "ca.pem"), "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign"],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
    subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={HOST}",
        "-keyout", str(root / "origin.key"), "-out", str(root / "origin.csr")],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
    (root / "extensions").write_text(f"subjectAltName=DNS:{HOST}\nbasicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n", encoding="ascii")
    subprocess.run(["openssl", "x509", "-req", "-in", str(root / "origin.csr"), "-CA", str(root / "ca.pem"),
        "-CAkey", str(root / "ca.key"), "-CAcreateserial", "-days", "1", "-extfile", str(root / "extensions"),
        "-out", str(root / "origin.pem")], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
    write(root / "object.json", dict(bytes=BODY_BYTES, sha256=body_hash(run_id, native_tabs=native_tabs), run_id=run_id))


def origin(root, gates, run_id, report, *, native_tabs=False):
    status = dict(version=1, kind="browser-network-origin-diagnostic", phase="setup", status="running", error=None,
        accepted_connections=0, tls_completed=0, requests_ready=0, initial_accept_seconds=ORIGIN_INITIAL_ACCEPT_SECONDS)
    if native_tabs:
        status.update(version=2, empty_connections=0, favicon_requests=0)
    diagnostic = report.with_name("origin-diagnostic.json")
    def observe(phase):
        status["phase"] = phase
        # No raw request, address, certificate, key, traceback or exception text survives.
        write(diagnostic, status)
    observe("setup")
    try:
        origin_transfer(root, gates, run_id, report, status, observe, native_tabs=native_tabs)
        status.update(status="complete", phase="complete")
    except Exception as error:
        code = ("timeout" if isinstance(error, TimeoutError) else "tls" if isinstance(error, ssl.SSLError)
                else "io" if isinstance(error, OSError) else "request_rejected" if isinstance(error, ValueError)
                else "other")
        if native_tabs and isinstance(error, OriginRequestError):
            code = error.args[0]
        status.update(status="failed", error=code)
        raise
    finally:
        write(diagnostic, status)


class OriginRequestError(ValueError):
    """Only fixed categories from NATIVE_ORIGIN_ERRORS may leave this local fixture."""


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("origin phase deadline")
    return seconds


def origin_request(stream, phase, native_tabs, deadline):
    header = bytearray()
    while not header.endswith(b"\r\n\r\n"):
        if len(header) >= 8192:
            raise OriginRequestError("header_bounds")
        stream.settimeout(remaining(deadline))
        chunk = stream.recv(8192 - len(header))
        if not chunk:
            if not header and native_tabs:
                return "empty_connections"
            raise OriginRequestError("incomplete_header" if header else "empty_request")
        header.extend(chunk)
        if b"\r\n\r\n" in header and not header.endswith(b"\r\n\r\n"):
            raise OriginRequestError("header_format")
    try:
        lines = header[:-4].decode("ascii").split("\r\n")
    except UnicodeDecodeError:
        raise OriginRequestError("header_format") from None
    hosts = []
    for field in lines[1:]:
        key, sep, value = field.partition(":")
        if not sep or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", key):
            raise OriginRequestError("header_format")
        if key.lower() == "host":
            hosts.append(value.strip())
        if key.lower() in ("proxy-authorization", "proxy-connection") or "bearer " in value.lower():
            raise OriginRequestError("proxy_header")
    if hosts != [f"{HOST}:{PORT}"]:
        raise OriginRequestError("authority")
    if lines[0] == f"GET /{phase}.bin HTTP/1.1":
        return "object"
    if native_tabs and lines[0] == "GET /favicon.ico HTTP/1.1":
        return "favicon_requests"
    raise OriginRequestError("unexpected_target")


def origin_transfer(root, gates, run_id, report, status, observe, *, native_tabs=False):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain(root / "origin.pem", root / "origin.key")
    tls.set_alpn_protocols(["http/1.1"])
    requests = []
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("47.163.4.2", PORT))
        listener.listen(2)
        deadline = time.monotonic() + ORIGIN_INITIAL_ACCEPT_SECONDS
        write(gates / "origin.ready", dict(version=1, ready=True))
        while len(requests) < len(PHASES):
            phase = PHASES[len(requests)]
            observe("accept-" + phase)
            listener.settimeout(remaining(deadline))
            accepted, address = listener.accept()
            status["accepted_connections"] += 1
            with accepted:
                require(address[0] == "47.163.4.1", "origin did not observe selected Exit only")
                # Each ordinary tab can trigger ancillary sessions on the same destination.
                # None supplies payload evidence or restarts the current phase's deadline.
                accepted.settimeout(min(30, remaining(deadline)))
                observe("tls-handshake")
                with tls.wrap_socket(accepted, server_side=True) as stream:
                    status["tls_completed"] += 1
                    observe("request")
                    kind = origin_request(stream, phase, native_tabs, min(deadline, time.monotonic() + 30))
                    if kind != "object":
                        if status["empty_connections"] + status["favicon_requests"] >= MAX_NATIVE_AUXILIARY_CONNECTIONS:
                            raise OriginRequestError("auxiliary_limit")
                        if kind == "favicon_requests":
                            stream.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        status[kind] += 1
                        continue
                    stream.settimeout(30)
                    write(gates / f"{phase}.ready", dict(version=1, ready=True))
                    status["requests_ready"] += 1
                    requests.append(serve_origin_object(stream, gates, run_id, phase, observe, native_tabs))
                    write(report, dict(version=1, run_id=run_id, complete=len(requests) == len(PHASES), requests=requests))
            deadline = time.monotonic() + 90


def serve_origin_object(stream, gates, run_id, phase, observe, native_tabs):
    observe("wait-release")
    wait_file(gates / f"{phase}.release")
    observe("transfer")
    content_type = "text/plain; charset=utf-8" if native_tabs else "application/octet-stream"
    stream.sendall((f"HTTP/1.1 200 OK\r\nContent-Length: {BODY_BYTES}\r\n"
        f"Content-Type: {content_type}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n").encode())
    data = block(run_id, native_tabs=native_tabs)
    for index in range(BODY_BYTES // len(data)):
        stream.sendall(data)
        if index + 1 == BODY_BYTES // len(data) // 2:
            write(gates / f"{phase}.progress-ready", dict(version=1, ready=True))
            observe("wait-continue")
            wait_file(gates / f"{phase}.continue")
            observe("transfer")
    return dict(phase=phase, bytes=BODY_BYTES, sha256=body_hash(run_id, native_tabs=native_tabs),
        peer_is_exit=True, proxy_credentials_absent=True, tls_version=stream.version(),
        alpn=stream.selected_alpn_protocol())


def helper_members(role):
    unit = f"volparossa-alpha-helper@{role}.service"
    group = command(["systemctl", "show", "--property=ControlGroup", "--value", unit]).strip()
    require(group.startswith("/system.slice/") and ".." not in group, "wrong helper cgroup")
    pids = set()
    for file in (Path("/sys/fs/cgroup") / group[1:]).rglob("cgroup.procs"):
        pids.update(int(pid) for pid in file.read_text().split())
    require(0 < len(pids) <= 128, "helper process bound")
    result, seen = [], set()
    for pid in sorted(pids):
        try:
            namespace = str(Path(f"/proc/{pid}/ns/net").stat().st_ino)
            if namespace in seen:
                continue
            seen.add(namespace)
            ticks = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()[19]
            result.append(dict(unit=unit, pid=pid, start_ticks=ticks, netns=namespace))
        except FileNotFoundError:
            continue
    return result


def exact_flow_raw(raw, expected):
    """Select the baseline socket, never a concurrent browser connection's counters."""
    states = ("ESTAB", "SYN-SENT", "SYN-RECV", "FIN-WAIT-1", "FIN-WAIT-2",
              "TIME-WAIT", "CLOSE-WAIT", "LAST-ACK", "CLOSING")
    metas = []
    for row in MPTCP["socket_rows"](raw["meta"], states):
        token = re.search(r"\btoken:([0-9a-f]+)(?:\s|$)", row["line"])
        if (row["cookie"] == expected["cookie"] and list(row["local"]) == expected["local"]
                and list(row["remote"]) == expected["remote"] and token is not None
                and int(token[1], 16) == int(expected["token"], 16)):
            metas.append(row["line"])
    require(len(metas) == 1, "exact baseline MPTCP meta socket missing or ambiguous")
    subflows = []
    for row in MPTCP["socket_rows"](raw["tcp"], states):
        token = re.search(r"tcp-ulp-mptcp\s+flags:\S+\s+token:[0-9a-f]+\(id:\d+\)/"
                          r"([0-9a-f]+)\(id:\d+\)", row["line"])
        if token is not None and int(token[1], 16) == int(expected["token"], 16):
            subflows.append(row["line"])
    # kernel_sample still requires established subflows, their exact path set and genuine
    # MPTCP. The independent progress checker also pins every subflow cookie/tuple/ID.
    return dict(meta=metas[0] + "\n", tcp="\n".join(subflows) + "\n")


def native_owner(role, diagnostics=None, expected=None, observation=None):
    observation = {} if observation is None else observation
    observation["stage"] = "worker-selection"
    matches = []
    for owner in helper_members(role):
        if expected is not None and any(owner[key] != expected["owner"][key]
                for key in ("unit", "pid", "start_ticks", "netns")):
            continue
        observation["stage"] = "socket-readback"
        prefix = ["nsenter", "-t", str(owner["pid"]), "-n"]
        selector = "( sport = :44443 )" if role == "exit" else "( dport = :44443 )"
        raw = dict(meta=command([*prefix, "ss", "-HOnMie", selector]),
                   tcp=command([*prefix, "ss", "-HOntie", selector]))
        if not raw["meta"].strip():
            continue
        if diagnostics is not None and len(diagnostics) < 4:
            # Fixed synthetic-network socket metadata only; never application/grant bytes.
            diagnostics.append(dict(owner=dict(owner), raw={key: text[:4096] for key, text in raw.items()},
                diagnostic_only=True, raw_truncated=any(len(text) > 4096 for text in raw.values())))
        observed_raw = raw
        observation["stage"] = "flow-selection"
        if expected is not None:
            raw = exact_flow_raw(raw, expected["kernel"])
        metas = MPTCP["socket_rows"](raw["meta"], ("ESTAB", "FIN-WAIT-1", "FIN-WAIT-2", "CLOSE-WAIT", "LAST-ACK"))
        if not any(row["state"] == "ESTAB" for row in metas):
            continue
        require(len(MPTCP["socket_rows"](raw["meta"])) == 1, "ambiguous app flow in worker")
        observation["stage"] = "path-bindings"
        links = json.loads(command([*prefix, "ip", "-j", "-6", "address", "show"]))
        layout, paths = [], []
        for row in MPTCP["socket_rows"](raw["tcp"]):
            local, remote = ipaddress.IPv6Address(row["local"][0]), ipaddress.IPv6Address(row["remote"][0])
            segments = local.exploded.split(":")
            path_id = int(segments[5], 16)
            require(segments[:3] == ["fd76", "6f6c", "7061"] and 1 <= path_id <= 8
                and int(local) & 65535 == (4 if role == "exit" else 1)
                and int(remote) == (int(local) & ~65535) + (1 if role == "exit" else 4),
                "subflow left actual one-relay overlay pair")
            matched = [link for link in links if str(local) in {item["local"] for item in link["addr_info"]}]
            require(len(matched) == 1, "subflow address lacks one owned interface")
            link = matched[0]
            output = command([*prefix, "wg", "show", link["ifname"], "endpoints"]).splitlines()
            require(len(output) == 1 and len(output[0].split()) == 2, "invalid owned WireGuard endpoint")
            physical = output[0].split()[1]
            host, port = physical.rsplit(":", 1)
            require(host in MPTCP["RELAY_IPS"] and 0 < int(port) <= 65535, "unselected relay endpoint")
            paths.append(dict(path_id=path_id, relay_node=MPTCP["RELAY_IPS"][host],
                interface=link["ifname"], ifindex=link["ifindex"], endpoint=physical))
            layout.append(dict(path_id=path_id, **{
                f"{role}_address": str(local), f"{role}_interface": link["ifname"],
                f"{'client' if role == 'exit' else 'exit'}_address": str(remote)}))
        owner["paths"] = sorted(paths, key=lambda row: row["path_id"])
        observation["stage"] = "worker-lifetime"
        require(expected is None or owner == expected["owner"], "original worker/path ownership changed")
        observation["stage"] = "kernel-projection"
        matches.append(dict(owner=owner, raw=observed_raw, kernel=MPTCP["kernel_sample"](raw, dict(paths=layout), role)))
    require(len(matches) == 1, "one attributable active app worker required")
    return matches[0]


def sample(output=None, before=None):
    if before is not None:
        validate_sample(before)
    value = dict(started_monotonic_ns=time.monotonic_ns())
    for role in ("client", "exit"):
        diagnostics, observation = [], {}
        try:
            value[role] = native_owner(role, diagnostics, None if before is None else before[role], observation)
        except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError):
            if output is not None:
                failure = dict(observation_complete=False, failed_role=role,
                    fixed_error="native_owner_not_verified", failed_stage=observation["stage"],
                    started_monotonic_ns=value["started_monotonic_ns"], observed_monotonic_ns=time.monotonic_ns(),
                    candidates=diagnostics)
                # Preserve the first failed observation when later retries see closed sockets.
                # This remains bounded synthetic socket metadata, not browser/request content.
                first = dict(failure)
                if output.is_file() and not output.is_symlink() and output.stat().st_size <= 65536:
                    previous = read(output)
                    if previous.get("observation_complete") is False:
                        first = previous.get("first_failure", previous)
                write(output, failure | dict(first_failure=first))
            raise
    value["observed_monotonic_ns"] = time.monotonic_ns()
    validate_sample(value)
    return value


def validate_sample(value):
    bindings = []
    for role in ("client", "exit"):
        entry = value[role]
        paths = entry["owner"]["paths"]
        require(entry["owner"]["unit"] == f"volparossa-alpha-helper@{role}.service"
            and type(entry["owner"]["pid"]) is int and entry["owner"]["pid"] > 1
            and re.fullmatch(r"[1-9][0-9]*", entry["owner"]["netns"])
            and re.fullmatch(r"[1-9][0-9]*", entry["owner"]["start_ticks"])
            and len(paths) == 2 and len({row["relay_node"] for row in paths}) == 2,
            "two distinct committed native relay paths required")
        require({row["path_id"] for row in paths} == {row["path_id"] for row in entry["kernel"]["subflows"]}
            and len({row["interface"] for row in paths}) == len({row["ifindex"] for row in paths}) == 2,
            "subflow/interface binding differs")
        for path in paths:
            address, port = path["endpoint"].rsplit(":", 1)
            require(MPTCP["RELAY_IPS"].get(address) == path["relay_node"] and 0 < int(port) <= 65535
                and 1 <= path["path_id"] <= 8 and path["ifindex"] > 0
                and re.fullmatch(r"[A-Za-z0-9]{1,15}", path["interface"]), "invalid owned relay interface")
        layout = [dict(path_id=row["path_id"], **{f"{role}_address": row["local"][0],
            f"{role}_interface": next(path["interface"] for path in paths if path["path_id"] == row["path_id"]),
            f"{'client' if role == 'exit' else 'exit'}_address": row["remote"][0]})
            for row in entry["kernel"]["subflows"]]
        require(entry["kernel"] == MPTCP["kernel_sample"](exact_flow_raw(entry["raw"], entry["kernel"]), dict(paths=layout), role),
            "raw kernel data disagrees with projection")
        bindings.append({row["path_id"]: row["relay_node"] for row in paths})
    require(bindings[0] == bindings[1], "Client/Exit used different physical relays")
    client, exit_side = value["client"]["kernel"], value["exit"]["kernel"]
    require(client["local"] == exit_side["remote"] and client["remote"] == exit_side["local"],
            "different original MPTCP sockets")
    for left, right in zip(client["subflows"], exit_side["subflows"], strict=True):
        require(left["local"] == right["remote"] and left["remote"] == right["local"]
            and left["local_id"] == right["remote_id"] and left["remote_id"] == right["local_id"],
            "subflow mirrored tuple/ID mismatch")
        # Same exact Linux MP_CAPABLE/accepted-JOIN zero-token forms as the existing growth checker.
        for role, own, peer, row in (("client", client, exit_side, left), ("exit", exit_side, client, right)):
            initial = (row["local_id"] == row["remote_id"] == 0 and "M" in row["flags"]
                and "J" not in row["flags"] and row["local"] == own["local"] and row["remote"] == own["remote"])
            accepted = role == "exit" and "J" in row["flags"] and "j" not in row["flags"] and row["local_id"] > 0 and row["remote_id"] > 0
            require(int(row["remote_token"], 16) == int(peer["token"], 16)
                or int(row["remote_token"], 16) == 0 and (initial or accepted), "subflow peer token mismatch")


def detached(before):
    result = dict(version=1, independent=True, client=False, exit=False)
    for role in ("client", "exit"):
        old = before[role]["owner"]["netns"]
        result[role] = all(owner["netns"] != old for owner in helper_members(role))
    require(result["client"] and result["exit"], "detached app namespace remains live")
    return result


def evidence(root):
    phases = []
    for phase in PHASES:
        before, after = (read(root / f"{PREFIX}-{phase}-{name}.json") for name in ("baseline", "progress"))
        validate_sample(before)
        validate_sample(after)
        MPTCP["progress"](before, after, 2)
        for role in ("client", "exit"):
            require(before[role]["owner"] == after[role]["owner"], "worker incarnation changed")
        relays = {row["relay_node"] for row in before["client"]["owner"]["paths"]}
        captures = {role: read(root / f"{PREFIX}-{phase}-privacy-{role}.json") for role in ROLES}
        COMMON["privacy"](captures, False, (set(ROLES[1:4]) - relays).pop())
        phases.append(dict(phase=phase, baseline=before, progress=after, privacy=captures))
    result = dict(version=1, phases=phases, browser=read(root / f"{PREFIX}-browser.json"),
        origin=read(root / f"{PREFIX}-origin.json"), detach=read(root / f"{PREFIX}-detach.json"),
        isolation=read(root / f"{PREFIX}-isolation.json"), provision=read(root / f"{PREFIX}-provision.json"))
    validate_browser(result)
    for role in ("client", "exit"):
        require(phases[0]["baseline"][role]["owner"]["netns"] != phases[1]["baseline"][role]["owner"]["netns"],
                "attachments share a route-owner namespace")
    return result


def validate_browser(evidence):
    if evidence["browser"].get("kind") == "native-firefox-core-ordinary-tabs":
        runpy.run_path(str(HERE / "browser-native-evidence.py"))["validate_browser"](evidence)
        return
    provision = runpy.run_path(str(HERE / "browser-network-provision.py"))["pins"]()
    require(evidence["provision"] == provision, "browser source provenance differs")
    browser = evidence["browser"]
    require(browser["version"] == 1 and browser["kind"] == "real-gecko-core-gateway-driver"
        and browser["passed"] is True and browser["runtime_version"] == provision["runtime"]["version"]
        and browser["runtime_source_stamp"] == provision["runtime"]["source_stamp"]
        and browser["module_sha256"] == provision["files"]["integration/VolparossaNetwork.sys.mjs"]["sha256"]
        and browser["script_sha256"] == provision["files"]["scripts/smoke_network_core.py"]["sha256"]
        and browser["expected_bytes"] == BODY_BYTES and browser["overlay_kernel_proof_external"] is True
        and browser["expected_sha256"] == body_hash(evidence["origin"]["run_id"])
        and browser["full_browser_killswitch"] is False and browser["firefox157_build_proven"] is False
        and browser["cleanup"] == dict(browser_exited=True, profile_removed=True), "actual pinned browser proof missing")
    require(browser["socket_access"] == dict(path_type_verified=True, socket_parent_owner_group_match=True,
        peer_uid_matches_socket=True, unix_connect_verified=True, capability_sent=False),
        "in-sandbox non-consuming application socket proof missing")
    require(browser["control_namespace"] == dict(scope="client-control-directory", original_socket_inode_preserved=True,
        original_parent_inode_preserved=True, read_only=True, grant_unmodified=True),
        "original control namespace mapping proof missing")
    result = browser["result"]
    require(set(result) == {"independent_attachments", "wrong_scope_blocked", "a", "b", "a_detached", "b_survives_a_detach"}
        and all(result[key] is True for key in ("independent_attachments", "wrong_scope_blocked", "a_detached", "b_survives_a_detach"))
        and result["a"] == result["b"] == dict(bytes=BODY_BYTES, sha256_verified=True), "browser lifecycle/hash failed")
    isolation = evidence["isolation"]
    require(isolation["user_uid"] == 985 and isolation["client_namespace"] is True
        and isolation["outside_parent_namespace"] is True and isolation["all_capabilities_dropped"] is True
        and isolation["no_new_privileges"] is True and browser["namespace"] == isolation["netns"],
        "browser is not the observed capless Client application")
    require(isolation["fixture_loopback_only_uid_guard"] is True, "fixture application containment missing")


def validate_uid_guard(guard, uid):
    rules = [row["rule"]["expr"] for row in guard["nftables"] if "rule" in row]
    # `nft -n -j` requests NUMERIC_ALL, including NUMERIC_SYMBOL: nf_proto's
    # IPv6 constant is the Linux NFPROTO_IPV6 integer 10, not the text "ipv6".
    # Keep the exact two rules/UID/address/verdicts; do not loosen containment.
    expected = [[{"match": {"op": "==", "left": {"meta": {"key": "skuid"}}, "right": uid}},
        {"match": {"op": "!=", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "127.0.0.1"}}, {"drop": None}],
        [{"match": {"op": "==", "left": {"meta": {"key": "skuid"}}, "right": uid}},
        {"match": {"op": "==", "left": {"meta": {"key": "nfproto"}}, "right": 10}}, {"drop": None}]]
    chains = [row["chain"] for row in guard["nftables"] if "chain" in row]
    require(rules == expected and len(chains) == 1 and all(chains[0][key] == value for key, value in
        dict(family="inet", table="vpbrowser", name="output", type="filter", hook="output", prio=-5, policy="accept").items()),
        "disposable application egress guard differs")


def isolation(pid, parent_namespace, client_namespace, uid, gid, group, output=None):
    helper = runpy.run_path(str(HERE / "content-provider-https-smoke.py"))
    stage, process_verified = "process_boundary", False
    try:
        # The observed PID initially execs ip/setpriv before reaching the capless driver.
        end = time.monotonic() + 5
        while True:
            try:
                result = helper["process_boundary"](pid, parent_namespace, client_namespace, uid, gid, group)
                break
            except (ValueError, OSError):
                require(time.monotonic() < end, "capless application did not reach its owned namespace")
                time.sleep(.05)
        process_verified = True
        result["netns"] = client_namespace
        stage = "guard_readback"
        guard = json.loads(command(["nsenter", "-t", str(pid), "-n", "nft", "-n", "-j", "list", "table", "inet", "vpbrowser"]))
        stage = "guard_validation"
        validate_uid_guard(guard, uid)
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError):
        if output is not None:
            # Closed facts only; never argv/environment, grants or browser output.
            write(output, dict(observation_complete=False, failed_stage=stage,
                process_boundary_verified=process_verified, fixture_loopback_only_uid_guard=False))
        raise
    result["fixture_loopback_only_uid_guard"] = True
    return result


def cleanup(work, runtime, report):
    require(os.getuid() == 0 and socket.gethostname() == "volparossa-alpha"
        and subprocess.check_output(["systemd-detect-virt"], text=True).strip() == "kvm"
        and runtime == Path("/home/vpci/browser-network-runtime") and not runtime.is_symlink()
        and work.parent == Path("/opt") and re.fullmatch(r"va\.[a-f0-9]{32}\.[A-Za-z0-9]{6}", work.name)
        and work.resolve() == work and work.is_dir(), "invalid disposable cleanup owner")
    for target, uid in ((work / "client-fixtures/browser-network", 985),
                        (work / "destination/browser-network-origin", None),
                        (work / "destination/browser-network-gates", None), (runtime, None)):
        if target.exists():
            info = target.lstat()
            require(stat.S_ISDIR(info.st_mode) and not target.is_symlink()
                and (uid is None or info.st_uid == uid), "cleanup target changed")
            shutil.rmtree(target)
    write(report, dict(private_files_removed=True))


def validate_report(path, revision):
    report = read(path)
    require(report["source_revision"] == revision and re.fullmatch(r"[0-9a-f]{40}", revision)
        and report["report_kind"] == "volparossa-browser-network" and report["success"] is True,
        "browser network proof failed")
    rebuilt = evidence(path.parent)
    require(rebuilt == report["network"], "archived kernel/capture bindings differ")
    require(rebuilt["browser"]["core_revision"] == revision, "browser used another core revision")
    require(report["cleanup"] == dict(complete=True, remaining_owned_objects=0)
        and report["host_state"]["unchanged"] is True
        and report["full_browser_killswitch_claimed"] is False
        and report["http3_claimed"] is False and report["direct_fallback"] is False,
        "scope or cleanup incorrect")
    for when in ("before", "after"):
        actual = hashlib.sha256((path.parent / f"host-state-{when}.json").read_bytes()).hexdigest()
        require(actual == report["host_state"][f"{when}_sha256"], "host snapshot binding differs")
    require(read(path.parent / f"{PREFIX}-private-cleanup.json") == dict(private_files_removed=True),
        "private grant/profile cleanup unconfirmed")
    # Browser report/schema is checked against the exact pinned harness in provision validation.
    require(rebuilt["origin"]["complete"] is True and len(rebuilt["origin"]["requests"]) == 2,
        "two real TLS origin transfers missing")
    for request in rebuilt["origin"]["requests"]:
        require(request["bytes"] == BODY_BYTES and request["peer_is_exit"] is True
            and request["sha256"] == body_hash(rebuilt["origin"]["run_id"],
                native_tabs=rebuilt["browser"]["kind"] == "native-firefox-core-ordinary-tabs")
            and request["proxy_credentials_absent"] is True and request["tls_version"] == "TLSv1.3"
            and request["alpn"] == "http/1.1", "origin TLS or secret boundary failed")
    require([row["phase"] for row in rebuilt["origin"]["requests"]] == list(PHASES), "origin phase ordering differs")
    require(rebuilt["detach"] == dict(version=1, independent=True, client=True, exit=True),
            "first attachment cleanup not independently observed")
    return report


def main():
    action = sys.argv[1]
    if action == "export-names":
        print("\n".join(EXPORT_NAMES))
    elif action in ("hash", "hash-native"):
        print(body_hash(sys.argv[2], native_tabs=action == "hash-native"))
    elif action in ("seed", "seed-native"):
        seed(Path(sys.argv[2]), sys.argv[3], native_tabs=action == "seed-native")
    elif action in ("origin", "origin-native"):
        origin(Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4], Path(sys.argv[5]), native_tabs=action == "origin-native")
    elif action == "native-provision":
        value = runpy.run_path(str(HERE / "browser-native-evidence.py"))["provision_summary"](Path(sys.argv[2]))
        write(Path(sys.argv[3]), value)
    elif action == "sample":
        output = Path(sys.argv[2])
        require(len(sys.argv) in (3, 4), "unexpected sample arguments")
        before = read(Path(sys.argv[3])) if len(sys.argv) == 4 else None
        write(output, sample(output, before))
    elif action == "progress":
        before, after = read(Path(sys.argv[2])), read(Path(sys.argv[3]))
        validate_sample(before); validate_sample(after); MPTCP["progress"](before, after, 2)
    elif action == "detached":
        write(Path(sys.argv[3]), detached(read(Path(sys.argv[2]))))
    elif action == "isolation":
        output = Path(sys.argv[8])
        write(output, isolation(int(sys.argv[2]), sys.argv[3], sys.argv[4], *map(int, sys.argv[5:8]), output=output))
    elif action == "cleanup":
        cleanup(Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4]))
    elif action == "driver-diagnostic":
        require(len(sys.argv) in (5, 7, 8, 10), "driver diagnostic arguments differ")
        locations = list(map(Path, sys.argv[5:]))
        write(Path(sys.argv[4]), driver_diagnostic(Path(sys.argv[2]), Path(sys.argv[3]), *locations))
    elif action == "readiness-diagnostic":
        write(Path(sys.argv[3]), readiness_diagnostic(Path(sys.argv[2])))
    elif action == "evidence":
        write(Path(sys.argv[3]), evidence(Path(sys.argv[2])))
    elif action == "report":
        validate_report(Path(sys.argv[2]), sys.argv[3])
    else:
        raise ValueError("unknown browser fixture operation")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError):
        print("BROWSER_NETWORK_CHECK_FAILED", file=sys.stderr)
        raise SystemExit(1)
