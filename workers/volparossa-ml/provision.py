#!/usr/bin/env python3
"""Explicit pinned runtime provisioning. Preview never writes or uses the network.

Original wheels, licenses and model card stay under the new private root. This
tool downloads only in an acknowledged disposable guest; owner installation
accepts verified offline inputs only. Neither mode enables agent auto-downloads.
"""

import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import venv
import zipfile


HERE = Path(__file__).resolve().parent
MODEL_ID = "HuggingFaceTB/SmolLM2-135M-Instruct"
REVISION = "83212e1e2b3cfd6958f3707877bb878945dea8ee"
DEFAULT_MODEL_PROFILE = "smollm2-135m-v1"
LARGE_MODEL_PROFILE = "smollm2-360m-v1"
REASONING_MODEL_PROFILE = "smollm2-1.7b-v1"
QWEN_MODEL_PROFILE = "qwen3-0.6b-v1"
QWEN4B_MODEL_PROFILE = "qwen3-4b-instruct-2507-v1"
PROFILES = {DEFAULT_MODEL_PROFILE: (MODEL_ID, REVISION),
            LARGE_MODEL_PROFILE: ("HuggingFaceTB/SmolLM2-360M-Instruct", "a10cc1512eabd3dde888204e902eca88bddb4951"),
            REASONING_MODEL_PROFILE: ("HuggingFaceTB/SmolLM2-1.7B-Instruct", "31b70e2e869a7173562077fd711b654946d38674"),
            QWEN_MODEL_PROFILE: ("Qwen/Qwen3-0.6B", "c1899de289a04d12100db370d81485cdf75e47ca"),
            QWEN4B_MODEL_PROFILE: ("Qwen/Qwen3-4B-Instruct-2507", "cdbee75f17c01a7cc42f958dc650907174af0554")}
PROFILE_PINS = {LARGE_MODEL_PROFILE: "model-pins-360m.json", REASONING_MODEL_PROFILE: "model-pins-1.7b.json"}
PROFILE_WEIGHT_BYTES = {LARGE_MODEL_PROFILE: 723674912, REASONING_MODEL_PROFILE: 3422777952}
PROFILE_PINS[QWEN_MODEL_PROFILE] = "model-pins-qwen3-0.6b.json"
PROFILE_WEIGHT_BYTES[QWEN_MODEL_PROFILE] = 1503300328
PROFILE_PINS[QWEN4B_MODEL_PROFILE] = "model-pins-qwen3-4b-instruct-2507.json"
SPEECH_MODEL_PROFILE = "whisper-small-v1"
PROFILES[SPEECH_MODEL_PROFILE] = ("openai/whisper-small", "973afd24965f72e36ca33b3055d56a652f456b4d")
PROFILE_PINS[SPEECH_MODEL_PROFILE] = "model-pins-whisper-small.json"
PROFILE_WEIGHT_BYTES[SPEECH_MODEL_PROFILE] = 966995080
QWEN4B_SHARDS = {"model-00001-of-00003.safetensors": 3957900840,
                 "model-00002-of-00003.safetensors": 3987450520,
                 "model-00003-of-00003.safetensors": 99630640}
QWEN4B_WEIGHTS = {"layout": "safetensors_shards_concat_v1", "bytes": 8044982000,
                  "sha256": "79f6bbc34572c0063d12022f0f93074d90bbcd5dfd82134423bf892f7f8df3cf",
                  "files": list(QWEN4B_SHARDS)}
GRAPH_DECODER = {"implementation": "lm-format-enforcer", "version": "0.11.3",
                 "adapter_version": 1, "schema_version": 3,
                 "dependencies": {"interegular": "0.3.3", "pydantic": "1.10.24"}}
NATIVE_CONVERTER = {"implementation": "llama_cpp_bf16_v1", "dependencies": {"sentencepiece": "0.2.1"}}
RESERVE_BYTES = 64 * 1024 * 1024
ALLOWED_HOSTS = frozenset({
    "files.pythonhosted.org", "download.pytorch.org", "download-r2.pytorch.org",
    "huggingface.co", "us.aws.cdn.hf.co", "cdn-lfs.huggingface.co",
    "cas-bridge.xethub.hf.co",
})


class ProvisionError(Exception):
    """A fail-closed provisioning refusal; an existing destination is never reused."""


def require(condition, message):
    if not condition:
        raise ProvisionError(message)


def official_url(url):
    parsed = urllib.parse.urlsplit(url)
    require(parsed.scheme == "https" and parsed.hostname in ALLOWED_HOSTS
            and parsed.port in (None, 443) and not parsed.username
            and not parsed.password and not parsed.fragment,
            "unapproved artifact URL/redirect")
    return url


class OfficialRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        official_url(newurl)
        return super().redirect_request(request, fp, code, msg, headers, newurl)


def load_pins(model_profile=DEFAULT_MODEL_PROFILE, task_graph_decoder=False, native_cpu_converter=False):
    require(model_profile in PROFILES, "unsupported model profile")
    require(not native_cpu_converter or (model_profile == QWEN4B_MODEL_PROFILE and not task_graph_decoder),
            "native converter requires the explicit 4B profile without graph decoder")
    model_id, revision = PROFILES[model_profile]
    pins = json.loads((HERE / "model-pins.json").read_text())
    if model_profile in PROFILE_PINS:
        additional = json.loads((HERE / PROFILE_PINS[model_profile]).read_text())
        require("wheels" not in additional and "source_revisions" not in additional,
                "model profile must preserve the original runtime lock")
        pins.update(additional)
    require(pins["format_version"] == 1
            and pins["platform"] == "cpython-3.13-linux-x86_64"
            and pins["model_id"] == model_id and pins["revision"] == revision,
            "unsupported provisioning pin format/model")
    require(not task_graph_decoder or model_profile != SPEECH_MODEL_PROFILE, "speech has no task graph decoder")
    count = {QWEN4B_MODEL_PROFILE: 12, QWEN_MODEL_PROFILE: 9, SPEECH_MODEL_PROFILE: 12}.get(model_profile, 8)
    require(len(pins["files"]) == count and len(pins["wheels"]) == 38,
            "unexpected artifact set")
    for group in (pins["files"], pins["wheels"]):
        names = set()
        for item in group:
            name = item["path"]
            require(re.fullmatch(r"[A-Za-z0-9_.+\-]+", name) and name not in names,
                    "invalid/duplicate artifact filename")
            names.add(name)
            maximum = (PROFILE_WEIGHT_BYTES[model_profile]
                       if model_profile in PROFILE_WEIGHT_BYTES and name == "model.safetensors" else 299_999_999)
            if model_profile == QWEN4B_MODEL_PROFILE and name in QWEN4B_SHARDS:
                maximum = QWEN4B_SHARDS[name]
            require(type(item["bytes"]) is int and 0 < item["bytes"] <= maximum,
                    "invalid artifact size")
            require(re.fullmatch(r"[0-9a-f]{64}", item["sha256"]), "invalid SHA256")
            official_url(item["url"])
            require(urllib.parse.unquote(urllib.parse.urlsplit(item["url"]).path)
                    .endswith("/" + name), "artifact URL/filename mismatch")
    for item in pins["files"]:
        expected_url = f"https://huggingface.co/{model_id}/resolve/{revision}/{item['path']}"
        if model_profile in (LARGE_MODEL_PROFILE, REASONING_MODEL_PROFILE) and item["path"] == "LICENSE":
            expected_url = f"https://huggingface.co/{MODEL_ID}/resolve/{REVISION}/LICENSE"
            require(item["bytes"] == 10172 and item["sha256"] == "59899c6091b540582ed617e8eeaac4919dc985ccfc35459ee9752b699be5205b"
                    and pins.get("license_provenance"), "separate Apache license provenance missing")
        require(item["url"] == expected_url,
                "model URL is not revision-pinned")
    if model_profile == QWEN4B_MODEL_PROFILE:
        require(pins.get("weights") == QWEN4B_WEIGHTS,
                "sharded weights identity differs from original raw-byte pins")
        files = {item["path"]: item for item in pins["files"]}
        require("model.safetensors" not in files and "model.safetensors.index.json" in files
                and all(files.get(name, {}).get("bytes") == size for name, size in QWEN4B_SHARDS.items()),
                "sharded model asset set differs")
    for item in pins["wheels"]:
        require(item["path"].endswith(".whl"), "source distributions are forbidden")
        expected_host = "download.pytorch.org" if item["name"] == "torch" else "files.pythonhosted.org"
        require(urllib.parse.urlsplit(item["url"]).hostname == expected_host,
                "wheel is not from the selected official distribution")
        require(not any(word in item["name"] for word in ("nvidia", "cuda", "triton")),
                "GPU package is outside the CPU runtime")
    lock = (HERE / "requirements.lock").read_text()
    actual = [line for line in lock.splitlines() if line and not line.startswith("#")]
    expected = [f"{x['name']}=={x['version']} --hash=sha256:{x['sha256']}" for x in pins["wheels"]]
    require(actual == expected, "requirements.lock does not exactly match artifact pins")
    if task_graph_decoder:
        add_graph_decoder(pins)
    if native_cpu_converter:
        add_native_converter(pins)
    return pins


def add_graph_decoder(pins):
    """Append only explicit optional wheels; never replace the baseline runtime lock."""
    extra = json.loads((HERE / "graph-decoder-pins.json").read_text())
    require(extra["format_version"] == 1 and extra["decoder"] == GRAPH_DECODER
            and len(extra["wheels"]) == 3, "unsupported optional graph decoder pins")
    versions = {"lm-format-enforcer": "0.11.3", "interegular": "0.3.3", "pydantic": "1.10.24"}
    canonical = lambda name: re.sub(r"[-_.]+", "-", name).lower()
    names = {canonical(item["name"]) for item in pins["wheels"]}
    paths = {item["path"] for item in pins["wheels"]}
    selected = set()
    for item in extra["wheels"]:
        name = canonical(item["name"])
        require(name in versions and item["version"] == versions[name] and name not in names
                and name not in selected and item["path"] not in paths,
                "optional decoder overrides or duplicates a pinned distribution")
        selected.add(name)
        paths.add(item["path"])
        require(re.fullmatch(r"[A-Za-z0-9_.+\-]+-py3(?:7)?-none-any\.whl", item["path"])
                and type(item["bytes"]) is int and 0 < item["bytes"] <= 1048576
                and re.fullmatch(r"[0-9a-f]{64}", item["sha256"]) and item["license"] == "MIT",
                "invalid optional pure Python wheel pin")
        parsed = urllib.parse.urlsplit(official_url(item["url"]))
        require(parsed.hostname == "files.pythonhosted.org" and parsed.path.endswith("/" + item["path"]),
                "optional decoder wheel is not from pinned PyPI")
    require(selected == set(versions), "optional decoder distribution set differs")
    lock = (HERE / "graph-decoder-requirements.lock").read_text()
    actual = [line for line in lock.splitlines() if line and not line.startswith("#")]
    expected = [f"{x['name']}=={x['version']} --hash=sha256:{x['sha256']}" for x in extra["wheels"]]
    require(actual == expected, "optional graph decoder lock differs from pins")
    pins["wheels"] += extra["wheels"]
    pins["task_graph_decoder"] = extra["decoder"]


def native_converter_pins():
    extra = json.loads((HERE / "native-converter-pins.json").read_text())
    require(extra["format_version"] == 1 and extra["platform"] == "cpython-3.13-linux-x86_64"
            and extra["converter"] == NATIVE_CONVERTER and len(extra["wheels"]) == 1
            and extra["source_revision"] == "31646a467d2051eb904e0b45de3a73e91fe1c1e3"
            and extra["wheel_source_build_claimed"] is False, "unsupported native converter pins")
    item = extra["wheels"][0]
    name = "sentencepiece-0.2.1-cp313-cp313-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl"
    require(item["name"] == "sentencepiece" and item["version"] == "0.2.1" and item["path"] == name
            and item["bytes"] == 1387882
            and item["sha256"] == "c7f0fd2f2693309e6628aeeb2e2faf6edd221134dfccac3308ca0de01f8dab47"
            and item["metadata_sha256"] == "ce0a2e9c599cd060a7bc3dffb18be5cfc3d5f293533e3ee4e870eaef0a5500fd"
            and item["license"] == "Apache-2.0", "native converter wheel identity differs")
    expected_url = "https://files.pythonhosted.org/packages/96/df/0cfe748ace5485be740fed9476dee7877f109da32ed0d280312c94ec259f/" + name
    require(official_url(item["url"]) == expected_url, "native converter wheel origin differs")
    lock = (HERE / "native-converter-requirements.lock").read_text()
    require([line for line in lock.splitlines() if line and not line.startswith("#")]
            == [f"{item['name']}=={item['version']} --hash=sha256:{item['sha256']}"],
            "native converter lock differs from pins")
    expected_notices = {"LICENSE", "third_party/absl/LICENSE", "third_party/darts_clone/LICENSE",
                        "third_party/esaxx/LICENSE", "third_party/protobuf-lite/LICENSE"}
    require(len(extra["notices"]) == 5 and {notice["source"] for notice in extra["notices"]} == expected_notices,
            "native converter original notices differ")
    for notice in extra["notices"]:
        local = "native-cpu/sentencepiece" + ("" if notice["source"] == "LICENSE" else "-" + notice["source"].split("/")[1]) + "-LICENSE"
        require(notice["path"] == local and notice["url"] == "https://raw.githubusercontent.com/google/sentencepiece/"
                + extra["source_revision"] + "/" + notice["source"], "native converter notice provenance differs")
        raw = (HERE / local).read_bytes()
        require(len(raw) == notice["bytes"] and hashlib.sha256(raw).hexdigest() == notice["sha256"],
                "native converter original notice bytes differ")
    return extra


def add_native_converter(pins):
    extra = native_converter_pins()
    item = extra["wheels"][0]
    require(not any(row["name"] == item["name"] or row["path"] == item["path"] for row in pins["wheels"]),
            "native converter cannot override a pinned distribution")
    pins["wheels"] += extra["wheels"]
    pins["native_cpu_converter"] = extra["converter"]


def retained_pin_files(pins):
    """Return exact retained bytes, including the original baseline without the opt-in."""
    enabled = "task_graph_decoder" in pins or "native_cpu_converter" in pins
    pin_bytes = ((HERE / "model-pins.json").read_bytes() if pins["model_id"] == MODEL_ID and not enabled
                 else (json.dumps(pins, indent=2) + "\n").encode())
    requirements = (HERE / "requirements.lock").read_bytes()
    if "task_graph_decoder" in pins:
        requirements += (b"" if requirements.endswith(b"\n") else b"\n")
        requirements += (HERE / "graph-decoder-requirements.lock").read_bytes()
    if "native_cpu_converter" in pins:
        requirements += (b"" if requirements.endswith(b"\n") else b"\n")
        requirements += (HERE / "native-converter-requirements.lock").read_bytes()
    return pin_bytes, requirements


def download_total(pins):
    return sum(item["bytes"] for group in (pins["files"], pins["wheels"]) for item in group)


def verify_weight_set(pins, model_root, deadline):
    """Verify the concatenation identity on complete original shards before installation."""
    identity = pins.get("weights")
    if identity is None:
        return
    require(identity == QWEN4B_WEIGHTS, "unsupported sharded weights identity")
    aggregate, total = hashlib.sha256(), 0
    files = {item["path"]: item for item in pins["files"]}
    for name in identity["files"]:
        item = files[name]
        digest, length = hashlib.sha256(), 0
        descriptor = os.open(model_root / name, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "rb") as source:
            metadata = os.fstat(source.fileno())
            require(stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1
                    and metadata.st_size == item["bytes"], "shard file changed")
            while True:
                require(time.monotonic() < deadline, "provisioning deadline expired")
                data = source.read(1024 * 1024)
                if not data:
                    break
                length += len(data)
                require(length <= item["bytes"], "shard file grew")
                digest.update(data)
                aggregate.update(data)
        require(length == item["bytes"] and digest.hexdigest() == item["sha256"], "shard changed")
        total += length
    require(total == identity["bytes"] and aggregate.hexdigest() == identity["sha256"],
            "sharded weights raw concatenation mismatch")


def execution_root(args):
    require(args.yes and args.disposable_guest,
            "execution requires --yes --disposable-guest")
    require(sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 13)
            and platform.system() == "Linux" and platform.machine() == "x86_64",
            "execution requires CPython 3.13 on Linux x86_64")
    require(args.root is not None and args.budget_bytes is not None,
            "execution requires --root NEW_ABSOLUTE_PATH --budget-bytes N")
    root = Path(args.root)
    require(root.is_absolute() and len(root.parts) >= 3 and root == root.resolve(),
            "root must be absolute, explicit and have no symlink components")
    require(not root.exists() and not root.is_symlink(), "root must not already exist")
    require(root.parent.is_dir() and root.parent.stat().st_uid == os.getuid(),
            "root parent must exist and belong to the invoking user")
    require(root not in (Path.home(), HERE) and not HERE.is_relative_to(root),
            "a home or workspace ancestor cannot be the installation root")
    guest = subprocess.run(["/usr/bin/systemd-detect-virt", "--vm"],
                           capture_output=True, text=True, timeout=10, check=False)
    is_vm = guest.returncode == 0 and guest.stdout.strip() in ("kvm", "qemu")
    ci_root = os.environ.get("RUNNER_TEMP", "")
    is_hosted_ci = (os.environ.get("GITHUB_ACTIONS") == "true"
                    and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
                    and os.environ.get("RUNNER_OS") == "Linux"
                    and bool(ci_root) and root.is_relative_to(Path(ci_root).resolve()))
    require(is_vm or is_hosted_ci,
            "not an explicitly acknowledged disposable KVM/QEMU or GitHub-hosted CI root")
    return root, "kvm/qemu" if is_vm else "github-hosted-ci"


def download(item, target, opener, deadline):
    """Retry only transient timeouts, within the original whole-provision deadline.

    Each attempt restarts the pinned file from byte zero. A failed partial file
    is removed by download_once; hashes, size, TLS/redirect rules and exclusive
    destination creation are unchanged. No retry of bad bytes or HTTP refusals.
    """
    for attempt in range(3):
        try:
            return download_once(item, target, opener, deadline)
        except (TimeoutError, urllib.error.URLError) as error:
            timed_out = isinstance(error, TimeoutError) or (
                not isinstance(error, urllib.error.HTTPError)
                and isinstance(getattr(error, "reason", None), TimeoutError))
            delay = attempt + 1
            if not timed_out or attempt == 2 or deadline - time.monotonic() <= delay:
                raise
            time.sleep(delay)


def download_once(item, target, opener, deadline):
    """Only the pinned bytes may reach disk; no weight/wheel import happens here."""
    digest = hashlib.sha256()
    remaining = item["bytes"]
    created = False
    require(time.monotonic() < deadline, "provisioning deadline expired")
    request = urllib.request.Request(official_url(item["url"]),
                                     headers={"User-Agent": "VOLPAROSSA-explicit-provision/1"})
    try:
        available = deadline - time.monotonic()
        require(available > 0, "provisioning deadline expired")
        with opener.open(request, timeout=min(30, available)) as response, target.open("xb") as output:
            created = True
            official_url(response.url)
            length = response.headers.get("Content-Length")
            require(length is None or int(length) == remaining, "download size header mismatch")
            while remaining:
                require(time.monotonic() < deadline, "provisioning deadline expired")
                block = response.read(min(1024 * 1024, remaining))
                require(block, "truncated artifact")
                remaining -= len(block)
                output.write(block)
                digest.update(block)
            require(not response.read(1), "artifact exceeds pinned size")
            require(digest.hexdigest() == item["sha256"], "artifact SHA256 mismatch")
        target.chmod(0o600)
    except BaseException:
        # Only this newly created file is eligible; leave the private root for diagnosis.
        if created and target.is_file() and not target.is_symlink():
            target.unlink()
        raise


def wheel_expanded_bytes(path):
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        require(len(entries) <= 100_000, "excessive wheel entry count")
        names = set()
        for entry in entries:
            parts = PurePosixPath(entry.filename)
            require(not parts.is_absolute() and ".." not in parts.parts
                    and "\\" not in entry.filename and entry.filename not in names,
                    "unsafe/duplicate wheel entry")
            require(not stat.S_ISLNK(entry.external_attr >> 16), "wheel symlink is forbidden")
            names.add(entry.filename)
        return sum(entry.file_size for entry in entries)


# Executed only by the new private venv, with the verified pinned pip wheel on
# sys.path. Its vendored packaging evaluates the exact target markers/specifiers
# from actual downloaded wheel METADATA, before installing any runtime package.
CHECK_WHEEL_GRAPH = r'''
import email, json, pathlib, sys, zipfile
sys.path.insert(0, sys.argv[1])
from pip._vendor.packaging.markers import default_environment
from pip._vendor.packaging.requirements import Requirement
from pip._vendor.packaging.specifiers import SpecifierSet
from pip._vendor.packaging.tags import sys_tags
from pip._vendor.packaging.utils import canonicalize_name, parse_wheel_filename
from pip._vendor.packaging.version import Version

def wheel_metadata_member(archive):
    # The wheel's own dist-info is at archive root; vendored libraries may keep
    # nested dist-info metadata too. Do not treat that as another distribution.
    # https://packaging.python.org/en/latest/specifications/binary-distribution-format/#file-contents
    members=[x for x in archive.namelist()
             if x.count('/')==1 and x.endswith('.dist-info/METADATA')]
    assert len(members)==1, ('expected one top-level METADATA', archive.filename, len(members))
    return members[0]

pins=json.loads(pathlib.Path(sys.argv[2]).read_text())
wheelhouse=pathlib.Path(sys.argv[3]); env=default_environment(); env['extra']=''
versions={canonicalize_name(x['name']):Version(x['version']) for x in pins['wheels']}
for item in pins['wheels']:
    name,version,_,tags=parse_wheel_filename(item['path'])
    assert tags.intersection(sys_tags()), ('wrong platform',item['path'])
    assert canonicalize_name(item['name'])==name and versions[name]==version
    with zipfile.ZipFile(wheelhouse/item['path']) as archive:
        meta=email.message_from_bytes(archive.read(wheel_metadata_member(archive)))
    assert canonicalize_name(meta['Name'])==name and Version(meta['Version'])==version
    assert Version(env['python_full_version']) in SpecifierSet(meta.get('Requires-Python',''))
    for raw in meta.get_all('Requires-Dist',[]):
        req=Requirement(raw)
        if req.marker is not None and not req.marker.evaluate(env): continue
        assert not req.url and not req.extras, ('unexpected dependency form',raw)
        dependency=canonicalize_name(req.name)
        assert dependency in versions and versions[dependency] in req.specifier, (name,raw)
print('PINNED_WHEEL_GRAPH_OK')
'''

RUN_PINNED_PIP = (
    "import runpy,sys;sys.path.insert(0,sys.argv[1]);"
    "sys.argv=['pip']+sys.argv[2:];runpy.run_module('pip',run_name='__main__')"
)

CHECK_GRAPH_DECODER = (
    "import importlib.metadata;import interegular,pydantic;"
    "from lmformatenforcer import JsonSchemaParser,TokenEnforcer,TokenEnforcerTokenizerData;"
    "assert {n:importlib.metadata.version(n) for n in "
    "('lm-format-enforcer','interegular','pydantic')}=="
    "{'lm-format-enforcer':'0.11.3','interegular':'0.3.3','pydantic':'1.10.24'};"
    "JsonSchemaParser({'type':'object','properties':{},'additionalProperties':False});"
    "print('OFFLINE_PINNED_GRAPH_DECODER_IMPORT_OK')"
)


def run_checked(command, environment, root, deadline):
    remaining = deadline - time.monotonic()
    require(remaining > 0, "provisioning deadline expired")
    subprocess.run(command, env=environment, cwd=root, check=True, timeout=remaining)


def install_runtime(pins, root, deadline, budget_bytes):
    wheels = root / "wheels"
    expanded = sum(wheel_expanded_bytes(wheels / item["path"]) for item in pins["wheels"])
    require(download_total(pins) + expanded + RESERVE_BYTES <= budget_bytes,
            "verified wheel expansion exceeds explicit disk budget")
    runtime = root / "venv"
    venv.EnvBuilder(with_pip=False, symlinks=True).create(runtime)
    runtime.chmod(0o700)
    python = str(runtime / "bin/python3")
    pip_wheel = str(wheels / next(item["path"] for item in pins["wheels"] if item["name"] == "pip"))
    environment = {
        "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "TMPDIR": str(root / "tmp"),
        "HF_HOME": str(root / "cache"), "HF_HUB_OFFLINE": "1",
        "TRANSFORMERS_OFFLINE": "1", "HF_HUB_DISABLE_TELEMETRY": "1",
        "HF_HUB_DISABLE_XET": "1", "DO_NOT_TRACK": "1", "CUDA_VISIBLE_DEVICES": "",
    }
    run_checked([python, "-I", "-B", "-c", CHECK_WHEEL_GRAPH, pip_wheel,
                 str(root / "model-pins.json"), str(wheels)], environment, root, deadline)
    run_checked([python, "-I", "-B", "-c", RUN_PINNED_PIP, pip_wheel,
                 "--isolated", "--disable-pip-version-check", "install", "--no-index",
                 "--no-deps", "--require-hashes", "--only-binary=:all:", "--no-compile",
                 "--no-cache-dir", "--find-links", str(wheels),
                 "--requirement", str(root / "requirements.lock")], environment, root, deadline)
    run_checked([python, "-I", "-B", "-m", "pip", "--isolated",
                 "--disable-pip-version-check", "check"], environment, root, deadline)
    run_checked([python, "-I", "-B", "-c",
                 "import torch,transformers,peft;"
                 "assert torch.__version__=='2.14.0+cpu' and torch.version.cuda is None;"
                 "assert transformers.__version__=='5.16.1' and peft.__version__=='0.20.0';"
                 "print('OFFLINE_CPU_RUNTIME_IMPORT_OK')"], environment, root, deadline)
    if "task_graph_decoder" in pins:
        run_checked([python, "-I", "-B", "-c", CHECK_GRAPH_DECODER], environment, root, deadline)
    if "native_cpu_converter" in pins:
        run_checked([python, "-I", "-B", "-c", "import sentencepiece;"
                     "assert sentencepiece.__version__=='0.2.1';"
                     "assert callable(sentencepiece.SentencePieceProcessor);"
                     "print('OFFLINE_NATIVE_CONVERTER_IMPORT_OK')"], environment, root, deadline)
    return runtime, expanded, environment


def native_cpu_options(args):
    source = getattr(args, "native_cpu_source", None)
    build = getattr(args, "native_cpu_build", None)
    if source is None and build is None:
        return None
    require(source is not None and build is not None and args.model_profile == QWEN4B_MODEL_PROFILE,
            "native CPU conversion requires both local source/build paths and the exact 4B profile")
    require(all(Path(path).is_absolute() for path in (source, build)), "native CPU input paths must be absolute")
    return {"source": str(source), "build": str(build), "kind": "llama_cpp_bf16_v1"}


def provision_native_cpu(args, root, python, environment, deadline, used_bytes):
    selection = native_cpu_options(args)
    if selection is None:
        return None
    remaining_budget = args.budget_bytes - used_bytes
    require(remaining_budget >= QWEN4B_WEIGHTS["bytes"] + 256 * 1024 * 1024,
            "same provisioning budget cannot hold additional verified BF16 GGUF")
    remaining_seconds = min(1800, int(deadline - time.monotonic()))
    require(remaining_seconds >= 1, "native conversion has no remaining original provisioning deadline")
    target = root / "native-backend"
    # The existing pinned venv executes only the fixed local conversion tool.
    # No model inference, package installation or extra download is added here.
    run_checked([python, "-B", str(HERE / "convert_llama_cpu.py"),
                 "--source", selection["source"], "--build", selection["build"],
                 "--model", str(root / "model"), "--root", str(target),
                 "--budget-bytes", str(remaining_budget), "--timeout-seconds", str(remaining_seconds),
                 "--execute", "--yes", "--disposable-guest"], environment, root, deadline)
    manifest = target / "backend.json"
    info = manifest.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_size <= 65536 and info.st_mode & 0o077 == 0,
            "native conversion did not produce private bounded manifest")
    return {"kind": selection["kind"], "root": str(target),
            "backend_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest()}


def offline_platform():
    require(os.getuid() == os.geteuid() and os.geteuid() != 0,
            "offline installation requires an unprivileged owner")
    require(sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 13)
            and platform.system() == "Linux" and platform.machine() == "x86_64",
            "offline installation requires CPython 3.13 on Linux x86_64")
    release = platform.freedesktop_os_release()
    require(release.get("ID") == "debian" and release.get("VERSION_ID") == "13",
            "offline installation requires Debian 13")
    for executable in ("bwrap", "prlimit", "nice", "ionice"):
        path = Path("/usr/bin") / executable
        require(path.is_file() and os.access(path, os.X_OK), "missing fixed worker prerequisite")


def offline_destination_ancestors(parent):
    chain = [*reversed(parent.parents), parent]
    trusted = {0, os.geteuid()}
    for index, directory in enumerate(chain):
        info = directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid in trusted,
                "destination ancestor must be a real trusted-owner directory")
        if info.st_mode & 0o022:
            require(info.st_mode & stat.S_ISVTX and index + 1 < len(chain)
                    and chain[index + 1].lstat().st_uid in trusted,
                    "destination ancestor permits foreign replacement")


def offline_install_root(args):
    require(args.yes and not args.disposable_guest,
            "offline installation requires --yes without --disposable-guest")
    require(args.model_profile == LARGE_MODEL_PROFILE and not args.task_graph_decoder
            and args.native_cpu_source is None and args.native_cpu_build is None,
            "offline installation supports only the pinned 360M CPU profile")
    offline_platform()
    require(args.root is not None and args.input_root is not None
            and type(args.budget_bytes) is int and args.budget_bytes > 0,
            "offline installation requires --input-root --root NEW_PATH --budget-bytes N")
    root, source = Path(args.root), Path(args.input_root)
    require(root.is_absolute() and len(root.parts) >= 3 and root == root.resolve(),
            "root must be absolute, explicit and have no symlink components")
    require(not root.exists() and not root.is_symlink(), "root must not already exist")
    offline_destination_ancestors(root.parent)
    parent = root.parent.stat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.geteuid()
            and stat.S_IMODE(parent.st_mode) == 0o700,
            "root parent must be an existing private owner directory")
    require(source.is_absolute() and source == source.resolve() and source.is_dir()
            and not root.is_relative_to(source) and not source.is_relative_to(root),
            "input root must be canonical, existing and separate from the final root")
    return root, source


@contextmanager
def input_directory(parent, name, names):
    descriptor = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK,
                         dir_fd=parent)
    try:
        observed = set()
        with os.scandir(descriptor) as entries:
            for entry in entries:
                observed.add(entry.name)
                require(len(observed) <= len(names), "unexpected offline input inventory")
        require(observed == names, "offline input inventory differs from pinned files")
        yield descriptor
    finally:
        os.close(descriptor)


def copy_pinned_input(directory, item, target, deadline):
    descriptor = os.open(item["path"], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(descriptor, "rb") as source:
        info = os.fstat(source.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == item["bytes"],
                "offline input is not the pinned regular file")
        digest, remaining = hashlib.sha256(), item["bytes"]
        with target.open("xb") as output:
            while remaining:
                require(time.monotonic() < deadline, "offline installation deadline expired")
                block = source.read(min(1024 * 1024, remaining))
                require(block, "truncated offline input")
                output.write(block)
                digest.update(block)
                remaining -= len(block)
            require(not source.read(1) and digest.hexdigest() == item["sha256"],
                    "offline input size or SHA256 differs")
        after = os.fstat(source.fileno())
        require((after.st_size, after.st_mtime_ns, after.st_ctime_ns, after.st_nlink)
                == (info.st_size, info.st_mtime_ns, info.st_ctime_ns, 1), "offline input changed")


def write_offline_receipt(root, report):
    pending = root / ".provision-report.json"
    with pending.open("xb") as target:
        target.write((json.dumps(report, indent=2) + "\n").encode())
        target.flush()
        os.fsync(target.fileno())
    os.link(pending, root / "provision-report.json")
    pending.unlink()


def install_offline(args, pins):
    root, source = offline_install_root(args)
    total = download_total(pins)
    require(args.budget_bytes >= total + RESERVE_BYTES, "budget cannot hold pinned offline inputs")
    require(shutil.disk_usage(root.parent).free >= args.budget_bytes,
            "free disk space is below the explicit budget")
    deadline = time.monotonic() + args.timeout_seconds
    previous_umask = os.umask(0o077)
    try:
        with ExitStack() as stack:
            input_root = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK)
            stack.callback(os.close, input_root)
            inputs = {
                name: stack.enter_context(input_directory(
                    input_root, name, {item["path"] for item in pins[group]}))
                for name, group in (("model", "files"), ("wheels", "wheels"))
            }
            root.mkdir(mode=0o700)
            for name in ("model", "wheels", "tmp", "cache"):
                (root / name).mkdir(mode=0o700)
            for name, group in (("model", "files"), ("wheels", "wheels")):
                for item in pins[group]:
                    copy_pinned_input(inputs[name], item, root / name / item["path"], deadline)
        pin_bytes, requirements = retained_pin_files(pins)
        for name, body in (("model-pins.json", pin_bytes), ("requirements.lock", requirements)):
            with (root / name).open("xb") as target:
                target.write(body)
        runtime, expanded, _environment = install_runtime(pins, root, deadline, args.budget_bytes)
        report = {
            "format_version": 1, "success": True, "installation": "offline-owner",
            "owner_uid": os.geteuid(), "platform": "cpython-3.13-linux-x86_64",
            "python_version": sys.version.split()[0], "model_profile": args.model_profile,
            "runtime_root": str(runtime), "model_root": str(root / "model"),
            "model_id": pins["model_id"], "revision": pins["revision"],
            "input_bytes": total, "wheel_expanded_bytes": expanded,
            "budget_bytes": args.budget_bytes, "installed_wheels": len(pins["wheels"]),
            "model_pins_sha256": hashlib.sha256(pin_bytes).hexdigest(),
            "requirements_sha256": hashlib.sha256(requirements).hexdigest(),
            "wheel_pins_sha256": hashlib.sha256(json.dumps(
                pins["wheels"], sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
            "training_performed": False, "runtime_autofetch_enabled": False, "network_required": False,
        }
        write_offline_receipt(root, report)
        print(json.dumps(report), flush=True)
    finally:
        os.umask(previous_umask)


def execute(args, pins):
    require(("native_cpu_converter" in pins) == (native_cpu_options(args) is not None),
            "native converter dependencies and explicit source/build selection differ")
    root, guest_kind = execution_root(args)
    total = download_total(pins)
    require(args.budget_bytes >= total + RESERVE_BYTES, "budget cannot hold pinned downloads")
    require(shutil.disk_usage(root.parent).free >= args.budget_bytes,
            "free disk space is below the explicit budget")
    previous_umask = os.umask(0o077)
    try:
        root.mkdir(mode=0o700)  # Exclusive new root, never an existing cache/install.
        model = root / "model"
        wheels = root / "wheels"
        temporary = root / "tmp"
        for directory in (model, wheels, temporary, root / "cache"):
            directory.mkdir(mode=0o700)
        pin_bytes, requirements = retained_pin_files(pins)
        (root / "model-pins.json").write_bytes(pin_bytes)
        (root / "requirements.lock").write_bytes(requirements)
        deadline = time.monotonic() + args.timeout_seconds
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), OfficialRedirect())
        for group, directory in ((pins["wheels"], wheels), (pins["files"], model)):
            for item in group:
                print(json.dumps({"downloading": item["path"], "bytes": item["bytes"]}), flush=True)
                download(item, directory / item["path"], opener, deadline)
        if args.model_profile == SPEECH_MODEL_PROFILE:
            notices = root / "notices"
            notices.mkdir(mode=0o700)
            license_root = HERE.parents[1] / "third_party/licenses"
            shutil.copyfile(license_root / "openai-whisper-MIT.txt", notices / "OpenAI-MIT.txt")
            shutil.copyfile(license_root / "mqvpn-Apache-2.0.txt", notices / "Apache-2.0.txt")
        verify_weight_set(pins, model, deadline)
        runtime, expanded, environment = install_runtime(pins, root, deadline, args.budget_bytes)
        python = str(runtime / "bin/python3")
        native_backend = provision_native_cpu(args, root, python, environment, deadline,
                                             total + expanded + RESERVE_BYTES)
        report = {
            "format_version": 1, "success": True, "guest": guest_kind,
            "runtime_root": str(runtime), "model_root": str(model),
            "model_id": pins["model_id"], "revision": pins["revision"],
            "download_bytes": total, "wheel_expanded_bytes": expanded,
            "budget_bytes": args.budget_bytes, "installed_wheels": len(pins["wheels"]),
            "model_pins_sha256": hashlib.sha256((root / "model-pins.json").read_bytes()).hexdigest(),
            "requirements_sha256": hashlib.sha256((root / "requirements.lock").read_bytes()).hexdigest(),
            "training_performed": False, "runtime_autofetch_enabled": False,
        }
        if pins["model_id"] != MODEL_ID:
            report["model_profile"] = next(profile for profile, identity in PROFILES.items()
                                           if identity == (pins["model_id"], pins["revision"]))
        if "weights" in pins:
            report["weights"] = pins["weights"]
        if "task_graph_decoder" in pins:
            report["task_graph_decoder"] = pins["task_graph_decoder"]
        if "native_cpu_converter" in pins:
            report["native_cpu_converter"] = pins["native_cpu_converter"]
        if native_backend is not None:
            report["native_backend"] = native_backend
        (root / "provision-report.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report), flush=True)
    except BaseException:
        print(f"Provisioning incomplete; only the new private root may contain files: {root}", file=sys.stderr)
        raise
    finally:
        os.umask(previous_umask)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--preview", action="store_true", help="default: no writes or network")
    mode.add_argument("--execute", action="store_true")
    mode.add_argument("--install-offline", action="store_true",
                      help="install verified raw 360M model/wheels as their unprivileged Debian 13 owner")
    parser.add_argument("--input-root", help="canonical directory containing original model/ and wheels/")
    parser.add_argument("--yes", action="store_true")
    parser.add_argument("--disposable-guest", action="store_true")
    parser.add_argument("--root", help="new private absolute directory; must not exist")
    parser.add_argument("--budget-bytes", type=int, help="maximum downloads plus expanded runtime")
    parser.add_argument("--timeout-seconds", type=int, default=1800)
    parser.add_argument("--model-profile", choices=PROFILES, default=DEFAULT_MODEL_PROFILE)
    parser.add_argument("--task-graph-decoder", action="store_true",
                        help="explicitly add the three pinned optional constrained-graph decoder wheels")
    parser.add_argument("--native-cpu-source", help="explicit clean pinned local llama.cpp source for offline BF16 conversion")
    parser.add_argument("--native-cpu-build", help="explicit local source-built CPU adapter; no automatic source download")
    args = parser.parse_args(argv)
    try:
        require(1 <= args.timeout_seconds <= 3600, "timeout must be 1..3600 seconds")
        require(args.install_offline or args.input_root is None,
                "--input-root is only valid with --install-offline")
        native_backend = native_cpu_options(args)
        pins = load_pins(args.model_profile, args.task_graph_decoder, native_backend is not None)
        if args.install_offline:
            install_offline(args, pins)
            return 0
        plan = {
            "mode": "execute" if args.execute else "preview", "root": args.root,
            "model_id": pins["model_id"], "revision": pins["revision"], "wheel_count": len(pins["wheels"]),
            "download_bytes": download_total(pins), "budget_bytes": args.budget_bytes,
            "disk_budget_includes": "retained downloads + verified wheel expansion + 64MiB reserve",
            "changes": "new private root only: venv/, model/, wheels/, tmp/, cache/, pin files and report",
            "host_install": False, "training": False,
            "execute_requires": "--execute --yes --disposable-guest --root NEW_PATH --budget-bytes N; disposable KVM/QEMU or GitHub-hosted CI",
        }
        if args.model_profile != DEFAULT_MODEL_PROFILE:
            plan["model_profile"] = args.model_profile
        if args.task_graph_decoder:
            plan["task_graph_decoder"] = pins["task_graph_decoder"]
        if native_backend is not None:
            plan["native_backend"] = dict(native_backend, conversion="offline_exact_bf16_values",
                                           shared_original_deadline=True, shared_original_disk_budget=True)
        print(json.dumps(plan, indent=2), flush=True)
        if args.execute:
            execute(args, pins)
        return 0
    except (ProvisionError, OSError, ValueError, KeyError, subprocess.SubprocessError,
            zipfile.BadZipFile) as error:
        print(f"Provisioning refused: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
