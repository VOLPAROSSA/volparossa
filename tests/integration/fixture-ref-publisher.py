# SPDX-License-Identifier: GPL-3.0-only
"""A local publisher confined to one freshly allocated disposable bare fixture."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import secrets
import subprocess
import tempfile
import time

PURPOSE = 'apply_disposable_public_git_ref_v1'
TYPE = 'application/vnd.volparossa.fixture-ref-intent.v1+json'
REF = 'refs/heads/main'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def provision(root, repository_id, commits, first_text, publisher, build_policy, expires, git, bare):
    repo = bare(root, 'publisher-target.git')
    blob = git(repo, 'hash-object', '-w', '--stdin', data=first_text).strip()
    tree = git(repo, 'mktree', data=b'100644 blob ' + blob + b'\tREADME\n').strip()
    old = git(repo, 'commit-tree', tree, data=b'Public edition 1\n').decode().strip()
    if old != commits[0]:
        raise ValueError('fixture predecessor initialization failed')
    git(repo, 'update-ref', REF, old, '0' * 40)
    identity = repo.stat()
    grant = dict(version=1, purpose=PURPOSE, store_id=secrets.token_hex(16),
        device=identity.st_dev, inode=identity.st_ino, publisher=publisher, ref_name=REF,
        repository_id=repository_id, predecessor=old, successor=commits[1],
        build_policy_sha256=build_policy, epoch=1, issued_at=int(time.time()), expires=expires)
    policy = root / 'fixture-publisher-grant'
    raw = json.dumps(grant, separators=(',', ':')).encode()
    policy.write_bytes(raw)
    policy.chmod(0o600)
    return repo, policy, sha(raw)


def exercise(root, cli, provisioning, bundle, selected_build, recheck, sign, publisher, other_signer, git):
    repo, policy, grant_sha = provisioning
    grant = json.loads(policy.read_bytes())
    # Only this private bare directory was allocated and pinned by the fixture owner.
    def check_target():
        identity = repo.stat()
        if (repo.parent != root or repo.is_symlink() or identity.st_uid != os.geteuid()
                or (identity.st_dev, identity.st_ino) != (grant['device'], grant['inode'])
                or sha(policy.read_bytes()) != grant_sha or grant['purpose'] != PURPOSE
                or not grant['issued_at'] <= int(time.time()) < grant['expires']):
            raise ValueError('fixture_publisher_enrollment')

    def current():
        return git(repo, 'rev-parse', '--verify', REF).decode().strip()

    def journals():
        return git(repo, 'for-each-ref', '--format=%(refname) %(objectname)',
                   'refs/fixture-publications/').decode().splitlines()

    check_target()
    before = current()
    decision = selected_build['decision']
    expected = dict(version=1, purpose=PURPOSE, grant_sha256=grant_sha, store_id=grant['store_id'],
        repository_id=grant['repository_id'], ref_name=REF, predecessor=grant['predecessor'],
        successor=grant['successor'], epoch=grant['epoch'], build_policy_sha256=grant['build_policy_sha256'],
        decision_sha256=decision['decision_sha256'], build_report_sha256=selected_build['build_report_sha256'],
        artifact_sha256=selected_build['artifact_sha256'], bundle_sha256=decision['bundle_sha256'])
    if (before != grant['predecessor'] or journals() or decision['repository_id'] != grant['repository_id']
            or decision['ref_name'] != REF or decision['epoch'] != grant['epoch']
            or decision['predecessor'] != before or decision['successor'] != grant['successor']
            or selected_build['build_policy_sha256'] != grant['build_policy_sha256']
            or selected_build['enrolled_publisher'] != grant['publisher']):
        raise ValueError('fixture_publisher_selection')

    fields = runpy.run_path(str(Path(__file__).with_name('content-retain-smoke.py')))['fields']
    def prepare(label, signer):
        now = int(time.time())
        intent = dict(expected, nonce=secrets.token_hex(16), issued_at=now,
                      expires=min(now+240, selected_build['expires'], grant['expires']))
        subject = root / (label+'-intent')
        subject.write_text(json.dumps(intent, separators=(',', ':')))
        subject.chmod(0o600)
        manifest = sign(signer, subject, label, 'fixture-ref-intent', TYPE)
        return manifest, signer[0] / (label+'-cache'), subject.read_bytes()

    def apply(signed, build_artifact):
        check_target()
        wrapper, cache, intent_bytes = signed
        envelope = wrapper.read_bytes()
        with tempfile.TemporaryDirectory(dir=root) as scratch:
            opened = Path(scratch) / 'signed-intent'
            verified = subprocess.run([cli, 'content','assemble','--publisher-key',grant['publisher'],
                    '--manifest',wrapper,'--cache',cache,'--output',opened],
                capture_output=True, stdin=subprocess.DEVNULL, timeout=30)
            if verified.returncode != 0:
                if b'native content publisher is not the expected publisher' in verified.stderr:
                    return 'publisher_signature_refused'
                verified.check_returncode()
            if opened.read_bytes() != intent_bytes or sha(envelope) != sha(wrapper.read_bytes()):
                return 'publisher_intent_refused'
        body = fields(fields(envelope, 16384)[1], 16384)
        meta = fields(body[8], 16384)
        intent = json.loads(intent_bytes)
        now = int(time.time())
        if (meta[1] != b'fixture-ref-intent' or meta[2] != grant['epoch'] or meta[3] != TYPE.encode()
                or body[2].hex() != grant['publisher'] or meta[6].hex() != sha(intent_bytes)
                or set(intent) != set(expected) | {'nonce','issued_at','expires'}
                or any(intent[k] != v for k,v in expected.items()) or len(intent['nonce']) != 32
                or not grant['issued_at'] <= intent['issued_at'] <= body[3] <= now
                or not now < min(intent['expires'], body[4]) or intent['expires'] > selected_build['expires']):
            return 'publisher_intent_refused'
        try:
            checked = json.loads(recheck(build_artifact))
        except subprocess.CalledProcessError as error:
            if b'repository_build_artifact' in error.stderr:
                return 'publisher_build_refused'
            raise
        if checked != selected_build or sha(bundle.read_bytes()) != expected['bundle_sha256']:
            return 'publisher_build_refused'
        old, successor = grant['predecessor'], grant['successor']
        tip = (successor+' '+REF+'\n').encode()
        if git(repo, 'bundle', 'list-heads', bundle) != tip:
            return 'publisher_history_refused'
        git(repo, 'bundle', 'verify', bundle)
        if git(repo, 'bundle', 'unbundle', bundle) != tip:
            return 'publisher_history_refused'
        git(repo, 'fsck', '--strict', '--full', successor)
        if git(repo,'rev-list','--parents','-1',successor).decode().split() != [successor, old]:
            return 'publisher_history_refused'
        journal = 'refs/fixture-publications/'+sha(intent_bytes)
        receipt_blob = git(repo,'hash-object','-w','--stdin',data=envelope).decode().strip()
        def identical():
            return (current() == successor and (journal+' '+receipt_blob) in journals()
                    and git(repo,'cat-file','blob',receipt_blob) == envelope)
        if identical():
            return 'already_applied'
        if int(time.time()) >= min(grant['expires'], intent['expires'], body[4], checked['expires']):
            return 'publisher_expired'
        check_target()
        transaction = f'start\nupdate {REF} {successor} {old}\ncreate {journal} {receipt_blob}\nprepare\ncommit\n'
        try:
            git(repo,'update-ref','--stdin',data=transaction.encode(),capture_stderr=True)
        except subprocess.CalledProcessError as error:
            if identical():
                return 'already_applied'
            head = current()
            if head != old and f'is at {head} but expected {old}'.encode() in error.stderr:
                return 'stale_predecessor'
            raise
        if not identical():
            raise ValueError('publisher read-back differs')
        return 'applied'

    actual = prepare('local-apply', publisher)
    rogue = prepare('wrong-publisher', other_signer)
    later = prepare('distinct-stale-apply', publisher)
    artifact = root / 'readme.gz'
    substituted = root / 'other.gz'
    cases = {}
    for label, item, data, want in [('wrong_publisher',rogue,artifact,'publisher_signature_refused'),
            ('wrong_artifact',actual,substituted,'publisher_build_refused'),
            ('authorized',actual,artifact,'applied'),('duplicate',actual,artifact,'already_applied'),
            ('stale',later,artifact,'stale_predecessor')]:
        prior, ledger = current(), journals()
        observed = apply(item, data)
        after, retained = current(), journals()
        if observed != want or (observed != 'applied' and (prior != after or ledger != retained)):
            raise ValueError('unexpected fixture outcome '+label+': '+observed)
        cases[label] = dict(outcome=observed, before=prior, after=after,
                            journal_before=ledger, journal_after=retained)
    if len(journals()) != 1 or current() != grant['successor']:
        raise ValueError('fixture did not retain exactly one update')
    return dict(cases=cases, grant=policy.read_text(), grant_sha256=grant_sha,
        signed_intents={name:dict(bytes=item[2].decode(),manifest=item[0].read_bytes().hex())
                        for name,item in [('accepted',actual),('wrong',rogue),('stale',later)]},
        retained_manifest=git(repo,'cat-file','blob',journals()[0].split()[1]).hex(),
        production_repository_access=False, release_authorized=False)
