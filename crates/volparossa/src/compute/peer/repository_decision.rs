//! Offline verification of externally authorized public source-ref decisions.

pub(super) mod build;

use super::{Args, Deserialize, PathBuf, Result, VerifyingKey, ensure, now, parse_key, rpc, sha};
use crate::compute::read_file;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use volparossa_content::{ChunkId, MAX_MANIFEST_BYTES, SignedManifest};

const PURPOSE: &str = "approve_public_git_ref_successor_v1";
const CONTENT_TYPE: &str = "application/vnd.volparossa.repository-ref-decision.v1+json";
const NAME: &str = "repository-ref-decision";

#[derive(Debug, Args)]
pub(crate) struct Options {
    /// Previously authorized owner policy and its independently obtained SHA-256.
    #[arg(long)]
    enrollment: PathBuf,
    #[arg(long)]
    enrollment_sha256: String,
    /// Independently observed current Git ref value and selected candidate commit.
    #[arg(long)]
    current_commit: String,
    #[arg(long)]
    candidate_commit: String,
    /// Exact decision bytes, recovered public Git bundle and separately checked evidence.
    #[arg(long)]
    decision: PathBuf,
    #[arg(long)]
    bundle: PathBuf,
    #[arg(long)]
    evidence: PathBuf,
    /// Native manifests from dedicated approving keys in their enrolled relative order.
    #[arg(long, required = true)]
    endorsement: Vec<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    version: u8,
    purpose: String,
    repository_id: String,
    ref_name: String,
    epoch: u64,
    predecessor: String,
    proposer: String,
    approvers: Vec<String>,
    threshold: usize,
    expires: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    version: u8,
    purpose: String,
    enrollment_sha256: String,
    repository_id: String,
    ref_name: String,
    epoch: u64,
    predecessor: String,
    successor: String,
    bundle_sha256: String,
    evidence_sha256: String,
    issued_at: u64,
    expires: u64,
}

fn authority_keys(policy: &Enrollment, at: u64) -> Result<Vec<VerifyingKey>> {
    let id = &policy.repository_id;
    ensure!(
        id.len() == 36
            && id
                .match_indices('-')
                .map(|(index, _)| index)
                .eq([8, 13, 18, 23])
            && rpc::nonzero_hex(&id.replace('-', ""), 32)
            && policy
                .ref_name
                .strip_prefix("refs/heads/")
                .is_some_and(|branch| {
                    (1..=64).contains(&branch.len())
                        && branch
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
                })
            && policy.version == 1
            && policy.purpose == PURPOSE
            && policy.epoch > 0
            && policy.expires > at
            && rpc::nonzero_hex(&policy.predecessor, 40)
            && (2..=8).contains(&policy.approvers.len())
            && (2..=policy.approvers.len()).contains(&policy.threshold),
        "repository_ref_enrollment"
    );
    let mut identities = BTreeSet::new();
    let mut approvers = Vec::new();
    for text in std::iter::once(&policy.proposer).chain(&policy.approvers) {
        let key = parse_key(text).map_err(anyhow::Error::msg)?;
        ensure!(
            rpc::nonzero_hex(text, 64) && !key.is_weak() && identities.insert(key.to_bytes()),
            "repository_ref_authority_overlap"
        );
        if text != &policy.proposer {
            approvers.push(key);
        }
    }
    Ok(approvers)
}

pub(super) fn verify(args: &Options) -> Result<Value> {
    let at = now()?;
    let policy_file = read_file(&args.enrollment, 16 * 1024)?;
    ensure!(
        sha(&policy_file) == args.enrollment_sha256,
        "repository_ref_enrollment_digest"
    );
    let policy: Enrollment = serde_json::from_slice(&policy_file)?;
    let approvers = authority_keys(&policy, at)?;
    ensure!(
        (policy.threshold..=approvers.len()).contains(&args.endorsement.len()),
        "repository_ref_threshold"
    );
    let raw = read_file(&args.decision, 16 * 1024)?;
    let decision: Decision = serde_json::from_slice(&raw)?;
    ensure!(
        decision.version == 1
            && decision.purpose == PURPOSE
            && decision.enrollment_sha256 == args.enrollment_sha256
            && decision.repository_id == policy.repository_id
            && decision.ref_name == policy.ref_name
            && decision.epoch == policy.epoch
            && decision.predecessor == policy.predecessor
            && decision.predecessor == args.current_commit
            && decision.successor == args.candidate_commit
            && rpc::nonzero_hex(&decision.successor, 40)
            && decision.successor != decision.predecessor,
        "repository_ref_selection"
    );
    ensure!(
        decision.issued_at > 0
            && decision.issued_at <= at
            && at < decision.expires
            && decision.expires <= policy.expires
            && decision.expires - decision.issued_at <= 3600,
        "repository_ref_freshness"
    );
    let bundle = read_file(&args.bundle, 8 * 1024 * 1024)?;
    let evidence = read_file(&args.evidence, 1024 * 1024)?;
    ensure!(
        !bundle.is_empty()
            && !evidence.is_empty()
            && decision.bundle_sha256 == sha(&bundle)
            && decision.evidence_sha256 == sha(&evidence),
        "repository_ref_evidence"
    );
    let digest = ChunkId::digest(&raw);
    let mut eligible = approvers.iter();
    let mut approved_by = Vec::new();
    let mut expires = decision.expires;
    for path in &args.endorsement {
        let signed = SignedManifest::decode(&read_file(path, MAX_MANIFEST_BYTES as u64)?)?;
        // Consuming through the matching member enforces order and prevents double counting.
        let manifest = eligible
            .find_map(|key| signed.verify(key, at).ok())
            .ok_or_else(|| anyhow::anyhow!("repository_ref_endorsement_authority"))?;
        ensure!(
            manifest.metadata().name == NAME
                && manifest.metadata().content_type == CONTENT_TYPE
                && manifest.metadata().revision == decision.epoch
                && manifest.length() == raw.len() as u64
                && manifest.object_sha256() == digest.as_bytes()
                && manifest.chunks().len() == 1
                && manifest.chunks()[0].id() == &digest
                && manifest.chunks()[0].length() as usize == raw.len()
                && manifest.validity().created >= decision.issued_at
                && manifest.validity().expires <= decision.expires,
            "repository_ref_endorsement_binding"
        );
        expires = expires.min(manifest.validity().expires);
        approved_by.push(hex::encode(manifest.publisher()));
    }
    ensure!((at..expires).contains(&now()?), "repository_ref_expired");
    Ok(
        json!({"operation":"compute_verify_repository_decision","verified":true,
        "purpose":PURPOSE,"repository_id":decision.repository_id,"ref_name":decision.ref_name,
        "epoch":decision.epoch,"predecessor":decision.predecessor,"successor":decision.successor,
        "enrollment_sha256":args.enrollment_sha256,"decision_sha256":sha(&raw),
        "bundle_sha256":decision.bundle_sha256,"evidence_sha256":decision.evidence_sha256,
        "approved_by":approved_by,"threshold":policy.threshold,"expires":expires,
        "ref_updated":false,"git_history_checked":false,"build_executed":false,"release_authorized":false}),
    )
}
