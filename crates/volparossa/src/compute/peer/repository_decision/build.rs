// SPDX-License-Identifier: GPL-3.0-only
//! A separately pinned build policy and original builder evidence for a new ref decision.

use super::{Enrollment, authority_keys};
use crate::compute::peer::{now, parse_key, rpc, sha};
use crate::compute::read_file;
use anyhow::{Result, ensure};
use clap::Args;
use ed25519_dalek::VerifyingKey;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::PathBuf;
use volparossa_content::{ChunkId, MAX_MANIFEST_BYTES, SignedManifest};

const PURPOSE: &str = "verify_public_git_build_v1";
const RECIPE: &str = "public-readme-gzip-v1";
const CHECKS: [&str; 2] = ["git-direct-parent-v1", "rebuild-matches-v1"];
const CONTENT_TYPE: &str = "application/vnd.volparossa.repository-build.v1+json";

#[derive(Debug, Args)]
#[group(id = "RepositoryBuildVerification")]
pub(crate) struct Options {
    #[command(flatten)]
    decision: super::Options,
    /// External prior policy and its independently supplied SHA-256.
    #[arg(long)]
    build_policy: PathBuf,
    #[arg(long)]
    build_policy_sha256: String,
    /// Original builder report whose native signed manifest is supplied as --evidence.
    #[arg(long)]
    build_report: PathBuf,
    #[arg(long)]
    artifact: PathBuf,
    /// Exact saved output for each independently specified check in policy order.
    #[arg(long, required = true)]
    check_output: Vec<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    version: u8,
    purpose: String,
    enrollment_sha256: String,
    builder: String,
    publisher: String,
    recipe: String,
    checks: [String; 2],
    enrolled_at: u64,
    expires: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Check {
    id: String,
    exit_status: i32,
    output_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    version: u8,
    purpose: String,
    build_policy_sha256: String,
    repository_id: String,
    ref_name: String,
    predecessor: String,
    successor: String,
    bundle_sha256: String,
    recipe: String,
    artifact_sha256: String,
    checks: [Check; 2],
    started_at: u64,
    finished_at: u64,
}

fn policy(args: &Options, at: u64) -> Result<(Policy, VerifyingKey)> {
    let bytes = read_file(&args.build_policy, 16 * 1024)?;
    ensure!(
        sha(&bytes) == args.build_policy_sha256,
        "repository_build_policy_digest"
    );
    let policy: Policy = serde_json::from_slice(&bytes)?;
    ensure!(
        policy.version == 1
            && policy.purpose == PURPOSE
            && policy.enrollment_sha256 == args.decision.enrollment_sha256
            && policy.recipe == RECIPE
            && policy.checks == CHECKS
            && policy.enrolled_at > 0
            && policy.enrolled_at <= at
            && at < policy.expires,
        "repository_build_policy"
    );
    let bytes = read_file(&args.decision.enrollment, 16 * 1024)?;
    ensure!(
        sha(&bytes) == policy.enrollment_sha256,
        "repository_build_enrollment"
    );
    let original: Enrollment = serde_json::from_slice(&bytes)?;
    let approvers = authority_keys(&original, at)?;
    let builder = parse_key(&policy.builder).map_err(anyhow::Error::msg)?;
    let publisher = parse_key(&policy.publisher).map_err(anyhow::Error::msg)?;
    ensure!(
        builder != publisher
            && policy.expires <= original.expires
            && [(&policy.builder, &builder), (&policy.publisher, &publisher)]
                .iter()
                .all(|(text, key)| rpc::nonzero_hex(text, 64)
                    && !key.is_weak()
                    && *text != &original.proposer
                    && !approvers.contains(key)),
        "repository_build_authority_overlap"
    );
    Ok((policy, builder))
}

pub(in crate::compute::peer) fn verify(args: &Options) -> Result<Value> {
    let at = now()?;
    let (policy, builder) = policy(args, at)?;
    let decision = super::verify(&args.decision)?;
    let wrapper = read_file(&args.decision.evidence, MAX_MANIFEST_BYTES as u64)?;
    ensure!(
        decision["evidence_sha256"] == sha(&wrapper),
        "repository_build_selected_manifest"
    );
    let signed = SignedManifest::decode(&wrapper)?.verify(&builder, at)?;
    let raw = read_file(&args.build_report, 16 * 1024)?;
    let digest = ChunkId::digest(&raw);
    ensure!(
        signed.metadata().name == "repository-build-attestation"
            && signed.metadata().content_type == CONTENT_TYPE
            && decision["epoch"] == signed.metadata().revision
            && signed.length() == raw.len() as u64
            && signed.object_sha256() == digest.as_bytes()
            && signed.chunks().len() == 1
            && signed.chunks()[0].id() == &digest
            && signed.chunks()[0].length() as usize == raw.len(),
        "repository_build_signed_report"
    );
    let report: Report = serde_json::from_slice(&raw)?;
    ensure!(
        report.version == 1
            && report.purpose == PURPOSE
            && report.build_policy_sha256 == args.build_policy_sha256
            && decision["repository_id"] == report.repository_id
            && decision["ref_name"] == report.ref_name
            && decision["predecessor"] == report.predecessor
            && decision["successor"] == report.successor
            && decision["bundle_sha256"] == report.bundle_sha256
            && report.recipe == policy.recipe,
        "repository_build_selection"
    );
    ensure!(
        policy.enrolled_at <= report.started_at
            && report.started_at <= report.finished_at
            && report.finished_at <= signed.validity().created
            && signed.validity().expires <= policy.expires
            && signed.validity().expires - report.started_at <= 3600,
        "repository_build_freshness"
    );
    let artifact = read_file(&args.artifact, 8 * 1024 * 1024)?;
    ensure!(
        !artifact.is_empty() && report.artifact_sha256 == sha(&artifact),
        "repository_build_artifact"
    );
    ensure!(
        args.check_output.len() == policy.checks.len(),
        "repository_build_check_count"
    );
    for ((id, observed), path) in policy
        .checks
        .iter()
        .zip(report.checks)
        .zip(&args.check_output)
    {
        let bytes = read_file(path, 64 * 1024)?;
        ensure!(
            !bytes.is_empty()
                && observed.id == *id
                && observed.exit_status == 0
                && observed.output_sha256 == sha(&bytes),
            "repository_build_check"
        );
    }
    let expires = decision["expires"]
        .as_u64()
        .unwrap_or(0)
        .min(signed.validity().expires);
    ensure!((at..expires).contains(&now()?), "repository_build_expired");
    Ok(
        json!({"operation":"compute_verify_repository_build","verified":true,"decision":decision,
        "build_policy_sha256":args.build_policy_sha256,"recipe":report.recipe,"checks":policy.checks,
        "builder":policy.builder,"enrolled_publisher":policy.publisher,"artifact_sha256":report.artifact_sha256,
        "build_report_sha256":digest.to_string(),"expires":expires,"ref_updated":false,"release_authorized":false}),
    )
}
