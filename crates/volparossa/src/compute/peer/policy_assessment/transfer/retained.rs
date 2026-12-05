//! Recheck a recipient's original signed wrapper and four transcripts offline.

use super::{Fetch, now, policy_bundle, storage, verify_selected};
use anyhow::{Result, ensure};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use volparossa_content::{CHUNK_BYTES, ChunkId, MAX_MANIFEST_BYTES, SignedManifest};

pub(super) fn verify(args: &Fetch) -> Result<Value> {
    let wrapper = storage::read(
        &args.output.join("assessment.manifest"),
        MAX_MANIFEST_BYTES as u64,
    )?;
    let manifest = SignedManifest::decode(&wrapper)?.verify(&args.publisher_key, now()?)?;
    ensure!(
        manifest.manifest_id() == &args.manifest_id
            && manifest.metadata().name == args.name
            && manifest.metadata().content_type == policy_bundle::CONTENT_TYPE
            && (1..=policy_bundle::MAX_BYTES).contains(&manifest.length()),
        "compute_policy_retained_selection"
    );
    let bytes = storage::read(&args.output.join("assessment.bundle"), manifest.length())?;
    ensure!(
        bytes.len() as u64 == manifest.length()
            && manifest.object_sha256() == &<[u8; 32]>::from(Sha256::digest(&bytes))
            && bytes.chunks(CHUNK_BYTES).len() == manifest.chunks().len()
            && bytes
                .chunks(CHUNK_BYTES)
                .zip(manifest.chunks())
                .all(|(chunk, signed)| chunk.len() == signed.length() as usize
                    && signed.id() == &ChunkId::digest(chunk)),
        "compute_policy_retained_content"
    );
    let result = verify_selected(args, &bytes, manifest.validity().expires)?;
    let retained = storage::read(&args.output.join("result.json"), 256 * 1024)?;
    ensure!(
        retained == serde_json::to_vec(&result)?,
        "compute_policy_retained_result_changed"
    );
    ensure!(
        now()? < manifest.validity().expires,
        "compute_policy_bundle_expired"
    );
    Ok(result)
}
