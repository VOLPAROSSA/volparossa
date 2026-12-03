#[cfg(test)]
mod tests;

use std::path::Path;

use anyhow::{Context as _, Result};
use clap::Args;
use volparossa_content::MAX_OBJECT_BYTES;

use super::{Requirement, prepare};
use crate::content::{FetchName, ensure_new_output, output_parent};

#[derive(Debug, Args)]
pub(crate) struct Options {
    #[command(flatten)]
    pub(crate) query: FetchName,
    /// Require this exact signed content type before receiving the object.
    #[arg(long, requires = "max_object_bytes", value_parser = parse_content_type)]
    expected_content_type: Option<String>,
    /// Maximum signed object length, from 1 byte through the native object limit.
    #[arg(long, requires = "expected_content_type",
          value_parser = clap::value_parser!(u64).range(1..=MAX_OBJECT_BYTES))]
    max_object_bytes: Option<u64>,
}

fn parse_content_type(value: &str) -> Result<String, String> {
    if value.is_empty() || value.len() > 128 || !value.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err("expected 1 through 128 ASCII bytes without whitespace or controls".into());
    }
    Ok(value.to_owned())
}

pub(crate) async fn run(options: &Options, socket: &Path) -> Result<()> {
    let args = &options.query;
    ensure_new_output(&args.local_output)?;
    let requirement = options
        .expected_content_type
        .as_deref()
        .zip(options.max_object_bytes)
        .map(|(content_type, maximum_bytes)| Requirement {
            content_type,
            maximum_bytes,
            manifest_id: None,
        });
    let download = prepare(
        args,
        socket,
        output_parent(&args.local_output),
        requirement.as_ref(),
    )
    .await?;
    let mut report = download.report();
    report["cache"] = serde_json::to_value(&args.cache)?;
    if args.ephemeral_cache {
        report["ephemeral_cache"] = true.into();
    }
    report["local_output"] = serde_json::to_value(&args.local_output)?;
    download.check_live()?;
    download
        .temporary
        .persist_noclobber(&args.local_output)
        .map_err(|error| error.error)
        .context("cannot publish named output without overwriting an existing entry")?;
    println!("{}", serde_json::to_string(&report)?);
    Ok(())
}
