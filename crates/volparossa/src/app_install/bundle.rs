use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, ensure};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use super::debian::DNS;

const MAX_PACKAGE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 16 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u8,
    app_package: String,
    app_sha256: String,
    core_sha256: String,
    dns_sha256: Option<String>,
}

fn open_input(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("cannot open {}", path.display()))?;
    ensure!(
        file.metadata()?.is_file(),
        "bundle input must be a regular file"
    );
    Ok(file)
}

fn verify_digest(expected: &str, digest: &[u8], name: &str) -> Result<()> {
    let expected: [u8; 32] =
        hex::FromHex::from_hex(expected).with_context(|| format!("invalid {name} SHA-256"))?;
    ensure!(
        digest == expected,
        "{name} SHA-256 differs from the authorized distribution"
    );
    Ok(())
}

fn manifest(bundle: &Path, digest: &str) -> Result<Manifest> {
    let mut bytes = Vec::new();
    open_input(&bundle.join("manifest.json"))?
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= usize::try_from(MAX_MANIFEST_BYTES)?,
        "application manifest exceeds size limit"
    );
    verify_digest(digest, &Sha256::digest(&bytes), "manifest")?;
    let manifest: Manifest = serde_json::from_slice(&bytes)?;
    ensure!(
        matches!(
            (manifest.version, &manifest.dns_sha256),
            (1, Some(_)) | (2, None)
        ),
        "unsupported application bundle version or DNS payload"
    );
    ensure!(
        manifest.app_package.starts_with("volparossa-")
            && manifest.app_package != DNS
            && manifest.app_package.len() <= 64
            && manifest.app_package.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'-' | b'.' | b'+')
            }),
        "invalid VOLPAROSSA app package name"
    );
    Ok(manifest)
}

pub(super) struct Bundle {
    source: PathBuf,
    staging: tempfile::TempDir,
    manifest: Manifest,
}

impl Bundle {
    pub(super) fn open(source: &Path, digest: &str) -> Result<Self> {
        let source = source
            .canonicalize()
            .context("cannot resolve application bundle directory")?;
        let manifest = manifest(&source, digest)?;
        let staging = tempfile::Builder::new()
            .prefix("volparossa-app-install.")
            .tempdir_in("/tmp")?;
        Ok(Self {
            source,
            staging,
            manifest,
        })
    }

    pub(super) fn app_name(&self) -> &str {
        &self.manifest.app_package
    }

    pub(super) fn stage_app(&self) -> Result<PathBuf> {
        self.stage("app.deb", &self.manifest.app_sha256)
    }

    pub(super) fn stage_core(&self) -> Result<(PathBuf, Option<PathBuf>)> {
        let core = self.stage("core.deb", &self.manifest.core_sha256)?;
        let dns = self
            .manifest
            .dns_sha256
            .as_deref()
            .map(|digest| self.stage("private-dns-worker.deb", digest))
            .transpose()?;
        Ok((core, dns))
    }

    pub(super) fn staging(&self) -> &Path {
        self.staging.path()
    }

    fn stage(&self, name: &str, digest: &str) -> Result<PathBuf> {
        let path = self.staging.path().join(name);
        let mut input = open_input(&self.source.join(name))?.take(MAX_PACKAGE_BYTES + 1);
        let mut output = File::create_new(&path)?;
        let mut hasher = Sha256::new();
        let mut buffer = [0; 8192];
        let mut length = 0;
        loop {
            let count = input.read(&mut buffer)?;
            let data = &buffer[..count];
            if data.is_empty() {
                break;
            }
            length += u64::try_from(count)?;
            ensure!(
                length <= MAX_PACKAGE_BYTES,
                "{name} exceeds the package size limit"
            );
            hasher.update(data);
            output.write_all(data)?;
        }
        ensure!(
            (1..=MAX_PACKAGE_BYTES).contains(&length),
            "{name} is outside the package size limit"
        );
        verify_digest(digest, &hasher.finalize(), name)?;
        Ok(path)
    }
}
