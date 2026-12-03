//! Installs verified application bundles with APT.

mod debian;

use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, ensure};
use clap::Parser;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use debian::{CORE, DNS, PackageState, Transaction};

const CONTRACT: &str = "volparossa-core-apps (= 1)";
const MAX_PACKAGE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 16 * 1024;

#[derive(Parser)]
struct Args {
    #[arg(help = "Directory extracted from the authorized application distribution")]
    bundle: PathBuf,
    #[arg(
        long,
        help = "Manifest SHA-256 from the independently authenticated distribution"
    )]
    manifest_sha256: String,
    #[arg(
        long,
        help = "Request installation. By default, APT only previews changes"
    )]
    install: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u8,
    app_package: String,
    app_sha256: String,
    core_sha256: String,
    dns_sha256: String,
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
        manifest.version == 1,
        "unsupported application bundle version"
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

struct Bundle {
    source: PathBuf,
    staging: tempfile::TempDir,
}

impl Bundle {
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

enum CoreSelection {
    Install {
        core: PathBuf,
        dns: PathBuf,
        version: String,
    },
    Reuse {
        version: String,
    },
}

impl CoreSelection {
    fn version(&self) -> &str {
        match self {
            Self::Install { version, .. } | Self::Reuse { version } => version,
        }
    }

    fn arguments(&self) -> Vec<PathBuf> {
        match self {
            Self::Install { core, dns, .. } => vec![core.clone(), dns.clone()],
            Self::Reuse { version } => vec![PathBuf::from(format!("{CORE}={version}"))],
        }
    }
}

fn select_core(
    bundle: &Bundle,
    manifest: &Manifest,
    transaction: &Transaction,
) -> Result<CoreSelection> {
    if let PackageState::Installed(core) = &transaction.core {
        ensure!(
            core.architecture == "amd64" && debian::relation(&core.provides, CONTRACT),
            "installed Core is incompatible with application contract 1"
        );
        transaction.dns.require_amd64_version(DNS, &core.version)?;
        return Ok(CoreSelection::Reuse {
            version: core.version.clone(),
        });
    }
    for path in [
        "/usr/bin/volparossa",
        "/usr/local/bin/volparossa",
        "/run/volparossa/control/agent.sock",
    ] {
        ensure!(
            matches!(Path::new(path).symlink_metadata(), Err(error) if error.kind() == io::ErrorKind::NotFound),
            "unmanaged Core or residual installation at {path}; inspect it before installing Core"
        );
    }
    let core = bundle.stage("core.deb", &manifest.core_sha256)?;
    let dns = bundle.stage("private-dns-worker.deb", &manifest.dns_sha256)?;
    let core_package = debian::archive(&core, CORE)?;
    let dns_package = debian::archive(&dns, DNS)?;
    ensure!(
        core_package.architecture == "amd64"
            && dns_package.architecture == "amd64"
            && core_package.version == dns_package.version
            && debian::relation(&core_package.provides, CONTRACT)
            && debian::relation(
                &core_package.depends,
                &format!("{DNS} (= {})", core_package.version)
            ),
        "bundled Core and DNS worker do not implement the application contract"
    );
    if matches!(transaction.dns, PackageState::Installed(_)) {
        transaction
            .dns
            .require_amd64_version(DNS, &core_package.version)?;
    }
    Ok(CoreSelection::Install {
        core,
        dns,
        version: core_package.version,
    })
}

fn main() -> Result<()> {
    let argv: Vec<_> = std::env::args_os().skip(1).collect();
    if let [option, path] = argv.as_slice()
        && option == "--check-transaction"
    {
        ensure!(
            nix::unistd::geteuid().is_root(),
            "APT transaction guard requires root"
        );
        return Transaction::verify(Path::new(path));
    }
    let args = Args::parse();
    ensure!(
        !args.install || nix::unistd::geteuid().is_root(),
        "application installation requires administrator authorization"
    );
    debian::check_platform()?;
    let bundle = Bundle {
        source: args
            .bundle
            .canonicalize()
            .context("cannot resolve application bundle directory")?,
        staging: tempfile::Builder::new()
            .prefix("volparossa-app-install.")
            .tempdir_in("/tmp")?,
    };
    let manifest = manifest(&bundle.source, &args.manifest_sha256)?;
    let app = bundle.stage("app.deb", &manifest.app_sha256)?;
    let app_package = debian::archive(&app, &manifest.app_package)?;
    ensure!(
        matches!(app_package.architecture.as_str(), "amd64" | "all")
            && debian::relation(&app_package.depends, CORE)
            && debian::relation(&app_package.depends, CONTRACT),
        "application package does not declare the shared Core contract"
    );
    let mut transaction = Transaction::inspect(manifest.app_package.clone())?;
    if let PackageState::Installed(app) = &transaction.app {
        ensure!(
            app.version == app_package.version,
            "a different application version is installed; use the application update process"
        );
    }
    let core = select_core(&bundle, &manifest, &transaction)?;
    match &core {
        CoreSelection::Install { version, .. } => eprintln!("Core {version} will be installed"),
        CoreSelection::Reuse { version } => eprintln!("Core {version} will be reused"),
    }
    let mut archives = core.arguments();
    archives.push(app.clone());
    let guard = if args.install {
        let mut required = Vec::new();
        if matches!(transaction.app, PackageState::Absent) {
            required.push(app);
        }
        if let CoreSelection::Install { core, dns, .. } = &core {
            required.push(core.clone());
            if matches!(transaction.dns, PackageState::Absent) {
                required.push(dns.clone());
            }
        }
        Some(transaction.write_guard(bundle.staging.path(), required)?)
    } else {
        None
    };
    debian::apt(&archives, guard)?;
    if args.install {
        let installed = debian::installed(CORE)?;
        installed.require_amd64_version(CORE, core.version())?;
        ensure!(
            matches!(installed, PackageState::Installed(core) if debian::relation(&core.provides, CONTRACT)),
            "installed Core lacks the required application contract"
        );
        debian::installed(DNS)?.require_amd64_version(DNS, core.version())?;
        debian::installed(&manifest.app_package)?
            .require_version(&manifest.app_package, &app_package.version)?;
    }
    Ok(())
}
