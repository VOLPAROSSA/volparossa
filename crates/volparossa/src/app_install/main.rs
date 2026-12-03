//! Installs verified application bundles with APT.

mod bundle;
mod debian;

use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Result, ensure};
use clap::Parser;

use bundle::Bundle;
use debian::{CORE, DNS, PackageState, Transaction};

const CONTRACT: &str = "volparossa-core-apps (= 1)";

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

fn select_core(bundle: &Bundle, transaction: &Transaction) -> Result<CoreSelection> {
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
    let (core, dns) = bundle.stage_core()?;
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
    let invocation: Vec<_> = std::env::args_os().skip(1).collect();
    if let [option, path] = invocation.as_slice()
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
    let bundle = Bundle::open(&args.bundle, &args.manifest_sha256)?;
    let app = bundle.stage_app()?;
    let app_package = debian::archive(&app, bundle.app_name())?;
    ensure!(
        matches!(app_package.architecture.as_str(), "amd64" | "all")
            && debian::relation(&app_package.depends, CORE)
            && debian::relation(&app_package.depends, CONTRACT),
        "application package does not declare the shared Core contract"
    );
    let mut transaction = Transaction::inspect(bundle.app_name().to_owned())?;
    if let PackageState::Installed(app) = &transaction.app {
        ensure!(
            app.version == app_package.version,
            "a different application version is installed; use the application update process"
        );
    }
    let core = select_core(&bundle, &transaction)?;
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
        Some(transaction.write_guard(bundle.staging(), required)?)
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
        debian::installed(bundle.app_name())?
            .require_version(bundle.app_name(), &app_package.version)?;
    }
    Ok(())
}
