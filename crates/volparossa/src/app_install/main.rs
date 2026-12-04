//! Installs verified application bundles with APT.

mod bundle;
mod compatibility;
mod debian;

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail, ensure};
use clap::Parser;

use bundle::Bundle;
use compatibility::{CONTRACT, PARTICIPANT, check_packages, embedded_dns, unmanaged_path};
use debian::{AptMode, CORE, DNS, PackageState, Transaction};

#[derive(Parser)]
struct Args {
    #[arg(
        required_unless_present = "check_core",
        conflicts_with = "check_core",
        help = "Directory extracted from the authorized application distribution"
    )]
    bundle: Option<PathBuf>,
    #[arg(
        long,
        requires = "bundle",
        help = "Manifest SHA-256 from the independently authenticated distribution"
    )]
    manifest_sha256: Option<String>,
    #[arg(
        long,
        requires = "bundle",
        help = "Request installation. By default, APT only previews changes"
    )]
    install: bool,
    #[arg(
        long,
        requires = "bundle",
        help = "Select an authorized app update and any required shared Core capability"
    )]
    upgrade: bool,
    #[arg(
        long,
        help = "Report installed Core compatibility as JSON without modifying the system"
    )]
    check_core: bool,
}

enum AppChange {
    Install,
    Keep,
    Upgrade,
}

fn select_app(
    installed: &PackageState,
    candidate: &debian::Package,
    upgrade: bool,
) -> Result<AppChange> {
    let PackageState::Installed(current) = installed else {
        ensure!(!upgrade, "no application is installed to upgrade");
        return Ok(AppChange::Install);
    };
    if current.version == candidate.version {
        return Ok(AppChange::Keep);
    }
    ensure!(
        upgrade,
        "a different application version is installed; preview an explicit --upgrade"
    );
    ensure!(
        debian::newer_version(&candidate.version, &current.version)?,
        "the authorized application package must be newer than the installed version"
    );
    Ok(AppChange::Upgrade)
}

enum CoreSelection {
    Install {
        core: PathBuf,
        dns: Option<PathBuf>,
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
            Self::Install { core, dns, .. } => {
                std::iter::once(core.clone()).chain(dns.clone()).collect()
            }
            Self::Reuse { version } => vec![PathBuf::from(format!("{CORE}={version}"))],
        }
    }
}

fn select_core(
    bundle: &Bundle,
    transaction: &Transaction,
    requires_participant: bool,
) -> Result<CoreSelection> {
    let installed = check_packages(&transaction.core, &transaction.dns);
    let current_version = installed.version()?;
    if let PackageState::Installed(current) = &transaction.core {
        if !requires_participant || debian::relation(&current.provides, PARTICIPANT) {
            return Ok(CoreSelection::Reuse {
                version: current.version.clone(),
            });
        }
        ensure!(
            embedded_dns(current),
            "update the legacy split Core with its standalone package before installing this application"
        );
    } else if let Some(path) = unmanaged_path() {
        bail!(
            "unmanaged Core or residual installation at {path}; inspect it before installing Core"
        );
    }
    let (core, dns) = bundle.stage_core()?;
    let core_package = debian::archive(&core, CORE)?;
    ensure!(
        core_package.architecture == "amd64" && debian::relation(&core_package.provides, CONTRACT),
        "bundled Core does not implement the application contract"
    );
    ensure!(
        !requires_participant || debian::relation(&core_package.provides, PARTICIPANT),
        "bundled Core does not provide participant discovery"
    );
    if let Some(current) = current_version {
        ensure!(
            debian::newer_version(&core_package.version, current)?,
            "bundled Core must be newer than the installed Core"
        );
    }
    match (embedded_dns(&core_package), &dns) {
        (true, None) => ensure!(
            matches!(transaction.dns, PackageState::Absent),
            "an orphaned DNS worker package is installed; inspect it before installing Core"
        ),
        (false, Some(dns)) => {
            let dns = debian::archive(dns, DNS)?;
            ensure!(
                dns.architecture == "amd64"
                    && dns.version == core_package.version
                    && debian::relation(
                        &core_package.depends,
                        &format!("{DNS} (= {})", core_package.version)
                    ),
                "bundled Core and DNS worker do not implement the split-package contract"
            );
            if matches!(transaction.dns, PackageState::Installed(_)) {
                transaction
                    .dns
                    .require_amd64_version(DNS, &core_package.version)?;
            }
        }
        _ => bail!("bundled Core DNS capability differs from the application manifest"),
    }
    Ok(CoreSelection::Install {
        core,
        dns,
        version: core_package.version,
    })
}

fn verify_installation(bundle: &Bundle, app: &debian::Package, core: &CoreSelection) -> Result<()> {
    let installed = debian::installed(CORE)?;
    let worker = debian::installed(DNS)?;
    ensure!(
        check_packages(&installed, &worker).version()? == Some(core.version()),
        "APT did not retain the selected compatible Core"
    );
    if debian::relation(&app.depends, PARTICIPANT) {
        ensure!(
            matches!(installed, PackageState::Installed(p) if debian::relation(&p.provides, PARTICIPANT)),
            "APT did not configure Core participant discovery"
        );
    }
    debian::installed(bundle.app_name())?.require_version(bundle.app_name(), &app.version)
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
    if args.check_core {
        return compatibility::report();
    }
    ensure!(
        !args.install || nix::unistd::geteuid().is_root(),
        "application installation requires administrator authorization"
    );
    debian::check_platform()?;
    let source = args.bundle.context("application bundle is required")?;
    let manifest = args
        .manifest_sha256
        .context("authorized manifest SHA-256 is required")?;
    let bundle = Bundle::open(&source, &manifest)?;
    let app = bundle.stage_app()?;
    let app_package = debian::archive(&app, bundle.app_name())?;
    ensure!(
        matches!(app_package.architecture.as_str(), "amd64" | "all")
            && debian::relation(&app_package.depends, CORE)
            && debian::relation(&app_package.depends, CONTRACT),
        "application package does not declare the shared Core contract"
    );
    let mut transaction = Transaction::inspect(bundle.app_name().to_owned())?;
    let change = select_app(&transaction.app, &app_package, args.upgrade)?;
    if args.upgrade {
        ensure!(
            matches!(transaction.core, PackageState::Installed(_)),
            "an application upgrade requires the already installed compatible Core"
        );
    }
    let requires_participant = debian::relation(&app_package.depends, PARTICIPANT);
    let core = select_core(&bundle, &transaction, requires_participant)?;
    match &core {
        CoreSelection::Install { version, .. }
            if matches!(transaction.core, PackageState::Installed(_)) =>
        {
            eprintln!("Core will be upgraded to {version}");
        }
        CoreSelection::Install { version, .. } => eprintln!("Core {version} will be installed"),
        CoreSelection::Reuse { version } => eprintln!("Core {version} will be reused"),
    }
    if args.upgrade
        && matches!(change, AppChange::Keep)
        && matches!(core, CoreSelection::Reuse { .. })
    {
        eprintln!("Application {} is already installed", app_package.version);
        return Ok(());
    }
    let mode = if args.upgrade {
        AptMode::Upgrade
    } else if matches!(core, CoreSelection::Install { .. })
        && matches!(transaction.core, PackageState::Installed(_))
    {
        AptMode::InstallWithCoreUpgrade
    } else {
        AptMode::Install
    };
    let mut archives = core.arguments();
    archives.push(app.clone());
    let guard = if args.install {
        let mut required = Vec::new();
        if !matches!(change, AppChange::Keep) {
            required.push(app);
        }
        if let CoreSelection::Install { core, dns, .. } = &core {
            required.push(core.clone());
            if let Some(dns) = dns
                && matches!(transaction.dns, PackageState::Absent)
            {
                required.push(dns.clone());
            }
        }
        Some(transaction.write_guard(bundle.staging(), required, mode)?)
    } else {
        None
    };
    debian::apt(&archives, guard, mode)?;
    if args.install {
        verify_installation(&bundle, &app_package, &core)?;
    }
    Ok(())
}
