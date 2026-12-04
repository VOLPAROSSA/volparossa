use std::io;
use std::path::Path;

use anyhow::{Result, bail};
use serde::Serialize;

use super::debian::{self, CORE, DNS, Package, PackageState};

pub(super) const CONTRACT: &str = "volparossa-core-apps (= 1)";
pub(super) const EMBEDDED_DNS: &str = "volparossa-core-dns (= 1)";
pub(super) const PARTICIPANT: &str = "volparossa-core-participant (= 1)";
const CLI: &str = "/usr/bin/volparossa";
const WORKER: &str = "/usr/libexec/volparossa-dns-worker";
const SOCKET: &str = "/run/volparossa/control/agent.sock";
const ACCESS_GROUP: &str = "volparossa-users";

pub(super) fn unmanaged_path() -> Option<&'static str> {
    [CLI, "/usr/local/bin/volparossa", SOCKET, WORKER]
        .into_iter()
        .find(|path| {
            !matches!(Path::new(path).symlink_metadata(), Err(error) if error.kind() == io::ErrorKind::NotFound)
        })
}

#[derive(Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(super) enum Compatibility<'version> {
    Missing,
    Compatible {
        version: &'version str,
        executable: &'static str,
        socket: &'static str,
        operator_group: &'static str,
    },
    Incompatible {
        reason: &'static str,
    },
}

impl Compatibility<'_> {
    pub(super) fn version(&self) -> Result<Option<&str>> {
        match self {
            Self::Missing => Ok(None),
            Self::Compatible { version, .. } => Ok(Some(version)),
            Self::Incompatible { reason } => bail!("installed Core is incompatible: {reason}"),
        }
    }
}

pub(super) fn check_packages<'version>(
    core: &'version PackageState,
    dns: &PackageState,
) -> Compatibility<'version> {
    let PackageState::Installed(core) = core else {
        return Compatibility::Missing;
    };
    if core.architecture != "amd64" || !debian::relation(&core.provides, CONTRACT) {
        return Compatibility::Incompatible {
            reason: "core_contract_unsupported",
        };
    }
    let matching_worker = if embedded_dns(core) {
        debian::owns_executable(CORE, WORKER).unwrap_or_default()
    } else {
        matches!(dns, PackageState::Installed(dns) if dns.architecture == "amd64" && dns.version == core.version)
    };
    if !matching_worker {
        return Compatibility::Incompatible {
            reason: "matching_dns_worker_unavailable",
        };
    }
    Compatibility::Compatible {
        version: &core.version,
        executable: CLI,
        socket: SOCKET,
        operator_group: ACCESS_GROUP,
    }
}

pub(super) fn embedded_dns(core: &Package) -> bool {
    debian::relation(&core.provides, EMBEDDED_DNS)
}

#[derive(Serialize)]
struct Report<'version> {
    schema_version: u8,
    #[serde(flatten)]
    compatibility: Compatibility<'version>,
}

fn print_report(compatibility: Compatibility<'_>) -> Result<()> {
    let report = Report {
        schema_version: 1,
        compatibility,
    };
    println!("{}", serde_json::to_string(&report)?);
    Ok(())
}

pub(super) fn report() -> Result<()> {
    if debian::check_platform().is_err() {
        return print_report(Compatibility::Incompatible {
            reason: "platform_unsupported",
        });
    }
    match (debian::installed(CORE), debian::installed(DNS)) {
        (Ok(core), Ok(dns)) => {
            let compatibility = check_packages(&core, &dns);
            if matches!(compatibility, Compatibility::Missing) && unmanaged_path().is_some() {
                return print_report(Compatibility::Incompatible {
                    reason: "unmanaged_core_installation",
                });
            }
            print_report(compatibility)
        }
        _ => print_report(Compatibility::Incompatible {
            reason: "package_inspection_failed",
        }),
    }
}
