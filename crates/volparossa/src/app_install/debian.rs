use std::fs;
use std::io::{BufRead as _, BufReader};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use anyhow::{Context as _, Result, bail, ensure};
use serde::{Deserialize, Serialize};

pub(super) const CORE: &str = "volparossa";
pub(super) const DNS: &str = "volparossa-private-dns-worker";

const PACKAGE_FIELDS: &str = "${Package}\t${Architecture}\t${Version}\t${Provides}\t${Depends}\n";

#[derive(Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Package {
    pub(super) architecture: String,
    pub(super) version: String,
    pub(super) provides: String,
    pub(super) depends: String,
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
pub(super) enum PackageState {
    Absent,
    Installed(Package),
}

impl PackageState {
    pub(super) fn require_version(&self, name: &str, version: &str) -> Result<()> {
        ensure!(
            matches!(self, Self::Installed(package) if package.version == version),
            "{name} {version} is not configured"
        );
        Ok(())
    }

    pub(super) fn require_amd64_version(&self, name: &str, version: &str) -> Result<()> {
        self.require_version(name, version)?;
        ensure!(
            matches!(self, Self::Installed(package) if package.architecture == "amd64"),
            "{name} architecture differs from the compatible Core"
        );
        Ok(())
    }
}

fn system_command(executable: &str) -> Command {
    let mut command = Command::new(executable);
    command
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    command
}

fn checked_output(output: Output, command: &str) -> Result<String> {
    ensure!(
        output.status.success(),
        "{command}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).with_context(|| format!("{command} returned invalid text"))
}

pub(super) fn check_platform() -> Result<()> {
    let release = fs::read_to_string("/etc/os-release")?;
    let field = |key| {
        release
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .map(|value| value.trim_matches('"'))
    };
    ensure!(
        field("ID=") == Some("debian") && field("VERSION_ID=") == Some("13"),
        "this bundle requires Debian 13"
    );
    let architecture = system_command("/usr/bin/dpkg")
        .arg("--print-architecture")
        .output()?;
    ensure!(
        checked_output(architecture, "dpkg")?.trim() == "amd64",
        "this bundle requires amd64"
    );
    Ok(())
}

fn parse_package(row: &str, name: &str) -> Result<Package> {
    let [package, architecture, version, provides, depends]: [&str; 5] = row
        .split('\t')
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid metadata for {name}"))?;
    ensure!(
        package == name
            && version.starts_with(|unit: char| unit.is_ascii_digit())
            && version.bytes().all(|byte| byte.is_ascii_alphanumeric()
                || matches!(byte, b'.' | b'+' | b':' | b'~' | b'-')),
        "unexpected package name or version for {name}"
    );
    Ok(Package {
        architecture: architecture.to_owned(),
        version: version.to_owned(),
        provides: provides.to_owned(),
        depends: depends.to_owned(),
    })
}

pub(super) fn installed(name: &str) -> Result<PackageState> {
    let format = format!("${{db:Status-Status}}\t${{db:Status-Eflag}}\t{PACKAGE_FIELDS}");
    let output = system_command("/usr/bin/dpkg-query")
        .args(["--show", "--showformat", &format, "--", name])
        .output()
        .with_context(|| format!("cannot query installed {name}"))?;
    if output.status.code() == Some(1)
        && output.stdout.is_empty()
        && output.stderr == format!("dpkg-query: no packages found matching {name}\n").as_bytes()
    {
        return Ok(PackageState::Absent);
    }
    let row = checked_output(output, "dpkg-query")?;
    let row = one_row(&row)?;
    let [state, flag, metadata]: [&str; 3] = row
        .splitn(3, '\t')
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid installed state for {name}"))?;
    match (state, flag) {
        ("not-installed" | "config-files", "ok") => Ok(PackageState::Absent),
        ("installed", "ok") => Ok(PackageState::Installed(parse_package(metadata, name)?)),
        _ => bail!(
            "{name} has an incomplete package transaction; finish it before installing another app"
        ),
    }
}

fn one_row(output: &str) -> Result<&str> {
    let row = output
        .strip_suffix('\n')
        .context("incomplete Debian package metadata")?;
    ensure!(
        !row.contains(['\n', '\r']),
        "ambiguous Debian package metadata"
    );
    Ok(row)
}

pub(super) fn archive(path: &Path, name: &str) -> Result<Package> {
    let output = system_command("/usr/bin/dpkg-deb")
        .args(["--show", "--showformat", PACKAGE_FIELDS, "--"])
        .arg(path)
        .output()
        .with_context(|| format!("cannot inspect application archive {name}"))?;
    let row = checked_output(output, "dpkg-deb")?;
    parse_package(one_row(&row)?, name)
}

pub(super) fn owns_executable(package: &str, path: &str) -> Result<bool> {
    let file = fs::symlink_metadata(path)?;
    if !file.is_file()
        || file.uid() != 0
        || file.nlink() != 1
        || file.mode() & 0o022 != 0
        || file.mode() & 0o100 == 0
    {
        return Ok(false);
    }
    let output = system_command("/usr/bin/dpkg-query")
        .args(["--search", "--", path])
        .output()?;
    Ok(output.status.success()
        && output.stderr.is_empty()
        && output.stdout == format!("{package}: {path}\n").as_bytes())
}

pub(super) fn relation(field: &str, expected: &str) -> bool {
    field.split(',').any(|value| value.trim() == expected)
}

pub(super) fn newer_version(candidate: &str, installed: &str) -> Result<bool> {
    let status = system_command("/usr/bin/dpkg")
        .args(["--compare-versions", candidate, "gt", installed])
        .status()
        .context("cannot compare application package versions")?;
    match status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => bail!("dpkg could not compare application package versions"),
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
pub(super) enum AptMode {
    Install,
    Upgrade,
    InstallWithCoreUpgrade,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Transaction {
    app_name: String,
    pub(super) app: PackageState,
    pub(super) core: PackageState,
    pub(super) dns: PackageState,
    required_archives: Vec<PathBuf>,
    mode: AptMode,
}

impl Transaction {
    pub(super) fn inspect(app_name: String) -> Result<Self> {
        Ok(Self {
            app: installed(&app_name)?,
            app_name,
            core: installed(CORE)?,
            dns: installed(DNS)?,
            required_archives: Vec::new(),
            mode: AptMode::Install,
        })
    }

    pub(super) fn write_guard(
        &mut self,
        stage: &Path,
        archives: Vec<PathBuf>,
        mode: AptMode,
    ) -> Result<String> {
        self.required_archives = archives;
        self.mode = mode;
        let snapshot = stage.join("transaction.json");
        fs::write(&snapshot, serde_json::to_vec(self)?)?;
        let checker = stage.join("check-transaction");
        fs::copy("/proc/self/exe", &checker)?;
        fs::set_permissions(&checker, fs::Permissions::from_mode(0o700))?;
        Ok(format!(
            "DPkg::Pre-Install-Pkgs::={} --check-transaction {}",
            checker.display(),
            snapshot.display()
        ))
    }

    pub(super) fn verify(path: &Path) -> Result<()> {
        let expected: Self = serde_json::from_slice(&fs::read(path)?)?;
        let observed = Self::inspect(expected.app_name)?;
        ensure!(
            observed.core == expected.core
                && observed.dns == expected.dns
                && observed.app == expected.app,
            "Core or the app changed while waiting for APT. Run the installer again."
        );
        let mut missing = expected.required_archives;
        let mut reader = BufReader::new(std::io::stdin().lock());
        let mut filename = String::new();
        while reader.read_line(&mut filename)? != 0 {
            let candidate = Path::new(filename.trim_end());
            if let Some(position) = missing.iter().position(|path| path == candidate) {
                missing.remove(position);
            } else {
                let package = archive_name(candidate)?;
                ensure!(
                    !matches!(expected.mode, AptMode::Upgrade)
                        && package != observed.app_name
                        && package != CORE
                        && package != DNS,
                    "APT selected an unexpected archive for {package}"
                );
                if matches!(expected.mode, AptMode::InstallWithCoreUpgrade) {
                    ensure!(
                        matches!(installed(&package)?, PackageState::Absent),
                        "APT selected an unauthorized upgrade for {package}"
                    );
                }
            }
            filename.clear();
        }
        ensure!(
            missing.is_empty(),
            "APT omitted an authorized app or Core archive"
        );
        Ok(())
    }
}

fn archive_name(path: &Path) -> Result<String> {
    let output = system_command("/usr/bin/dpkg-deb")
        .arg("--field")
        .arg(path)
        .arg("Package")
        .output()?;
    let value = checked_output(output, "dpkg-deb")?;
    Ok(one_row(&value)?.to_owned())
}

pub(super) fn apt(archives: &[PathBuf], guard: Option<String>, mode: AptMode) -> Result<()> {
    let mut command = system_command("/usr/bin/apt-get");
    if let Some(guard) = guard {
        command.arg("-o").arg(guard);
    } else {
        command.arg("--simulate");
    }
    match mode {
        AptMode::Install => {
            command.arg("--no-upgrade");
        }
        AptMode::Upgrade => {
            command.arg("--only-upgrade");
        }
        AptMode::InstallWithCoreUpgrade => {}
    }
    let status = command
        .args([
            "-o",
            "APT::Get::AllowUnauthenticated=false",
            "--no-remove",
            "--no-install-recommends",
            "install",
            "--",
        ])
        .args(archives)
        .status()
        .context("cannot run APT")?;
    ensure!(
        status.success(),
        "APT could not satisfy the application dependencies"
    );
    Ok(())
}
