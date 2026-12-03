use super::{OPEN_DIRECTORY, open_private_directory, state_lock, validate_private_directory};
use anyhow::{Context as _, Result, ensure};
use clap::Args;
use rustix::fs::{AtFlags, FileType, Mode, RenameFlags, openat, renameat_with, statat};
use std::{
    fs::{File, OpenOptions},
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
};

const CONFIRMED: &str = ".cleanup-confirmed";

#[derive(Debug, Args)]
pub(crate) struct Options {
    /// The private state directory used by public-serve.
    #[arg(long)]
    state_parent: PathBuf,
    /// An existing private directory on the same filesystem, outside the service state.
    #[arg(long)]
    archive_directory: PathBuf,
    /// The exact task directory name (task- followed by 32 lowercase hexadecimal digits).
    #[arg(long)]
    task: String,
}

pub(in crate::compute) fn run(options: &Options) -> Result<()> {
    ensure!(
        !nix::unistd::geteuid().is_root(),
        "compute_unprivileged_user_required"
    );
    archive_task(
        &options.state_parent,
        &options.archive_directory,
        &options.task,
    )?;
    println!("Archived {}", options.task);
    Ok(())
}

pub(super) fn mark_confirmed(task: &Path) -> Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(task.join(CONFIRMED))?
        .sync_all()?;
    File::open(task)?.sync_all()?;
    Ok(())
}

pub(super) fn archive_task(state: &Path, archive: &Path, task: &str) -> Result<()> {
    ensure!(
        task.strip_prefix("task-").is_some_and(|id| {
            id.len() == 32
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        }),
        "public_ipc_archive_task_name"
    );
    let (state_directory, archive_directory) = (
        open_private_directory(state)?,
        open_private_directory(archive)?,
    );
    ensure!(
        !state.starts_with(archive) && !archive.starts_with(state),
        "public_ipc_archive_roots_overlap"
    );
    let _lock = state_lock(&state_directory)?;
    let directory = File::from(openat(
        &state_directory,
        task,
        OPEN_DIRECTORY,
        Mode::empty(),
    )?);
    validate_private_directory(&directory)?;
    let marker = statat(&directory, CONFIRMED, AtFlags::SYMLINK_NOFOLLOW)
        .context("public_ipc_archive_cleanup_unconfirmed")?;
    ensure!(
        FileType::from_raw_mode(marker.st_mode) == FileType::RegularFile
            && marker.st_uid == nix::unistd::geteuid().as_raw()
            && marker.st_mode & 0o777 == 0o600
            && marker.st_nlink == 1
            && marker.st_size == 0,
        "public_ipc_archive_cleanup_unconfirmed"
    );
    renameat_with(
        &state_directory,
        task,
        &archive_directory,
        task,
        RenameFlags::NOREPLACE,
    )
    .context("public_ipc_archive_rename")?;
    archive_directory.sync_all()?;
    state_directory.sync_all()?;
    Ok(())
}
