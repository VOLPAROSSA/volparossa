// SPDX-License-Identifier: GPL-3.0-only
//! Exercise the offline decision CLI with archived public bundle bytes and fresh signers.
#![cfg(feature = "compute")]

use std::{path::Path, process::Command};

#[test]
fn enrolled_quorum_accepts_the_exact_successor_and_rejects_reassigned_authority() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let status = Command::new("python3")
        .arg("-B")
        .arg(source.join("tests/integration/public-git-recovery.py"))
        .arg("test-decision")
        .arg(env!("CARGO_BIN_EXE_volparossa"))
        .arg(source.join(
            "docs/development/evidence/public-git-45512807081/content-custody-git-recovery.json",
        ))
        .status()
        .unwrap();
    assert!(status.success());
}
