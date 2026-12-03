#!/bin/sh
# Run static analysis over every repository-owned shell entry point.
set -eu

export LC_ALL=C

repository_root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repository_root"

if ! command -v shellcheck >/dev/null 2>&1; then
    printf '%s\n' 'shellcheck is required; run scripts/bootstrap-debian13-dev.sh first.' >&2
    exit 127
fi

set -- \
    packaging/test-collect-cargo-licenses.sh \
    packaging/build-deb.sh \
    packaging/build-app-bundle.sh \
    packaging/app-bundle-launcher.sh.in \
    packaging/build-private-dns-worker-deb.sh \
    packaging/volparossa-mpquic-launch \
    packaging/collect-cargo-licenses.sh \
    packaging/debian/postinst \
    packaging/debian/postrm \
    packaging/debian/prerm \
    packaging/debian/version.sh \
    tests/packaging/debian13-package-lifecycle.sh \
    tests/packaging/app-installer.sh \
    tests/packaging/mail-app-bundle.sh \
    tests/packaging/mail-live-attachment.sh \
    tests/packaging/stage-shared-storage-apps.sh \
    tests/packaging/run-app-installer-proof.sh \
    tests/packaging/test-package-lifecycle-contract.sh \
    tests/packaging/test-native-launcher.sh \
    scripts/bootstrap-debian13-dev.sh \
    scripts/check-rust-dependencies.sh \
    scripts/check-shell.sh \
    scripts/ci-run-summary.sh \
    scripts/test-ci-run-summary.sh \
    scripts/check-system.sh \
    scripts/cleanup-network.sh \
    scripts/run-fuzz.sh \
    scripts/run-isolated-test.sh \
    tests/helper/lib/live-worker-proof-capture.sh \
    tests/helper/lib/production-ipc-unit-hook.sh \
    tests/helper/lib/restart-exact-present-launcher.sh \
    tests/helper/lib/restart-exact-present-observer.sh \
    tests/helper/require-live-worker-identity-proof.sh \
    tests/helper/run-helper-boundary-evidence-vm.sh \
    tests/helper/test-helper-boundary-evidence-v1.sh \
    tests/helper/test-helper-boundary-vm-contract.sh \
    tests/helper/test-helper-boundary-vm-environment-v1.sh \
    tests/helper/test-helper-restart-exact-present-evidence-v1.sh \
    tests/helper/test-helper-restart-kvm-contract.sh \
    tests/helper/test-helper-restart-vm-environment-v1.sh \
    tests/helper/test-live-worker-identity-contract.sh \
    tests/helper/test-production-ipc-busctl-parser.sh \
    tests/helper/test-qemu-pidfd-supervisor.sh \
    tests/helper/validate-helper-boundary-evidence-v1.sh \
    tests/helper/validate-helper-boundary-vm-environment-v1.sh \
    tests/helper/validate-helper-boundary-vm-environment-v2.sh \
    tests/helper/validate-helper-boundary-vm-environment-v3.sh \
    tests/helper/validate-helper-restart-exact-present-evidence-v1.sh \
    tests/helper/validate-helper-restart-vm-environment-v1.sh \
    tests/helper/validate-helper-restart-vm-environment-v2.sh \
    tests/helper/validate-helper-restart-vm-environment-v3.sh \
    tests/integration/run.sh \
    tests/integration/dns-cache-proof.sh \
    tests/integration/dns-cache-smoke.sh \
    tests/integration/content-message-publication-smoke.sh \
    tests/integration/content-mailbox-smoke.sh \
    tests/integration/generate-alpha-acceptance-report.sh \
    tests/integration/test-alpha-acceptance-report.sh \
    tests/integration/test-harness.sh \
    tests/integration/validate-report.sh \
    tests/netns/run-benchmarks.sh \
    tests/netns/run-topology.sh \
    tests/netns/require-fixed-icmp-echo-proof.sh \
    tests/netns/test-lifecycle-contract.sh \
    tests/netns/topology.sh \
    tests/netns/lib/lifecycle-contract.sh \
    native/volparossa-mpquic/scripts/build-upstream.sh \
    native/volparossa-mpquic/scripts/fetch-upstream.sh \
    native/volparossa-mpquic/scripts/test-sanitized-upstream.sh \
    native/volparossa-mpquic/scripts/verify-upstream.sh

shellcheck "$@"
