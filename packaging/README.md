# Debian packaging

`build-deb.sh` previews by default. Its explicit `--build` mode builds the locked release workspace,
stages only known files in a fresh temporary directory, and creates
`dist/volparossa_<version>_amd64.deb` with root-owned archive metadata. It
does not install the package, invoke systemd, or alter networking. Build mode refuses root and
refuses to overwrite an existing candidate.

```sh
./packaging/build-deb.sh --preview
SOURCE_DATE_EPOCH=1767225600 ./packaging/build-deb.sh --build
```

Use `./packaging/build-deb.sh --build-mail` for the Mail package. It builds the CLI,
agent and helper with the model compute feature disabled. Mailbox, custody, and
private storage use the existing control protocol. The full `--build` profile
continues to include compute.

Private Unbound is the packaged Exit default. The core package requires the exact-version
`volparossa-private-dns-worker` companion; the worker requires `libunbound8 >= 1.26.1`
and `dns-root-data`, not the core or a standalone Unbound daemon. In a provisioned Debian 13 amd64
environment with `libunbound-dev >= 1.26.1`, pkg-config and `dns-root-data`, run
`sh packaging/build-private-dns-worker-deb.sh --preview` or explicit `--build`.
It installs no packages/services itself and creates a companion archive containing
only the fixed inherited-pipe worker and notices. Explicit private DNS configuration
fails startup for an enabled Exit if the companion or root-anchor files are absent/unsafe.
Roles-off installation remains inert; no DNS service or participation is automatically
started. `dns_cache.enabled: false` disables cooperative caching, not private resolution.
The optional OS resolver requires explicit `fallback.mode: system`; see
[private Unbound readiness](../docs/network/UNBOUND_FALLBACK.md).

## Install the tested package pair

For Mail on Debian 13 amd64, the public [Mail installer](https://github.com/VOLPAROSSA/volparossa-mail/releases/tag/v0.1.8-5)
installs or reuses the shared Core. The [Core release for Mail](https://github.com/VOLPAROSSA/volparossa/releases/tag/v0.1.0-2)
provides the same package pair and checksums for a separate installation.

Download and extract the package artifact for a successful full alpha run into an empty directory on a Debian 13 amd64 test machine. The artifact name contains the tested source commit and run attempt. Compare both SHA-256 values with the independently recorded values for that run, then inspect the two packages from the extracted directory. [Candidate downloads and recorded checksums](../docs/IMPLEMENTATION_STATUS.md#network-baseline-and-remaining-proof)

```sh
sha256sum --check --strict ./*.deb.sha256
for package in ./*.deb; do
    dpkg-deb --info "$package"
    dpkg-deb --contents "$package"
done
```

Install both local packages together. APT resolves their Debian dependencies, including `libunbound8` and `dns-root-data`. The package installation leaves the network roles disabled. [First initialization](../docs/development/OPERATIONS.md#first-initialization)

```sh
sudo apt install ./volparossa_*_amd64.deb ./volparossa-private-dns-worker_*_amd64.deb
```

## Shared application installation

The Debian 13 amd64 package `volparossa` provides the versioned dependency
`volparossa-core-apps (= 1)`. An application package that uses this installation
contract should depend on both `volparossa` and `volparossa-core-apps (= 1)`.
The contract identifies the shared `/usr/bin/volparossa` and
`/run/volparossa/control/agent.sock` layout and the operator access group
`volparossa-users`. Apps still declare their feature requirements and verify
their own connection to an initialized Core. The package contract does not
redefine the control wire protocol.

The application installer should first check for the configured `volparossa`
package. Reuse a compatible installation and preserve its service, identity and
configuration. If Core is absent, use the authorized Core package and its
matching DNS worker in the same APT transaction as the application package.
An installed incompatible or incompletely configured Core needs explicit
operator action before changing the app or Core. Keep app setup in the user's
normal context and leave Core participation and group changes to explicit
operator setup.

The development lifecycle test checks the APT plan for a clean installation,
refuses a Core package without the capability and installs two dependency-only
fixtures on the same live Core. Removing the fixtures must preserve the agent
process, Core package, identity and control socket. Application installers and
their trusted distribution inputs need their own acceptance.

### Bootstrap a verified application bundle

Build `volparossa-app-install` as a separate bootstrap executable for Debian 13
amd64. An app distribution supplies `app.deb`, `core.deb` and
`private-dns-worker.deb`, plus `manifest.json` with integer `version` 1,
`app_package`, and the three hex SHA-256 fields `app_sha256`, `core_sha256`
and `dns_sha256`. The app's independently authenticated release metadata must
authorize the manifest SHA-256. A digest alongside an unsigned download is
insufficient. The bootstrap stages verified package bytes before APT reads them.

```sh
volparossa-app-install ./bundle --manifest-sha256 "$AUTHORIZED_MANIFEST_SHA256"
sudo volparossa-app-install ./bundle --manifest-sha256 "$AUTHORIZED_MANIFEST_SHA256" --install
```

The default previews the APT transaction. Installation requests normal Debian
administrator authorization. With compatible Core already installed, the
bootstrap uses the existing package and leaves the bundled Core archives
unread. With Core absent, it supplies the verified Core pair and the app to one
APT transaction. A pre-install hook refuses a changed package state or an
unexpected archive before dpkg can configure the app. APT can obtain ordinary
Debian dependencies from the system's authenticated sources. Application
setup, profile enrollment, Core participation and grants remain explicit.

`volparossa-app-install --check-core` exposes the same Debian package check to
application setup tools. Its version 1 JSON reports `missing`, `incompatible`
or `compatible`. A compatible result also supplies the installed version, CLI
path, control socket and operator group. Use these paths for the app's own
connection check. An installed package can still require explicit Core setup
or operator access before the socket is available.

Package the already reviewed inputs into one deterministic app distribution
with `sh packaging/build-app-bundle.sh --build INPUT_DIRECTORY APP.tar.gz`.
The generated archive contains the executable, package pair, app package and
manifest. Authenticate the complete archive through the approved release
channel before handing it to users. After extracting it, `installer/install`
previews the transaction and `installer/install --install` requests elevation
only for the Debian package transaction.

For an authenticated newer version of an installed app, close the app first.
The upgrade requires the already installed compatible Core. It applies only
the app archive and leaves existing Core and other packages in place.

```sh
./installer/install --upgrade
./installer/install --upgrade --install
```

The first command previews the changes. The second requires administrator
authorization. Running it again after success reports the installed version.
An older application package is refused.

## Building the packages

Both builders use the workspace version and the same Debian revision from
`packaging/debian/revision`. The two packages must have identical Debian
versions. Advance the Debian revision before distributing changed binaries
under the same workspace version.

The disposable DNS guest also supports `build-deb.sh --stage-built BIN_DIR NATIVE_FILE`,
with an explicit `VOLPAROSSA_PACKAGE_SOURCE_REVISION`. This development-only staging mode
uses the same package layout, dependencies, units and maintainer scripts without recompiling
the already source-built guest debug binaries or the pinned native runtime. Its embedded
`development-build.json` records source revision and binary digests; it explicitly makes no
release-build claim. The guest proof compares those digests to both build outputs and actual
installed files, runs the existing package install/upgrade/remove lifecycle, and tests the
real installed agent's roles-off/missing-worker startup. A separate source-built resolver
probe inherits the shipped agent sandbox; that is not a full agent DNS-query proof.
The recorded source-bound run `36719475479` on `138787d14848` passes this
staged install/upgrade/remove and installed-sandbox resolver slice. It proves
neither a release build nor a complete installed-agent DNS request; see
[private Unbound evidence](../docs/network/UNBOUND_FALLBACK.md).

If `SOURCE_DATE_EPOCH` is absent, the script uses the latest Git commit timestamp and falls back to
zero in an uncommitted source tree. A release should build the same committed source twice in clean
Debian 13 environments and compare SHA-256 digests. Locked Cargo sources and the audited native
source revisions remain part of the reproducibility boundary.

The package refuses to build unless these release binaries exist after the Cargo build:

- `/usr/bin/volparossa`;
- `/usr/bin/volparossa-agent`;
- `/usr/libexec/volparossa/volparossa-helper`;
- `/usr/libexec/volparossa/volparossa-mpquic`.

The services are installed but not enabled. `volparossa`, `volparossa-users`, and
`volparossa-worker` system groups are created. The service account is a member of the first two;
human operators who need the agent control socket must be added deliberately to
`volparossa-users` and re-login. The fully locked, no-login `volparossa-worker` account has only its
same-name primary group and is never added to the `volparossa` service group. The operator group
cannot access the helper socket, which is root-owned, group `volparossa`, mode 0660.
Because `systemd-sysusers` never rewrites a pre-existing account, helper startup also reads the
root-owned bounded passwd, group, nsswitch and shadow databases. It permits only the canonical
`files` or `files systemd` account-source order, rejects local name/numeric-ID aliases, and requires
name- and number-based NSS results plus initgroups to reproduce the local package identities
exactly. The shadow metadata must prevent worker/agent mutation or broad access, and the unique live
agent and worker entries must both have `!`-prefixed passwords; the worker additionally requires
account-expiry field `1`, exactly matching Debian 13's account-wide `u!` lock. The service identities must not belong to the resolved live
`shadow` group. Enterprise LDAP/SSS/NIS account sources are deliberately unsupported by this
pre-alpha boundary and make helper startup fail closed. `volparossa doctor` reports the binding and
lock check when run with sufficient access.

The systemd units are deliberately strict candidates. They must pass `systemd-analyze security` and
the complete Debian 13 namespace suite before release. `ProtectKernelTunables=no` on the helper is a
documented exception needed for namespace-local MPTCP sysctls; the typed helper must prove it never
writes host sysctls. Do not weaken the other sandbox settings merely to hide an implementation bug.

The sequential worker-identity and production-IPC driver provides an explicit
scoped gate. Preview is
always safe and non-writing. Build the helper and its fixed probe as the workspace user, then run
the explicit gate only as root inside a disposable Debian 13 amd64 VM:

```sh
just build-helper-live-worker-identity-proof
./tests/helper/require-live-worker-identity-proof.sh --preview
sudo ./tests/helper/require-live-worker-identity-proof.sh --execute --yes
```

The gate requires exact systemd v257 and uses synthetic read-only account overlays, a transient
`PrivateNetwork` service and a private `/run`; it never invokes `systemd-sysusers` and does not
validate an installed package. The canonical system bus socket is bound read-only into that private
`/run`, and `DBUS_SYSTEM_BUS_ADDRESS` is pinned to that verified path. The unit retains
`NotifyAccess=main`, `FileDescriptorStoreMax=128` and
`FileDescriptorStorePreserve=yes`; its first phase requires the two exact ordered helper records and
an external post-exit `NFileDescriptorStore=2`. After exact collection, a separately marked second
invocation runs the true argumentless helper and fixed probe. It requires stable authenticated
runtime binding to the exact `MainPID`, primary GID and socket inode, fail-closed frame/wire
handling, independent UID/GID/root denial past socket DAC, a PID-1 three-minute lifetime cap, a
1 MiB file-write limit, unit stdout/stderr routed to `null`, an exact lock inode exclusively held
while the helper runs and released after normal `SIGTERM`, an unchanged journal, no socket, no stored
descriptors, and no old cgroup or process. The helper also requires the transient parent to expose
exactly the staged agent GID as its sole kernel supplementary group, so any additional group
inherited for host root fails closed. Retirement stops only the exact random transient unit, cleans
only its `fdstore`, binds every mutation to that run's nonzero systemd v257 `InvocationID`, accepts
only a zero count or not-found unit, and resets/collects with bounded waiting. Failed one-shots are
reset inactive before cleaning. Its one-shot, numeric-group, account-overlay,
private-network/private-`/run`, bounded-output
and no-restart deviations from the shipped helper unit are enumerated in `docs/architecture/HELPER_V3.md`. No
required disposable-VM result has been recorded yet, so this remains a reviewed driver rather than
earned package, shipped-service, restart-recovery, datapath, A14 or A15 evidence.

The start request atomically carries a per-stage SHA-256 `Description` ownership marker. Bounded
unit retirement normally begins after `systemd-run` returns the exact requested name plus a nonzero
lowercase `InvocationID` and the manager reports the same marker and ID. During interruption or an
invalid reply, tentative ownership may be adopted only through bounded read-only proof of that
exact marker and a nonzero current ID. Remaining ambiguity causes no unit mutation; the proof fails
and the disposable VM must be discarded.

Package removal stops services but preserves `/var/lib/volparossa`, including the encrypted identity.
See `docs/development/OPERATIONS.md` for scoped cleanup and explicit irreversible data removal.

The development package includes a native launcher that reads `roles.client` and `roles.exit`
from the packaged configuration. A combined node starts two copies of the same fixed native
executable, each retaining one immutable transport role: Client uses `VOLPAROSSA_MPQUIC_SOCKET`
and Exit uses that path with `.exit` appended. Both workers belong to the same systemd control
group. The launcher stops both on shutdown or worker failure; systemd can then restart the pair.
The agent sends Client and Exit operations to their respective sockets. A service-only Exit
retains the base socket, preserving role-isolated disposable development topologies. Nodes with
neither role do not start a native process. Route credentials and TLS material are never passed
through process arguments, environment, or files.

This process wiring is not a claim of completed reciprocal-network acceptance or release
security. `AddPath` and `StartExitSession` consume operation-bound UDP descriptors,
but same-UID `SCM_RIGHTS` correlation still does not authenticate privileged-helper origin. Before
release, separate role service identities/sockets and helper-derived descriptor namespace and
assigned-address provenance remain required.
